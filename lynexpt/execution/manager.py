"""
ToolExecutionManager — the single path through which every external binary runs.

This layer owns subprocess lifecycle only: resolution, spawn, capture, timeout,
cancellation, teardown. It does not parse scanner output and knows nothing about
Nmap XML or Nuclei JSONL.
"""

from __future__ import annotations

import asyncio
import os
import shutil
import signal
import time
import uuid
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime

from lynexpt.core.logging import get_logger
from lynexpt.core.security import sanitize_command_arg
from lynexpt.execution.models import (
    ExecutionEvent,
    ExecutionEventType,
    OutputMode,
    ToolExecutionRequest,
    ToolExecutionResult,
)
from lynexpt.execution.redaction import format_command_for_log
from lynexpt.execution.registry import ProcessHandle, ProcessRegistry, get_registry

logger = get_logger(__name__)

# Seconds to wait after SIGTERM before escalating to SIGKILL.
DEFAULT_GRACE_PERIOD = 5.0

# POSIX (macOS, Linux) supports process groups via os.killpg. Windows does not.
_POSIX = os.name == "posix"

EventCallback = Callable[[ExecutionEvent], Awaitable[None]]


class ToolExecutionManager:
    """
    Executes external tools through asyncio.create_subprocess_exec.

    Never uses shell=True. Every argument is validated for shell metacharacters
    before spawn, preserving the existing injection guard.
    """

    def __init__(
        self,
        registry: ProcessRegistry | None = None,
        grace_period: float = DEFAULT_GRACE_PERIOD,
    ) -> None:
        self._registry = registry or get_registry()
        self._grace_period = grace_period

    @property
    def registry(self) -> ProcessRegistry:
        return self._registry

    # ------------------------------------------------------------------ execute

    async def execute(
        self,
        request: ToolExecutionRequest,
        event_callback: EventCallback | None = None,
    ) -> ToolExecutionResult:
        """
        Run one tool to completion and return a typed result.

        Returns (rather than raises) for non-zero exit, timeout, and cancellation
        so callers can branch on result state uniformly.
        """
        execution_id = uuid.uuid4().hex[:12]
        started_at = datetime.now(UTC)

        def _result(**overrides) -> ToolExecutionResult:
            base = {
                "tool_name": request.tool_name,
                "command": request.command,
                "executable_path": request.executable,
                "exit_code": -1,
                "scan_id": request.scan_id,
                "stage_name": request.stage_name,
                "execution_id": execution_id,
                "started_at": started_at,
                "finished_at": datetime.now(UTC),
                "duration": 0.0,
            }
            base.update(overrides)
            return ToolExecutionResult(**base)

        # Cancellation may already have been requested before this tool started.
        if await self._registry.is_cancel_requested(request.scan_id):
            await self._emit(
                event_callback,
                request,
                execution_id,
                ExecutionEventType.TOOL_CANCELLED,
                "Cancelled before execution started",
            )
            return _result(cancelled=True, error_message="Cancelled before execution started")

        # Resolve the executable. Callers with a resolver layer (httpx) pass an
        # absolute path already; a bare name is resolved here.
        resolved = shutil.which(request.executable)
        if not resolved:
            msg = f"Executable {request.executable!r} not found in PATH"
            await self._emit(
                event_callback, request, execution_id, ExecutionEventType.TOOL_FAILED, msg
            )
            return _result(error_message=msg)

        argv = [resolved, *request.args]

        # Preserve the existing injection guard on every argument after argv[0].
        for arg in argv[1:]:
            try:
                sanitize_command_arg(arg)
            except ValueError as exc:
                msg = f"Command injection detected: {exc}"
                await self._emit(
                    event_callback, request, execution_id, ExecutionEventType.TOOL_FAILED, msg
                )
                return _result(executable_path=resolved, command=argv, error_message=msg)

        env = None
        if request.env_overrides:
            env = {**os.environ, **request.env_overrides}

        safe_cmd = format_command_for_log(argv)
        logger.info(
            "tool_exec_start",
            tool=request.tool_name,
            scan_id=request.scan_id,
            execution_id=execution_id,
            command=safe_cmd,
        )
        await self._emit(
            event_callback,
            request,
            execution_id,
            ExecutionEventType.TOOL_STARTED,
            safe_cmd,
            {"executable": resolved},
        )

        start = time.monotonic()
        try:
            proc = await asyncio.create_subprocess_exec(
                *argv,
                stdout=asyncio.subprocess.PIPE
                if request.capture_stdout
                else asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.PIPE
                if request.capture_stderr
                else asyncio.subprocess.DEVNULL,
                stdin=asyncio.subprocess.PIPE if request.stdin_data else None,
                cwd=str(request.cwd) if request.cwd else None,
                env=env,
                # New session on POSIX so child processes spawned by the tool can
                # be terminated as a group. Not available on Windows.
                start_new_session=_POSIX,
            )
        except FileNotFoundError:
            msg = f"Executable {resolved!r} disappeared before spawn"
            return _result(executable_path=resolved, command=argv, error_message=msg)
        except PermissionError as exc:
            msg = f"Permission denied executing {resolved!r}: {exc}"
            return _result(executable_path=resolved, command=argv, error_message=msg)
        except OSError as exc:
            msg = f"Failed to spawn {request.tool_name}: {exc}"
            return _result(executable_path=resolved, command=argv, error_message=msg)

        handle = ProcessHandle(
            execution_id=execution_id,
            scan_id=request.scan_id,
            tool_name=request.tool_name,
            stage_name=request.stage_name,
            process=proc,
            pid=proc.pid,
            own_process_group=_POSIX,
        )
        await self._registry.register(handle)

        # A cancel could have landed between the flag check and the spawn.
        if await self._registry.is_cancel_requested(request.scan_id):
            await self._terminate(handle)
            handle.cancelled = True

        try:
            if request.output_mode is OutputMode.STREAM:
                stdout_text, stderr_text = await self._run_streaming(
                    proc,
                    handle,
                    request,
                    execution_id,
                    event_callback,
                )
            else:
                stdout_text, stderr_text = await self._run_capture(
                    proc,
                    handle,
                    request,
                )
        finally:
            duration = time.monotonic() - start
            await self._registry.unregister(handle)

        exit_code = proc.returncode if proc.returncode is not None else -1

        if handle.cancelled:
            await self._emit(
                event_callback,
                request,
                execution_id,
                ExecutionEventType.TOOL_CANCELLED,
                f"Cancelled after {duration:.1f}s",
            )
            logger.info(
                "tool_exec_cancelled",
                tool=request.tool_name,
                scan_id=request.scan_id,
                execution_id=execution_id,
            )
            return _result(
                executable_path=resolved,
                command=argv,
                exit_code=exit_code,
                stdout=stdout_text,
                stderr=stderr_text,
                duration=duration,
                cancelled=True,
                error_message=f"Cancelled after {duration:.1f}s",
            )

        if handle.timed_out:
            msg = f"{request.tool_name} timed out after {request.timeout}s"
            await self._emit(
                event_callback, request, execution_id, ExecutionEventType.TOOL_TIMEOUT, msg
            )
            logger.warning(
                "tool_exec_timeout",
                tool=request.tool_name,
                scan_id=request.scan_id,
                timeout=request.timeout,
            )
            return _result(
                executable_path=resolved,
                command=argv,
                exit_code=exit_code,
                stdout=stdout_text,
                stderr=stderr_text,
                duration=duration,
                timed_out=True,
                error_message=msg,
            )

        result = _result(
            executable_path=resolved,
            command=argv,
            exit_code=exit_code,
            stdout=stdout_text,
            stderr=stderr_text,
            duration=duration,
        )
        logger.info(
            "tool_exec_finished",
            tool=request.tool_name,
            scan_id=request.scan_id,
            execution_id=execution_id,
            exit_code=exit_code,
            duration=round(duration, 2),
        )
        await self._emit(
            event_callback,
            request,
            execution_id,
            ExecutionEventType.TOOL_FINISHED,
            f"exit={exit_code} runtime={duration:.1f}s",
            result.metrics(),
        )
        return result

    # ------------------------------------------------------------------ output modes

    async def _run_capture(
        self,
        proc: asyncio.subprocess.Process,
        handle: ProcessHandle,
        request: ToolExecutionRequest,
    ) -> tuple[str, str]:
        """Read both streams to EOF. Terminates the process on timeout."""
        try:
            stdout_bytes, stderr_bytes = await asyncio.wait_for(
                proc.communicate(input=request.stdin_data),
                timeout=request.timeout,
            )
        except TimeoutError:
            handle.timed_out = True
            await self._terminate(handle)
            stdout_bytes, stderr_bytes = await self._drain_after_kill(proc)
        except asyncio.CancelledError:
            # The awaiting task itself was cancelled — tear the child down too.
            handle.cancelled = True
            await self._terminate(handle)
            raise

        return (
            (stdout_bytes or b"").decode("utf-8", errors="replace"),
            (stderr_bytes or b"").decode("utf-8", errors="replace"),
        )

    async def _run_streaming(
        self,
        proc: asyncio.subprocess.Process,
        handle: ProcessHandle,
        request: ToolExecutionRequest,
        execution_id: str,
        event_callback: EventCallback | None,
    ) -> tuple[str, str]:
        """
        Read stdout/stderr line by line, emitting an event per line, without
        blocking the event loop. Accumulated output is still returned so callers
        that also need the full text (parsers, artifacts) keep working.
        """
        stdout_lines: list[str] = []
        stderr_lines: list[str] = []

        if request.stdin_data and proc.stdin is not None:
            proc.stdin.write(request.stdin_data)
            await proc.stdin.drain()
            proc.stdin.close()

        async def pump(stream, sink: list[str], event_type: ExecutionEventType) -> None:
            if stream is None:
                return
            while True:
                line = await stream.readline()
                if not line:
                    break
                text = line.decode("utf-8", errors="replace").rstrip("\r\n")
                sink.append(text)
                if event_callback is not None:
                    await self._emit(event_callback, request, execution_id, event_type, text)

        pumps = asyncio.gather(
            pump(proc.stdout, stdout_lines, ExecutionEventType.STDOUT_LINE),
            pump(proc.stderr, stderr_lines, ExecutionEventType.STDERR_LINE),
        )

        try:
            await asyncio.wait_for(asyncio.shield(pumps), timeout=request.timeout)
            await proc.wait()
        except TimeoutError:
            handle.timed_out = True
            await self._terminate(handle)
            pumps.cancel()
            try:
                await pumps
            except (asyncio.CancelledError, Exception):
                pass
        except asyncio.CancelledError:
            handle.cancelled = True
            await self._terminate(handle)
            pumps.cancel()
            raise

        joined_out = "\n".join(stdout_lines)
        joined_err = "\n".join(stderr_lines)
        if stdout_lines:
            joined_out += "\n"
        if stderr_lines:
            joined_err += "\n"
        return joined_out, joined_err

    async def _drain_after_kill(self, proc: asyncio.subprocess.Process) -> tuple[bytes, bytes]:
        """Collect whatever the process had already written before it was killed."""
        try:
            return await asyncio.wait_for(proc.communicate(), timeout=2.0)
        except (TimeoutError, ValueError, ProcessLookupError):
            return b"", b""

    # ------------------------------------------------------------------ cancellation

    async def cancel_scan(self, scan_id: int) -> int:
        """
        Terminate every process owned by scan_id and return how many were signalled.

        Sets the cancel flag first, so a tool that has not started yet will also
        refuse to start. Processes owned by other scans are never touched.
        """
        await self._registry.request_cancel(scan_id)
        handles = await self._registry.get_for_scan(scan_id)
        for handle in handles:
            handle.cancelled = True
            await self._terminate(handle)
        logger.info("scan_processes_cancelled", scan_id=scan_id, count=len(handles))
        return len(handles)

    async def _terminate(self, handle: ProcessHandle) -> None:
        """
        Graceful SIGTERM, short grace period, SIGKILL only if the process refuses
        to exit. Scoped to a single process (group) — never a name-based kill.
        """
        proc = handle.process
        if proc.returncode is not None:
            return

        self._signal_process(handle, graceful=True)

        try:
            await asyncio.wait_for(proc.wait(), timeout=self._grace_period)
            logger.info(
                "process_terminated_gracefully",
                tool=handle.tool_name,
                pid=handle.pid,
                scan_id=handle.scan_id,
            )
            return
        except TimeoutError:
            pass

        logger.warning(
            "process_force_kill",
            tool=handle.tool_name,
            pid=handle.pid,
            scan_id=handle.scan_id,
            grace_period=self._grace_period,
        )
        self._signal_process(handle, graceful=False)

        try:
            await asyncio.wait_for(proc.wait(), timeout=self._grace_period)
        except TimeoutError:
            logger.error("process_kill_failed", tool=handle.tool_name, pid=handle.pid)

    def _signal_process(self, handle: ProcessHandle, graceful: bool) -> None:
        """
        Signal the child. On POSIX the child was started in its own session, so
        signalling the process group also reaches any grandchildren the tool
        spawned. Falls back to signalling the direct child if the group is gone.
        """
        proc = handle.process
        sig = signal.SIGTERM if graceful else signal.SIGKILL

        if _POSIX and handle.own_process_group:
            try:
                os.killpg(os.getpgid(handle.pid), sig)
                return
            except (ProcessLookupError, PermissionError, OSError):
                # Group already reaped, or we lost the right to signal it.
                pass

        try:
            if graceful:
                proc.terminate()
            else:
                proc.kill()
        except ProcessLookupError:
            pass

    # ------------------------------------------------------------------ events

    async def _emit(
        self,
        callback: EventCallback | None,
        request: ToolExecutionRequest,
        execution_id: str,
        event_type: ExecutionEventType,
        message: str,
        metadata: dict | None = None,
    ) -> None:
        if callback is None:
            return
        event = ExecutionEvent(
            event_type=event_type,
            tool_name=request.tool_name,
            scan_id=request.scan_id,
            stage_name=request.stage_name,
            execution_id=execution_id,
            message=message,
            metadata=metadata or {},
        )
        try:
            await callback(event)
        except Exception as exc:
            # A failing log sink must never abort a scan.
            logger.warning("execution_event_callback_failed", error=str(exc))


# Process-wide manager instance.
_manager = ToolExecutionManager()


def get_execution_manager() -> ToolExecutionManager:
    return _manager
