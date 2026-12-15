"""
Phase C — ToolExecutionManager tests.

All tests use harmless local processes (sh, sleep, echo, cat). No external
network scans are performed.

Coverage:
- successful execution, non-zero exit, stdout/stderr capture, runtime
- timeout → terminate → timed_out result
- cancellation before start, cancellation during execution
- graceful terminate, force-kill fallback for a SIGTERM-ignoring process
- paths containing spaces
- concurrent scan process isolation
- streaming mode
- command redaction
"""

import asyncio
import os
import sys
import time

import pytest

from lynexpt.execution.manager import ToolExecutionManager
from lynexpt.execution.models import (
    ExecutionEvent,
    ExecutionEventType,
    OutputMode,
    ToolExecutionRequest,
)
from lynexpt.execution.redaction import format_command_for_log, redact_command
from lynexpt.execution.registry import ProcessRegistry

pytestmark = pytest.mark.skipif(
    os.name != "posix", reason="Execution tests target POSIX (macOS/Linux)"
)


def _manager() -> ToolExecutionManager:
    """A manager with its own isolated registry, so tests never share state."""
    return ToolExecutionManager(registry=ProcessRegistry(), grace_period=1.0)


def _py(code: str, **kw) -> ToolExecutionRequest:
    """
    Run a short Python snippet as a harmless local process.

    Python rather than `sh -c` because shell scripts need `;`, `>&2` and `$VAR`,
    which the injection guard correctly rejects. Statements are separated by
    newlines, which contain no shell metacharacters.
    """
    return ToolExecutionRequest(
        tool_name=kw.pop("tool_name", "testproc"),
        executable=sys.executable,
        args=["-c", code],
        **kw,
    )


# Snippets used across the cancellation/timeout tests.
_SLEEP_30 = "import time\ntime.sleep(30)"
_SLEEP_2_THEN_PRINT = "import time\ntime.sleep(2)\nprint('B_FINISHED')"


# ---------------------------------------------------------------------------
# 1. Successful execution
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_successful_execution():
    result = await _manager().execute(_py("print('hello world')"))
    assert result.success is True
    assert result.exit_code == 0
    assert "hello world" in result.stdout
    assert result.timed_out is False
    assert result.cancelled is False
    assert result.error_message is None


@pytest.mark.asyncio
async def test_executable_resolved_to_absolute_path():
    result = await _manager().execute(_py("pass"))
    assert result.executable_path.startswith("/")
    assert result.command[0] == result.executable_path


@pytest.mark.asyncio
async def test_nonzero_exit_code():
    result = await _manager().execute(_py("import sys\nsys.exit(3)"))
    assert result.exit_code == 3
    assert result.success is False
    assert result.timed_out is False
    assert result.cancelled is False


@pytest.mark.asyncio
async def test_stdout_capture():
    result = await _manager().execute(_py("print('line1')\nprint('line2')"))
    assert "line1" in result.stdout
    assert "line2" in result.stdout
    assert result.stdout_size > 0


@pytest.mark.asyncio
async def test_stderr_capture():
    result = await _manager().execute(_py("import sys\nsys.stderr.write('oops')"))
    assert "oops" in result.stderr
    assert result.stderr_size > 0


@pytest.mark.asyncio
async def test_runtime_measured():
    result = await _manager().execute(_py("import time\ntime.sleep(0.3)"))
    assert result.duration >= 0.25
    assert result.duration < 5.0
    assert result.started_at is not None
    assert result.finished_at is not None


@pytest.mark.asyncio
async def test_stdin_data_is_passed():
    req = ToolExecutionRequest(
        tool_name="catproc",
        executable="cat",
        args=[],
        stdin_data=b"piped-input\n",
    )
    result = await _manager().execute(req)
    assert "piped-input" in result.stdout


@pytest.mark.asyncio
async def test_missing_executable_returns_error():
    req = ToolExecutionRequest(
        tool_name="ghost",
        executable="this_binary_does_not_exist_zz99",
        args=[],
    )
    result = await _manager().execute(req)
    assert result.success is False
    assert result.error_message is not None
    assert "not found" in result.error_message.lower()


@pytest.mark.asyncio
async def test_injection_guard_still_applies():
    """Shell metacharacters in arguments are rejected before spawn."""
    req = ToolExecutionRequest(
        tool_name="testproc",
        executable="echo",
        args=["safe; rm -rf /"],
    )
    result = await _manager().execute(req)
    assert result.success is False
    assert "injection" in (result.error_message or "").lower()


@pytest.mark.asyncio
async def test_env_overrides_reach_the_process():
    req = _py(
        "import os\nprint(os.environ['LYNEXPT_TEST_VAR'])",
        env_overrides={"LYNEXPT_TEST_VAR": "phase-c"},
    )
    result = await _manager().execute(req)
    assert "phase-c" in result.stdout


# ---------------------------------------------------------------------------
# 2. Paths containing spaces
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_path_with_spaces_as_argument(tmp_path):
    spaced_dir = tmp_path / "my project dir"
    spaced_dir.mkdir()
    target = spaced_dir / "data file.txt"
    target.write_text("contents-with-spaces")

    req = ToolExecutionRequest(tool_name="catproc", executable="cat", args=[str(target)])
    result = await _manager().execute(req)
    assert result.success is True
    assert "contents-with-spaces" in result.stdout


@pytest.mark.asyncio
async def test_cwd_with_spaces(tmp_path):
    spaced_dir = tmp_path / "working dir with spaces"
    spaced_dir.mkdir()
    (spaced_dir / "marker.txt").write_text("found")

    req = ToolExecutionRequest(
        tool_name="catproc",
        executable="cat",
        args=["marker.txt"],
        cwd=spaced_dir,
    )
    result = await _manager().execute(req)
    assert result.success is True
    assert "found" in result.stdout


# ---------------------------------------------------------------------------
# 3. Timeout
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_timeout_terminates_process():
    start = time.monotonic()
    result = await _manager().execute(_py(_SLEEP_30, timeout=1.0))
    elapsed = time.monotonic() - start

    assert result.timed_out is True
    assert result.success is False
    assert result.cancelled is False
    assert "timed out" in (result.error_message or "").lower()
    assert elapsed < 15, "timeout must not wait for the full sleep"


@pytest.mark.asyncio
async def test_timeout_is_distinct_from_failure():
    """A timeout is not reported as a generic non-zero exit."""
    timed_out = await _manager().execute(_py(_SLEEP_30, timeout=1.0))
    failed = await _manager().execute(_py("import sys\nsys.exit(1)"))

    assert timed_out.timed_out is True and timed_out.cancelled is False
    assert failed.timed_out is False and failed.cancelled is False
    assert failed.exit_code == 1


@pytest.mark.asyncio
async def test_process_is_dead_after_timeout():
    mgr = _manager()
    await mgr.execute(_py(_SLEEP_30, timeout=1.0, scan_id=901))
    assert await mgr.registry.count_for_scan(901) == 0


# ---------------------------------------------------------------------------
# 4. Cancellation
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_cancellation_before_tool_starts():
    mgr = _manager()
    await mgr.registry.request_cancel(100)

    result = await mgr.execute(_py(_SLEEP_30, scan_id=100, timeout=30))
    assert result.cancelled is True
    assert result.success is False
    assert "before execution started" in (result.error_message or "").lower()


@pytest.mark.asyncio
async def test_cancellation_during_execution():
    mgr = _manager()

    async def run():
        return await mgr.execute(_py(_SLEEP_30, scan_id=101, timeout=60))

    task = asyncio.create_task(run())
    # Wait until the process is actually registered before cancelling.
    for _ in range(100):
        if await mgr.registry.count_for_scan(101) > 0:
            break
        await asyncio.sleep(0.02)

    terminated = await mgr.cancel_scan(101)
    result = await asyncio.wait_for(task, timeout=15)

    assert terminated == 1
    assert result.cancelled is True
    assert result.timed_out is False
    assert result.success is False


@pytest.mark.asyncio
async def test_cancel_scan_with_no_active_process():
    """Cancelling a scan with nothing running still sets the flag."""
    mgr = _manager()
    terminated = await mgr.cancel_scan(102)
    assert terminated == 0
    assert await mgr.registry.is_cancel_requested(102) is True


@pytest.mark.asyncio
async def test_graceful_terminate_on_cancel():
    """A well-behaved process exits on SIGTERM without needing SIGKILL."""
    mgr = _manager()

    async def run():
        return await mgr.execute(_py(_SLEEP_30, scan_id=103, timeout=60))

    task = asyncio.create_task(run())
    for _ in range(100):
        if await mgr.registry.count_for_scan(103) > 0:
            break
        await asyncio.sleep(0.02)

    start = time.monotonic()
    await mgr.cancel_scan(103)
    result = await asyncio.wait_for(task, timeout=15)
    elapsed = time.monotonic() - start

    assert result.cancelled is True
    # Graceful exit should be well inside the 1.0s grace period.
    assert elapsed < 3.0


@pytest.mark.asyncio
async def test_force_kill_fallback_for_sigterm_ignoring_process(tmp_path):
    """A process that traps SIGTERM is escalated to SIGKILL after the grace period."""
    mgr = _manager()  # grace_period = 1.0

    # The child writes a marker only after the SIGTERM handler is installed, so
    # the test never signals it during interpreter startup.
    marker = tmp_path / "ready.txt"
    code = (
        "import signal, time, pathlib\n"
        "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
        f"pathlib.Path({str(marker)!r}).write_text('ready')\n"
        "time.sleep(30)"
    )
    stubborn = _py(code, scan_id=104, timeout=60)

    async def run():
        return await mgr.execute(stubborn)

    task = asyncio.create_task(run())
    for _ in range(300):
        if marker.exists():
            break
        await asyncio.sleep(0.02)
    assert marker.exists(), "child never installed its SIGTERM handler"

    start = time.monotonic()
    await mgr.cancel_scan(104)
    result = await asyncio.wait_for(task, timeout=20)
    elapsed = time.monotonic() - start

    assert result.cancelled is True
    # It survived SIGTERM, so the grace period had to elapse before SIGKILL.
    assert elapsed >= 0.9, "expected the grace period to be observed before force kill"
    assert elapsed < 10, "force kill must not wait for the full sleep"


@pytest.mark.asyncio
async def test_registry_cleared_after_cancellation():
    mgr = _manager()

    async def run():
        return await mgr.execute(_py(_SLEEP_30, scan_id=105, timeout=60))

    task = asyncio.create_task(run())
    for _ in range(100):
        if await mgr.registry.count_for_scan(105) > 0:
            break
        await asyncio.sleep(0.02)

    await mgr.cancel_scan(105)
    await asyncio.wait_for(task, timeout=15)
    assert await mgr.registry.count_for_scan(105) == 0


# ---------------------------------------------------------------------------
# 5. Concurrent scan isolation — the central Phase C requirement
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_cancelling_one_scan_does_not_affect_another():
    """
    Scan A and Scan B each run a process. Cancelling A must terminate only A's
    process; B must continue and finish normally.
    """
    mgr = _manager()

    async def run_a():
        return await mgr.execute(_py(_SLEEP_30, scan_id=200, tool_name="tool_a", timeout=60))

    async def run_b():
        # Long enough that it is still running when A is cancelled.
        return await mgr.execute(
            _py(_SLEEP_2_THEN_PRINT, scan_id=201, tool_name="tool_b", timeout=60)
        )

    task_a = asyncio.create_task(run_a())
    task_b = asyncio.create_task(run_b())

    for _ in range(200):
        if (
            await mgr.registry.count_for_scan(200) > 0
            and await mgr.registry.count_for_scan(201) > 0
        ):
            break
        await asyncio.sleep(0.02)

    assert await mgr.registry.count_for_scan(200) == 1
    assert await mgr.registry.count_for_scan(201) == 1

    terminated = await mgr.cancel_scan(200)
    assert terminated == 1, "cancel must signal exactly scan 200's single process"

    result_a = await asyncio.wait_for(task_a, timeout=15)
    result_b = await asyncio.wait_for(task_b, timeout=20)

    # A was cancelled
    assert result_a.cancelled is True
    assert result_a.success is False

    # B was untouched and completed normally
    assert result_b.cancelled is False, "scan B must not be cancelled"
    assert result_b.timed_out is False
    assert result_b.success is True
    assert "B_FINISHED" in result_b.stdout


@pytest.mark.asyncio
async def test_cancel_flag_is_per_scan():
    mgr = _manager()
    await mgr.registry.request_cancel(300)
    assert await mgr.registry.is_cancel_requested(300) is True
    assert await mgr.registry.is_cancel_requested(301) is False


@pytest.mark.asyncio
async def test_registry_tracks_scans_separately():
    mgr = _manager()

    async def run(scan_id):
        return await mgr.execute(_py("import time\ntime.sleep(1.5)", scan_id=scan_id, timeout=30))

    tasks = [asyncio.create_task(run(sid)) for sid in (400, 401, 402)]
    for _ in range(200):
        if await mgr.registry.total_active() >= 3:
            break
        await asyncio.sleep(0.02)

    active = await mgr.registry.active_scan_ids()
    assert set(active) == {400, 401, 402}
    for sid in (400, 401, 402):
        assert await mgr.registry.count_for_scan(sid) == 1

    results = await asyncio.wait_for(asyncio.gather(*tasks), timeout=25)
    assert all(r.success for r in results)
    assert await mgr.registry.total_active() == 0


@pytest.mark.asyncio
async def test_no_global_current_process():
    """The registry exposes per-scan collections, never a single global slot."""
    registry = ProcessRegistry()
    assert not hasattr(registry, "current_process")
    assert await registry.get_for_scan(1) == []
    assert await registry.get_for_scan(2) == []


# ---------------------------------------------------------------------------
# 6. Streaming mode
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_stream_mode_emits_line_events():
    events: list[ExecutionEvent] = []

    async def collect(event: ExecutionEvent) -> None:
        events.append(event)

    req = _py("print('alpha')\nprint('beta')\nprint('gamma')", output_mode=OutputMode.STREAM)
    result = await _manager().execute(req, collect)

    line_events = [e for e in events if e.event_type is ExecutionEventType.STDOUT_LINE]
    assert [e.message for e in line_events] == ["alpha", "beta", "gamma"]
    # Full output is still available for parsers and artifacts.
    assert "alpha" in result.stdout and "gamma" in result.stdout
    assert result.success is True


@pytest.mark.asyncio
async def test_stream_mode_captures_stderr_lines():
    events: list[ExecutionEvent] = []

    async def collect(event: ExecutionEvent) -> None:
        events.append(event)

    req = _py(
        "import sys\nprint('err1', file=sys.stderr)\nprint('err2', file=sys.stderr)",
        output_mode=OutputMode.STREAM,
    )
    result = await _manager().execute(req, collect)

    err_events = [e for e in events if e.event_type is ExecutionEventType.STDERR_LINE]
    assert {e.message for e in err_events} == {"err1", "err2"}
    assert "err1" in result.stderr


@pytest.mark.asyncio
async def test_stream_mode_timeout():
    req = _py(
        "import time\nprint('start')\ntime.sleep(30)", output_mode=OutputMode.STREAM, timeout=1.0
    )
    result = await _manager().execute(req)
    assert result.timed_out is True
    assert result.success is False


@pytest.mark.asyncio
async def test_capture_mode_emits_no_line_events():
    events: list[ExecutionEvent] = []

    async def collect(event: ExecutionEvent) -> None:
        events.append(event)

    await _manager().execute(_py("print('x')\nprint('y')"), collect)
    line_events = [e for e in events if e.event_type is ExecutionEventType.STDOUT_LINE]
    assert line_events == []


@pytest.mark.asyncio
async def test_lifecycle_events_emitted():
    events: list[ExecutionEvent] = []

    async def collect(event: ExecutionEvent) -> None:
        events.append(event)

    await _manager().execute(_py("print('done')"), collect)
    types = [e.event_type for e in events]
    assert ExecutionEventType.TOOL_STARTED in types
    assert ExecutionEventType.TOOL_FINISHED in types


@pytest.mark.asyncio
async def test_failing_event_callback_does_not_abort_execution():
    async def bad_callback(event: ExecutionEvent) -> None:
        raise RuntimeError("log sink is down")

    result = await _manager().execute(_py("print('still-works')"), bad_callback)
    assert result.success is True
    assert "still-works" in result.stdout


# ---------------------------------------------------------------------------
# 7. Execution metrics
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_metrics_payload():
    result = await _manager().execute(_py("print('metrics-test')"))
    metrics = result.metrics()
    assert metrics["tool"] == "testproc"
    assert metrics["exit_code"] == 0
    assert metrics["timed_out"] is False
    assert metrics["cancelled"] is False
    assert metrics["stdout_size"] > 0
    assert metrics["success"] is True
    assert metrics["path"].startswith("/")


# ---------------------------------------------------------------------------
# 8. Redaction
# ---------------------------------------------------------------------------
def test_redact_authorization_header():
    argv = ["nuclei", "-u", "https://example.com", "-H", "Authorization: Bearer sk-secret-xyz"]
    out = redact_command(argv)
    assert "sk-secret-xyz" not in " ".join(out)
    assert "Authorization" in " ".join(out)
    assert "[REDACTED]" in " ".join(out)


def test_redact_cookie_header():
    argv = ["httpx", "-H", "Cookie: session=abc123def"]
    joined = format_command_for_log(argv)
    assert "abc123def" not in joined
    assert "[REDACTED]" in joined


def test_redact_api_key_flag():
    argv = ["tool", "--api-key", "super-secret-key", "-u", "https://example.com"]
    joined = format_command_for_log(argv)
    assert "super-secret-key" not in joined
    assert "[REDACTED]" in joined


def test_redact_url_query_parameters():
    argv = ["nuclei", "-u", "https://example.com/api?api_key=leaked123&page=2"]
    joined = format_command_for_log(argv)
    assert "leaked123" not in joined
    assert "page=2" in joined, "non-sensitive parameters must survive"


def test_redact_preserves_safe_arguments():
    argv = ["nmap", "-sV", "--open", "-T4", "--top-ports", "100", "example.com"]
    assert redact_command(argv) == argv


def test_redact_password_flag():
    argv = ["tool", "--password", "hunter2", "target"]
    joined = format_command_for_log(argv)
    assert "hunter2" not in joined


def test_redact_inline_token_pair():
    argv = ["tool", "token=abcdef123456"]
    joined = format_command_for_log(argv)
    assert "abcdef123456" not in joined


@pytest.mark.asyncio
async def test_logged_command_is_redacted(caplog):
    """The command written to the structured log must not contain the secret."""
    import logging

    caplog.set_level(logging.INFO)
    req = ToolExecutionRequest(
        tool_name="testproc",
        executable="echo",
        args=["-n", "Authorization: Bearer topsecret999"],
    )
    await _manager().execute(req)
    assert "topsecret999" not in caplog.text
