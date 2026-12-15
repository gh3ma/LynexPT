"""
Typed request/result/event structures for the tool execution layer.

No untyped dicts carry execution state across this boundary.
"""

from __future__ import annotations

import enum
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any


class OutputMode(str, enum.Enum):
    """
    CAPTURE — read stdout/stderr to completion, then return them.
    STREAM  — read incrementally, emit STDOUT_LINE / STDERR_LINE events as they
              arrive, and still return the accumulated output at the end.
    """

    CAPTURE = "capture"
    STREAM = "stream"


class ExecutionEventType(str, enum.Enum):
    TOOL_STARTED = "tool_started"
    STDOUT_LINE = "stdout_line"
    STDERR_LINE = "stderr_line"
    TOOL_TIMEOUT = "tool_timeout"
    TOOL_CANCEL_REQUESTED = "tool_cancel_requested"
    TOOL_CANCELLED = "tool_cancelled"
    TOOL_FINISHED = "tool_finished"
    TOOL_FAILED = "tool_failed"


@dataclass
class ExecutionEvent:
    """A structured event emitted during execution. Consumers may write these to ScanLog."""

    event_type: ExecutionEventType
    tool_name: str
    scan_id: int | None = None
    stage_name: str | None = None
    execution_id: str = ""
    message: str = ""
    timestamp: datetime = field(default_factory=lambda: datetime.now(UTC))
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class ToolExecutionRequest:
    """
    One external tool invocation.

    `executable` should already be resolved by the caller's resolver layer when a
    resolver exists (notably ProjectDiscovery httpx). If it is a bare name the
    manager resolves it with shutil.which().
    """

    tool_name: str
    executable: str
    args: list[str] = field(default_factory=list)
    scan_id: int | None = None
    stage_name: str | None = None
    timeout: float | None = 300.0
    cwd: Path | None = None
    env_overrides: dict[str, str] | None = None
    stdin_data: bytes | None = None
    capture_stdout: bool = True
    capture_stderr: bool = True
    output_mode: OutputMode = OutputMode.CAPTURE
    metadata: dict[str, Any] = field(default_factory=dict)

    @property
    def command(self) -> list[str]:
        """Full argv: executable followed by args."""
        return [self.executable, *self.args]


@dataclass
class ToolExecutionResult:
    """Outcome of one external tool invocation."""

    tool_name: str
    command: list[str]
    executable_path: str
    exit_code: int
    stdout: str = ""
    stderr: str = ""
    scan_id: int | None = None
    stage_name: str | None = None
    execution_id: str = ""
    started_at: datetime | None = None
    finished_at: datetime | None = None
    duration: float = 0.0
    timed_out: bool = False
    cancelled: bool = False
    error_message: str | None = None

    @property
    def success(self) -> bool:
        """True only for a clean zero-exit run that was neither timed out nor cancelled."""
        return (
            self.exit_code == 0
            and not self.timed_out
            and not self.cancelled
            and self.error_message is None
        )

    @property
    def stdout_size(self) -> int:
        return len(self.stdout)

    @property
    def stderr_size(self) -> int:
        return len(self.stderr)

    def metrics(self) -> dict[str, Any]:
        """Normalised execution metadata for ScanLog / stage detail display."""
        return {
            "tool": self.tool_name,
            "path": self.executable_path,
            "exit_code": self.exit_code,
            "runtime": round(self.duration, 3),
            "timed_out": self.timed_out,
            "cancelled": self.cancelled,
            "stdout_size": self.stdout_size,
            "stderr_size": self.stderr_size,
            "success": self.success,
        }
