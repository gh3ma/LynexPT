import shutil
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from lynexpt.core.logging import get_logger
from lynexpt.execution.manager import get_execution_manager
from lynexpt.execution.models import (
    OutputMode,
    ToolExecutionRequest,
    ToolExecutionResult,
)

logger = get_logger(__name__)


@dataclass
class ScannerResult:
    tool: str
    command: list[str]
    exit_code: int
    stdout: str
    stderr: str
    execution_time: float
    raw_findings: list[dict[str, Any]] = field(default_factory=list)
    error: str | None = None
    started_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    timed_out: bool = False
    cancelled: bool = False

    @classmethod
    def from_execution(cls, tool: str, exec_result: ToolExecutionResult) -> "ScannerResult":
        """Adapt a ToolExecutionResult into the ScannerResult the parsers expect."""
        return cls(
            tool=tool,
            command=exec_result.command,
            exit_code=exec_result.exit_code,
            stdout=exec_result.stdout,
            stderr=exec_result.stderr,
            execution_time=exec_result.duration,
            error=exec_result.error_message,
            started_at=exec_result.started_at or datetime.now(UTC),
            timed_out=exec_result.timed_out,
            cancelled=exec_result.cancelled,
        )


class BaseScanner(ABC):
    """
    Abstract base class for all external tool scanner adapters.

    Adapters normalise targets, build arguments, and parse output. They do not
    own subprocess lifecycle — spawn, timeout, cancellation, and teardown all
    belong to ToolExecutionManager.
    """

    name: str = ""
    binary_name: str = ""
    default_timeout: int = 300

    def __init__(self, binary_path: str | None = None, timeout: int | None = None):
        self.binary_path = binary_path or self.binary_name
        self.timeout = timeout or self.default_timeout

    def is_installed(self) -> bool:
        return shutil.which(self.binary_path) is not None

    async def health_check(self) -> dict[str, Any]:
        if not self.is_installed():
            return {"tool": self.name, "installed": False, "version": None}
        try:
            version = await self._get_version()
        except Exception as exc:
            version = f"error: {exc}"
        return {"tool": self.name, "installed": True, "version": version}

    async def _get_version(self) -> str:
        request = ToolExecutionRequest(
            tool_name=self.name,
            executable=self.binary_path,
            args=["--version"],
            timeout=10,
        )
        result = await get_execution_manager().execute(request)
        output = result.stdout or result.stderr
        return output.strip().split("\n")[0]

    @abstractmethod
    def build_command(self, target: str, **kwargs) -> list[str]:
        """Return the argv list for this scanner. Never use shell=True."""

    @abstractmethod
    def parse(self, result: ScannerResult) -> list[dict[str, Any]]:
        """Parse raw output into a list of structured dicts."""

    def build_request(
        self,
        target: str,
        *,
        scan_id: int | None = None,
        stage_name: str | None = None,
        output_mode: OutputMode = OutputMode.CAPTURE,
        **kwargs,
    ) -> ToolExecutionRequest:
        """Translate build_command() output into a typed execution request."""
        command = self.build_command(target, **kwargs)
        return ToolExecutionRequest(
            tool_name=self.name,
            executable=command[0],
            args=command[1:],
            scan_id=scan_id,
            stage_name=stage_name or self.name,
            timeout=self.timeout,
            output_mode=output_mode,
            metadata={"target": target},
        )

    async def run(
        self,
        target: str,
        *,
        scan_id: int | None = None,
        stage_name: str | None = None,
        event_callback=None,
        output_mode: OutputMode = OutputMode.CAPTURE,
        **kwargs,
    ) -> ScannerResult:
        if not self.is_installed():
            return ScannerResult(
                tool=self.name,
                command=[],
                exit_code=-1,
                stdout="",
                stderr="",
                execution_time=0.0,
                error=f"Tool {self.name!r} is not installed or not found in PATH",
            )

        request = self.build_request(
            target,
            scan_id=scan_id,
            stage_name=stage_name,
            output_mode=output_mode,
            **kwargs,
        )
        exec_result = await get_execution_manager().execute(request, event_callback)
        result = ScannerResult.from_execution(self.name, exec_result)

        # A cancelled or timed-out run has no trustworthy output to parse.
        if not result.cancelled and not result.timed_out:
            result.raw_findings = self.parse(result)

        logger.info(
            "scanner_complete",
            tool=self.name,
            exit_code=result.exit_code,
            findings=len(result.raw_findings),
            duration=round(result.execution_time, 2),
            cancelled=result.cancelled,
            timed_out=result.timed_out,
        )
        return result
