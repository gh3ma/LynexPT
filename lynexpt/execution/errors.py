"""
Typed execution errors.

The execution layer returns ToolExecutionResult rather than raising for the
common outcomes (non-zero exit, timeout, cancellation) so callers can inspect
state uniformly. These exception types exist for callers that prefer to raise,
and for genuinely exceptional conditions such as an unresolvable executable.
"""


class ToolExecutionError(Exception):
    """Base class for all tool execution failures."""

    def __init__(self, message: str, tool_name: str = "", scan_id: int | None = None):
        super().__init__(message)
        self.message = message
        self.tool_name = tool_name
        self.scan_id = scan_id


class ToolNotFoundError(ToolExecutionError):
    """The requested executable could not be resolved on this system."""


class ToolTimeoutError(ToolExecutionError):
    """The process exceeded its configured timeout and was terminated."""

    def __init__(
        self,
        message: str,
        tool_name: str = "",
        scan_id: int | None = None,
        timeout: float | None = None,
    ):
        super().__init__(message, tool_name, scan_id)
        self.timeout = timeout


class ToolCancelledError(ToolExecutionError):
    """The process was cancelled on request for its owning scan."""


class ToolSecurityError(ToolExecutionError):
    """An argument failed command-injection validation."""
