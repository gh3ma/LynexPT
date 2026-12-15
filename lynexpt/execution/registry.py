"""
Per-scan process registry.

Process ownership is keyed by scan_id, never by a single global "current process".
Cancelling scan #10 must not touch scan #11's processes, so every lookup and
every termination is scoped to one scan_id.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from datetime import UTC, datetime

from lynexpt.core.logging import get_logger

logger = get_logger(__name__)


@dataclass
class ProcessHandle:
    """One live subprocess owned by one scan."""

    execution_id: str
    scan_id: int | None
    tool_name: str
    stage_name: str | None
    process: asyncio.subprocess.Process
    pid: int
    started_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    # Set by the manager when this specific process is terminated on request.
    cancelled: bool = False
    timed_out: bool = False
    # True when the child was started in its own process group/session.
    own_process_group: bool = False


class ProcessRegistry:
    """
    Tracks active processes grouped by scan_id, plus per-scan cancellation flags.

    The cancellation flag is independent of whether a process is currently
    running: a scan can be cancelled before its first tool starts, and the
    manager checks the flag on entry to every execution.
    """

    def __init__(self) -> None:
        self._by_scan: dict[int, dict[str, ProcessHandle]] = {}
        # Executions with no scan_id (health checks, ad-hoc calls).
        self._detached: dict[str, ProcessHandle] = {}
        self._cancel_requested: set[int] = set()
        self._lock = asyncio.Lock()

    # ---------------------------------------------------------------- registration

    async def register(self, handle: ProcessHandle) -> None:
        async with self._lock:
            if handle.scan_id is None:
                self._detached[handle.execution_id] = handle
            else:
                self._by_scan.setdefault(handle.scan_id, {})[handle.execution_id] = handle

    async def unregister(self, handle: ProcessHandle) -> None:
        async with self._lock:
            if handle.scan_id is None:
                self._detached.pop(handle.execution_id, None)
                return
            scan_procs = self._by_scan.get(handle.scan_id)
            if scan_procs is not None:
                scan_procs.pop(handle.execution_id, None)
                if not scan_procs:
                    self._by_scan.pop(handle.scan_id, None)

    # ---------------------------------------------------------------- lookup

    async def get_for_scan(self, scan_id: int) -> list[ProcessHandle]:
        """Return the live handles owned by scan_id — never any other scan's."""
        async with self._lock:
            return list(self._by_scan.get(scan_id, {}).values())

    async def active_scan_ids(self) -> list[int]:
        async with self._lock:
            return list(self._by_scan.keys())

    async def count_for_scan(self, scan_id: int) -> int:
        async with self._lock:
            return len(self._by_scan.get(scan_id, {}))

    async def total_active(self) -> int:
        async with self._lock:
            return sum(len(v) for v in self._by_scan.values()) + len(self._detached)

    # ---------------------------------------------------------------- cancellation flags

    async def request_cancel(self, scan_id: int) -> None:
        """Mark scan_id as cancel-requested. Safe to call before any tool starts."""
        async with self._lock:
            self._cancel_requested.add(scan_id)
        logger.info("cancel_requested", scan_id=scan_id)

    async def is_cancel_requested(self, scan_id: int | None) -> bool:
        if scan_id is None:
            return False
        async with self._lock:
            return scan_id in self._cancel_requested

    async def clear_cancel(self, scan_id: int) -> None:
        """Clear the flag so the scan_id can be reused by a later scan run."""
        async with self._lock:
            self._cancel_requested.discard(scan_id)

    async def cancel_requested_ids(self) -> list[int]:
        async with self._lock:
            return list(self._cancel_requested)


# Process-wide registry instance. Shared by the manager and the cancellation service.
_registry = ProcessRegistry()


def get_registry() -> ProcessRegistry:
    return _registry
