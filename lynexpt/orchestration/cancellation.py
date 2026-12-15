"""
Scan cancellation service.

Status semantics, kept strictly distinct:
  CANCELLED   — a user intentionally stopped the scan
  INTERRUPTED — the application/server stopped unexpectedly (startup recovery)
  FAILED      — execution or logic failure
  COMPLETED   — normal finish
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime

from sqlalchemy import select

from lynexpt.core.logging import get_logger
from lynexpt.execution.manager import get_execution_manager
from lynexpt.models.scan import Scan, ScanStage, ScanStatus, StageStatus
from lynexpt.models.scan_log import ScanLog

logger = get_logger(__name__)

# States a scan can no longer be cancelled from.
TERMINAL_STATUSES = {
    ScanStatus.COMPLETED,
    ScanStatus.FAILED,
    ScanStatus.CANCELLED,
    ScanStatus.INTERRUPTED,
}


class ScanNotFoundError(Exception):
    """No scan exists with the requested id."""


class ScanNotCancellableError(Exception):
    """The scan exists but is already in a terminal state."""

    def __init__(self, scan_id: int, status: ScanStatus):
        super().__init__(f"Scan #{scan_id} cannot be cancelled — status is already {status.value}")
        self.scan_id = scan_id
        self.status = status


@dataclass
class CancellationOutcome:
    scan_id: int
    previous_status: ScanStatus
    status: ScanStatus
    processes_terminated: int
    stages_cancelled: int


async def cancel_scan(scan_id: int, session_factory) -> CancellationOutcome:
    """
    Cancel a running or pending scan.

    Signals the execution manager to terminate only this scan's processes, then
    records CANCELLED state for the scan and its unfinished stages. A scan that
    has not yet started a tool is still cancelled — the flag is checked before
    every execution, so the pipeline stops at its next checkpoint.
    """
    async with session_factory() as session:
        scan = await session.get(Scan, scan_id)
        if scan is None:
            raise ScanNotFoundError(f"Scan #{scan_id} not found")
        if scan.status in TERMINAL_STATUSES:
            raise ScanNotCancellableError(scan_id, scan.status)
        previous_status = scan.status

    # Flag first, then terminate — a tool about to start will refuse to spawn.
    manager = get_execution_manager()
    terminated = await manager.cancel_scan(scan_id)

    async with session_factory() as session:
        scan = await session.get(Scan, scan_id)
        if scan is None:
            raise ScanNotFoundError(f"Scan #{scan_id} not found")

        now = datetime.now(UTC)
        scan.status = ScanStatus.CANCELLED
        scan.completed_at = now
        scan.error = "Cancelled by user"
        cancelled_stage_name = scan.current_stage
        scan.current_stage = None

        stage_result = await session.execute(
            select(ScanStage).where(
                ScanStage.scan_id == scan_id,
                ScanStage.status.in_([StageStatus.RUNNING, StageStatus.PENDING]),
            )
        )
        stages = stage_result.scalars().all()
        for stage in stages:
            stage.status = StageStatus.CANCELLED
            stage.completed_at = now
            stage.error = (
                "Cancelled by user"
                if stage.name == cancelled_stage_name
                else "Not started — scan cancelled"
            )

        session.add(
            ScanLog(
                scan_id=scan_id,
                message=(
                    f"Scan cancelled by user — {terminated} running process(es) terminated, "
                    f"{len(stages)} stage(s) marked cancelled"
                ),
                level="warn",
                stage=cancelled_stage_name,
            )
        )
        await session.commit()

    logger.info(
        "scan_cancelled",
        scan_id=scan_id,
        previous_status=previous_status.value,
        processes_terminated=terminated,
        stages_cancelled=len(stages),
    )
    return CancellationOutcome(
        scan_id=scan_id,
        previous_status=previous_status,
        status=ScanStatus.CANCELLED,
        processes_terminated=terminated,
        stages_cancelled=len(stages),
    )


async def is_cancellation_requested(scan_id: int) -> bool:
    """Check the in-memory flag. Used by the pipeline between stages."""
    return await get_execution_manager().registry.is_cancel_requested(scan_id)


async def clear_cancellation(scan_id: int) -> None:
    """Release the flag once a scan run has fully stopped."""
    await get_execution_manager().registry.clear_cancel(scan_id)
