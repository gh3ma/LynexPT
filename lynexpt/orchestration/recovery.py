"""
Startup recovery: marks scans left in pending/running state as INTERRUPTED.
Called once at application startup before accepting requests.
"""

from sqlalchemy import select

from lynexpt.core.logging import get_logger
from lynexpt.models.scan import Scan, ScanStage, ScanStatus, StageStatus

logger = get_logger(__name__)


async def recover_interrupted_scans(session_factory) -> int:
    """
    Finds scans stuck in pending or running state (orphaned by a process restart)
    and marks them as INTERRUPTED. Also marks their running/pending stages as
    INTERRUPTED so the UI shows a clear error state.

    Returns the number of scans recovered.
    """
    async with session_factory() as session:
        orphaned_result = await session.execute(
            select(Scan).where(Scan.status.in_([ScanStatus.PENDING, ScanStatus.RUNNING]))
        )
        orphaned = orphaned_result.scalars().all()
        if not orphaned:
            return 0

        orphaned_ids = [s.id for s in orphaned]
        for scan in orphaned:
            scan.status = ScanStatus.INTERRUPTED
            scan.error = "Process restarted — scan was interrupted before completion"

        stage_result = await session.execute(
            select(ScanStage).where(
                ScanStage.scan_id.in_(orphaned_ids),
                ScanStage.status.in_([StageStatus.RUNNING, StageStatus.PENDING]),
            )
        )
        for stage in stage_result.scalars().all():
            stage.status = StageStatus.INTERRUPTED
            stage.error = "Interrupted — process restarted"

        await session.commit()
        logger.warning("interrupted_scans_recovered", count=len(orphaned), ids=orphaned_ids)
        return len(orphaned)
