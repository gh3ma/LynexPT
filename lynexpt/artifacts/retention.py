"""
Retention metadata and expiry detection.

Phase D implements metadata, expiry detection, and cleanup-candidate listing
only. Nothing is deleted automatically — an operator (or a later scheduled task)
decides. Raw artifacts are the evidence trail behind every finding, so removing
them is a deliberate act.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from lynexpt.artifacts.models import RetentionCandidate
from lynexpt.core.logging import get_logger
from lynexpt.core.timeutil import as_utc as _as_utc
from lynexpt.models.raw_artifact import RawArtifact

logger = get_logger(__name__)


def default_expiry(created_at: datetime, retention_days: int | None = None) -> datetime:
    if retention_days is None:
        from lynexpt.core.config import get_settings

        retention_days = get_settings().artifact_retention_days
    return created_at + timedelta(days=retention_days)


def is_expired(artifact: RawArtifact, now: datetime | None = None) -> bool:
    """
    True when the artifact's retention window has elapsed.

    An artifact with no expires_at is never considered expired — absence of a
    retention decision is not a licence to delete.
    """
    now = now or datetime.now(UTC)
    expires = _as_utc(artifact.expires_at)
    if expires is None:
        return False
    return expires <= now


async def list_cleanup_candidates(
    session: AsyncSession,
    now: datetime | None = None,
    scan_id: int | None = None,
) -> list[RetentionCandidate]:
    """
    Return artifacts whose retention window has elapsed.

    This is a report, not an action. Callers decide what to do with the list.
    """
    now = now or datetime.now(UTC)

    query = select(RawArtifact)
    if scan_id is not None:
        query = query.where(RawArtifact.scan_id == scan_id)

    rows = (await session.execute(query)).scalars().all()

    candidates: list[RetentionCandidate] = []
    for artifact in rows:
        if not is_expired(artifact, now):
            continue
        created = _as_utc(artifact.created_at)
        age_days = (now - created).total_seconds() / 86400 if created else 0.0
        candidates.append(
            RetentionCandidate(
                artifact_id=artifact.id,
                scan_id=artifact.scan_id,
                tool=artifact.tool,
                relative_path=artifact.file_path,
                size_bytes=artifact.size_bytes,
                created_at=created,
                expires_at=_as_utc(artifact.expires_at),
                age_days=round(age_days, 2),
                reasons=["retention window elapsed"],
            )
        )

    logger.info("retention_candidates_listed", count=len(candidates), scan_id=scan_id)
    return candidates


async def retention_summary(session: AsyncSession) -> dict:
    """Aggregate counts and sizes for operator visibility."""
    rows = (await session.execute(select(RawArtifact))).scalars().all()
    now = datetime.now(UTC)
    expired = [a for a in rows if is_expired(a, now)]
    return {
        "total_artifacts": len(rows),
        "total_bytes": sum(a.size_bytes or 0 for a in rows),
        "expired_artifacts": len(expired),
        "expired_bytes": sum(a.size_bytes or 0 for a in expired),
        "without_expiry": sum(1 for a in rows if a.expires_at is None),
    }
