"""
Observation deduplication.

Observations are facts, so identity is semantic and per type. Two observations
are never merged merely because their titles match — unrelated facts can be
worded identically.

| type               | identity                                     |
|--------------------|----------------------------------------------|
| `open_port`        | asset + protocol + port                      |
| `technology`       | endpoint + technology name                   |
| `http_endpoint`    | endpoint + status code                       |
| `content_exposure` | endpoint + tool                              |
| anything else      | tool + type + asset/service/endpoint + title |

Identity is scoped per scan for the row itself, but resolution is scoped to the
scan so a repeated import into the same scan reuses the row and refreshes
`last_seen` rather than inserting a duplicate.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from lynexpt.core.timeutil import is_newer
from lynexpt.dedup.fingerprints import fingerprint_observation
from lynexpt.models.observation import Observation


@dataclass
class ObservationResolution:
    identity_hash: str
    existing: Observation | None = None
    is_new: bool = True

    @property
    def should_create_row(self) -> bool:
        return self.existing is None


async def resolve_observation(
    record,
    scan_id: int,
    session: AsyncSession,
    asset_id: int | None = None,
    service_id: int | None = None,
    endpoint_id: int | None = None,
) -> ObservationResolution:
    """
    Compute the semantic identity and look for an existing row in this scan.

    Indexed lookup on (scan_id, identity_hash).
    """
    identity = fingerprint_observation(
        observation_type=getattr(record, "observation_type", "") or "",
        tool=getattr(record, "tool", "") or "",
        asset_id=asset_id,
        service_id=service_id,
        endpoint_id=endpoint_id,
        identity_fields=getattr(record, "identity_fields", None) or {},
        title=getattr(record, "title", "") or "",
    )

    existing = (
        await session.execute(
            select(Observation)
            .where(Observation.scan_id == scan_id, Observation.identity_hash == identity)
            .order_by(Observation.id)
            .limit(1)
        )
    ).scalar_one_or_none()

    return ObservationResolution(
        identity_hash=identity,
        existing=existing,
        is_new=existing is None,
    )


def touch_observation(existing: Observation, now: datetime) -> None:
    """Record that a known observation was seen again."""
    if is_newer(now, existing.last_seen):
        existing.last_seen = now
