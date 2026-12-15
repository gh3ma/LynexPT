"""
Evidence deduplication.

Identity: **finding + evidence type + normalized content hash + artifact reference**.

Deduplicating findings must never cost us evidence. When a known finding is seen
again with different proof, the new evidence is attached to the existing finding;
only byte-equivalent evidence is skipped.

Content is compared after whitespace collapsing, so trivially reformatted output
is recognised as the same evidence while genuinely different proof is kept.
"""

from __future__ import annotations

from dataclasses import dataclass

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from lynexpt.dedup.fingerprints import fingerprint_evidence
from lynexpt.models.evidence import Evidence


@dataclass
class EvidenceResolution:
    content_hash: str
    existing: Evidence | None = None

    @property
    def should_create_row(self) -> bool:
        return self.existing is None


async def resolve_evidence(
    evidence_type: str,
    content: str | None,
    finding_id: int,
    session: AsyncSession,
    artifact_id: int | None = None,
) -> EvidenceResolution:
    """Indexed lookup on (finding_id, content_hash)."""
    content_hash = fingerprint_evidence(evidence_type, content, artifact_id)

    existing = (
        await session.execute(
            select(Evidence)
            .where(Evidence.finding_id == finding_id, Evidence.content_hash == content_hash)
            .order_by(Evidence.id)
            .limit(1)
        )
    ).scalar_one_or_none()

    return EvidenceResolution(content_hash=content_hash, existing=existing)
