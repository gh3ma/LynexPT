"""
Finding deduplication: canonical identity plus per-scan occurrences.

## Chosen design (Option B from the roadmap)

Every scan in which an issue is detected keeps **its own Finding row**. One row
per identity is designated canonical; later detections are occurrence rows
linked to it.

```
Scan #10 finds SQLi        → Finding A  original_finding_id=NULL  nb_occurrences=2
Scan #15 finds same SQLi   → Finding B  original_finding_id=A.id  nb_occurrences=1
```

Semantics:

| field                  | canonical row                        | occurrence row |
|------------------------|--------------------------------------|----------------|
| `original_finding_id`  | NULL                                 | canonical's id |
| `nb_occurrences`       | total detections across all scans    | 1              |
| `first_seen`           | earliest detection of this identity  | this detection |
| `last_seen`            | latest detection of this identity    | this detection |

### Why per-scan rows rather than only a canonical row

Collapsing everything into one canonical row would mean `WHERE scan_id = 15`
returns nothing for a scan that did detect the issue — silently breaking
per-scan reporting, the existing reports, and the scan detail page. Keeping one
row per scan preserves scan history and keeps every existing query working
unchanged.

### Within one scan

One row per identity. A duplicated JSONL line, a matcher emitted twice, or a
re-import of the same artifact into the same scan all resolve to the row that
already exists — and do **not** increment `nb_occurrences`, because that counts
distinct detections, not parse events.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from lynexpt.core.logging import get_logger
from lynexpt.core.timeutil import is_newer, is_older
from lynexpt.dedup.fingerprints import FINGERPRINT_ALGO, fingerprint_finding
from lynexpt.models.finding import Finding

logger = get_logger(__name__)


@dataclass
class FindingResolution:
    """What the dedupe layer decided about one incoming finding."""

    fingerprint: str
    existing: Finding | None = None  # row in THIS scan with this identity
    canonical: Finding | None = None  # canonical row for this identity
    is_new_identity: bool = False  # never seen in any scan before
    is_same_scan_duplicate: bool = False  # already present in this scan

    @property
    def should_create_row(self) -> bool:
        return self.existing is None


async def resolve_finding(
    record,
    scan_id: int,
    target_id: int,
    session: AsyncSession,
) -> FindingResolution:
    """
    Decide the identity of an incoming finding using indexed lookups only.

    Two queries at most, both on the indexed `fingerprint` column and scoped by
    `target_id`. No finding tables are loaded into Python.
    """
    fingerprint = fingerprint_finding(record)

    # Rows written before Phase E carry a NULL algo and a 16-char truncated
    # hash. They are excluded here rather than rewritten, so legacy data is
    # preserved untouched and can never merge with a modern identity.
    base = (
        Finding.fingerprint == fingerprint,
        Finding.fingerprint_algo == FINGERPRINT_ALGO,
        Finding.target_id == target_id,
    )

    existing = (
        await session.execute(select(Finding).where(*base, Finding.scan_id == scan_id).limit(1))
    ).scalar_one_or_none()

    if existing is not None:
        # Already recorded in this scan. Find the canonical row for reporting.
        canonical = existing
        if existing.original_finding_id is not None:
            canonical = await session.get(Finding, existing.original_finding_id) or existing
        return FindingResolution(
            fingerprint=fingerprint,
            existing=existing,
            canonical=canonical,
            is_same_scan_duplicate=True,
        )

    # Not in this scan. Is this identity known from an earlier scan? The
    # canonical row is the one with original_finding_id IS NULL.
    canonical = (
        await session.execute(
            select(Finding)
            .where(*base, Finding.original_finding_id.is_(None))
            .order_by(Finding.id)
            .limit(1)
        )
    ).scalar_one_or_none()

    return FindingResolution(
        fingerprint=fingerprint,
        existing=None,
        canonical=canonical,
        is_new_identity=canonical is None,
    )


def apply_occurrence(
    resolution: FindingResolution,
    new_row: Finding,
    now: datetime,
) -> None:
    """
    Link a newly created row to its canonical row and update occurrence state.

    Called after `new_row` has been added and flushed, so it has an id.
    """
    canonical = resolution.canonical
    if canonical is None:
        # First time this identity has been seen anywhere: this row is canonical.
        new_row.original_finding_id = None
        new_row.nb_occurrences = 1
        return

    new_row.original_finding_id = canonical.id
    new_row.nb_occurrences = 1

    canonical.nb_occurrences = (canonical.nb_occurrences or 1) + 1
    # first_seen only ever moves earlier; last_seen only ever moves later.
    # Comparisons go through timeutil because values read back from SQLite are
    # naive and would otherwise raise against an aware `now`.
    if is_older(new_row.first_seen, canonical.first_seen):
        canonical.first_seen = new_row.first_seen
    if is_newer(now, canonical.last_seen):
        canonical.last_seen = now


def touch_existing(existing: Finding, now: datetime) -> None:
    """
    Record that an identity already present in this scan was seen again.

    Updates `last_seen` but NOT `nb_occurrences`: re-parsing the same artifact
    is not a new detection, and inflating the count would misreport how often
    the issue was actually observed.
    """
    if is_newer(now, existing.last_seen):
        existing.last_seen = now
