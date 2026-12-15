"""Typed structures for the artifact storage service."""

from __future__ import annotations

import enum
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path


class ArtifactKind(str, enum.Enum):
    """
    Storage format of a raw scanner artifact.

    Mirrors ArtifactFormat on the RawArtifact model; kept separate so the storage
    service does not depend on the ORM layer.
    """

    JSONL = "jsonl"
    XML = "xml"
    JSON = "json"
    TEXT = "text"


class IntegrityStatus(str, enum.Enum):
    OK = "ok"  # recomputed digest matches the stored digest
    MODIFIED = "modified"  # file exists but its digest changed
    MISSING = "missing"  # file is gone from disk
    NO_DIGEST = "no_digest"  # nothing recorded to compare against
    UNREADABLE = "unreadable"  # present but cannot be read
    UNSAFE_PATH = "unsafe_path"  # stored path escapes the artifact root


@dataclass
class StoredArtifact:
    """Result of writing one artifact to disk."""

    relative_path: str
    absolute_path: Path
    sha256: str
    size_bytes: int
    kind: ArtifactKind
    tool: str
    scan_id: int
    created_at: datetime
    truncated: bool = False
    original_size_bytes: int | None = None


@dataclass
class IntegrityResult:
    """Outcome of verifying a stored artifact against its recorded digest."""

    status: IntegrityStatus
    relative_path: str | None = None
    expected_sha256: str | None = None
    actual_sha256: str | None = None
    size_bytes: int | None = None
    detail: str = ""

    @property
    def ok(self) -> bool:
        return self.status is IntegrityStatus.OK

    def __bool__(self) -> bool:
        return self.ok


@dataclass
class RetentionCandidate:
    """An artifact whose retention window has elapsed. Listing only — never auto-deleted."""

    artifact_id: int
    scan_id: int
    tool: str
    relative_path: str | None
    size_bytes: int | None
    created_at: datetime | None
    expires_at: datetime | None
    age_days: float = 0.0
    reasons: list[str] = field(default_factory=list)
