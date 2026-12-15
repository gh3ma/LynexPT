"""
Artifact storage service.

The single place that writes, reads, verifies, and deletes raw scanner output.
Importers and the persister go through this service rather than calling open()
or inventing paths themselves.
"""

from __future__ import annotations

import os
import tempfile
from datetime import UTC, datetime, timedelta
from pathlib import Path

from lynexpt.artifacts.integrity import sha256_bytes, verify_path
from lynexpt.artifacts.models import (
    ArtifactKind,
    IntegrityResult,
    StoredArtifact,
)
from lynexpt.artifacts.paths import (
    UnsafeArtifactPathError,
    build_artifact_path,
    to_absolute,
    to_relative,
)
from lynexpt.core.logging import get_logger

logger = get_logger(__name__)


class ArtifactTooLargeError(Exception):
    """Content exceeded the configured hard storage ceiling."""


class ArtifactStorage:
    """
    Stores raw scanner artifacts under a configured root.

    Layout:
        <root>/scans/<scan_id>/<tool>/<tool>_<uuid>.<ext>

    Size policy:
      - Content at or below `max_artifact_bytes` is written verbatim.
      - Content above it is stored truncated, and the record notes both the
        truncation and the original size. The original is never silently
        corrupted — a truncated artifact is explicitly flagged, and integrity
        verification then applies to what was actually written.
      - Content above `hard_limit_bytes` is refused outright.
    """

    def __init__(
        self,
        root: Path | None = None,
        max_artifact_bytes: int | None = None,
        hard_limit_bytes: int | None = None,
    ) -> None:
        from lynexpt.core.config import get_settings

        settings = get_settings()
        self.root = Path(root) if root is not None else Path(settings.artifacts_directory)
        self.max_artifact_bytes = (
            max_artifact_bytes if max_artifact_bytes is not None else settings.max_artifact_bytes
        )
        self.hard_limit_bytes = (
            hard_limit_bytes if hard_limit_bytes is not None else settings.artifact_hard_limit_bytes
        )

    # ------------------------------------------------------------------ write

    def store_artifact(
        self,
        content: bytes,
        scan_id: int,
        tool: str,
        kind: ArtifactKind,
        suffix: str | None = None,
        retention_days: int | None = None,
    ) -> StoredArtifact:
        """
        Write `content` to a unique path under the artifact root.

        The write is atomic: content goes to a temp file in the destination
        directory and is then os.replace()'d into place, so a crash mid-write
        never leaves a partial artifact at the final path.
        """
        if not isinstance(content, bytes):
            raise TypeError(f"Artifact content must be bytes, got {type(content).__name__}")

        original_size = len(content)
        if original_size > self.hard_limit_bytes:
            raise ArtifactTooLargeError(
                f"{tool} artifact is {original_size} bytes, over the hard limit of "
                f"{self.hard_limit_bytes} bytes"
            )

        truncated = False
        if original_size > self.max_artifact_bytes:
            content = content[: self.max_artifact_bytes]
            truncated = True
            logger.warning(
                "artifact_truncated",
                tool=tool,
                scan_id=scan_id,
                original_size=original_size,
                stored_size=len(content),
            )

        destination = build_artifact_path(self.root, scan_id, tool, kind, suffix)
        destination.parent.mkdir(parents=True, exist_ok=True)

        # Temp file in the same directory guarantees os.replace() stays on one
        # filesystem and is therefore atomic.
        fd, temp_name = tempfile.mkstemp(
            dir=str(destination.parent), prefix=".tmp_", suffix=".part"
        )
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(content)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temp_name, destination)
        except BaseException:
            Path(temp_name).unlink(missing_ok=True)
            raise

        digest = sha256_bytes(content)
        now = datetime.now(UTC)

        logger.info(
            "artifact_stored",
            tool=tool,
            scan_id=scan_id,
            kind=kind.value,
            size=len(content),
            sha256=digest[:16],
            truncated=truncated,
        )

        return StoredArtifact(
            relative_path=to_relative(self.root, destination),
            absolute_path=destination,
            sha256=digest,
            size_bytes=len(content),
            kind=kind,
            tool=tool,
            scan_id=scan_id,
            created_at=now,
            truncated=truncated,
            original_size_bytes=original_size if truncated else None,
        )

    # ------------------------------------------------------------------ read

    def read_artifact(
        self,
        relative_path: str,
        expected_sha256: str | None = None,
        verify: bool = True,
    ) -> bytes:
        """
        Read a stored artifact.

        When `verify` is set and a digest is supplied, integrity is checked
        first and a mismatch raises rather than returning suspect content.
        """
        if verify and expected_sha256:
            result = verify_path(self.root, relative_path, expected_sha256)
            if not result.ok:
                raise ArtifactIntegrityError(result)

        absolute = to_absolute(self.root, relative_path)
        if not absolute.is_file():
            raise FileNotFoundError(f"Artifact not found: {relative_path}")
        return absolute.read_bytes()

    def read_artifact_text(
        self,
        relative_path: str,
        expected_sha256: str | None = None,
        verify: bool = True,
    ) -> str:
        """
        Read an artifact as text.

        Scanner output is not guaranteed to be valid UTF-8 — a banner can carry
        arbitrary bytes — so decoding replaces invalid sequences instead of
        raising and losing the whole artifact.
        """
        raw = self.read_artifact(relative_path, expected_sha256, verify)
        return raw.decode("utf-8", errors="replace")

    # ------------------------------------------------------------------ verify

    def verify_artifact(
        self,
        relative_path: str | None,
        expected_sha256: str | None,
        expected_size: int | None = None,
    ) -> IntegrityResult:
        return verify_path(self.root, relative_path, expected_sha256, expected_size)

    def verify_record(self, artifact) -> IntegrityResult:
        """Verify a RawArtifact ORM row against what is on disk."""
        return self.verify_artifact(artifact.file_path, artifact.sha256, artifact.size_bytes)

    # ------------------------------------------------------------------ delete

    def delete_artifact(self, relative_path: str) -> bool:
        """
        Delete one artifact file. Returns True if a file was removed.

        The path is resolved and root-checked first, so a malformed or hostile
        stored path cannot cause a deletion outside the artifact tree.
        """
        try:
            absolute = to_absolute(self.root, relative_path)
        except UnsafeArtifactPathError:
            logger.error("artifact_delete_refused_unsafe_path", path=relative_path)
            return False

        if not absolute.is_file():
            return False

        absolute.unlink()
        logger.info("artifact_deleted", path=relative_path)
        return True

    def exists(self, relative_path: str) -> bool:
        try:
            return to_absolute(self.root, relative_path).is_file()
        except UnsafeArtifactPathError:
            return False

    # ------------------------------------------------------------------ helpers

    def compute_expiry(self, created_at: datetime, retention_days: int | None = None) -> datetime:
        if retention_days is None:
            from lynexpt.core.config import get_settings

            retention_days = get_settings().artifact_retention_days
        return created_at + timedelta(days=retention_days)


class ArtifactIntegrityError(Exception):
    """An artifact failed verification and must not be parsed."""

    def __init__(self, result: IntegrityResult):
        super().__init__(
            f"Artifact integrity check failed ({result.status.value}): {result.detail}"
        )
        self.result = result


_storage: ArtifactStorage | None = None


def get_artifact_storage() -> ArtifactStorage:
    """Process-wide storage instance bound to the configured artifact root."""
    global _storage
    if _storage is None:
        _storage = ArtifactStorage()
    return _storage


def reset_artifact_storage() -> None:
    """Drop the cached instance. Used by tests that point at a temp root."""
    global _storage
    _storage = None
