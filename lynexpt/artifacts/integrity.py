"""
Artifact integrity — SHA-256 digests and verification.

An artifact that fails verification is never handed to a parser. A silently
mutated nmap XML or nuclei JSONL would otherwise produce findings that look
authoritative but are not reproducible from the recorded evidence.
"""

from __future__ import annotations

import hashlib
from pathlib import Path

from lynexpt.artifacts.models import IntegrityResult, IntegrityStatus
from lynexpt.artifacts.paths import UnsafeArtifactPathError, to_absolute

# Digest files in chunks so a large artifact never has to be fully resident.
_CHUNK = 1024 * 1024


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(_CHUNK):
            digest.update(chunk)
    return digest.hexdigest()


def verify_path(
    root: Path,
    relative_path: str | None,
    expected_sha256: str | None,
    expected_size: int | None = None,
) -> IntegrityResult:
    """
    Recompute the digest of a stored artifact and compare it to the recorded one.

    Returns a typed result rather than raising, so callers can branch on the
    specific failure (missing vs modified vs unsafe path).
    """
    if not relative_path:
        return IntegrityResult(
            status=IntegrityStatus.MISSING,
            detail="No path recorded for this artifact",
        )

    try:
        absolute = to_absolute(root, relative_path)
    except UnsafeArtifactPathError as exc:
        return IntegrityResult(
            status=IntegrityStatus.UNSAFE_PATH,
            relative_path=relative_path,
            expected_sha256=expected_sha256,
            detail=str(exc),
        )

    if not absolute.exists():
        return IntegrityResult(
            status=IntegrityStatus.MISSING,
            relative_path=relative_path,
            expected_sha256=expected_sha256,
            detail=f"File not found: {relative_path}",
        )

    if not absolute.is_file():
        return IntegrityResult(
            status=IntegrityStatus.UNREADABLE,
            relative_path=relative_path,
            expected_sha256=expected_sha256,
            detail=f"Not a regular file: {relative_path}",
        )

    try:
        actual = sha256_file(absolute)
        size = absolute.stat().st_size
    except OSError as exc:
        return IntegrityResult(
            status=IntegrityStatus.UNREADABLE,
            relative_path=relative_path,
            expected_sha256=expected_sha256,
            detail=f"Cannot read artifact: {exc}",
        )

    if not expected_sha256:
        return IntegrityResult(
            status=IntegrityStatus.NO_DIGEST,
            relative_path=relative_path,
            actual_sha256=actual,
            size_bytes=size,
            detail="No digest was recorded; integrity cannot be confirmed",
        )

    if actual != expected_sha256:
        return IntegrityResult(
            status=IntegrityStatus.MODIFIED,
            relative_path=relative_path,
            expected_sha256=expected_sha256,
            actual_sha256=actual,
            size_bytes=size,
            detail="Artifact content changed since it was recorded",
        )

    if expected_size is not None and expected_size != size:
        return IntegrityResult(
            status=IntegrityStatus.MODIFIED,
            relative_path=relative_path,
            expected_sha256=expected_sha256,
            actual_sha256=actual,
            size_bytes=size,
            detail=f"Size mismatch: recorded {expected_size}, found {size}",
        )

    return IntegrityResult(
        status=IntegrityStatus.OK,
        relative_path=relative_path,
        expected_sha256=expected_sha256,
        actual_sha256=actual,
        size_bytes=size,
    )


def verify_artifact(artifact, root: Path | None = None) -> IntegrityResult:
    """
    Verify a RawArtifact ORM row.

    `root` defaults to the configured artifact directory.
    """
    if root is None:
        from lynexpt.core.config import get_settings

        root = get_settings().artifacts_directory

    return verify_path(
        root=Path(root),
        relative_path=artifact.file_path,
        expected_sha256=artifact.sha256,
        expected_size=artifact.size_bytes,
    )
