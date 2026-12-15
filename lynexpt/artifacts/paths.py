"""
Safe artifact path construction.

Scanners and importers never invent artifact paths. Every path is built here,
from a scan id and a tool name, and is verified to resolve inside the configured
artifact root before any file operation touches it.
"""

from __future__ import annotations

import re
import uuid
from pathlib import Path

from lynexpt.artifacts.models import ArtifactKind

# Tool names are our own identifiers, but they are validated anyway so a future
# caller cannot smuggle a separator or traversal segment through.
_SAFE_SEGMENT = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$", re.IGNORECASE)

_EXTENSIONS = {
    ArtifactKind.JSONL: "jsonl",
    ArtifactKind.XML: "xml",
    ArtifactKind.JSON: "json",
    ArtifactKind.TEXT: "txt",
}


class UnsafeArtifactPathError(ValueError):
    """A requested path segment or resolved path escapes the artifact root."""


def validate_segment(segment: str, label: str = "segment") -> str:
    """Reject anything that is not a plain, single path component."""
    if not segment or not _SAFE_SEGMENT.match(segment):
        raise UnsafeArtifactPathError(
            f"Unsafe {label}: {segment!r} — must match [A-Za-z0-9][A-Za-z0-9_-]{{0,63}}"
        )
    return segment


def scan_dir(root: Path, scan_id: int) -> Path:
    """data/artifacts/scans/<scan_id>/"""
    if not isinstance(scan_id, int) or scan_id < 0:
        raise UnsafeArtifactPathError(f"Invalid scan_id: {scan_id!r}")
    return root / "scans" / str(scan_id)


def tool_dir(root: Path, scan_id: int, tool: str) -> Path:
    """data/artifacts/scans/<scan_id>/<tool>/"""
    validate_segment(tool, "tool name")
    return scan_dir(root, scan_id) / tool


def build_artifact_path(
    root: Path,
    scan_id: int,
    tool: str,
    kind: ArtifactKind,
    suffix: str | None = None,
) -> Path:
    """
    Return a unique, collision-free absolute path inside the artifact root.

    Filenames are composed entirely from validated internal values plus a random
    component — no scanner output, target string, or user input ever reaches the
    filesystem as a name.
    """
    directory = tool_dir(root, scan_id, tool)
    ext = _EXTENSIONS.get(kind, "txt")
    unique = uuid.uuid4().hex[:12]
    if suffix:
        validate_segment(suffix, "filename suffix")
        name = f"{tool}_{suffix}_{unique}.{ext}"
    else:
        name = f"{tool}_{unique}.{ext}"
    return directory / name


def ensure_within_root(root: Path, candidate: Path) -> Path:
    """
    Resolve `candidate` and confirm it stays inside `root`.

    Resolution follows symlinks, so a symlink planted inside the artifact tree
    that points outside it is rejected here rather than being read or written.
    Raises UnsafeArtifactPathError on any escape.
    """
    resolved_root = root.resolve()
    try:
        resolved = candidate.resolve()
    except (OSError, RuntimeError) as exc:
        raise UnsafeArtifactPathError(f"Cannot resolve path {candidate}: {exc}") from exc

    if resolved != resolved_root and resolved_root not in resolved.parents:
        raise UnsafeArtifactPathError(
            f"Path escapes artifact root: {candidate} resolves outside {resolved_root}"
        )
    return resolved


def to_relative(root: Path, absolute: Path) -> str:
    """Store paths relative to the artifact root so the tree stays relocatable."""
    return str(ensure_within_root(root, absolute).relative_to(root.resolve()))


def to_absolute(root: Path, relative: str) -> Path:
    """
    Resolve a stored relative path back to an absolute one, rejecting any value
    that is absolute or that traverses outside the root.
    """
    candidate = Path(relative)
    if candidate.is_absolute():
        raise UnsafeArtifactPathError(f"Stored path must be relative, got: {relative!r}")
    return ensure_within_root(root, root / candidate)
