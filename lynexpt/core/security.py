"""Small, dependency-free security helpers shared across LynexPT."""

from __future__ import annotations

import ipaddress
import re
from pathlib import Path
from typing import Any

from lynexpt.core.logging import get_logger

logger = get_logger(__name__)

DANGEROUS_CHARS = re.compile(r"[;&|`$<>\\]")
MAX_PATH_LENGTH = 4096

_DOMAIN_RE = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$")


def sanitize_command_arg(value: str) -> str:
    """Ensure a value does not contain shell metacharacters."""
    if DANGEROUS_CHARS.search(value):
        raise ValueError(f"Unsafe characters in argument: {value!r}")
    return value


def validate_path(path: str | Path, base_dir: Path) -> Path:
    """
    Resolve ``path`` relative to ``base_dir`` and confirm it stays inside it.

    Containment is checked on resolved path components, not string prefixes, so
    a sibling such as ``/data2`` is not mistaken for a child of ``/data``.
    Symlinks are followed during resolution: a link inside ``base_dir`` that
    points outside it is rejected. Absolute inputs are accepted only when they
    resolve inside ``base_dir``.
    """
    raw = str(path)
    if not raw or "\x00" in raw or len(raw) > MAX_PATH_LENGTH:
        raise ValueError(f"Invalid path: {path!r}")

    root = Path(base_dir).resolve()
    try:
        resolved = (root / path).resolve()
    except (OSError, RuntimeError) as exc:  # symlink loops, permission errors
        raise ValueError(f"Cannot resolve path {path!r}: {exc}") from exc

    if resolved != root and not resolved.is_relative_to(root):
        raise ValueError(f"Path traversal detected: {path!r}")
    return resolved


def is_valid_target(target: str) -> bool:
    """Basic validation: domain, IP, CIDR, or an http(s) URL whose host is one of those."""
    target = target.strip().lower().removeprefix("https://").removeprefix("http://").split("/")[0]
    try:
        ipaddress.ip_address(target)
        return True
    except ValueError:
        pass
    try:
        ipaddress.ip_network(target, strict=False)
        return True
    except ValueError:
        pass
    return bool(_DOMAIN_RE.match(target))


def is_valid_scope_entry(entry: str) -> bool:
    """
    Validate one comma-separated scope entry.

    Accepts a fully qualified domain (optionally prefixed with ``*.``), an IP
    address, or a CIDR range. Rejects bare top-level labels such as ``com`` and
    lone wildcards, which would otherwise match every host under a TLD.
    """
    value = entry.strip().lower()
    if not value:
        return False
    try:
        ipaddress.ip_network(value, strict=False)
        return True
    except ValueError:
        pass
    return bool(_DOMAIN_RE.match(value.removeprefix("*.")))


def redact_sensitive_headers(headers: dict[str, Any]) -> dict[str, Any]:
    sensitive = {"authorization", "cookie", "set-cookie", "x-api-key", "x-auth-token"}
    return {k: ("[REDACTED]" if k.lower() in sensitive else v) for k, v in headers.items()}
