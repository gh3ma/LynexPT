"""
Resolves the ProjectDiscovery httpx binary.

The Python httpx CLI is installed in the uv virtualenv and shadows the real
scanner on PATH. This module locates a verified PD httpx by checking that
`binary -version` output contains "projectdiscovery", and caches the result.
"""

import asyncio
import os
import shutil
from pathlib import Path

from lynexpt.core.logging import get_logger

logger = get_logger(__name__)

_PD_MARKER = "projectdiscovery"

# Module-level cache — populated on first call, reused for the process lifetime
_cached_path: str | None = None
_cache_ready: bool = False


def _is_venv_path(path: str) -> bool:
    """Return True if path lives inside a Python virtualenv directory."""
    for part in Path(path).parts:
        if part in (".venv", "venv"):
            return True
    return False


def _candidate_paths(configured: str | None) -> list[str]:
    """Return ordered list of absolute candidate paths to probe."""
    candidates: list[str] = []

    # 1. Explicitly configured non-default value (e.g. HTTPX_PATH=/my/bin/httpx)
    if configured and configured != "httpx":
        candidates.append(configured)

    # 2. Well-known system / Homebrew paths (macOS + Linux)
    candidates += [
        "/opt/homebrew/bin/httpx",  # macOS ARM64 Homebrew
        "/usr/local/bin/httpx",  # macOS Intel Homebrew / Linux
        "/usr/bin/httpx",  # Linux system package
    ]

    # 3. Go toolchain + common user bin directories
    home = Path.home()
    candidates += [
        str(home / "go/bin/httpx"),
        str(home / ".local/bin/httpx"),
        str(home / "bin/httpx"),
    ]

    # 4. All PATH directories — venv paths are filtered out during resolution
    for dir_ in os.get_exec_path():
        p = str(Path(dir_) / "httpx")
        if p not in candidates:
            candidates.append(p)

    return candidates


async def _is_pd_httpx(binary: str) -> bool:
    """Return True iff `binary -version` output contains 'projectdiscovery'."""
    try:
        proc = await asyncio.create_subprocess_exec(
            binary,
            "-version",
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=5)
        output = (stdout + stderr).decode("utf-8", errors="replace").lower()
        return _PD_MARKER in output
    except Exception:
        return False


async def resolve_pd_httpx(configured: str | None = None) -> str | None:
    """
    Return the absolute path of a verified ProjectDiscovery httpx binary.

    Resolution order:
    1. configured (from HTTPX_PATH / settings) if it differs from the default "httpx"
    2. /opt/homebrew/bin/httpx, /usr/local/bin/httpx, /usr/bin/httpx
    3. ~/go/bin/httpx, ~/.local/bin/httpx, ~/bin/httpx
    4. All PATH directories, skipping virtualenv entries

    Each candidate is validated: must be executable and `binary -version`
    must contain "projectdiscovery". Returns None if nothing qualifies.
    """
    global _cached_path, _cache_ready
    if _cache_ready:
        return _cached_path

    seen: set[str] = set()
    for candidate in _candidate_paths(configured):
        resolved = shutil.which(candidate)
        if not resolved or resolved in seen:
            continue
        seen.add(resolved)

        if _is_venv_path(resolved):
            logger.debug("httpx_resolver_skip_venv", path=resolved)
            continue

        if await _is_pd_httpx(resolved):
            logger.info("httpx_resolved", path=resolved)
            _cached_path = resolved
            _cache_ready = True
            return resolved

        logger.debug("httpx_resolver_not_pd", path=resolved)

    logger.warning("httpx_resolver_not_found")
    _cache_ready = True
    return None


def get_cached_pd_httpx() -> str | None:
    """Return the cached resolved path (None until resolve_pd_httpx() has run)."""
    return _cached_path
