import shutil
import time
from dataclasses import dataclass

from lynexpt.core.config import get_settings
from lynexpt.core.logging import get_logger
from lynexpt.execution.manager import get_execution_manager
from lynexpt.execution.models import ToolExecutionRequest

logger = get_logger(__name__)
settings = get_settings()

NON_HTTPX_TOOLS = {
    "nmap": settings.nmap_path,
    "subfinder": settings.subfinder_path,
    "nuclei": settings.nuclei_path,
    "ffuf": settings.ffuf_path,
}


@dataclass
class ToolStatus:
    name: str
    installed: bool
    path: str | None
    version: str | None


async def _probe(binary: str, flag: str, tool_name: str) -> str:
    """Run `binary <flag>` through the execution manager and return its raw output."""
    request = ToolExecutionRequest(
        tool_name=tool_name,
        executable=binary,
        args=[flag],
        timeout=5,
    )
    result = await get_execution_manager().execute(request)
    if result.error_message:
        return ""
    return (result.stdout + result.stderr).strip()


async def _get_version(binary: str, tool_name: str) -> str | None:
    output = await _probe(binary, "--version", tool_name)
    return output.split("\n")[0] if output else None


async def _get_httpx_version(binary: str) -> str | None:
    """ProjectDiscovery httpx uses -version (single dash), not --version."""
    output = await _probe(binary, "-version", "httpx")
    if not output:
        return None
    for line in output.splitlines():
        stripped = line.strip()
        if "Current Version" in stripped or stripped.startswith("v"):
            return stripped
    return output.split("\n")[0]


# The dashboard renders tool status on every page load; probing five binaries
# each time spawns five subprocesses. Results are cached briefly instead.
TOOL_STATUS_TTL_SECONDS = 60.0
_cache: tuple[float, list[ToolStatus]] | None = None


async def check_all_tools(force: bool = False) -> list[ToolStatus]:
    """Return installed-tool status, cached for TOOL_STATUS_TTL_SECONDS unless ``force``."""
    global _cache
    now = time.monotonic()
    if not force and _cache is not None and now - _cache[0] < TOOL_STATUS_TTL_SECONDS:
        return list(_cache[1])
    results = await _check_all_tools_uncached()
    _cache = (now, results)
    return list(results)


async def _check_all_tools_uncached() -> list[ToolStatus]:
    from lynexpt.core.binary_resolver import resolve_pd_httpx

    results = []

    for name, binary in NON_HTTPX_TOOLS.items():
        path = shutil.which(binary)
        installed = path is not None
        version = await _get_version(binary, name) if installed else None
        results.append(ToolStatus(name=name, installed=installed, path=path, version=version))
        logger.info("tool_check", tool=name, installed=installed, version=version)

    # httpx: must be the ProjectDiscovery binary, not the Python CLI
    httpx_path = await resolve_pd_httpx(settings.httpx_path)
    if httpx_path:
        version = await _get_httpx_version(httpx_path)
        results.append(ToolStatus(name="httpx", installed=True, path=httpx_path, version=version))
        logger.info("tool_check", tool="httpx", installed=True, path=httpx_path, version=version)
    else:
        results.append(ToolStatus(name="httpx", installed=False, path=None, version=None))
        logger.warning(
            "tool_check_httpx_not_found", hint="Install ProjectDiscovery httpx or set HTTPX_PATH"
        )

    return results
