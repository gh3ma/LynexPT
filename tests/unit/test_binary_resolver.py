"""Regression tests for the ProjectDiscovery httpx binary resolver."""

from unittest.mock import AsyncMock, patch

import pytest

from lynexpt.core import binary_resolver


@pytest.fixture(autouse=True)
def reset_cache():
    """Reset module-level cache so each test starts fresh."""
    binary_resolver._cached_path = None
    binary_resolver._cache_ready = False
    yield
    binary_resolver._cached_path = None
    binary_resolver._cache_ready = False


# ── _is_venv_path ────────────────────────────────────────────────────────────


def test_is_venv_path_detects_dotenv():
    assert binary_resolver._is_venv_path("/project/.venv/bin/httpx")


def test_is_venv_path_detects_venv():
    assert binary_resolver._is_venv_path("/home/user/venv/bin/httpx")


def test_is_venv_path_passes_homebrew():
    assert not binary_resolver._is_venv_path("/opt/homebrew/bin/httpx")


def test_is_venv_path_passes_usr_local():
    assert not binary_resolver._is_venv_path("/usr/local/bin/httpx")


def test_is_venv_path_passes_usr_bin():
    assert not binary_resolver._is_venv_path("/usr/bin/httpx")


# ── _is_pd_httpx ─────────────────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_is_pd_httpx_true_for_projectdiscovery_output():
    mock_proc = AsyncMock()
    mock_proc.communicate.return_value = (
        b"    projectdiscovery.io\n\n[INF] Current Version: v1.12.0\n",
        b"",
    )
    with patch("asyncio.create_subprocess_exec", return_value=mock_proc):
        assert await binary_resolver._is_pd_httpx("/opt/homebrew/bin/httpx") is True


@pytest.mark.asyncio
async def test_is_pd_httpx_false_for_python_httpx():
    mock_proc = AsyncMock()
    mock_proc.communicate.return_value = (
        b"",
        b"Usage: httpx [OPTIONS] URL\nError: No such option '-e'.\n",
    )
    with patch("asyncio.create_subprocess_exec", return_value=mock_proc):
        assert await binary_resolver._is_pd_httpx("/project/.venv/bin/httpx") is False


@pytest.mark.asyncio
async def test_is_pd_httpx_false_on_exception():
    with patch("asyncio.create_subprocess_exec", side_effect=FileNotFoundError):
        assert await binary_resolver._is_pd_httpx("/nonexistent/httpx") is False


# ── resolve_pd_httpx ─────────────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_resolve_skips_venv_and_returns_none(tmp_path):
    """When the only httpx on PATH is inside .venv, resolver returns None."""
    venv_httpx = str(tmp_path / ".venv" / "bin" / "httpx")

    with (
        patch("lynexpt.core.binary_resolver.shutil.which", return_value=venv_httpx),
        patch(
            "lynexpt.core.binary_resolver.os.get_exec_path",
            return_value=[str(tmp_path / ".venv" / "bin")],
        ),
    ):
        result = await binary_resolver.resolve_pd_httpx()
    assert result is None


@pytest.mark.asyncio
async def test_resolve_uses_configured_httpx_path():
    """Explicitly configured HTTPX_PATH is tried first."""
    configured = "/custom/bin/httpx"

    with (
        patch("lynexpt.core.binary_resolver.shutil.which", return_value=configured),
        patch("lynexpt.core.binary_resolver._is_pd_httpx", return_value=True),
        patch("lynexpt.core.binary_resolver.os.get_exec_path", return_value=[]),
    ):
        result = await binary_resolver.resolve_pd_httpx(configured)
    assert result == configured


@pytest.mark.asyncio
async def test_resolve_finds_homebrew_httpx():
    """macOS Homebrew path is in the candidate list and returned when verified."""
    homebrew = "/opt/homebrew/bin/httpx"

    def mock_which(binary):
        return homebrew if homebrew in binary else None

    with (
        patch("lynexpt.core.binary_resolver.shutil.which", side_effect=mock_which),
        patch("lynexpt.core.binary_resolver._is_pd_httpx", return_value=True),
        patch("lynexpt.core.binary_resolver.os.get_exec_path", return_value=[]),
    ):
        result = await binary_resolver.resolve_pd_httpx()
    assert result == homebrew


@pytest.mark.asyncio
async def test_resolve_returns_none_when_no_pd_httpx_found():
    """Returns None when all candidates fail the PD verification check."""
    with (
        patch("lynexpt.core.binary_resolver.shutil.which", return_value=None),
        patch("lynexpt.core.binary_resolver.os.get_exec_path", return_value=[]),
    ):
        result = await binary_resolver.resolve_pd_httpx()
    assert result is None


@pytest.mark.asyncio
async def test_resolve_rejects_python_httpx_on_path():
    """A PATH httpx that is NOT ProjectDiscovery is rejected."""
    linux_path = "/usr/local/bin/httpx"

    def mock_which(binary):
        return linux_path if binary == linux_path or binary == "httpx" else None

    with (
        patch("lynexpt.core.binary_resolver.shutil.which", side_effect=mock_which),
        patch("lynexpt.core.binary_resolver._is_pd_httpx", return_value=False),
        patch("lynexpt.core.binary_resolver.os.get_exec_path", return_value=["/usr/local/bin"]),
    ):
        result = await binary_resolver.resolve_pd_httpx()
    assert result is None


@pytest.mark.asyncio
async def test_resolve_result_is_cached():
    """Second call returns cached value without re-probing."""
    homebrew = "/opt/homebrew/bin/httpx"

    with (
        patch("lynexpt.core.binary_resolver.shutil.which", return_value=homebrew),
        patch("lynexpt.core.binary_resolver._is_pd_httpx", return_value=True),
        patch("lynexpt.core.binary_resolver.os.get_exec_path", return_value=[]),
    ):
        first = await binary_resolver.resolve_pd_httpx()

    # Now patch _is_pd_httpx to raise — if cache works, it's never called
    with patch(
        "lynexpt.core.binary_resolver._is_pd_httpx",
        side_effect=AssertionError("should not be called"),
    ):
        second = await binary_resolver.resolve_pd_httpx()

    assert first == homebrew
    assert second == homebrew
