"""
Safety boundary tests for lynexpt/agent/tools.py.

These are the tests that matter most in the whole agent feature: they prove
the model cannot escape scope or the non-destructive method allowlist no
matter what it asks for, and that a runaway loop hits a hard call budget
before it hits the network again.
"""

import asyncio
from functools import partial

import httpx
import pytest

from lynexpt.agent.tools import (
    ToolBudgetExceeded,
    ToolContext,
    ToolScopeViolation,
    _tool_dns_lookup,
    _tool_http_request,
    _tool_tcp_connect,
)
from lynexpt.core.scope import ScopeEngine


def _scope(domains=None, cidrs=None, excluded=None) -> ScopeEngine:
    return ScopeEngine(domains or [], cidrs or [], excluded or [])


# ── HTTP method allowlist ────────────────────────────────────────────────


@pytest.mark.parametrize("method", ["PUT", "DELETE", "PATCH", "TRACE", "CONNECT"])
async def test_http_request_rejects_non_probe_methods(method):
    ctx = ToolContext(scope_engine=_scope(["example.test"]))
    with pytest.raises(ValueError, match="not permitted"):
        await _tool_http_request(ctx, {"method": method, "url": "http://example.test/"})


async def test_http_request_rejects_non_http_scheme():
    ctx = ToolContext(scope_engine=_scope(["example.test"]))
    with pytest.raises(ValueError):
        await _tool_http_request(ctx, {"method": "GET", "url": "file:///etc/passwd"})


# ── Scope enforcement ────────────────────────────────────────────────────


async def test_http_request_rejects_out_of_scope_host():
    ctx = ToolContext(scope_engine=_scope(["allowed.test"]))
    with pytest.raises(ToolScopeViolation):
        await _tool_http_request(ctx, {"method": "GET", "url": "http://attacker.test/"})


async def test_tcp_connect_rejects_out_of_scope_host():
    ctx = ToolContext(scope_engine=_scope(["allowed.test"]))
    with pytest.raises(ToolScopeViolation):
        await _tool_tcp_connect(ctx, {"host": "internal-metadata.local", "port": 80})


async def test_dns_lookup_rejects_out_of_scope_host():
    ctx = ToolContext(scope_engine=_scope(["allowed.test"]))
    with pytest.raises(ToolScopeViolation):
        await _tool_dns_lookup(ctx, {"hostname": "attacker.test"})


async def test_http_request_allows_in_scope_host(monkeypatch):
    mock_transport = httpx.MockTransport(
        lambda request: httpx.Response(200, headers={"x-test": "1"}, text="ok")
    )
    monkeypatch.setattr(
        "lynexpt.agent.tools.httpx.AsyncClient",
        partial(httpx.AsyncClient, transport=mock_transport),
    )
    ctx = ToolContext(scope_engine=_scope(["allowed.test"]))
    output = await _tool_http_request(ctx, {"method": "GET", "url": "http://allowed.test/path"})
    assert "status: 200" in output
    assert "ok" in output


# ── Redaction ─────────────────────────────────────────────────────────────


async def test_http_request_redacts_sensitive_response_header(monkeypatch):
    mock_transport = httpx.MockTransport(
        lambda request: httpx.Response(
            200, headers={"Set-Cookie": "session=super-secret-value"}, text="body"
        )
    )
    monkeypatch.setattr(
        "lynexpt.agent.tools.httpx.AsyncClient",
        partial(httpx.AsyncClient, transport=mock_transport),
    )
    ctx = ToolContext(scope_engine=_scope(["allowed.test"]))
    output = await _tool_http_request(ctx, {"method": "GET", "url": "http://allowed.test/"})
    assert "super-secret-value" not in output


# ── tcp_connect against a real loopback socket (independent of any scanner) ─


async def test_tcp_connect_reports_open_port():
    async def _close_immediately(_reader, writer):
        # The handler must close its side; otherwise Server.wait_closed() can
        # block forever on Python versions that wait for open connections.
        writer.close()

    server = await asyncio.start_server(_close_immediately, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    try:
        ctx = ToolContext(scope_engine=_scope([], ["127.0.0.0/8"]))
        output = await _tool_tcp_connect(ctx, {"host": "127.0.0.1", "port": port})
        assert "open" in output
    finally:
        server.close()
        await server.wait_closed()


async def test_tcp_connect_reports_closed_port():
    # Bind then immediately close to get a port nothing is listening on.
    server = await asyncio.start_server(lambda r, w: None, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    server.close()
    await server.wait_closed()

    ctx = ToolContext(scope_engine=_scope([], ["127.0.0.0/8"]))
    output = await _tool_tcp_connect(ctx, {"host": "127.0.0.1", "port": port})
    assert "open" not in output.split("(")[0]  # "closed/refused: ..." not "open (..."


# ── Budget enforcement ───────────────────────────────────────────────────


async def test_budget_exhausted_before_touching_network():
    ctx = ToolContext(scope_engine=_scope(["allowed.test"]), max_calls=1)
    await ctx.call("dns_lookup", {"hostname": "allowed.test"})
    with pytest.raises(ToolBudgetExceeded):
        await ctx.call("dns_lookup", {"hostname": "allowed.test"})
    # The rejected call must not have been counted a second time or logged as success.
    assert ctx.calls_made == 1


async def test_every_call_is_logged_even_on_scope_violation():
    ctx = ToolContext(scope_engine=_scope(["allowed.test"]), max_calls=5)
    with pytest.raises(ToolScopeViolation):
        await ctx.call("dns_lookup", {"hostname": "attacker.test"})
    assert len(ctx.log) == 1
    assert ctx.log[0].is_error is True


async def test_unknown_tool_name_is_rejected():
    ctx = ToolContext(scope_engine=_scope(["allowed.test"]), max_calls=5)
    with pytest.raises(ValueError, match="Unknown tool"):
        await ctx.call("delete_everything", {})
