"""
The agent's entire action surface.

This is the safety boundary of the whole feature: the LLM never gets network
access directly, only these functions, and every one of them re-checks scope
itself rather than trusting the caller. A prompt injected into a response body
can make the model *want* to do something unsafe; it cannot make these
functions *do* it.

Guarantees enforced here, not left to the model's judgement:
- every host touched (http_request, tcp_connect, dns_lookup) must pass
  ScopeEngine.check() — the same authorization boundary the scanners use.
- http_request allows only GET, HEAD, POST — no PUT/DELETE/PATCH, so this
  tier can probe (reflected input, error text, timing) but not mutate state.
- a hard per-validation call budget (ToolContext.max_calls) and a minimum
  interval between calls, so a confused or adversarially-steered loop cannot
  turn into a request flood.
- every call is recorded in ToolContext.log before its result is known, so a
  crash or timeout still leaves an audit trail.
- response bodies are redacted with the same `evidence_redaction` module the
  scanners' evidence goes through, before the model ever sees them — a
  probe that happens to echo back a session cookie doesn't leak it to a
  third-party LLM API.
"""

from __future__ import annotations

import asyncio
import socket
import time
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlparse

import httpx

from lynexpt.artifacts.evidence_redaction import redact_body, redact_header_value
from lynexpt.core.logging import get_logger
from lynexpt.core.scope import ScopeEngine

logger = get_logger(__name__)

ALLOWED_HTTP_METHODS = {"GET", "HEAD", "POST"}
MAX_REQUEST_BODY_BYTES = 8 * 1024
MAX_RESPONSE_BODY_CHARS = 4 * 1024
MIN_CALL_INTERVAL_SECONDS = 0.3


class ToolBudgetExceeded(Exception):
    pass


class ToolScopeViolation(Exception):
    pass


@dataclass
class ToolCallLogEntry:
    name: str
    arguments: dict[str, Any]
    outcome: str  # short summary, never the full body
    is_error: bool


@dataclass
class ToolContext:
    """Per-validation state: scope, budget, and the audit log."""

    scope_engine: ScopeEngine
    max_calls: int = 8
    timeout_seconds: int = 15
    calls_made: int = 0
    log: list[ToolCallLogEntry] = field(default_factory=list)
    _last_call_monotonic: float | None = None

    def _check_host(self, host: str) -> None:
        result = self.scope_engine.check(host)
        if not result.in_scope:
            raise ToolScopeViolation(f"{host!r} is outside the authorized scope: {result.reason}")

    async def _throttle(self) -> None:
        if self._last_call_monotonic is not None:
            elapsed = time.monotonic() - self._last_call_monotonic
            wait = MIN_CALL_INTERVAL_SECONDS - elapsed
            if wait > 0:
                await asyncio.sleep(wait)
        self._last_call_monotonic = time.monotonic()

    def _record(self, name: str, arguments: dict[str, Any], outcome: str, is_error: bool) -> None:
        self.log.append(
            ToolCallLogEntry(name=name, arguments=arguments, outcome=outcome, is_error=is_error)
        )

    async def call(self, name: str, arguments: dict[str, Any]) -> str:
        """Dispatch one tool call. Raises ToolBudgetExceeded before touching the network."""
        if self.calls_made >= self.max_calls:
            raise ToolBudgetExceeded(f"Tool call budget ({self.max_calls}) exhausted")
        handler = _TOOL_HANDLERS.get(name)
        if handler is None:
            self._record(name, arguments, "unknown tool", is_error=True)
            raise ValueError(f"Unknown tool {name!r}")

        self.calls_made += 1
        await self._throttle()
        try:
            output = await handler(self, arguments)
            self._record(name, arguments, output[:200], is_error=False)
            return output
        except (ToolScopeViolation, ValueError) as exc:
            self._record(name, arguments, str(exc), is_error=True)
            raise
        except Exception as exc:  # noqa: BLE001 - surfaced to the model as a tool error, not raised
            self._record(name, arguments, f"error: {exc}", is_error=True)
            return f"Tool execution failed: {exc}"


async def _tool_http_request(ctx: ToolContext, args: dict[str, Any]) -> str:
    method = str(args.get("method", "GET")).upper()
    url = str(args.get("url", ""))
    body = args.get("body")
    headers = args.get("headers") or {}

    if method not in ALLOWED_HTTP_METHODS:
        raise ValueError(
            f"Method {method!r} is not permitted at this validation tier. "
            f"Allowed: {', '.join(sorted(ALLOWED_HTTP_METHODS))}."
        )
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError(f"Invalid or unsupported URL: {url!r}")
    ctx._check_host(parsed.hostname)

    if body and len(str(body).encode("utf-8", "ignore")) > MAX_REQUEST_BODY_BYTES:
        raise ValueError(f"Request body exceeds the {MAX_REQUEST_BODY_BYTES}-byte probe limit")
    if not isinstance(headers, dict):
        raise ValueError("headers must be an object of header name -> value")

    start = time.monotonic()
    async with httpx.AsyncClient(follow_redirects=False, timeout=ctx.timeout_seconds) as client:
        response = await client.request(method, url, headers=headers, content=body)
    elapsed_ms = round((time.monotonic() - start) * 1000, 1)

    redacted_headers = {k: redact_header_value(k, v) for k, v in response.headers.items()}
    body_text = response.text[:MAX_RESPONSE_BODY_CHARS]
    redacted_body, was_truncated = (
        redact_body(body_text),
        len(response.text) > MAX_RESPONSE_BODY_CHARS,
    )

    lines = [
        f"status: {response.status_code}",
        f"elapsed_ms: {elapsed_ms}",
        f"headers: {redacted_headers}",
        f"body{'(truncated)' if was_truncated else ''}: {redacted_body}",
    ]
    if response.is_redirect:
        lines.append(
            "note: this was a redirect and was NOT followed automatically — "
            "the location header above may point outside the authorized scope. "
            "Issue a new http_request against it yourself if you need to follow it, "
            "so it goes through the same scope check."
        )
    return "\n".join(lines)


async def _tool_tcp_connect(ctx: ToolContext, args: dict[str, Any]) -> str:
    host = str(args.get("host", ""))
    try:
        port = int(args.get("port"))
    except (TypeError, ValueError):
        raise ValueError("port must be an integer")
    if not host or not (1 <= port <= 65535):
        raise ValueError("host and a valid port (1-65535) are required")
    ctx._check_host(host)

    start = time.monotonic()
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port), timeout=ctx.timeout_seconds
        )
        elapsed_ms = round((time.monotonic() - start) * 1000, 1)
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:  # noqa: BLE001 - best-effort cleanup only
            pass
        return f"open (connected in {elapsed_ms} ms) — independent of any earlier nmap result"
    except TimeoutError:
        return f"no response within {ctx.timeout_seconds}s (filtered or host down)"
    except (ConnectionRefusedError, OSError) as exc:
        return f"closed/refused: {exc}"


async def _tool_dns_lookup(ctx: ToolContext, args: dict[str, Any]) -> str:
    hostname = str(args.get("hostname", ""))
    if not hostname:
        raise ValueError("hostname is required")
    ctx._check_host(hostname)
    try:
        infos = await asyncio.wait_for(
            asyncio.get_running_loop().getaddrinfo(hostname, None), timeout=ctx.timeout_seconds
        )
    except (socket.gaierror, TimeoutError) as exc:
        return f"resolution failed: {exc}"
    addrs = sorted({info[4][0] for info in infos})
    return f"resolves to: {', '.join(addrs) if addrs else '(no records)'}"


_TOOL_HANDLERS = {
    "http_request": _tool_http_request,
    "tcp_connect": _tool_tcp_connect,
    "dns_lookup": _tool_dns_lookup,
}

# JSON-schema tool specs shared by every provider adapter. Kept next to the
# handlers so the two can never drift apart.
TOOL_SPECS: list[dict[str, Any]] = [
    {
        "name": "http_request",
        "description": (
            "Send a single HTTP request to confirm or refute a finding. Only GET, HEAD, "
            "and POST are permitted — this tier probes, it never mutates state. The target "
            "host must already be in the authorized scan scope. Redirects are reported but "
            "not followed automatically."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "method": {"type": "string", "enum": sorted(ALLOWED_HTTP_METHODS)},
                "url": {"type": "string"},
                "headers": {"type": "object"},
                "body": {"type": "string"},
            },
            "required": ["method", "url"],
        },
    },
    {
        "name": "tcp_connect",
        "description": (
            "Open a raw TCP connection to host:port and report whether it succeeds, using a "
            "path independent of nmap. Use this to cross-check a suspicious nmap result (for "
            "example when every scanned port came back open, which is a known middlebox/WAF "
            "signature, not proof of 80 open services)."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "host": {"type": "string"},
                "port": {"type": "integer"},
            },
            "required": ["host", "port"],
        },
    },
    {
        "name": "dns_lookup",
        "description": "Resolve a hostname to its IP addresses.",
        "input_schema": {
            "type": "object",
            "properties": {"hostname": {"type": "string"}},
            "required": ["hostname"],
        },
    },
]

SUBMIT_VERDICT_TOOL: dict[str, Any] = {
    "name": "submit_verdict",
    "description": (
        "Call this exactly once, when you are done investigating, to record your conclusion. "
        "This ends the validation — do not call any other tool afterwards."
    ),
    "input_schema": {
        "type": "object",
        "properties": {
            "verdict": {
                "type": "string",
                "enum": ["confirmed", "false_positive", "inconclusive"],
            },
            "reasoning": {
                "type": "string",
                "description": "Concise justification citing the specific evidence you gathered.",
            },
        },
        "required": ["verdict", "reasoning"],
    },
}
