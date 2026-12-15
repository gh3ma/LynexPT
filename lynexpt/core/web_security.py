"""
HTTP-layer protections for LynexPT's local-first deployment model.

LynexPT has no user accounts. It is meant to run on the operator's own machine,
bound to the loopback interface. These middlewares protect that model against
the two realistic ways a remote party could still reach the local API through
the operator's browser:

* DNS rebinding: a hostile page resolves its own domain to 127.0.0.1 and then
  makes same-origin requests. Blocked by the Host header allow-list.
* Cross-site request forgery: a hostile page submits a request to
  http://127.0.0.1:8000. Blocked by rejecting state-changing requests whose
  Origin (or Sec-Fetch-Site) shows they came from another site.

They are not a substitute for authentication. Do not expose LynexPT to an
untrusted network.
"""

from __future__ import annotations

from collections.abc import Iterable
from urllib.parse import urlsplit

from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.requests import Request
from starlette.responses import PlainTextResponse, Response
from starlette.types import ASGIApp

SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})

# Same-origin by default. Inline script/style are still needed by the current
# templates (HTMX hx-on handlers and small page scripts). HTMX is vendored
# under static/vendor/, so the UI loads no third-party scripts.
CONTENT_SECURITY_POLICY = (
    "default-src 'self'; "
    "script-src 'self' 'unsafe-inline' 'unsafe-eval'; "
    "style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data:; "
    "connect-src 'self'; "
    "font-src 'self'; "
    "object-src 'none'; "
    "base-uri 'self'; "
    "form-action 'self'; "
    "frame-ancestors 'none'"
)

# FastAPI's interactive API docs (/docs, /redoc) load Swagger UI / ReDoc from
# the jsDelivr CDN. Those pages contain no scan data and get a scoped policy.
DOCS_PATHS = frozenset({"/docs", "/redoc", "/docs/oauth2-redirect"})
DOCS_CONTENT_SECURITY_POLICY = (
    "default-src 'self'; "
    "script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
    "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net https://fonts.googleapis.com; "
    "font-src 'self' https://fonts.gstatic.com; "
    "img-src 'self' data: https://fastapi.tiangolo.com https://cdn.redoc.ly; "
    "worker-src 'self' blob:; "
    "connect-src 'self'; "
    "frame-ancestors 'none'"
)

SECURITY_HEADERS = {
    "Content-Security-Policy": CONTENT_SECURITY_POLICY,
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
}


def _host_without_port(host_header: str) -> str:
    host = host_header.strip().lower()
    if host.startswith("["):  # IPv6 literal: [::1]:8000
        end = host.find("]")
        return host[1:end] if end != -1 else host
    return host.rsplit(":", 1)[0] if host.count(":") == 1 else host


class LocalAccessMiddleware(BaseHTTPMiddleware):
    """Enforce the Host allow-list and same-origin rule for state-changing requests."""

    def __init__(self, app: ASGIApp, allowed_hosts: Iterable[str]) -> None:
        super().__init__(app)
        self.allowed_hosts = {h.strip().lower() for h in allowed_hosts if h.strip()}
        self.allow_any_host = "*" in self.allowed_hosts

    def _host_allowed(self, host: str) -> bool:
        return self.allow_any_host or host in self.allowed_hosts

    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        host = _host_without_port(request.headers.get("host", ""))
        if not self._host_allowed(host):
            return PlainTextResponse(
                "Invalid Host header. LynexPT only answers requests addressed to an "
                "allowed host (see ALLOWED_HOSTS).",
                status_code=400,
            )

        if request.method not in SAFE_METHODS:
            if request.headers.get("sec-fetch-site", "").lower() == "cross-site":
                return PlainTextResponse("Cross-site request blocked.", status_code=403)
            origin = request.headers.get("origin")
            if origin and origin != "null":
                origin_host = (urlsplit(origin).hostname or "").lower()
                if origin_host != host or not self._host_allowed(origin_host):
                    return PlainTextResponse("Cross-origin request blocked.", status_code=403)
            elif origin == "null":
                return PlainTextResponse("Cross-origin request blocked.", status_code=403)

        response = await call_next(request)
        for name, value in SECURITY_HEADERS.items():
            response.headers.setdefault(name, value)
        if request.url.path in DOCS_PATHS:
            response.headers["Content-Security-Policy"] = DOCS_CONTENT_SECURITY_POLICY
        return response
