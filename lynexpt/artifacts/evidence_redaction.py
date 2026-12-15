"""
Centralised redaction for HTTP evidence.

Phase C's `execution/redaction.py` sanitises *command lines*. This module
sanitises *evidence bodies* — the raw HTTP requests and responses nuclei
captures, which routinely carry the credentials used to reach an authenticated
endpoint.

Design intent: destroy secrets, preserve semantics. An analyst reading redacted
evidence must still be able to tell what was sent, to where, and what came back.
So the method, path, protocol, status line, non-sensitive headers, and body
structure all survive — only secret *values* are replaced.
"""

from __future__ import annotations

import json
import re
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

REDACTED = "[REDACTED]"

# Header names whose values are secrets.
SENSITIVE_HEADERS = {
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "x-apikey",
    "api-key",
    "apikey",
    "x-auth-token",
    "x-access-token",
    "x-csrf-token",
    "x-xsrf-token",
    "x-session-token",
    "auth-token",
    "authentication",
    "x-amz-security-token",
    "x-goog-api-key",
}

# JSON/form field names whose values are secrets.
SENSITIVE_FIELDS = {
    "password",
    "passwd",
    "pwd",
    "pass",
    "token",
    "access_token",
    "refresh_token",
    "id_token",
    "auth_token",
    "api_key",
    "apikey",
    "api-key",
    "secret",
    "client_secret",
    "private_key",
    "session",
    "sessionid",
    "session_id",
    "sid",
    "authorization",
    "auth",
    "credential",
    "credentials",
    "signature",
    "sig",
    "otp",
    "mfa_code",
    "totp",
}

# Query-string parameter names whose values are secrets.
SENSITIVE_QUERY_KEYS = SENSITIVE_FIELDS | {"key", "access_key", "auth_key"}

# `Header-Name: value` at the start of a line.
_HEADER_LINE = re.compile(r"^([A-Za-z0-9\-_]+)\s*:\s*(.*)$")

# Request line: METHOD /path HTTP/1.1
_REQUEST_LINE = re.compile(
    r"^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|TRACE|CONNECT)\s+(\S+)\s+(HTTP/[\d.]+)\s*$",
    re.IGNORECASE,
)

# Status line: HTTP/1.1 200 OK
_STATUS_LINE = re.compile(r"^HTTP/[\d.]+\s+\d{3}", re.IGNORECASE)

# Bearer / Basic credentials appearing loose in text.
_BEARER = re.compile(r"\b(Bearer|Basic|Digest|Token)\s+([A-Za-z0-9._\-+/=]{8,})", re.IGNORECASE)

# JWTs anywhere in a body.
_JWT = re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]*")


def redact_url(url: str) -> str:
    """Replace sensitive query-parameter values, keeping the rest of the URL intact."""
    if not url or "?" not in url:
        return url
    try:
        parts = urlsplit(url)
    except ValueError:
        return url
    if not parts.query:
        return url

    pairs = parse_qsl(parts.query, keep_blank_values=True)
    if not pairs:
        return url

    changed = False
    out = []
    for key, value in pairs:
        if key.lower() in SENSITIVE_QUERY_KEYS:
            out.append((key, REDACTED))
            changed = True
        else:
            out.append((key, value))
    if not changed:
        return url
    return urlunsplit(
        (parts.scheme, parts.netloc, parts.path, urlencode(out, safe="[]"), parts.fragment)
    )


def redact_header_value(name: str, value: str) -> str:
    """
    Redact a single header value.

    For `Authorization` the scheme is preserved — knowing a request used Bearer
    rather than Basic is analytically useful and is not itself a secret.
    """
    if name.lower() not in SENSITIVE_HEADERS:
        return value

    scheme_match = re.match(r"^\s*(Bearer|Basic|Digest|Token)\s+\S", value, re.IGNORECASE)
    if scheme_match:
        return f"{scheme_match.group(1)} {REDACTED}"
    return REDACTED


def redact_json_value(data, _depth: int = 0):
    """
    Walk a decoded JSON structure and redact sensitive field values at any depth.

    Nesting is bounded so a hostile or pathological document cannot drive
    unbounded recursion.
    """
    if _depth > 24:
        return data

    if isinstance(data, dict):
        out = {}
        for key, value in data.items():
            if isinstance(key, str) and key.lower() in SENSITIVE_FIELDS:
                out[key] = REDACTED
            else:
                out[key] = redact_json_value(value, _depth + 1)
        return out

    if isinstance(data, list):
        return [redact_json_value(item, _depth + 1) for item in data]

    if isinstance(data, str):
        return _JWT.sub(REDACTED, data)

    return data


def redact_body(body: str) -> str:
    """
    Redact a request/response body.

    JSON bodies are parsed and redacted structurally so nested fields are caught.
    Anything else falls back to form-encoded and pattern-based redaction.
    """
    if not body or not body.strip():
        return body

    stripped = body.strip()
    if stripped[0] in "{[":
        try:
            decoded = json.loads(stripped)
        except (json.JSONDecodeError, ValueError):
            pass
        else:
            return json.dumps(redact_json_value(decoded), separators=(", ", ": "))

    # Form-encoded: key=value pairs joined by &
    if "=" in body and "\n" not in body.strip():
        pairs = parse_qsl(body, keep_blank_values=True)
        if pairs:
            redacted_pairs = [
                (k, REDACTED if k.lower() in SENSITIVE_FIELDS else v) for k, v in pairs
            ]
            if any(k.lower() in SENSITIVE_FIELDS for k, _ in pairs):
                return urlencode(redacted_pairs, safe="[]")

    out = _BEARER.sub(lambda m: f"{m.group(1)} {REDACTED}", body)
    return _JWT.sub(REDACTED, out)


def redact_http_message(raw: str) -> str:
    """
    Redact a full HTTP request or response while preserving its shape.

    Preserved: method, path (minus secret query values), protocol, status line,
    non-sensitive headers, body structure.
    Redacted: sensitive header values, secret fields in the body, loose tokens.
    """
    if not raw:
        return raw

    # Headers end at the first blank line; everything after is the body.
    newline = "\r\n" if "\r\n" in raw else "\n"
    separator = newline * 2
    if separator in raw:
        head, body = raw.split(separator, 1)
    else:
        head, body = raw, ""

    out_lines: list[str] = []
    for index, line in enumerate(head.split(newline)):
        if index == 0:
            request_match = _REQUEST_LINE.match(line.strip())
            if request_match:
                method, path, protocol = request_match.groups()
                out_lines.append(f"{method} {redact_url(path)} {protocol}")
                continue
            if _STATUS_LINE.match(line.strip()):
                out_lines.append(line)
                continue

        header_match = _HEADER_LINE.match(line)
        if header_match:
            name, value = header_match.groups()
            out_lines.append(f"{name}: {redact_header_value(name, value)}")
        else:
            out_lines.append(line)

    redacted_head = newline.join(out_lines)
    if not body:
        return redacted_head
    return redacted_head + separator + redact_body(body)


def redact_curl_command(command: str) -> str:
    """Redact a nuclei `curl-command` string, preserving flags and the URL path."""
    if not command:
        return command

    # -H 'Header: value' / -H "Header: value"
    def _header_sub(match: re.Match) -> str:
        quote, name, value = match.group(1), match.group(2), match.group(3)
        return f"-H {quote}{name}: {redact_header_value(name, value)}{quote}"

    out = re.sub(
        r"-H\s+(['\"])([A-Za-z0-9\-_]+)\s*:\s*(.*?)\1",
        _header_sub,
        command,
    )

    # -d 'body' / --data 'body'
    def _data_sub(match: re.Match) -> str:
        flag, quote, body = match.group(1), match.group(2), match.group(3)
        return f"{flag} {quote}{redact_body(body)}{quote}"

    out = re.sub(r"(--data-raw|--data|-d)\s+(['\"])(.*?)\2", _data_sub, out)

    # Sensitive query parameters inside the quoted URL
    def _url_sub(match: re.Match) -> str:
        quote, url = match.group(1), match.group(2)
        return f"{quote}{redact_url(url)}{quote}"

    out = re.sub(r"(['\"])(https?://[^'\"]+)\1", _url_sub, out)

    out = _BEARER.sub(lambda m: f"{m.group(1)} {REDACTED}", out)
    return _JWT.sub(REDACTED, out)


def redact_evidence_content(content: str, evidence_type: str) -> str:
    """Dispatch to the right redactor for an evidence record's content."""
    if not content:
        return content

    if evidence_type in ("http_request", "http_response"):
        return redact_http_message(content)
    if evidence_type == "curl_command":
        return redact_curl_command(content)

    # Matched text, extracted values, banners: scrub loose tokens without
    # assuming any particular structure.
    out = _BEARER.sub(lambda m: f"{m.group(1)} {REDACTED}", content)
    return _JWT.sub(REDACTED, out)


def truncate_excerpt(content: str, max_length: int | None = None) -> tuple[str, bool]:
    """
    Truncate a display excerpt. Returns (text, was_truncated).

    This bounds only what is stored for display — the full artifact on disk is
    untouched and remains the authoritative record.
    """
    if max_length is None:
        from lynexpt.core.config import get_settings

        max_length = get_settings().max_evidence_excerpt_bytes

    if content is None or len(content) <= max_length:
        return content, False
    return content[:max_length] + f"\n... [truncated, {len(content)} bytes total]", True
