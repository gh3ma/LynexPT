"""
Centralised redaction for command lines before they reach logs, ScanLog rows,
stage detail views, or RawArtifact metadata.

Scanner configuration can legitimately carry credentials — an Authorization
header for an authenticated scan, a session cookie, an API key for a template.
None of that belongs in a log line.
"""

import re
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

REDACTED = "[REDACTED]"

# Header names whose values must never be logged.
SENSITIVE_HEADER_NAMES = {
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "x-auth-token",
    "x-access-token",
    "x-csrf-token",
    "api-key",
    "auth-token",
    "session",
}

# Flags whose *following* argument is a secret.
SENSITIVE_FLAGS = {
    "-h",
    "-header",
    "--header",
    "-headers",
    "--headers",
    "-H",
    "-password",
    "--password",
    "-pass",
    "--pass",
    "-token",
    "--token",
    "-auth",
    "--auth",
    "-api-key",
    "--api-key",
    "-apikey",
    "--apikey",
    "-secret",
    "--secret",
    "-cookie",
    "--cookie",
    "-bearer",
    "--bearer",
    "-pd-key",
    "--pd-key",
}

# Query-string parameter names that are secrets.
SENSITIVE_QUERY_KEYS = {
    "api_key",
    "apikey",
    "access_token",
    "token",
    "auth",
    "authorization",
    "password",
    "passwd",
    "pwd",
    "secret",
    "session",
    "sessionid",
    "sid",
    "key",
    "signature",
    "sig",
}

# `Name: value` where Name is sensitive — matched inside a single argv element.
_HEADER_PAIR = re.compile(
    r"^\s*(" + "|".join(re.escape(n) for n in sorted(SENSITIVE_HEADER_NAMES)) + r")\s*:\s*(.+)$",
    re.IGNORECASE,
)

# `key=value` where key is sensitive — e.g. inside a -H value or a raw arg.
_KV_PAIR = re.compile(
    r"^\s*(" + "|".join(re.escape(k) for k in sorted(SENSITIVE_QUERY_KEYS)) + r")\s*=\s*(.+)$",
    re.IGNORECASE,
)


def _redact_url_query(value: str) -> str:
    """Replace sensitive query-parameter values inside a URL, leaving the rest intact."""
    if "?" not in value:
        return value
    try:
        parts = urlsplit(value)
    except ValueError:
        return value
    if not parts.query:
        return value
    pairs = parse_qsl(parts.query, keep_blank_values=True)
    if not pairs:
        return value
    changed = False
    out = []
    for k, v in pairs:
        if k.lower() in SENSITIVE_QUERY_KEYS:
            out.append((k, REDACTED))
            changed = True
        else:
            out.append((k, v))
    if not changed:
        return value
    return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(out), parts.fragment))


def redact_arg(value: str) -> str:
    """Redact secrets inside a single argv element."""
    header_match = _HEADER_PAIR.match(value)
    if header_match:
        return f"{header_match.group(1)}: {REDACTED}"

    kv_match = _KV_PAIR.match(value)
    if kv_match:
        return f"{kv_match.group(1)}={REDACTED}"

    return _redact_url_query(value)


def redact_command(argv: list[str]) -> list[str]:
    """
    Return a copy of argv safe to log.

    Two rules apply:
    1. The argument following a sensitive flag is replaced wholesale.
    2. Every remaining argument is scanned for inline `Header: value`,
       `key=value`, and sensitive URL query parameters.
    """
    redacted: list[str] = []
    redact_next = False

    for i, arg in enumerate(argv):
        if redact_next:
            # A -H value may still carry a harmless header name; keep the name.
            header_match = _HEADER_PAIR.match(arg)
            if header_match:
                redacted.append(f"{header_match.group(1)}: {REDACTED}")
            elif (
                ":" in arg
                and i > 0
                and argv[i - 1].lower() in ("-h", "-header", "--header", "-headers", "--headers")
            ):
                name = arg.split(":", 1)[0]
                redacted.append(f"{name}: {REDACTED}")
            else:
                redacted.append(REDACTED)
            redact_next = False
            continue

        if arg.lower() in SENSITIVE_FLAGS:
            redacted.append(arg)
            redact_next = True
            continue

        redacted.append(redact_arg(arg))

    return redacted


def format_command_for_log(argv: list[str]) -> str:
    """Redact argv and join it into a single display string."""
    return " ".join(redact_command(argv))
