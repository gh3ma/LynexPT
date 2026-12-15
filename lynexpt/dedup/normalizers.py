"""
Deterministic normalization used before any identity hash is computed.

Normalization is deliberately **conservative**. A false merge silently hides a
real finding, which is worse than reporting the same issue twice — so anything
ambiguous is left alone rather than collapsed.

Every rule here is explicit and documented; nothing is normalized "just in case".
"""

from __future__ import annotations

import ipaddress
from urllib.parse import parse_qsl, urlsplit, urlunsplit

# Schemes whose default port carries no information and is therefore dropped.
_DEFAULT_PORTS = {"http": 80, "https": 443}


def normalize_hostname(host: str) -> str:
    """
    Lowercase, strip whitespace, drop a single trailing FQDN dot.

    `Example.COM`, `example.com`, and `example.com.` are the same host.
    IPv6 literals are compressed to their canonical form so `::1` and
    `0:0:0:0:0:0:0:1` do not produce different identities.
    """
    if not host:
        return ""
    out = host.strip().lower()
    if out.endswith(".") and not out.endswith(".."):
        out = out[:-1]

    # IPv6 may arrive bracketed (from a URL) or bare.
    bare = out[1:-1] if out.startswith("[") and out.endswith("]") else out
    try:
        addr = ipaddress.ip_address(bare)
    except ValueError:
        return out
    return str(addr)


def normalize_scheme(scheme: str) -> str:
    return (scheme or "").strip().lower()


def normalize_port(scheme: str, port: int | str | None) -> str:
    """
    Return the port as a string, or "" when it is the scheme's default.

    `https://example.com` and `https://example.com:443` are the same endpoint.
    """
    if port in (None, ""):
        return ""
    try:
        port_num = int(port)
    except (TypeError, ValueError):
        return ""
    if _DEFAULT_PORTS.get(normalize_scheme(scheme)) == port_num:
        return ""
    return str(port_num)


def normalize_path(path: str) -> str:
    """
    Normalize only the empty path to "/".

    A trailing slash is otherwise PRESERVED: `/admin` and `/admin/` can be
    genuinely different resources (a handler versus a directory listing), and
    collapsing them risks hiding one of them.

    Path case is preserved — most servers treat paths case-sensitively.
    """
    if not path:
        return "/"
    return path


def normalize_url(url: str) -> str:
    """
    Canonical URL form for endpoint identity.

    Applied:
      - scheme lowercased
      - hostname lowercased, trailing dot dropped, IPv6 canonicalised
      - default port removed (80/http, 443/https)
      - empty path becomes "/"
      - fragment removed (never sent to the server)
      - userinfo removed (credentials are not identity, and must not be stored)

    Deliberately NOT applied:
      - query string is preserved **verbatim**, including order and values.
        Parameters carry security meaning; reordering or dropping them could
        merge `?action=delete` with `?action=read`.
      - path case and trailing slashes are preserved.
    """
    if not url:
        return ""

    raw = url.strip()
    try:
        parts = urlsplit(raw)
    except ValueError:
        return raw.lower()

    if not parts.scheme and not parts.netloc:
        # A bare path or hostname — nothing structural to normalize.
        return raw

    scheme = normalize_scheme(parts.scheme)
    host = normalize_hostname(parts.hostname or "")
    if ":" in host:  # IPv6 needs re-bracketing inside a URL
        host = f"[{host}]"
    port = normalize_port(scheme, parts.port)
    netloc = f"{host}:{port}" if port else host

    return urlunsplit((scheme, netloc, normalize_path(parts.path), parts.query, ""))


def url_identity_parts(url: str) -> tuple[str, str, str, str, str]:
    """
    Split a URL into the components used for finding identity.

    Returns (scheme, host, port, path, query_param_names).

    `query_param_names` is the sorted, de-duplicated set of parameter *names*
    with values omitted. This is the one place normalization is not purely
    literal, and the reasoning is specific:

      - Including full query values would give `?id=1` and `?id=2` different
        identities, so a scanner probing one parameter with several payloads
        would report the same vulnerability many times.
      - Dropping the query entirely would merge `?action=delete` with
        `?action=read`, which are different attack surfaces.

    Keeping names and discarding values distinguishes different parameters
    while merging repeated probes of the same one. Names are sorted so the
    identity does not depend on parameter order.
    """
    if not url:
        return ("", "", "", "", "")

    try:
        parts = urlsplit(url.strip())
    except ValueError:
        return ("", "", "", url.strip(), "")

    if not parts.scheme and not parts.netloc:
        return ("", "", "", normalize_path(url.strip()), "")

    scheme = normalize_scheme(parts.scheme)
    host = normalize_hostname(parts.hostname or "")
    port = normalize_port(scheme, parts.port)
    path = normalize_path(parts.path)

    names = ""
    if parts.query:
        pairs = parse_qsl(parts.query, keep_blank_values=True)
        names = ",".join(sorted({name for name, _ in pairs}))

    return (scheme, host, port, path, names)


def normalize_protocol(protocol: str) -> str:
    return (protocol or "tcp").strip().lower()


def normalize_technology(name: str) -> str:
    """Technology names are compared case-insensitively; version noise is kept."""
    return (name or "").strip().lower()


def normalize_text(value: str) -> str:
    """
    Collapse whitespace and lowercase, for evidence-content comparison.

    Used only where the goal is "is this the same text", never for identity of a
    security issue — finding identity never depends on free text.
    """
    if not value:
        return ""
    return " ".join(value.split()).lower()
