"""
Identity hashing for each domain object type.

There is deliberately no single generic fingerprint formula. A Service, an
Endpoint, an Observation, and a Finding mean different things, so each gets its
own identity rule. Using one formula for all of them would either merge
unrelated facts or fail to merge genuine repeats.

All hashes are **full SHA-256 hex (64 characters)**. Truncation was removed in
Phase E: a 16-hex value is only 64 bits, which is not a responsible collision
margin for security findings that may be merged on the strength of it.
"""

from __future__ import annotations

import hashlib

from lynexpt.dedup.normalizers import (
    normalize_hostname,
    normalize_protocol,
    normalize_technology,
    normalize_text,
    normalize_url,
    url_identity_parts,
)

# Identifies the algorithm that produced a stored fingerprint. Rows written
# before Phase E carry NULL and are excluded from dedupe rather than rewritten.
FINGERPRINT_ALGO = "sha256-v1"

# Namespace prefixes keep the hash spaces of different object types disjoint, so
# a Service identity can never accidentally equal an Observation identity.
_NS_FINDING = "finding"
_NS_SERVICE = "service"
_NS_ENDPOINT = "endpoint"
_NS_OBSERVATION = "observation"
_NS_EVIDENCE = "evidence"


def _hash(namespace: str, *parts: str) -> str:
    """Hash a namespaced, delimiter-joined tuple. Returns full SHA-256 hex."""
    # "\x1f" (unit separator) cannot appear in any normalized component, so
    # ("a", "bc") and ("ab", "c") cannot collide.
    payload = "\x1f".join([namespace, *(p or "" for p in parts)])
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


# ---------------------------------------------------------------------------
# Findings
# ---------------------------------------------------------------------------


def fingerprint_nuclei(
    template_id: str,
    matcher_name: str = "",
    host: str = "",
    url: str = "",
    parameter: str = "",
) -> str:
    """
    Identity for a nuclei finding.

    Components: template_id + matcher_name + normalized target identity
    (scheme, host, port, path, query parameter names) + parameter.

    Deliberately excluded:

      - **title, severity, description** — these are template metadata that
        nuclei revises between releases. The same issue must keep the same
        identity when its wording changes.
      - **CVE** — `template_id` is already a stronger identifier, and two
        different templates detecting the same CVE are different manifestations
        that must stay separate. Including CVE would also make identity depend
        on nuclei's CVE mapping, which is re-published over time.

      A different `matcher_name` produces a different identity: matchers detect
      distinct conditions, so they are distinct findings.
    """
    scheme, url_host, port, path, query_names = url_identity_parts(url)
    # Prefer the host parsed from the URL; fall back to the reported host field.
    effective_host = url_host or normalize_hostname(host)
    return _hash(
        _NS_FINDING,
        "nuclei",
        (template_id or "").strip().lower(),
        (matcher_name or "").strip().lower(),
        scheme,
        effective_host,
        port,
        path,
        query_names,
        (parameter or "").strip().lower(),
    )


def fingerprint_generic_finding(
    tool: str,
    rule_id: str = "",
    host: str = "",
    url: str = "",
    title: str = "",
) -> str:
    """
    Fallback identity for a tool without a dedicated rule.

    `title` participates only here, because a tool with no stable rule id offers
    nothing better. Tools that matter get their own function.
    """
    scheme, url_host, port, path, query_names = url_identity_parts(url)
    effective_host = url_host or normalize_hostname(host)
    return _hash(
        _NS_FINDING,
        (tool or "").strip().lower(),
        (rule_id or "").strip().lower(),
        scheme,
        effective_host,
        port,
        path,
        query_names,
        "" if rule_id else normalize_text(title),
    )


def fingerprint_finding(record) -> str:
    """
    Stable entry point for finding identity, dispatching on tool.

    Accepts a FindingRecord (or any object exposing the same attributes).
    """
    tool = (getattr(record, "tool", "") or "").strip().lower()

    if tool == "nuclei":
        return fingerprint_nuclei(
            template_id=getattr(record, "tool_rule_id", "") or "",
            matcher_name=getattr(record, "matcher", "") or "",
            host=getattr(record, "host", "") or "",
            url=getattr(record, "url", "") or "",
            parameter=getattr(record, "parameter", "") or "",
        )

    return fingerprint_generic_finding(
        tool=tool,
        rule_id=getattr(record, "tool_rule_id", "") or "",
        host=getattr(record, "host", "") or "",
        url=getattr(record, "url", "") or "",
        title=getattr(record, "title", "") or "",
    )


# ---------------------------------------------------------------------------
# Services
# ---------------------------------------------------------------------------


def fingerprint_service(asset_id: int, protocol: str, port: int) -> str:
    """
    Identity: asset + protocol + port.

    Product, version, and banner are mutable metadata about one service, not
    part of its identity — a software upgrade must not create a second service
    on the same port.
    """
    return _hash(
        _NS_SERVICE,
        str(asset_id),
        normalize_protocol(protocol),
        str(int(port or 0)),
    )


# ---------------------------------------------------------------------------
# Endpoints
# ---------------------------------------------------------------------------


def fingerprint_endpoint(asset_id: int, url: str, method: str | None = None) -> str:
    """
    Identity: asset + normalized URL + method.

    Method participates only when set. Most discovery endpoints are recorded
    without one, and defaulting to GET would wrongly merge a recorded POST
    endpoint with an unspecified one.
    """
    return _hash(
        _NS_ENDPOINT,
        str(asset_id),
        normalize_url(url),
        (method or "").strip().upper(),
    )


# ---------------------------------------------------------------------------
# Observations
# ---------------------------------------------------------------------------


def fingerprint_observation(
    observation_type: str,
    tool: str,
    asset_id: int | None = None,
    service_id: int | None = None,
    endpoint_id: int | None = None,
    identity_fields: dict[str, str] | None = None,
    title: str = "",
) -> str:
    """
    Semantic identity for an observation, by type.

    | type              | identity                                  |
    |-------------------|-------------------------------------------|
    | open_port         | asset + protocol + port                   |
    | technology        | endpoint + technology name                |
    | http_endpoint     | endpoint + status code                    |
    | content_exposure  | endpoint + tool                           |
    | everything else   | tool + type + asset/service/endpoint + title |

    `identity_fields` carries semantic values supplied by the importer (the
    importer describes; this layer decides identity). Titles are used only as a
    last resort, because unrelated facts can share a title.
    """
    fields = identity_fields or {}
    obs_type = (observation_type or "").strip().lower()
    tool_norm = (tool or "").strip().lower()

    if obs_type == "open_port":
        # Tied to the port itself, not to the service row id, so the identity is
        # stable even if the Service row is recreated.
        return _hash(
            _NS_OBSERVATION,
            obs_type,
            str(asset_id or ""),
            normalize_protocol(fields.get("protocol", "")),
            str(fields.get("port", "")),
        )

    if obs_type == "technology":
        return _hash(
            _NS_OBSERVATION,
            obs_type,
            str(endpoint_id or ""),
            normalize_technology(fields.get("technology", "")),
        )

    if obs_type == "http_endpoint":
        # Status participates: a 200 becoming a 403 is a different observation,
        # and the title states the status, so merging them would misreport it.
        return _hash(
            _NS_OBSERVATION,
            obs_type,
            str(endpoint_id or ""),
            str(fields.get("status_code", "")),
        )

    if obs_type == "content_exposure":
        return _hash(
            _NS_OBSERVATION,
            obs_type,
            str(endpoint_id or ""),
            tool_norm,
        )

    return _hash(
        _NS_OBSERVATION,
        obs_type,
        tool_norm,
        str(asset_id or ""),
        str(service_id or ""),
        str(endpoint_id or ""),
        normalize_text(title),
    )


# ---------------------------------------------------------------------------
# Evidence
# ---------------------------------------------------------------------------


def fingerprint_evidence(
    evidence_type: str,
    content: str | None,
    artifact_id: int | None = None,
) -> str:
    """
    Identity: evidence type + normalized content + artifact reference.

    Content is compared after whitespace collapsing so trivially reformatted
    output is recognised as the same evidence. Genuinely different evidence for
    the same finding still produces a distinct hash and is therefore kept.
    """
    return _hash(
        _NS_EVIDENCE,
        (evidence_type or "").strip().lower(),
        normalize_text(content or ""),
        str(artifact_id or ""),
    )
