"""
Phase E — fingerprint and normalization rules.

Pure unit tests over the dedup layer's identity functions. No database, no
network.
"""

import pytest

from lynexpt.dedup.fingerprints import (
    FINGERPRINT_ALGO,
    fingerprint_endpoint,
    fingerprint_evidence,
    fingerprint_finding,
    fingerprint_generic_finding,
    fingerprint_nuclei,
    fingerprint_observation,
    fingerprint_service,
)
from lynexpt.dedup.normalizers import (
    normalize_hostname,
    normalize_path,
    normalize_port,
    normalize_url,
    url_identity_parts,
)
from lynexpt.importers.result import FindingRecord


def _nuclei_record(**over):
    base = dict(
        title="SQL Injection",
        severity="high",
        confidence="high",
        tool="nuclei",
        host="example.com",
        url="https://example.com/login",
        tool_rule_id="sqli-detect",
        matcher="error-based",
    )
    base.update(over)
    return FindingRecord(**base)


# ---------------------------------------------------------------------------
# Full SHA-256, never truncated
# ---------------------------------------------------------------------------
def test_all_fingerprints_are_full_sha256():
    hashes = [
        fingerprint_nuclei("t1", "m1", "example.com", "https://example.com/a"),
        fingerprint_generic_finding("tool", "r1", "example.com", "https://example.com/a", "T"),
        fingerprint_service(1, "tcp", 443),
        fingerprint_endpoint(1, "https://example.com/"),
        fingerprint_observation(
            "open_port", "nmap", asset_id=1, identity_fields={"protocol": "tcp", "port": "443"}
        ),
        fingerprint_evidence("http_request", "GET / HTTP/1.1"),
    ]
    for h in hashes:
        assert len(h) == 64, f"expected full SHA-256, got {len(h)} chars"
        assert all(c in "0123456789abcdef" for c in h)


def test_fingerprint_algo_marker():
    assert FINGERPRINT_ALGO == "sha256-v1"


def test_fingerprints_are_deterministic():
    a = fingerprint_nuclei("t1", "m1", "example.com", "https://example.com/a")
    b = fingerprint_nuclei("t1", "m1", "example.com", "https://example.com/a")
    assert a == b


def test_namespaces_are_disjoint():
    """A service identity must never collide with an observation identity."""
    svc = fingerprint_service(1, "tcp", 443)
    obs = fingerprint_observation(
        "open_port", "nmap", asset_id=1, identity_fields={"protocol": "tcp", "port": "443"}
    )
    assert svc != obs


# ---------------------------------------------------------------------------
# Nuclei identity rules
# ---------------------------------------------------------------------------
def test_same_template_matcher_target_same_fingerprint():
    assert fingerprint_finding(_nuclei_record()) == fingerprint_finding(_nuclei_record())


def test_different_matcher_different_fingerprint():
    """Matchers detect distinct conditions, so they are distinct findings."""
    a = fingerprint_finding(_nuclei_record(matcher="error-based"))
    b = fingerprint_finding(_nuclei_record(matcher="time-based"))
    assert a != b


def test_different_template_different_fingerprint():
    a = fingerprint_finding(_nuclei_record(tool_rule_id="sqli-detect"))
    b = fingerprint_finding(_nuclei_record(tool_rule_id="xss-detect"))
    assert a != b


def test_different_host_different_fingerprint():
    a = fingerprint_finding(_nuclei_record(host="a.example.com", url="https://a.example.com/login"))
    b = fingerprint_finding(_nuclei_record(host="b.example.com", url="https://b.example.com/login"))
    assert a != b


def test_different_path_different_fingerprint():
    a = fingerprint_finding(_nuclei_record(url="https://example.com/login"))
    b = fingerprint_finding(_nuclei_record(url="https://example.com/admin"))
    assert a != b


def test_title_change_does_not_change_fingerprint():
    """Template wording is revised between nuclei releases; identity must not move."""
    a = fingerprint_finding(_nuclei_record(title="SQL Injection"))
    b = fingerprint_finding(_nuclei_record(title="SQL Injection (Error Based) - Updated"))
    assert a == b


def test_severity_change_does_not_change_fingerprint():
    a = fingerprint_finding(_nuclei_record(severity="high"))
    b = fingerprint_finding(_nuclei_record(severity="critical"))
    assert a == b


def test_description_change_does_not_change_fingerprint():
    a = fingerprint_finding(_nuclei_record(description="original text"))
    b = fingerprint_finding(_nuclei_record(description="completely rewritten"))
    assert a == b


def test_same_cve_different_templates_not_merged():
    """
    Two templates detecting the same CVE are different manifestations and must
    stay separate. Identity must never collapse to the CVE alone.
    """
    a = fingerprint_finding(
        _nuclei_record(tool_rule_id="CVE-2021-44228-jndi", cve="CVE-2021-44228")
    )
    b = fingerprint_finding(
        _nuclei_record(tool_rule_id="CVE-2021-44228-header", cve="CVE-2021-44228")
    )
    assert a != b, "same CVE from different templates must not merge"


def test_cve_remapping_does_not_change_fingerprint():
    """CVE is metadata that gets re-published; it must not destabilise identity."""
    a = fingerprint_finding(_nuclei_record(cve=None))
    b = fingerprint_finding(_nuclei_record(cve="CVE-2024-0001"))
    assert a == b


def test_parameter_participates_in_identity():
    a = fingerprint_finding(_nuclei_record(parameter="id"))
    b = fingerprint_finding(_nuclei_record(parameter="name"))
    assert a != b


# ---------------------------------------------------------------------------
# URL normalization inside identity
# ---------------------------------------------------------------------------
def test_scheme_and_host_case_insensitive():
    a = fingerprint_finding(_nuclei_record(url="HTTPS://Example.COM/login"))
    b = fingerprint_finding(_nuclei_record(url="https://example.com/login"))
    assert a == b


def test_default_port_normalized():
    a = fingerprint_finding(_nuclei_record(url="https://example.com:443/login"))
    b = fingerprint_finding(_nuclei_record(url="https://example.com/login"))
    assert a == b


def test_nondefault_port_not_normalized():
    a = fingerprint_finding(_nuclei_record(url="https://example.com:8443/login"))
    b = fingerprint_finding(_nuclei_record(url="https://example.com/login"))
    assert a != b


def test_fragment_removed():
    a = fingerprint_finding(_nuclei_record(url="https://example.com/login#section"))
    b = fingerprint_finding(_nuclei_record(url="https://example.com/login"))
    assert a == b


def test_query_values_merge_but_names_distinguish():
    """Repeated probes of one parameter merge; different parameters do not."""
    p1 = fingerprint_finding(_nuclei_record(url="https://example.com/a?id=1"))
    p2 = fingerprint_finding(_nuclei_record(url="https://example.com/a?id=2"))
    other = fingerprint_finding(_nuclei_record(url="https://example.com/a?name=x"))
    assert p1 == p2, "same parameter with different payloads is one issue"
    assert p1 != other, "different parameters are different attack surface"


def test_query_param_order_does_not_matter():
    a = fingerprint_finding(_nuclei_record(url="https://example.com/a?x=1&y=2"))
    b = fingerprint_finding(_nuclei_record(url="https://example.com/a?y=2&x=1"))
    assert a == b


def test_trailing_slash_is_significant():
    """/admin and /admin/ can be different resources — merging could hide one."""
    a = fingerprint_finding(_nuclei_record(url="https://example.com/admin"))
    b = fingerprint_finding(_nuclei_record(url="https://example.com/admin/"))
    assert a != b


def test_path_case_is_significant():
    a = fingerprint_finding(_nuclei_record(url="https://example.com/Admin"))
    b = fingerprint_finding(_nuclei_record(url="https://example.com/admin"))
    assert a != b


# ---------------------------------------------------------------------------
# Normalizer primitives
# ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    "raw,expected",
    [
        ("Example.COM", "example.com"),
        ("example.com.", "example.com"),
        ("  EXAMPLE.com  ", "example.com"),
        ("", ""),
    ],
)
def test_normalize_hostname(raw, expected):
    assert normalize_hostname(raw) == expected


def test_normalize_hostname_ipv6_canonical():
    assert normalize_hostname("0:0:0:0:0:0:0:1") == "::1"
    assert normalize_hostname("[::1]") == "::1"


@pytest.mark.parametrize(
    "scheme,port,expected",
    [
        ("https", 443, ""),
        ("http", 80, ""),
        ("https", 8443, "8443"),
        ("http", 8080, "8080"),
        ("https", None, ""),
        ("https", "", ""),
    ],
)
def test_normalize_port(scheme, port, expected):
    assert normalize_port(scheme, port) == expected


def test_normalize_path_empty_becomes_root():
    assert normalize_path("") == "/"
    assert normalize_path("/admin") == "/admin"
    assert normalize_path("/admin/") == "/admin/"


def test_normalize_url_full():
    assert normalize_url("HTTPS://Example.COM:443/api#frag") == "https://example.com/api"


def test_normalize_url_preserves_query_verbatim():
    url = "https://example.com/a?b=2&a=1"
    assert normalize_url(url) == url


def test_normalize_url_removes_userinfo():
    """Credentials are not identity and must not be persisted."""
    out = normalize_url("https://user:secret@example.com/a")
    assert "secret" not in out
    assert "user" not in out
    assert out == "https://example.com/a"


def test_url_identity_parts():
    scheme, host, port, path, names = url_identity_parts("HTTPS://Example.COM:443/api?z=1&a=2#frag")
    assert (scheme, host, port, path) == ("https", "example.com", "", "/api")
    assert names == "a,z"


def test_url_identity_parts_empty():
    assert url_identity_parts("") == ("", "", "", "", "")


# ---------------------------------------------------------------------------
# Service / Endpoint / Observation / Evidence identity
# ---------------------------------------------------------------------------
def test_service_identity_is_asset_protocol_port():
    a = fingerprint_service(1, "tcp", 443)
    assert a == fingerprint_service(1, "TCP", 443)  # protocol case-insensitive
    assert a != fingerprint_service(2, "tcp", 443)  # different asset
    assert a != fingerprint_service(1, "udp", 443)  # different protocol
    assert a != fingerprint_service(1, "tcp", 80)  # different port


def test_endpoint_identity_normalizes_url():
    a = fingerprint_endpoint(1, "HTTPS://Example.COM:443/api#x")
    b = fingerprint_endpoint(1, "https://example.com/api")
    assert a == b
    assert a != fingerprint_endpoint(2, "https://example.com/api")


def test_endpoint_method_participates_when_set():
    assert fingerprint_endpoint(1, "https://e.com/a", "POST") != fingerprint_endpoint(
        1, "https://e.com/a", "GET"
    )
    assert fingerprint_endpoint(1, "https://e.com/a", "post") == fingerprint_endpoint(
        1, "https://e.com/a", "POST"
    )


def test_open_port_observation_identity():
    fields = {"protocol": "tcp", "port": "443"}
    a = fingerprint_observation("open_port", "nmap", asset_id=1, identity_fields=fields)
    assert a == fingerprint_observation("open_port", "nmap", asset_id=1, identity_fields=fields)
    assert a != fingerprint_observation(
        "open_port", "nmap", asset_id=1, identity_fields={"protocol": "tcp", "port": "80"}
    )


def test_open_port_identity_ignores_service_row_id():
    """Identity is tied to the port, so recreating the Service row is harmless."""
    fields = {"protocol": "tcp", "port": "443"}
    a = fingerprint_observation(
        "open_port", "nmap", asset_id=1, service_id=10, identity_fields=fields
    )
    b = fingerprint_observation(
        "open_port", "nmap", asset_id=1, service_id=99, identity_fields=fields
    )
    assert a == b


def test_technology_observation_identity():
    a = fingerprint_observation(
        "technology", "httpx", endpoint_id=5, identity_fields={"technology": "nginx"}
    )
    assert a == fingerprint_observation(
        "technology", "httpx", endpoint_id=5, identity_fields={"technology": "NGINX"}
    )
    assert a != fingerprint_observation(
        "technology", "httpx", endpoint_id=5, identity_fields={"technology": "apache"}
    )
    assert a != fingerprint_observation(
        "technology", "httpx", endpoint_id=6, identity_fields={"technology": "nginx"}
    )


def test_http_endpoint_observation_status_participates():
    a = fingerprint_observation(
        "http_endpoint", "httpx", endpoint_id=5, identity_fields={"status_code": "200"}
    )
    b = fingerprint_observation(
        "http_endpoint", "httpx", endpoint_id=5, identity_fields={"status_code": "403"}
    )
    assert a != b


def test_unrelated_observations_with_same_title_do_not_merge():
    """Identity is semantic, never title-based for typed observations."""
    a = fingerprint_observation(
        "open_port",
        "nmap",
        asset_id=1,
        identity_fields={"protocol": "tcp", "port": "443"},
        title="Port 443/tcp open",
    )
    b = fingerprint_observation(
        "technology",
        "httpx",
        endpoint_id=1,
        identity_fields={"technology": "nginx"},
        title="Port 443/tcp open",
    )
    assert a != b


def test_evidence_identity_normalizes_whitespace():
    a = fingerprint_evidence("http_request", "GET /  HTTP/1.1")
    b = fingerprint_evidence("http_request", "GET / HTTP/1.1")
    assert a == b


def test_evidence_identity_distinguishes_content():
    assert fingerprint_evidence("http_request", "GET /a") != fingerprint_evidence(
        "http_request", "GET /b"
    )


def test_evidence_identity_distinguishes_type():
    assert fingerprint_evidence("http_request", "same") != fingerprint_evidence(
        "http_response", "same"
    )
