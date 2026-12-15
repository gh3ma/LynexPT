from lynexpt.correlation.deduplicator import deduplicate_findings, group_by_fingerprint
from lynexpt.models.finding import Confidence, Severity
from lynexpt.normalization.normalizer import NormalizedFinding


def make_finding(title, host, url="", tool="nuclei", rule_id=""):
    return NormalizedFinding(
        title=title,
        severity=Severity.HIGH,
        confidence=Confidence.MEDIUM,
        tool=tool,
        host=host,
        url=url,
        tool_rule_id=rule_id,
    )


def test_deduplication_removes_duplicates():
    f1 = make_finding("XSS", "example.com", "/search", "nuclei", "xss-1")
    f2 = make_finding("XSS", "example.com", "/search", "zap", "xss-1")
    # Same fingerprint (same host, url, rule_id, title)
    assert f1.fingerprint == f2.fingerprint
    deduped = deduplicate_findings([f1, f2])
    assert len(deduped) == 1


def test_deduplication_keeps_uniques():
    f1 = make_finding("XSS", "example.com", "/search")
    f2 = make_finding("SQLi", "example.com", "/login")
    deduped = deduplicate_findings([f1, f2])
    assert len(deduped) == 2


def test_group_by_fingerprint():
    f1 = make_finding("XSS", "example.com", "/search", "nuclei", "xss-1")
    f2 = make_finding("XSS", "example.com", "/search", "zap", "xss-1")
    f3 = make_finding("SQLi", "example.com", "/login", "nuclei", "sqli-1")
    groups = group_by_fingerprint([f1, f2, f3])
    assert len(groups) == 2


def test_correlator():
    from lynexpt.correlation.correlator import Correlator

    f1 = make_finding("XSS", "example.com", "/search", "nuclei", "xss-1")
    f2 = make_finding("XSS", "example.com", "/search", "zap", "xss-1")
    f3 = make_finding("SQLi", "example.com", "/login")

    correlator = Correlator()
    results = correlator.correlate([f1, f2, f3])
    assert len(results) == 2
    # Find the XSS correlated finding
    xss = next(r for r in results if "XSS" in r.primary.title)
    assert len(xss.detected_by) == 2
    assert "nuclei" in xss.detected_by
    assert "zap" in xss.detected_by
    assert xss.confidence.value in ("confirmed", "high")
