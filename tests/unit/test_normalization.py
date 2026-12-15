from lynexpt.models.finding import Confidence, Severity
from lynexpt.normalization.normalizer import (
    compute_fingerprint,
    normalize_ffuf_finding,
    normalize_nmap_finding,
    normalize_nuclei_finding,
    normalize_severity,
)


def test_compute_fingerprint_deterministic():
    fp1 = compute_fingerprint("host.com", "https://host.com/path", "rule-1", "", "Title")
    fp2 = compute_fingerprint("host.com", "https://host.com/path", "rule-1", "", "Title")
    assert fp1 == fp2
    # Phase E: full SHA-256 hex. The previous 16-char truncation was only
    # 64 bits of collision margin, which is not enough to merge findings on.
    assert len(fp1) == 64


def test_compute_fingerprint_unique():
    fp1 = compute_fingerprint("host.com", "/path1", "rule-1", "", "Title")
    fp2 = compute_fingerprint("host.com", "/path2", "rule-1", "", "Title")
    assert fp1 != fp2


def test_normalize_severity():
    assert normalize_severity("critical") == Severity.CRITICAL
    assert normalize_severity("HIGH") == Severity.HIGH
    assert normalize_severity("info") == Severity.INFO
    assert normalize_severity("informational") == Severity.INFO
    assert normalize_severity("unknown_value") == Severity.INFO


def test_normalize_nuclei_finding():
    record = {
        "template_id": "cve-2021-44228",
        "name": "Log4j RCE",
        "severity": "critical",
        "host": "https://example.com",
        "url": "https://example.com/api",
        "cve": "CVE-2021-44228",
        "cwe": "CWE-502",
        "matcher_name": "log4j-fuzz-string",
        "request": "POST /api HTTP/1.1",
        "response": "HTTP/1.1 200 OK",
    }
    finding = normalize_nuclei_finding(record)
    assert finding.severity == Severity.CRITICAL
    assert finding.cve == "CVE-2021-44228"
    assert finding.confidence == Confidence.HIGH
    assert len(finding.evidence) == 2
    assert finding.fingerprint != ""


def test_normalize_ffuf_finding():
    record = {
        "url": "https://example.com/admin",
        "input": "admin",
        "status_code": 200,
        "length": 4523,
    }
    finding = normalize_ffuf_finding(record)
    assert finding.tool == "ffuf"
    assert finding.severity == Severity.LOW
    assert finding.confidence == Confidence.CONFIRMED
    assert "admin" in finding.title


def test_normalize_nmap_finding():
    record = {
        "ip": "93.184.216.34",
        "hostname": "example.com",
        "port": 443,
        "protocol": "tcp",
        "state": "open",
        "service_name": "https",
        "product": "nginx",
        "version": "1.18.0",
    }
    finding = normalize_nmap_finding(record)
    assert finding.tool == "nmap"
    assert "443" in finding.title
    assert finding.severity == Severity.INFO
    assert finding.confidence == Confidence.CONFIRMED
