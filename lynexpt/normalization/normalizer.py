import hashlib
from dataclasses import dataclass, field
from typing import Any

from lynexpt.models.finding import Confidence, Severity

SEVERITY_MAP = {
    "critical": Severity.CRITICAL,
    "high": Severity.HIGH,
    "medium": Severity.MEDIUM,
    "low": Severity.LOW,
    "info": Severity.INFO,
    "informational": Severity.INFO,
    "unknown": Severity.INFO,
}


@dataclass
class NormalizedFinding:
    title: str
    severity: Severity
    confidence: Confidence
    tool: str
    host: str
    url: str | None = None
    endpoint: str | None = None
    tool_rule_id: str | None = None
    cve: str | None = None
    cwe: str | None = None
    description: str | None = None
    evidence: list[dict[str, Any]] = field(default_factory=list)
    request: str | None = None
    response: str | None = None
    fingerprint: str = ""
    raw: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self):
        if not self.fingerprint:
            self.fingerprint = compute_fingerprint(
                host=self.host,
                url=self.url or "",
                tool_rule_id=self.tool_rule_id or "",
                cve=self.cve or "",
                title=self.title,
            )


def compute_fingerprint(
    host: str,
    url: str,
    tool_rule_id: str,
    cve: str,
    title: str,
    port: str = "",
) -> str:
    """
    LEGACY (superseded in Phase E by lynexpt/dedup/fingerprints.py).

    Retained because NormalizedFinding still calls it on the correlator path.
    Now returns the FULL SHA-256 hex rather than a 16-character truncation —
    64 bits was not a responsible collision margin for security findings.

    New code should use `fingerprint_finding()` from the dedup layer, which
    applies per-tool identity rules instead of this one generic formula.
    """
    components = "|".join(
        [
            host.lower().strip(),
            url.lower().strip(),
            tool_rule_id.lower().strip(),
            cve.lower().strip(),
            title.lower().strip(),
            port.strip(),
        ]
    )
    return hashlib.sha256(components.encode()).hexdigest()


def normalize_severity(raw: str) -> Severity:
    return SEVERITY_MAP.get(raw.lower().strip(), Severity.INFO)


def normalize_nuclei_finding(record: dict[str, Any]) -> NormalizedFinding:
    severity = normalize_severity(record.get("severity", "info"))
    # Confidence from nuclei: confirmed if matcher_name is set
    confidence = Confidence.HIGH if record.get("matcher_name") else Confidence.MEDIUM

    evidence = []
    if record.get("request"):
        evidence.append({"type": "http_request", "content": record["request"]})
    if record.get("response"):
        evidence.append({"type": "http_response", "content": record["response"]})

    return NormalizedFinding(
        title=record.get("name", record.get("template_id", "Unknown")),
        severity=severity,
        confidence=confidence,
        tool="nuclei",
        host=record.get("host", ""),
        url=record.get("url") or record.get("matched_at", ""),
        tool_rule_id=record.get("template_id", ""),
        cve=record.get("cve"),
        cwe=record.get("cwe"),
        description=record.get("description", ""),
        evidence=evidence,
        request=record.get("request"),
        response=record.get("response"),
        raw=record,
    )


def normalize_ffuf_finding(record: dict[str, Any]) -> NormalizedFinding:
    """
    DEPRECATED (Phase A): ffuf results are now persisted as Endpoint + Observation,
    not as Finding objects. Retained for historical reference only.
    """
    status = record.get("status_code", 0)
    severity = Severity.LOW if status in (200, 204) else Severity.INFO

    return NormalizedFinding(
        title=f"Discovered path: {record.get('input', record.get('url', ''))}",
        severity=severity,
        confidence=Confidence.CONFIRMED,
        tool="ffuf",
        host=_extract_host(record.get("url", "")),
        url=record.get("url", ""),
        endpoint=record.get("input", ""),
        description=f"HTTP {status} response for path {record.get('input', '')}",
        raw=record,
    )


def normalize_nmap_finding(record: dict[str, Any]) -> NormalizedFinding:
    """
    DEPRECATED (Phase A): Nmap results are now persisted as Service + Observation,
    not as Finding objects. Retained for historical reference only.
    """
    port = record.get("port", 0)
    service = record.get("service_name", "")
    product = record.get("product", "")
    version = record.get("version", "")

    title = f"Open port {port}/{record.get('protocol', 'tcp')}"
    if service:
        title += f" ({service}"
        if product:
            title += f" {product}"
        if version:
            title += f" {version}"
        title += ")"

    return NormalizedFinding(
        title=title,
        severity=Severity.INFO,
        confidence=Confidence.CONFIRMED,
        tool="nmap",
        host=record.get("ip") or record.get("hostname", ""),
        url=None,
        description=f"Service: {service} | Product: {product} {version}".strip(),
        evidence=[{"type": "service_banner", "content": f"{service} {product} {version}".strip()}],
        raw=record,
    )


def _extract_host(url: str) -> str:
    try:
        from urllib.parse import urlparse

        return urlparse(url).netloc or url
    except Exception:
        return url
