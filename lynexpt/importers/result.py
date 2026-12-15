"""
Typed import result structures for the importer layer.

Flow: Scanner → ScannerResult → Importer → ImportResult → ImportPersister → Database

ImportResult is the contract between importers and the persister. No unstructured
dicts cross this boundary.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class AssetRecord:
    """A discovered host/IP to create or reuse."""

    hostname: str
    asset_type: str  # "domain", "subdomain", "ip"
    source: str  # which tool discovered this
    ip_address: str | None = None


@dataclass
class ServiceRecord:
    """An open port/service discovered by nmap (not a vulnerability)."""

    hostname: str
    port: int
    protocol: str
    state: str
    service_name: str | None = None
    product: str | None = None
    version: str | None = None
    extra_info: str | None = None
    ip: str | None = None


@dataclass
class EndpointRecord:
    """An HTTP endpoint discovered by httpx or ffuf."""

    url: str
    hostname: str
    status_code: int | None = None
    title: str | None = None
    web_server: str | None = None
    content_length: int | None = None
    redirect_url: str | None = None
    path: str | None = None


@dataclass
class ObservationRecord:
    """
    A neutral factual observation (open port, technology, discovered path).

    References to parent objects (asset, service, endpoint) are resolved by the
    persister after those objects have IDs. Use `asset_hostname` to link to an
    AssetRecord by hostname, `service_index` / `endpoint_index` to link to the
    index in ImportResult.services / ImportResult.endpoints.
    """

    tool: str
    observation_type: str  # ObservationType string value
    title: str
    description: str | None = None
    confidence: str = "high"
    raw_reference: str | None = None
    asset_hostname: str | None = None
    service_index: int | None = None  # index into ImportResult.services
    endpoint_index: int | None = None  # index into ImportResult.endpoints
    # Semantic values the dedup layer uses to build this observation's identity
    # (e.g. {"port": "443", "protocol": "tcp"} or {"technology": "nginx"}).
    # Importers DESCRIBE results here; the dedup layer decides identity.
    identity_fields: dict[str, str] = field(default_factory=dict)


@dataclass
class FindingRecord:
    """
    A security finding (nuclei only). Stable fields for fingerprinting and
    future deduplication.
    """

    title: str
    severity: str  # Severity string value
    confidence: str  # Confidence string value
    tool: str
    host: str
    url: str | None = None
    tool_rule_id: str | None = None  # nuclei template_id
    cve: str | None = None
    cwe: str | None = None
    description: str | None = None
    matcher: str | None = None  # nuclei matcher_name
    # Vulnerable parameter, when the tool identifies one. Participates in identity.
    parameter: str | None = None
    evidence: list[Any] = field(
        default_factory=list
    )  # EvidenceRecord (dicts accepted for compatibility)
    fingerprint: str = ""

    def __post_init__(self) -> None:
        # Identity is decided by the dedup layer, never assembled in importers.
        if not self.fingerprint:
            from lynexpt.dedup.fingerprints import fingerprint_finding

            self.fingerprint = fingerprint_finding(self)


@dataclass
class EvidenceRecord:
    """
    One piece of proof supporting a FindingRecord.

    `content` is redacted and size-bounded by the importer before it reaches the
    persister. The complete output stays in the raw artifact — large bodies are
    never duplicated across database rows.

    `validated` distinguishes a scanner-reported capture (False) from
    independently verified proof (True). Importers always emit False: a tool
    reporting a match is not the same claim as a human confirming it.
    """

    evidence_type: str  # EvidenceType string value
    content: str | None = None
    title: str | None = None
    source: str | None = None
    redacted: bool = True
    truncated: bool = False
    original_size: int | None = None
    validated: bool = False
    # Locate this evidence inside the tool's raw artifact, when known.
    artifact_ref: str | None = None
    artifact_offset: int | None = None
    artifact_length: int | None = None


@dataclass
class RawArtifactRecord:
    """
    Metadata + optional content for a raw scanner output file.

    If `content` is provided the persister hands it to the artifact storage
    service, which owns path construction, atomic writing, and digesting. If
    `file_path` is already set the persister records it without re-writing.

    `command` must already be redacted by the importer — a scanner invoked with
    an Authorization header would otherwise persist that credential verbatim.
    """

    tool: str
    artifact_format: str  # ArtifactFormat string value
    content: bytes | None = None  # raw bytes to write to disk
    file_path: str | None = None  # relative to the artifact root
    sha256: str | None = None
    size_bytes: int | None = None
    target: str | None = None
    command: str | None = None
    exit_code: int | None = None
    execution_time: float | None = None
    retention_days: int | None = None


@dataclass
class ImportResult:
    """
    All domain objects produced by one importer call for one scanner execution.

    Observations reference assets/services/endpoints by index so the persister
    can resolve them once IDs are available.
    """

    tool: str
    assets: list[AssetRecord] = field(default_factory=list)
    services: list[ServiceRecord] = field(default_factory=list)
    endpoints: list[EndpointRecord] = field(default_factory=list)
    observations: list[ObservationRecord] = field(default_factory=list)
    findings: list[FindingRecord] = field(default_factory=list)
    raw_artifacts: list[RawArtifactRecord] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)


def finding_record_to_normalized(fr: FindingRecord):
    """Convert a FindingRecord to a NormalizedFinding for the existing correlator."""
    from lynexpt.models.finding import Confidence, Severity
    from lynexpt.normalization.normalizer import NormalizedFinding

    try:
        sev = Severity(fr.severity)
    except ValueError:
        sev = Severity.INFO
    try:
        conf = Confidence(fr.confidence)
    except ValueError:
        conf = Confidence.MEDIUM
    return NormalizedFinding(
        title=fr.title,
        severity=sev,
        confidence=conf,
        tool=fr.tool,
        host=fr.host,
        url=fr.url,
        tool_rule_id=fr.tool_rule_id,
        cve=fr.cve,
        cwe=fr.cwe,
        description=fr.description,
        evidence=fr.evidence,
        fingerprint=fr.fingerprint,
    )
