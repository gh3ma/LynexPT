from lynexpt.artifacts.evidence_redaction import (
    redact_curl_command,
    redact_http_message,
    redact_url,
    truncate_excerpt,
)
from lynexpt.execution.redaction import format_command_for_log
from lynexpt.importers.base import BaseImporter
from lynexpt.importers.result import (
    EvidenceRecord,
    FindingRecord,
    ImportResult,
    RawArtifactRecord,
)
from lynexpt.models.finding import Confidence
from lynexpt.normalization.normalizer import normalize_severity
from lynexpt.scanners.base import ScannerResult


class NucleiImporter(BaseImporter):
    """
    Builds security Findings and their supporting Evidence from nuclei output.

    Every evidence body is redacted before it leaves this importer. Nuclei
    captures the full HTTP exchange, which for an authenticated scan carries the
    credentials used to reach the endpoint — those must never reach the database.
    """

    tool = "nuclei"

    def build_import_result(self, scanner_result: ScannerResult, target: str = "") -> ImportResult:
        result = ImportResult(tool="nuclei")

        if scanner_result.error:
            result.errors.append(f"Scanner error: {scanner_result.error}")
            return result

        for rec in scanner_result.raw_findings:
            template_id = rec.get("template_id", "")
            name = rec.get("name", template_id or "Unknown")
            host = rec.get("host", "")

            if not host:
                result.warnings.append(f"Skipped nuclei record with no host: {rec}")
                continue

            severity = normalize_severity(rec.get("severity", "info"))
            # A named matcher means nuclei matched a specific condition rather
            # than a broad heuristic. It raises confidence but is still a
            # scanner report, never independent validation.
            confidence = Confidence.HIGH if rec.get("matcher_name") else Confidence.MEDIUM

            raw_url = rec.get("url") or rec.get("matched_at", "")
            url = redact_url(raw_url) if raw_url else ""
            cve = rec.get("cve") or None
            cwe = rec.get("cwe") or None

            result.findings.append(
                FindingRecord(
                    title=name,
                    severity=severity.value,
                    confidence=confidence.value,
                    tool="nuclei",
                    host=host,
                    url=url or None,
                    tool_rule_id=template_id or None,
                    cve=cve,
                    cwe=cwe,
                    description=rec.get("description", ""),
                    matcher=rec.get("matcher_name"),
                    evidence=self._build_evidence(rec),
                    # Identity is left to the dedup layer, which applies nuclei's
                    # per-tool rule (template + matcher + normalized target).
                )
            )

        if scanner_result.stdout:
            result.raw_artifacts.append(
                RawArtifactRecord(
                    tool="nuclei",
                    artifact_format="jsonl",
                    content=scanner_result.stdout.encode(),
                    target=target,
                    # Redacted: a -H 'Authorization: ...' would otherwise be stored verbatim.
                    command=(
                        format_command_for_log(scanner_result.command)
                        if scanner_result.command
                        else None
                    ),
                    exit_code=scanner_result.exit_code,
                    execution_time=scanner_result.execution_time,
                )
            )

        result.metadata["raw_count"] = len(scanner_result.raw_findings)
        result.metadata["finding_count"] = len(result.findings)
        return result

    def _build_evidence(self, rec: dict) -> list[EvidenceRecord]:
        """
        Map nuclei's security-relevant fields into typed, redacted evidence.

        Only fields that support the finding are mapped. Template internals and
        scan bookkeeping are not evidence.
        """
        evidence: list[EvidenceRecord] = []

        def add(evidence_type: str, raw: str, title: str) -> None:
            if not raw:
                return
            if evidence_type == "curl_command":
                cleaned = redact_curl_command(raw)
            elif evidence_type in ("http_request", "http_response"):
                cleaned = redact_http_message(raw)
            else:
                cleaned = raw
            excerpt, was_truncated = truncate_excerpt(cleaned)
            evidence.append(
                EvidenceRecord(
                    evidence_type=evidence_type,
                    content=excerpt,
                    title=title,
                    source="nuclei",
                    redacted=True,
                    truncated=was_truncated,
                    original_size=len(raw),
                    validated=False,
                    artifact_ref="nuclei",
                )
            )

        add("http_request", rec.get("request", ""), "HTTP request")
        add("http_response", rec.get("response", ""), "HTTP response")
        add("curl_command", rec.get("curl_command", ""), "Reproduction command")

        matcher_name = rec.get("matcher_name", "")
        if matcher_name:
            evidence.append(
                EvidenceRecord(
                    evidence_type="matched_text",
                    content=f"Matcher: {matcher_name}",
                    title="Matcher",
                    source="nuclei",
                    redacted=True,
                    validated=False,
                )
            )

        # Extracted results are attacker-visible values the template pulled out
        # (a version string, a leaked path). They can contain secrets, so they
        # go through the same generic redaction as any other text evidence.
        extracted = rec.get("extracted_results") or []
        if extracted:
            from lynexpt.artifacts.evidence_redaction import redact_evidence_content

            joined = "\n".join(str(item) for item in extracted)
            cleaned = redact_evidence_content(joined, "extracted_value")
            excerpt, was_truncated = truncate_excerpt(cleaned)
            evidence.append(
                EvidenceRecord(
                    evidence_type="extracted_value",
                    content=excerpt,
                    title=f"Extracted values ({len(extracted)})",
                    source="nuclei",
                    redacted=True,
                    truncated=was_truncated,
                    original_size=len(joined),
                    validated=False,
                )
            )

        # Scan context that helps reproduce the finding.
        context_parts = []
        if rec.get("matched_at"):
            context_parts.append(f"matched_at: {redact_url(rec['matched_at'])}")
        if rec.get("ip"):
            context_parts.append(f"ip: {rec['ip']}")
        if rec.get("timestamp"):
            context_parts.append(f"timestamp: {rec['timestamp']}")
        if rec.get("template_path"):
            context_parts.append(f"template: {rec['template_path']}")
        if context_parts:
            evidence.append(
                EvidenceRecord(
                    evidence_type="metadata",
                    content="\n".join(context_parts),
                    title="Scan context",
                    source="nuclei",
                    redacted=True,
                    validated=False,
                )
            )

        return evidence
