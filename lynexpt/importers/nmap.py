from lynexpt.execution.redaction import format_command_for_log
from lynexpt.importers.base import BaseImporter
from lynexpt.importers.result import (
    AssetRecord,
    ImportResult,
    ObservationRecord,
    RawArtifactRecord,
    ServiceRecord,
)
from lynexpt.scanners.base import ScannerResult
from lynexpt.scanners.nmap.parser import parse_nmap_scan_metadata
from lynexpt.scanners.nmap.quality import evaluate_nmap_quality

# The only port state that constitutes an open port. Nmap also reports
# "closed", "filtered", "unfiltered", and the ambiguous "open|filtered"
# (routine for UDP and for non-responding TCP ports). None of those are
# evidence that a port is open, and neither is a missing state.
OPEN_STATE = "open"


class NmapImporter(BaseImporter):
    tool = "nmap"

    def build_import_result(self, scanner_result: ScannerResult, target: str = "") -> ImportResult:
        result = ImportResult(tool="nmap")

        if scanner_result.error:
            result.errors.append(f"Scanner error: {scanner_result.error}")
            return result

        # Redacted before it reaches observations, artifacts, or logs.
        cmd_str = format_command_for_log(scanner_result.command) if scanner_result.command else ""

        # Assess result trustworthiness before mapping anything. A suspicious
        # result is still imported in full — it is annotated, never suppressed.
        quality = evaluate_nmap_quality(
            scanner_result.raw_findings,
            parse_nmap_scan_metadata(scanner_result.stdout or ""),
        )
        # Open ports normally carry high confidence. When the run looks like it
        # may have been answered by a middlebox rather than the host, they drop
        # to medium: the port may well be open, but this result is not proof.
        port_confidence = "medium" if quality.suspicious else "high"
        if quality.suspicious:
            result.warnings.extend(quality.warnings)

        non_open: dict[str, int] = {}

        for rec in scanner_result.raw_findings:
            hostname = rec.get("hostname") or target
            ip = rec.get("ip", "")
            port = rec.get("port", 0)
            protocol = rec.get("protocol", "tcp")
            # Never default to "open" — a record with no state is not evidence
            # that the port is open.
            state = (rec.get("state") or "").strip().lower()
            service_name = rec.get("service_name", "") or ""
            product = rec.get("product", "") or ""
            version = rec.get("version", "") or ""

            if not hostname:
                result.warnings.append(f"Skipped nmap record with no hostname: {rec}")
                continue

            # The host was observed regardless of any individual port's state.
            result.assets.append(
                AssetRecord(
                    hostname=hostname,
                    asset_type="ip" if ip and not hostname else "domain",
                    source="nmap",
                    ip_address=ip or None,
                )
            )

            # Only a definitively open port becomes a Service and an OPEN_PORT
            # observation. The raw state is retained in the artifact and in
            # ImportResult.metadata, but is never persisted as an open port.
            if state != OPEN_STATE:
                non_open[state or "<missing>"] = non_open.get(state or "<missing>", 0) + 1
                continue

            svc_idx = len(result.services)
            result.services.append(
                ServiceRecord(
                    hostname=hostname,
                    port=port,
                    protocol=protocol,
                    state=state,
                    service_name=service_name or None,
                    product=product or None,
                    version=version or None,
                    extra_info=rec.get("extra_info"),
                    ip=ip or None,
                )
            )

            # Open port is a fact, not a vulnerability
            obs_title = f"Port {port}/{protocol} {state}"
            if service_name:
                obs_title += f" ({service_name}"
                if product:
                    obs_title += f" {product}"
                if version:
                    obs_title += f" {version}"
                obs_title += ")"

            result.observations.append(
                ObservationRecord(
                    tool="nmap",
                    observation_type="open_port",
                    title=obs_title,
                    description=f"Service: {service_name} | Product: {product} {version}".strip(
                        " |"
                    ),
                    confidence=port_confidence,
                    raw_reference=f"exit={scanner_result.exit_code} cmd={cmd_str}",
                    asset_hostname=hostname,
                    service_index=svc_idx,
                    identity_fields={"protocol": protocol, "port": str(port)},
                )
            )

        # Nmap outputs XML; preserve raw output for re-import
        if scanner_result.stdout:
            result.raw_artifacts.append(
                RawArtifactRecord(
                    tool="nmap",
                    artifact_format="xml",
                    content=scanner_result.stdout.encode(),
                    target=target,
                    command=cmd_str or None,
                    exit_code=scanner_result.exit_code,
                    execution_time=scanner_result.execution_time,
                )
            )

        result.metadata["raw_count"] = len(scanner_result.raw_findings)
        result.metadata["service_count"] = len(result.services)
        # Auditable record of what was seen but deliberately not treated as open.
        result.metadata["non_open_ports"] = non_open
        result.metadata["non_open_count"] = sum(non_open.values())
        result.metadata["quality_suspicious"] = quality.suspicious
        result.metadata["quality_signals"] = quality.signals
        result.metadata["quality_warnings"] = quality.warnings
        result.metadata["quality_details"] = quality.details
        return result
