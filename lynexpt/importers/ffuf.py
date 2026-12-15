from urllib.parse import urlparse

from lynexpt.execution.redaction import format_command_for_log
from lynexpt.importers.base import BaseImporter
from lynexpt.importers.result import (
    AssetRecord,
    EndpointRecord,
    ImportResult,
    ObservationRecord,
    RawArtifactRecord,
)
from lynexpt.scanners.base import ScannerResult


class FfufImporter(BaseImporter):
    tool = "ffuf"

    def build_import_result(self, scanner_result: ScannerResult, target: str = "") -> ImportResult:
        result = ImportResult(tool="ffuf")

        if scanner_result.error:
            result.errors.append(f"Scanner error: {scanner_result.error}")
            return result

        for rec in scanner_result.raw_findings:
            rec_url = rec.get("url", "")
            if not rec_url:
                result.warnings.append(f"Skipped ffuf record with no url: {rec}")
                continue

            parsed = urlparse(rec_url)
            host = parsed.hostname or ""
            if not host:
                result.warnings.append(f"Skipped ffuf record: cannot extract host from {rec_url}")
                continue

            result.assets.append(
                AssetRecord(
                    hostname=host,
                    asset_type="domain",
                    source="ffuf",
                )
            )

            ep_idx = len(result.endpoints)
            result.endpoints.append(
                EndpointRecord(
                    url=rec_url,
                    hostname=host,
                    status_code=rec.get("status"),
                    content_length=rec.get("length"),
                    path=parsed.path or None,
                )
            )

            # Discovered path is a neutral observation, not a vulnerability
            path = parsed.path or rec_url
            result.observations.append(
                ObservationRecord(
                    tool="ffuf",
                    observation_type="content_exposure",
                    title=f"Discovered path: {path}",
                    description=(
                        f"HTTP {rec.get('status', '?')} response, {rec.get('length', '?')} bytes"
                    ),
                    confidence="high",
                    asset_hostname=host,
                    endpoint_index=ep_idx,
                    identity_fields={"status": str(rec.get("status", ""))},
                )
            )

        if scanner_result.stdout:
            result.raw_artifacts.append(
                RawArtifactRecord(
                    tool="ffuf",
                    artifact_format="json",
                    content=scanner_result.stdout.encode(),
                    target=target,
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
        result.metadata["endpoint_count"] = len(result.endpoints)
        return result
