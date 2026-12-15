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


class HttpxImporter(BaseImporter):
    tool = "httpx"

    def build_import_result(self, scanner_result: ScannerResult, target: str = "") -> ImportResult:
        result = ImportResult(tool="httpx")

        if scanner_result.error:
            result.errors.append(f"Scanner error: {scanner_result.error}")
            return result

        for rec in scanner_result.raw_findings:
            url = rec.get("url", "")
            host = rec.get("host", "")
            if not host and url:
                host = urlparse(url).hostname or ""
            if not host:
                result.warnings.append(f"Skipped httpx record with no host: {rec}")
                continue

            result.assets.append(
                AssetRecord(
                    hostname=host,
                    asset_type="domain",
                    source="httpx",
                )
            )

            ep_idx = len(result.endpoints)
            result.endpoints.append(
                EndpointRecord(
                    url=url,
                    hostname=host,
                    status_code=rec.get("status_code"),
                    title=rec.get("title"),
                    web_server=rec.get("web_server"),
                    content_length=rec.get("content_length"),
                    redirect_url=rec.get("redirect_url") or None,
                )
            )

            # HTTP endpoint observation
            status_code = rec.get("status_code")
            obs_title = f"HTTP {status_code} — {url}" if status_code else f"HTTP endpoint — {url}"
            result.observations.append(
                ObservationRecord(
                    tool="httpx",
                    observation_type="http_endpoint",
                    title=obs_title,
                    description=rec.get("title") or "",
                    confidence="high",
                    asset_hostname=host,
                    endpoint_index=ep_idx,
                    identity_fields={"status_code": str(status_code or "")},
                )
            )

            # Technology observation when web server is identified
            web_server = rec.get("web_server", "")
            if web_server:
                result.observations.append(
                    ObservationRecord(
                        tool="httpx",
                        observation_type="technology",
                        title=f"Technology: {web_server}",
                        description=f"Web server identified as {web_server} at {url}",
                        confidence="high",
                        asset_hostname=host,
                        endpoint_index=ep_idx,
                        identity_fields={"technology": web_server},
                    )
                )

        if scanner_result.stdout:
            result.raw_artifacts.append(
                RawArtifactRecord(
                    tool="httpx",
                    artifact_format="jsonl",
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
