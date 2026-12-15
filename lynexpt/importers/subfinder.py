from lynexpt.execution.redaction import format_command_for_log
from lynexpt.importers.base import BaseImporter
from lynexpt.importers.result import AssetRecord, ImportResult, RawArtifactRecord
from lynexpt.scanners.base import ScannerResult


class SubfinderImporter(BaseImporter):
    tool = "subfinder"

    def build_import_result(self, scanner_result: ScannerResult, target: str = "") -> ImportResult:
        result = ImportResult(tool="subfinder")

        if scanner_result.error:
            result.errors.append(f"Scanner error: {scanner_result.error}")
            return result

        for rec in scanner_result.raw_findings:
            hostname = rec.get("hostname", "")
            if not hostname:
                result.warnings.append(f"Skipped record with no hostname: {rec}")
                continue
            result.assets.append(
                AssetRecord(
                    hostname=hostname,
                    asset_type="subdomain",
                    source=rec.get("source", "subfinder"),
                )
            )

        if scanner_result.stdout:
            result.raw_artifacts.append(
                RawArtifactRecord(
                    tool="subfinder",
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
        result.metadata["asset_count"] = len(result.assets)
        return result
