"""
Re-import a stored RawArtifact without re-running the scanner.

Flow:
    RawArtifact → verify integrity → parse → importer → ImportResult → persister

Integrity is verified first and a failure aborts. Parsing an artifact whose
digest no longer matches would produce findings that cannot be traced back to
what the scanner actually observed.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from lynexpt.artifacts.models import IntegrityResult
from lynexpt.artifacts.storage import ArtifactStorage
from lynexpt.core.logging import get_logger
from lynexpt.importers.result import ImportResult
from lynexpt.models.raw_artifact import ArtifactFormat, RawArtifact
from lynexpt.scanners.base import ScannerResult

logger = get_logger(__name__)


class ReimportError(Exception):
    """Re-import could not proceed."""


class ArtifactTypeMismatchError(ReimportError):
    """The artifact's format does not match what the chosen importer expects."""


# Which storage format each tool's importer can parse, and the parser to use.
_TOOL_FORMATS: dict[str, ArtifactFormat] = {
    "subfinder": ArtifactFormat.JSONL,
    "httpx": ArtifactFormat.JSONL,
    "nmap": ArtifactFormat.XML,
    "nuclei": ArtifactFormat.JSONL,
    "ffuf": ArtifactFormat.JSON,
}


@dataclass
class ReimportResult:
    """Outcome of one re-import attempt."""

    artifact_id: int
    tool: str
    ok: bool
    integrity: IntegrityResult | None = None
    import_result: ImportResult | None = None
    error: str | None = None
    warnings: list[str] = field(default_factory=list)


def _get_parser(tool: str):
    if tool == "subfinder":
        from lynexpt.scanners.subfinder.parser import parse_subfinder_output

        return parse_subfinder_output
    if tool == "httpx":
        from lynexpt.scanners.httpx.parser import parse_httpx_output

        return parse_httpx_output
    if tool == "nmap":
        from lynexpt.scanners.nmap.parser import parse_nmap_xml

        return parse_nmap_xml
    if tool == "nuclei":
        from lynexpt.scanners.nuclei.parser import parse_nuclei_output

        return parse_nuclei_output
    if tool == "ffuf":
        from lynexpt.scanners.ffuf.parser import parse_ffuf_output

        return parse_ffuf_output
    raise ReimportError(f"No parser registered for tool {tool!r}")


def _get_importer(tool: str):
    from lynexpt.importers import (
        FfufImporter,
        HttpxImporter,
        NmapImporter,
        NucleiImporter,
        SubfinderImporter,
    )

    importers = {
        "subfinder": SubfinderImporter,
        "httpx": HttpxImporter,
        "nmap": NmapImporter,
        "nuclei": NucleiImporter,
        "ffuf": FfufImporter,
    }
    if tool not in importers:
        raise ReimportError(f"No importer registered for tool {tool!r}")
    return importers[tool]()


def check_artifact_type(artifact: RawArtifact, tool: str | None = None) -> None:
    """
    Confirm the artifact's format matches what the tool's importer expects.

    Feeding nmap XML to the nuclei importer would otherwise yield zero findings
    and look like a clean empty scan rather than an error.
    """
    tool = tool or artifact.tool
    expected = _TOOL_FORMATS.get(tool)
    if expected is None:
        raise ArtifactTypeMismatchError(f"Unknown tool for re-import: {tool!r}")
    if artifact.artifact_format != expected:
        raise ArtifactTypeMismatchError(
            f"Artifact format mismatch: {tool} expects {expected.value}, "
            f"artifact #{artifact.id} is {artifact.artifact_format.value}"
        )


def reimport_artifact(
    artifact: RawArtifact,
    storage: ArtifactStorage | None = None,
    tool: str | None = None,
) -> ReimportResult:
    """
    Verify, read, parse, and import a stored artifact. No scanner is executed.

    Returns a typed result; integrity and type failures are reported rather than
    raised so a batch re-import can continue past a bad artifact.
    """
    storage = storage or ArtifactStorage()
    tool = tool or artifact.tool

    try:
        check_artifact_type(artifact, tool)
    except ArtifactTypeMismatchError as exc:
        logger.warning("reimport_type_mismatch", artifact_id=artifact.id, error=str(exc))
        return ReimportResult(artifact_id=artifact.id, tool=tool, ok=False, error=str(exc))

    integrity = storage.verify_record(artifact)
    if not integrity.ok:
        logger.warning(
            "reimport_integrity_failed",
            artifact_id=artifact.id,
            status=integrity.status.value,
            detail=integrity.detail,
        )
        return ReimportResult(
            artifact_id=artifact.id,
            tool=tool,
            ok=False,
            integrity=integrity,
            error=f"Integrity check failed ({integrity.status.value}): {integrity.detail}",
        )

    try:
        text = storage.read_artifact_text(
            artifact.file_path,
            artifact.sha256,
            verify=False,  # already verified above
        )
    except (OSError, FileNotFoundError) as exc:
        return ReimportResult(
            artifact_id=artifact.id,
            tool=tool,
            ok=False,
            integrity=integrity,
            error=f"Cannot read artifact: {exc}",
        )

    warnings: list[str] = []
    if artifact.truncated:
        warnings.append(
            "Artifact was truncated at storage time; re-import covers the stored "
            "prefix only and may yield fewer records than the original scan."
        )

    try:
        raw_findings = _get_parser(tool)(text)
    except Exception as exc:
        logger.warning("reimport_parse_failed", artifact_id=artifact.id, error=str(exc))
        return ReimportResult(
            artifact_id=artifact.id,
            tool=tool,
            ok=False,
            integrity=integrity,
            error=f"Malformed artifact: {exc}",
            warnings=warnings,
        )

    # A synthetic ScannerResult lets the artifact travel the exact same importer
    # path a live scan uses. stdout is the artifact content; no process ran.
    synthetic = ScannerResult(
        tool=tool,
        command=[],
        exit_code=artifact.exit_code if artifact.exit_code is not None else 0,
        stdout=text,
        stderr="",
        execution_time=artifact.execution_time or 0.0,
    )
    synthetic.raw_findings = raw_findings

    import_result = _get_importer(tool).build_import_result(synthetic, target=artifact.target or "")

    # The importer regenerates a RawArtifactRecord from the content it was
    # handed. That content IS this artifact, so re-storing it would create a
    # duplicate file and row on every re-import. Drop it and reference the
    # existing artifact instead.
    import_result.raw_artifacts.clear()
    import_result.metadata["reimported_from_artifact_id"] = artifact.id
    import_result.metadata["reimport_sha256"] = artifact.sha256
    import_result.warnings.extend(warnings)

    logger.info(
        "reimport_ok",
        artifact_id=artifact.id,
        tool=tool,
        findings=len(import_result.findings),
        assets=len(import_result.assets),
    )
    return ReimportResult(
        artifact_id=artifact.id,
        tool=tool,
        ok=True,
        integrity=integrity,
        import_result=import_result,
        warnings=warnings,
    )
