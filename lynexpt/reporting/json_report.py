import json
from datetime import UTC, datetime
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from lynexpt import __version__
from lynexpt.models.asset import Asset
from lynexpt.models.endpoint import Endpoint
from lynexpt.models.finding import Finding
from lynexpt.models.observation import Observation
from lynexpt.models.raw_artifact import RawArtifact
from lynexpt.models.scan import Scan, ScanStage
from lynexpt.models.service import Service
from lynexpt.models.target import Target


async def generate_json_report(scan_id: int, session: AsyncSession, output_dir: Path) -> Path:
    scan = await session.get(Scan, scan_id)
    if not scan:
        raise ValueError(f"Scan {scan_id} not found")
    target = await session.get(Target, scan.target_id)

    assets_result = await session.execute(select(Asset).where(Asset.target_id == scan.target_id))
    assets = assets_result.scalars().all()

    services_result = await session.execute(select(Service).where(Service.scan_id == scan_id))
    services = services_result.scalars().all()

    endpoints_result = await session.execute(select(Endpoint).where(Endpoint.scan_id == scan_id))
    endpoints = endpoints_result.scalars().all()

    observations_result = await session.execute(
        select(Observation).where(Observation.scan_id == scan_id)
    )
    observations = observations_result.scalars().all()

    # Only real security findings — not service/observation noise
    findings_result = await session.execute(select(Finding).where(Finding.scan_id == scan_id))
    findings = findings_result.scalars().all()

    # Phase D: evidence and artifact references, kept separate from findings.
    from lynexpt.models.evidence import Evidence

    evidence_rows = (
        (
            await session.execute(
                select(Evidence).where(Evidence.finding_id.in_([f.id for f in findings]))
            )
        )
        .scalars()
        .all()
        if findings
        else []
    )
    evidence_by_finding: dict[int, list] = {}
    for ev in evidence_rows:
        evidence_by_finding.setdefault(ev.finding_id, []).append(ev)

    artifacts = (
        (await session.execute(select(RawArtifact).where(RawArtifact.scan_id == scan_id)))
        .scalars()
        .all()
    )

    stages_result = await session.execute(select(ScanStage).where(ScanStage.scan_id == scan_id))
    stages = stages_result.scalars().all()

    report = {
        "generated_at": datetime.now(UTC).isoformat() + "Z",
        "platform": f"LynexPT v{__version__}",
        "scan": {
            "id": scan.id,
            "status": scan.status.value,
            "profile": scan.profile,
            "started_at": scan.started_at.isoformat() if scan.started_at else None,
            "completed_at": scan.completed_at.isoformat() if scan.completed_at else None,
        },
        "target": {
            "id": target.id if target else None,
            "name": target.name if target else None,
            "target": target.target if target else None,
            "type": target.target_type.value if target else None,
            "authorized": target.authorized if target else False,
        },
        "summary": {
            "total_assets": len(assets),
            "total_services": len(services),
            "open_ports": sum(1 for s in services if s.state == "open"),
            "total_endpoints": len(endpoints),
            "total_observations": len(observations),
            # Unique findings counts distinct security identities;
            # total_findings counts rows in this scan.
            "unique_findings": sum(1 for f in findings if f.original_finding_id is None),
            "finding_occurrences": sum(f.nb_occurrences or 1 for f in findings),
            "total_evidence": len(evidence_rows),
            "total_raw_artifacts": len(artifacts),
            "total_findings": len(findings),
            "findings_by_severity": {
                "critical": sum(1 for f in findings if f.severity.value == "critical"),
                "high": sum(1 for f in findings if f.severity.value == "high"),
                "medium": sum(1 for f in findings if f.severity.value == "medium"),
                "low": sum(1 for f in findings if f.severity.value == "low"),
                "info": sum(1 for f in findings if f.severity.value == "info"),
            },
        },
        "asset_discovery": [
            {
                "hostname": a.hostname,
                "ip": a.ip_address,
                "type": a.asset_type.value,
                "source": a.source,
                "in_scope": a.in_scope,
            }
            for a in assets
        ],
        "services": [
            {
                "asset_id": s.asset_id,
                "port": s.port,
                "protocol": s.protocol,
                "state": s.state,
                "service_name": s.service_name,
                "product": s.product,
                "version": s.version,
                "extra_info": s.extra_info,
            }
            for s in services
        ],
        "endpoints": [
            {
                "asset_id": e.asset_id,
                "url": e.url,
                "status_code": e.status_code,
                "title": e.title,
                "web_server": e.web_server,
                "content_length": e.content_length,
            }
            for e in endpoints
        ],
        "observations": [
            {
                "id": o.id,
                "tool": o.tool,
                "type": o.observation_type.value,
                "title": o.title,
                "description": o.description,
                "confidence": o.confidence,
                "first_seen": o.first_seen.isoformat() if o.first_seen else None,
            }
            for o in observations
        ],
        "security_findings": [
            {
                "id": f.id,
                "title": f.title,
                "severity": f.severity.value,
                "confidence": f.confidence.value,
                "tool": f.tool,
                "host": f.host,
                "url": f.url,
                "cve": f.cve,
                "cwe": f.cwe,
                "description": f.description,
                "first_seen": f.first_seen.isoformat() if f.first_seen else None,
                "last_seen": f.last_seen.isoformat() if f.last_seen else None,
                # Deduplication identity. `canonical_finding_id` is null on the
                # canonical row and points at it on a later occurrence.
                "fingerprint": f.fingerprint,
                "canonical_finding_id": f.original_finding_id,
                "is_canonical": f.original_finding_id is None,
                "occurrences": f.nb_occurrences or 1,
                # Evidence summary only. Content is already redacted at import
                # time; the full output stays in the referenced raw artifact.
                "evidence": [
                    {
                        "type": ev.evidence_type.value,
                        "title": ev.title,
                        "source": ev.source,
                        "excerpt": ev.content,
                        "redacted": bool(ev.redacted),
                        "truncated": bool(ev.truncated),
                        "validated": bool(ev.validated),
                        "artifact_id": ev.artifact_id,
                    }
                    for ev in evidence_by_finding.get(f.id, [])
                ],
            }
            for f in findings
        ],
        # Artifact references only — raw files are never embedded in a report.
        "raw_artifacts": [
            {
                "id": a.id,
                "tool": a.tool,
                "format": a.artifact_format.value,
                "path": a.file_path,
                "sha256": a.sha256,
                "size_bytes": a.size_bytes,
                "truncated": bool(a.truncated),
                "created_at": a.created_at.isoformat() if a.created_at else None,
                "expires_at": a.expires_at.isoformat() if a.expires_at else None,
            }
            for a in artifacts
        ],
        "pipeline": [
            {
                "stage": s.name,
                "status": s.status.value,
                "tool": s.tool,
                "execution_time": s.execution_time,
            }
            for s in stages
        ],
    }

    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    output_path = output_dir / f"scan_{scan_id}_report.json"
    output_path.write_text(json.dumps(report, indent=2))
    return output_path
