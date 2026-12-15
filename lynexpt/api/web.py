from datetime import UTC

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import HTMLResponse
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from lynexpt.api.dashboard import get_stats
from lynexpt.api.templating import templates
from lynexpt.core.database import get_session
from lynexpt.core.profiles import PROFILE_COLORS, PROFILE_DEFAULTS, PROFILE_DESCRIPTIONS
from lynexpt.core.tool_checker import check_all_tools
from lynexpt.models.asset import Asset
from lynexpt.models.finding import Finding, Severity
from lynexpt.models.observation import Observation
from lynexpt.models.scan import Scan, ScanStage
from lynexpt.models.scan_log import ScanLog
from lynexpt.models.service import Service
from lynexpt.models.target import Target

router = APIRouter(tags=["web"])


@router.get("/", response_class=HTMLResponse)
async def dashboard(request: Request, session: AsyncSession = Depends(get_session)):
    stats = await get_stats(session)
    recent_scans_result = await session.execute(
        select(Scan).order_by(Scan.created_at.desc()).limit(5)
    )
    recent_scans = recent_scans_result.scalars().all()
    recent_findings_result = await session.execute(
        select(Finding).order_by(Finding.created_at.desc()).limit(10)
    )
    recent_findings = recent_findings_result.scalars().all()
    tool_status = await check_all_tools()
    return templates.TemplateResponse(
        request,
        "dashboard.html",
        {
            "stats": stats,
            "recent_scans": recent_scans,
            "recent_findings": recent_findings,
            "tool_status": tool_status,
        },
    )


@router.get("/targets", response_class=HTMLResponse)
async def targets_page(request: Request, session: AsyncSession = Depends(get_session)):
    result = await session.execute(select(Target).order_by(Target.created_at.desc()))
    targets = result.scalars().all()
    return templates.TemplateResponse(request, "targets.html", {"targets": targets})


@router.get("/targets/{target_id}", response_class=HTMLResponse)
async def target_detail(
    target_id: int, request: Request, session: AsyncSession = Depends(get_session)
):
    target = await session.get(Target, target_id)
    if not target:
        raise HTTPException(status_code=404, detail="Target not found")
    assets_result = await session.execute(select(Asset).where(Asset.target_id == target_id))
    assets = assets_result.scalars().all()
    findings_result = await session.execute(
        select(Finding).where(Finding.target_id == target_id).order_by(Finding.created_at.desc())
    )
    findings = findings_result.scalars().all()
    scans_result = await session.execute(
        select(Scan).where(Scan.target_id == target_id).order_by(Scan.created_at.desc())
    )
    scans = scans_result.scalars().all()
    return templates.TemplateResponse(
        request,
        "target_detail.html",
        {
            "target": target,
            "assets": assets,
            "findings": findings,
            "scans": scans,
        },
    )


@router.get("/scans", response_class=HTMLResponse)
async def scans_page(request: Request, session: AsyncSession = Depends(get_session)):
    result = await session.execute(select(Scan).order_by(Scan.created_at.desc()))
    scans = result.scalars().all()
    # Attach target names
    target_ids = list({s.target_id for s in scans})
    targets_by_id: dict[int, Target] = {}
    if target_ids:
        tresult = await session.execute(select(Target).where(Target.id.in_(target_ids)))
        for t in tresult.scalars():
            targets_by_id[t.id] = t
    return templates.TemplateResponse(
        request,
        "scans.html",
        {
            "scans": scans,
            "targets_by_id": targets_by_id,
        },
    )


@router.get("/scans/new", response_class=HTMLResponse)
async def scan_new_page(request: Request, session: AsyncSession = Depends(get_session)):
    # Only show authorized targets that have scope configured
    result = await session.execute(
        select(Target)
        .where(Target.authorized == True)  # noqa: E712
        .order_by(Target.name)
    )
    authorized_targets = [t for t in result.scalars() if t.scope and t.scope.strip()]
    return templates.TemplateResponse(
        request,
        "scan_new.html",
        {
            "authorized_targets": authorized_targets,
            "profile_descriptions": PROFILE_DESCRIPTIONS,
            "profile_colors": PROFILE_COLORS,
            "profile_defaults": PROFILE_DEFAULTS,
        },
    )


@router.get("/scans/{scan_id}", response_class=HTMLResponse)
async def scan_detail(scan_id: int, request: Request, session: AsyncSession = Depends(get_session)):
    scan = await session.get(Scan, scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    target = await session.get(Target, scan.target_id)
    stages_result = await session.execute(
        select(ScanStage).where(ScanStage.scan_id == scan_id).order_by(ScanStage.id)
    )
    stages = stages_result.scalars().all()
    findings_result = await session.execute(
        select(Finding).where(Finding.scan_id == scan_id).order_by(Finding.created_at.desc())
    )
    findings = findings_result.scalars().all()

    # Observations and services (not findings)
    obs_result = await session.execute(select(Observation).where(Observation.scan_id == scan_id))
    observations = obs_result.scalars().all()
    svc_result = await session.execute(select(Service).where(Service.scan_id == scan_id))
    services = svc_result.scalars().all()

    # Phase D: evidence (already redacted at import) and artifact integrity.
    from lynexpt.artifacts.storage import ArtifactStorage
    from lynexpt.models.evidence import Evidence
    from lynexpt.models.raw_artifact import RawArtifact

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
    storage = ArtifactStorage()
    artifact_rows = [
        {"record": a, "integrity": storage.verify_record(a).status.value} for a in artifacts
    ]

    # Summary counts — only real security findings
    finding_counts = {}
    for sev in Severity:
        finding_counts[sev.value] = sum(1 for f in findings if f.severity == sev)

    # Recent logs (newest last, up to 50 for initial render)
    logs_result = await session.execute(
        select(ScanLog)
        .where(ScanLog.scan_id == scan_id)
        .order_by(ScanLog.created_at.asc())
        .limit(50)
    )
    logs = logs_result.scalars().all()

    # Duration
    duration_secs = None
    if scan.started_at and scan.completed_at:
        duration_secs = (scan.completed_at - scan.started_at).total_seconds()
    elif scan.started_at:
        from datetime import datetime

        duration_secs = (
            datetime.now(UTC) - scan.started_at.replace(tzinfo=UTC)
            if scan.started_at.tzinfo is None
            else datetime.now(UTC) - scan.started_at
        ).total_seconds()

    # Reporting stage status
    reporting_stage = next((s for s in stages if s.name == "reporting"), None)

    return templates.TemplateResponse(
        request,
        "scan_detail.html",
        {
            "scan": scan,
            "target": target,
            "stages": stages,
            "findings": findings,
            "finding_counts": finding_counts,
            "observations": observations,
            "services": services,
            "evidence_by_finding": evidence_by_finding,
            "artifacts": artifact_rows,
            "observation_count": len(observations),
            "service_count": len(services),
            "logs": logs,
            "duration_secs": duration_secs,
            "reporting_stage": reporting_stage,
        },
    )


@router.get("/findings", response_class=HTMLResponse)
async def findings_page(request: Request, session: AsyncSession = Depends(get_session)):
    result = await session.execute(select(Finding).order_by(Finding.created_at.desc()))
    findings = result.scalars().all()
    return templates.TemplateResponse(request, "findings.html", {"findings": findings})
