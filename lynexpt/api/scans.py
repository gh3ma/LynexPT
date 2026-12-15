from urllib.parse import urlparse

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Request, status
from fastapi.responses import FileResponse, HTMLResponse
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from lynexpt.api.templating import templates as _templates
from lynexpt.core.config import get_settings
from lynexpt.core.database import async_session_factory, get_session
from lynexpt.core.profiles import get_profile_settings, validate_stage_config
from lynexpt.core.scope import ScopeEngine
from lynexpt.models.scan import Scan, ScanStage, ScanStatus
from lynexpt.models.scan_configuration import ScanConfiguration
from lynexpt.models.scan_log import ScanLog
from lynexpt.models.target import Target, TargetType
from lynexpt.schemas.scan import ScanCreate, ScanRead

router = APIRouter(prefix="/scans", tags=["scans"])
settings = get_settings()


@router.get("/", response_model=list[ScanRead])
async def list_scans(session: AsyncSession = Depends(get_session)):
    result = await session.execute(
        select(Scan).options(selectinload(Scan.stages)).order_by(Scan.created_at.desc())
    )
    return result.scalars().all()


@router.get("/{scan_id}", response_model=ScanRead)
async def get_scan(scan_id: int, session: AsyncSession = Depends(get_session)):
    result = await session.execute(
        select(Scan).options(selectinload(Scan.stages)).where(Scan.id == scan_id)
    )
    scan = result.scalar_one_or_none()
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    return scan


@router.post("/", response_model=ScanRead, status_code=status.HTTP_201_CREATED)
async def create_scan(
    data: ScanCreate,
    background_tasks: BackgroundTasks,
    session: AsyncSession = Depends(get_session),
):
    target = await session.get(Target, data.target_id)
    if not target:
        raise HTTPException(status_code=404, detail="Target not found")
    if not target.authorized:
        raise HTTPException(
            status_code=403,
            detail="Target is not authorized for scanning. Set authorized=true with the required acknowledgement first.",
        )
    if not target.scope or not target.scope.strip():
        raise HTTPException(
            status_code=422,
            detail="Scope is required before scanning. Configure the target scope on the target detail page.",
        )
    # Verify the target itself is within its own configured scope
    scope_domains = [d.strip() for d in target.scope.split(",") if d.strip()]
    excluded = [h.strip() for h in (target.excluded_hosts or "").split(",") if h.strip()]
    engine = ScopeEngine(scope_domains, [], excluded)
    if target.target_type == TargetType.URL:
        parsed = urlparse(target.target)
        host_to_check = parsed.hostname or target.target
    else:
        host_to_check = target.target
    scope_result = engine.check(host_to_check)
    if not scope_result.in_scope:
        raise HTTPException(
            status_code=422,
            detail=f"Target host {host_to_check!r} is not within the configured scope. Update the scope to include the target.",
        )

    # Duplicate scan guard: block if a PENDING or RUNNING scan exists for this target
    dup_result = await session.execute(
        select(Scan).where(
            Scan.target_id == data.target_id,
            Scan.status.in_([ScanStatus.PENDING, ScanStatus.RUNNING]),
        )
    )
    existing = dup_result.scalar_one_or_none()
    if existing:
        raise HTTPException(
            status_code=409,
            detail=f"A scan is already active for this target (scan #{existing.id}, status: {existing.status.value}). Wait for it to complete or cancel it first.",
        )

    # Validate profile and stage_config
    profile = data.profile if data.profile in ("safe", "balanced", "deep", "custom") else "balanced"
    stage_config = data.stage_config or {}
    if stage_config:
        errs = validate_stage_config(stage_config)
        if errs:
            raise HTTPException(status_code=422, detail="; ".join(errs))

    merged_settings = get_profile_settings(profile, stage_config if stage_config else None)

    config = ScanConfiguration(profile=profile)
    config.settings = merged_settings
    session.add(config)
    await session.flush()

    scan = Scan(target_id=data.target_id, profile=profile, config_id=config.id)
    session.add(scan)
    await session.commit()
    # Eager-load stages to avoid lazy-loading during response serialization
    result = await session.execute(
        select(Scan).options(selectinload(Scan.stages)).where(Scan.id == scan.id)
    )
    scan = result.scalar_one()
    from lynexpt.orchestration.engine import run_scan

    background_tasks.add_task(run_scan, scan.id, async_session_factory)
    return scan


@router.post("/{scan_id}/cancel", response_model=ScanRead)
async def cancel_scan_endpoint(scan_id: int, session: AsyncSession = Depends(get_session)):
    """
    Cancel a pending or running scan.

    404 — the scan does not exist
    409 — the scan is already completed, failed, cancelled, or interrupted
    """
    from lynexpt.orchestration.cancellation import (
        ScanNotCancellableError,
        ScanNotFoundError,
        cancel_scan,
    )

    try:
        await cancel_scan(scan_id, async_session_factory)
    except ScanNotFoundError:
        raise HTTPException(status_code=404, detail="Scan not found")
    except ScanNotCancellableError as exc:
        raise HTTPException(
            status_code=409,
            detail=(f"Scan #{scan_id} cannot be cancelled — it is already {exc.status.value}."),
        )

    result = await session.execute(
        select(Scan).options(selectinload(Scan.stages)).where(Scan.id == scan_id)
    )
    return result.scalar_one()


@router.delete("/{scan_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_scan(scan_id: int, session: AsyncSession = Depends(get_session)):
    scan = await session.get(Scan, scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    await session.delete(scan)
    await session.commit()


@router.get("/{scan_id}/stages-partial", response_class=HTMLResponse)
async def stages_partial(
    scan_id: int, request: Request, session: AsyncSession = Depends(get_session)
):
    scan = await session.get(Scan, scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    stages_result = await session.execute(
        select(ScanStage).where(ScanStage.scan_id == scan_id).order_by(ScanStage.id)
    )
    stages = stages_result.scalars().all()
    return _templates.TemplateResponse(
        request,
        "partials/stages.html",
        {
            "stages": stages,
            "scan": scan,
        },
    )


@router.get("/{scan_id}/logs-partial", response_class=HTMLResponse)
async def logs_partial(
    scan_id: int, request: Request, session: AsyncSession = Depends(get_session)
):
    scan = await session.get(Scan, scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    logs_result = await session.execute(
        select(ScanLog)
        .where(ScanLog.scan_id == scan_id)
        .order_by(ScanLog.created_at.desc())
        .limit(100)
    )
    logs = list(reversed(logs_result.scalars().all()))
    return _templates.TemplateResponse(
        request,
        "partials/scan_logs.html",
        {
            "logs": logs,
            "scan": scan,
        },
    )


@router.get("/{scan_id}/report/json")
async def report_json(scan_id: int, session: AsyncSession = Depends(get_session)):
    from lynexpt.reporting.json_report import generate_json_report

    output_path = await generate_json_report(scan_id, session, settings.report_directory)
    return FileResponse(str(output_path), media_type="application/json", filename=output_path.name)


@router.get("/{scan_id}/report/html")
async def report_html(scan_id: int, session: AsyncSession = Depends(get_session)):
    from lynexpt.reporting.html_report import generate_html_report

    output_path = await generate_html_report(scan_id, session, settings.report_directory)
    return FileResponse(str(output_path), media_type="text/html", filename=output_path.name)
