from fastapi import APIRouter, Depends, Request
from fastapi.responses import HTMLResponse
from pydantic import BaseModel
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from lynexpt.api.templating import templates as _templates
from lynexpt.core.database import get_session
from lynexpt.models.asset import Asset
from lynexpt.models.endpoint import Endpoint
from lynexpt.models.finding import Finding, Severity
from lynexpt.models.observation import Observation
from lynexpt.models.scan import Scan, ScanStatus
from lynexpt.models.service import Service
from lynexpt.models.target import Target

router = APIRouter(prefix="/dashboard", tags=["dashboard"])


class DashboardStats(BaseModel):
    total_targets: int
    active_scans: int
    assets_found: int
    open_ports: int
    endpoints: int
    observations_total: int
    findings_total: int
    findings_critical: int
    findings_high: int
    findings_medium: int
    findings_low: int
    findings_info: int


@router.get("/stats", response_model=DashboardStats)
async def get_stats(session: AsyncSession = Depends(get_session)):
    total_targets = (await session.execute(select(func.count(Target.id)))).scalar_one()
    active_scans = (
        await session.execute(select(func.count(Scan.id)).where(Scan.status == ScanStatus.RUNNING))
    ).scalar_one()
    assets_found = (await session.execute(select(func.count(Asset.id)))).scalar_one()
    open_ports = (
        await session.execute(select(func.count(Service.id)).where(Service.state == "open"))
    ).scalar_one()
    endpoints = (await session.execute(select(func.count(Endpoint.id)))).scalar_one()
    observations_total = (await session.execute(select(func.count(Observation.id)))).scalar_one()

    def finding_count(sev: Severity):
        return select(func.count(Finding.id)).where(Finding.severity == sev)

    findings_total = (await session.execute(select(func.count(Finding.id)))).scalar_one()
    critical = (await session.execute(finding_count(Severity.CRITICAL))).scalar_one()
    high = (await session.execute(finding_count(Severity.HIGH))).scalar_one()
    medium = (await session.execute(finding_count(Severity.MEDIUM))).scalar_one()
    low = (await session.execute(finding_count(Severity.LOW))).scalar_one()
    info = (await session.execute(finding_count(Severity.INFO))).scalar_one()

    return DashboardStats(
        total_targets=total_targets,
        active_scans=active_scans,
        assets_found=assets_found,
        open_ports=open_ports,
        endpoints=endpoints,
        observations_total=observations_total,
        findings_total=findings_total,
        findings_critical=critical,
        findings_high=high,
        findings_medium=medium,
        findings_low=low,
        findings_info=info,
    )


@router.get("/stats-partial", response_class=HTMLResponse)
async def stats_partial(request: Request, session: AsyncSession = Depends(get_session)):
    stats = await get_stats(session)
    return _templates.TemplateResponse(request, "partials/stats.html", {"stats": stats})
