from fastapi import APIRouter, Depends, Query
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from lynexpt.core.database import get_session
from lynexpt.models.finding import Finding, Severity
from lynexpt.schemas.finding import FindingRead

router = APIRouter(prefix="/findings", tags=["findings"])


@router.get("/", response_model=list[FindingRead])
async def list_findings(
    target_id: int | None = Query(None),
    scan_id: int | None = Query(None),
    severity: Severity | None = Query(None),
    session: AsyncSession = Depends(get_session),
):
    stmt = select(Finding).order_by(Finding.created_at.desc())
    if target_id:
        stmt = stmt.where(Finding.target_id == target_id)
    if scan_id:
        stmt = stmt.where(Finding.scan_id == scan_id)
    if severity:
        stmt = stmt.where(Finding.severity == severity)
    result = await session.execute(stmt)
    return result.scalars().all()
