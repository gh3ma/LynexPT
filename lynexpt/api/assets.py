from datetime import datetime

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from lynexpt.core.database import get_session
from lynexpt.models.asset import Asset, AssetType


class AssetRead(BaseModel):
    id: int
    target_id: int
    hostname: str | None
    ip_address: str | None
    asset_type: AssetType
    source: str | None
    in_scope: bool
    scope_reason: str | None
    first_seen: datetime | None
    last_seen: datetime | None

    model_config = {"from_attributes": True}


router = APIRouter(prefix="/assets", tags=["assets"])


@router.get("/", response_model=list[AssetRead])
async def list_assets(
    target_id: int | None = Query(None),
    in_scope: bool | None = Query(None),
    session: AsyncSession = Depends(get_session),
):
    stmt = select(Asset).order_by(Asset.first_seen.desc())
    if target_id:
        stmt = stmt.where(Asset.target_id == target_id)
    if in_scope is not None:
        stmt = stmt.where(Asset.in_scope == in_scope)
    result = await session.execute(stmt)
    return result.scalars().all()
