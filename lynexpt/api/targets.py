from urllib.parse import urlparse

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from lynexpt.core.database import get_session
from lynexpt.models.target import Target, TargetType
from lynexpt.schemas.target import TargetAuthorize, TargetCreate, TargetRead, TargetUpdate

router = APIRouter(prefix="/targets", tags=["targets"])


@router.get("/", response_model=list[TargetRead])
async def list_targets(session: AsyncSession = Depends(get_session)):
    result = await session.execute(select(Target).order_by(Target.created_at.desc()))
    return result.scalars().all()


@router.post("/", response_model=TargetRead, status_code=status.HTTP_201_CREATED)
async def create_target(data: TargetCreate, session: AsyncSession = Depends(get_session)):
    existing = await session.execute(select(Target).where(Target.target == data.target))
    if existing.scalar_one_or_none():
        raise HTTPException(status_code=409, detail="Target already exists")
    target = Target(**data.model_dump())
    # Auto-derive scope for URL targets: use exact hostname only, never wildcard
    if data.target_type == TargetType.URL and not data.scope:
        parsed = urlparse(data.target)
        if parsed.hostname:
            target.scope = parsed.hostname
    session.add(target)
    await session.commit()
    await session.refresh(target)
    return target


@router.get("/{target_id}", response_model=TargetRead)
async def get_target(target_id: int, session: AsyncSession = Depends(get_session)):
    target = await session.get(Target, target_id)
    if not target:
        raise HTTPException(status_code=404, detail="Target not found")
    return target


@router.patch("/{target_id}", response_model=TargetRead)
async def update_target(
    target_id: int, data: TargetUpdate, session: AsyncSession = Depends(get_session)
):
    target = await session.get(Target, target_id)
    if not target:
        raise HTTPException(status_code=404, detail="Target not found")
    for field, value in data.model_dump(exclude_none=True).items():
        setattr(target, field, value)
    await session.commit()
    await session.refresh(target)
    return target


@router.post("/{target_id}/authorize", response_model=TargetRead)
async def authorize_target(
    target_id: int, data: TargetAuthorize, session: AsyncSession = Depends(get_session)
):
    target = await session.get(Target, target_id)
    if not target:
        raise HTTPException(status_code=404, detail="Target not found")
    target.authorized = data.authorized
    await session.commit()
    await session.refresh(target)
    return target


@router.delete("/{target_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_target(target_id: int, session: AsyncSession = Depends(get_session)):
    target = await session.get(Target, target_id)
    if not target:
        raise HTTPException(status_code=404, detail="Target not found")
    await session.delete(target)
    await session.commit()
