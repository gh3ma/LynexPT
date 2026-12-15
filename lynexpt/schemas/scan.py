from datetime import datetime

from pydantic import BaseModel

from lynexpt.models.scan import ScanStatus, StageStatus


class ScanCreate(BaseModel):
    target_id: int
    profile: str = "balanced"
    stage_config: dict | None = None


class StageRead(BaseModel):
    id: int
    name: str
    tool: str | None
    status: StageStatus
    started_at: datetime | None
    completed_at: datetime | None
    execution_time: float | None
    error: str | None
    stderr: str | None = None

    model_config = {"from_attributes": True}


class ScanRead(BaseModel):
    id: int
    target_id: int
    status: ScanStatus
    profile: str = "balanced"
    current_stage: str | None = None
    config_id: int | None = None
    started_at: datetime | None
    completed_at: datetime | None
    error: str | None
    created_at: datetime
    stages: list[StageRead] = []

    model_config = {"from_attributes": True}
