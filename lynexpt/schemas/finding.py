from datetime import datetime

from pydantic import BaseModel

from lynexpt.models.finding import Confidence, FindingStatus, Severity


class FindingRead(BaseModel):
    id: int
    target_id: int
    scan_id: int
    asset_id: int | None
    title: str
    description: str | None
    severity: Severity
    confidence: Confidence
    status: FindingStatus
    tool: str
    tool_rule_id: str | None
    host: str | None
    url: str | None
    cve: str | None
    cwe: str | None
    fingerprint: str | None
    first_seen: datetime | None
    last_seen: datetime | None

    model_config = {"from_attributes": True}
