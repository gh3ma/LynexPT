from datetime import datetime

from pydantic import BaseModel, field_validator

from lynexpt.core.security import is_valid_scope_entry, is_valid_target
from lynexpt.models.target import TargetType

AUTHORIZATION_ACKNOWLEDGEMENT = "I confirm I am authorized to test this target"

_AUTHORIZE_VIA_ENDPOINT = (
    "Targets can only be authorized through POST /api/v1/targets/{id}/authorize "
    "with the required acknowledgement."
)


def _validate_host_list(value: str | None, label: str) -> str | None:
    """Normalise a comma-separated host list and reject unsafe entries."""
    if value is None:
        return None
    entries = [e.strip() for e in value.split(",") if e.strip()]
    bad = [e for e in entries if not is_valid_scope_entry(e)]
    if bad:
        raise ValueError(
            f"Invalid {label} entries: {', '.join(repr(b) for b in bad)}. "
            "Use fully qualified domains (optionally '*.'-prefixed), IPs, or CIDR ranges."
        )
    return ", ".join(entries)


class TargetCreate(BaseModel):
    name: str
    target: str
    target_type: TargetType
    description: str | None = None
    # Kept for API compatibility; only ``False`` is accepted. Authorization
    # requires the explicit acknowledgement on the /authorize endpoint.
    authorized: bool = False
    scope: str | None = None
    excluded_hosts: str | None = None

    @field_validator("target")
    @classmethod
    def validate_target(cls, v: str) -> str:
        if not is_valid_target(v):
            raise ValueError(f"Invalid target format: {v!r}")
        return v.strip()

    @field_validator("authorized")
    @classmethod
    def reject_implicit_authorization(cls, v: bool) -> bool:
        if v:
            raise ValueError(_AUTHORIZE_VIA_ENDPOINT)
        return v

    @field_validator("scope")
    @classmethod
    def validate_scope(cls, v: str | None) -> str | None:
        return _validate_host_list(v, "scope")

    @field_validator("excluded_hosts")
    @classmethod
    def validate_excluded(cls, v: str | None) -> str | None:
        return _validate_host_list(v, "excluded host")


class TargetUpdate(BaseModel):
    name: str | None = None
    description: str | None = None
    # Revoking (False) is allowed here; granting requires /authorize.
    authorized: bool | None = None
    scope: str | None = None
    excluded_hosts: str | None = None

    @field_validator("authorized")
    @classmethod
    def reject_implicit_authorization(cls, v: bool | None) -> bool | None:
        if v:
            raise ValueError(_AUTHORIZE_VIA_ENDPOINT)
        return v

    @field_validator("scope")
    @classmethod
    def validate_scope(cls, v: str | None) -> str | None:
        return _validate_host_list(v, "scope")

    @field_validator("excluded_hosts")
    @classmethod
    def validate_excluded(cls, v: str | None) -> str | None:
        return _validate_host_list(v, "excluded host")


class TargetRead(BaseModel):
    id: int
    name: str
    target: str
    target_type: TargetType
    description: str | None
    authorized: bool
    scope: str | None
    excluded_hosts: str | None
    created_at: datetime
    updated_at: datetime

    model_config = {"from_attributes": True}


class TargetAuthorize(BaseModel):
    authorized: bool
    acknowledgement: str

    @field_validator("acknowledgement")
    @classmethod
    def check_ack(cls, v: str) -> str:
        if AUTHORIZATION_ACKNOWLEDGEMENT.lower() not in v.lower():
            raise ValueError("Authorization acknowledgement text is required")
        return v
