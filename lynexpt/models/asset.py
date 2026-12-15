import enum
from datetime import datetime
from typing import TYPE_CHECKING

from sqlalchemy import Boolean, DateTime, Enum, ForeignKey, String
from sqlalchemy.orm import Mapped, mapped_column, relationship

from lynexpt.models.base import Base, TimestampMixin

if TYPE_CHECKING:
    from lynexpt.models.endpoint import Endpoint
    from lynexpt.models.finding import Finding
    from lynexpt.models.observation import Observation
    from lynexpt.models.service import Service
    from lynexpt.models.target import Target


class AssetType(str, enum.Enum):
    DOMAIN = "domain"
    SUBDOMAIN = "subdomain"
    IP = "ip"
    URL = "url"


class Asset(Base, TimestampMixin):
    __tablename__ = "assets"

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    target_id: Mapped[int] = mapped_column(ForeignKey("targets.id"), nullable=False)
    hostname: Mapped[str | None] = mapped_column(String(512))
    ip_address: Mapped[str | None] = mapped_column(String(64))
    asset_type: Mapped[AssetType] = mapped_column(Enum(AssetType))
    source: Mapped[str | None] = mapped_column(String(100))
    in_scope: Mapped[bool] = mapped_column(Boolean, default=True)
    scope_reason: Mapped[str | None] = mapped_column(String(512))
    first_seen: Mapped[datetime | None] = mapped_column(DateTime)
    last_seen: Mapped[datetime | None] = mapped_column(DateTime)

    target: Mapped["Target"] = relationship("Target", back_populates="assets")
    services: Mapped[list["Service"]] = relationship(
        "Service", back_populates="asset", cascade="all, delete-orphan"
    )
    endpoints: Mapped[list["Endpoint"]] = relationship(
        "Endpoint", back_populates="asset", cascade="all, delete-orphan"
    )
    findings: Mapped[list["Finding"]] = relationship("Finding", back_populates="asset")
    observations: Mapped[list["Observation"]] = relationship("Observation", back_populates="asset")
