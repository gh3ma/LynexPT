import enum
from typing import TYPE_CHECKING

from sqlalchemy import Boolean, Enum, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from lynexpt.models.base import Base, TimestampMixin

if TYPE_CHECKING:
    from lynexpt.models.asset import Asset
    from lynexpt.models.scan import Scan


class TargetType(str, enum.Enum):
    DOMAIN = "domain"
    IP = "ip"
    CIDR = "cidr"
    URL = "url"


class Target(Base, TimestampMixin):
    __tablename__ = "targets"

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    target: Mapped[str] = mapped_column(String(512), nullable=False, unique=True)
    target_type: Mapped[TargetType] = mapped_column(Enum(TargetType), nullable=False)
    description: Mapped[str | None] = mapped_column(Text)
    authorized: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    scope: Mapped[str | None] = mapped_column(Text)
    excluded_hosts: Mapped[str | None] = mapped_column(Text)

    scans: Mapped[list["Scan"]] = relationship(
        "Scan", back_populates="target", cascade="all, delete-orphan"
    )
    assets: Mapped[list["Asset"]] = relationship(
        "Asset", back_populates="target", cascade="all, delete-orphan"
    )
