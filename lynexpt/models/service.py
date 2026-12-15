from typing import TYPE_CHECKING

from sqlalchemy import ForeignKey, Index, Integer, String
from sqlalchemy.orm import Mapped, mapped_column, relationship

from lynexpt.models.base import Base, TimestampMixin

if TYPE_CHECKING:
    from lynexpt.models.asset import Asset
    from lynexpt.models.observation import Observation


class Service(Base, TimestampMixin):
    __tablename__ = "services"
    # Service identity is (asset_id, protocol, port) — indexed for dedupe.
    __table_args__ = (Index("ix_services_identity", "asset_id", "protocol", "port"),)

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    asset_id: Mapped[int] = mapped_column(ForeignKey("assets.id"), nullable=False)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scans.id"), nullable=False, index=True)
    port: Mapped[int] = mapped_column(Integer, nullable=False)
    protocol: Mapped[str] = mapped_column(String(10), nullable=False)
    state: Mapped[str] = mapped_column(String(20), nullable=False)
    service_name: Mapped[str | None] = mapped_column(String(100))
    product: Mapped[str | None] = mapped_column(String(255))
    version: Mapped[str | None] = mapped_column(String(100))
    extra_info: Mapped[str | None] = mapped_column(String(512))

    asset: Mapped["Asset"] = relationship("Asset", back_populates="services")
    observations: Mapped[list["Observation"]] = relationship(
        "Observation", back_populates="service"
    )
