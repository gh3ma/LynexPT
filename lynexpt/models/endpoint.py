from typing import TYPE_CHECKING

from sqlalchemy import ForeignKey, Index, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from lynexpt.models.base import Base, TimestampMixin

if TYPE_CHECKING:
    from lynexpt.models.asset import Asset
    from lynexpt.models.finding import Finding
    from lynexpt.models.observation import Observation


class Endpoint(Base, TimestampMixin):
    __tablename__ = "endpoints"
    # Endpoint identity is (asset_id, normalized_url) — indexed for dedupe.
    __table_args__ = (Index("ix_endpoints_identity", "asset_id", "normalized_url"),)

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    asset_id: Mapped[int] = mapped_column(ForeignKey("assets.id"), nullable=False)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scans.id"), nullable=False, index=True)
    url: Mapped[str] = mapped_column(String(2048), nullable=False)
    # Canonical form used for deduplication. See lynexpt/dedup/endpoints.py
    # for the exact normalization rules.
    normalized_url: Mapped[str | None] = mapped_column(String(2048), nullable=True)
    path: Mapped[str | None] = mapped_column(String(2048))
    method: Mapped[str | None] = mapped_column(String(10))
    status_code: Mapped[int | None] = mapped_column(Integer)
    content_length: Mapped[int | None] = mapped_column(Integer)
    content_type: Mapped[str | None] = mapped_column(String(255))
    title: Mapped[str | None] = mapped_column(String(512))
    redirect_url: Mapped[str | None] = mapped_column(String(2048))
    technologies: Mapped[str | None] = mapped_column(Text)
    web_server: Mapped[str | None] = mapped_column(String(255))
    tls_info: Mapped[str | None] = mapped_column(Text)

    asset: Mapped["Asset"] = relationship("Asset", back_populates="endpoints")
    findings: Mapped[list["Finding"]] = relationship("Finding", back_populates="endpoint")
    observations: Mapped[list["Observation"]] = relationship(
        "Observation", back_populates="endpoint"
    )
