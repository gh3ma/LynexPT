import enum
from datetime import datetime

from sqlalchemy import DateTime, Enum, ForeignKey, Index, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from lynexpt.models.base import Base


class ObservationType(str, enum.Enum):
    OPEN_PORT = "open_port"
    TECHNOLOGY = "technology"
    HTTP_ENDPOINT = "http_endpoint"
    REDIRECT = "redirect"
    MISSING_HEADER = "missing_header"
    SERVER_BANNER = "server_banner"
    SUBDOMAIN = "subdomain"
    CONTENT_EXPOSURE = "content_exposure"
    DNS_RECORD = "dns_record"
    TLS_INFO = "tls_info"
    INFO_DISCLOSURE = "info_disclosure"
    CUSTOM = "custom"


class Observation(Base):
    __tablename__ = "observations"
    # Observation identity is semantic per type; see lynexpt/dedup/observations.py.
    __table_args__ = (Index("ix_observations_identity", "scan_id", "identity_hash"),)

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scans.id"), nullable=False)
    asset_id: Mapped[int | None] = mapped_column(ForeignKey("assets.id"), nullable=True)
    service_id: Mapped[int | None] = mapped_column(ForeignKey("services.id"), nullable=True)
    endpoint_id: Mapped[int | None] = mapped_column(ForeignKey("endpoints.id"), nullable=True)

    tool: Mapped[str] = mapped_column(String(100), nullable=False)
    observation_type: Mapped[ObservationType] = mapped_column(Enum(ObservationType), nullable=False)
    title: Mapped[str] = mapped_column(String(512), nullable=False)
    description: Mapped[str | None] = mapped_column(Text)
    confidence: Mapped[str] = mapped_column(String(20), default="high")
    raw_reference: Mapped[str | None] = mapped_column(Text)
    # Full SHA-256 semantic identity, computed by the dedup layer.
    identity_hash: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)

    first_seen: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    last_seen: Mapped[datetime] = mapped_column(DateTime, nullable=False)

    scan: Mapped["Scan"] = relationship("Scan", back_populates="observations")  # noqa: F821
    asset: Mapped["Asset | None"] = relationship("Asset", back_populates="observations")  # noqa: F821
    service: Mapped["Service | None"] = relationship("Service", back_populates="observations")  # noqa: F821
    endpoint: Mapped["Endpoint | None"] = relationship("Endpoint", back_populates="observations")  # noqa: F821
