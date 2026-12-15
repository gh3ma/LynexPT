import enum
from datetime import datetime
from typing import TYPE_CHECKING

from sqlalchemy import DateTime, Enum, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from lynexpt.models.base import Base, TimestampMixin

if TYPE_CHECKING:
    from lynexpt.models.asset import Asset
    from lynexpt.models.endpoint import Endpoint
    from lynexpt.models.evidence import Evidence
    from lynexpt.models.scan import Scan
    from lynexpt.models.target import Target


class Severity(str, enum.Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class Confidence(str, enum.Enum):
    CONFIRMED = "confirmed"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFORMATIONAL = "informational"


class FindingStatus(str, enum.Enum):
    OPEN = "open"
    CONFIRMED = "confirmed"
    FALSE_POSITIVE = "false_positive"
    RESOLVED = "resolved"


class Finding(Base, TimestampMixin):
    __tablename__ = "findings"

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    target_id: Mapped[int] = mapped_column(ForeignKey("targets.id"), nullable=False)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scans.id"), nullable=False, index=True)
    asset_id: Mapped[int | None] = mapped_column(ForeignKey("assets.id"), index=True)
    endpoint_id: Mapped[int | None] = mapped_column(ForeignKey("endpoints.id"))

    title: Mapped[str] = mapped_column(String(512), nullable=False)
    description: Mapped[str | None] = mapped_column(Text)
    severity: Mapped[Severity] = mapped_column(Enum(Severity), nullable=False)
    confidence: Mapped[Confidence] = mapped_column(Enum(Confidence), default=Confidence.MEDIUM)
    status: Mapped[FindingStatus] = mapped_column(Enum(FindingStatus), default=FindingStatus.OPEN)

    tool: Mapped[str] = mapped_column(String(100), nullable=False, index=True)
    tool_rule_id: Mapped[str | None] = mapped_column(String(255))
    host: Mapped[str | None] = mapped_column(String(512))
    url: Mapped[str | None] = mapped_column(String(2048))
    endpoint_path: Mapped[str | None] = mapped_column(String(2048))
    cve: Mapped[str | None] = mapped_column(String(50))
    cwe: Mapped[str | None] = mapped_column(String(50))
    matcher: Mapped[str | None] = mapped_column(String(255))
    template: Mapped[str | None] = mapped_column(String(512))
    # Full SHA-256 hex (64 chars) since Phase E. Indexed for dedupe lookups.
    fingerprint: Mapped[str | None] = mapped_column(String(64), index=True)
    # Algorithm that produced `fingerprint`. NULL marks a pre-Phase-E row,
    # which is excluded from dedupe rather than rewritten.
    fingerprint_algo: Mapped[str | None] = mapped_column(String(32), nullable=True, index=True)
    # On the canonical row: total detections across all scans. On an
    # occurrence row: always 1.
    nb_occurrences: Mapped[int] = mapped_column(Integer, default=1, nullable=True)
    # NULL on the canonical row; the canonical row id on an occurrence row.
    original_finding_id: Mapped[int | None] = mapped_column(
        ForeignKey("findings.id"), nullable=True, index=True
    )

    first_seen: Mapped[datetime | None] = mapped_column(DateTime)
    last_seen: Mapped[datetime | None] = mapped_column(DateTime)

    target: Mapped["Target"] = relationship("Target")
    scan: Mapped["Scan"] = relationship("Scan", back_populates="findings")
    asset: Mapped["Asset"] = relationship("Asset", back_populates="findings")
    endpoint: Mapped["Endpoint"] = relationship("Endpoint", back_populates="findings")
    evidence: Mapped[list["Evidence"]] = relationship(
        "Evidence", back_populates="finding", cascade="all, delete-orphan"
    )
