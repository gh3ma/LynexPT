import enum
from datetime import datetime
from typing import TYPE_CHECKING

from sqlalchemy import DateTime, Enum, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from lynexpt.models.base import Base, TimestampMixin

if TYPE_CHECKING:
    from lynexpt.models.finding import Finding
    from lynexpt.models.observation import Observation
    from lynexpt.models.raw_artifact import RawArtifact
    from lynexpt.models.scan_configuration import ScanConfiguration
    from lynexpt.models.scan_log import ScanLog
    from lynexpt.models.target import Target


class ScanStatus(str, enum.Enum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"
    INTERRUPTED = "interrupted"


class StageStatus(str, enum.Enum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    SKIPPED = "skipped"
    INTERRUPTED = "interrupted"
    CANCELLED = "cancelled"


class Scan(Base, TimestampMixin):
    __tablename__ = "scans"

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    target_id: Mapped[int] = mapped_column(ForeignKey("targets.id"), nullable=False)
    status: Mapped[ScanStatus] = mapped_column(Enum(ScanStatus), default=ScanStatus.PENDING)
    profile: Mapped[str] = mapped_column(String(20), default="balanced", nullable=True)
    current_stage: Mapped[str | None] = mapped_column(String(50))
    config_id: Mapped[int | None] = mapped_column(ForeignKey("scan_configurations.id"))
    started_at: Mapped[datetime | None] = mapped_column(DateTime)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime)
    error: Mapped[str | None] = mapped_column(Text)

    target: Mapped["Target"] = relationship("Target", back_populates="scans")
    config: Mapped["ScanConfiguration | None"] = relationship(
        "ScanConfiguration", back_populates="scans"
    )
    stages: Mapped[list["ScanStage"]] = relationship(
        "ScanStage", back_populates="scan", cascade="all, delete-orphan"
    )
    findings: Mapped[list["Finding"]] = relationship(
        "Finding", back_populates="scan", cascade="all, delete-orphan"
    )
    logs: Mapped[list["ScanLog"]] = relationship(
        "ScanLog", back_populates="scan", cascade="all, delete-orphan"
    )
    observations: Mapped[list["Observation"]] = relationship(
        "Observation", back_populates="scan", cascade="all, delete-orphan"
    )
    raw_artifacts: Mapped[list["RawArtifact"]] = relationship(
        "RawArtifact", back_populates="scan", cascade="all, delete-orphan"
    )


class ScanStage(Base, TimestampMixin):
    __tablename__ = "scan_stages"

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scans.id"), nullable=False)
    name: Mapped[str] = mapped_column(String(100), nullable=False)
    tool: Mapped[str | None] = mapped_column(String(100))
    status: Mapped[StageStatus] = mapped_column(Enum(StageStatus), default=StageStatus.PENDING)
    started_at: Mapped[datetime | None] = mapped_column(DateTime)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime)
    exit_code: Mapped[int | None] = mapped_column(Integer)
    stdout: Mapped[str | None] = mapped_column(Text)
    stderr: Mapped[str | None] = mapped_column(Text)
    error: Mapped[str | None] = mapped_column(Text)
    # Scan-quality warning, e.g. output consistent with TCP interception.
    # Distinct from `error`: the stage succeeded, but its results are suspect.
    quality_warning: Mapped[str | None] = mapped_column(Text, nullable=True)
    execution_time: Mapped[float | None]

    scan: Mapped["Scan"] = relationship("Scan", back_populates="stages")
