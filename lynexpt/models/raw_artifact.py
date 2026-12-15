import enum
from datetime import datetime

from sqlalchemy import Boolean, DateTime, Enum, Float, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from lynexpt.models.base import Base


class ArtifactFormat(str, enum.Enum):
    JSONL = "jsonl"
    XML = "xml"
    JSON = "json"
    TEXT = "text"


class RawArtifact(Base):
    """
    Metadata record for a raw scanner output file retained on disk.

    Content lives in the file at `file_path`, which is stored RELATIVE to the
    configured artifact root so the tree stays relocatable. `sha256` and
    `size_bytes` make the artifact verifiable: an artifact that fails
    verification is never re-parsed.
    """

    __tablename__ = "raw_artifacts"

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scans.id"), nullable=False)
    tool: Mapped[str] = mapped_column(String(100), nullable=False)
    artifact_format: Mapped[ArtifactFormat] = mapped_column(Enum(ArtifactFormat), nullable=False)
    file_path: Mapped[str | None] = mapped_column(String(1024))
    sha256: Mapped[str | None] = mapped_column(String(64))
    size_bytes: Mapped[int | None] = mapped_column(Integer)
    target: Mapped[str | None] = mapped_column(String(512))
    command: Mapped[str | None] = mapped_column(Text)
    exit_code: Mapped[int | None] = mapped_column(Integer)
    execution_time: Mapped[float | None] = mapped_column(Float)
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)

    # --- Phase D additions ---
    retention_days: Mapped[int | None] = mapped_column(Integer, nullable=True)
    # True when the stored file is a size-capped prefix of the tool's full output.
    truncated: Mapped[bool] = mapped_column(Boolean, default=False, nullable=True)
    # Byte size the tool actually produced, when it exceeded the storage cap.
    original_size_bytes: Mapped[int | None] = mapped_column(Integer, nullable=True)

    scan: Mapped["Scan"] = relationship("Scan", back_populates="raw_artifacts")  # noqa: F821
