import enum

from sqlalchemy import Boolean, Enum, ForeignKey, Index, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from lynexpt.models.base import Base, TimestampMixin


class EvidenceType(str, enum.Enum):
    HTTP_REQUEST = "http_request"
    HTTP_RESPONSE = "http_response"
    MATCHED_TEXT = "matched_text"
    EXTRACTED_VALUE = "extracted_value"
    SERVICE_BANNER = "service_banner"
    TOOL_OUTPUT_REFERENCE = "tool_output_reference"
    CURL_COMMAND = "curl_command"
    POC_OUTPUT = "poc_output"
    SCREENSHOT_REFERENCE = "screenshot_reference"
    METADATA = "metadata"
    OTHER = "other"

    # Retained so rows written before Phase D still load.
    SCANNER_OUTPUT = "scanner_output"
    MATCHED_STRING = "matched_string"


class Evidence(Base, TimestampMixin):
    """
    Proof supporting a Finding.

    `content` holds a redacted, size-bounded excerpt for display. The complete,
    unmodified output lives in the RawArtifact referenced by `artifact_id` —
    large request/response bodies are never duplicated across rows.

    Confidence note: the presence of an Evidence row means the scanner reported
    and captured something. It does NOT mean the finding was independently
    validated. Machine-captured evidence and human-validated proof are different
    claims; `validated` records which one this is.
    """

    __tablename__ = "evidence"
    # Evidence identity is (finding_id, content_hash) — indexed for dedupe.
    __table_args__ = (Index("ix_evidence_identity", "finding_id", "content_hash"),)

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    finding_id: Mapped[int] = mapped_column(ForeignKey("findings.id"), nullable=False)
    evidence_type: Mapped[EvidenceType] = mapped_column(Enum(EvidenceType), nullable=False)
    title: Mapped[str | None] = mapped_column(String(255))
    content: Mapped[str | None] = mapped_column(Text)
    source: Mapped[str | None] = mapped_column(String(100))

    # --- Phase D additions ---
    artifact_id: Mapped[int | None] = mapped_column(ForeignKey("raw_artifacts.id"), nullable=True)
    # Locate this evidence within the referenced artifact without copying it.
    artifact_offset: Mapped[int | None] = mapped_column(Integer, nullable=True)
    artifact_length: Mapped[int | None] = mapped_column(Integer, nullable=True)
    # True when `content` was redacted before storage.
    redacted: Mapped[bool] = mapped_column(Boolean, default=True, nullable=True)
    # True when `content` is a truncated excerpt of a larger original.
    truncated: Mapped[bool] = mapped_column(Boolean, default=False, nullable=True)
    # Byte length of the original content before truncation.
    original_size: Mapped[int | None] = mapped_column(Integer, nullable=True)
    # False = scanner-reported capture. True = independently validated proof.
    validated: Mapped[bool] = mapped_column(Boolean, default=False, nullable=True)
    # Full SHA-256 of (type + normalized content + artifact ref).
    content_hash: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)

    finding: Mapped["Finding"] = relationship("Finding", back_populates="evidence")  # noqa: F821
    artifact: Mapped["RawArtifact | None"] = relationship("RawArtifact")  # noqa: F821
