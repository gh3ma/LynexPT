import enum
import json

from sqlalchemy import String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from lynexpt.models.base import Base, TimestampMixin


class ScanProfile(str, enum.Enum):
    SAFE = "safe"
    BALANCED = "balanced"
    DEEP = "deep"
    CUSTOM = "custom"


class ScanConfiguration(Base, TimestampMixin):
    __tablename__ = "scan_configurations"

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    profile: Mapped[str] = mapped_column(String(20), default="balanced", nullable=False)
    settings_json: Mapped[str | None] = mapped_column(Text)

    scans: Mapped[list["Scan"]] = relationship("Scan", back_populates="config")  # noqa: F821

    @property
    def settings(self) -> dict:
        if self.settings_json:
            return json.loads(self.settings_json)
        return {}

    @settings.setter
    def settings(self, value: dict):
        self.settings_json = json.dumps(value)
