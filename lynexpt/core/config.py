from functools import lru_cache
from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    database_url: str = "sqlite+aiosqlite:///./data/lynexpt.db"
    scan_timeout: int = 3600
    max_concurrent_scans: int = 3

    nuclei_path: str = "nuclei"
    nmap_path: str = "nmap"
    subfinder_path: str = "subfinder"
    httpx_path: str = "httpx"
    ffuf_path: str = "ffuf"

    data_directory: Path = Path("./data")
    report_directory: Path = Path("./reports")
    artifacts_directory: Path = Path("./data/artifacts")

    # Artifact storage limits. Content above max_artifact_bytes is stored
    # truncated and flagged; content above the hard limit is refused outright.
    max_artifact_bytes: int = 50 * 1024 * 1024  # 50 MB
    artifact_hard_limit_bytes: int = 500 * 1024 * 1024  # 500 MB
    # Bounds only the DB-stored display excerpt, never the artifact on disk.
    max_evidence_excerpt_bytes: int = 16 * 1024  # 16 KB
    artifact_retention_days: int = 30

    log_level: str = "INFO"
    host: str = "127.0.0.1"
    port: int = 8000

    # Host header allow-list for the web UI/API (comma-separated). LynexPT has
    # no user authentication and is designed for local, single-user use; this
    # list blocks DNS-rebinding attacks in which a remote web page resolves its
    # own domain to 127.0.0.1 to drive the local API. Only add names you control.
    allowed_hosts: str = "127.0.0.1,localhost"

    # --- Agentic finding validation (opt-in; disabled unless a profile
    # enables it AND a provider key is present) ---
    agent_provider: str = "anthropic"  # "anthropic" | "openai"
    agent_model: str | None = None  # provider default if unset
    anthropic_api_key: str | None = None
    openai_api_key: str | None = None
    # Hard cap on tool calls per finding validation, regardless of profile.
    # Exists so a misconfigured profile can never turn into an unbounded loop
    # against a live target.
    agent_max_tool_calls: int = 8
    agent_tool_timeout_seconds: int = 15

    @property
    def allowed_host_list(self) -> list[str]:
        return [h.strip().lower() for h in self.allowed_hosts.split(",") if h.strip()]

    @property
    def sync_database_url(self) -> str:
        return self.database_url.replace("aiosqlite", "pysqlite").replace("+aiosqlite", "")


@lru_cache
def get_settings() -> Settings:
    return Settings()
