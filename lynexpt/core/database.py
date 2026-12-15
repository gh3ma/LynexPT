from collections.abc import AsyncGenerator

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from lynexpt.core.config import get_settings
from lynexpt.models.base import Base

settings = get_settings()

engine = create_async_engine(settings.database_url, echo=False)
async_session_factory = async_sessionmaker(engine, expire_on_commit=False)


async def _migrate_columns() -> None:
    """
    Apply additive column changes to existing tables.
    SQLite supports ADD COLUMN but not column modification.
    We catch the error that occurs when the column already exists.
    create_all() handles new tables; this handles new columns on existing tables.
    """
    stmts = [
        # Phase 0: Scan workflow
        "ALTER TABLE scans ADD COLUMN profile VARCHAR(20) DEFAULT 'balanced'",
        "ALTER TABLE scans ADD COLUMN current_stage VARCHAR(50)",
        "ALTER TABLE scans ADD COLUMN config_id INTEGER REFERENCES scan_configurations(id)",
        "ALTER TABLE scan_stages ADD COLUMN status_interrupted VARCHAR(1)",
        # Phase A: Domain model correction — new columns on findings
        "ALTER TABLE findings ADD COLUMN nb_occurrences INTEGER DEFAULT 1",
        "ALTER TABLE findings ADD COLUMN original_finding_id INTEGER REFERENCES findings(id)",
        # Phase D: Artifact + evidence hardening
        "ALTER TABLE raw_artifacts ADD COLUMN retention_days INTEGER",
        "ALTER TABLE raw_artifacts ADD COLUMN truncated BOOLEAN DEFAULT 0",
        "ALTER TABLE raw_artifacts ADD COLUMN original_size_bytes INTEGER",
        "ALTER TABLE evidence ADD COLUMN artifact_id INTEGER REFERENCES raw_artifacts(id)",
        "ALTER TABLE evidence ADD COLUMN artifact_offset INTEGER",
        "ALTER TABLE evidence ADD COLUMN artifact_length INTEGER",
        "ALTER TABLE evidence ADD COLUMN redacted BOOLEAN DEFAULT 1",
        "ALTER TABLE evidence ADD COLUMN truncated BOOLEAN DEFAULT 0",
        "ALTER TABLE evidence ADD COLUMN original_size INTEGER",
        "ALTER TABLE evidence ADD COLUMN validated BOOLEAN DEFAULT 0",
        # Phase E: deduplication. Pre-Phase-E findings keep NULL fingerprint_algo,
        # which excludes them from modern dedupe without rewriting them.
        "ALTER TABLE findings ADD COLUMN fingerprint_algo VARCHAR(32)",
        "ALTER TABLE endpoints ADD COLUMN normalized_url VARCHAR(2048)",
        "ALTER TABLE observations ADD COLUMN identity_hash VARCHAR(64)",
        "ALTER TABLE evidence ADD COLUMN content_hash VARCHAR(64)",
        "CREATE INDEX IF NOT EXISTS ix_findings_identity ON findings(target_id, fingerprint, fingerprint_algo)",
        "CREATE INDEX IF NOT EXISTS ix_findings_scan_id ON findings(scan_id)",
        "CREATE INDEX IF NOT EXISTS ix_findings_tool ON findings(tool)",
        "CREATE INDEX IF NOT EXISTS ix_findings_original_finding_id ON findings(original_finding_id)",
        "CREATE INDEX IF NOT EXISTS ix_services_identity ON services(asset_id, protocol, port)",
        "CREATE INDEX IF NOT EXISTS ix_endpoints_identity ON endpoints(asset_id, normalized_url)",
        "CREATE INDEX IF NOT EXISTS ix_observations_identity ON observations(scan_id, identity_hash)",
        "CREATE INDEX IF NOT EXISTS ix_evidence_identity ON evidence(finding_id, content_hash)",
        # Nmap scan-quality warnings (profile/quality fix).
        "ALTER TABLE scan_stages ADD COLUMN quality_warning TEXT",
    ]
    async with engine.begin() as conn:
        for stmt in stmts:
            try:
                await conn.execute(text(stmt))
            except Exception:
                pass  # Column already exists or table doesn't exist yet


async def init_db() -> None:
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    await _migrate_columns()


async def get_session() -> AsyncGenerator[AsyncSession, None]:
    async with async_session_factory() as session:
        yield session
