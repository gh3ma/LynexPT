"""
Tests for scan workflow improvements:
- Scan creation with profiles
- ScanConfiguration persistence
- Duplicate scan guard
- Invalid stage_config rejection
- Interrupted scan recovery
- Re-run after completion
- Profile badge data
"""

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from lynexpt.core.database import get_session
from lynexpt.core.profiles import (
    PROFILE_DESCRIPTIONS,
    get_profile_settings,
    validate_stage_config,
)
from lynexpt.main import app
from lynexpt.models.base import Base
from lynexpt.models.scan import Scan, ScanStatus
from lynexpt.models.target import Target, TargetType


# ---------------------------------------------------------------------------
# In-memory test DB fixture
# ---------------------------------------------------------------------------
@pytest.fixture()
def anyio_backend():
    return "asyncio"


@pytest_asyncio.fixture()
async def async_engine():
    engine = create_async_engine("sqlite+aiosqlite:///:memory:", echo=False)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    yield engine
    await engine.dispose()


@pytest_asyncio.fixture()
async def db_session(async_engine):
    factory = async_sessionmaker(async_engine, expire_on_commit=False)
    async with factory() as session:
        yield session


@pytest_asyncio.fixture()
async def client(db_session, async_engine):
    async def override():
        yield db_session

    # Replace run_scan with a no-op so background tasks don't actually start scanners.
    import lynexpt.orchestration.engine as engine_module

    async def _noop_run_scan(scan_id, session_factory):
        pass

    _orig_run_scan = engine_module.run_scan
    engine_module.run_scan = _noop_run_scan

    app.dependency_overrides[get_session] = override
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as c:
        yield c
    app.dependency_overrides.clear()
    engine_module.run_scan = _orig_run_scan


@pytest_asyncio.fixture()
async def authorized_target(db_session):
    t = Target(
        name="workflow test",
        target="example.com",
        target_type=TargetType.DOMAIN,
        authorized=True,
        scope="example.com",
    )
    db_session.add(t)
    await db_session.commit()
    await db_session.refresh(t)
    return t


# ---------------------------------------------------------------------------
# Profile helper tests (pure unit, no DB)
# ---------------------------------------------------------------------------
class TestProfileDefaults:
    def test_safe_profile_has_nuclei_rate_10(self):
        s = get_profile_settings("safe")
        assert s["nuclei"]["rate_limit"] == 10

    def test_safe_profile_disables_ffuf(self):
        s = get_profile_settings("safe")
        assert s["ffuf"]["enabled"] is False

    def test_balanced_profile_has_nuclei_rate_150(self):
        s = get_profile_settings("balanced")
        assert s["nuclei"]["rate_limit"] == 150

    def test_deep_profile_has_nuclei_rate_300(self):
        s = get_profile_settings("deep")
        assert s["nuclei"]["rate_limit"] == 300

    def test_overrides_merge_onto_balanced(self):
        overrides = {"nuclei": {"rate_limit": 50}}
        s = get_profile_settings("balanced", overrides)
        assert s["nuclei"]["rate_limit"] == 50
        assert s["nuclei"]["enabled"] is True  # not overridden

    def test_unknown_profile_falls_back_to_balanced(self):
        s = get_profile_settings("nonexistent")
        assert s["nuclei"]["rate_limit"] == 150

    def test_profile_descriptions_present(self):
        for key in ("safe", "balanced", "deep", "custom"):
            assert key in PROFILE_DESCRIPTIONS


class TestValidateStageConfig:
    def test_valid_config_returns_no_errors(self):
        assert validate_stage_config({"nuclei": {"rate_limit": 100}}) == []

    def test_nuclei_rate_too_high(self):
        errs = validate_stage_config({"nuclei": {"rate_limit": 9999}})
        assert any("nuclei.rate_limit" in e for e in errs)

    def test_nuclei_rate_zero_rejected(self):
        errs = validate_stage_config({"nuclei": {"rate_limit": 0}})
        assert any("nuclei.rate_limit" in e for e in errs)

    def test_ffuf_threads_too_high(self):
        errs = validate_stage_config({"ffuf": {"threads": 200}})
        assert any("ffuf.threads" in e for e in errs)

    def test_ffuf_rate_too_high(self):
        errs = validate_stage_config({"ffuf": {"rate_limit": 600}})
        assert any("ffuf.rate_limit" in e for e in errs)

    def test_nmap_bad_port_profile(self):
        errs = validate_stage_config({"nmap": {"port_profile": "all"}})
        assert any("nmap.port_profile" in e for e in errs)

    def test_nmap_valid_port_profile(self):
        for p in ("common", "top100", "top1000"):
            assert validate_stage_config({"nmap": {"port_profile": p}}) == []


# ---------------------------------------------------------------------------
# API integration tests
# ---------------------------------------------------------------------------
@pytest.mark.anyio
class TestScanCreationWithProfile:
    async def test_create_scan_stores_profile(self, client, authorized_target):
        resp = await client.post(
            "/api/v1/scans/",
            json={
                "target_id": authorized_target.id,
                "profile": "safe",
            },
        )
        assert resp.status_code == 201
        assert resp.json()["profile"] == "safe"

    async def test_create_scan_default_profile_is_balanced(self, client, authorized_target):
        resp = await client.post(
            "/api/v1/scans/",
            json={
                "target_id": authorized_target.id,
            },
        )
        assert resp.status_code == 201
        assert resp.json()["profile"] == "balanced"

    async def test_create_scan_with_invalid_stage_config(self, client, authorized_target):
        resp = await client.post(
            "/api/v1/scans/",
            json={
                "target_id": authorized_target.id,
                "profile": "custom",
                "stage_config": {"nuclei": {"rate_limit": 99999}},
            },
        )
        assert resp.status_code == 422

    async def test_create_scan_with_valid_custom_config(self, client, authorized_target):
        resp = await client.post(
            "/api/v1/scans/",
            json={
                "target_id": authorized_target.id,
                "profile": "custom",
                "stage_config": {"nuclei": {"rate_limit": 50, "enabled": True}},
            },
        )
        assert resp.status_code == 201


@pytest.mark.anyio
class TestDuplicateScanGuard:
    async def test_duplicate_scan_blocked_when_running(self, client, authorized_target, db_session):
        # Seed a running scan directly into DB
        existing = Scan(
            target_id=authorized_target.id, status=ScanStatus.RUNNING, profile="balanced"
        )
        db_session.add(existing)
        await db_session.commit()

        resp = await client.post("/api/v1/scans/", json={"target_id": authorized_target.id})
        assert resp.status_code == 409
        assert "active" in resp.json()["detail"].lower()

    async def test_duplicate_scan_blocked_when_pending(self, client, authorized_target, db_session):
        existing = Scan(
            target_id=authorized_target.id, status=ScanStatus.PENDING, profile="balanced"
        )
        db_session.add(existing)
        await db_session.commit()

        resp = await client.post("/api/v1/scans/", json={"target_id": authorized_target.id})
        assert resp.status_code == 409

    async def test_scan_allowed_after_previous_completed(
        self, client, authorized_target, db_session
    ):
        completed = Scan(
            target_id=authorized_target.id, status=ScanStatus.COMPLETED, profile="balanced"
        )
        db_session.add(completed)
        await db_session.commit()

        resp = await client.post("/api/v1/scans/", json={"target_id": authorized_target.id})
        assert resp.status_code == 201

    async def test_scan_allowed_after_previous_failed(self, client, authorized_target, db_session):
        failed = Scan(target_id=authorized_target.id, status=ScanStatus.FAILED, profile="balanced")
        db_session.add(failed)
        await db_session.commit()

        resp = await client.post("/api/v1/scans/", json={"target_id": authorized_target.id})
        assert resp.status_code == 201


@pytest.mark.anyio
class TestInterruptedRecovery:
    async def test_recovery_marks_running_scan_interrupted(
        self, db_session, async_engine, authorized_target
    ):
        from lynexpt.orchestration.recovery import recover_interrupted_scans

        orphan = Scan(target_id=authorized_target.id, status=ScanStatus.RUNNING, profile="balanced")
        db_session.add(orphan)
        await db_session.commit()
        await db_session.refresh(orphan)

        factory = async_sessionmaker(async_engine, expire_on_commit=False)
        count = await recover_interrupted_scans(factory)

        assert count == 1
        await db_session.refresh(orphan)
        assert orphan.status == ScanStatus.INTERRUPTED

    async def test_recovery_marks_pending_scan_interrupted(
        self, db_session, async_engine, authorized_target
    ):
        from lynexpt.orchestration.recovery import recover_interrupted_scans

        orphan = Scan(target_id=authorized_target.id, status=ScanStatus.PENDING, profile="balanced")
        db_session.add(orphan)
        await db_session.commit()
        await db_session.refresh(orphan)

        factory = async_sessionmaker(async_engine, expire_on_commit=False)
        count = await recover_interrupted_scans(factory)

        assert count == 1

    async def test_recovery_skips_completed_scans(
        self, db_session, async_engine, authorized_target
    ):
        from lynexpt.orchestration.recovery import recover_interrupted_scans

        done = Scan(target_id=authorized_target.id, status=ScanStatus.COMPLETED, profile="balanced")
        db_session.add(done)
        await db_session.commit()

        factory = async_sessionmaker(async_engine, expire_on_commit=False)
        count = await recover_interrupted_scans(factory)

        assert count == 0
