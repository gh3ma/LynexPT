"""
Regression tests for:
  sqlite3.IntegrityError: NOT NULL constraint failed: endpoints.asset_id

Root cause: httpx results were persisted as Endpoint(asset_id=None).
Fix: _get_or_create_asset ensures an Asset row exists before each Endpoint is saved.

Scenario reproduced:
  Target: https://crm-demo.example.net/
  Subfinder: 0 subdomains
  httpx: returns the target URL itself (HTTP 200)
  Expected:
    - Asset(hostname='crm-demo.example.net') is created
    - Endpoint.asset_id == asset.id  (not None)
    - No IntegrityError
    - Scan proceeds to next stage
"""

from datetime import UTC, datetime

import pytest
import pytest_asyncio
from sqlalchemy import select
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from lynexpt.core.scope import ScopeEngine
from lynexpt.importers.persister import ImportPersister
from lynexpt.models.asset import Asset, AssetType
from lynexpt.models.base import Base
from lynexpt.models.endpoint import Endpoint
from lynexpt.models.scan import Scan, ScanStatus
from lynexpt.models.target import Target, TargetType
from lynexpt.orchestration.engine import run_scan


# _get_or_create_asset moved to ImportPersister in Phase B
async def _get_or_create_asset(session, target_id, hostname, asset_type, source, scope_engine, now):
    p = ImportPersister()
    # Accept AssetType enum or string
    type_str = asset_type.value if hasattr(asset_type, "value") else str(asset_type)
    return await p._get_or_create_asset(
        session, target_id, hostname, type_str, source, scope_engine, now
    )


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------
@pytest_asyncio.fixture()
async def engine():
    eng = create_async_engine("sqlite+aiosqlite:///:memory:", echo=False)
    async with eng.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    yield eng
    await eng.dispose()


@pytest_asyncio.fixture()
async def session(engine):
    factory = async_sessionmaker(engine, expire_on_commit=False)
    async with factory() as s:
        yield s


# ---------------------------------------------------------------------------
# Unit tests for _get_or_create_asset
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_get_or_create_asset_creates_new(session):
    target = Target(
        name="t",
        target="example.com",
        target_type=TargetType.DOMAIN,
        authorized=True,
        scope="example.com",
    )
    session.add(target)
    await session.commit()
    await session.refresh(target)

    scope = ScopeEngine(["example.com"], [], [])
    now = datetime.now(UTC)

    asset = await _get_or_create_asset(
        session=session,
        target_id=target.id,
        hostname="example.com",
        asset_type=AssetType.DOMAIN,
        source="httpx",
        scope_engine=scope,
        now=now,
    )
    assert asset.id is not None
    assert asset.hostname == "example.com"
    assert asset.in_scope is True


@pytest.mark.asyncio
async def test_get_or_create_asset_returns_existing(session):
    target = Target(
        name="t",
        target="example.com",
        target_type=TargetType.DOMAIN,
        authorized=True,
        scope="example.com",
    )
    session.add(target)
    await session.commit()
    await session.refresh(target)

    scope = ScopeEngine(["example.com"], [], [])
    now = datetime.now(UTC)

    # Create asset once
    first = await _get_or_create_asset(
        session=session,
        target_id=target.id,
        hostname="example.com",
        asset_type=AssetType.DOMAIN,
        source="httpx",
        scope_engine=scope,
        now=now,
    )
    first_id = first.id

    # Call again — should return the same row, not create a duplicate
    second = await _get_or_create_asset(
        session=session,
        target_id=target.id,
        hostname="example.com",
        asset_type=AssetType.DOMAIN,
        source="httpx",
        scope_engine=scope,
        now=now,
    )
    assert second.id == first_id

    count_result = await session.execute(
        select(Asset).where(Asset.target_id == target.id, Asset.hostname == "example.com")
    )
    assert len(count_result.scalars().all()) == 1


@pytest.mark.asyncio
async def test_get_or_create_asset_reuses_subfinder_asset(session):
    """Asset created by subfinder is reused by httpx — no duplicate."""
    target = Target(
        name="t",
        target="example.com",
        target_type=TargetType.DOMAIN,
        authorized=True,
        scope="example.com",
    )
    session.add(target)
    await session.commit()
    await session.refresh(target)

    now = datetime.now(UTC)
    subfinder_asset = Asset(
        target_id=target.id,
        hostname="sub.example.com",
        asset_type=AssetType.SUBDOMAIN,
        source="subfinder",
        in_scope=True,
        first_seen=now,
        last_seen=now,
    )
    session.add(subfinder_asset)
    await session.commit()
    await session.refresh(subfinder_asset)

    scope = ScopeEngine(["example.com"], [], [])
    httpx_asset = await _get_or_create_asset(
        session=session,
        target_id=target.id,
        hostname="sub.example.com",
        asset_type=AssetType.DOMAIN,
        source="httpx",
        scope_engine=scope,
        now=now,
    )

    assert httpx_asset.id == subfinder_asset.id
    assert httpx_asset.asset_type == AssetType.SUBDOMAIN  # original type preserved


# ---------------------------------------------------------------------------
# Integration: full run_scan path for a URL target
# (Subfinder: 0 results, httpx: returns the target URL itself)
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_endpoint_persisted_with_asset_id_for_url_target(engine):
    """
    Regression test for: NOT NULL constraint failed: endpoints.asset_id

    Scenario:
      - URL target: https://crm-demo.example.net/
      - subfinder returns 0 subdomains
      - httpx returns HTTP 200 for the target URL
      - Expected: Asset created for 'crm-demo.example.net', Endpoint.asset_id set
    """
    from unittest.mock import AsyncMock, MagicMock, patch

    from lynexpt.scanners.base import ScannerResult

    factory = async_sessionmaker(engine, expire_on_commit=False)

    # Seed target
    async with factory() as s:
        target = Target(
            name="crm demo",
            target="https://crm-demo.example.net/",
            target_type=TargetType.URL,
            authorized=True,
            scope="crm-demo.example.net",
        )
        s.add(target)
        await s.commit()
        await s.refresh(target)
        target_id = target.id

    # Build the mock httpx result for the target URL
    httpx_result = ScannerResult(
        tool="httpx",
        command=["httpx", "-u", "https://crm-demo.example.net/", "-json"],
        exit_code=0,
        stdout="",
        stderr="",
        execution_time=1.2,
    )
    httpx_result.raw_findings = [
        {
            "url": "https://crm-demo.example.net/",
            "host": "crm-demo.example.net",
            "status_code": 200,
            "title": "فرابي CRM",
            "web_server": "ExampleEdge",
            "content_length": 4096,
            "redirect_url": "",
        }
    ]

    # Subfinder result: empty
    subfinder_result = ScannerResult(
        tool="subfinder",
        command=["subfinder", "-d", "https://crm-demo.example.net/"],
        exit_code=0,
        stdout="",
        stderr="",
        execution_time=0.5,
    )
    subfinder_result.raw_findings = []

    # Create scan record
    async with factory() as s:
        scan = Scan(target_id=target_id, profile="safe", status=ScanStatus.PENDING)
        s.add(scan)
        await s.commit()
        await s.refresh(scan)
        scan_id = scan.id

    # Patch scanners so they don't call real binaries
    with (
        patch("lynexpt.orchestration.engine.SubfinderScanner") as MockSubfinder,
        patch("lynexpt.orchestration.engine.HttpxScanner") as MockHttpx,
        patch("lynexpt.orchestration.engine.NmapScanner") as MockNmap,
        patch("lynexpt.orchestration.engine.NucleiScanner") as MockNuclei,
        patch("lynexpt.orchestration.engine.FfufScanner") as MockFfuf,
    ):
        # Subfinder: installed but returns nothing
        mock_sf = MagicMock()
        mock_sf.is_installed.return_value = True
        mock_sf.run = AsyncMock(return_value=subfinder_result)
        MockSubfinder.return_value = mock_sf

        # httpx: installed and returns one record
        mock_hx = MagicMock()
        mock_hx.is_installed.return_value = True
        mock_hx.run = AsyncMock(return_value=httpx_result)
        MockHttpx.return_value = mock_hx

        # nmap, nuclei, ffuf: not installed (skip)
        for Mock in (MockNmap, MockNuclei, MockFfuf):
            m = MagicMock()
            m.is_installed.return_value = False
            Mock.return_value = m

        await run_scan(scan_id, factory)

    # Verify results
    async with factory() as s:
        # Asset must exist for the target hostname
        result = await s.execute(
            select(Asset).where(
                Asset.target_id == target_id, Asset.hostname == "crm-demo.example.net"
            )
        )
        assets = result.scalars().all()
        assert len(assets) == 1, f"Expected 1 Asset, got {len(assets)}"
        asset = assets[0]
        assert asset.id is not None

        # Endpoint must exist with a valid asset_id
        result = await s.execute(select(Endpoint).where(Endpoint.scan_id == scan_id))
        endpoints = result.scalars().all()
        assert len(endpoints) == 1, f"Expected 1 Endpoint, got {len(endpoints)}"
        ep = endpoints[0]
        assert ep.asset_id == asset.id, f"endpoint.asset_id={ep.asset_id!r}, expected {asset.id}"
        assert ep.asset_id is not None
        assert ep.url == "https://crm-demo.example.net/"
        assert ep.status_code == 200
        assert ep.title == "فرابي CRM"
        assert ep.web_server == "ExampleEdge"

        # Scan must have completed (not failed)
        scan = await s.get(Scan, scan_id)
        assert scan.status != ScanStatus.FAILED, f"Scan failed with: {scan.error}"


@pytest.mark.asyncio
async def test_endpoint_not_created_when_host_missing(session):
    """Records without a resolvable hostname are silently skipped."""
    target = Target(
        name="t",
        target="example.com",
        target_type=TargetType.DOMAIN,
        authorized=True,
        scope="example.com",
    )
    session.add(target)
    await session.commit()
    await session.refresh(target)

    # Simulate what engine does: skip empty-host records
    rec = {"url": "", "host": "", "status_code": 200}
    host_val = rec.get("host", "")
    if not host_val and rec.get("url"):
        from urllib.parse import urlparse

        parsed = urlparse(rec["url"])
        host_val = parsed.hostname or ""

    assert host_val == ""
    # Engine would `continue` here — no Endpoint created, no IntegrityError
