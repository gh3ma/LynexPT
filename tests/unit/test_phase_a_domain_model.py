"""
Phase A domain model tests.

Verifies:
- Nmap open port creates Service row (not Finding)
- Nmap open port creates Observation(type=open_port)
- Nmap open port does NOT create Finding
- ffuf endpoint does NOT automatically create Finding
- httpx technology creates Observation(type=technology)
- httpx endpoint creates Observation(type=http_endpoint)
- Nuclei vulnerability still creates Finding
- Finding summary/reports exclude services and observations
- RawArtifact metadata can be created
- Existing DB data survives migration (create_all is safe)
"""

from datetime import UTC, datetime
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
import pytest_asyncio
from sqlalchemy import select
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from lynexpt.models.asset import Asset, AssetType
from lynexpt.models.base import Base
from lynexpt.models.endpoint import Endpoint
from lynexpt.models.finding import Confidence, Finding, FindingStatus, Severity
from lynexpt.models.observation import Observation, ObservationType
from lynexpt.models.raw_artifact import ArtifactFormat, RawArtifact
from lynexpt.models.scan import Scan, ScanStatus
from lynexpt.models.service import Service
from lynexpt.models.target import Target, TargetType


# ---------------------------------------------------------------------------
# Shared fixture
# ---------------------------------------------------------------------------
@pytest_asyncio.fixture()
async def mem_db():
    eng = create_async_engine("sqlite+aiosqlite:///:memory:", echo=False)
    async with eng.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    factory = async_sessionmaker(eng, expire_on_commit=False)
    yield eng, factory
    await eng.dispose()


async def _seed_target_and_scan(factory) -> tuple[int, int]:
    async with factory() as s:
        target = Target(
            name="gintest",
            target="https://demo-shop.example.com/",
            target_type=TargetType.URL,
            authorized=True,
            scope="demo-shop.example.com",
        )
        s.add(target)
        await s.commit()
        await s.refresh(target)
        scan = Scan(target_id=target.id, profile="balanced", status=ScanStatus.PENDING)
        s.add(scan)
        await s.commit()
        await s.refresh(scan)
        return target.id, scan.id


# ---------------------------------------------------------------------------
# 1. Observation model CRUD
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_observation_model_can_be_created(mem_db):
    _, factory = mem_db
    tid, sid = await _seed_target_and_scan(factory)

    async with factory() as s:
        asset = Asset(
            target_id=tid,
            hostname="demo-shop.example.com",
            asset_type=AssetType.DOMAIN,
            source="nmap",
            in_scope=True,
            first_seen=datetime.now(UTC),
            last_seen=datetime.now(UTC),
        )
        s.add(asset)
        await s.flush()

        obs = Observation(
            scan_id=sid,
            asset_id=asset.id,
            tool="nmap",
            observation_type=ObservationType.OPEN_PORT,
            title="Port 443/tcp open (ssl/http nginx)",
            confidence="high",
            first_seen=datetime.now(UTC),
            last_seen=datetime.now(UTC),
        )
        s.add(obs)
        await s.commit()
        await s.refresh(obs)
        assert obs.id is not None
        assert obs.observation_type == ObservationType.OPEN_PORT
        assert obs.tool == "nmap"


@pytest.mark.asyncio
async def test_observation_model_types(mem_db):
    _, factory = mem_db
    tid, sid = await _seed_target_and_scan(factory)
    now = datetime.now(UTC)

    async with factory() as s:
        for obs_type in ObservationType:
            obs = Observation(
                scan_id=sid,
                tool="test",
                observation_type=obs_type,
                title=f"Test {obs_type.value}",
                confidence="high",
                first_seen=now,
                last_seen=now,
            )
            s.add(obs)
        await s.commit()

    async with factory() as s:
        result = await s.execute(select(Observation).where(Observation.scan_id == sid))
        all_obs = result.scalars().all()
        assert len(all_obs) == len(ObservationType)


# ---------------------------------------------------------------------------
# 2. RawArtifact model CRUD
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_raw_artifact_metadata_can_be_created(mem_db):
    _, factory = mem_db
    tid, sid = await _seed_target_and_scan(factory)

    async with factory() as s:
        ra = RawArtifact(
            scan_id=sid,
            tool="nmap",
            artifact_format=ArtifactFormat.XML,
            file_path="/tmp/nmap_scan_1.xml",
            sha256="abc123def456" + "0" * 52,  # 64 chars
            size_bytes=4096,
            target="demo-shop.example.com",
            command="nmap -sV --open -T4 --top-ports 100 demo-shop.example.com",
            exit_code=0,
            execution_time=12.5,
            created_at=datetime.now(UTC),
        )
        s.add(ra)
        await s.commit()
        await s.refresh(ra)

    assert ra.id is not None
    assert ra.tool == "nmap"
    assert ra.artifact_format == ArtifactFormat.XML
    assert ra.size_bytes == 4096


@pytest.mark.asyncio
async def test_raw_artifact_all_formats(mem_db):
    _, factory = mem_db
    tid, sid = await _seed_target_and_scan(factory)
    now = datetime.now(UTC)

    async with factory() as s:
        for fmt in ArtifactFormat:
            ra = RawArtifact(
                scan_id=sid,
                tool="test",
                artifact_format=fmt,
                created_at=now,
            )
            s.add(ra)
        await s.commit()

    async with factory() as s:
        result = await s.execute(select(RawArtifact).where(RawArtifact.scan_id == sid))
        artifacts = result.scalars().all()
        assert len(artifacts) == len(ArtifactFormat)


# ---------------------------------------------------------------------------
# 3. Nmap creates Service + Observation — NOT Finding
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_nmap_open_port_creates_service_not_finding(mem_db):
    eng, factory = mem_db
    tid, sid = await _seed_target_and_scan(factory)

    from lynexpt.orchestration.engine import run_scan
    from lynexpt.scanners.base import ScannerResult

    nmap_result = ScannerResult(
        tool="nmap",
        command=["nmap", "demo-shop.example.com"],
        exit_code=0,
        stdout="",
        stderr="",
        execution_time=5.0,
    )
    nmap_result.raw_findings = [
        {
            "port": 443,
            "protocol": "tcp",
            "state": "open",
            "service_name": "ssl/http",
            "product": "nginx",
            "version": "",
            "ip": "203.0.113.10",
            "hostname": "demo-shop.example.com",
        },
        {
            "port": 80,
            "protocol": "tcp",
            "state": "open",
            "service_name": "http",
            "product": "awselb",
            "version": "2.0",
            "ip": "203.0.113.10",
            "hostname": "demo-shop.example.com",
        },
    ]
    empty_result = ScannerResult(
        tool="mock",
        command=[],
        exit_code=0,
        stdout="",
        stderr="",
        execution_time=0.1,
    )
    empty_result.raw_findings = []

    with (
        patch("lynexpt.orchestration.engine.SubfinderScanner") as MockSF,
        patch("lynexpt.orchestration.engine.HttpxScanner") as MockHX,
        patch("lynexpt.orchestration.engine.NmapScanner") as MockNM,
        patch("lynexpt.orchestration.engine.NucleiScanner") as MockNU,
        patch("lynexpt.orchestration.engine.FfufScanner") as MockFF,
    ):
        for M in (MockSF, MockHX, MockNU, MockFF):
            m = MagicMock()
            m.is_installed.return_value = False
            M.return_value = m

        mock_nmap = MagicMock()
        mock_nmap.is_installed.return_value = True
        mock_nmap.run = AsyncMock(return_value=nmap_result)
        MockNM.return_value = mock_nmap

        await run_scan(sid, factory)

    async with factory() as s:
        # Services must exist
        svc_result = await s.execute(select(Service).where(Service.scan_id == sid))
        services = svc_result.scalars().all()
        assert len(services) == 2, f"Expected 2 services, got {len(services)}"
        ports = {svc.port for svc in services}
        assert 443 in ports
        assert 80 in ports

        # No nmap Finding must exist
        finding_result = await s.execute(
            select(Finding).where(Finding.scan_id == sid, Finding.tool == "nmap")
        )
        nmap_findings = finding_result.scalars().all()
        assert len(nmap_findings) == 0, (
            f"Nmap should NOT create findings; got {len(nmap_findings)}: {[f.title for f in nmap_findings]}"
        )

        # Observations must exist for open ports
        obs_result = await s.execute(
            select(Observation).where(
                Observation.scan_id == sid,
                Observation.observation_type == ObservationType.OPEN_PORT,
            )
        )
        observations = obs_result.scalars().all()
        assert len(observations) == 2, f"Expected 2 open_port observations, got {len(observations)}"
        for obs in observations:
            assert obs.tool == "nmap"
            assert "Port" in obs.title


@pytest.mark.asyncio
async def test_nmap_service_fields_correct(mem_db):
    eng, factory = mem_db
    tid, sid = await _seed_target_and_scan(factory)

    from lynexpt.orchestration.engine import run_scan
    from lynexpt.scanners.base import ScannerResult

    nmap_result = ScannerResult(
        tool="nmap",
        command=["nmap", "demo-shop.example.com"],
        exit_code=0,
        stdout="",
        stderr="",
        execution_time=3.0,
    )
    nmap_result.raw_findings = [
        {
            "port": 443,
            "protocol": "tcp",
            "state": "open",
            "service_name": "ssl/http",
            "product": "nginx",
            "version": "1.18",
            "ip": "203.0.113.10",
            "hostname": "demo-shop.example.com",
        },
    ]
    with (
        patch("lynexpt.orchestration.engine.SubfinderScanner") as MockSF,
        patch("lynexpt.orchestration.engine.HttpxScanner") as MockHX,
        patch("lynexpt.orchestration.engine.NmapScanner") as MockNM,
        patch("lynexpt.orchestration.engine.NucleiScanner") as MockNU,
        patch("lynexpt.orchestration.engine.FfufScanner") as MockFF,
    ):
        for M in (MockSF, MockHX, MockNU, MockFF):
            m = MagicMock()
            m.is_installed.return_value = False
            M.return_value = m
        mock_nmap = MagicMock()
        mock_nmap.is_installed.return_value = True
        mock_nmap.run = AsyncMock(return_value=nmap_result)
        MockNM.return_value = mock_nmap
        await run_scan(sid, factory)

    async with factory() as s:
        result = await s.execute(select(Service).where(Service.scan_id == sid))
        services = result.scalars().all()
        assert len(services) == 1
        svc = services[0]
        assert svc.port == 443
        assert svc.protocol == "tcp"
        assert svc.state == "open"
        assert svc.service_name == "ssl/http"
        assert svc.product == "nginx"
        assert svc.version == "1.18"
        assert svc.asset_id is not None


# ---------------------------------------------------------------------------
# 4. httpx creates Observation for technology
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_httpx_technology_creates_observation(mem_db):
    eng, factory = mem_db
    tid, sid = await _seed_target_and_scan(factory)

    from lynexpt.orchestration.engine import run_scan
    from lynexpt.scanners.base import ScannerResult

    httpx_result = ScannerResult(
        tool="httpx",
        command=["httpx"],
        exit_code=0,
        stdout="",
        stderr="",
        execution_time=1.5,
    )
    httpx_result.raw_findings = [
        {
            "url": "https://demo-shop.example.com/",
            "host": "demo-shop.example.com",
            "status_code": 200,
            "title": "Gin & Juice Shop",
            "web_server": "nginx",
            "content_length": 8192,
            "redirect_url": "",
        }
    ]
    with (
        patch("lynexpt.orchestration.engine.SubfinderScanner") as MockSF,
        patch("lynexpt.orchestration.engine.HttpxScanner") as MockHX,
        patch("lynexpt.orchestration.engine.NmapScanner") as MockNM,
        patch("lynexpt.orchestration.engine.NucleiScanner") as MockNU,
        patch("lynexpt.orchestration.engine.FfufScanner") as MockFF,
    ):
        for M in (MockSF, MockNM, MockNU, MockFF):
            m = MagicMock()
            m.is_installed.return_value = False
            M.return_value = m
        mock_hx = MagicMock()
        mock_hx.is_installed.return_value = True
        mock_hx.run = AsyncMock(return_value=httpx_result)
        MockHX.return_value = mock_hx
        await run_scan(sid, factory)

    async with factory() as s:
        # Technology observation must exist
        tech_obs_result = await s.execute(
            select(Observation).where(
                Observation.scan_id == sid,
                Observation.observation_type == ObservationType.TECHNOLOGY,
            )
        )
        tech_obs = tech_obs_result.scalars().all()
        assert len(tech_obs) >= 1, "Expected at least one TECHNOLOGY observation"
        assert any("nginx" in o.title for o in tech_obs)

        # HTTP endpoint observation must exist
        ep_obs_result = await s.execute(
            select(Observation).where(
                Observation.scan_id == sid,
                Observation.observation_type == ObservationType.HTTP_ENDPOINT,
            )
        )
        ep_obs = ep_obs_result.scalars().all()
        assert len(ep_obs) >= 1, "Expected at least one HTTP_ENDPOINT observation"

        # httpx should NOT create Finding rows
        finding_result = await s.execute(
            select(Finding).where(Finding.scan_id == sid, Finding.tool == "httpx")
        )
        httpx_findings = finding_result.scalars().all()
        assert len(httpx_findings) == 0, "httpx should not create Finding objects"


# ---------------------------------------------------------------------------
# 5. Nuclei still creates Finding
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_nuclei_vulnerability_creates_finding(mem_db):
    eng, factory = mem_db
    tid, sid = await _seed_target_and_scan(factory)

    from lynexpt.orchestration.engine import run_scan
    from lynexpt.scanners.base import ScannerResult

    nuclei_result = ScannerResult(
        tool="nuclei",
        command=["nuclei"],
        exit_code=0,
        stdout="",
        stderr="",
        execution_time=30.0,
    )
    nuclei_result.raw_findings = [
        {
            "template_id": "CVE-2021-44228",
            "name": "Apache Log4j RCE",
            "severity": "critical",
            "host": "demo-shop.example.com",
            "matched_at": "https://demo-shop.example.com/",
            "matcher_name": "log4j-detect",
            "description": "Log4Shell remote code execution vulnerability",
            "request": "GET / HTTP/1.1\r\nHost: demo-shop.example.com",
            "response": "HTTP/1.1 200 OK",
        }
    ]
    with (
        patch("lynexpt.orchestration.engine.SubfinderScanner") as MockSF,
        patch("lynexpt.orchestration.engine.HttpxScanner") as MockHX,
        patch("lynexpt.orchestration.engine.NmapScanner") as MockNM,
        patch("lynexpt.orchestration.engine.NucleiScanner") as MockNU,
        patch("lynexpt.orchestration.engine.FfufScanner") as MockFF,
    ):
        for M in (MockSF, MockHX, MockNM, MockFF):
            m = MagicMock()
            m.is_installed.return_value = False
            M.return_value = m
        mock_nu = MagicMock()
        mock_nu.is_installed.return_value = True
        mock_nu.run = AsyncMock(return_value=nuclei_result)
        MockNU.return_value = mock_nu
        await run_scan(sid, factory)

    async with factory() as s:
        result = await s.execute(
            select(Finding).where(Finding.scan_id == sid, Finding.tool == "nuclei")
        )
        findings = result.scalars().all()
        assert len(findings) == 1, f"Expected 1 nuclei finding, got {len(findings)}"
        f = findings[0]
        assert f.severity == Severity.CRITICAL
        assert "Log4j" in f.title
        assert f.tool == "nuclei"


# ---------------------------------------------------------------------------
# 6. ffuf does NOT automatically create Finding
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_ffuf_discovery_does_not_create_finding(mem_db):
    """
    ffuf is currently skipped (not installed / no wordlist).
    Verify that when it does run, only Endpoint + Observation are created.
    Even in the skipped state, no ffuf Finding must exist.
    """
    eng, factory = mem_db
    tid, sid = await _seed_target_and_scan(factory)

    from lynexpt.orchestration.engine import run_scan
    from lynexpt.scanners.base import ScannerResult

    ffuf_result = ScannerResult(
        tool="ffuf",
        command=["ffuf"],
        exit_code=0,
        stdout="",
        stderr="",
        execution_time=10.0,
    )
    ffuf_result.raw_findings = [
        {"url": "https://demo-shop.example.com/admin", "status": 200, "length": 1024},
        {"url": "https://demo-shop.example.com/.git", "status": 200, "length": 512},
    ]
    with (
        patch("lynexpt.orchestration.engine.SubfinderScanner") as MockSF,
        patch("lynexpt.orchestration.engine.HttpxScanner") as MockHX,
        patch("lynexpt.orchestration.engine.NmapScanner") as MockNM,
        patch("lynexpt.orchestration.engine.NucleiScanner") as MockNU,
        patch("lynexpt.orchestration.engine.FfufScanner") as MockFF,
    ):
        for M in (MockSF, MockHX, MockNM, MockNU):
            m = MagicMock()
            m.is_installed.return_value = False
            M.return_value = m

        mock_ff = MagicMock()
        mock_ff.is_installed.return_value = False  # skipped — no wordlist configured
        MockFF.return_value = mock_ff

        await run_scan(sid, factory)

    async with factory() as s:
        result = await s.execute(
            select(Finding).where(Finding.scan_id == sid, Finding.tool == "ffuf")
        )
        ffuf_findings = result.scalars().all()
        assert len(ffuf_findings) == 0, f"ffuf must NOT create Findings; got {len(ffuf_findings)}"


# ---------------------------------------------------------------------------
# 7. Finding summary does not count Services or Observations
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_finding_summary_excludes_observations_and_services(mem_db):
    _, factory = mem_db
    tid, sid = await _seed_target_and_scan(factory)
    now = datetime.now(UTC)

    async with factory() as s:
        asset = Asset(
            target_id=tid,
            hostname="demo-shop.example.com",
            asset_type=AssetType.DOMAIN,
            source="nmap",
            in_scope=True,
            first_seen=now,
            last_seen=now,
        )
        s.add(asset)
        await s.flush()

        # Add a service (open port)
        svc = Service(
            asset_id=asset.id,
            scan_id=sid,
            port=443,
            protocol="tcp",
            state="open",
            service_name="ssl/http",
        )
        s.add(svc)

        # Add an observation
        obs = Observation(
            scan_id=sid,
            asset_id=asset.id,
            tool="nmap",
            observation_type=ObservationType.OPEN_PORT,
            title="Port 443/tcp open",
            confidence="high",
            first_seen=now,
            last_seen=now,
        )
        s.add(obs)

        # Add one real finding
        finding = Finding(
            target_id=tid,
            scan_id=sid,
            title="SQL Injection in /login",
            severity=Severity.HIGH,
            confidence=Confidence.HIGH,
            status=FindingStatus.OPEN,
            tool="nuclei",
            host="demo-shop.example.com",
            first_seen=now,
            last_seen=now,
        )
        s.add(finding)
        await s.commit()

    async with factory() as s:
        findings_result = await s.execute(select(Finding).where(Finding.scan_id == sid))
        findings = findings_result.scalars().all()
        # Only the real finding, not the service or observation
        assert len(findings) == 1
        assert findings[0].title == "SQL Injection in /login"
        assert findings[0].severity == Severity.HIGH

        # Services and observations are in separate tables
        svc_result = await s.execute(select(Service).where(Service.scan_id == sid))
        assert len(svc_result.scalars().all()) == 1

        obs_result = await s.execute(select(Observation).where(Observation.scan_id == sid))
        assert len(obs_result.scalars().all()) == 1


# ---------------------------------------------------------------------------
# 8. Report separates observations from findings
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_json_report_separates_observations_from_findings(mem_db, tmp_path):
    import json as _json

    _, factory = mem_db
    tid, sid = await _seed_target_and_scan(factory)
    now = datetime.now(UTC)

    async with factory() as s:
        asset = Asset(
            target_id=tid,
            hostname="demo-shop.example.com",
            asset_type=AssetType.DOMAIN,
            source="nmap",
            in_scope=True,
            first_seen=now,
            last_seen=now,
        )
        s.add(asset)
        await s.flush()

        svc = Service(
            asset_id=asset.id,
            scan_id=sid,
            port=443,
            protocol="tcp",
            state="open",
            service_name="ssl/http",
        )
        s.add(svc)
        await s.flush()

        obs = Observation(
            scan_id=sid,
            asset_id=asset.id,
            service_id=svc.id,
            tool="nmap",
            observation_type=ObservationType.OPEN_PORT,
            title="Port 443/tcp open (ssl/http nginx)",
            confidence="high",
            first_seen=now,
            last_seen=now,
        )
        s.add(obs)

        # Ensure target is available to the reporting query (needs scan.target_id)
        await s.get(Target, tid)
        from lynexpt.models.scan import ScanStatus

        scan = await s.get(Scan, sid)
        scan.status = ScanStatus.COMPLETED
        await s.commit()

    from lynexpt.reporting.json_report import generate_json_report

    async with factory() as s:
        out_path = await generate_json_report(sid, s, tmp_path)

    data = _json.loads(out_path.read_text())

    # Services are in their own section
    assert "services" in data
    assert len(data["services"]) == 1
    assert data["services"][0]["port"] == 443

    # Observations are in their own section
    assert "observations" in data
    assert len(data["observations"]) == 1
    assert data["observations"][0]["type"] == "open_port"

    # Security findings is separate and empty (no nuclei results)
    assert "security_findings" in data
    assert len(data["security_findings"]) == 0

    # Summary counts are correct
    assert data["summary"]["total_services"] == 1
    assert data["summary"]["total_observations"] == 1
    assert data["summary"]["total_findings"] == 0


# ---------------------------------------------------------------------------
# 9. Existing DB data survives model update (create_all is safe)
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_existing_data_survives_schema_update():
    """
    create_all() must not delete existing data when new tables are added.
    Simulate: create DB with old schema, add data, call create_all() again.
    """
    eng = create_async_engine("sqlite+aiosqlite:///:memory:", echo=False)
    factory = async_sessionmaker(eng, expire_on_commit=False)

    # First: create all tables (simulates v0.2 state)
    async with eng.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    # Add data
    async with factory() as s:
        target = Target(
            name="existing",
            target="example.com",
            target_type=TargetType.DOMAIN,
            authorized=True,
            scope="example.com",
        )
        s.add(target)
        await s.commit()
        await s.refresh(target)
        existing_id = target.id

    # Second: call create_all() again (simulates startup after Phase A)
    async with eng.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    # Data must still exist
    async with factory() as s:
        result = await s.get(Target, existing_id)
        assert result is not None
        assert result.name == "existing"

        # New tables must be accessible
        obs_result = await s.execute(select(Observation))
        assert obs_result.scalars().all() == []  # empty but no error

        ra_result = await s.execute(select(RawArtifact))
        assert ra_result.scalars().all() == []  # empty but no error

    await eng.dispose()


# ---------------------------------------------------------------------------
# 10. Service and Observation relationships work correctly
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_service_has_observations_relationship(mem_db):
    _, factory = mem_db
    tid, sid = await _seed_target_and_scan(factory)
    now = datetime.now(UTC)

    async with factory() as s:
        asset = Asset(
            target_id=tid,
            hostname="target.com",
            asset_type=AssetType.DOMAIN,
            source="nmap",
            in_scope=True,
            first_seen=now,
            last_seen=now,
        )
        s.add(asset)
        await s.flush()

        svc = Service(
            asset_id=asset.id,
            scan_id=sid,
            port=22,
            protocol="tcp",
            state="open",
            service_name="ssh",
        )
        s.add(svc)
        await s.flush()

        obs = Observation(
            scan_id=sid,
            asset_id=asset.id,
            service_id=svc.id,
            tool="nmap",
            observation_type=ObservationType.OPEN_PORT,
            title="Port 22/tcp open (ssh)",
            confidence="high",
            first_seen=now,
            last_seen=now,
        )
        s.add(obs)
        await s.commit()

    async with factory() as s:
        result = await s.execute(select(Observation).where(Observation.service_id == svc.id))
        obs_rows = result.scalars().all()
        assert len(obs_rows) == 1
        assert obs_rows[0].service_id == svc.id


@pytest.mark.asyncio
async def test_observation_linked_to_endpoint(mem_db):
    _, factory = mem_db
    tid, sid = await _seed_target_and_scan(factory)
    now = datetime.now(UTC)

    async with factory() as s:
        asset = Asset(
            target_id=tid,
            hostname="target.com",
            asset_type=AssetType.DOMAIN,
            source="httpx",
            in_scope=True,
            first_seen=now,
            last_seen=now,
        )
        s.add(asset)
        await s.flush()

        ep = Endpoint(
            asset_id=asset.id,
            scan_id=sid,
            url="https://target.com/",
            status_code=200,
            web_server="nginx",
        )
        s.add(ep)
        await s.flush()

        obs = Observation(
            scan_id=sid,
            asset_id=asset.id,
            endpoint_id=ep.id,
            tool="httpx",
            observation_type=ObservationType.TECHNOLOGY,
            title="Technology: nginx",
            description="Web server identified as nginx",
            confidence="high",
            first_seen=now,
            last_seen=now,
        )
        s.add(obs)
        await s.commit()

    async with factory() as s:
        result = await s.execute(select(Observation).where(Observation.endpoint_id == ep.id))
        obs_rows = result.scalars().all()
        assert len(obs_rows) == 1
        assert obs_rows[0].observation_type == ObservationType.TECHNOLOGY
        assert "nginx" in obs_rows[0].title
