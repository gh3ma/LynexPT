"""
Phase B importer tests.

Verifies:
- Each importer independently produces correct ImportResult
- Empty scanner output returns empty ImportResult (not an error)
- Malformed records are warned, not crashed
- ImportResult is fully typed (no unstructured dicts cross the boundary)
- Persister asset reuse (get-or-create deduplication)
- Service deduplication (service_index mapping)
- Endpoint deduplication
- Observation persistence with correct links
- Nuclei finding persistence with evidence
- Raw artifact creation (metadata in DB, content on disk)
- Raw artifact can be re-parsed independently of scanner execution
- Importer failure does not corrupt unrelated records
- Engine uses importers (scanner-specific DB logic removed from engine)
"""

from datetime import UTC, datetime
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
import pytest_asyncio
from sqlalchemy import select
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from lynexpt.core.scope import ScopeEngine
from lynexpt.importers import (
    FfufImporter,
    HttpxImporter,
    ImportPersister,
    ImportResult,
    NmapImporter,
    NucleiImporter,
    SubfinderImporter,
    finding_record_to_normalized,
)
from lynexpt.models.asset import Asset, AssetType
from lynexpt.models.base import Base
from lynexpt.models.endpoint import Endpoint
from lynexpt.models.evidence import Evidence
from lynexpt.models.finding import Finding, Severity
from lynexpt.models.observation import Observation, ObservationType
from lynexpt.models.raw_artifact import ArtifactFormat, RawArtifact
from lynexpt.models.scan import Scan, ScanStatus
from lynexpt.models.service import Service
from lynexpt.models.target import Target, TargetType
from lynexpt.scanners.base import ScannerResult


# ---------------------------------------------------------------------------
# Shared fixtures
# ---------------------------------------------------------------------------
@pytest_asyncio.fixture()
async def mem_db():
    eng = create_async_engine("sqlite+aiosqlite:///:memory:", echo=False)
    async with eng.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    factory = async_sessionmaker(eng, expire_on_commit=False)
    yield eng, factory
    await eng.dispose()


def _make_scanner_result(
    tool: str, raw_findings: list, stdout: str = "", exit_code: int = 0
) -> ScannerResult:
    r = ScannerResult(
        tool=tool,
        command=[tool],
        exit_code=exit_code,
        stdout=stdout,
        stderr="",
        execution_time=1.0,
    )
    r.raw_findings = raw_findings
    return r


async def _seed(factory) -> tuple[int, int]:
    async with factory() as s:
        target = Target(
            name="test",
            target="https://example.com/",
            target_type=TargetType.URL,
            authorized=True,
            scope="example.com",
        )
        s.add(target)
        await s.commit()
        await s.refresh(target)
        scan = Scan(target_id=target.id, profile="balanced", status=ScanStatus.PENDING)
        s.add(scan)
        await s.commit()
        await s.refresh(scan)
        return target.id, scan.id


def _scope() -> ScopeEngine:
    return ScopeEngine(["example.com"], [], [])


# ---------------------------------------------------------------------------
# 1. ImportResult typing — no unstructured dicts
# ---------------------------------------------------------------------------
def test_import_result_is_typed():
    result = ImportResult(tool="test")
    assert isinstance(result.assets, list)
    assert isinstance(result.services, list)
    assert isinstance(result.endpoints, list)
    assert isinstance(result.observations, list)
    assert isinstance(result.findings, list)
    assert isinstance(result.raw_artifacts, list)
    assert isinstance(result.warnings, list)
    assert isinstance(result.errors, list)
    assert isinstance(result.metadata, dict)


# ---------------------------------------------------------------------------
# 2. SubfinderImporter
# ---------------------------------------------------------------------------
def test_subfinder_importer_normal():
    sr = _make_scanner_result(
        "subfinder",
        [
            {"hostname": "api.example.com", "source": "subfinder"},
            {"hostname": "mail.example.com", "source": "subfinder"},
        ],
    )
    result = SubfinderImporter().build_import_result(sr, target="example.com")
    assert len(result.assets) == 2
    assert result.assets[0].hostname == "api.example.com"
    assert result.assets[0].asset_type == "subdomain"
    assert len(result.errors) == 0


def test_subfinder_importer_empty():
    sr = _make_scanner_result("subfinder", [])
    result = SubfinderImporter().build_import_result(sr)
    assert result.assets == []
    assert result.errors == []
    assert result.metadata["asset_count"] == 0


def test_subfinder_importer_malformed_skipped():
    sr = _make_scanner_result(
        "subfinder",
        [
            {"hostname": ""},  # no hostname
            {"other_field": "x"},  # missing hostname key
            {"hostname": "ok.example.com"},
        ],
    )
    result = SubfinderImporter().build_import_result(sr)
    assert len(result.assets) == 1
    assert result.assets[0].hostname == "ok.example.com"
    assert len(result.warnings) == 2


def test_subfinder_importer_raw_artifact():
    sr = _make_scanner_result("subfinder", [], stdout='{"hostname": "x.example.com"}\n')
    result = SubfinderImporter().build_import_result(sr, target="example.com")
    assert len(result.raw_artifacts) == 1
    ra = result.raw_artifacts[0]
    assert ra.tool == "subfinder"
    assert ra.artifact_format == "jsonl"
    assert b"x.example.com" in ra.content


def test_subfinder_importer_scanner_error():
    sr = ScannerResult(
        tool="subfinder",
        command=[],
        exit_code=-1,
        stdout="",
        stderr="",
        execution_time=0,
        error="not installed",
    )
    sr.raw_findings = []
    result = SubfinderImporter().build_import_result(sr)
    assert len(result.errors) == 1
    assert "not installed" in result.errors[0]


# ---------------------------------------------------------------------------
# 3. NmapImporter
# ---------------------------------------------------------------------------
def test_nmap_importer_normal():
    sr = _make_scanner_result(
        "nmap",
        [
            {
                "hostname": "example.com",
                "ip": "1.2.3.4",
                "port": 443,
                "protocol": "tcp",
                "state": "open",
                "service_name": "ssl/http",
                "product": "nginx",
                "version": "1.18",
            },
            {
                "hostname": "example.com",
                "ip": "1.2.3.4",
                "port": 80,
                "protocol": "tcp",
                "state": "open",
                "service_name": "http",
                "product": "",
                "version": "",
            },
        ],
    )
    result = NmapImporter().build_import_result(sr, target="example.com")
    assert len(result.services) == 2
    assert len(result.observations) == 2
    assert len(result.findings) == 0  # nmap MUST NOT create findings
    assert result.services[0].port == 443
    assert result.services[0].service_name == "ssl/http"
    obs = result.observations[0]
    assert obs.observation_type == "open_port"
    assert "443/tcp" in obs.title
    assert obs.service_index == 0


def test_nmap_importer_no_finding_ever():
    sr = _make_scanner_result(
        "nmap",
        [
            {
                "hostname": "example.com",
                "port": 22,
                "protocol": "tcp",
                "state": "open",
                "service_name": "ssh",
            },
        ],
    )
    result = NmapImporter().build_import_result(sr)
    assert result.findings == []


def test_nmap_importer_empty():
    sr = _make_scanner_result("nmap", [])
    result = NmapImporter().build_import_result(sr)
    assert result.services == []
    assert result.observations == []


def test_nmap_importer_raw_artifact_xml():
    xml = '<?xml version="1.0"?><nmaprun></nmaprun>'
    sr = _make_scanner_result("nmap", [], stdout=xml)
    result = NmapImporter().build_import_result(sr)
    assert len(result.raw_artifacts) == 1
    assert result.raw_artifacts[0].artifact_format == "xml"
    assert b"nmaprun" in result.raw_artifacts[0].content


# ---------------------------------------------------------------------------
# 4. HttpxImporter
# ---------------------------------------------------------------------------
def test_httpx_importer_normal():
    sr = _make_scanner_result(
        "httpx",
        [
            {
                "url": "https://example.com/",
                "host": "example.com",
                "status_code": 200,
                "title": "Example",
                "web_server": "nginx",
                "content_length": 1024,
                "redirect_url": "",
            }
        ],
    )
    result = HttpxImporter().build_import_result(sr, target="example.com")
    assert len(result.assets) == 1
    assert len(result.endpoints) == 1
    assert len(result.findings) == 0  # httpx MUST NOT create findings
    # Observations: 1 http_endpoint + 1 technology
    obs_types = [o.observation_type for o in result.observations]
    assert "http_endpoint" in obs_types
    assert "technology" in obs_types
    tech_obs = next(o for o in result.observations if o.observation_type == "technology")
    assert "nginx" in tech_obs.title


def test_httpx_importer_no_web_server():
    sr = _make_scanner_result(
        "httpx",
        [
            {
                "url": "https://example.com/",
                "host": "example.com",
                "status_code": 200,
                "title": "",
                "web_server": "",
            }
        ],
    )
    result = HttpxImporter().build_import_result(sr)
    # Only HTTP_ENDPOINT, no TECHNOLOGY observation
    obs_types = [o.observation_type for o in result.observations]
    assert "http_endpoint" in obs_types
    assert "technology" not in obs_types


def test_httpx_importer_derives_host_from_url():
    sr = _make_scanner_result(
        "httpx",
        [
            {
                "url": "https://example.com/path",
                "host": "",  # empty host field
                "status_code": 301,
            }
        ],
    )
    result = HttpxImporter().build_import_result(sr)
    assert len(result.assets) == 1
    assert result.assets[0].hostname == "example.com"


def test_httpx_importer_no_host_skipped():
    sr = _make_scanner_result("httpx", [{"url": "", "host": ""}])
    result = HttpxImporter().build_import_result(sr)
    assert result.assets == []
    assert len(result.warnings) == 1


# ---------------------------------------------------------------------------
# 5. NucleiImporter
# ---------------------------------------------------------------------------
def test_nuclei_importer_creates_finding():
    sr = _make_scanner_result(
        "nuclei",
        [
            {
                "template_id": "CVE-2021-44228",
                "name": "Log4Shell",
                "severity": "critical",
                "host": "example.com",
                "matched_at": "https://example.com/",
                "matcher_name": "log4j-detect",
                "description": "Log4j RCE",
                "request": "GET / HTTP/1.1\r\nHost: example.com",
                "response": "HTTP/1.1 200 OK",
            }
        ],
    )
    result = NucleiImporter().build_import_result(sr)
    assert len(result.findings) == 1
    fr = result.findings[0]
    assert fr.title == "Log4Shell"
    assert fr.severity == "critical"
    assert fr.tool == "nuclei"
    assert fr.tool_rule_id == "CVE-2021-44228"
    # Phase D: evidence now also covers curl command, matcher, and scan context.
    ev_types = {e.evidence_type for e in fr.evidence}
    assert "http_request" in ev_types
    assert "http_response" in ev_types
    assert len(fr.evidence) >= 2
    assert fr.fingerprint != ""


def test_nuclei_importer_no_host_skipped():
    sr = _make_scanner_result("nuclei", [{"template_id": "x", "severity": "low"}])
    result = NucleiImporter().build_import_result(sr)
    assert result.findings == []
    assert len(result.warnings) == 1


def test_nuclei_importer_empty():
    sr = _make_scanner_result("nuclei", [])
    result = NucleiImporter().build_import_result(sr)
    assert result.findings == []
    assert result.errors == []


def test_nuclei_importer_raw_artifact_jsonl():
    lines = '{"template_id": "test", "host": "example.com"}\n'
    sr = _make_scanner_result("nuclei", [], stdout=lines)
    result = NucleiImporter().build_import_result(sr)
    assert len(result.raw_artifacts) == 1
    assert result.raw_artifacts[0].artifact_format == "jsonl"


def test_finding_record_to_normalized():
    sr = _make_scanner_result(
        "nuclei",
        [
            {
                "template_id": "sqli-test",
                "name": "SQL Injection",
                "severity": "high",
                "host": "example.com",
                "matched_at": "https://example.com/login",
                "matcher_name": "sqli-matcher",
            }
        ],
    )
    result = NucleiImporter().build_import_result(sr)
    assert len(result.findings) == 1
    normalized = finding_record_to_normalized(result.findings[0])
    from lynexpt.models.finding import Severity

    assert normalized.severity == Severity.HIGH
    assert normalized.tool == "nuclei"
    assert normalized.host == "example.com"


# ---------------------------------------------------------------------------
# 6. FfufImporter
# ---------------------------------------------------------------------------
def test_ffuf_importer_no_finding():
    sr = _make_scanner_result(
        "ffuf",
        [
            {"url": "https://example.com/admin", "status": 200, "length": 512},
            {"url": "https://example.com/.git", "status": 200, "length": 128},
        ],
    )
    result = FfufImporter().build_import_result(sr, target="https://example.com/")
    assert result.findings == []  # ffuf MUST NOT create findings
    assert len(result.endpoints) == 2
    assert len(result.observations) == 2
    for obs in result.observations:
        assert obs.observation_type == "content_exposure"


def test_ffuf_importer_empty():
    sr = _make_scanner_result("ffuf", [])
    result = FfufImporter().build_import_result(sr)
    assert result.endpoints == []
    assert result.observations == []


def test_ffuf_importer_no_url_skipped():
    sr = _make_scanner_result("ffuf", [{"url": "", "status": 200}])
    result = FfufImporter().build_import_result(sr)
    assert result.endpoints == []
    assert len(result.warnings) == 1


# ---------------------------------------------------------------------------
# 7. Persister — asset reuse
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_persister_asset_reuse(mem_db):
    _, factory = mem_db
    tid, sid = await _seed(factory)

    result = ImportResult(tool="httpx")
    from lynexpt.importers.result import AssetRecord

    result.assets.append(AssetRecord(hostname="example.com", asset_type="domain", source="httpx"))
    result.assets.append(AssetRecord(hostname="example.com", asset_type="domain", source="httpx"))

    persister = ImportPersister()
    async with factory() as s:
        pr = await persister.persist(result, sid, tid, _scope(), s)
        await s.commit()

    assert pr.assets_created == 1
    assert pr.assets_reused == 1

    async with factory() as s:
        rows = (await s.execute(select(Asset).where(Asset.target_id == tid))).scalars().all()
        assert len(rows) == 1


@pytest.mark.asyncio
async def test_persister_reuses_existing_db_asset(mem_db):
    _, factory = mem_db
    tid, sid = await _seed(factory)
    now = datetime.now(UTC)

    async with factory() as s:
        s.add(
            Asset(
                target_id=tid,
                hostname="sub.example.com",
                asset_type=AssetType.SUBDOMAIN,
                source="subfinder",
                in_scope=True,
                first_seen=now,
                last_seen=now,
            )
        )
        await s.commit()

    result = ImportResult(tool="httpx")
    from lynexpt.importers.result import AssetRecord

    result.assets.append(
        AssetRecord(hostname="sub.example.com", asset_type="domain", source="httpx")
    )

    persister = ImportPersister()
    async with factory() as s:
        pr = await persister.persist(result, sid, tid, _scope(), s)
        await s.commit()

    assert pr.assets_created == 1  # counted but it was a DB reuse
    async with factory() as s:
        rows = (await s.execute(select(Asset).where(Asset.target_id == tid))).scalars().all()
        # Still only one asset (the pre-existing one)
        assert len(rows) == 1


# ---------------------------------------------------------------------------
# 8. Persister — service persistence and deduplication
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_persister_service_creation(mem_db):
    _, factory = mem_db
    tid, sid = await _seed(factory)

    from lynexpt.importers.result import AssetRecord, ObservationRecord, ServiceRecord

    result = ImportResult(tool="nmap")
    result.assets.append(AssetRecord(hostname="example.com", asset_type="domain", source="nmap"))
    result.services.append(
        ServiceRecord(
            hostname="example.com",
            port=443,
            protocol="tcp",
            state="open",
            service_name="ssl/http",
            product="nginx",
        )
    )
    result.observations.append(
        ObservationRecord(
            tool="nmap",
            observation_type="open_port",
            title="Port 443/tcp open (ssl/http nginx)",
            confidence="high",
            asset_hostname="example.com",
            service_index=0,
        )
    )

    persister = ImportPersister()
    async with factory() as s:
        pr = await persister.persist(result, sid, tid, _scope(), s)
        await s.commit()

    assert pr.services_created == 1
    assert pr.observations_created == 1
    async with factory() as s:
        svcs = (await s.execute(select(Service).where(Service.scan_id == sid))).scalars().all()
        assert len(svcs) == 1
        assert svcs[0].port == 443
        obs = (
            (await s.execute(select(Observation).where(Observation.scan_id == sid))).scalars().all()
        )
        assert len(obs) == 1
        assert obs[0].service_id == svcs[0].id


# ---------------------------------------------------------------------------
# 9. Persister — endpoint persistence
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_persister_endpoint_creation(mem_db):
    _, factory = mem_db
    tid, sid = await _seed(factory)

    from lynexpt.importers.result import AssetRecord, EndpointRecord, ObservationRecord

    result = ImportResult(tool="httpx")
    result.assets.append(AssetRecord(hostname="example.com", asset_type="domain", source="httpx"))
    result.endpoints.append(
        EndpointRecord(
            url="https://example.com/",
            hostname="example.com",
            status_code=200,
            web_server="nginx",
        )
    )
    result.observations.append(
        ObservationRecord(
            tool="httpx",
            observation_type="http_endpoint",
            title="HTTP 200 — https://example.com/",
            asset_hostname="example.com",
            endpoint_index=0,
        )
    )

    persister = ImportPersister()
    async with factory() as s:
        pr = await persister.persist(result, sid, tid, _scope(), s)
        await s.commit()

    assert pr.endpoints_created == 1
    assert pr.observations_created == 1
    async with factory() as s:
        eps = (await s.execute(select(Endpoint).where(Endpoint.scan_id == sid))).scalars().all()
        assert len(eps) == 1
        assert eps[0].web_server == "nginx"
        obs = (
            (await s.execute(select(Observation).where(Observation.scan_id == sid))).scalars().all()
        )
        assert obs[0].endpoint_id == eps[0].id


# ---------------------------------------------------------------------------
# 10. Persister — nuclei finding and evidence
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_persister_nuclei_finding_with_evidence(mem_db):
    _, factory = mem_db
    tid, sid = await _seed(factory)

    sr = _make_scanner_result(
        "nuclei",
        [
            {
                "template_id": "sqli-001",
                "name": "SQL Injection",
                "severity": "high",
                "host": "example.com",
                "matched_at": "https://example.com/login",
                "matcher_name": "sqli",
                "request": "POST /login HTTP/1.1",
                "response": "HTTP/1.1 500 Internal Server Error",
            }
        ],
    )
    result = NucleiImporter().build_import_result(sr, target="example.com")

    persister = ImportPersister()
    async with factory() as s:
        pr = await persister.persist(result, sid, tid, _scope(), s)
        await s.commit()

    assert pr.findings_created == 1
    # Phase D emits typed evidence beyond just request/response.
    assert pr.evidence_created >= 2
    async with factory() as s:
        findings = (await s.execute(select(Finding).where(Finding.scan_id == sid))).scalars().all()
        assert len(findings) == 1
        assert findings[0].severity == Severity.HIGH
        ev = (
            (await s.execute(select(Evidence).where(Evidence.finding_id == findings[0].id)))
            .scalars()
            .all()
        )
        assert len(ev) >= 2
        ev_types = {e.evidence_type.value for e in ev}
        assert "http_request" in ev_types
        assert "http_response" in ev_types


# ---------------------------------------------------------------------------
# 11. Raw artifact creation
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_persister_raw_artifact_written_to_disk(mem_db, tmp_path):
    _, factory = mem_db
    tid, sid = await _seed(factory)

    xml_content = b'<?xml version="1.0"?><nmaprun></nmaprun>'
    sr = ScannerResult(
        tool="nmap",
        command=["nmap", "example.com"],
        exit_code=0,
        stdout=xml_content.decode(),
        stderr="",
        execution_time=5.0,
    )
    sr.raw_findings = []
    result = NmapImporter().build_import_result(sr, target="example.com")
    assert len(result.raw_artifacts) == 1

    artifact_dir = tmp_path / "artifacts"
    persister = ImportPersister()
    async with factory() as s:
        pr = await persister.persist(result, sid, tid, _scope(), s, artifact_dir=artifact_dir)
        await s.commit()

    assert pr.raw_artifacts_created == 1
    async with factory() as s:
        ras = (
            (await s.execute(select(RawArtifact).where(RawArtifact.scan_id == sid))).scalars().all()
        )
        assert len(ras) == 1
        ra = ras[0]
        assert ra.tool == "nmap"
        assert ra.artifact_format == ArtifactFormat.XML
        assert ra.file_path is not None
        assert ra.sha256 is not None
        assert ra.size_bytes == len(xml_content)
        # Phase D stores paths RELATIVE to the artifact root so the tree is
        # relocatable, and lays them out per scan and per tool.
        assert not Path(ra.file_path).is_absolute()
        assert ra.file_path.startswith(f"scans/{sid}/nmap/")
        on_disk = artifact_dir / ra.file_path
        assert on_disk.exists()
        assert on_disk.read_bytes() == xml_content


@pytest.mark.asyncio
async def test_persister_raw_artifact_no_dir(mem_db):
    """When artifact_dir is None, metadata is stored without file_path."""
    _, factory = mem_db
    tid, sid = await _seed(factory)

    sr = _make_scanner_result("subfinder", [], stdout="example.com\n")
    result = SubfinderImporter().build_import_result(sr, target="example.com")

    persister = ImportPersister()
    async with factory() as s:
        pr = await persister.persist(result, sid, tid, _scope(), s, artifact_dir=None)
        await s.commit()

    assert pr.raw_artifacts_created == 1
    async with factory() as s:
        ras = (
            (await s.execute(select(RawArtifact).where(RawArtifact.scan_id == sid))).scalars().all()
        )
        assert len(ras) == 1
        # No file written, file_path is None
        assert ras[0].file_path is None


# ---------------------------------------------------------------------------
# 12. Raw artifact re-import (re-parse from disk without scanner)
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_raw_artifact_can_be_reparsed_independently(tmp_path):
    """
    Key Phase B design requirement: a saved artifact can be re-imported without
    re-running the scanner. This test proves the importer accepts bytes directly.
    """
    import json

    # Simulate nuclei JSONL output saved to disk
    records = [
        {
            "template_id": "xss-001",
            "name": "XSS",
            "severity": "medium",
            "host": "example.com",
            "matched_at": "https://example.com/search",
            "matcher_name": "xss-reflect",
        },
        {
            "template_id": "info-001",
            "name": "Version Disclosure",
            "severity": "info",
            "host": "example.com",
            "matched_at": "https://example.com/",
        },
    ]
    artifact_content = "\n".join(json.dumps(r) for r in records).encode()
    artifact_path = tmp_path / "nuclei_reimport.jsonl"
    artifact_path.write_bytes(artifact_content)

    # Parse the saved artifact without touching a scanner — parse each JSON line
    raw_findings = [
        json.loads(line) for line in artifact_content.decode().splitlines() if line.strip()
    ]

    # Feed directly to importer via a synthetic ScannerResult
    sr = _make_scanner_result("nuclei", raw_findings, stdout=artifact_content.decode())
    result = NucleiImporter().build_import_result(sr, target="example.com")

    assert len(result.findings) == 2
    severities = {f.severity for f in result.findings}
    assert "medium" in severities
    assert "info" in severities
    # No findings should be created for assets — only nuclei creates findings
    assert result.assets == []
    assert result.services == []


# ---------------------------------------------------------------------------
# 13. Failure isolation — one bad record does not corrupt others
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_persister_unknown_observation_type_falls_back_to_custom(mem_db):
    """An unknown observation_type is converted to CUSTOM, not a crash."""
    _, factory = mem_db
    tid, sid = await _seed(factory)

    from lynexpt.importers.result import AssetRecord, ObservationRecord

    result = ImportResult(tool="test")
    result.assets.append(AssetRecord(hostname="example.com", asset_type="domain", source="test"))
    result.observations.append(
        ObservationRecord(
            tool="test",
            observation_type="unknown_type_xyz",
            title="Something weird",
            asset_hostname="example.com",
        )
    )

    persister = ImportPersister()
    async with factory() as s:
        pr = await persister.persist(result, sid, tid, _scope(), s)
        await s.commit()

    assert pr.observations_created == 1
    assert len(pr.warnings) == 1
    async with factory() as s:
        obs = (
            (await s.execute(select(Observation).where(Observation.scan_id == sid))).scalars().all()
        )
        assert obs[0].observation_type == ObservationType.CUSTOM


@pytest.mark.asyncio
async def test_persister_unknown_severity_falls_back_to_info(mem_db):
    """An unknown severity falls back to INFO, observation writes still succeed."""
    _, factory = mem_db
    tid, sid = await _seed(factory)

    from lynexpt.importers.result import FindingRecord

    result = ImportResult(tool="nuclei")
    result.findings.append(
        FindingRecord(
            title="Mystery",
            severity="extreme_critical",
            confidence="high",
            tool="nuclei",
            host="example.com",
            fingerprint="abc123def456",
        )
    )

    persister = ImportPersister()
    async with factory() as s:
        pr = await persister.persist(result, sid, tid, _scope(), s)
        await s.commit()

    assert pr.findings_created == 1
    assert len(pr.warnings) == 1
    async with factory() as s:
        findings = (await s.execute(select(Finding).where(Finding.scan_id == sid))).scalars().all()
        assert findings[0].severity == Severity.INFO


# ---------------------------------------------------------------------------
# 14. Engine uses importers (scanner-specific DB logic removed from engine)
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_engine_uses_nmap_importer(mem_db):
    """
    Proves engine delegates nmap output to NmapImporter, not inline dict logic.
    Services and Observations created without any Finding.
    """
    from lynexpt.orchestration.engine import run_scan

    _, factory = mem_db
    tid, sid = await _seed(factory)

    nmap_result = _make_scanner_result(
        "nmap",
        [
            {
                "hostname": "example.com",
                "port": 443,
                "protocol": "tcp",
                "state": "open",
                "service_name": "ssl/http",
                "product": "nginx",
            },
        ],
    )

    with (
        patch("lynexpt.orchestration.engine.SubfinderScanner") as MS,
        patch("lynexpt.orchestration.engine.HttpxScanner") as MH,
        patch("lynexpt.orchestration.engine.NmapScanner") as MN,
        patch("lynexpt.orchestration.engine.NucleiScanner") as MNU,
        patch("lynexpt.orchestration.engine.FfufScanner") as MF,
    ):
        for M in (MS, MH, MNU, MF):
            m = MagicMock()
            m.is_installed.return_value = False
            M.return_value = m
        mock_nmap = MagicMock()
        mock_nmap.is_installed.return_value = True
        mock_nmap.run = AsyncMock(return_value=nmap_result)
        MN.return_value = mock_nmap
        await run_scan(sid, factory)

    async with factory() as s:
        svcs = (await s.execute(select(Service).where(Service.scan_id == sid))).scalars().all()
        assert len(svcs) == 1
        findings = (
            (await s.execute(select(Finding).where(Finding.scan_id == sid, Finding.tool == "nmap")))
            .scalars()
            .all()
        )
        assert len(findings) == 0, "nmap must not create Finding objects"
        obs = (
            (
                await s.execute(
                    select(Observation).where(
                        Observation.scan_id == sid, Observation.tool == "nmap"
                    )
                )
            )
            .scalars()
            .all()
        )
        assert len(obs) == 1


@pytest.mark.asyncio
async def test_engine_uses_httpx_importer(mem_db):
    """Engine creates endpoints + observations via HttpxImporter, never Findings."""
    from lynexpt.orchestration.engine import run_scan

    _, factory = mem_db
    tid, sid = await _seed(factory)

    httpx_result = _make_scanner_result(
        "httpx",
        [
            {
                "url": "https://example.com/",
                "host": "example.com",
                "status_code": 200,
                "title": "Example Domain",
                "web_server": "Apache",
            }
        ],
    )

    with (
        patch("lynexpt.orchestration.engine.SubfinderScanner") as MS,
        patch("lynexpt.orchestration.engine.HttpxScanner") as MH,
        patch("lynexpt.orchestration.engine.NmapScanner") as MN,
        patch("lynexpt.orchestration.engine.NucleiScanner") as MNU,
        patch("lynexpt.orchestration.engine.FfufScanner") as MF,
    ):
        for M in (MS, MN, MNU, MF):
            m = MagicMock()
            m.is_installed.return_value = False
            M.return_value = m
        mock_hx = MagicMock()
        mock_hx.is_installed.return_value = True
        mock_hx.run = AsyncMock(return_value=httpx_result)
        MH.return_value = mock_hx
        await run_scan(sid, factory)

    async with factory() as s:
        eps = (await s.execute(select(Endpoint).where(Endpoint.scan_id == sid))).scalars().all()
        assert len(eps) == 1
        findings = (
            (
                await s.execute(
                    select(Finding).where(Finding.scan_id == sid, Finding.tool == "httpx")
                )
            )
            .scalars()
            .all()
        )
        assert len(findings) == 0
        tech_obs = (
            (
                await s.execute(
                    select(Observation).where(
                        Observation.scan_id == sid,
                        Observation.observation_type == ObservationType.TECHNOLOGY,
                    )
                )
            )
            .scalars()
            .all()
        )
        assert len(tech_obs) == 1
        assert "Apache" in tech_obs[0].title
