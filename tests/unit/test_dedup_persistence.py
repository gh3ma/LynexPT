"""
Phase E — deduplication at persistence time.

Covers same-scan dedupe, cross-scan canonical linkage, re-import idempotency,
service/endpoint/observation dedupe, evidence dedupe, legacy handling, and
that lookups stay indexed rather than scanning tables in Python.
"""

import json
from datetime import UTC, datetime, timedelta

import pytest
import pytest_asyncio
from sqlalchemy import select
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from lynexpt.artifacts.models import ArtifactKind
from lynexpt.artifacts.storage import ArtifactStorage
from lynexpt.core.scope import ScopeEngine
from lynexpt.core.timeutil import as_utc
from lynexpt.dedup.fingerprints import FINGERPRINT_ALGO
from lynexpt.importers import ImportPersister, NmapImporter, NucleiImporter
from lynexpt.importers.result import (
    AssetRecord,
    EndpointRecord,
    ImportResult,
    ObservationRecord,
    ServiceRecord,
)
from lynexpt.models.base import Base
from lynexpt.models.endpoint import Endpoint
from lynexpt.models.evidence import Evidence
from lynexpt.models.finding import Finding, Severity
from lynexpt.models.observation import Observation
from lynexpt.models.raw_artifact import ArtifactFormat, RawArtifact
from lynexpt.models.scan import Scan, ScanStatus
from lynexpt.models.service import Service
from lynexpt.models.target import Target, TargetType
from lynexpt.scanners.base import ScannerResult

SCOPE = ScopeEngine(["example.com"], [], [])


@pytest_asyncio.fixture()
async def db():
    eng = create_async_engine("sqlite+aiosqlite:///:memory:", echo=False)
    async with eng.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    factory = async_sessionmaker(eng, expire_on_commit=False)
    yield factory
    await eng.dispose()


async def _seed_target(factory) -> int:
    async with factory() as s:
        t = Target(
            name="t",
            target="example.com",
            target_type=TargetType.DOMAIN,
            authorized=True,
            scope="example.com",
        )
        s.add(t)
        await s.commit()
        await s.refresh(t)
        return t.id


async def _new_scan(factory, target_id: int) -> int:
    async with factory() as s:
        scan = Scan(target_id=target_id, profile="balanced", status=ScanStatus.COMPLETED)
        s.add(scan)
        await s.commit()
        await s.refresh(scan)
        return scan.id


async def _persist(factory, result, scan_id, target_id, artifact_dir=None):
    async with factory() as s:
        pr = await ImportPersister().persist(
            result, scan_id, target_id, SCOPE, s, artifact_dir=artifact_dir
        )
        await s.commit()
        return pr


NUCLEI_RAW = {
    "template_id": "sqli-detect",
    "name": "SQL Injection",
    "severity": "high",
    "host": "example.com",
    "matched_at": "https://example.com/login",
    "url": "https://example.com/login",
    "matcher_name": "error-based",
    "request": "POST /login HTTP/1.1\r\nHost: example.com",
    "response": "HTTP/1.1 500 Internal Server Error",
}


def _nuclei_result(records=None, stdout=""):
    sr = ScannerResult(
        tool="nuclei", command=["nuclei"], exit_code=0, stdout=stdout, stderr="", execution_time=1.0
    )
    sr.raw_findings = records if records is not None else [dict(NUCLEI_RAW)]
    return NucleiImporter().build_import_result(sr, target="example.com")


# ---------------------------------------------------------------------------
# 1. Same-scan deduplication
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_same_record_twice_in_one_scan_yields_one_finding(db):
    tid = await _seed_target(db)
    sid = await _new_scan(db, tid)

    # A duplicated JSONL line: the identical record emitted twice.
    result = _nuclei_result([dict(NUCLEI_RAW), dict(NUCLEI_RAW)])
    assert len(result.findings) == 2, "importer describes both rows verbatim"

    pr = await _persist(db, result, sid, tid)
    assert pr.findings_created == 1
    assert pr.findings_deduplicated == 1

    async with db() as s:
        rows = (await s.execute(select(Finding).where(Finding.scan_id == sid))).scalars().all()
        assert len(rows) == 1


@pytest.mark.asyncio
async def test_same_scan_duplicate_does_not_inflate_occurrences(db):
    """Re-parsing is not a new detection."""
    tid = await _seed_target(db)
    sid = await _new_scan(db, tid)
    await _persist(
        db, _nuclei_result([dict(NUCLEI_RAW), dict(NUCLEI_RAW), dict(NUCLEI_RAW)]), sid, tid
    )

    async with db() as s:
        row = (await s.execute(select(Finding).where(Finding.scan_id == sid))).scalars().one()
        assert row.nb_occurrences == 1


@pytest.mark.asyncio
async def test_different_matcher_same_scan_stays_separate(db):
    tid = await _seed_target(db)
    sid = await _new_scan(db, tid)
    a = dict(NUCLEI_RAW, matcher_name="error-based")
    b = dict(NUCLEI_RAW, matcher_name="time-based")

    pr = await _persist(db, _nuclei_result([a, b]), sid, tid)
    assert pr.findings_created == 2

    async with db() as s:
        rows = (await s.execute(select(Finding).where(Finding.scan_id == sid))).scalars().all()
        assert len(rows) == 2


@pytest.mark.asyncio
async def test_same_cve_different_templates_not_merged_in_db(db):
    tid = await _seed_target(db)
    sid = await _new_scan(db, tid)
    a = dict(NUCLEI_RAW, template_id="CVE-2021-44228-jndi", cve="CVE-2021-44228")
    b = dict(NUCLEI_RAW, template_id="CVE-2021-44228-header", cve="CVE-2021-44228")

    pr = await _persist(db, _nuclei_result([a, b]), sid, tid)
    assert pr.findings_created == 2


# ---------------------------------------------------------------------------
# 2. Cross-scan canonical linkage
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_same_finding_in_later_scan_links_to_canonical(db):
    tid = await _seed_target(db)
    scan_a = await _new_scan(db, tid)
    scan_b = await _new_scan(db, tid)

    await _persist(db, _nuclei_result(), scan_a, tid)
    pr = await _persist(db, _nuclei_result(), scan_b, tid)

    assert pr.findings_created == 1
    assert pr.findings_recurring == 1

    async with db() as s:
        canonical = (
            (await s.execute(select(Finding).where(Finding.scan_id == scan_a))).scalars().one()
        )
        occurrence = (
            (await s.execute(select(Finding).where(Finding.scan_id == scan_b))).scalars().one()
        )

        assert canonical.original_finding_id is None
        assert occurrence.original_finding_id == canonical.id
        assert canonical.fingerprint == occurrence.fingerprint
        assert canonical.nb_occurrences == 2
        assert occurrence.nb_occurrences == 1


@pytest.mark.asyncio
async def test_per_scan_reporting_preserved_across_scans(db):
    """Each scan must still report the issue it detected."""
    tid = await _seed_target(db)
    scans = [await _new_scan(db, tid) for _ in range(3)]
    for sid in scans:
        await _persist(db, _nuclei_result(), sid, tid)

    async with db() as s:
        for sid in scans:
            rows = (await s.execute(select(Finding).where(Finding.scan_id == sid))).scalars().all()
            assert len(rows) == 1, f"scan {sid} must report its own detection"

        canonical = (
            (await s.execute(select(Finding).where(Finding.original_finding_id.is_(None))))
            .scalars()
            .all()
        )
        assert len(canonical) == 1
        assert canonical[0].nb_occurrences == 3


@pytest.mark.asyncio
async def test_first_seen_preserved_last_seen_updated(db):
    tid = await _seed_target(db)
    scan_a = await _new_scan(db, tid)
    scan_b = await _new_scan(db, tid)

    await _persist(db, _nuclei_result(), scan_a, tid)

    async with db() as s:
        canonical = (
            (await s.execute(select(Finding).where(Finding.scan_id == scan_a))).scalars().one()
        )
        original_first_seen = canonical.first_seen
        # Backdate so the later scan is unambiguously newer.
        canonical.first_seen = datetime.now(UTC) - timedelta(days=10)
        canonical.last_seen = canonical.first_seen
        backdated = canonical.first_seen
        await s.commit()

    await _persist(db, _nuclei_result(), scan_b, tid)

    async with db() as s:
        canonical = (
            (await s.execute(select(Finding).where(Finding.original_finding_id.is_(None))))
            .scalars()
            .one()
        )
        # SQLite returns naive datetimes, so compare in UTC-aware terms.
        assert as_utc(canonical.first_seen) == as_utc(backdated), "first_seen must not move forward"
        assert as_utc(canonical.last_seen) > as_utc(backdated), "last_seen must advance"
    assert original_first_seen is not None


@pytest.mark.asyncio
async def test_different_target_not_merged(db):
    """Identity is scoped per target."""
    async with db() as s:
        t1 = Target(
            name="a",
            target="a.example.com",
            target_type=TargetType.DOMAIN,
            authorized=True,
            scope="a.example.com",
        )
        t2 = Target(
            name="b",
            target="b.example.com",
            target_type=TargetType.DOMAIN,
            authorized=True,
            scope="b.example.com",
        )
        s.add_all([t1, t2])
        await s.commit()
        await s.refresh(t1)
        await s.refresh(t2)
        tid1, tid2 = t1.id, t2.id

    s1 = await _new_scan(db, tid1)
    s2 = await _new_scan(db, tid2)
    await _persist(db, _nuclei_result(), s1, tid1)
    pr = await _persist(db, _nuclei_result(), s2, tid2)

    assert pr.findings_recurring == 0, "different targets are different findings"
    async with db() as s:
        canonicals = (
            (await s.execute(select(Finding).where(Finding.original_finding_id.is_(None))))
            .scalars()
            .all()
        )
        assert len(canonicals) == 2


@pytest.mark.asyncio
async def test_fingerprint_stored_with_algo_marker(db):
    tid = await _seed_target(db)
    sid = await _new_scan(db, tid)
    await _persist(db, _nuclei_result(), sid, tid)

    async with db() as s:
        row = (await s.execute(select(Finding))).scalars().one()
        assert len(row.fingerprint) == 64
        assert row.fingerprint_algo == FINGERPRINT_ALGO


# ---------------------------------------------------------------------------
# 3. Re-import idempotency
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_artifact_reimport_into_same_scan_is_idempotent(db, tmp_path):
    """Re-importing a byte-identical artifact must not change any count."""
    from lynexpt.artifacts.reimport import reimport_artifact

    tid = await _seed_target(db)
    sid = await _new_scan(db, tid)
    storage = ArtifactStorage(root=tmp_path / "artifacts")

    content = (
        json.dumps(
            {
                "template-id": "sqli-detect",
                "info": {"name": "SQL Injection", "severity": "high"},
                "host": "example.com",
                "matched-at": "https://example.com/login",
                "matcher-name": "error-based",
            }
        )
        + "\n"
    ).encode()
    stored = storage.store_artifact(content, sid, "nuclei", ArtifactKind.JSONL)

    async with db() as s:
        artifact = RawArtifact(
            scan_id=sid,
            tool="nuclei",
            artifact_format=ArtifactFormat.JSONL,
            file_path=stored.relative_path,
            sha256=stored.sha256,
            size_bytes=stored.size_bytes,
            created_at=stored.created_at,
            target="example.com",
        )
        s.add(artifact)
        await s.commit()
        await s.refresh(artifact)
        artifact_id = artifact.id

    async def do_reimport():
        async with db() as s:
            art = await s.get(RawArtifact, artifact_id)
            res = reimport_artifact(art, storage)
            assert res.ok
            pr = await ImportPersister().persist(
                res.import_result,
                sid,
                tid,
                SCOPE,
                s,
                artifact_dir=tmp_path / "artifacts",
            )
            await s.commit()
            return pr

    await do_reimport()
    async with db() as s:
        before = len((await s.execute(select(Finding))).scalars().all())

    second = await do_reimport()

    async with db() as s:
        after = (await s.execute(select(Finding))).scalars().all()
        assert len(after) == before, "re-import must not add findings"
        assert second.findings_created == 0
        assert second.findings_deduplicated == 1
        assert after[0].nb_occurrences == 1, "re-import is not a new detection"


@pytest.mark.asyncio
async def test_reimport_does_not_duplicate_services_or_observations(db, tmp_path):
    tid = await _seed_target(db)
    sid = await _new_scan(db, tid)

    xml = """<?xml version="1.0"?><nmaprun scanner="nmap" version="7.991">
<host><status state="up"/><address addr="1.2.3.4" addrtype="ipv4"/>
<hostnames><hostname name="example.com" type="user"/></hostnames>
<ports><port protocol="tcp" portid="443"><state state="open" reason="syn-ack"/>
<service name="https" product="nginx"/></port></ports></host></nmaprun>"""

    def build():
        from lynexpt.scanners.nmap.parser import parse_nmap_xml

        sr = ScannerResult(
            tool="nmap", command=["nmap"], exit_code=0, stdout=xml, stderr="", execution_time=1.0
        )
        sr.raw_findings = parse_nmap_xml(xml)
        return NmapImporter().build_import_result(sr, target="example.com")

    await _persist(db, build(), sid, tid, tmp_path / "a")
    pr = await _persist(db, build(), sid, tid, tmp_path / "a")

    assert pr.services_created == 0 and pr.services_reused == 1
    assert pr.observations_created == 0 and pr.observations_reused == 1

    async with db() as s:
        assert len((await s.execute(select(Service))).scalars().all()) == 1
        assert len((await s.execute(select(Observation))).scalars().all()) == 1


# ---------------------------------------------------------------------------
# 4. Service dedupe
# ---------------------------------------------------------------------------
async def _persist_service(db, tid, sid, **over):
    fields = dict(hostname="example.com", port=443, protocol="tcp", state="open")
    fields.update(over)
    result = ImportResult(tool="nmap")
    result.assets.append(AssetRecord(hostname="example.com", asset_type="domain", source="nmap"))
    result.services.append(ServiceRecord(**fields))
    return await _persist(db, result, sid, tid)


@pytest.mark.asyncio
async def test_same_asset_protocol_port_is_one_service(db):
    tid = await _seed_target(db)
    sid = await _new_scan(db, tid)
    await _persist_service(db, tid, sid)
    pr = await _persist_service(db, tid, sid)

    assert pr.services_created == 0
    assert pr.services_reused == 1
    async with db() as s:
        assert len((await s.execute(select(Service))).scalars().all()) == 1


@pytest.mark.asyncio
async def test_repeated_service_import_updates_metadata(db):
    """A version upgrade updates the row; it does not create a second service."""
    tid = await _seed_target(db)
    sid = await _new_scan(db, tid)
    await _persist_service(db, tid, sid, product="nginx", version="1.18")
    await _persist_service(db, tid, sid, product="nginx", version="1.24")

    async with db() as s:
        rows = (await s.execute(select(Service))).scalars().all()
        assert len(rows) == 1
        assert rows[0].version == "1.24"


@pytest.mark.asyncio
async def test_empty_incoming_metadata_does_not_erase_stored(db):
    """A scan without -sV must not wipe version data an earlier scan captured."""
    tid = await _seed_target(db)
    sid = await _new_scan(db, tid)
    await _persist_service(db, tid, sid, product="nginx", version="1.18")
    await _persist_service(db, tid, sid, product=None, version=None)

    async with db() as s:
        row = (await s.execute(select(Service))).scalars().one()
        assert row.version == "1.18"
        assert row.product == "nginx"


@pytest.mark.asyncio
async def test_different_port_creates_separate_service(db):
    tid = await _seed_target(db)
    sid = await _new_scan(db, tid)
    await _persist_service(db, tid, sid, port=443)
    await _persist_service(db, tid, sid, port=80)

    async with db() as s:
        assert len((await s.execute(select(Service))).scalars().all()) == 2


@pytest.mark.asyncio
async def test_different_protocol_creates_separate_service(db):
    tid = await _seed_target(db)
    sid = await _new_scan(db, tid)
    await _persist_service(db, tid, sid, port=53, protocol="tcp")
    await _persist_service(db, tid, sid, port=53, protocol="udp")

    async with db() as s:
        assert len((await s.execute(select(Service))).scalars().all()) == 2


# ---------------------------------------------------------------------------
# 5. Endpoint dedupe
# ---------------------------------------------------------------------------
async def _persist_endpoint(db, tid, sid, url, **over):
    result = ImportResult(tool="httpx")
    result.assets.append(AssetRecord(hostname="example.com", asset_type="domain", source="httpx"))
    result.endpoints.append(EndpointRecord(url=url, hostname="example.com", **over))
    return await _persist(db, result, sid, tid)


@pytest.mark.asyncio
async def test_equivalent_urls_dedupe(db):
    tid = await _seed_target(db)
    sid = await _new_scan(db, tid)
    await _persist_endpoint(db, tid, sid, "https://example.com/api")
    pr = await _persist_endpoint(db, tid, sid, "HTTPS://Example.COM:443/api#frag")

    assert pr.endpoints_created == 0
    assert pr.endpoints_reused == 1
    async with db() as s:
        rows = (await s.execute(select(Endpoint))).scalars().all()
        assert len(rows) == 1
        assert rows[0].normalized_url == "https://example.com/api"


@pytest.mark.asyncio
async def test_genuinely_different_urls_stay_separate(db):
    tid = await _seed_target(db)
    sid = await _new_scan(db, tid)
    for url in (
        "https://example.com/admin",
        "https://example.com/admin/",
        "https://example.com/api?action=read",
        "https://example.com/api?action=delete",
    ):
        await _persist_endpoint(db, tid, sid, url)

    async with db() as s:
        assert len((await s.execute(select(Endpoint))).scalars().all()) == 4


@pytest.mark.asyncio
async def test_endpoint_metadata_refreshed_on_reuse(db):
    tid = await _seed_target(db)
    sid = await _new_scan(db, tid)
    await _persist_endpoint(db, tid, sid, "https://example.com/a", status_code=200)
    await _persist_endpoint(
        db, tid, sid, "https://example.com/a", status_code=403, title="Forbidden"
    )

    async with db() as s:
        row = (await s.execute(select(Endpoint))).scalars().one()
        assert row.status_code == 403
        assert row.title == "Forbidden"


# ---------------------------------------------------------------------------
# 6. Observation dedupe
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_repeated_open_port_observation_dedupes(db):
    tid = await _seed_target(db)
    sid = await _new_scan(db, tid)

    def build():
        result = ImportResult(tool="nmap")
        result.assets.append(
            AssetRecord(hostname="example.com", asset_type="domain", source="nmap")
        )
        result.services.append(
            ServiceRecord(hostname="example.com", port=443, protocol="tcp", state="open")
        )
        result.observations.append(
            ObservationRecord(
                tool="nmap",
                observation_type="open_port",
                title="Port 443/tcp open",
                asset_hostname="example.com",
                service_index=0,
                identity_fields={"protocol": "tcp", "port": "443"},
            )
        )
        return result

    await _persist(db, build(), sid, tid)
    pr = await _persist(db, build(), sid, tid)

    assert pr.observations_created == 0
    assert pr.observations_reused == 1
    async with db() as s:
        assert len((await s.execute(select(Observation))).scalars().all()) == 1


@pytest.mark.asyncio
async def test_technology_observation_dedupes_by_endpoint_and_name(db):
    tid = await _seed_target(db)
    sid = await _new_scan(db, tid)

    def build(tech):
        result = ImportResult(tool="httpx")
        result.assets.append(
            AssetRecord(hostname="example.com", asset_type="domain", source="httpx")
        )
        result.endpoints.append(EndpointRecord(url="https://example.com/", hostname="example.com"))
        result.observations.append(
            ObservationRecord(
                tool="httpx",
                observation_type="technology",
                title=f"Technology: {tech}",
                asset_hostname="example.com",
                endpoint_index=0,
                identity_fields={"technology": tech},
            )
        )
        return result

    await _persist(db, build("nginx"), sid, tid)
    same = await _persist(db, build("nginx"), sid, tid)
    other = await _persist(db, build("apache"), sid, tid)

    assert same.observations_reused == 1
    assert other.observations_created == 1
    async with db() as s:
        rows = (await s.execute(select(Observation))).scalars().all()
        assert len(rows) == 2


@pytest.mark.asyncio
async def test_unrelated_observations_do_not_merge(db):
    """Different facts with the same title must stay separate."""
    tid = await _seed_target(db)
    sid = await _new_scan(db, tid)

    result = ImportResult(tool="mixed")
    result.assets.append(AssetRecord(hostname="example.com", asset_type="domain", source="x"))
    result.endpoints.append(EndpointRecord(url="https://example.com/", hostname="example.com"))
    result.observations.append(
        ObservationRecord(
            tool="nmap",
            observation_type="open_port",
            title="Same Title",
            asset_hostname="example.com",
            identity_fields={"protocol": "tcp", "port": "443"},
        )
    )
    result.observations.append(
        ObservationRecord(
            tool="httpx",
            observation_type="technology",
            title="Same Title",
            asset_hostname="example.com",
            endpoint_index=0,
            identity_fields={"technology": "nginx"},
        )
    )
    pr = await _persist(db, result, sid, tid)

    assert pr.observations_created == 2
    assert pr.observations_reused == 0


@pytest.mark.asyncio
async def test_observation_identity_hash_persisted(db):
    tid = await _seed_target(db)
    sid = await _new_scan(db, tid)
    result = ImportResult(tool="nmap")
    result.assets.append(AssetRecord(hostname="example.com", asset_type="domain", source="nmap"))
    result.observations.append(
        ObservationRecord(
            tool="nmap",
            observation_type="open_port",
            title="Port 443/tcp open",
            asset_hostname="example.com",
            identity_fields={"protocol": "tcp", "port": "443"},
        )
    )
    await _persist(db, result, sid, tid)

    async with db() as s:
        row = (await s.execute(select(Observation))).scalars().one()
        assert row.identity_hash is not None
        assert len(row.identity_hash) == 64


# ---------------------------------------------------------------------------
# 7. Evidence dedupe
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_identical_evidence_not_duplicated(db):
    tid = await _seed_target(db)
    sid = await _new_scan(db, tid)
    await _persist(db, _nuclei_result(), sid, tid)
    async with db() as s:
        before = len((await s.execute(select(Evidence))).scalars().all())

    pr = await _persist(db, _nuclei_result(), sid, tid)

    async with db() as s:
        after = len((await s.execute(select(Evidence))).scalars().all())
    assert after == before, "identical evidence must not be duplicated"
    assert pr.evidence_deduplicated > 0


@pytest.mark.asyncio
async def test_new_evidence_attached_to_existing_finding(db):
    """Deduplicating a finding must never cost us genuinely new proof."""
    tid = await _seed_target(db)
    sid = await _new_scan(db, tid)
    await _persist(db, _nuclei_result(), sid, tid)

    async with db() as s:
        before = len((await s.execute(select(Evidence))).scalars().all())

    # Same identity, different response body.
    variant = dict(NUCLEI_RAW, response="HTTP/1.1 200 OK\r\n\r\nDIFFERENT BODY")
    pr = await _persist(db, _nuclei_result([variant]), sid, tid)

    assert pr.findings_created == 0, "same identity reuses the finding"
    async with db() as s:
        rows = (await s.execute(select(Evidence))).scalars().all()
        assert len(rows) > before, "new evidence must be attached"
        assert len((await s.execute(select(Finding))).scalars().all()) == 1


@pytest.mark.asyncio
async def test_evidence_content_hash_persisted(db):
    tid = await _seed_target(db)
    sid = await _new_scan(db, tid)
    await _persist(db, _nuclei_result(), sid, tid)

    async with db() as s:
        rows = (await s.execute(select(Evidence))).scalars().all()
        assert rows
        for row in rows:
            assert row.content_hash is not None
            assert len(row.content_hash) == 64


# ---------------------------------------------------------------------------
# 8. Legacy pre-Phase-E findings
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_legacy_findings_preserved_and_excluded_from_dedupe(db):
    """
    Pre-Phase-E rows (16-char fingerprint, NULL algo) are left untouched and
    never merge with a modern identity.
    """
    tid = await _seed_target(db)
    legacy_scan = await _new_scan(db, tid)
    now = datetime.now(UTC)

    async with db() as s:
        s.add(
            Finding(
                target_id=tid,
                scan_id=legacy_scan,
                title="Open port 21/tcp (ftp)",
                severity=Severity.INFO,
                tool="nmap",
                host="example.com",
                fingerprint="a1b2c3d4e5f60718",  # 16 chars, pre-Phase-E
                fingerprint_algo=None,
                first_seen=now,
                last_seen=now,
            )
        )
        await s.commit()

    new_scan = await _new_scan(db, tid)
    pr = await _persist(db, _nuclei_result(), new_scan, tid)

    assert pr.findings_created == 1
    assert pr.findings_recurring == 0, "must not link to a legacy row"

    async with db() as s:
        legacy = (
            (await s.execute(select(Finding).where(Finding.scan_id == legacy_scan))).scalars().one()
        )
        assert legacy.fingerprint == "a1b2c3d4e5f60718", "legacy row unmodified"
        assert legacy.fingerprint_algo is None
        assert legacy.original_finding_id is None


@pytest.mark.asyncio
async def test_legacy_row_with_colliding_fingerprint_not_merged(db):
    """Even an exact string match must not merge across algorithm versions."""
    tid = await _seed_target(db)
    legacy_scan = await _new_scan(db, tid)
    modern_scan = await _new_scan(db, tid)
    now = datetime.now(UTC)

    result = _nuclei_result()
    modern_fp = result.findings[0].fingerprint

    async with db() as s:
        s.add(
            Finding(
                target_id=tid,
                scan_id=legacy_scan,
                title="Legacy",
                severity=Severity.INFO,
                tool="nmap",
                host="example.com",
                fingerprint=modern_fp,  # same string...
                fingerprint_algo=None,  # ...but a different algorithm
                first_seen=now,
                last_seen=now,
            )
        )
        await s.commit()

    pr = await _persist(db, result, modern_scan, tid)
    assert pr.findings_recurring == 0

    async with db() as s:
        modern = (
            (await s.execute(select(Finding).where(Finding.scan_id == modern_scan))).scalars().one()
        )
        assert modern.original_finding_id is None


# ---------------------------------------------------------------------------
# 9. Performance — indexed lookups, no Python-side table scans
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_dedupe_lookup_is_indexed_not_a_full_scan(db):
    """
    Resolving a finding must issue bounded, indexed queries — never load the
    findings table into Python.
    """
    from lynexpt.dedup.findings import resolve_finding

    tid = await _seed_target(db)
    sid = await _new_scan(db, tid)

    # Seed a number of unrelated findings.
    for i in range(50):
        rec = dict(
            NUCLEI_RAW,
            template_id=f"tpl-{i}",
            matched_at=f"https://example.com/p{i}",
            url=f"https://example.com/p{i}",
        )
        await _persist(db, _nuclei_result([rec]), sid, tid)

    statements: list[str] = []

    async with db() as s:
        original_execute = s.execute

        async def tracking_execute(stmt, *a, **kw):
            statements.append(str(stmt))
            return await original_execute(stmt, *a, **kw)

        s.execute = tracking_execute  # type: ignore[method-assign]
        record = _nuclei_result().findings[0]
        await resolve_finding(record, sid, tid, s)

    assert statements, "expected at least one query"
    for stmt in statements:
        assert "LIMIT" in stmt.upper(), "dedupe queries must be bounded"
        assert "fingerprint" in stmt, "lookup must use the indexed fingerprint column"


@pytest.mark.asyncio
async def test_dedupe_indexes_exist(db):
    """The indexes the dedupe lookups rely on must actually be created."""
    from sqlalchemy import text

    async with db() as s:
        rows = (await s.execute(text("SELECT name FROM sqlite_master WHERE type='index'"))).all()
    names = {r[0] for r in rows}

    for expected in (
        "ix_services_identity",
        "ix_endpoints_identity",
        "ix_observations_identity",
        "ix_evidence_identity",
    ):
        assert expected in names, f"missing index {expected}"
