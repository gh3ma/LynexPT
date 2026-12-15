"""
Regression tests for the Nmap port-state correctness fix.

Origin: the Scan #8 investigation. Scan #8's 20 false "open" ports were caused
by on-path TCP interception, not by this bug — the raw XML genuinely said all
20 were open. But the investigation surfaced a separate latent defect: neither
the parser nor the importer gated on state, so a "closed" or "filtered" port
would have been recorded as a Service plus an OPEN_PORT observation, and a
missing state defaulted to "open".

Contract enforced here:
  - Service + OPEN_PORT Observation are created ONLY when state == "open"
  - closed / filtered / open|filtered / unfiltered / unknown / missing never do
  - a missing state is never defaulted to "open"
  - the parser stays faithful to the XML; the importer makes the decision
"""

import pytest
import pytest_asyncio
from sqlalchemy import select
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from lynexpt.core.scope import ScopeEngine
from lynexpt.importers import ImportPersister, NmapImporter
from lynexpt.models.base import Base
from lynexpt.models.finding import Finding
from lynexpt.models.observation import Observation, ObservationType
from lynexpt.models.scan import Scan, ScanStatus
from lynexpt.models.service import Service
from lynexpt.models.target import Target, TargetType
from lynexpt.scanners.base import ScannerResult
from lynexpt.scanners.nmap.parser import parse_nmap_xml

# The exact scenario from the fix request: 22 closed, 80 open, 443 filtered,
# 161 open|filtered.
MIXED_STATE_XML = """<?xml version="1.0"?>
<nmaprun scanner="nmap" version="7.991">
<host><status state="up"/>
<address addr="10.0.0.1" addrtype="ipv4"/>
<hostnames><hostname name="lab.invalid" type="user"/></hostnames>
<ports>
<port protocol="tcp" portid="22"><state state="closed" reason="conn-refused"/><service name="ssh" method="table"/></port>
<port protocol="tcp" portid="80"><state state="open" reason="syn-ack"/><service name="http" method="table"/></port>
<port protocol="tcp" portid="443"><state state="filtered" reason="no-response"/><service name="https" method="table"/></port>
<port protocol="udp" portid="161"><state state="open|filtered" reason="no-response"/><service name="snmp" method="table"/></port>
</ports></host></nmaprun>"""


def _import(xml: str, target: str = "lab.invalid"):
    records = parse_nmap_xml(xml)
    result = ScannerResult(
        tool="nmap", command=["nmap"], exit_code=0, stdout=xml, stderr="", execution_time=0.1
    )
    result.raw_findings = records
    return records, NmapImporter().build_import_result(result, target=target)


# ---------------------------------------------------------------------------
# The headline case
# ---------------------------------------------------------------------------
def test_mixed_states_produce_exactly_one_service():
    _, result = _import(MIXED_STATE_XML)
    assert len(result.services) == 1
    assert result.services[0].port == 80
    assert result.services[0].state == "open"


def test_mixed_states_produce_exactly_one_open_port_observation():
    _, result = _import(MIXED_STATE_XML)
    open_obs = [
        o for o in result.observations if o.observation_type == ObservationType.OPEN_PORT.value
    ]
    assert len(open_obs) == 1
    assert "80/tcp" in open_obs[0].title


def test_mixed_states_create_no_observations_for_non_open_ports():
    _, result = _import(MIXED_STATE_XML)
    titles = " ".join(o.title for o in result.observations)
    for port in ("22/tcp", "443/tcp", "161/udp"):
        assert port not in titles, f"port {port} must not produce an observation"


def test_non_open_ports_are_recorded_in_metadata():
    """Skipped ports stay auditable without being persisted as open."""
    _, result = _import(MIXED_STATE_XML)
    assert result.metadata["non_open_count"] == 3
    assert result.metadata["non_open_ports"] == {
        "closed": 1,
        "filtered": 1,
        "open|filtered": 1,
    }
    assert result.metadata["service_count"] == 1


def test_parser_still_reports_every_port_element():
    """The parser stays faithful to the XML; only the importer filters."""
    records, _ = _import(MIXED_STATE_XML)
    assert len(records) == 4
    assert {r["state"] for r in records} == {
        "closed",
        "open",
        "filtered",
        "open|filtered",
    }


# ---------------------------------------------------------------------------
# Each non-open state individually
# ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    "state",
    [
        "closed",
        "filtered",
        "open|filtered",
        "unfiltered",
        "unknown",
        "closed|filtered",
    ],
)
def test_single_non_open_state_creates_nothing(state):
    xml = f"""<?xml version="1.0"?>
<nmaprun scanner="nmap" version="7.991">
<host><status state="up"/>
<address addr="10.0.0.1" addrtype="ipv4"/>
<hostnames><hostname name="lab.invalid" type="user"/></hostnames>
<ports><port protocol="tcp" portid="8080"><state state="{state}" reason="x"/>
<service name="http-proxy" method="table"/></port></ports></host></nmaprun>"""
    _, result = _import(xml)
    assert result.services == [], f"state={state!r} must not create a Service"
    assert result.observations == [], f"state={state!r} must not create an Observation"


def test_open_state_is_matched_exactly_not_by_prefix():
    """'open|filtered' starts with 'open' but is not open."""
    xml = """<?xml version="1.0"?>
<nmaprun scanner="nmap" version="7.991">
<host><status state="up"/>
<address addr="10.0.0.1" addrtype="ipv4"/>
<hostnames><hostname name="lab.invalid" type="user"/></hostnames>
<ports><port protocol="udp" portid="161"><state state="open|filtered" reason="no-response"/>
<service name="snmp" method="table"/></port></ports></host></nmaprun>"""
    _, result = _import(xml)
    assert result.services == []
    assert result.observations == []


# ---------------------------------------------------------------------------
# Missing / malformed state must never default to open
# ---------------------------------------------------------------------------
def test_missing_state_element_does_not_default_to_open():
    xml = """<?xml version="1.0"?>
<nmaprun scanner="nmap" version="7.991">
<host><status state="up"/>
<address addr="10.0.0.1" addrtype="ipv4"/>
<hostnames><hostname name="lab.invalid" type="user"/></hostnames>
<ports><port protocol="tcp" portid="9999"><service name="mystery" method="table"/></port>
</ports></host></nmaprun>"""
    records, result = _import(xml)
    # The parser preserves the malformed record with an empty state...
    assert len(records) == 1
    assert records[0]["state"] == ""
    # ...and the importer refuses to treat it as open.
    assert result.services == []
    assert result.observations == []
    assert result.metadata["non_open_ports"] == {"<missing>": 1}


def test_empty_state_attribute_does_not_default_to_open():
    xml = """<?xml version="1.0"?>
<nmaprun scanner="nmap" version="7.991">
<host><status state="up"/>
<address addr="10.0.0.1" addrtype="ipv4"/>
<hostnames><hostname name="lab.invalid" type="user"/></hostnames>
<ports><port protocol="tcp" portid="9999"><state state="" reason="x"/>
<service name="mystery" method="table"/></port></ports></host></nmaprun>"""
    _, result = _import(xml)
    assert result.services == []
    assert result.observations == []


def test_importer_does_not_default_missing_state_key():
    """A raw record with no 'state' key at all must not be treated as open."""
    scanner_result = ScannerResult(
        tool="nmap", command=["nmap"], exit_code=0, stdout="", stderr="", execution_time=0.1
    )
    scanner_result.raw_findings = [
        {
            "hostname": "lab.invalid",
            "ip": "10.0.0.1",
            "port": 445,
            "protocol": "tcp",
            "service_name": "microsoft-ds",
        },
    ]
    result = NmapImporter().build_import_result(scanner_result, target="lab.invalid")
    assert result.services == []
    assert result.observations == []


def test_state_none_does_not_default_to_open():
    scanner_result = ScannerResult(
        tool="nmap", command=["nmap"], exit_code=0, stdout="", stderr="", execution_time=0.1
    )
    scanner_result.raw_findings = [
        {"hostname": "lab.invalid", "port": 80, "protocol": "tcp", "state": None},
    ]
    result = NmapImporter().build_import_result(scanner_result, target="lab.invalid")
    assert result.services == []


# ---------------------------------------------------------------------------
# Open ports still work, including casing and whitespace
# ---------------------------------------------------------------------------
def test_open_port_still_creates_service_and_observation():
    xml = """<?xml version="1.0"?>
<nmaprun scanner="nmap" version="7.991">
<host><status state="up"/>
<address addr="10.0.0.1" addrtype="ipv4"/>
<hostnames><hostname name="lab.invalid" type="user"/></hostnames>
<ports><port protocol="tcp" portid="443"><state state="open" reason="syn-ack"/>
<service name="https" product="nginx" version="1.18" method="probed"/></port>
</ports></host></nmaprun>"""
    _, result = _import(xml)
    assert len(result.services) == 1
    svc = result.services[0]
    assert svc.port == 443 and svc.state == "open"
    assert svc.product == "nginx" and svc.version == "1.18"
    assert len(result.observations) == 1
    assert result.observations[0].observation_type == ObservationType.OPEN_PORT.value


@pytest.mark.parametrize("raw_state", ["open", "OPEN", " open ", "Open"])
def test_open_state_normalised(raw_state):
    scanner_result = ScannerResult(
        tool="nmap", command=["nmap"], exit_code=0, stdout="", stderr="", execution_time=0.1
    )
    scanner_result.raw_findings = [
        {"hostname": "lab.invalid", "port": 80, "protocol": "tcp", "state": raw_state},
    ]
    result = NmapImporter().build_import_result(scanner_result, target="lab.invalid")
    assert len(result.services) == 1, f"{raw_state!r} should be recognised as open"


def test_all_open_ports_all_create_services():
    """The Scan #8 shape: every port genuinely open. All must be kept."""
    ports = "".join(
        f'<port protocol="tcp" portid="{p}"><state state="open" reason="syn-ack"/>'
        f'<service name="svc{p}" method="table"/></port>'
        for p in (21, 22, 80, 443, 3306)
    )
    xml = f"""<?xml version="1.0"?>
<nmaprun scanner="nmap" version="7.991">
<host><status state="up"/>
<address addr="10.0.0.1" addrtype="ipv4"/>
<hostnames><hostname name="lab.invalid" type="user"/></hostnames>
<ports>{ports}</ports></host></nmaprun>"""
    _, result = _import(xml)
    assert len(result.services) == 5
    assert len(result.observations) == 5
    assert result.metadata["non_open_count"] == 0


def test_nmap_still_creates_no_findings():
    """Phase A invariant is unaffected by this fix."""
    _, result = _import(MIXED_STATE_XML)
    assert result.findings == []


# ---------------------------------------------------------------------------
# Persisted end-to-end
# ---------------------------------------------------------------------------
@pytest_asyncio.fixture()
async def db():
    eng = create_async_engine("sqlite+aiosqlite:///:memory:", echo=False)
    async with eng.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    factory = async_sessionmaker(eng, expire_on_commit=False)
    yield factory
    await eng.dispose()


async def _seed(factory):
    async with factory() as s:
        target = Target(
            name="lab",
            target="lab.invalid",
            target_type=TargetType.DOMAIN,
            authorized=True,
            scope="lab.invalid",
        )
        s.add(target)
        await s.flush()
        scan = Scan(target_id=target.id, profile="safe", status=ScanStatus.COMPLETED)
        s.add(scan)
        await s.flush()
        await s.commit()
        return target.id, scan.id


@pytest.mark.asyncio
async def test_persisted_mixed_states_yield_only_port_80(db, tmp_path):
    tid, sid = await _seed(db)
    _, result = _import(MIXED_STATE_XML)

    async with db() as s:
        pr = await ImportPersister().persist(
            result,
            sid,
            tid,
            ScopeEngine(["lab.invalid"], [], []),
            s,
            artifact_dir=tmp_path / "artifacts",
        )
        await s.commit()

    assert pr.services_created == 1
    assert pr.observations_created == 1

    async with db() as s:
        services = (await s.execute(select(Service).where(Service.scan_id == sid))).scalars().all()
        assert len(services) == 1
        assert services[0].port == 80
        assert services[0].state == "open"

        observations = (
            (await s.execute(select(Observation).where(Observation.scan_id == sid))).scalars().all()
        )
        assert len(observations) == 1
        assert observations[0].observation_type is ObservationType.OPEN_PORT
        assert "80/tcp" in observations[0].title

        # Phase A invariant still holds.
        assert (
            await s.execute(select(Finding).where(Finding.scan_id == sid))
        ).scalars().all() == []


# ---------------------------------------------------------------------------
# The real Scan #8 artifact is unaffected — it was genuinely all-open
# ---------------------------------------------------------------------------
def test_scan_8_artifact_unchanged_by_this_fix():
    """
    Scan #8's XML reported all 20 ports as state="open", so the state gate does
    not change its outcome. This documents that the anomaly had a different
    cause (on-path TCP interception) and is not fixed by this change.
    """
    from pathlib import Path

    artifact = Path("data/artifacts/scans/8/nmap/nmap_f1e1e40e1ada.xml")
    if not artifact.exists():
        pytest.skip("Scan #8 artifact not present in this environment")

    records, result = _import(artifact.read_text(), target="demo-shop.example.com")
    assert len(records) == 20
    assert {r["state"] for r in records} == {"open"}
    # Still 20, because the XML genuinely said 20 were open.
    assert len(result.services) == 20
    assert result.metadata["non_open_count"] == 0
