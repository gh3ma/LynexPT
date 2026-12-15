"""
Nmap profile settings and scan-quality heuristics.

Two concerns, both narrow:

1. Safe is genuinely lightweight (no version probing, top 20), and each profile
   gets its own timeout rather than silently falling back to one class default.
2. Nmap output that looks like it may have been answered by a middlebox raises
   a warning, without suppressing results or promoting them to findings.

No external network scanning.
"""

import pytest
import pytest_asyncio
from sqlalchemy import select
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from lynexpt.core.profiles import get_profile_settings, validate_stage_config
from lynexpt.importers import NmapImporter
from lynexpt.models.base import Base
from lynexpt.models.finding import Finding
from lynexpt.models.observation import Observation, ObservationType
from lynexpt.models.scan import Scan, ScanStage, ScanStatus, StageStatus
from lynexpt.models.service import Service
from lynexpt.models.target import Target, TargetType
from lynexpt.scanners.base import ScannerResult
from lynexpt.scanners.nmap.parser import parse_nmap_scan_metadata, parse_nmap_xml
from lynexpt.scanners.nmap.quality import evaluate_nmap_quality
from lynexpt.scanners.nmap.runner import NmapScanner


def _cmd(profile: str) -> str:
    cfg = get_profile_settings(profile)["nmap"]
    scanner = NmapScanner(binary_path="nmap", timeout=cfg["timeout"])
    return " ".join(
        scanner.build_command(
            "example.com",
            output_file="/tmp/o.xml",
            port_profile=cfg["port_profile"],
            service_detection=cfg["service_detection"],
            version_light=cfg["version_light"],
            host_timeout=cfg["host_timeout"],
        )
    )


# ---------------------------------------------------------------------------
# 1. Profile command construction
# ---------------------------------------------------------------------------
def test_safe_has_no_version_detection():
    """Safe must never run -sV. Version probing is what blew the time budget."""
    cmd = _cmd("safe")
    assert "-sV" not in cmd
    assert "--version-light" not in cmd


def test_safe_uses_top_20_ports():
    assert "--top-ports 20" in _cmd("safe")


def test_safe_profile_settings():
    nmap = get_profile_settings("safe")["nmap"]
    assert nmap["service_detection"] is False
    assert nmap["port_profile"] == "common"
    assert nmap["scan_type"] == "connect"


def test_balanced_uses_version_light():
    cmd = _cmd("balanced")
    assert "-sV" in cmd
    assert "--version-light" in cmd
    assert "--top-ports 100" in cmd


def test_deep_uses_full_version_detection():
    cmd = _cmd("deep")
    assert "-sV" in cmd
    assert "--version-light" not in cmd, "Deep uses full-intensity probing"
    assert "--top-ports 1000" in cmd


@pytest.mark.parametrize("profile", ["safe", "balanced", "deep"])
def test_all_profiles_use_explicit_connect_scan(profile):
    """
    -sT is explicit so behaviour is identical privileged or not; nmap would
    otherwise switch to -sS as root.
    """
    assert "-sT" in _cmd(profile)


@pytest.mark.parametrize("profile", ["safe", "balanced", "deep"])
def test_all_profiles_keep_open_and_t4(profile):
    cmd = _cmd(profile)
    assert "--open" in cmd
    assert "-T4" in cmd


@pytest.mark.parametrize("profile", ["safe", "balanced", "deep"])
def test_host_timeout_present_and_below_process_timeout(profile):
    """nmap must give up and write partial results before the process is killed."""
    cfg = get_profile_settings(profile)["nmap"]
    assert f"--host-timeout {cfg['host_timeout']}s" in _cmd(profile)
    assert cfg["host_timeout"] < cfg["timeout"]


# ---------------------------------------------------------------------------
# 2. Per-profile timeouts
# ---------------------------------------------------------------------------
def test_timeouts_increase_with_profile_depth():
    safe = get_profile_settings("safe")["nmap"]["timeout"]
    balanced = get_profile_settings("balanced")["nmap"]["timeout"]
    deep = get_profile_settings("deep")["nmap"]["timeout"]
    assert safe < balanced < deep


def test_exact_profile_timeouts():
    assert get_profile_settings("safe")["nmap"]["timeout"] == 120
    assert get_profile_settings("balanced")["nmap"]["timeout"] == 300
    assert get_profile_settings("deep")["nmap"]["timeout"] == 900


def test_scanner_honours_supplied_timeout():
    """
    Regression: the engine previously never passed the profile timeout, so every
    profile silently used BaseScanner.default_timeout (300s).
    """
    for profile in ("safe", "balanced", "deep"):
        cfg = get_profile_settings(profile)["nmap"]
        scanner = NmapScanner(binary_path="nmap", timeout=cfg["timeout"])
        assert scanner.timeout == cfg["timeout"]


def test_engine_passes_profile_timeout_to_scanner():
    """The engine must construct NmapScanner with the profile's timeout."""
    import inspect

    from lynexpt.orchestration import engine

    source = inspect.getsource(engine.run_scan)
    assert 'timeout=nmap_cfg.get("timeout")' in source


def test_validate_rejects_host_timeout_at_or_above_timeout():
    errors = validate_stage_config({"nmap": {"timeout": 120, "host_timeout": 120}})
    assert any("host_timeout" in e for e in errors)


def test_validate_rejects_non_connect_scan_type():
    errors = validate_stage_config({"nmap": {"scan_type": "syn"}})
    assert any("scan_type" in e for e in errors)


def test_validate_accepts_default_profiles():
    for profile in ("safe", "balanced", "deep"):
        assert validate_stage_config(get_profile_settings(profile)) == []


# ---------------------------------------------------------------------------
# 3. Scan-quality heuristics
# ---------------------------------------------------------------------------
def _xml(ports, *, srtt="45000", hosthint="echo-reply", ttl="57", requested=None, method="table"):
    requested = requested if requested is not None else len(ports)
    body = "".join(
        f'<port protocol="tcp" portid="{p}"><state state="open" reason="syn-ack" '
        f'reason_ttl="{ttl}"/><service name="svc{p}" method="{method}" conf="3"/></port>'
        for p in ports
    )
    return f"""<?xml version="1.0"?>
<nmaprun scanner="nmap" version="7.991">
<scaninfo type="connect" protocol="tcp" numservices="{requested}" services="x"/>
<hosthint><status state="up" reason="{hosthint}" reason_ttl="{ttl}"/>
<address addr="93.184.216.34" addrtype="ipv4"/></hosthint>
<host><status state="up" reason="syn-ack" reason_ttl="{ttl}"/>
<address addr="93.184.216.34" addrtype="ipv4"/>
<hostnames><hostname name="example.com" type="user"/></hostnames>
<ports>{body}</ports>
<times srtt="{srtt}" rttvar="3000" to="100000"/>
</host>
<runstats><finished time="1" elapsed="1.5"/></runstats></nmaprun>"""


def _evaluate(xml):
    return evaluate_nmap_quality(parse_nmap_xml(xml), parse_nmap_scan_metadata(xml))


def test_normal_scan_triggers_no_warning():
    """A plausible result must stay clean — no crying wolf."""
    xml = _xml([80, 443], requested=20, srtt="45000", ttl="57")
    report = _evaluate(xml)
    assert report.suspicious is False
    assert report.warnings == []


def test_all_ports_open_warning():
    xml = _xml([21, 22, 23, 25, 53, 80, 110, 443], requested=8)
    report = _evaluate(xml)
    assert "all_ports_open" in report.signals
    assert any("Possible TCP interception" in w for w in report.warnings)


def test_all_open_below_sample_threshold_does_not_warn():
    """Two of two open is not evidence of anything."""
    report = _evaluate(_xml([80, 443], requested=2))
    assert "all_ports_open" not in report.signals


def test_zero_reason_ttl_warning():
    xml = _xml([21, 22, 23, 25, 80], requested=20, ttl="0")
    report = _evaluate(xml)
    assert "zero_reason_ttl" in report.signals


def test_nonzero_ttl_does_not_warn():
    report = _evaluate(_xml([21, 22, 23, 25, 80], requested=20, ttl="57"))
    assert "zero_reason_ttl" not in report.signals


def test_implausible_rtt_warning():
    """0.45 ms to a public IP is physically impossible."""
    xml = _xml([80, 443], requested=20, srtt="453")
    report = _evaluate(xml)
    assert "implausible_rtt" in report.signals
    assert any("implausibly low" in w for w in report.warnings)


def test_plausible_rtt_does_not_warn():
    report = _evaluate(_xml([80, 443], requested=20, srtt="45000"))
    assert "implausible_rtt" not in report.signals


def test_low_rtt_to_private_ip_does_not_warn():
    """A sub-millisecond RTT on the local network is entirely normal."""
    xml = _xml([80, 443], requested=20, srtt="300").replace("93.184.216.34", "192.168.1.10")
    report = _evaluate(xml)
    assert "implausible_rtt" not in report.signals


def test_unknown_response_warning():
    report = _evaluate(_xml([80, 443], requested=20, hosthint="unknown-response"))
    assert "unknown_discovery_response" in report.signals


def test_table_only_service_names_reported_alongside_other_signal():
    """Unverified service names are raised only when something else is wrong."""
    suspicious = _evaluate(_xml([21, 22, 23, 25, 80], requested=5, method="table"))
    assert "service_names_unverified" in suspicious.signals

    clean = _evaluate(_xml([80, 443], requested=20, method="table"))
    assert "service_names_unverified" not in clean.signals, (
        "table lookups alone are an accuracy caveat, not an interception signal"
    )


def test_warning_wording_is_hedged():
    """These are signals, not proof; the wording must not overclaim."""
    report = _evaluate(_xml([21, 22, 23, 25, 80], requested=5, ttl="0", srtt="453"))
    text = " ".join(report.warnings).lower()
    assert "possible" in text
    for overclaim in ("confirmed", "proven", "definitely", "is intercepted"):
        assert overclaim not in text


def test_empty_output_is_not_suspicious():
    assert evaluate_nmap_quality([], {}).suspicious is False


def test_quality_details_populated():
    report = _evaluate(_xml([21, 22, 23, 25, 80], requested=5, ttl="0"))
    assert report.details["ports_open"] == 5
    assert report.details["ports_requested"] == 5
    assert report.details["open_ports_with_zero_ttl"] == 5


# ---------------------------------------------------------------------------
# 4. Importer behaviour under a suspicious result
# ---------------------------------------------------------------------------
def _import(xml):
    sr = ScannerResult(
        tool="nmap", command=["nmap"], exit_code=0, stdout=xml, stderr="", execution_time=0.3
    )
    sr.raw_findings = parse_nmap_xml(xml)
    return NmapImporter().build_import_result(sr, target="example.com")


def test_suspicious_result_downgrades_observation_confidence():
    result = _import(_xml([21, 22, 23, 25, 80], requested=5, ttl="0", srtt="453"))
    assert result.metadata["quality_suspicious"] is True
    assert {o.confidence for o in result.observations} == {"medium"}


def test_clean_result_keeps_high_confidence():
    result = _import(_xml([80, 443], requested=20, srtt="45000", ttl="57"))
    assert result.metadata["quality_suspicious"] is False
    assert {o.confidence for o in result.observations} == {"high"}


def test_warning_does_not_convert_observations_into_findings():
    """A quality warning must never promote a port to a vulnerability."""
    result = _import(_xml([21, 22, 23, 25, 80], requested=5, ttl="0", srtt="453"))
    assert result.findings == []
    assert len(result.services) == 5
    assert all(o.observation_type == ObservationType.OPEN_PORT.value for o in result.observations)


def test_warning_does_not_suppress_results():
    """Suspicious results are annotated, never dropped."""
    ports = [21, 22, 23, 25, 80]
    result = _import(_xml(ports, requested=5, ttl="0", srtt="453"))
    assert len(result.services) == len(ports)
    assert len(result.observations) == len(ports)


def test_quality_metadata_exposed_on_import_result():
    result = _import(_xml([21, 22, 23, 25, 80], requested=5, ttl="0"))
    assert result.metadata["quality_signals"]
    assert result.metadata["quality_warnings"]
    assert result.warnings, "warnings must also surface on ImportResult.warnings"


def test_real_scan_8_artifact_flagged():
    """The artifact that prompted this work must trigger the heuristics."""
    from pathlib import Path

    artifact = Path("data/artifacts/scans/8/nmap/nmap_f1e1e40e1ada.xml")
    if not artifact.exists():
        pytest.skip("Scan #8 artifact not present in this environment")

    result = _import(artifact.read_text())
    assert result.metadata["quality_suspicious"] is True
    for expected in (
        "all_ports_open",
        "zero_reason_ttl",
        "implausible_rtt",
        "unknown_discovery_response",
    ):
        assert expected in result.metadata["quality_signals"]
    # Still 20 services — the data is preserved, only its confidence changes.
    assert len(result.services) == 20
    assert result.findings == []


# ---------------------------------------------------------------------------
# 5. Persisted warning and stage surface
# ---------------------------------------------------------------------------
@pytest_asyncio.fixture()
async def db():
    eng = create_async_engine("sqlite+aiosqlite:///:memory:", echo=False)
    async with eng.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    yield async_sessionmaker(eng, expire_on_commit=False)
    await eng.dispose()


@pytest.mark.asyncio
async def test_stage_carries_quality_warning(db):
    async with db() as s:
        t = Target(
            name="t",
            target="example.com",
            target_type=TargetType.DOMAIN,
            authorized=True,
            scope="example.com",
        )
        s.add(t)
        await s.flush()
        scan = Scan(target_id=t.id, profile="safe", status=ScanStatus.COMPLETED)
        s.add(scan)
        await s.flush()
        stage = ScanStage(
            scan_id=scan.id,
            name="nmap",
            tool="nmap",
            status=StageStatus.COMPLETED,
            quality_warning="Possible TCP interception or middlebox behavior.",
        )
        s.add(stage)
        await s.commit()
        stage_id = stage.id

    async with db() as s:
        row = await s.get(ScanStage, stage_id)
        assert row.quality_warning is not None
        # A quality concern is not a failure: the stage still completed.
        assert row.status is StageStatus.COMPLETED
        assert row.error is None


@pytest.mark.asyncio
async def test_persisted_suspicious_observations_are_medium_confidence(db):
    from lynexpt.core.scope import ScopeEngine
    from lynexpt.importers import ImportPersister

    async with db() as s:
        t = Target(
            name="t",
            target="example.com",
            target_type=TargetType.DOMAIN,
            authorized=True,
            scope="example.com",
        )
        s.add(t)
        await s.flush()
        scan = Scan(target_id=t.id, profile="safe", status=ScanStatus.COMPLETED)
        s.add(scan)
        await s.flush()
        await s.commit()
        tid, sid = t.id, scan.id

    result = _import(_xml([21, 22, 23, 25, 80], requested=5, ttl="0", srtt="453"))
    async with db() as s:
        await ImportPersister().persist(result, sid, tid, ScopeEngine(["example.com"], [], []), s)
        await s.commit()

    async with db() as s:
        observations = (await s.execute(select(Observation))).scalars().all()
        assert observations
        assert {o.confidence for o in observations} == {"medium"}
        # Services still recorded; findings still none.
        assert len((await s.execute(select(Service))).scalars().all()) == 5
        assert (await s.execute(select(Finding))).scalars().all() == []


# ---------------------------------------------------------------------------
# 6. Scan metadata parser
# ---------------------------------------------------------------------------
def test_scan_metadata_extraction():
    meta = parse_nmap_scan_metadata(_xml([80, 443], requested=20, srtt="45000"))
    assert meta["scan_type"] == "connect"
    assert meta["num_services_requested"] == 20
    assert meta["srtt_us"] == 45000
    assert meta["resolved_ips"] == ["93.184.216.34"]
    assert meta["nmap_version"] == "7.991"


def test_scan_metadata_handles_bad_input():
    for bad in ("", "   ", "not xml at all", "<broken><<<"):
        meta = parse_nmap_scan_metadata(bad)
        assert meta["num_services_requested"] == 0
        assert meta["srtt_us"] is None


def test_port_records_carry_reason_fields():
    records = parse_nmap_xml(_xml([80], requested=1, ttl="57"))
    assert records[0]["reason"] == "syn-ack"
    assert records[0]["reason_ttl"] == "57"
    assert records[0]["service_method"] == "table"
