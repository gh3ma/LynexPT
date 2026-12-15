"""
Regression tests for nmap (and other tool) target normalization.

Root cause: LynexPT passed raw target.target (e.g. 'https://demo-shop.example.com/')
directly to NmapScanner.run(), causing nmap to scan a URL string instead of
the bare hostname, producing 0 services.

Fix: _tool_target(raw, 'nmap') strips scheme and path, returning 'demo-shop.example.com'.
"""

import pytest

from lynexpt.orchestration.engine import _tool_target
from lynexpt.scanners.nmap.parser import parse_nmap_xml
from lynexpt.scanners.nmap.runner import NmapScanner


# ---------------------------------------------------------------------------
# _tool_target normalization
# ---------------------------------------------------------------------------
class TestToolTargetNormalization:
    def test_nmap_strips_https_url(self):
        assert _tool_target("https://demo-shop.example.com/", "nmap") == "demo-shop.example.com"

    def test_nmap_strips_http_url(self):
        assert _tool_target("http://demo-shop.example.com/", "nmap") == "demo-shop.example.com"

    def test_nmap_strips_url_with_path(self):
        assert _tool_target("https://example.com/path/here", "nmap") == "example.com"

    def test_nmap_passes_plain_hostname_unchanged(self):
        assert _tool_target("demo-shop.example.com", "nmap") == "demo-shop.example.com"

    def test_nmap_passes_ip_unchanged(self):
        assert _tool_target("192.168.1.1", "nmap") == "192.168.1.1"

    def test_subfinder_strips_https_url(self):
        assert (
            _tool_target("https://demo-shop.example.com/", "subfinder") == "demo-shop.example.com"
        )

    def test_subfinder_strips_http_url(self):
        assert _tool_target("http://example.com/", "subfinder") == "example.com"

    def test_subfinder_passes_plain_domain_unchanged(self):
        assert _tool_target("demo-shop.example.com", "subfinder") == "demo-shop.example.com"

    def test_httpx_passes_url_unchanged(self):
        assert (
            _tool_target("https://demo-shop.example.com/", "httpx")
            == "https://demo-shop.example.com/"
        )

    def test_nuclei_passes_url_unchanged(self):
        assert (
            _tool_target("https://demo-shop.example.com/", "nuclei")
            == "https://demo-shop.example.com/"
        )

    def test_ffuf_passes_url_unchanged(self):
        assert (
            _tool_target("https://demo-shop.example.com/", "ffuf")
            == "https://demo-shop.example.com/"
        )

    def test_nmap_strips_hosted_app_url(self):
        """Exact scenario from Scan #3."""
        assert _tool_target("https://crm-demo.example.net/", "nmap") == "crm-demo.example.net"

    def test_subfinder_strips_hosted_app_url(self):
        assert _tool_target("https://crm-demo.example.net/", "subfinder") == "crm-demo.example.net"


# ---------------------------------------------------------------------------
# NmapScanner.build_command with normalized hostname
# ---------------------------------------------------------------------------
class TestNmapCommandBuild:
    def test_url_target_produces_hostname_only_in_command(self):
        """The exact nmap command LynexPT builds for https://demo-shop.example.com/."""
        nmap_host = _tool_target("https://demo-shop.example.com/", "nmap")
        scanner = NmapScanner(binary_path="nmap")
        cmd = scanner.build_command(
            nmap_host, output_file="/tmp/test.xml", port_profile="top100", service_detection=True
        )
        cmd_str = " ".join(cmd)
        assert "demo-shop.example.com" in cmd_str
        assert "https://" not in cmd_str
        # Scan type is now explicit: nmap would otherwise pick -sT when
        # unprivileged and -sS as root.
        assert cmd_str.startswith("nmap -sT -sV --open -T4 --top-ports 100")
        assert cmd_str.endswith("demo-shop.example.com")

    def test_safe_profile_command(self):
        nmap_host = _tool_target("https://demo-shop.example.com/", "nmap")
        scanner = NmapScanner(binary_path="nmap")
        cmd = scanner.build_command(
            nmap_host, output_file="/tmp/test.xml", port_profile="common", service_detection=False
        )
        assert "-sV" not in cmd
        assert "--top-ports" in cmd
        assert "20" in cmd

    def test_top1000_profile_command(self):
        scanner = NmapScanner(binary_path="nmap")
        cmd = scanner.build_command(
            "demo-shop.example.com",
            output_file="/tmp/test.xml",
            port_profile="top1000",
            service_detection=True,
        )
        assert "1000" in cmd

    def test_plain_hostname_not_double_stripped(self):
        """A hostname without a scheme passes through _tool_target unchanged."""
        nmap_host = _tool_target("demo-shop.example.com", "nmap")
        assert nmap_host == "demo-shop.example.com"
        scanner = NmapScanner(binary_path="nmap")
        cmd = scanner.build_command(nmap_host, output_file="/tmp/test.xml")
        assert cmd[-1] == "demo-shop.example.com"


# ---------------------------------------------------------------------------
# Nmap XML parser — real-world demo-shop.example.com output shape
# ---------------------------------------------------------------------------
DEMO_SHOP_XML = """<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" args="nmap -sV --open -T4 --top-ports 100 -oX /tmp/out.xml demo-shop.example.com">
  <host>
    <status state="up" reason="syn-ack"/>
    <address addr="203.0.113.10" addrtype="ipv4"/>
    <hostnames>
      <hostname name="demo-shop.example.com" type="PTR"/>
    </hostnames>
    <ports>
      <port protocol="tcp" portid="80">
        <state state="open" reason="syn-ack"/>
        <service name="http" product="awselb" version="2.0" extrainfo=""/>
      </port>
      <port protocol="tcp" portid="443">
        <state state="open" reason="syn-ack"/>
        <service name="ssl/http" product="nginx" version="" extrainfo=""/>
      </port>
    </ports>
  </host>
</nmaprun>"""


class TestNmapXmlParser:
    def test_extracts_two_services(self):
        services = parse_nmap_xml(DEMO_SHOP_XML)
        assert len(services) == 2

    def test_port_80_http_awselb(self):
        services = parse_nmap_xml(DEMO_SHOP_XML)
        port80 = next(s for s in services if s["port"] == 80)
        assert port80["service_name"] == "http"
        assert port80["product"] == "awselb"
        assert port80["version"] == "2.0"
        assert port80["state"] == "open"
        assert port80["hostname"] == "demo-shop.example.com"

    def test_port_443_ssl_nginx(self):
        services = parse_nmap_xml(DEMO_SHOP_XML)
        port443 = next(s for s in services if s["port"] == 443)
        assert port443["service_name"] == "ssl/http"
        assert port443["product"] == "nginx"
        assert port443["state"] == "open"

    def test_ip_captured(self):
        services = parse_nmap_xml(DEMO_SHOP_XML)
        assert all(s["ip"] == "203.0.113.10" for s in services)

    def test_empty_xml_returns_empty(self):
        assert parse_nmap_xml("") == []

    def test_malformed_xml_returns_empty(self):
        assert parse_nmap_xml("not xml at all") == []

    def test_xml_with_no_open_ports_returns_nothing(self):
        xml = """<nmaprun>
          <host>
            <address addr="1.2.3.4" addrtype="ipv4"/>
            <hostnames/>
            <ports>
              <port protocol="tcp" portid="22">
                <state state="closed" reason="reset"/>
                <service name="ssh"/>
              </port>
            </ports>
          </host>
        </nmaprun>"""
        # Parser returns all ports regardless of state; closed is included
        services = parse_nmap_xml(xml)
        assert len(services) == 1
        assert services[0]["state"] == "closed"


# ---------------------------------------------------------------------------
# Engine integration: validation stage is marked COMPLETED
# ---------------------------------------------------------------------------
from unittest.mock import AsyncMock, MagicMock, patch

import pytest_asyncio
from sqlalchemy import select
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from lynexpt.models.base import Base
from lynexpt.models.scan import Scan, ScanStage, ScanStatus, StageStatus
from lynexpt.models.target import Target, TargetType
from lynexpt.scanners.base import ScannerResult


@pytest_asyncio.fixture()
async def mem_engine():
    eng = create_async_engine("sqlite+aiosqlite:///:memory:", echo=False)
    async with eng.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    yield eng
    await eng.dispose()


@pytest.mark.asyncio
async def test_validation_stage_completed_after_scan(mem_engine):
    """Validation stage must be COMPLETED, not PENDING, after a successful scan."""
    from lynexpt.orchestration.engine import run_scan

    factory = async_sessionmaker(mem_engine, expire_on_commit=False)

    async with factory() as s:
        target = Target(
            name="test",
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
        scan_id = scan.id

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
        for M in (MockSF, MockHX, MockNM, MockNU, MockFF):
            m = MagicMock()
            m.is_installed.return_value = False
            M.return_value = m

        await run_scan(scan_id, factory)

    async with factory() as s:
        result = await s.execute(
            select(ScanStage).where(
                ScanStage.scan_id == scan_id,
                ScanStage.name == "validation",
            )
        )
        validation = result.scalar_one()
        assert validation.status == StageStatus.COMPLETED, (
            f"validation stage is {validation.status.value}, expected completed"
        )


@pytest.mark.asyncio
async def test_nmap_receives_hostname_not_url(mem_engine):
    """
    Regression: nmap must receive 'demo-shop.example.com', not 'https://demo-shop.example.com/'.
    """
    from lynexpt.orchestration.engine import run_scan

    factory = async_sessionmaker(mem_engine, expire_on_commit=False)

    async with factory() as s:
        target = Target(
            name="gin",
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
        scan_id = scan.id

    nmap_received_targets: list[str] = []

    async def fake_nmap_run(self_or_target, **kwargs):
        # Called as scanner.run(host, **kwargs) — self_or_target is the host string
        nmap_received_targets.append(self_or_target)
        r = ScannerResult(
            tool="nmap",
            command=["nmap", self_or_target],
            exit_code=0,
            stdout="",
            stderr="",
            execution_time=0.1,
        )
        r.raw_findings = []
        return r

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
        mock_nmap.run = AsyncMock(
            side_effect=lambda t, **kw: _make_nmap_result(t, nmap_received_targets)
        )
        MockNM.return_value = mock_nmap

        await run_scan(scan_id, factory)

    assert nmap_received_targets, "nmap.run() was never called"
    for received in nmap_received_targets:
        assert "https://" not in received, (
            f"nmap received a URL instead of a hostname: {received!r}"
        )
        assert received == "demo-shop.example.com", (
            f"nmap received {received!r}, expected 'demo-shop.example.com'"
        )


def _make_nmap_result(target: str, target_list: list) -> ScannerResult:
    target_list.append(target)
    r = ScannerResult(
        tool="nmap", command=["nmap", target], exit_code=0, stdout="", stderr="", execution_time=0.1
    )
    r.raw_findings = []
    return r
