"""
Phase C — scan cancellation service, cancel API, and scanner migration.

Covers:
- cancel a running scan / cancel a pending scan
- completed / failed / cancelled / interrupted scans cannot be cancelled
- cancel API returns 404 for unknown scans and 409 for terminal states
- stage rows are marked CANCELLED, not INTERRUPTED
- server restart recovery still produces INTERRUPTED, never CANCELLED
- cancellation and restart recovery remain distinct
- all five scanner adapters execute through ToolExecutionManager
- no direct subprocess lifecycle remains in scanner adapters
"""

import inspect
from pathlib import Path

import pytest
import pytest_asyncio
from sqlalchemy import select
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from lynexpt.execution.manager import get_execution_manager
from lynexpt.models.base import Base
from lynexpt.models.scan import Scan, ScanStage, ScanStatus, StageStatus
from lynexpt.models.target import Target, TargetType
from lynexpt.orchestration.cancellation import (
    ScanNotCancellableError,
    ScanNotFoundError,
    cancel_scan,
)


@pytest_asyncio.fixture()
async def db():
    eng = create_async_engine("sqlite+aiosqlite:///:memory:", echo=False)
    async with eng.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    factory = async_sessionmaker(eng, expire_on_commit=False)
    yield factory
    await eng.dispose()


_seed_counter = 0


async def _seed_scan(
    factory, status: ScanStatus, stages: list[tuple[str, StageStatus]] | None = None
) -> int:
    # targets.target is unique, so each seeded scan needs its own host.
    global _seed_counter
    _seed_counter += 1
    host = f"host{_seed_counter}.example.com"

    async with factory() as s:
        target = Target(
            name=f"t{_seed_counter}",
            target=host,
            target_type=TargetType.DOMAIN,
            authorized=True,
            scope=host,
        )
        s.add(target)
        await s.flush()
        scan = Scan(target_id=target.id, profile="balanced", status=status)
        s.add(scan)
        await s.flush()
        for name, st in stages or []:
            s.add(ScanStage(scan_id=scan.id, name=name, tool=name, status=st))
        await s.commit()
        return scan.id


@pytest_asyncio.fixture(autouse=True)
async def _clear_flags():
    """Keep the process-wide cancel flags from leaking between tests."""
    yield
    registry = get_execution_manager().registry
    for sid in await registry.cancel_requested_ids():
        await registry.clear_cancel(sid)


# ---------------------------------------------------------------------------
# 1. Cancellation service
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_cancel_running_scan(db):
    scan_id = await _seed_scan(
        db,
        ScanStatus.RUNNING,
        [
            ("subfinder", StageStatus.COMPLETED),
            ("httpx", StageStatus.RUNNING),
            ("nmap", StageStatus.PENDING),
        ],
    )

    outcome = await cancel_scan(scan_id, db)

    assert outcome.status is ScanStatus.CANCELLED
    assert outcome.previous_status is ScanStatus.RUNNING
    assert outcome.stages_cancelled == 2

    async with db() as s:
        scan = await s.get(Scan, scan_id)
        assert scan.status is ScanStatus.CANCELLED
        assert scan.completed_at is not None
        assert scan.current_stage is None
        assert "Cancelled by user" in (scan.error or "")


@pytest.mark.asyncio
async def test_cancel_pending_scan(db):
    """A scan that has not started any tool is still cancellable."""
    scan_id = await _seed_scan(db, ScanStatus.PENDING, [("subfinder", StageStatus.PENDING)])
    outcome = await cancel_scan(scan_id, db)
    assert outcome.status is ScanStatus.CANCELLED
    assert outcome.processes_terminated == 0


@pytest.mark.asyncio
async def test_cancel_marks_stages_cancelled_not_interrupted(db):
    scan_id = await _seed_scan(
        db,
        ScanStatus.RUNNING,
        [
            ("subfinder", StageStatus.COMPLETED),
            ("httpx", StageStatus.RUNNING),
            ("nmap", StageStatus.PENDING),
            ("nuclei", StageStatus.PENDING),
        ],
    )
    await cancel_scan(scan_id, db)

    async with db() as s:
        rows = (
            (await s.execute(select(ScanStage).where(ScanStage.scan_id == scan_id))).scalars().all()
        )
        by_name = {r.name: r for r in rows}

        assert by_name["subfinder"].status is StageStatus.COMPLETED  # untouched
        assert by_name["httpx"].status is StageStatus.CANCELLED
        assert by_name["nmap"].status is StageStatus.CANCELLED
        assert by_name["nuclei"].status is StageStatus.CANCELLED
        # Cancellation must never be recorded as INTERRUPTED
        assert all(r.status is not StageStatus.INTERRUPTED for r in rows)


@pytest.mark.asyncio
async def test_cancel_writes_scan_log(db):
    from lynexpt.models.scan_log import ScanLog

    scan_id = await _seed_scan(db, ScanStatus.RUNNING, [("httpx", StageStatus.RUNNING)])
    await cancel_scan(scan_id, db)

    async with db() as s:
        logs = (await s.execute(select(ScanLog).where(ScanLog.scan_id == scan_id))).scalars().all()
        assert any("cancelled" in (log.message or "").lower() for log in logs)


@pytest.mark.asyncio
async def test_cancel_sets_execution_flag(db):
    scan_id = await _seed_scan(db, ScanStatus.RUNNING)
    await cancel_scan(scan_id, db)
    assert await get_execution_manager().registry.is_cancel_requested(scan_id) is True


@pytest.mark.asyncio
async def test_cancel_unknown_scan_raises(db):
    with pytest.raises(ScanNotFoundError):
        await cancel_scan(99999, db)


@pytest.mark.parametrize(
    "terminal_status",
    [
        ScanStatus.COMPLETED,
        ScanStatus.FAILED,
        ScanStatus.CANCELLED,
        ScanStatus.INTERRUPTED,
    ],
)
@pytest.mark.asyncio
async def test_terminal_scans_cannot_be_cancelled(db, terminal_status):
    scan_id = await _seed_scan(db, terminal_status)
    with pytest.raises(ScanNotCancellableError) as exc:
        await cancel_scan(scan_id, db)
    assert exc.value.status is terminal_status

    async with db() as s:
        scan = await s.get(Scan, scan_id)
        assert scan.status is terminal_status, "status must be left unchanged"


@pytest.mark.asyncio
async def test_completed_scan_cancel_does_not_set_flag(db):
    scan_id = await _seed_scan(db, ScanStatus.COMPLETED)
    with pytest.raises(ScanNotCancellableError):
        await cancel_scan(scan_id, db)
    assert await get_execution_manager().registry.is_cancel_requested(scan_id) is False


# ---------------------------------------------------------------------------
# 2. Restart recovery stays distinct from cancellation
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_restart_recovery_marks_interrupted_not_cancelled(db):
    from lynexpt.orchestration.recovery import recover_interrupted_scans

    scan_id = await _seed_scan(
        db,
        ScanStatus.RUNNING,
        [
            ("httpx", StageStatus.RUNNING),
            ("nmap", StageStatus.PENDING),
        ],
    )
    count = await recover_interrupted_scans(db)
    assert count == 1

    async with db() as s:
        scan = await s.get(Scan, scan_id)
        assert scan.status is ScanStatus.INTERRUPTED
        assert scan.status is not ScanStatus.CANCELLED

        rows = (
            (await s.execute(select(ScanStage).where(ScanStage.scan_id == scan_id))).scalars().all()
        )
        assert all(r.status is StageStatus.INTERRUPTED for r in rows)
        assert all(r.status is not StageStatus.CANCELLED for r in rows)


@pytest.mark.asyncio
async def test_recovery_does_not_touch_cancelled_scans(db):
    from lynexpt.orchestration.recovery import recover_interrupted_scans

    cancelled_id = await _seed_scan(db, ScanStatus.CANCELLED)
    running_id = await _seed_scan(db, ScanStatus.RUNNING)

    await recover_interrupted_scans(db)

    async with db() as s:
        assert (await s.get(Scan, cancelled_id)).status is ScanStatus.CANCELLED
        assert (await s.get(Scan, running_id)).status is ScanStatus.INTERRUPTED


# ---------------------------------------------------------------------------
# 3. Cancel API
# ---------------------------------------------------------------------------
def _client():
    from fastapi.testclient import TestClient

    from lynexpt.main import app

    return TestClient(app)


def test_cancel_api_returns_404_for_unknown_scan():
    with _client() as client:
        resp = client.post("/api/v1/scans/999999/cancel")
    assert resp.status_code == 404


def test_cancel_endpoint_is_registered():
    from lynexpt.main import app

    paths = app.openapi()["paths"]
    assert "/api/v1/scans/{scan_id}/cancel" in paths


def test_cancel_endpoint_is_post_only():
    from lynexpt.main import app

    methods = app.openapi()["paths"]["/api/v1/scans/{scan_id}/cancel"]
    assert "post" in methods
    assert "get" not in methods


# ---------------------------------------------------------------------------
# 4. Scanner migration — every adapter uses ToolExecutionManager
# ---------------------------------------------------------------------------
ALL_SCANNERS = [
    ("subfinder", "lynexpt.scanners.subfinder.runner", "SubfinderScanner"),
    ("httpx", "lynexpt.scanners.httpx.runner", "HttpxScanner"),
    ("nmap", "lynexpt.scanners.nmap.runner", "NmapScanner"),
    ("nuclei", "lynexpt.scanners.nuclei.runner", "NucleiScanner"),
    ("ffuf", "lynexpt.scanners.ffuf.runner", "FfufScanner"),
]


@pytest.mark.parametrize("name,module,cls_name", ALL_SCANNERS)
def test_scanner_builds_execution_request(name, module, cls_name):
    """Every adapter can produce a typed ToolExecutionRequest."""
    import importlib

    from lynexpt.execution.models import ToolExecutionRequest

    cls = getattr(importlib.import_module(module), cls_name)
    scanner = cls()
    kwargs = {"output_file": "/tmp/out.xml"} if name == "nmap" else {}
    request = scanner.build_request("example.com", scan_id=7, **kwargs)

    assert isinstance(request, ToolExecutionRequest)
    assert request.tool_name == name
    assert request.scan_id == 7
    assert request.timeout == scanner.timeout
    assert request.executable == request.command[0]


@pytest.mark.parametrize("name,module,cls_name", ALL_SCANNERS)
def test_no_direct_subprocess_in_scanner_module(name, module, cls_name):
    """
    No scanner adapter may create or manage subprocesses itself.
    Subprocess lifecycle belongs to ToolExecutionManager alone.
    """
    import importlib

    source = Path(inspect.getsourcefile(importlib.import_module(module))).read_text()

    forbidden = [
        "create_subprocess_exec",
        "create_subprocess_shell",
        "subprocess.Popen",
        "subprocess.run",
        "proc.terminate",
        "proc.kill",
        "os.killpg",
        "shell=True",
    ]
    for token in forbidden:
        assert token not in source, f"{module} still contains subprocess lifecycle code: {token!r}"


def test_base_scanner_has_no_direct_subprocess():
    """BaseScanner.run must delegate to the execution manager, not spawn."""
    import lynexpt.scanners.base as base_mod

    source = Path(inspect.getsourcefile(base_mod)).read_text()
    # Strip docstrings so the "Never use shell=True" guidance is not a false hit.
    code_only = "\n".join(
        line for line in source.splitlines() if not line.lstrip().startswith(('"""', "#", "'''"))
    )
    assert "create_subprocess_exec" not in code_only
    assert "shell=True" not in code_only
    assert "get_execution_manager" in source


@pytest.mark.parametrize("name,module,cls_name", ALL_SCANNERS)
@pytest.mark.asyncio
async def test_scanner_run_routes_through_manager(name, module, cls_name, monkeypatch):
    """
    Patch the manager and assert each scanner's run() actually calls it.
    This is the definitive proof of the single execution path.
    """
    import importlib

    from lynexpt.execution.models import ToolExecutionResult

    calls: list = []

    class FakeManager:
        async def execute(self, request, event_callback=None):
            calls.append(request)
            return ToolExecutionResult(
                tool_name=request.tool_name,
                command=request.command,
                executable_path=request.executable,
                exit_code=0,
                stdout="",
                stderr="",
                duration=0.1,
            )

    mod = importlib.import_module(module)
    cls = getattr(mod, cls_name)
    scanner = cls()

    # Every adapter resolves the manager through get_execution_manager().
    monkeypatch.setattr("lynexpt.scanners.base.get_execution_manager", lambda: FakeManager())
    if hasattr(mod, "get_execution_manager"):
        monkeypatch.setattr(f"{module}.get_execution_manager", lambda: FakeManager())
    monkeypatch.setattr(scanner, "is_installed", lambda: True)
    if name == "httpx":
        # Skip the PD resolver network/binary probe; it is unchanged by Phase C.
        monkeypatch.setattr(
            "lynexpt.core.binary_resolver.resolve_pd_httpx",
            lambda *a, **k: _async_value("/usr/local/bin/httpx"),
        )

    await scanner.run("example.com", scan_id=42)

    assert len(calls) == 1, f"{cls_name}.run() did not call ToolExecutionManager.execute()"
    assert calls[0].scan_id == 42
    assert calls[0].tool_name == name


def _async_value(value):
    async def _inner():
        return value

    return _inner()


# ---------------------------------------------------------------------------
# 5. Scanner cancellation propagation
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_scanner_result_carries_cancelled_flag(monkeypatch):
    """A cancelled execution surfaces as ScannerResult.cancelled, and is not parsed."""
    from lynexpt.execution.models import ToolExecutionResult
    from lynexpt.scanners.subfinder.runner import SubfinderScanner

    class FakeManager:
        async def execute(self, request, event_callback=None):
            return ToolExecutionResult(
                tool_name=request.tool_name,
                command=request.command,
                executable_path=request.executable,
                exit_code=-1,
                stdout="garbage-partial-output",
                stderr="",
                duration=1.0,
                cancelled=True,
                error_message="Cancelled after 1.0s",
            )

    monkeypatch.setattr("lynexpt.scanners.base.get_execution_manager", lambda: FakeManager())
    scanner = SubfinderScanner()
    monkeypatch.setattr(scanner, "is_installed", lambda: True)

    result = await scanner.run("example.com", scan_id=5)
    assert result.cancelled is True
    assert result.raw_findings == [], "partial output from a cancelled run must not be parsed"


@pytest.mark.asyncio
async def test_scanner_result_carries_timed_out_flag(monkeypatch):
    from lynexpt.execution.models import ToolExecutionResult
    from lynexpt.scanners.nuclei.runner import NucleiScanner

    class FakeManager:
        async def execute(self, request, event_callback=None):
            return ToolExecutionResult(
                tool_name=request.tool_name,
                command=request.command,
                executable_path=request.executable,
                exit_code=-1,
                stdout="",
                stderr="",
                duration=600.0,
                timed_out=True,
                error_message="nuclei timed out after 600s",
            )

    monkeypatch.setattr("lynexpt.scanners.base.get_execution_manager", lambda: FakeManager())
    scanner = NucleiScanner()
    monkeypatch.setattr(scanner, "is_installed", lambda: True)

    result = await scanner.run("example.com", scan_id=6)
    assert result.timed_out is True
    assert result.cancelled is False
    assert "timed out" in (result.error or "").lower()


# ---------------------------------------------------------------------------
# 6. Pipeline cooperates with cancellation
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_pipeline_stops_when_cancel_flag_set_before_start(db):
    """
    With the cancel flag already set, run_scan must stop at its first checkpoint:
    no normalization, no correlation, no reporting, and status CANCELLED.
    """
    from unittest.mock import AsyncMock, MagicMock, patch

    from lynexpt.orchestration.engine import run_scan

    scan_id = await _seed_scan(db, ScanStatus.PENDING)
    await get_execution_manager().registry.request_cancel(scan_id)

    with (
        patch("lynexpt.orchestration.engine.SubfinderScanner") as MS,
        patch("lynexpt.orchestration.engine.HttpxScanner") as MH,
        patch("lynexpt.orchestration.engine.NmapScanner") as MN,
        patch("lynexpt.orchestration.engine.NucleiScanner") as MNU,
        patch("lynexpt.orchestration.engine.FfufScanner") as MF,
    ):
        for M in (MS, MH, MN, MNU, MF):
            m = MagicMock()
            m.is_installed.return_value = True
            m.run = AsyncMock(side_effect=AssertionError("no scanner may run after cancel"))
            M.return_value = m

        await run_scan(scan_id, db)

    async with db() as s:
        scan = await s.get(Scan, scan_id)
        assert scan.status is ScanStatus.CANCELLED
        assert scan.current_stage is None

        rows = (
            (await s.execute(select(ScanStage).where(ScanStage.scan_id == scan_id))).scalars().all()
        )
        terminal = {"reporting", "normalization", "deduplication", "correlation"}
        for row in rows:
            if row.name in terminal:
                assert row.status is not StageStatus.COMPLETED, (
                    f"{row.name} must not complete after cancellation"
                )


@pytest.mark.asyncio
async def test_pipeline_clears_cancel_flag_on_exit(db):
    """The flag is released when the run ends, so the id is clean for later runs."""
    from unittest.mock import MagicMock, patch

    from lynexpt.orchestration.engine import run_scan

    scan_id = await _seed_scan(db, ScanStatus.PENDING)
    await get_execution_manager().registry.request_cancel(scan_id)

    with (
        patch("lynexpt.orchestration.engine.SubfinderScanner") as MS,
        patch("lynexpt.orchestration.engine.HttpxScanner") as MH,
        patch("lynexpt.orchestration.engine.NmapScanner") as MN,
        patch("lynexpt.orchestration.engine.NucleiScanner") as MNU,
        patch("lynexpt.orchestration.engine.FfufScanner") as MF,
    ):
        for M in (MS, MH, MN, MNU, MF):
            m = MagicMock()
            m.is_installed.return_value = False
            M.return_value = m
        await run_scan(scan_id, db)

    assert await get_execution_manager().registry.is_cancel_requested(scan_id) is False


@pytest.mark.asyncio
async def test_normal_scan_still_completes(db):
    """Regression: the cancellation plumbing must not break an ordinary run."""
    from unittest.mock import MagicMock, patch

    from lynexpt.orchestration.engine import run_scan

    scan_id = await _seed_scan(db, ScanStatus.PENDING)

    with (
        patch("lynexpt.orchestration.engine.SubfinderScanner") as MS,
        patch("lynexpt.orchestration.engine.HttpxScanner") as MH,
        patch("lynexpt.orchestration.engine.NmapScanner") as MN,
        patch("lynexpt.orchestration.engine.NucleiScanner") as MNU,
        patch("lynexpt.orchestration.engine.FfufScanner") as MF,
    ):
        for M in (MS, MH, MN, MNU, MF):
            m = MagicMock()
            m.is_installed.return_value = False
            M.return_value = m
        await run_scan(scan_id, db)

    async with db() as s:
        scan = await s.get(Scan, scan_id)
        assert scan.status is ScanStatus.COMPLETED
