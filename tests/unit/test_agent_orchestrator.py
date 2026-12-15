"""
run_agent_validation() tests: which findings get picked, config gating, and
that a verdict is actually persisted back to the Finding + Evidence rows.

Uses the same FakeProvider as test_agent_validator.py, injected by
monkeypatching `lynexpt.agent.orchestrator.get_provider` — so this exercises
real DB persistence without needing a real LLM call.
"""

import pytest_asyncio
from sqlalchemy import select
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from lynexpt.agent.models import AssistantTurn, ToolCall
from lynexpt.agent.orchestrator import AgentValidationConfig, run_agent_validation
from lynexpt.agent.validator import (
    FindingValidator,  # noqa: F401 (imported for patch target parity)
)
from lynexpt.core.scope import ScopeEngine
from lynexpt.models.base import Base
from lynexpt.models.evidence import Evidence
from lynexpt.models.finding import Confidence, Finding, FindingStatus, Severity
from lynexpt.models.scan import Scan, ScanStatus
from lynexpt.models.target import Target, TargetType
from tests.unit.test_agent_validator import FakeProvider


@pytest_asyncio.fixture()
async def db():
    engine = create_async_engine("sqlite+aiosqlite:///:memory:", echo=False)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    factory = async_sessionmaker(engine, expire_on_commit=False)
    yield factory
    await engine.dispose()


async def _make_scan_with_finding(db, *, severity=Severity.HIGH, second_finding=False):
    async with db() as session:
        target = Target(
            name="t",
            target="https://allowed.test/",
            target_type=TargetType.URL,
            authorized=True,
            scope="allowed.test",
        )
        session.add(target)
        await session.flush()
        scan = Scan(target_id=target.id, status=ScanStatus.RUNNING, profile="balanced")
        session.add(scan)
        await session.flush()
        finding = Finding(
            target_id=target.id,
            scan_id=scan.id,
            title="Reflected XSS",
            severity=severity,
            confidence=Confidence.MEDIUM,
            status=FindingStatus.OPEN,
            tool="nuclei",
            host="allowed.test",
        )
        session.add(finding)
        if second_finding:
            session.add(
                Finding(
                    target_id=target.id,
                    scan_id=scan.id,
                    title="Info leak",
                    severity=Severity.LOW,
                    confidence=Confidence.MEDIUM,
                    status=FindingStatus.OPEN,
                    tool="nuclei",
                    host="allowed.test",
                )
            )
        await session.commit()
        return scan.id, finding.id


def _confirming_provider() -> FakeProvider:
    return FakeProvider(
        [
            AssistantTurn(
                text=None,
                tool_calls=[
                    ToolCall(
                        id="1",
                        name="submit_verdict",
                        arguments={
                            "verdict": "confirmed",
                            "reasoning": "payload reflected unescaped",
                        },
                    ),
                ],
                stop_reason="tool_use",
            ),
        ]
    )


async def test_disabled_by_default_is_skipped(db):
    scan_id, _ = await _make_scan_with_finding(db)
    config = AgentValidationConfig(enabled=False)
    summary = await run_agent_validation(scan_id, ScopeEngine(["allowed.test"], [], []), db, config)
    assert summary.skipped_reason == "disabled by profile"
    assert summary.attempted == 0


async def test_missing_api_key_is_skipped_not_crashed(db):
    scan_id, _ = await _make_scan_with_finding(db)
    config = AgentValidationConfig(enabled=True, api_key=None)
    summary = await run_agent_validation(scan_id, ScopeEngine(["allowed.test"], [], []), db, config)
    assert "API key" in summary.skipped_reason


async def test_confirmed_verdict_updates_finding_and_adds_evidence(db, monkeypatch):
    scan_id, finding_id = await _make_scan_with_finding(db)
    monkeypatch.setattr(
        "lynexpt.agent.orchestrator.get_provider", lambda *a, **k: _confirming_provider()
    )
    config = AgentValidationConfig(enabled=True, api_key="fake-key", min_severity="medium")
    summary = await run_agent_validation(scan_id, ScopeEngine(["allowed.test"], [], []), db, config)

    assert summary.attempted == 1
    assert summary.confirmed == 1

    async with db() as session:
        finding = await session.get(Finding, finding_id)
        assert finding.status == FindingStatus.CONFIRMED
        assert finding.confidence == Confidence.CONFIRMED

        ev = (
            (await session.execute(select(Evidence).where(Evidence.finding_id == finding_id)))
            .scalars()
            .all()
        )
        assert len(ev) == 1
        assert ev[0].validated is True
        assert "agent:fake" in ev[0].source


async def test_severity_below_threshold_is_not_validated(db, monkeypatch):
    scan_id, _ = await _make_scan_with_finding(db, severity=Severity.LOW)
    monkeypatch.setattr(
        "lynexpt.agent.orchestrator.get_provider", lambda *a, **k: _confirming_provider()
    )
    config = AgentValidationConfig(enabled=True, api_key="fake-key", min_severity="high")
    summary = await run_agent_validation(scan_id, ScopeEngine(["allowed.test"], [], []), db, config)
    assert summary.attempted == 0


async def test_max_findings_caps_how_many_are_validated(db, monkeypatch):
    scan_id, _ = await _make_scan_with_finding(db, severity=Severity.HIGH, second_finding=True)
    monkeypatch.setattr(
        "lynexpt.agent.orchestrator.get_provider", lambda *a, **k: _confirming_provider()
    )
    config = AgentValidationConfig(
        enabled=True, api_key="fake-key", min_severity="low", max_findings=1
    )
    summary = await run_agent_validation(scan_id, ScopeEngine(["allowed.test"], [], []), db, config)
    # Two findings exist (high + low) but the cap is 1; the higher-severity one wins.
    assert summary.attempted == 1

    async with db() as session:
        result = await session.execute(select(Finding).where(Finding.severity == Severity.HIGH))
        assert result.scalar_one().status == FindingStatus.CONFIRMED
        result = await session.execute(select(Finding).where(Finding.severity == Severity.LOW))
        assert result.scalar_one().status == FindingStatus.OPEN
