"""
Phase F follow-up: a suspicious nmap result (middlebox/WAF signatures) must
become a Finding, not just a log line — otherwise Phase 7's agent validation,
which only reads the Finding table, never gets a chance to independently
check it with tcp_connect.
"""

import pytest_asyncio
from sqlalchemy import select
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from lynexpt.models.base import Base
from lynexpt.models.finding import Confidence, Finding, FindingStatus, Severity
from lynexpt.models.scan import Scan, ScanStatus
from lynexpt.models.target import Target, TargetType
from lynexpt.orchestration.engine import _record_quality_finding


@pytest_asyncio.fixture()
async def db():
    engine = create_async_engine("sqlite+aiosqlite:///:memory:", echo=False)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    factory = async_sessionmaker(engine, expire_on_commit=False)
    yield factory
    await engine.dispose()


async def _make_target_and_scan(db):
    async with db() as session:
        target = Target(
            name="t",
            target="https://x.test/",
            target_type=TargetType.URL,
            authorized=True,
            scope="x.test",
        )
        session.add(target)
        await session.flush()
        scan = Scan(target_id=target.id, status=ScanStatus.RUNNING, profile="balanced")
        session.add(scan)
        await session.commit()
        return target.id, scan.id


async def test_records_one_finding_with_expected_fields(db):
    target_id, scan_id = await _make_target_and_scan(db)
    await _record_quality_finding(
        db,
        scan_id,
        target_id,
        "demo-shop.example.com",
        "All 100 probed ports reported open. Possible TCP interception or middlebox behavior.",
    )

    async with db() as session:
        findings = (
            (await session.execute(select(Finding).where(Finding.scan_id == scan_id)))
            .scalars()
            .all()
        )

    assert len(findings) == 1
    f = findings[0]
    assert f.tool == "quality_heuristic"
    assert f.host == "demo-shop.example.com"
    assert f.status == FindingStatus.OPEN
    assert f.severity == Severity.LOW
    assert f.confidence == Confidence.LOW
    assert "middlebox" in f.description


async def test_visible_to_the_same_query_agent_validation_uses(db):
    """Regression guard: must satisfy orchestrator.run_agent_validation's WHERE clause."""
    target_id, scan_id = await _make_target_and_scan(db)
    await _record_quality_finding(db, scan_id, target_id, "x.test", "suspicious")

    async with db() as session:
        result = await session.execute(
            select(Finding).where(
                Finding.scan_id == scan_id,
                Finding.status == FindingStatus.OPEN,
                Finding.original_finding_id.is_(None),
            )
        )
        assert len(result.scalars().all()) == 1
