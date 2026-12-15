import json
from datetime import UTC, datetime

import pytest
import pytest_asyncio
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from lynexpt.models.base import Base
from lynexpt.models.finding import Confidence, Finding, FindingStatus, Severity
from lynexpt.models.scan import Scan, ScanStatus
from lynexpt.models.target import Target, TargetType


@pytest_asyncio.fixture
async def populated_session():
    engine = create_async_engine("sqlite+aiosqlite:///:memory:", echo=False)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    factory = async_sessionmaker(engine, expire_on_commit=False)
    async with factory() as session:
        target = Target(
            name="Test Target",
            target="example.com",
            target_type=TargetType.DOMAIN,
            authorized=True,
        )
        session.add(target)
        await session.flush()

        scan = Scan(target_id=target.id, status=ScanStatus.COMPLETED)
        session.add(scan)
        await session.flush()

        finding = Finding(
            target_id=target.id,
            scan_id=scan.id,
            title="Test XSS",
            severity=Severity.HIGH,
            confidence=Confidence.HIGH,
            status=FindingStatus.OPEN,
            tool="nuclei",
            host="example.com",
            first_seen=datetime.now(UTC),
            last_seen=datetime.now(UTC),
        )
        session.add(finding)
        await session.commit()
        yield session, target, scan, finding

    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)
    await engine.dispose()


@pytest.mark.asyncio
async def test_json_report_generates(populated_session, tmp_path):
    from lynexpt.reporting.json_report import generate_json_report

    session, target, scan, finding = populated_session
    output_path = await generate_json_report(scan.id, session, tmp_path)
    assert output_path.exists()
    data = json.loads(output_path.read_text())
    assert data["scan"]["id"] == scan.id
    assert data["target"]["target"] == "example.com"
    assert data["summary"]["total_findings"] == 1
    assert data["summary"]["findings_by_severity"]["high"] == 1
    assert len(data["security_findings"]) == 1
    assert data["security_findings"][0]["title"] == "Test XSS"


@pytest.mark.asyncio
async def test_html_report_generates(populated_session, tmp_path):
    from lynexpt.reporting.html_report import generate_html_report

    session, target, scan, finding = populated_session
    output_path = await generate_html_report(scan.id, session, tmp_path)
    assert output_path.exists()
    content = output_path.read_text()
    assert "LynexPT" in content
    assert "Test XSS" in content
    assert "example.com" in content
    assert "high" in content.lower()
