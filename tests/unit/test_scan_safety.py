import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from lynexpt.core.database import get_session
from lynexpt.main import app
from lynexpt.models.base import Base
from lynexpt.models.target import Target, TargetType


@pytest_asyncio.fixture
async def test_client():
    engine = create_async_engine("sqlite+aiosqlite:///:memory:", echo=False)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    factory = async_sessionmaker(engine, expire_on_commit=False)

    async def _override_session():
        async with factory() as session:
            yield session

    app.dependency_overrides[get_session] = _override_session
    yield AsyncClient(transport=ASGITransport(app=app), base_url="http://test"), factory
    app.dependency_overrides.clear()
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)
    await engine.dispose()


@pytest.mark.asyncio
async def test_scan_blocked_when_not_authorized(test_client):
    client, factory = test_client
    async with factory() as session:
        target = Target(
            name="Test",
            target="example.com",
            target_type=TargetType.DOMAIN,
            authorized=False,
            scope="example.com",
        )
        session.add(target)
        await session.commit()
        await session.refresh(target)
        target_id = target.id

    resp = await client.post("/api/v1/scans/", json={"target_id": target_id})
    assert resp.status_code == 403
    assert "not authorized" in resp.json()["detail"].lower()


@pytest.mark.asyncio
async def test_scan_blocked_when_scope_empty(test_client):
    client, factory = test_client
    async with factory() as session:
        target = Target(
            name="Test",
            target="example.com",
            target_type=TargetType.DOMAIN,
            authorized=True,
            scope=None,
        )
        session.add(target)
        await session.commit()
        await session.refresh(target)
        target_id = target.id

    resp = await client.post("/api/v1/scans/", json={"target_id": target_id})
    assert resp.status_code == 422
    assert "scope" in resp.json()["detail"].lower()


@pytest.mark.asyncio
async def test_scan_blocked_when_target_outside_scope(test_client):
    client, factory = test_client
    async with factory() as session:
        target = Target(
            name="Test",
            target="example.com",
            target_type=TargetType.DOMAIN,
            authorized=True,
            scope="other.com",
        )
        session.add(target)
        await session.commit()
        await session.refresh(target)
        target_id = target.id

    resp = await client.post("/api/v1/scans/", json={"target_id": target_id})
    assert resp.status_code == 422
    assert "not within" in resp.json()["detail"].lower()


@pytest.mark.asyncio
async def test_url_target_auto_scope_derivation(test_client):
    client, _ = test_client
    resp = await client.post(
        "/api/v1/targets/",
        json={
            "name": "my crm",
            "target": "https://crm-demo.example.net/",
            "target_type": "url",
            "description": "Test",
        },
    )
    assert resp.status_code == 201
    data = resp.json()
    assert data["scope"] == "crm-demo.example.net"


@pytest.mark.asyncio
async def test_authorization_via_api_success(test_client):
    client, factory = test_client
    async with factory() as session:
        target = Target(
            name="Test",
            target="example.com",
            target_type=TargetType.DOMAIN,
            authorized=False,
        )
        session.add(target)
        await session.commit()
        await session.refresh(target)
        target_id = target.id

    resp = await client.post(
        f"/api/v1/targets/{target_id}/authorize",
        json={
            "authorized": True,
            "acknowledgement": "I confirm I am authorized to test this target",
        },
    )
    assert resp.status_code == 200
    assert resp.json()["authorized"] is True


@pytest.mark.asyncio
async def test_authorization_via_api_wrong_ack(test_client):
    client, factory = test_client
    async with factory() as session:
        target = Target(
            name="Test",
            target="example.com",
            target_type=TargetType.DOMAIN,
            authorized=False,
        )
        session.add(target)
        await session.commit()
        await session.refresh(target)
        target_id = target.id

    resp = await client.post(
        f"/api/v1/targets/{target_id}/authorize",
        json={
            "authorized": True,
            "acknowledgement": "yes I agree",
        },
    )
    assert resp.status_code == 422
