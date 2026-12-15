import os

# Test isolation: these must be set before any lynexpt module builds Settings.
# - ALLOWED_HOSTS adds the hostnames used by the in-process test clients
#   ("test" for httpx.ASGITransport, "testserver" for Starlette's TestClient).
# - Provider keys are blanked so a developer's local .env can never cause a
#   test to call a real, billable LLM API.
os.environ["ALLOWED_HOSTS"] = "127.0.0.1,localhost,test,testserver"
os.environ["ANTHROPIC_API_KEY"] = ""
os.environ["OPENAI_API_KEY"] = ""

import asyncio

import pytest
import pytest_asyncio
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from lynexpt.models.base import Base


@pytest.fixture(scope="session")
def event_loop():
    loop = asyncio.new_event_loop()
    yield loop
    loop.close()


@pytest_asyncio.fixture
async def db_session():
    engine = create_async_engine("sqlite+aiosqlite:///:memory:", echo=False)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    factory = async_sessionmaker(engine, expire_on_commit=False)
    async with factory() as session:
        yield session
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)
    await engine.dispose()
