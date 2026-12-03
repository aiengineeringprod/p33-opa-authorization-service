import os
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

import httpx
import pytest
import pytest_asyncio

from app.db import MemoryStore, Store, metadata
from app.main import create_app

from .helpers import canned_policy, fake_opa_transport, make_settings

OPA_URL = os.getenv("OPA_URL", "")
TEST_DB = os.getenv("TEST_DATABASE_URL", "")


@asynccontextmanager
async def running_app(app):
    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            yield client


@pytest_asyncio.fixture
async def fake_client() -> AsyncIterator[tuple[httpx.AsyncClient, MemoryStore]]:
    """API with an in-memory decision log and a fake OPA. Fast, deterministic, no network."""
    store = MemoryStore()
    app = create_app(make_settings(), store, opa_transport=fake_opa_transport(canned_policy))
    async with running_app(app) as client:
        yield client, store


@pytest_asyncio.fixture
async def opa_client() -> AsyncIterator[httpx.AsyncClient]:
    """API wired to the real OPA sidecar (OPA_URL) with an in-memory log."""
    if not OPA_URL:
        pytest.skip("Set OPA_URL to a running OPA server to run policy-backed tests")
    from .helpers import make_settings as ms

    app = create_app(ms(opa_url=OPA_URL, opa_timeout_seconds=2.0), MemoryStore())
    async with running_app(app) as client:
        yield client


@pytest_asyncio.fixture
async def db_store() -> AsyncIterator[Store]:
    if "p33_test" not in TEST_DB:
        pytest.skip("Set TEST_DATABASE_URL to a database whose name starts with p33_test")
    store = Store(TEST_DB)
    async with store._engine.begin() as connection:
        await connection.run_sync(metadata.drop_all)
    await store.initialize()
    yield store
    await store.aclose()


@pytest_asyncio.fixture
async def db_opa_client(db_store: Store) -> AsyncIterator[httpx.AsyncClient]:
    if not OPA_URL:
        pytest.skip("Set OPA_URL to a running OPA server to run policy-backed tests")
    from .helpers import make_settings as ms

    app = create_app(ms(opa_url=OPA_URL, opa_timeout_seconds=2.0, database_url=TEST_DB), db_store)
    async with running_app(app) as client:
        yield client
