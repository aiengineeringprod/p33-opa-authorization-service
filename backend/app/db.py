"""Durable decision log. Rows hold digests, key names and the response; never purpose text, keys or tokens."""
from __future__ import annotations  # defers annotations: a class in this module defines a method named list

from typing import Any

from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    Float,
    Integer,
    MetaData,
    String,
    Table,
    UniqueConstraint,
    func,
    select,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncEngine, create_async_engine

metadata = MetaData()

decisions_table = Table(
    "authz_decisions",
    metadata,
    Column("id", String(36), primary_key=True),
    Column("request_id", String(64), nullable=False),
    Column("tenant_id", String(64), nullable=False, index=True),
    Column("caller_id", String(64), nullable=False),
    Column("action", String(32), nullable=False),
    Column("resource_type", String(16), nullable=False),
    Column("resource_id", String(64), nullable=False),
    Column("resource_tenant_id", String(64), nullable=False),
    Column("effect", String(8), nullable=False),
    Column("matched_rule", String(96), nullable=False),
    Column("deny_reasons", JSONB, nullable=False),
    Column("policy_version", String(32), nullable=False),
    Column("input_sha256", String(64), nullable=False),
    Column("input_keys", JSONB, nullable=False),
    Column("purpose_sha256", String(64), nullable=False),
    Column("purpose_length", Integer, nullable=False),
    Column("cache_hit", Boolean, nullable=False),
    Column("latency_ms", Float, nullable=False),
    Column("idempotency_key", String(128), nullable=True),
    Column("request_digest", String(64), nullable=True),
    Column("response", JSONB, nullable=False),
    Column("created_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
    UniqueConstraint("tenant_id", "idempotency_key", name="uq_authz_decisions_idempotency"),
)

SUMMARY_COLUMNS = [
    "id",
    "request_id",
    "tenant_id",
    "caller_id",
    "action",
    "resource_type",
    "resource_id",
    "resource_tenant_id",
    "effect",
    "matched_rule",
    "deny_reasons",
    "policy_version",
    "input_sha256",
    "input_keys",
    "purpose_sha256",
    "purpose_length",
    "cache_hit",
    "latency_ms",
    "idempotency_key",
    "created_at",
]


class StoreTimeout(Exception):
    """The write may or may not have been committed."""


class DuplicateKey(Exception):
    """The tenant already recorded a decision under this Idempotency-Key."""


class Store:
    def __init__(self, database_url: str):
        self._engine: AsyncEngine = create_async_engine(database_url, pool_pre_ping=True, pool_size=5)

    async def initialize(self) -> None:
        async with self._engine.begin() as connection:
            await connection.run_sync(metadata.create_all)

    async def aclose(self) -> None:
        await self._engine.dispose()

    async def ping(self) -> bool:
        try:
            async with self._engine.connect() as connection:
                await connection.execute(text("SELECT 1"))
            return True
        except SQLAlchemyError:
            return False

    async def insert(self, row: dict[str, Any]) -> None:
        try:
            async with self._engine.begin() as connection:
                await connection.execute(decisions_table.insert().values(**row))
        except IntegrityError as error:
            raise DuplicateKey("idempotency key already recorded") from error
        except TimeoutError as error:
            raise StoreTimeout("write deadline exceeded") from error

    async def find_by_key(self, tenant_id: str, key: str) -> dict[str, Any] | None:
        query = select(decisions_table).where(
            decisions_table.c.tenant_id == tenant_id, decisions_table.c.idempotency_key == key
        )
        async with self._engine.connect() as connection:
            row = (await connection.execute(query)).mappings().first()
        return dict(row) if row else None

    async def get(self, tenant_id: str, decision_id: str) -> dict[str, Any] | None:
        query = select(decisions_table).where(
            decisions_table.c.tenant_id == tenant_id, decisions_table.c.id == decision_id
        )
        async with self._engine.connect() as connection:
            row = (await connection.execute(query)).mappings().first()
        return _summary(row) if row else None

    async def list(self, tenant_id: str, caller_id: str | None, limit: int) -> list[dict[str, Any]]:
        query = select(*[decisions_table.c[name] for name in SUMMARY_COLUMNS]).where(
            decisions_table.c.tenant_id == tenant_id
        )
        if caller_id is not None:
            query = query.where(decisions_table.c.caller_id == caller_id)
        query = query.order_by(decisions_table.c.created_at.desc()).limit(limit)
        async with self._engine.connect() as connection:
            rows = (await connection.execute(query)).mappings().all()
        return [_summary(row) for row in rows]


def _summary(row: Any) -> dict[str, Any]:
    data = dict(row)
    data.pop("response", None)
    data.pop("request_digest", None)
    return data


class MemoryStore:
    """In-process store with the same contract as Store. Used by unit tests only."""

    def __init__(self) -> None:
        self.rows: list[dict[str, Any]] = []
        self.fail_next_insert_with: Exception | None = None

    async def initialize(self) -> None:
        return None

    async def aclose(self) -> None:
        return None

    async def ping(self) -> bool:
        return True

    async def insert(self, row: dict[str, Any]) -> None:
        if self.fail_next_insert_with is not None:
            error, self.fail_next_insert_with = self.fail_next_insert_with, None
            if isinstance(error, StoreTimeout):
                self.rows.append(dict(row))  # the write committed, but the acknowledgement was lost
            raise error
        if any(
            r["tenant_id"] == row["tenant_id"] and r.get("idempotency_key") == row.get("idempotency_key")
            for r in self.rows
            if row.get("idempotency_key")
        ):
            raise DuplicateKey("idempotency key already recorded")
        self.rows.append(dict(row))

    async def find_by_key(self, tenant_id: str, key: str) -> dict[str, Any] | None:
        for row in self.rows:
            if row["tenant_id"] == tenant_id and row.get("idempotency_key") == key:
                return dict(row)
        return None

    async def get(self, tenant_id: str, decision_id: str) -> dict[str, Any] | None:
        for row in self.rows:
            if row["tenant_id"] == tenant_id and row["id"] == decision_id:
                return _summary(row)
        return None

    async def list(self, tenant_id: str, caller_id: str | None, limit: int) -> list[dict[str, Any]]:
        rows = [
            r for r in self.rows if r["tenant_id"] == tenant_id and (caller_id is None or r["caller_id"] == caller_id)
        ]
        return [_summary(r) for r in reversed(rows)][:limit]
