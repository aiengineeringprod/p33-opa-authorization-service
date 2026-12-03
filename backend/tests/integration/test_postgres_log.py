"""Decision log in PostgreSQL. Needs TEST_DATABASE_URL (database name p33_test*) and OPA_URL."""

import json

import pytest
from sqlalchemy import text

from tests.helpers import LOCAL_KEY, PARTNER_KEY, auth, authorize_body

pytestmark = [pytest.mark.db, pytest.mark.opa]

SECRET = "api_key=sk-live-PRIVATE-0123456789abcdef purpose token"


async def test_decisions_persist_with_digests_and_tenant_scoped_reads(db_opa_client, db_store):
    created = (await db_opa_client.post("/api/v1/authorize", json=authorize_body(), headers=auth(PARTNER_KEY))).json()
    assert created["effect"] == "deny"
    lookup = await db_opa_client.get(f"/api/v1/decisions/{created['decision_id']}", headers=auth(LOCAL_KEY))
    assert lookup.status_code == 404
    own = await db_opa_client.get(f"/api/v1/decisions/{created['decision_id']}", headers=auth(PARTNER_KEY))
    assert own.status_code == 200 and own.json()["matched_rule"] == "tenant.cross_tenant"


async def test_raw_table_contains_no_purpose_text_and_no_api_keys(db_opa_client, db_store):
    body = authorize_body(context={"purpose_code": "support", "purpose": SECRET})
    await db_opa_client.post(
        "/api/v1/authorize", json=body, headers={**auth(PARTNER_KEY), "Idempotency-Key": "pg-secret-1"}
    )
    async with db_store._engine.connect() as connection:
        rows = (await connection.execute(text("SELECT row_to_json(t)::text FROM authz_decisions t"))).scalars().all()
    dump = "\n".join(rows)
    assert rows, "a decision row must exist"
    for forbidden in ("sk-live-PRIVATE", "PRIVATE-0123", PARTNER_KEY, LOCAL_KEY, "purpose token"):
        assert forbidden not in dump
    assert json.loads(rows[0])["purpose_length"] == len(SECRET)


async def test_idempotency_is_enforced_by_the_database_constraint(db_opa_client, db_store):
    headers = {**auth(PARTNER_KEY), "Idempotency-Key": "pg-replay-1"}
    first = (await db_opa_client.post("/api/v1/authorize", json=authorize_body(), headers=headers)).json()
    second = (await db_opa_client.post("/api/v1/authorize", json=authorize_body(), headers=headers)).json()
    assert second["idempotent_replay"] is True and second["decision_id"] == first["decision_id"]
    async with db_store._engine.connect() as connection:
        count = (
            await connection.execute(text("SELECT count(*) FROM authz_decisions WHERE idempotency_key='pg-replay-1'"))
        ).scalar()
    assert count == 1


async def test_readiness_reports_database_and_opa(db_opa_client):
    response = await db_opa_client.get("/health/ready")
    assert response.status_code == 200
    assert response.json()["checks"] == {"database": "ok", "opa": "ok"}
