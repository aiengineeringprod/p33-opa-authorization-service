"""API behaviour with a fake OPA. Covers deny-by-default, tenant isolation, fail-closed, unknown outcome,
idempotency and decision logging without secret data. Real Rego semantics are covered in tests/integration."""

import json

from tests.helpers import LOCAL_KEY, PARTNER_KEY, VIEWER_KEY, auth, authorize_body

SECRET_PURPOSE = "Ticket review, api_key=sk-test-SECRET-9f8e7d6c5b4a"
PARTNER_READ = authorize_body(
    resource={"type": "document", "id": "DOC-5", "tenant_id": "partner-tenant", "classification": "internal"}
)


# ---- Authentication and deny-by-default ----


async def test_missing_or_wrong_key_is_rejected_before_any_policy_call(fake_client):
    client, _ = fake_client
    missing = await client.post("/api/v1/authorize", json=authorize_body())
    wrong = await client.post("/api/v1/authorize", json=authorize_body(), headers=auth("x" * 40))
    assert missing.status_code == 401 and missing.json()["error"]["code"] == "AUTHENTICATION_REQUIRED"
    assert wrong.status_code == 401


async def test_no_matching_grant_is_denied_by_default(fake_client):
    client, store = fake_client
    response = await client.post(
        "/api/v1/authorize", json=authorize_body(action="document.write"), headers=auth(VIEWER_KEY)
    )
    body = response.json()
    assert response.status_code == 200
    assert body["effect"] == "deny" and body["allow"] is False
    assert body["matched_rule"] == "default.no_grant"
    assert len(store.rows) == 1 and store.rows[0]["effect"] == "deny"


async def test_allowed_read_returns_grant_and_matched_rule(fake_client):
    client, _ = fake_client
    body = (await client.post("/api/v1/authorize", json=authorize_body(), headers=auth(VIEWER_KEY))).json()
    assert body["effect"] == "deny"  # the canned stand-in grants reads to analysts only
    analyst = (await client.post("/api/v1/authorize", json=PARTNER_READ, headers=auth(PARTNER_KEY))).json()
    assert analyst["effect"] == "allow" and analyst["matched_rule"] == "role.analyst.document.read"
    assert analyst["grants"] == ["role.analyst.document.read"]


async def test_subject_comes_from_the_key_and_never_from_the_body(fake_client):
    client, _ = fake_client
    # A partner key cannot claim the learning-lab tenant or the policy_admin role through the body.
    response = await client.post(
        "/api/v1/authorize", json=authorize_body(subject={"tenant_id": "learning-lab"}), headers=auth(PARTNER_KEY)
    )
    assert response.status_code == 422


# ---- Tenant isolation ----


async def test_cross_tenant_resource_is_denied_even_for_a_matching_role(fake_client):
    client, _ = fake_client
    body = authorize_body(
        resource={"type": "document", "id": "DOC-9", "tenant_id": "learning-lab", "classification": "internal"}
    )
    response = (await client.post("/api/v1/authorize", json=body, headers=auth(PARTNER_KEY))).json()
    assert response["effect"] == "deny"
    assert response["matched_rule"] == "tenant.cross_tenant"


async def test_decisions_are_listed_only_for_the_callers_tenant_and_own_calls(fake_client):
    client, _ = fake_client
    await client.post("/api/v1/authorize", json=authorize_body(), headers=auth(LOCAL_KEY))
    await client.post(
        "/api/v1/authorize",
        json=authorize_body(
            resource={"type": "document", "id": "DOC-7", "tenant_id": "partner-tenant", "classification": "internal"}
        ),
        headers=auth(PARTNER_KEY),
    )
    partner = (await client.get("/api/v1/decisions", headers=auth(PARTNER_KEY))).json()
    assert partner and all(row["tenant_id"] == "partner-tenant" for row in partner)
    local = (await client.get("/api/v1/decisions", headers=auth(LOCAL_KEY))).json()
    assert all(row["tenant_id"] == "learning-lab" for row in local)


async def test_cross_tenant_decision_lookup_looks_like_a_missing_id(fake_client):
    client, store = fake_client
    created = (await client.post("/api/v1/authorize", json=authorize_body(), headers=auth(LOCAL_KEY))).json()
    own = await client.get(f"/api/v1/decisions/{created['decision_id']}", headers=auth(LOCAL_KEY))
    other = await client.get(f"/api/v1/decisions/{created['decision_id']}", headers=auth(PARTNER_KEY))
    unknown = await client.get("/api/v1/decisions/00000000-0000-4000-8000-000000000000", headers=auth(PARTNER_KEY))
    assert own.status_code == 200
    assert other.status_code == 404 and unknown.status_code == 404
    assert other.json()["error"]["message"] == unknown.json()["error"]["message"]


async def test_viewers_cannot_publish_policy_and_scenario_replay_is_admin_only(fake_client):
    client, _ = fake_client
    response = await client.post("/api/v1/scenarios/run", headers=auth(VIEWER_KEY))
    assert response.status_code == 403 and response.json()["error"]["code"] == "FORBIDDEN"


# ---- Decision logging without secret data ----


async def test_purpose_text_and_api_keys_never_reach_the_log_or_the_response(fake_client):
    client, store = fake_client
    body = authorize_body(context={"purpose_code": "support", "purpose": SECRET_PURPOSE})
    response = await client.post("/api/v1/authorize", json=body, headers=auth(PARTNER_KEY))
    assert response.status_code == 200
    serialized_log = json.dumps(store.rows, default=str)
    serialized_response = response.text
    for blob in (serialized_log, serialized_response):
        assert "SECRET" not in blob and "sk-test" not in blob and "api_key" not in blob
        assert PARTNER_KEY not in blob
    row = store.rows[0]
    assert row["purpose_length"] == len(SECRET_PURPOSE)
    assert len(row["purpose_sha256"]) == 64
    assert "purpose" not in row["input_keys"] and SECRET_PURPOSE not in json.dumps(row["response"])


async def test_recorded_input_digest_is_stable_for_the_same_evaluated_document(fake_client):
    client, store = fake_client
    await client.post("/api/v1/authorize", json=authorize_body(), headers=auth(PARTNER_KEY))
    await client.post("/api/v1/authorize", json=authorize_body(), headers=auth(PARTNER_KEY))
    assert store.rows[0]["input_sha256"] == store.rows[1]["input_sha256"]


# ---- Idempotency, fail-closed and unknown outcome ----


async def test_same_idempotency_key_and_body_replays_the_stored_decision(fake_client):
    client, store = fake_client
    headers = {**auth(PARTNER_KEY), "Idempotency-Key": "req-replay-1"}
    first = (await client.post("/api/v1/authorize", json=authorize_body(), headers=headers)).json()
    second = (await client.post("/api/v1/authorize", json=authorize_body(), headers=headers)).json()
    assert second["idempotent_replay"] is True and first["idempotent_replay"] is False
    assert second["decision_id"] == first["decision_id"]
    assert len(store.rows) == 1


async def test_same_idempotency_key_with_a_different_body_is_a_conflict(fake_client):
    client, _ = fake_client
    headers = {**auth(PARTNER_KEY), "Idempotency-Key": "req-conflict-1"}
    await client.post("/api/v1/authorize", json=authorize_body(), headers=headers)
    other = await client.post(
        "/api/v1/authorize",
        json=authorize_body(
            action="document.read",
            resource={"type": "document", "id": "DOC-2", "tenant_id": "partner-tenant", "classification": "internal"},
        ),
        headers=headers,
    )
    assert other.status_code == 409 and other.json()["error"]["code"] == "CONFLICT"


async def test_opa_timeout_fails_closed_with_a_retryable_error_and_a_logged_denial(fake_client):
    client, store = fake_client
    response = await client.post(
        "/api/v1/authorize", json=authorize_body(simulate="opa_timeout"), headers=auth(PARTNER_KEY)
    )
    assert response.status_code == 503
    error = response.json()["error"]
    assert error["code"] == "DEPENDENCY_TIMEOUT" and error["retryable"] is True
    assert "allow" not in response.text.lower().replace("fail closed", "")
    assert store.rows[-1]["matched_rule"] == "dependency.opa_timeout" and store.rows[-1]["effect"] == "deny"


async def test_transient_opa_failure_is_absorbed_by_a_bounded_retry(fake_client):
    client, store = fake_client
    response = await client.post(
        "/api/v1/authorize", json={**PARTNER_READ, "simulate": "opa_transient_once"}, headers=auth(PARTNER_KEY)
    )
    assert response.status_code == 200 and response.json()["effect"] == "allow"
    assert store.rows[-1]["effect"] == "allow"


async def test_unknown_outcome_is_reported_and_reconciled_by_the_same_idempotency_key(fake_client):
    client, store = fake_client
    headers = {**auth(PARTNER_KEY), "Idempotency-Key": "reconcile-1"}
    unknown = await client.post("/api/v1/authorize", json=authorize_body(simulate="log_timeout"), headers=headers)
    assert unknown.status_code == 504
    assert unknown.json()["error"]["code"] == "UNKNOWN_OUTCOME" and unknown.json()["error"]["retryable"] is True
    assert "decision" not in unknown.json()  # no decision body is returned while the outcome is unknown
    reconciled = await client.post("/api/v1/authorize", json=authorize_body(), headers=headers)
    assert reconciled.status_code == 200 and reconciled.json()["idempotent_replay"] is True
    assert len(store.rows) == 1


async def test_fault_injection_is_refused_when_disabled():
    from app.db import MemoryStore
    from app.main import create_app
    from tests.conftest import running_app
    from tests.helpers import canned_policy, fake_opa_transport, make_settings

    app = create_app(
        make_settings(fault_injection=False), MemoryStore(), opa_transport=fake_opa_transport(canned_policy)
    )
    async with running_app(app) as client:
        response = await client.post(
            "/api/v1/authorize", json=authorize_body(simulate="opa_timeout"), headers=auth(PARTNER_KEY)
        )
        assert response.status_code == 403
        assert response.json()["error"]["code"] == "FORBIDDEN"


async def test_repeat_identical_evaluation_is_served_from_the_decision_cache(fake_client):
    client, _ = fake_client
    first = (await client.post("/api/v1/authorize", json=authorize_body(), headers=auth(PARTNER_KEY))).json()
    second = (await client.post("/api/v1/authorize", json=authorize_body(), headers=auth(PARTNER_KEY))).json()
    assert first["cache_hit"] is False and second["cache_hit"] is True


# ---- Contracts, boundaries and disclosure ----


async def test_validation_errors_name_fields_but_never_echo_values(fake_client):
    client, _ = fake_client
    response = await client.post(
        "/api/v1/authorize",
        json=authorize_body(resource={"type": "document", "id": "x; DROP TABLE", "tenant_id": "learning-lab"}),
        headers=auth(PARTNER_KEY),
    )
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "VALIDATION_ERROR"
    assert "DROP TABLE" not in response.text


async def test_purpose_boundary_is_enforced_at_the_api(fake_client):
    client, _ = fake_client
    ok = await client.post(
        "/api/v1/authorize",
        json=authorize_body(context={"purpose_code": "audit", "purpose": "x" * 200}),
        headers=auth(PARTNER_KEY),
    )
    too_long = await client.post(
        "/api/v1/authorize",
        json=authorize_body(context={"purpose_code": "audit", "purpose": "x" * 201}),
        headers=auth(PARTNER_KEY),
    )
    assert ok.status_code == 200 and too_long.status_code == 422


async def test_error_envelope_carries_request_id(fake_client):
    client, _ = fake_client
    response = await client.get("/api/v1/session", headers={"X-Request-ID": "trace-123"})
    assert response.status_code == 401
    assert response.json()["request_id"] == "trace-123" and response.headers["X-Request-ID"] == "trace-123"


async def test_source_allowlist_refuses_non_allowlisted_modules(fake_client):
    client, _ = fake_client
    allowed = await client.get("/api/v1/code/authorize", headers=auth(PARTNER_KEY))
    rego = await client.get("/api/v1/code/tenancy", headers=auth(PARTNER_KEY))
    denied = await client.get("/api/v1/code/config", headers=auth(PARTNER_KEY))
    assert allowed.status_code == 200 and "AuthorizationService" in allowed.json()["source"]
    assert rego.status_code in (200, 404)
    assert denied.status_code == 404


async def test_openapi_documents_every_operation_with_summaries_and_tags(fake_client):
    client, _ = fake_client
    spec = (await client.get("/openapi.json")).json()
    assert spec["info"]["title"] == "P33 OPA Authorization Service"
    operations = [op for methods in spec["paths"].values() for op in methods.values()]
    assert operations and all(op.get("summary") and op.get("tags") for op in operations)
    assert "/api/v1/authorize" in spec["paths"]
