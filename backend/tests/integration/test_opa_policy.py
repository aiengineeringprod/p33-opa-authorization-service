"""Integration tests against the real OPA sidecar (set OPA_URL). They prove the Rego decisions reached through REST."""

import pytest

from tests.helpers import LOCAL_KEY, PARTNER_KEY, VIEWER_KEY, auth, authorize_body

pytestmark = pytest.mark.opa

VIEWER_WRITE = authorize_body(action="document.write")
PARTNER_OWN = authorize_body(
    resource={"type": "document", "id": "DOC-5", "tenant_id": "partner-tenant", "classification": "confidential"}
)


async def test_policy_metadata_is_served_from_opa_with_its_version(opa_client):
    body = (await opa_client.get("/api/v1/policy", headers=auth(LOCAL_KEY))).json()
    assert body["policy_version"] == "2026.12.1"
    assert body["default_effect"] == "deny"
    assert body["role_actions"]["analyst"] == ["document.export", "document.read"]


async def test_deny_by_default_when_no_role_grants_the_action(opa_client):
    body = (await opa_client.post("/api/v1/authorize", json=VIEWER_WRITE, headers=auth(VIEWER_KEY))).json()
    assert body["effect"] == "deny" and body["matched_rule"] == "default.no_grant"
    assert body["grants"] == [] and body["policy_version"] == "2026.12.1"


async def test_partner_analyst_reads_its_own_confidential_document(opa_client):
    body = (await opa_client.post("/api/v1/authorize", json=PARTNER_OWN, headers=auth(PARTNER_KEY))).json()
    assert body["effect"] == "allow" and body["matched_rule"] == "role.analyst.document.read"


async def test_cross_tenant_request_is_denied_by_the_policy_not_the_api(opa_client):
    body = (await opa_client.post("/api/v1/authorize", json=authorize_body(), headers=auth(PARTNER_KEY))).json()
    assert body["effect"] == "deny" and body["matched_rule"] == "tenant.cross_tenant"
    assert "tenant.cross_tenant" in body["deny_reasons"]


async def test_clearance_is_enforced_by_the_documents_domain(opa_client):
    body = (
        await opa_client.post(
            "/api/v1/authorize",
            json=authorize_body(
                resource={
                    "type": "document",
                    "id": "DOC-6",
                    "tenant_id": "learning-lab",
                    "classification": "restricted",
                }
            ),
            headers=auth(VIEWER_KEY),
        )
    ).json()
    assert body["effect"] == "deny"
    assert body["matched_rule"] in {"context.mfa_required", "document.clearance_too_low", "default.no_grant"}


async def test_all_versioned_scenarios_replay_with_zero_failures(opa_client):
    run = (await opa_client.post("/api/v1/scenarios/run", headers=auth(LOCAL_KEY))).json()
    failures = [item for item in run["results"] if not item["passed"]]
    assert run["total"] == 17 and run["failed"] == 0, failures


async def test_step_up_publish_needs_mfa_and_is_allowed_with_it(opa_client):
    run = (await opa_client.post("/api/v1/scenarios/run", headers=auth(LOCAL_KEY))).json()
    outcomes = {item["id"]: item["matched_rule"] for item in run["results"]}
    assert outcomes["S11"] == "context.mfa_required"
    assert outcomes["S17"] == "role.policy_admin.policy.publish"


async def test_opa_outage_fails_closed_for_real_requests(opa_client):
    from app.db import MemoryStore
    from app.main import create_app
    from tests.conftest import running_app
    from tests.helpers import make_settings

    app = create_app(
        make_settings(opa_url="http://127.0.0.1:9", opa_timeout_seconds=0.2, opa_retry_backoff_seconds=0.0),
        MemoryStore(),
    )
    async with running_app(app) as client:
        response = await client.post("/api/v1/authorize", json=PARTNER_OWN, headers=auth(PARTNER_KEY))
        assert response.status_code == 503
        assert response.json()["error"]["code"] == "DEPENDENCY_UNAVAILABLE"
        assert app.state.store.rows[-1]["matched_rule"] == "dependency.opa_unavailable"
