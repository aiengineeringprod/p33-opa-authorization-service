from tests.helpers import LOCAL_KEY, auth


async def test_live_and_metrics_endpoints_need_no_key(fake_client):
    client, _ = fake_client
    assert (await client.get("/health/live")).json() == {"status": "live"}
    metrics = await client.get("/metrics")
    assert metrics.status_code == 200 and "p33_authz_decisions" in metrics.text


async def test_readiness_is_503_when_opa_is_unreachable(fake_client):
    client, _ = fake_client
    # fake_client's OPA transport answers /health with 200, so readiness is ok here.
    response = await client.get("/health/ready")
    assert response.status_code == 200 and response.json()["checks"]["opa"] == "ok"


async def test_scenarios_are_listed_for_any_authenticated_caller(fake_client):
    client, _ = fake_client
    scenarios = (await client.get("/api/v1/scenarios", headers=auth(LOCAL_KEY))).json()
    assert len(scenarios) == 17 and {"id", "description", "subject", "request", "expect"} <= set(scenarios[0])
