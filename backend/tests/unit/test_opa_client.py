import httpx
import pytest

from app.opa_client import OpaClient, OpaTimeout, OpaUnavailable
from tests.helpers import make_settings

DOC = {"subject": {"tenant_id": "learning-lab"}}


def client_with(handler, **settings):
    return OpaClient(make_settings(**settings), transport=httpx.MockTransport(handler))


async def test_returns_result_on_first_attempt():
    calls = []

    def handler(request):
        calls.append(request)
        return httpx.Response(200, json={"result": {"allow": True}})

    result, attempts = await client_with(handler).evaluate(DOC)
    assert result == {"allow": True} and attempts == 1 and len(calls) == 1
    assert calls[0].url.path == "/v1/data/authz/decision"


async def test_undefined_document_is_reported_as_none_not_as_allow():
    result, _ = await client_with(lambda request: httpx.Response(200, json={})).evaluate(DOC)
    assert result is None


async def test_server_error_is_retried_once_then_surfaces_as_unavailable():
    seen = []

    def handler(request):
        seen.append(1)
        return httpx.Response(500, json={"code": "internal_error"})

    with pytest.raises(OpaUnavailable):
        await client_with(handler, opa_max_retries=1).evaluate(DOC)
    assert len(seen) == 2


async def test_transient_failure_recovers_on_retry():
    state = {"n": 0}

    def handler(request):
        state["n"] += 1
        if state["n"] == 1:
            raise httpx.ConnectError("refused", request=request)
        return httpx.Response(200, json={"result": {"allow": False}})

    result, attempts = await client_with(handler).evaluate(DOC)
    assert result == {"allow": False} and attempts == 2


async def test_deadline_exceeded_is_a_timeout_after_bounded_attempts():
    seen = []

    def handler(request):
        seen.append(1)
        raise httpx.ReadTimeout("slow", request=request)

    with pytest.raises(OpaTimeout):
        await client_with(handler, opa_max_retries=2).evaluate(DOC)
    assert len(seen) == 3  # one attempt plus two retries, never more


async def test_simulated_timeout_never_reaches_the_network():
    seen = []

    def handler(request):
        seen.append(1)
        return httpx.Response(200, json={"result": {}})

    with pytest.raises(OpaTimeout):
        await client_with(handler).evaluate(DOC, simulate="opa_timeout")
    assert seen == []


async def test_simulated_transient_failure_is_absorbed_by_one_retry():
    result, attempts = await client_with(lambda r: httpx.Response(200, json={"result": {"allow": True}})).evaluate(
        DOC, simulate="opa_transient_once"
    )
    assert result == {"allow": True} and attempts == 2


async def test_health_is_false_when_opa_is_unreachable():
    def handler(request):
        raise httpx.ConnectError("refused", request=request)

    assert await client_with(handler).healthy() is False
