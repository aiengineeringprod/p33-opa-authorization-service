"""Shared test helpers: settings, API keys, and a fake OPA transport for controlled-dependency tests."""

import json
from collections.abc import Callable
from typing import Any

import httpx

from app.config import Settings
from app.contracts import Principal

LOCAL_KEY = "local-" + "a" * 40
VIEWER_KEY = "viewer-" + "b" * 40
PARTNER_KEY = "partner-" + "c" * 40

PRINCIPALS = {
    LOCAL_KEY: {
        "tenant_id": "learning-lab",
        "caller_id": "local-admin",
        "roles": ["policy_admin"],
        "clearance": "restricted",
        "mfa": True,
    },
    VIEWER_KEY: {
        "tenant_id": "learning-lab",
        "caller_id": "viewer-1",
        "roles": ["viewer"],
        "clearance": "internal",
        "mfa": False,
    },
    PARTNER_KEY: {
        "tenant_id": "partner-tenant",
        "caller_id": "partner-agent",
        "roles": ["analyst"],
        "clearance": "confidential",
        "mfa": False,
    },
}


def make_settings(**overrides: Any) -> Settings:
    base: dict[str, Any] = {
        "database_url": "postgresql+asyncpg://unused@localhost/p33_test",
        "auth_keys": {key: Principal.model_validate(value) for key, value in PRINCIPALS.items()},
        "opa_url": "http://opa.test",
        "opa_timeout_seconds": 0.2,
        "opa_max_retries": 1,
        "opa_retry_backoff_seconds": 0.0,
        "decision_cache_ttl_seconds": 5.0,
        "decision_cache_max_entries": 128,
        "fault_injection": True,
    }
    base.update(overrides)
    return Settings(**base)


Evaluator = Callable[[dict[str, Any]], dict[str, Any] | None]


def fake_opa_transport(evaluator: Evaluator, calls: list[dict[str, Any]] | None = None) -> httpx.MockTransport:
    """Stands in for OPA's REST API. The evaluator plays the role of the policy for controlled tests only.

    Real policy semantics are verified against the OPA sidecar in tests/integration and by `opa test`.
    """

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/health":
            return httpx.Response(200, json={})
        if request.url.path == "/v1/data/authz/decision/policy_meta":
            return httpx.Response(
                200,
                json={
                    "result": {
                        "policy_version": "2026.12.1",
                        "default_effect": "deny",
                        "domains": ["tenancy", "roles", "documents", "context"],
                        "role_actions": {},
                        "known_tenants": [],
                        "export_purpose_codes": [],
                        "step_up_actions": [],
                    }
                },
            )
        body = json.loads(request.content)
        if calls is not None:
            calls.append(body["input"])
        result = evaluator(body["input"])
        if result is None:
            return httpx.Response(200, json={})
        return httpx.Response(200, json={"result": result})

    return httpx.MockTransport(handler)


def canned_policy(input_doc: dict[str, Any]) -> dict[str, Any]:
    """A deliberately small stand-in policy: analysts read their own tenant; cross-tenant is denied first."""
    subject = input_doc.get("subject", {})
    resource = input_doc.get("resource", {})
    deny: list[str] = []
    if resource.get("tenant_id") != subject.get("tenant_id"):
        deny.append("tenant.cross_tenant")
    grants = []
    if input_doc.get("action") == "document.read" and "analyst" in subject.get("roles", []):
        grants.append("role.analyst.document.read")
    allow = not deny and bool(grants)
    return {
        "allow": allow,
        "matched_rule": grants[0] if allow else (deny[0] if deny else "default.no_grant"),
        "deny_reasons": deny,
        "grants": grants,
        "policy_version": "canned-1",
    }


def authorize_body(**overrides: Any) -> dict[str, Any]:
    body: dict[str, Any] = {
        "action": "document.read",
        "resource": {"type": "document", "id": "DOC-1001", "tenant_id": "learning-lab", "classification": "internal"},
        "context": {"purpose_code": "support", "purpose": "Support agent reviews a ticket"},
    }
    body.update(overrides)
    return body


def auth(key: str) -> dict[str, str]:
    return {"X-API-Key": key}
