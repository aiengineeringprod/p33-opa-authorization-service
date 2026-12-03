"""Versioned API and data contracts. Every request and response shape is declared here."""

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

CONTRACT_VERSION = "v1"

Clearance = Literal["internal", "confidential", "restricted"]
Action = Literal["document.read", "document.write", "document.export", "policy.publish"]
PurposeCode = Literal["support", "audit", "legal", "analytics"]
Simulation = Literal["none", "opa_transient_once", "opa_timeout", "log_timeout"]
Effect = Literal["allow", "deny"]
Role = Literal["viewer", "editor", "analyst", "policy_admin"]


class Principal(BaseModel):
    """Identity resolved from an API key. The tenant and roles here are the only trusted subject data."""

    model_config = ConfigDict(extra="forbid")

    tenant_id: str = Field(min_length=1, max_length=64, examples=["learning-lab"])
    caller_id: str = Field(min_length=1, max_length=64, examples=["analyst-1"])
    roles: list[Role] = Field(min_length=1, examples=[["analyst"]])
    clearance: Clearance = Field(examples=["confidential"])
    mfa: bool = Field(description="Whether the session completed multi-factor authentication.")


class ResourceIn(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={
            "examples": [
                {
                    "type": "document",
                    "id": "DOC-1001",
                    "tenant_id": "learning-lab",
                    "classification": "internal",
                    "legal_hold": False,
                },
            ]
        },
    )

    type: Literal["document", "policy"] = "document"
    id: str = Field(min_length=1, max_length=64, pattern=r"^[A-Za-z0-9._-]+$")
    tenant_id: str = Field(
        min_length=1, max_length=64, description="Untrusted. Compared with the subject tenant by policy."
    )
    classification: Clearance = "internal"
    legal_hold: bool = False


class ContextIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    purpose_code: PurposeCode = Field(description="Coded purpose. Only this value is sent to the policy engine.")
    purpose: str = Field(
        min_length=5,
        max_length=200,
        description="Free-text purpose. Used for the audit digest only. It is never sent to OPA or logged in clear.",
    )


class AuthorizeRequest(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={
            "examples": [
                {
                    "action": "document.read",
                    "resource": {
                        "type": "document",
                        "id": "DOC-1001",
                        "tenant_id": "learning-lab",
                        "classification": "internal",
                    },
                    "context": {"purpose_code": "support", "purpose": "Support agent reviews a ticket"},
                    "simulate": "none",
                }
            ]
        },
    )

    action: Action
    resource: ResourceIn
    context: ContextIn
    simulate: Simulation = Field(
        default="none", description="Fault injection. Honoured only when FAULT_INJECTION=true."
    )


class AuthorizationDecision(BaseModel):
    model_config = ConfigDict(
        json_schema_extra={
            "examples": [
                {
                    "contract_version": "v1",
                    "decision_id": "7c2b8f4e-2d7a-4f0e-9d1a-6a1d2c3b4e5f",
                    "request_id": "req-01",
                    "effect": "allow",
                    "allow": True,
                    "matched_rule": "role.analyst.document.read",
                    "deny_reasons": [],
                    "grants": ["role.analyst.document.read"],
                    "policy_version": "2026.12.1",
                    "input": {"subject": {"tenant_id": "learning-lab"}, "action": "document.read"},
                    "idempotent_replay": False,
                    "cache_hit": False,
                    "recorded": True,
                    "latency_ms": 2.4,
                    "created_at": "2026-12-03T10:00:00Z",
                }
            ]
        }
    )

    contract_version: str = CONTRACT_VERSION
    decision_id: str
    request_id: str
    effect: Effect
    allow: bool
    matched_rule: str = Field(description="The grant that allowed the call, or the first denial in precedence order.")
    deny_reasons: list[str]
    grants: list[str]
    policy_version: str
    input: dict[str, Any] = Field(description="The exact document sent to OPA. The purpose text is absent by design.")
    idempotent_replay: bool = False
    cache_hit: bool = False
    recorded: bool = True
    latency_ms: float
    created_at: datetime


class DecisionRecord(BaseModel):
    """A row of the decision log. It holds digests and key names, never purpose text or API keys."""

    model_config = ConfigDict(
        json_schema_extra={
            "examples": [
                {
                    "id": "7c2b8f4e-2d7a-4f0e-9d1a-6a1d2c3b4e5f",
                    "request_id": "req-01",
                    "tenant_id": "learning-lab",
                    "caller_id": "analyst-1",
                    "action": "document.read",
                    "resource_type": "document",
                    "resource_id": "DOC-1001",
                    "resource_tenant_id": "learning-lab",
                    "effect": "allow",
                    "matched_rule": "role.analyst.document.read",
                    "deny_reasons": [],
                    "policy_version": "2026.12.1",
                    "input_sha256": "3f1c...",
                    "input_keys": ["action", "context", "resource", "subject"],
                    "purpose_sha256": "a9d0...",
                    "purpose_length": 31,
                    "cache_hit": False,
                    "latency_ms": 2.4,
                    "created_at": "2026-12-03T10:00:00Z",
                }
            ]
        }
    )

    id: str
    request_id: str
    tenant_id: str
    caller_id: str
    action: str
    resource_type: str
    resource_id: str
    resource_tenant_id: str
    effect: Effect
    matched_rule: str
    deny_reasons: list[str]
    policy_version: str
    input_sha256: str
    input_keys: list[str]
    purpose_sha256: str
    purpose_length: int
    cache_hit: bool
    latency_ms: float
    idempotency_key: str | None = None
    created_at: datetime


class ErrorDetail(BaseModel):
    code: str
    message: str
    retryable: bool = False


class ErrorResponse(BaseModel):
    model_config = ConfigDict(
        json_schema_extra={
            "examples": [
                {
                    "error": {
                        "code": "DEPENDENCY_TIMEOUT",
                        "message": "The policy engine did not answer in time. Denied.",
                        "retryable": True,
                    },
                    "request_id": "req-02",
                }
            ]
        }
    )

    error: ErrorDetail
    request_id: str


class PolicySummary(BaseModel):
    contract_version: str = CONTRACT_VERSION
    policy_version: str
    default_effect: str
    domains: list[str]
    role_actions: dict[str, list[str]]
    known_tenants: list[str]
    export_purpose_codes: list[str]
    step_up_actions: list[str]
    opa_url: str
    cache: dict[str, Any]


class Scenario(BaseModel):
    id: str
    description: str
    subject: Principal
    request: AuthorizeRequest
    expect: dict[str, str]


class ScenarioResult(BaseModel):
    id: str
    description: str
    expected_effect: str
    expected_rule: str
    effect: str
    matched_rule: str
    passed: bool


class ScenarioRun(BaseModel):
    total: int
    passed: int
    failed: int
    results: list[ScenarioResult]


class SourceModule(BaseModel):
    module: str
    path: str
    source: str


class SessionInfo(BaseModel):
    tenant_id: str
    caller_id: str
    roles: list[str]
    clearance: str
    mfa: bool


ERROR_TAXONOMY: list[dict[str, Any]] = [
    {
        "category": "validation",
        "code": "VALIDATION_ERROR",
        "http_status": 422,
        "retryable": False,
        "meaning": "The body failed the contract. Messages carry field pointers, never values.",
    },
    {
        "category": "authentication",
        "code": "AUTHENTICATION_REQUIRED",
        "http_status": 401,
        "retryable": False,
        "meaning": "No valid X-API-Key.",
    },
    {
        "category": "authorization",
        "code": "FORBIDDEN",
        "http_status": 403,
        "retryable": False,
        "meaning": "The caller's role may not use this API operation (for example, running scenarios).",
    },
    {
        "category": "not_found",
        "code": "NOT_FOUND",
        "http_status": 404,
        "retryable": False,
        "meaning": "No such decision in this tenant. Cross-tenant lookups look identical to missing ones.",
    },
    {
        "category": "conflict",
        "code": "CONFLICT",
        "http_status": 409,
        "retryable": False,
        "meaning": "Idempotency-Key was reused with a different request body.",
    },
    {
        "category": "dependency_timeout",
        "code": "DEPENDENCY_TIMEOUT",
        "http_status": 503,
        "retryable": True,
        "meaning": "OPA missed its deadline after bounded retries. Fail closed; the denial is logged.",
    },
    {
        "category": "dependency_unavailable",
        "code": "DEPENDENCY_UNAVAILABLE",
        "http_status": 503,
        "retryable": True,
        "meaning": "OPA could not be reached. Fail closed, decision logged as deny.",
    },
    {
        "category": "unknown_outcome",
        "code": "UNKNOWN_OUTCOME",
        "http_status": 504,
        "retryable": True,
        "meaning": "The decision may or may not have been recorded. Retry with the same Idempotency-Key to reconcile.",
    },
    {
        "category": "internal",
        "code": "INTERNAL_ERROR",
        "http_status": 500,
        "retryable": False,
        "meaning": "Unexpected failure. The request id is logged; no internal detail is returned.",
    },
]
