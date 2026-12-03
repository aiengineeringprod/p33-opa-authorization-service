"""FastAPI application. Routes are thin: authentication, contract validation and delegation to the service."""

import hmac
import json
import logging
import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Annotated, Any

from fastapi import Depends, FastAPI, Header, Query, Request, Response
from fastapi import Path as PathParam
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.security import APIKeyHeader
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest
from sqlalchemy.exc import SQLAlchemyError
from starlette.exceptions import HTTPException as StarletteHTTPException

from .authorize import AuthorizationService
from .config import BACKEND_DIR, Settings
from .contracts import (
    CONTRACT_VERSION,
    ERROR_TAXONOMY,
    AuthorizationDecision,
    AuthorizeRequest,
    DecisionRecord,
    ErrorResponse,
    PolicySummary,
    Principal,
    Scenario,
    ScenarioResult,
    ScenarioRun,
    SessionInfo,
    SourceModule,
)
from .decision_cache import DecisionCache
from .errors import DomainError
from .opa_client import OpaClient, OpaError
from .telemetry import configure_tracing

logger = logging.getLogger("p33")
api_key_header = APIKeyHeader(name="X-API-Key", auto_error=False)

SOURCE_MODULES: dict[str, Path] = {
    "authorize": BACKEND_DIR / "app" / "authorize.py",
    "opa_client": BACKEND_DIR / "app" / "opa_client.py",
    "decision_cache": BACKEND_DIR / "app" / "decision_cache.py",
    "db": BACKEND_DIR / "app" / "db.py",
    "contracts": BACKEND_DIR / "app" / "contracts.py",
    "main": BACKEND_DIR / "app" / "main.py",
}
REGO_MODULES = ["tenancy", "roles", "documents", "context", "decision"]

TAGS = [
    {"name": "Authorization", "description": "Ask for a decision. Every answer is recorded or it is not returned."},
    {"name": "Decisions", "description": "Tenant-scoped decision log. Digests and key names only."},
    {
        "name": "Policy",
        "description": "Versioned policy metadata served from the OPA sidecar, and replayable scenarios.",
    },
    {"name": "Operations", "description": "Health, readiness and Prometheus metrics."},
    {"name": "Knowledge", "description": "Allowlisted source for the Code Explained page, and the error taxonomy."},
]


async def authenticate(request: Request, key: Annotated[str | None, Depends(api_key_header)]) -> Principal:
    if key:
        for configured, principal in request.app.state.settings.auth_keys.items():
            if hmac.compare_digest(key, configured):
                return principal
    raise DomainError(401, "AUTHENTICATION_REQUIRED", "Provide a valid X-API-Key")


Identity = Annotated[Principal, Depends(authenticate)]
IdempotencyKey = Annotated[
    str | None,
    Header(
        alias="Idempotency-Key",
        min_length=1,
        max_length=128,
        pattern=r"^[\w.-]+$",
        description="Optional on authorize. Reuse the same key to reconcile an UNKNOWN_OUTCOME.",
    ),
]


def _request_id(request: Request) -> str:
    return getattr(request.state, "request_id", uuid.uuid4().hex)


def _error(request: Request, status: int, code: str, message: str, retryable: bool = False) -> JSONResponse:
    body = ErrorResponse(
        error={"code": code, "message": message, "retryable": retryable}, request_id=_request_id(request)
    )
    return JSONResponse(status_code=status, content=body.model_dump())


def create_app(settings: Settings | None = None, store: Any | None = None, opa_transport: Any | None = None) -> FastAPI:
    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        configured = settings or Settings.from_env()
        app.state.settings = configured
        if store is not None:
            app.state.store = store
        else:
            from .db import Store

            app.state.store = Store(configured.database_url)
        app.state.opa = OpaClient(configured, transport=opa_transport)
        app.state.cache = DecisionCache(configured.decision_cache_ttl_seconds, configured.decision_cache_max_entries)
        app.state.service = AuthorizationService(configured, app.state.opa, app.state.cache, app.state.store)
        app.state.scenarios = [
            Scenario.model_validate(item)
            for item in json.loads((configured.fixtures_dir / "scenarios.json").read_text(encoding="utf-8"))
        ]
        provider = configure_tracing()
        await app.state.store.initialize()
        try:
            yield
        finally:
            await app.state.opa.aclose()
            await app.state.store.aclose()
            provider.shutdown()

    app = FastAPI(
        title="P33 OPA Authorization Service",
        version="1.0.0",
        summary="Deny-by-default authorization decisions from Rego policies evaluated by an OPA sidecar.",
        description=(
            "Every decision is computed by OPA over REST (`/v1/data/authz/decision`) and recorded in PostgreSQL "
            "with digests, not content. Access is denied unless a role grants it and no domain denies it. "
            "If OPA cannot answer within its deadline, the service fails closed. Contracts are versioned as "
            f"`{CONTRACT_VERSION}`. Authenticate with the `X-API-Key` header."
        ),
        openapi_tags=TAGS,
        lifespan=lifespan,
    )

    @app.middleware("http")
    async def request_context(request: Request, call_next):
        request.state.request_id = request.headers.get("X-Request-ID") or uuid.uuid4().hex
        response: Response = await call_next(request)
        response.headers["X-Request-ID"] = request.state.request_id
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Cache-Control"] = "no-store"
        return response

    @app.exception_handler(DomainError)
    async def domain_error_handler(request: Request, error: DomainError):
        return _error(request, error.status, error.code, error.message, error.retryable)

    @app.exception_handler(RequestValidationError)
    async def validation_handler(request: Request, error: RequestValidationError):
        # Pointers and messages only. Submitted values are never echoed back.
        pointers = ", ".join(".".join(str(part) for part in item["loc"]) for item in error.errors()[:5])
        return _error(request, 422, "VALIDATION_ERROR", f"Invalid request at: {pointers or 'body'}")

    @app.exception_handler(StarletteHTTPException)
    async def http_error_handler(request: Request, error: StarletteHTTPException):
        code = "NOT_FOUND" if error.status_code == 404 else "REQUEST_ERROR"
        return _error(request, error.status_code, code, str(error.detail))

    @app.exception_handler(OpaError)
    async def opa_error_handler(request: Request, error: OpaError):
        return _error(
            request, 503, error.category.upper(), "The policy engine is unavailable. Access was denied.", True
        )

    @app.exception_handler(SQLAlchemyError)
    async def db_error_handler(request: Request, error: SQLAlchemyError):
        logger.error("database error", extra={"request_id": _request_id(request), "kind": type(error).__name__})
        return _error(request, 500, "INTERNAL_ERROR", "Internal error. The request id has been logged.")

    @app.exception_handler(Exception)
    async def unhandled(request: Request, error: Exception):
        logger.error("unhandled error", extra={"request_id": _request_id(request), "kind": type(error).__name__})
        return _error(request, 500, "INTERNAL_ERROR", "Internal error. The request id has been logged.")

    # ---- Operations ----

    @app.get(
        "/health/live",
        tags=["Operations"],
        summary="Liveness",
        description="The process is up. Does not check dependencies.",
    )
    async def live() -> dict[str, str]:
        return {"status": "live"}

    @app.get(
        "/health/ready",
        tags=["Operations"],
        summary="Readiness",
        description="Ready when PostgreSQL and the OPA sidecar both answer.",
    )
    async def ready(request: Request) -> JSONResponse:
        checks = {"database": await request.app.state.store.ping(), "opa": await request.app.state.opa.healthy()}
        status = 200 if all(checks.values()) else 503
        return JSONResponse(
            status_code=status,
            content={
                "status": "ready" if status == 200 else "not_ready",
                "checks": {name: "ok" if ok else "failed" for name, ok in checks.items()},
            },
        )

    @app.get(
        "/metrics",
        tags=["Operations"],
        summary="Prometheus metrics",
        description="Decision counts by effect and matched rule, OPA latency, cache and fail-closed counters.",
    )
    async def metrics() -> Response:
        return Response(content=generate_latest(), media_type=CONTENT_TYPE_LATEST)

    # ---- Session and policy ----

    @app.get(
        "/api/v1/session",
        tags=["Policy"],
        response_model=SessionInfo,
        summary="Current principal",
        description="Returns the tenant, caller, roles and clearance bound to the API key.",
    )
    async def session(principal: Identity) -> SessionInfo:
        return SessionInfo(
            tenant_id=principal.tenant_id,
            caller_id=principal.caller_id,
            roles=list(principal.roles),
            clearance=principal.clearance,
            mfa=principal.mfa,
        )

    @app.get(
        "/api/v1/policy",
        tags=["Policy"],
        response_model=PolicySummary,
        summary="Policy metadata from OPA",
        description="The policy version, role matrix and tenant registry as OPA reports them, plus cache statistics.",
    )
    async def policy(request: Request, principal: Identity) -> PolicySummary:
        meta = await request.app.state.opa.policy_meta()
        return PolicySummary(**meta, opa_url=request.app.state.settings.opa_url, cache=request.app.state.cache.stats())

    # ---- Authorization ----

    @app.post(
        "/api/v1/authorize",
        tags=["Authorization"],
        response_model=AuthorizationDecision,
        summary="Ask for an authorization decision",
        description=(
            "Evaluates the request against the Rego policies and records the decision. Tenant and roles come from "
            "the API key. The resource tenant is compared by policy. Returns 503 DEPENDENCY_* when OPA cannot answer "
            "(fail closed), and 504 UNKNOWN_OUTCOME when the record cannot be confirmed; retry with the same key."
        ),
        responses={
            403: {"model": ErrorResponse, "description": "Fault injection requested but disabled."},
            409: {"model": ErrorResponse, "description": "Idempotency-Key reused with a different body."},
            503: {"model": ErrorResponse, "description": "OPA timeout or unreachable. Denied and recorded."},
            504: {"model": ErrorResponse, "description": "Recording outcome unknown. Reconcile with the same key."},
        },
    )
    async def authorize(
        request: Request,
        body: AuthorizeRequest,
        principal: Identity,
        idempotency_key: IdempotencyKey = None,
    ) -> AuthorizationDecision:
        return await request.app.state.service.authorize(principal, body, idempotency_key, _request_id(request))

    # ---- Decision log ----

    @app.get(
        "/api/v1/decisions",
        tags=["Decisions"],
        response_model=list[DecisionRecord],
        summary="List recent decisions in this tenant",
        description="Operators (policy_admin) see every caller in the tenant. Other roles see only their own calls.",
    )
    async def list_decisions(
        request: Request,
        principal: Identity,
        limit: Annotated[int, Query(ge=1, le=100)] = 20,
    ) -> list[DecisionRecord]:
        caller = None if "policy_admin" in principal.roles else principal.caller_id
        rows = await request.app.state.store.list(principal.tenant_id, caller, limit)
        return [DecisionRecord.model_validate(row) for row in rows]

    @app.get(
        "/api/v1/decisions/{decision_id}",
        tags=["Decisions"],
        response_model=DecisionRecord,
        summary="Get one decision",
        description="Cross-tenant and unknown ids both return 404, so ids do not reveal other tenants.",
    )
    async def get_decision(
        request: Request, principal: Identity, decision_id: Annotated[str, PathParam(pattern=r"^[0-9a-f-]{36}$")]
    ) -> DecisionRecord:
        row = await request.app.state.store.get(principal.tenant_id, decision_id)
        if row is None:
            raise DomainError(404, "NOT_FOUND", "No such decision.")
        return DecisionRecord.model_validate(row)

    # ---- Scenarios ----

    @app.get(
        "/api/v1/scenarios",
        tags=["Policy"],
        response_model=list[Scenario],
        summary="List the versioned replay scenarios",
        description="Fixture scenarios with their expected effect and rule. Used for regression evaluation.",
    )
    async def list_scenarios(request: Request, principal: Identity) -> list[Scenario]:
        return request.app.state.scenarios

    @app.post(
        "/api/v1/scenarios/run",
        tags=["Policy"],
        response_model=ScenarioRun,
        summary="Replay all scenarios against OPA",
        description="policy_admin only. Each scenario supplies its own subject, so this is a policy simulator. "
        "Nothing is recorded in the decision log.",
    )
    async def run_scenarios(request: Request, principal: Identity) -> ScenarioRun:
        if "policy_admin" not in principal.roles:
            raise DomainError(403, "FORBIDDEN", "Running scenarios requires the policy_admin role.")
        service: AuthorizationService = request.app.state.service
        results: list[ScenarioResult] = []
        for scenario in request.app.state.scenarios:
            outcome = await service.dry_run(scenario.subject, scenario.request)
            passed = (
                outcome["effect"] == scenario.expect["effect"]
                and outcome["matched_rule"] == scenario.expect["matched_rule"]
            )
            results.append(
                ScenarioResult(
                    id=scenario.id,
                    description=scenario.description,
                    expected_effect=scenario.expect["effect"],
                    expected_rule=scenario.expect["matched_rule"],
                    effect=outcome["effect"],
                    matched_rule=outcome["matched_rule"],
                    passed=passed,
                )
            )
        passed_count = sum(1 for item in results if item.passed)
        return ScenarioRun(total=len(results), passed=passed_count, failed=len(results) - passed_count, results=results)

    # ---- Knowledge ----

    @app.get(
        "/api/v1/taxonomy",
        tags=["Knowledge"],
        summary="Error taxonomy",
        description="Every error code the API can return, with retry guidance.",
    )
    async def taxonomy(principal: Identity) -> list[dict[str, Any]]:
        return ERROR_TAXONOMY

    @app.get(
        "/api/v1/code/{module}",
        tags=["Knowledge"],
        response_model=SourceModule,
        summary="Read an allowlisted source module",
        description="Only the modules named in the Code Explained page are readable. Policies are included.",
    )
    async def code(request: Request, principal: Identity, module: str) -> SourceModule:
        if module in REGO_MODULES:
            path = request.app.state.settings.policy_source_dir / f"{module}.rego"
        elif module in SOURCE_MODULES:
            path = SOURCE_MODULES[module]
        else:
            raise DomainError(404, "NOT_FOUND", "Module is not on the source allowlist.")
        try:
            text = path.read_text(encoding="utf-8")
        except OSError as error:
            raise DomainError(404, "NOT_FOUND", "Source is not available in this deployment.") from error
        return SourceModule(module=module, path=path.name, source=text)

    return app


app = create_app()
