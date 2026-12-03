"""Authorization service: builds the OPA input from trusted and untrusted parts, evaluates, and records.

Order of operations for one request:
1. Idempotency replay check (same tenant, same key, same body returns the stored decision).
2. Build the input. The subject comes from the API key only. The purpose text is replaced by its digest.
3. Evaluate through the decision cache, then OPA with a deadline and bounded retries.
4. Fail closed: if OPA cannot answer, the decision is a deny and the denial is recorded.
5. Record the decision. If the write outcome is unknown, answer UNKNOWN_OUTCOME, never allow.
"""

import hashlib
import logging
import time
import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy.exc import SQLAlchemyError

from .config import Settings
from .contracts import AuthorizationDecision, AuthorizeRequest, DecisionRecord, Principal
from .db import DuplicateKey, StoreTimeout
from .decision_cache import DecisionCache, canonical_digest
from .errors import DomainError
from .opa_client import OpaClient, OpaError, OpaTimeout
from .telemetry import authorize_duration, decisions, dependency_failures, tracer, unknown_outcomes

logger = logging.getLogger("p33.authorize")


def build_input(principal: Principal, request: AuthorizeRequest) -> dict[str, Any]:
    """The only document OPA sees. Subject fields come from the key; resource fields are caller-supplied."""
    return {
        "subject": {
            "tenant_id": principal.tenant_id,
            "caller_id": principal.caller_id,
            "roles": list(principal.roles),
            "clearance": principal.clearance,
            "mfa": principal.mfa,
        },
        "action": request.action,
        "resource": {
            "type": request.resource.type,
            "id": request.resource.id,
            "tenant_id": request.resource.tenant_id,
            "classification": request.resource.classification,
            "legal_hold": request.resource.legal_hold,
        },
        "context": {"purpose_code": request.context.purpose_code},
    }


def request_digest(principal: Principal, request: AuthorizeRequest) -> str:
    body = request.model_dump(mode="json", exclude={"simulate"})
    return canonical_digest({"tenant_id": principal.tenant_id, "caller_id": principal.caller_id, "body": body})


class AuthorizationService:
    def __init__(self, settings: Settings, opa: OpaClient, cache: DecisionCache, store):
        self.settings = settings
        self.opa = opa
        self.cache = cache
        self.store = store

    async def authorize(
        self, principal: Principal, request: AuthorizeRequest, idempotency_key: str | None, request_id: str
    ) -> AuthorizationDecision:
        started = time.perf_counter()
        digest = request_digest(principal, request)
        if idempotency_key:
            existing = await self.store.find_by_key(principal.tenant_id, idempotency_key)
            if existing is not None:
                if existing["request_digest"] != digest:
                    raise DomainError(409, "CONFLICT", "Idempotency-Key was already used with a different request.")
                response = dict(existing["response"])
                response["idempotent_replay"] = True
                return AuthorizationDecision.model_validate(response)

        self._check_simulation(request)
        policy_input = build_input(principal, request)
        with tracer.start_as_current_span("authz.policy.evaluate") as span:
            span.set_attribute("authz.action", request.action)
            try:
                result, cache_hit = await self.evaluate(policy_input, request.simulate)
            except OpaError as error:
                await self._fail_closed(
                    principal, request, policy_input, error, digest, idempotency_key, started, request_id
                )
                raise DomainError(503, error.category.upper(), _dependency_message(error), retryable=True) from error

        if result is None:
            outcome = {
                "allow": False,
                "matched_rule": "default.no_result",
                "deny_reasons": ["default.no_result"],
                "grants": [],
                "policy_version": "unknown",
            }
        else:
            outcome = {
                "allow": result.get("allow") is True,
                "matched_rule": str(result.get("matched_rule") or "default.no_grant"),
                "deny_reasons": [str(r) for r in result.get("deny_reasons", [])],
                "grants": [str(g) for g in result.get("grants", [])],
                "policy_version": str(result.get("policy_version", "unknown")),
            }
        latency_ms = round((time.perf_counter() - started) * 1000, 3)
        response = AuthorizationDecision(
            decision_id=str(uuid.uuid4()),
            request_id=request_id,
            effect="allow" if outcome["allow"] else "deny",
            allow=outcome["allow"],
            matched_rule=outcome["matched_rule"],
            deny_reasons=outcome["deny_reasons"],
            grants=outcome["grants"],
            policy_version=outcome["policy_version"],
            input=policy_input,
            cache_hit=cache_hit,
            latency_ms=latency_ms,
            created_at=datetime.now(UTC),
        )
        row = self._row(principal, request, policy_input, response, digest, idempotency_key)
        await self._persist(row, request.simulate)
        decisions.labels(effect=response.effect, matched_rule=response.matched_rule).inc()
        authorize_duration.observe(time.perf_counter() - started)
        return response

    async def evaluate(
        self, policy_input: dict[str, Any], simulate: str = "none"
    ) -> tuple[dict[str, Any] | None, bool]:
        """Cache first, then OPA. Fault-injected calls bypass the cache so the fault is observable."""
        key = canonical_digest(policy_input)
        if simulate == "none":
            cached = self.cache.get(key)
            if cached is not None:
                return cached, True
        result, _attempts = await self.opa.evaluate(policy_input, simulate)
        if result is not None and simulate == "none":
            self.cache.set(key, result)
        return result, False

    async def dry_run(self, principal: Principal, request: AuthorizeRequest) -> dict[str, Any]:
        """Evaluate without recording. Used by replayable scenarios."""
        policy_input = build_input(principal, request)
        result, cache_hit = await self.evaluate(policy_input)
        result = result or {}
        return {
            "effect": "allow" if result.get("allow") is True else "deny",
            "matched_rule": str(result.get("matched_rule") or "default.no_result"),
            "deny_reasons": result.get("deny_reasons", []),
            "cache_hit": cache_hit,
        }

    def _check_simulation(self, request: AuthorizeRequest) -> None:
        if request.simulate != "none" and not self.settings.fault_injection:
            raise DomainError(403, "FORBIDDEN", "Fault injection is disabled for this deployment.")

    async def _fail_closed(
        self, principal, request, policy_input, error: OpaError, digest, key, started, request_id: str
    ) -> None:
        dependency_failures.labels(category=error.category).inc()
        matched = "dependency.opa_timeout" if isinstance(error, OpaTimeout) else "dependency.opa_unavailable"
        response = AuthorizationDecision(
            decision_id=str(uuid.uuid4()),
            request_id=request_id,
            effect="deny",
            allow=False,
            matched_rule=matched,
            deny_reasons=[matched],
            grants=[],
            policy_version="unknown",
            input=policy_input,
            latency_ms=round((time.perf_counter() - started) * 1000, 3),
            created_at=datetime.now(UTC),
        )
        row = self._row(principal, request, policy_input, response, digest, key)
        try:
            await self.store.insert(row)
        except Exception:  # the denial is still returned; the log gap is reported in logs and metrics
            logger.error("could not record fail-closed decision", extra={"category": error.category})
        decisions.labels(effect="deny", matched_rule=matched).inc()

    async def _persist(self, row: dict[str, Any], simulate: str) -> None:
        with tracer.start_as_current_span("authz.log.persist"):
            try:
                await self.store.insert(row)
                if simulate == "log_timeout":
                    # Fault: the row is committed but the acknowledgement is lost, the classic unknown outcome.
                    raise StoreTimeout("simulated: acknowledgement lost after commit")
            except DuplicateKey as error:
                raise DomainError(409, "CONFLICT", "Idempotency-Key was used by a concurrent request.") from error
            except (TimeoutError, StoreTimeout, SQLAlchemyError) as error:
                unknown_outcomes.inc()
                raise DomainError(
                    504,
                    "UNKNOWN_OUTCOME",
                    "The decision may or may not have been recorded. Retry with the same Idempotency-Key.",
                    retryable=True,
                ) from error

    def _row(self, principal, request, policy_input, response: AuthorizationDecision, digest, key) -> dict[str, Any]:
        purpose = request.context.purpose.encode()
        record = DecisionRecord(
            id=response.decision_id,
            request_id=response.request_id,
            tenant_id=principal.tenant_id,
            caller_id=principal.caller_id,
            action=request.action,
            resource_type=request.resource.type,
            resource_id=request.resource.id,
            resource_tenant_id=request.resource.tenant_id,
            effect=response.effect,
            matched_rule=response.matched_rule,
            deny_reasons=response.deny_reasons,
            policy_version=response.policy_version,
            input_sha256=canonical_digest(policy_input),
            input_keys=sorted(policy_input.keys()),
            purpose_sha256=hashlib.sha256(purpose).hexdigest(),
            purpose_length=len(purpose),
            cache_hit=response.cache_hit,
            latency_ms=response.latency_ms,
            idempotency_key=key,
            created_at=response.created_at,
        )
        row = record.model_dump()
        row["request_digest"] = digest
        row["response"] = response.model_dump(mode="json")
        return row


def _dependency_message(error: OpaError) -> str:
    if isinstance(error, OpaTimeout):
        return "The policy engine did not answer in time. Access was denied (fail closed)."
    return "The policy engine is unreachable. Access was denied (fail closed)."
