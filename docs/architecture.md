# Architecture

## Components

| Component | Responsibility | Where |
|---|---|---|
| Console (React 18, Vite, nginx in Compose) | Connects with a key, sends requests, shows the path, verdict and input document | `frontend/` |
| API (FastAPI, Pydantic v2) | Authenticates, validates contracts, calls the service, serves the decision log and source allowlist | `backend/app/main.py` |
| Authorization service | Builds the input, evaluates (cache, then OPA), fails closed, records, handles idempotency | `backend/app/authorize.py` |
| OPA client | REST `POST /v1/data/authz/decision`, per-call deadline, one bounded retry, typed errors | `backend/app/opa_client.py` |
| Decision cache | Local TTL cache keyed by the SHA-256 of the input | `backend/app/decision_cache.py` |
| Decision log | PostgreSQL table with digests, response snapshot, idempotency constraint | `backend/app/db.py`, `deploy/init.sql` |
| Policy engine | OPA sidecar serving the authz package | `policies/authz/*.rego` |
| Policy tests | `opa test` suite | `policies/tests/decision_test.rego` |

## Rego domains

| File | Package | Produces |
|---|---|---|
| `tenancy.rego` | `authz.tenancy` | Denials: `tenant.unknown`, `tenant.missing_scope`, `tenant.cross_tenant` |
| `roles.rego` | `authz.roles` | The only grants: `role.<role>.<action>` |
| `documents.rego` | `authz.documents` | Denials: `document.clearance_too_low`, `document.export_purpose`, `document.legal_hold` |
| `context.rego` | `authz.context` | Denials: `context.mfa_required` (policy publish, restricted data) |
| `decision.rego` | `authz.decision` | Composes the above. `allow`, `matched_rule`, `deny_reasons`, `grants`, `policy_version`, `policy_meta` |

Decision rule: `allow` iff there is at least one grant and no denial. `matched_rule` is the first grant when allowed. When denied, it is the first denial in the fixed precedence list, or `default.no_grant` when no denial applies.

## Request sequence

```text
client ──POST /api/v1/authorize (X-API-Key, Idempotency-Key?)──▶ API
  API: authenticate key → subject (tenant, roles, clearance, mfa)
  API: idempotency lookup (same tenant + key)
         same digest  → return stored decision (idempotent_replay = true)
         other digest → 409 CONFLICT
  API: build input {subject, action, resource, context.purpose_code}   purpose text stays here
  API: cache.get(sha256(input))
         hit  → result
         miss → OPA POST /v1/data/authz/decision   (deadline 0.5 s, 1 retry)
                  timeout / unreachable → record deny (dependency.*), return 503
  API: build decision; record row (digests, rule, version, latency)
         write unconfirmed → 504 UNKNOWN_OUTCOME (retry with same key)
  API ──200 decision (effect, matched_rule, deny_reasons, grants, input as evaluated)──▶ client
```

## Data

`authz_decisions` holds `input_sha256`, `input_keys`, `purpose_sha256`, `purpose_length`, `matched_rule`, `deny_reasons`, `policy_version`, `latency_ms`, `cache_hit`, `idempotency_key`, `request_digest` and the `response` JSON. It holds no free-text purpose, no API key and no raw input document.

## Observability

- Spans: `authz.policy.evaluate` (with `authz.action`), `authz.log.persist`. Exported to OTLP when `OTEL_EXPORTER_OTLP_ENDPOINT` is set (Jaeger in Compose).
- Metrics on `/metrics`: `p33_authz_decisions{effect,matched_rule}`, `p33_dependency_failures{category}`, `p33_unknown_outcomes`, `p33_decision_cache{result}`, `p33_opa_attempts{outcome}`, `p33_opa_evaluation_seconds`, `p33_authorize_seconds`.

## Decisions and their records

See [ADR 0001](ADR/0001-opa-sidecar-over-rest.md) and [ADR 0002](ADR/0002-fail-closed-and-unknown-outcome.md).
