# Verification

## Current fixture container release (2026-12-06)

The isolated Compose runner passed configuration, image builds, service readiness,
HTTP/OpenAPI/Swagger smoke checks, **70 backend, 15 frontend and 4 browser tests**,
plus **21 OPA policy tests**, with no skipped tests and successful owned-stack cleanup.
The backend test service starts the actual OPA sidecar; policy tests are a mandatory
standalone runner gate and zero executed policies fail that gate.

Eleven working captures are refreshed in `docs/screenshots/` and linked from the
README. The mandatory screenshot hook checks allow/tenant-denial decisions,
fail-closed timeout and unknown-outcome evidence, live code/API content, quiz grading
and phone-width overflow of at most one pixel. Browser credentials are temporary
process values; neither the test nor screenshot helper reads `.env`.

Evidence: [`results.json`](../../../quality/ci-checks/p33-browser-release/results.json).
Repeat from the project root:

```bash
python3 .github/scripts/compose_ci.py --project-id p33 --browser
```

This is source-fingerprinted, fixture worktree evidence using temporary databases
and policy-admin credentials. It is not clean-checkout reproduction, hosted
Actions, live Azure deployment, collector delivery, sustained capacity or
independent security acceptance. Existing databases were preserved.

## Historical native verification

Status key: **Verified** = run and passing in this checkout. **Partial** = run, with a stated gap. **Not verified** = not run.

## Environment and what was run

| Item | Status | Notes |
|---|---|---|
| Docker Compose bring-up (`docker compose up --build -d`) | **Not verified** | `timeout 15 docker info` did not respond, and Docker was not restarted. `compose.yaml` was not validated with `docker compose config`. |
| Native OPA 1.23.0 server with the same `policies/authz` files | Verified | Started with `opa run --server`. Same image tag as Compose (`1.23.0-static`). |
| Native PostgreSQL 17 (`127.0.0.1:55457`) | Verified | Stands in for PostgreSQL 16 in Compose; the SQL uses only portable types. |
| Native API on `127.0.0.1:8233` (uvicorn, 1 worker) | Verified | `/health/ready` reports `database: ok`, `opa: ok`. |
| Console on `127.0.0.1:5233` | Verified | Built with `vite build` and served with `vite preview` from a colon-free mirror. |
| Vitest | Verified | Run from a colon-free copy of the frontend, because Vite's file-system checks reject paths containing `:`. |
| Live Azure OpenAI or Azure resources | **Not verified** | Azure is not reachable from this environment. The project does not call Azure; the Bicep file is unvalidated. |
| Traces in Jaeger | **Not verified** | Spans are created (`authz.policy.evaluate`, `authz.log.persist`). Jaeger was not running, so trace contents were not inspected. |

## Commands and results

| Command | Result |
|---|---|
| `opa test policies/authz policies/tests -v` | 21 / 21 pass |
| `opa check --strict policies/authz policies/tests` | pass |
| `pytest -q` (backend, with `OPA_URL` and `TEST_DATABASE_URL`) | 70 / 70 pass |
| `pytest -q` (backend, no services) | 58 pass, 12 skipped (the skips are the `opa` and `db` integration tests) |
| `ruff check app tests` | pass |
| `npm run typecheck` (frontend) | pass |
| `npm test` (Vitest, colon-free mirror) | 15 / 15 pass (3 quiz, 12 path and formatting) |
| `npm run build` | pass |
| Playwright `test:e2e` (4 tests, against the running console) | 4 / 4 pass |
| `scripts/screenshots.mjs` | 11 screenshots written to `docs/screenshots/` |
| `eval/run_eval.py` (replay plus 300-request latency sample) | 17 / 17 scenarios pass; see `eval/results.json` |

## Acceptance criteria (PRD section 12)

| # | Criterion | Evidence | Status |
|---|---|---|---|
| AC1 | Setup and execution work from a clean checkout using documented commands | README Compose path; native steps in README. Compose not run. | **Partial**: native path verified; Compose not verified |
| AC2 | API contracts and configuration are versioned | `contracts.CONTRACT_VERSION = "v1"`; policy version `2026.12.1` in `policies/authz/decision.rego`; `api/openapi.json` exported from the live app; `tests/unit/test_contracts.py` | Verified |
| AC3 | At least 10 positive, negative and boundary test cases | Positive: `test_allowed_read_returns_grant_and_matched_rule`, `test_audit_export_is_allowed_for_analyst`, `test_partner_analyst_reads_its_own_confidential_document`. Negative: `test_no_matching_grant_is_denied_by_default`, `test_cross_tenant_resource_is_denied_even_for_a_matching_role`, `test_export_without_approved_purpose_is_denied`. Boundary: `test_boundary_purpose_length_is_accepted_at_200_and_rejected_at_201`, `test_purpose_boundary_is_enforced_at_the_api`, `test_missing_resource_tenant_is_denied`. Plus 17 replay scenarios. | Verified (over 40 cases) |
| AC4 | Authorization and tenant isolation tests pass | Rego: `test_cross_tenant_read_is_denied_even_with_matching_role`, `test_unknown_subject_tenant_is_denied_even_when_resource_matches`. API: `test_cross_tenant_decision_lookup_looks_like_a_missing_id`, `test_decisions_are_listed_only_for_the_callers_tenant_and_own_calls`, `test_subject_comes_from_the_key_and_never_from_the_body`. Real OPA: `test_cross_tenant_request_is_denied_by_the_policy_not_the_api`, `test_partner_analyst_reads_its_own_confidential_document`. DB: `test_decisions_persist_with_digests_and_tenant_scoped_reads`. | Verified |
| AC5 | Timeout, retry and unknown-outcome behaviour demonstrated | `tests/unit/test_opa_client.py`: retry, transient recovery, deadline and bounded attempts, simulated timeout never touches the network. `test_opa_timeout_fails_closed_*`, `test_transient_opa_failure_is_absorbed_*`, `test_unknown_outcome_is_reported_and_reconciled_*`. Real OPA outage: `test_opa_outage_fails_closed_for_real_requests`. UI: fault presets show the path. | Verified |
| AC6 | Traces and operational metrics are queryable | `/metrics` exposes `p33_authz_decisions`, `p33_dependency_failures`, `p33_unknown_outcomes`, `p33_decision_cache`, `p33_opa_*` (`integration/test_openapi.py::test_live_and_metrics_endpoints_need_no_key`). Decision log rows are queryable through `/api/v1/decisions`. Spans are emitted but Jaeger was not run. | **Partial**: metrics and log queries verified; traces not inspected |
| AC7 | README includes architecture, local run, test, security and troubleshooting steps | `README.md` sections; `docs/architecture.md`; `docs/security-and-runbook.md`. | Verified (document review) |
| AC8 | Known limitations and deferred production controls are documented | README "Known limitations"; `docs/security-and-runbook.md` residual risks. | Verified (document review) |

## PRD functional requirements (section 5)

| # | Requirement | Where |
|---|---|---|
| FR1 | Validated request with tenant, caller, purpose and correlation metadata | `AuthorizeRequest`, `ContextIn`, `Principal`; `X-Request-ID` middleware. Tenant and caller come from the key. |
| FR2 | Execute the capability through explicit, versioned contracts | `contracts.py` (`v1`), OpenAPI export. |
| FR3 | Validate model-generated or externally supplied proposals | Pydantic contracts with extra fields forbidden; adversarial tests in `tests/adversarial/test_adversarial.py`. |
| FR4 | Configurable deadlines, budgets, retry limits and cancellation | `OPA_TIMEOUT_SECONDS`, `OPA_MAX_RETRIES`, `DECISION_CACHE_TTL_SECONDS`. Cancellation is the HTTP client deadline; no request-level budget beyond it. |
| FR5 | Persist state for idempotency, recovery and audit | `authz_decisions` with `UNIQUE (tenant_id, idempotency_key)`; `db.py`. |
| FR6 | Structured result with status, evidence references and actionable error codes | `AuthorizationDecision`, `ErrorResponse`, `ERROR_TAXONOMY`. |
| FR7 | Health, readiness and operational metrics | `/health/live`, `/health/ready`, `/metrics`. |
| FR8 | Deterministic test fixtures and replayable scenarios | `backend/fixtures/scenarios.json` (17), `POST /api/v1/scenarios/run`, `eval/run_eval.py`. |

## Test inventory

- Rego (`policies/tests/decision_test.rego`): 21 tests, covering deny by default, grants, tenant isolation, clearance, export purpose, legal hold, step-up, precedence and metadata.
- Backend unit (`backend/tests/unit`): 46 tests. Contracts, decision cache, OPA client, and API behaviour against a fake OPA.
- Backend integration (`backend/tests/integration`): OPA-backed tests (marked `opa`) and PostgreSQL-backed tests (marked `db`). Run when `OPA_URL` and `TEST_DATABASE_URL` are set.
- Backend adversarial (`backend/tests/adversarial`): privilege claims in the body, prompt-injection text in purpose, injection in resource ids, forged tenants, oversized and malformed bodies, unknown actions.
- Frontend (`frontend/src/*.test.ts*`): quiz structure and grading; path states and formatting; preset coverage.
- End-to-end (`frontend/e2e/project.spec.ts`): four flows against the running console.
