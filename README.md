# P33: OPA Authorization Service

Deny-by-default authorization decisions. Rego policies run in an OPA sidecar, the API queries them over REST, and every answer is recorded with digests instead of content.

## Run with Docker Compose (primary path)

```bash
cp .env.example .env                       # local only; never commit .env
# edit .env: replace each placeholder with a random value, e.g. openssl rand -hex 32
docker compose up --build -d
curl -s http://127.0.0.1:5233/health/ready  # the console proxies /health to the internal API
open http://127.0.0.1:5233                  # console. Connect with P33_API_KEY (policy admin)
```

What comes up: the console (`127.0.0.1:5233`), the API (internal to Compose, `api:8000`), the OPA sidecar (`opa:8181`, internal), PostgreSQL 16 and Jaeger (`127.0.0.1:16733`).

Test profile: `docker compose --profile test run --rm policy-tests`, `... run --rm tests`, `... run --rm ui-tests`.

> **Verification status:** current fixture container evidence and its limits are in [docs/verification.md](docs/verification.md). The earlier native run is retained as historical evidence.

## Screenshots

| | |
|---|---|
| ![Allowed request](docs/screenshots/decision-allow.png) | ![Cross-tenant denial](docs/screenshots/decision-cross-tenant-deny.png) |
| Allowed: policy publish with MFA | Denied by tenant isolation before any grant |
| ![Fail closed](docs/screenshots/decision-fail-closed.png) | ![Unknown outcome](docs/screenshots/decision-unknown-outcome.png) |
| OPA timeout: fail closed, retryable | Log acknowledgement lost: UNKNOWN_OUTCOME |
| ![Decision log](docs/screenshots/decision-log.png) | ![About](docs/screenshots/knowledge-about.png) |
| Tenant-scoped decision log, digests only | Knowledge Base: About this Project |
| ![Code explained](docs/screenshots/knowledge-code-explained.png) | ![Glossary](docs/screenshots/knowledge-glossary.png) |
| Code Explained: allowlisted Python and Rego | Term Glossary |
| ![API explorer](docs/screenshots/api-explorer.png) | ![Check my understanding](docs/screenshots/check-my-understanding.png) |
| API Explorer from the live OpenAPI | Check My Understanding (4 tracks, 7 questions each) |
| ![Mobile](docs/screenshots/mobile-decision.png) | |
| Phone width, no horizontal scroll | |

## What it does

1. The API binds the **subject** (tenant, caller, roles, clearance, MFA) from the `X-API-Key`. A request body cannot set any of them; extra fields are rejected.
2. It builds the **input document**: subject, action, resource, and a coded purpose. Free-text purpose is hashed and never sent to OPA.
3. It asks **OPA** at `POST /v1/data/authz/decision`. The decision cache answers repeats for a short TTL.
4. The **Rego** composes four domains, one file each: `tenancy`, `roles`, `documents`, `context`. Access requires a role grant and zero denials. Denials are reported in a fixed precedence order.
5. It **records** the decision (digests, matched rule, policy version, timing), then returns it. If OPA misses its deadline, the call fails closed with 503 and the denial is recorded. If the record cannot be confirmed, the answer is 504 `UNKNOWN_OUTCOME`, and retrying with the same `Idempotency-Key` reconciles it.

Versioned contracts: `contract_version` `v1`, policy version `2026.12.1`, OpenAPI in [api/openapi.json](api/openapi.json).

## Architecture

```text
 browser ──▶ nginx UI (5233) ──/api──▶ FastAPI API ──REST──▶ OPA sidecar (Rego, one file per domain)
                                        │   │
                                        │   └─ local TTL decision cache
                                        └──────▶ PostgreSQL 16 (authz_decisions: digests, idempotency)
                         OpenTelemetry spans ──▶ Jaeger        Prometheus counters on /metrics
```

Details, sequence diagrams and the ADRs: [docs/architecture.md](docs/architecture.md), [docs/ADR](docs/ADR).

## Local run without Docker (what was verified here)

Prerequisites: Python 3.11+, Node 22, OPA 1.23.0 on `PATH`, PostgreSQL 16 or 17.

```bash
# 1. policy engine
opa run --server --addr 127.0.0.1:8181 policies/authz
# 2. database (any PostgreSQL; create p33 and p33_test)
# 3. API
cd backend && python3 -m venv .venv && . .venv/bin/activate && pip install -e '.[test]'
export AUTH_KEYS='{"<P33_API_KEY>":{"tenant_id":"learning-lab","caller_id":"local-admin","roles":["policy_admin"],"clearance":"restricted","mfa":true}}'
export DATABASE_URL=postgresql+asyncpg://p33:<pw>@127.0.0.1:5432/p33 OPA_URL=http://127.0.0.1:8181 FAULT_INJECTION=true
uvicorn app.main:app --host 127.0.0.1 --port 8233
# 4. console
cd ../frontend && npm ci && P33_API_URL=http://127.0.0.1:8233 npm run dev   # serves on 5233
```

## Tests

| Suite | Command | Result here |
|---|---|---|
| Rego unit tests | `opa test policies/authz policies/tests -v` | 21 / 21 pass |
| Backend (unit, adversarial, OPA and DB integration) | `cd backend && OPA_URL=... TEST_DATABASE_URL=... pytest -q` | 70 / 70 pass |
| Frontend typecheck | `npm run typecheck` | pass |
| Frontend unit (Vitest) | `npm test` (run from a colon-free copy; see Troubleshooting) | 15 / 15 pass |
| End-to-end (Playwright) | `P33_E2E_KEY=... npm run test:e2e` | 4 / 4 pass |
| Production build | `npm run build` | pass |

Backend tests needing OPA are marked `opa` and skip without `OPA_URL`. Tests needing PostgreSQL are marked `db` and skip without a `p33_test*` database. The mapping from each acceptance criterion to tests is in [docs/verification.md](docs/verification.md).

Regenerate the OpenAPI export and the evaluation report:

```bash
curl -s http://127.0.0.1:8233/openapi.json -o api/openapi.json
P33_API_KEY=... python3 backend/eval/run_eval.py http://127.0.0.1:8233 > eval/results.json
```

## Security summary

- Deny by default: no grant means deny (`default.no_grant`); an undefined OPA answer is a denial (`default.no_result`).
- Tenant isolation is a denial that grants cannot override. The subject tenant comes from the key only.
- Untrusted input: request bodies are contract-checked with extra fields forbidden. Injection-like ids are rejected before policy runs. Purpose text cannot change a decision (tested).
- Logs contain no secrets: purpose text, API keys and key material never reach the decision log, responses or OPA (tested in SQL rows as well as in responses).
- Fault injection is a demonstration switch (`FAULT_INJECTION`), off by default and refused with 403 when disabled.
- Threat model, residual risks and the runbook: [docs/security-and-runbook.md](docs/security-and-runbook.md).

## Troubleshooting

- **`/health/ready` returns 503 with `opa: failed`.** The sidecar is not reachable at `OPA_URL`. In Compose: `docker compose logs opa`. Authorization is denied while it is down, by design.
- **`/health/ready` returns 503 with `database: failed`.** Check `DATABASE_URL`, and that the database accepts TCP connections.
- **`UNKNOWN_OUTCOME` on authorize.** The record may exist. Repeat the request with the same `Idempotency-Key` and body. Do not change the body.
- **`409 CONFLICT`.** The key was used with a different body. Use a new key for a new request.
- **`403 FORBIDDEN` on a simulation.** `FAULT_INJECTION` is not `true`. This is expected outside the lab.
- **Vite shows `403 Restricted` or Vitest fails in a folder whose path contains a colon.** The path has `:` in it. Run Vitest and the dev server from a copy under a path without `:`. The production build is unaffected.
- **Screenshots missing.** Run `P33_API_KEY=<policy-admin key> node scripts/screenshots.mjs` from `frontend/` with the API and console running. The helper never reads `.env`; CI supplies temporary process credentials and an isolated screenshot directory.

## Known limitations and deferred controls

- Not verified: clean-checkout reproduction, hosted Actions, Jaeger trace contents and live Azure. Fixture Compose evidence is in [docs/verification.md](docs/verification.md).
- The decision cache is per process. A policy change takes effect within the TTL (5 s by default). Multiple API replicas each hold their own cache.
- Rate limiting, per-caller quotas and load shedding are not implemented. The `p33_*` counters are the hook for them.
- Authentication is a static key map (`AUTH_KEYS`), not an identity provider. MFA is a claim on the key, not a verified session.
- Replayable scenarios let a policy admin supply a subject, so they act as a policy simulator. They are not recorded in the decision log.
- Load testing is a single-client latency sample, not a capacity claim.
- The Azure Bicep file is a skeleton and has not been validated.
- No production certification. This is a learning project.

## Bind mounts replaced by build-time copies

Docker Desktop cannot bind-mount from a path containing a colon, so these mounts were replaced by copying the content into the image at build time. Runtime paths are unchanged.

- `opa`: `policies/authz` is baked into `deploy/Dockerfile.opa` at `/policies`.
- `api`: `policies/authz` is baked into the runtime image at `/app/policy_src` (`backend/Dockerfile`).
- `policy-tests`: `policies/authz` and `policies/tests` are baked into `deploy/Dockerfile.policy-tests` at `/policies` and `/tests`.

After editing these files, rebuild with `docker compose build <service>`.

<!-- COMPOSE_CI:START -->
## Portable Compose CI

The [Compose CI workflow](.github/workflows/compose-ci.yml) runs on pull requests,
pushes to `main`/`master`, and manual dispatch. It builds images, executes backend
and frontend tests, starts a fresh fixture stack, and checks readiness, OpenAPI
and Swagger through the UI proxy.
This project also runs Playwright scenarios; install frontend dependencies and Chromium before running locally.

Run the same checks from this project directory:

```bash
python3 .github/scripts/compose_ci.py --project-id p33 --browser
```

CI generates temporary credentials from `.env.example`; it does not read or
overwrite your `.env`. It removes only its own temporary Compose stack and volumes.
Safe summaries, redacted logs and available browser screenshots are written to
`ci-artifacts/` (git-ignored). No Azure credentials or paid model calls are required.

Workflow presence/configuration validation is not a hosted CI success claim,
live Azure verification or production certification.
<!-- COMPOSE_CI:END -->
