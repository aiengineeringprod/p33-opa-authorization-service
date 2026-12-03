# Security, threat model and runbook

## Assets

Authorization decisions, the policy bundle, the decision log (evidence), API keys, the database password.

## Threat model (STRIDE)

| Threat | Example | Control | Residual risk |
|---|---|---|---|
| Spoofing | Call with someone else's tenant in the body | Subject bound to the key; body extra fields rejected (422); tests `test_subject_comes_from_the_key_and_never_from_the_body`, `test_privilege_claims_in_the_body_*` | Key theft. Keys are static; no rotation in this build. |
| Tampering | Change the policy to allow everything | Rego in version control, `opa test` gate, policy version on every decision | Compromised policy bundle delivery is not covered; bundles need signing in production. |
| Tampering | Replay a stored decision under a new body | Idempotency digest covers the body and caller; mismatch returns 409 | None known. |
| Repudiation | A caller denies having asked | Decision row with caller, tenant, request id, input digest, policy version | Digests prove a document, not its content; content is not retained by design. |
| Information disclosure | Purpose text or key in logs | Purpose hashed; keys never enter input or logs; SQL-level test `test_raw_table_contains_no_purpose_text_and_no_api_keys` | Caller's own purpose is echoed to them only through the response's input, which omits it. |
| Information disclosure | Enumerate decisions across tenants | Tenant filter in every query; cross-tenant lookups return 404 identically | Timing side channels not measured. |
| Denial of service | Flood `/authorize` | Body size limited by nginx (32k) and Pydantic lengths; OPA deadline | No rate limiter in this build (see limitations). |
| Denial of service | OPA slow | 0.5 s deadline, one retry, fail closed (503) | Availability loss for every caller while OPA is down, by design. |
| Elevation of privilege | Viewer publishes policy | `policy.publish` has only the `policy_admin` grant and requires MFA; viewer gets `default.no_grant` | MFA is a claim on the key here, not a verified factor. |
| Elevation of privilege | Simulate faults to bypass checks | Faults refused unless `FAULT_INJECTION=true`; fault responses are denials | The lab enables faults; do not do so in production. |
| Prompt injection (LLM-facing use) | Instructions in purpose text | Purpose never reaches OPA; policy is deterministic; tested | Future LLM callers must treat retrieved text as untrusted. |

NIST AI RMF and OWASP LLM references apply to any agent that calls this service; this project itself makes no model calls.

## Controls summary

- Deny by default in Rego and in the service (undefined result is a denial).
- Least privilege by role; cross-tenant denial cannot be overridden.
- Input contracts: strict, length-bounded, no echo of submitted values in validation errors.
- Secrets: `.env` is local and git-ignored; `.env.example` contains placeholders; the API refuses keys shorter than 32 characters or starting with `replace-`.
- Logs: no keys, no purpose text. Request ids are echoed in the `X-Request-ID` header.
- Containers: API runs as a non-root user; OPA mounts the policy directory read-only.

## Runbook

| Symptom | Check | Action |
|---|---|---|
| `/health/ready` 503 `opa: failed` | `curl $OPA_URL/health` | Restart the OPA container. Requests are denied until it returns. |
| `/health/ready` 503 `database: failed` | Database container health | Restore the database. Denials are not recorded while it is down; they are denied anyway. |
| Spike in `p33_dependency_failures{category="dependency_timeout"}` | OPA latency histogram `p33_opa_evaluation_seconds` | Check OPA CPU; raise `OPA_TIMEOUT_SECONDS` only after finding the cause. |
| `UNKNOWN_OUTCOME` reports | `p33_unknown_outcomes`, DB connectivity | Clients retry with the same `Idempotency-Key` and body. Reconcile with `GET /api/v1/decisions`. |
| Unexpected allow | `GET /api/v1/policy` for the live policy version; replay `POST /api/v1/scenarios/run` | Roll back the policy files to the last version that passes `opa test` and the replay. |
| Policy change not visible | Cache TTL | Wait `DECISION_CACHE_TTL_SECONDS` (5 s) or restart the API. |

## Residual risks and deferred controls

- Rate limiting and per-caller quotas (the `p33_*` counters are the integration point).
- Signed policy bundles and OPA decision logging to an external sink (the OPA-side decision log is off).
- Key rotation, hardware-backed MFA, and an identity provider in place of `AUTH_KEYS`.
- A shared decision cache across replicas. Each replica caches for its own TTL.
- Retention and deletion for the decision log. Rows are kept until a deletion policy is defined.
- Penetration testing and independent review. Not performed.
