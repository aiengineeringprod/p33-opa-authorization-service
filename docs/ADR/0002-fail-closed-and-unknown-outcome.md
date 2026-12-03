# ADR 0002: Fail closed, and report unknown outcomes honestly

Status: accepted.

## Context

Two failures matter. OPA may not answer in time. The decision log write may be unacknowledged after commit. Returning allow in either case would grant access the policy never approved, and returning a confident result after a lost write would hide the uncertainty.

## Decision

- If OPA does not answer within its deadline after bounded retries, respond 503 (`DEPENDENCY_TIMEOUT` or `DEPENDENCY_UNAVAILABLE`), and record a deny with `dependency.*` as the rule.
- An undefined OPA result is a denial (`default.no_result`).
- If the decision log write cannot be confirmed, respond 504 `UNKNOWN_OUTCOME` without a decision body. Retrying with the same `Idempotency-Key` and body returns the stored decision (`idempotent_replay: true`) when the row exists, or evaluates again when it does not.
- Fault injection exists for tests and the lab. It is disabled unless `FAULT_INJECTION=true`.

## Consequences

- Callers must handle 503 and 504. The retryable flag and the error taxonomy say how.
- A dependency outage denies every request. This is the intended trade-off for an authorization service.
- Idempotency keys are required for safe reconciliation; the API accepts them on `/authorize`.
