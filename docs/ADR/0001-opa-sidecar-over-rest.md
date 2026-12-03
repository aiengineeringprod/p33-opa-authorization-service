# ADR 0001: OPA as a sidecar, queried over REST

Status: accepted.

## Context

Authorization rules change more often than the application code and must be reviewed and tested as policy. The service needs decisions that are explainable (which rule fired) and independently testable.

## Decision

Run OPA as a separate container next to the API and call `POST /v1/data/authz/decision` with a JSON input. Write policy in Rego with one file per domain and a composing entry point. Test with `opa test`.

## Consequences

- Policy can be versioned and tested without rebuilding the API.
- A network hop is added to every uncached call. It is bounded by a deadline and cached for a short TTL.
- The API depends on OPA for availability; see ADR 0002.
- No Python fallback evaluator exists. The PRD did not require one, and a second evaluator would drift from the Rego semantics. Tests that need the real rules skip when OPA is absent.
