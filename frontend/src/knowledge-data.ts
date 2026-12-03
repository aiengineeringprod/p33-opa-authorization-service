export type Question = { prompt: string; options: string[]; correct: number; explanation: string };

export const glossary: [string, string][] = [
  ["Policy as code", "Authorization rules written in a language a machine can test, version and review like software."],
  ["Rego", "The declarative language OPA evaluates. This project uses rego.v1 syntax, one file per policy domain."],
  ["OPA sidecar", "The Open Policy Agent server running beside the API. The API asks it for decisions over REST."],
  ["/v1/data", "OPA's REST path that evaluates a document. This project queries /v1/data/authz/decision with an input object."],
  ["Input document", "The JSON the policy sees: subject, action, resource and coded context. Nothing else reaches OPA."],
  ["Subject", "Who is asking. Tenant, roles, clearance and MFA come from the authenticated API key, never the body."],
  ["Deny by default", "With no grant and no need to stop, the answer is deny. Access requires an explicit role grant."],
  ["Grant", "A role-based permission that names the role and action, reported as matched_rule when it allows a call."],
  ["Deny reason", "An attribute or isolation rule that blocks access even when a grant exists, such as cross-tenant access."],
  ["Precedence", "The fixed order in which deny reasons are reported. Tenant isolation is reported first."],
  ["Fail closed", "When the policy engine cannot answer in time, the service denies and records the denial."],
  ["Unknown outcome", "A write whose acknowledgement was lost. The row may exist. Retry with the same Idempotency-Key."],
  ["Idempotency-Key", "A caller-supplied key so a repeated request returns the stored decision instead of a new one."],
  ["Decision cache", "A short-lived local cache keyed by a digest of the input. It never stores purpose text."],
  ["Digest", "A SHA-256 fingerprint. The log keeps digests of the input and purpose, so evidence survives without content."],
  ["Step-up", "A stronger check, here MFA, required for sensitive actions or restricted data."],
  ["Scenario", "A versioned, replayable request with an expected effect and rule. Used as a regression dataset."],
  ["Policy version", "The version string OPA returns with each decision, so every answer names the rules that produced it."],
];

export const tools: [string, string, string][] = [
  ["Open Policy Agent (OPA)", "Evaluates Rego over REST at /v1/data. Runs as a container sidecar in Compose.", "Policy engine"],
  ["Rego (rego.v1)", "Policy language. One file per domain: tenancy, roles, documents, context, plus the decision composer.", "Policy language"],
  ["opa test", "Runs the Rego unit tests. Each domain rule has a positive and a negative case.", "Policy testing"],
  ["FastAPI + Pydantic v2", "Typed contracts with extra fields forbidden, so callers cannot smuggle subject claims.", "API"],
  ["httpx", "Async OPA client with per-call deadlines and one bounded retry for this pure read.", "Dependency client"],
  ["SQLAlchemy 2 + asyncpg", "The durable decision log, with a unique constraint for idempotency.", "Persistence"],
  ["PostgreSQL 16", "Stores digests, response snapshots and idempotency keys. Tenant-scoped reads.", "Database"],
  ["OpenTelemetry", "Spans for the policy evaluation and the log write, exported to Jaeger when configured.", "Tracing"],
  ["Prometheus client", "Decision counts by effect and rule, OPA latency, cache and fail-closed counters.", "Metrics"],
  ["React 18 + Vite", "The console. The animated evaluation path is CSS and SVG; motion respects reduced-motion settings.", "Frontend"],
  ["Vitest + Testing Library", "Unit tests for the quiz, formatting and path logic in a jsdom environment.", "Frontend tests"],
  ["Playwright", "Screenshots and an end-to-end smoke test of the console.", "End-to-end"],
];

export const quizzes: Record<string, Question[]> = {
  "Policy as code": [
    {
      prompt: "Why are the authorization rules written in Rego rather than in Python if-statements?",
      options: [
        "Rego runs faster than Python on every request",
        "The rules are declarative, versioned, testable with opa test, and evaluated by a service separate from the API",
        "Rego removes the need for a database",
      ],
      correct: 1,
      explanation: "Policy as code separates the decision logic from the application. The rules can be reviewed, tested in isolation and rolled out with a version string.",
    },
    {
      prompt: "The API calls OPA at which REST path in this project?",
      options: ["/v1/query", "/v1/data/authz/decision", "/decision/allow"],
      correct: 1,
      explanation: "POST /v1/data/authz/decision with a JSON body of {\"input\": ...} evaluates the decision document. The response wraps the result in a result key.",
    },
    {
      prompt: "Which file is the entry point that composes the domain policies?",
      options: ["tenancy.rego", "roles.rego", "decision.rego"],
      correct: 2,
      explanation: "decision.rego imports the four domain packages, combines their denials and grants, and computes allow, matched_rule and the policy version.",
    },
    {
      prompt: "Why is the policy split into one file per domain?",
      options: [
        "OPA cannot load more than one file",
        "Each domain can be reviewed, owned and tested independently, while decision.rego composes them",
        "It reduces the size of the Docker image",
      ],
      correct: 1,
      explanation: "Domain files keep the rules for tenancy, roles, documents and context small enough to review. Ownership and tests follow the same boundaries.",
    },
    {
      prompt: "What does the input document contain in this project?",
      options: [
        "The full request body, including free-text purpose and the API key",
        "Subject, action, resource and a coded purpose; the free-text purpose and the API key are excluded",
        "Only the caller's name",
      ],
      correct: 1,
      explanation: "The policy sees only what it needs. Purpose text is digested for the audit log, and API keys never leave the API process.",
    },
    {
      prompt: "A developer wants a rule that allows exports for 'audit' purposes. Where should it live?",
      options: [
        "In the Python route handler, after OPA answers",
        "In documents.rego, next to the other export rules, with a test in policies/tests",
        "In the frontend, which hides the export button",
      ],
      correct: 1,
      explanation: "Authorization belongs at the enforcement point and must be tested. The documents domain owns export rules, and opa test checks both the positive and negative case.",
    },
    {
      prompt: "What does opa test verify in this project?",
      options: [
        "That the Docker container starts",
        "That each Rego rule produces the expected allow, deny and matched_rule for given inputs",
        "That the frontend renders the quiz",
      ],
      correct: 1,
      explanation: "opa test runs the Rego unit tests against sample inputs, so rule changes are caught before any container is built.",
    },
  ],
  "Deny by default and tenant isolation": [
    {
      prompt: "A key holds the analyst role but the request names a resource in another tenant. What happens?",
      options: [
        "Allowed, because the analyst role grants document.read",
        "Denied with tenant.cross_tenant, because tenant isolation is a separate denial that grants cannot override",
        "Allowed only if the caller is MFA-verified",
      ],
      correct: 1,
      explanation: "Denials are evaluated independently of grants. A matching role never overrides tenant isolation.",
    },
    {
      prompt: "Where does the subject's tenant come from?",
      options: [
        "The request body, under a subject field",
        "The authenticated API key, mapped in AUTH_KEYS, and rejected if the body tries to set it",
        "A cookie set by the browser",
      ],
      correct: 1,
      explanation: "Request bodies are untrusted. The subject is bound to the key and the contract forbids extra fields, so a body cannot claim a tenant or role.",
    },
    {
      prompt: "A role matrix has no entry for the requested action. What is the decision?",
      options: ["Allow, with a warning", "Deny, reported as default.no_grant", "Error 500"],
      correct: 1,
      explanation: "Deny by default. Access exists only when a grant names the role and the action.",
    },
    {
      prompt: "The OPA result is undefined, which means no decision document was produced. What does the service do?",
      options: [
        "Treats it as allow because nothing denied the call",
        "Denies with default.no_result, so an undefined answer can never grant access",
        "Retries forever until OPA responds",
      ],
      correct: 1,
      explanation: "Undefined is not a grant. The service treats it as a denial and records that reason.",
    },
    {
      prompt: "Two denials apply: clearance too low and cross-tenant. Which is reported as matched_rule?",
      options: [
        "The clearance denial, because it is listed first alphabetically",
        "tenant.cross_tenant, because the precedence list puts tenant isolation first",
        "Both, joined with a comma",
      ],
      correct: 1,
      explanation: "The precedence list is explicit. Tenant isolation is reported first so the most serious boundary is always the one shown.",
    },
    {
      prompt: "Why does a cross-tenant decision lookup return the same 404 as an unknown id?",
      options: [
        "The database cannot tell them apart",
        "So an attacker cannot learn whether another tenant owns a given decision id",
        "Because 404 is the only status the API uses",
      ],
      correct: 1,
      explanation: "Indistinguishable errors close an enumeration channel. The tenant filter runs in the query itself.",
    },
    {
      prompt: "Which action needs both the policy_admin role and MFA in this deployment?",
      options: ["document.read", "policy.publish", "document.export"],
      correct: 1,
      explanation: "Publishing policy is a sensitive action. The context domain requires MFA for it, so a granted role alone is not enough.",
    },
  ],
  "Failure, retry and unknown outcome": [
    {
      prompt: "OPA does not answer within its deadline on the first try. What happens next?",
      options: [
        "The request is retried once, because evaluation is a pure read",
        "The request is retried forever",
        "The request is allowed to avoid blocking users",
      ],
      correct: 0,
      explanation: "Evaluation has no side effects, so a single bounded retry is safe. The number of attempts is capped by OPA_MAX_RETRIES.",
    },
    {
      prompt: "After retries are exhausted, what does the service return?",
      options: [
        "503 DEPENDENCY_TIMEOUT, retryable, with the denial recorded",
        "200 with effect allow",
        "504 UNKNOWN_OUTCOME with no record",
      ],
      correct: 0,
      explanation: "Fail closed. The caller learns the outcome is a dependency failure and the denial is logged.",
    },
    {
      prompt: "The decision row is committed but the acknowledgement is lost. What does the caller receive?",
      options: [
        "A decision as if nothing happened",
        "504 UNKNOWN_OUTCOME, because the caller cannot know whether the row exists",
        "A 409 conflict",
      ],
      correct: 1,
      explanation: "The honest answer is unknown. The service never claims an allow it cannot confirm.",
    },
    {
      prompt: "How should a client reconcile an UNKNOWN_OUTCOME?",
      options: [
        "Send a new request without a key",
        "Retry with the same Idempotency-Key and the same body to receive the stored decision",
        "Assume it was denied and move on",
      ],
      correct: 1,
      explanation: "The unique constraint on tenant and key returns the stored decision. The body must match or the service answers 409.",
    },
    {
      prompt: "Why are simulated faults refused when FAULT_INJECTION is false?",
      options: [
        "Because faults are slow",
        "Because fault injection must never be reachable in a production configuration",
        "Because the frontend cannot display them",
      ],
      correct: 1,
      explanation: "Fault switches exist for learning and tests. Production configuration keeps them off, and the API answers 403.",
    },
    {
      prompt: "Which response is correct for a missing Idempotency-Key reused with a different body?",
      options: [
        "The new body is evaluated and recorded under the old key",
        "409 CONFLICT, because the key already names a different request",
        "200 with idempotent_replay false",
      ],
      correct: 1,
      explanation: "A key binds to one request. Reuse with a different body is a conflict, and the digest check enforces it.",
    },
    {
      prompt: "Why does the decision cache bypass fault-injected calls?",
      options: [
        "Because caches cannot store errors",
        "So the injected fault is actually observed rather than hidden by a cached answer",
        "Because the cache is disabled in tests",
      ],
      correct: 1,
      explanation: "A cache hit would skip OPA entirely, so a timeout or transient failure would never be exercised.",
    },
  ],
  "Testing and decision evidence": [
    {
      prompt: "Which test proves that purpose text never reaches the decision log?",
      options: [
        "A unit test that checks the frontend colour of the purpose field",
        "A test that sends a secret in purpose, then searches the stored rows and responses for it",
        "A snapshot of the OpenAPI document",
      ],
      correct: 1,
      explanation: "The test checks the stored evidence directly. The purpose digest and length are kept; the text is not.",
    },
    {
      prompt: "What is the evidence stored for each decision?",
      options: [
        "The full input, the API key and the purpose text",
        "Digests of the input and purpose, the matched rule, deny reasons, policy version and timing",
        "Only a timestamp",
      ],
      correct: 1,
      explanation: "Enough to explain and reproduce the decision, without retaining content that could be sensitive.",
    },
    {
      prompt: "Which backend test category needs a running OPA sidecar?",
      options: [
        "Contract tests on pydantic models",
        "Integration tests marked opa, which send real requests to OPA_URL",
        "Decision cache tests",
      ],
      correct: 1,
      explanation: "Contract and cache tests run offline. The policy-backed integration tests are skipped unless OPA_URL is set.",
    },
    {
      prompt: "What do the replayable scenarios provide?",
      options: [
        "A load test against the database",
        "A versioned dataset of requests with expected effects, replayed against OPA as a regression check",
        "A list of UI screenshots",
      ],
      correct: 1,
      explanation: "Each scenario names its expected effect and rule. A policy change that alters a verdict fails the replay.",
    },
    {
      prompt: "Why does the policy-as-code test suite have both positive and negative cases?",
      options: [
        "To increase the count of tests",
        "A rule that never denies can pass a positive-only test, so each rule must be shown to deny when it should",
        "Because opa test requires equal counts",
      ],
      correct: 1,
      explanation: "Negative cases prove a denial fires. Without them a broken rule can quietly allow everything.",
    },
    {
      prompt: "Which signal shows how often OPA failed closed?",
      options: [
        "The number of rows in the frontend table",
        "The p33_dependency_failures counter labelled by category, on /metrics",
        "The size of the Docker image",
      ],
      correct: 1,
      explanation: "The counter is exported on /metrics, so operators can alert on fail-closed rates.",
    },
    {
      prompt: "What does a passing 'opa test' run NOT prove?",
      options: [
        "That the Rego rules return the expected decisions for the sample inputs",
        "That the deployed OPA server has loaded the same bundle as the repository",
        "That a rule has no syntax errors",
      ],
      correct: 1,
      explanation: "opa test runs against the source files. Confirming the running server's policy version is a separate check, which /api/v1/policy supports.",
    },
  ],
};
