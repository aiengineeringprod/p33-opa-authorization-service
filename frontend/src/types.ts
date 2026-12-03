export type Role = "viewer" | "editor" | "analyst" | "policy_admin";
export type Clearance = "internal" | "confidential" | "restricted";
export type Action = "document.read" | "document.write" | "document.export" | "policy.publish";
export type PurposeCode = "support" | "audit" | "legal" | "analytics";
export type Simulation = "none" | "opa_transient_once" | "opa_timeout" | "log_timeout";
export type Effect = "allow" | "deny";

export type SessionInfo = {
  tenant_id: string; caller_id: string; roles: Role[]; clearance: Clearance; mfa: boolean;
};

/** The exact document OPA evaluated. Purpose text is never part of it. */
export type PolicyInput = {
  subject: { tenant_id: string; caller_id: string; roles: Role[]; clearance: Clearance; mfa: boolean };
  action: Action;
  resource: { type: string; id: string; tenant_id: string; classification: Clearance; legal_hold: boolean };
  context: { purpose_code: PurposeCode };
};

export type Decision = {
  contract_version: string;
  decision_id: string;
  request_id: string;
  effect: Effect;
  allow: boolean;
  matched_rule: string;
  deny_reasons: string[];
  grants: string[];
  policy_version: string;
  input: PolicyInput;
  idempotent_replay: boolean;
  cache_hit: boolean;
  recorded: boolean;
  latency_ms: number;
  created_at: string;
};

export type DecisionRecord = {
  id: string; request_id: string; tenant_id: string; caller_id: string; action: string;
  resource_type: string; resource_id: string; resource_tenant_id: string; effect: Effect;
  matched_rule: string; deny_reasons: string[]; policy_version: string; input_sha256: string;
  input_keys: string[]; purpose_sha256: string; purpose_length: number; cache_hit: boolean;
  latency_ms: number; idempotency_key: string | null; created_at: string;
};

export type PolicySummary = {
  contract_version: string;
  policy_version: string;
  default_effect: string;
  domains: string[];
  role_actions: Record<string, string[]>;
  known_tenants: string[];
  export_purpose_codes: string[];
  step_up_actions: string[];
  opa_url: string;
  cache: { ttl_seconds: number; max_entries: number; size: number; hits: number; misses: number };
};

export type AuthorizeRequest = {
  action: Action;
  resource: { type: "document" | "policy"; id: string; tenant_id: string; classification: Clearance; legal_hold: boolean };
  context: { purpose_code: PurposeCode; purpose: string };
  simulate: Simulation;
};

export type Scenario = {
  id: string;
  description: string;
  subject: { tenant_id: string; caller_id: string; roles: Role[]; clearance: Clearance; mfa: boolean };
  request: AuthorizeRequest;
  expect: { effect: Effect; matched_rule: string };
};

export type ScenarioRun = {
  total: number;
  passed: number;
  failed: number;
  results: { id: string; description: string; expected_effect: string; expected_rule: string; effect: string; matched_rule: string; passed: boolean }[];
};

export type TaxonomyEntry = { category: string; code: string; http_status: number; retryable: boolean; meaning: string };
export type ApiOperation = { path: string; method: string; summary: string };
