import type { AuthorizeRequest, Decision } from "./types";

export type NodeState = "idle" | "pass" | "deny" | "fail" | "unknown";

export type PathNode = { id: string; label: string; state: NodeState; caption: string };

/** Human explanations for every matched_rule and deny reason the policy can produce. */
export const ruleExplanations: Record<string, string> = {
  "tenant.unknown": "The key's tenant is not registered in this deployment.",
  "tenant.missing_scope": "The request did not name the resource's tenant.",
  "tenant.cross_tenant": "The resource belongs to another tenant. Tenant isolation denies it, whatever the role.",
  "context.mfa_required": "This action or classification needs a session that completed MFA.",
  "document.clearance_too_low": "The resource is classified above the caller's clearance.",
  "document.legal_hold": "The resource is under legal hold, so writes and exports are blocked.",
  "document.export_purpose": "Exports need an approved purpose code (audit or legal).",
  "default.no_grant": "No role grants this action. Deny by default.",
  "default.no_result": "OPA returned no decision document. Deny by default.",
  "dependency.opa_timeout": "OPA missed its deadline after bounded retries. Fail closed.",
  "dependency.opa_unavailable": "OPA could not be reached. Fail closed.",
};

export function explainRule(rule: string): string {
  if (ruleExplanations[rule]) return ruleExplanations[rule];
  if (rule.startsWith("role.")) return `Granted by the role named in "${rule}".`;
  return "Recorded by the policy engine.";
}

export function effectLabel(effect: string | undefined | null): string {
  if (effect === "allow") return "ALLOW";
  if (effect === "deny") return "DENY";
  return "PENDING";
}

/**
 * The animated evaluation path. Each node shows what that stage contributed to the outcome.
 * `decision` is the server response. `unknown` marks a call whose recording could not be confirmed.
 */
export function pathNodes(decision?: Pick<Decision, "effect" | "matched_rule" | "deny_reasons" | "grants" | "recorded"> | null, unknown = false): PathNode[] {
  if (!decision) {
    return [
      { id: "key", label: "API key", state: "idle", caption: "waiting" },
      { id: "input", label: "Input document", state: "idle", caption: "waiting" },
      { id: "tenancy", label: "Tenancy", state: "idle", caption: "waiting" },
      { id: "roles", label: "Roles", state: "idle", caption: "waiting" },
      { id: "attributes", label: "Attributes", state: "idle", caption: "waiting" },
      { id: "verdict", label: "OPA verdict", state: "idle", caption: "waiting" },
      { id: "record", label: "Decision log", state: "idle", caption: "waiting" },
    ];
  }
  const reasons = decision.deny_reasons;
  const dependency = decision.matched_rule.startsWith("dependency.");
  const tenantDenied = reasons.some((reason) => reason.startsWith("tenant."));
  const attributeDenied = reasons.some((reason) => reason.startsWith("document.") || reason.startsWith("context."));
  const noGrant = decision.matched_rule === "default.no_grant" || decision.matched_rule === "default.no_result";
  const allowed = decision.effect === "allow";
  return [
    { id: "key", label: "API key", state: "pass", caption: "subject bound" },
    { id: "input", label: "Input document", state: dependency && !reasons.length ? "fail" : "pass", caption: "purpose digested" },
    { id: "tenancy", label: "Tenancy", state: tenantDenied ? "deny" : dependency ? "idle" : "pass", caption: tenantDenied ? "isolation denied" : "same tenant" },
    { id: "roles", label: "Roles", state: noGrant ? "deny" : dependency ? "idle" : "pass", caption: noGrant ? "no grant" : "granted" },
    { id: "attributes", label: "Attributes", state: attributeDenied ? "deny" : dependency ? "idle" : "pass", caption: attributeDenied ? "attribute denied" : "clearance, purpose, hold" },
    { id: "verdict", label: "OPA verdict", state: dependency ? "fail" : allowed ? "pass" : "deny", caption: dependency ? "no answer" : effectLabel(decision.effect) },
    { id: "record", label: "Decision log", state: unknown ? "unknown" : decision.recorded ? "pass" : "fail", caption: unknown ? "outcome unknown" : "recorded" },
  ];
}

export function formatLatency(ms: number | null | undefined): string {
  if (ms === null || ms === undefined) return "-";
  return ms < 1000 ? `${ms.toFixed(1)} ms` : `${(ms / 1000).toFixed(2)} s`;
}

export function shortId(value: string, length = 8): string {
  return value.slice(0, length);
}

export type Preset = {
  id: string;
  label: string;
  expects: "allow" | "deny" | "retry" | "fail-closed" | "unknown";
  request: AuthorizeRequest;
};

const base = {
  purpose: "Policy console demo",
};

export const presets: Preset[] = [
  {
    id: "publish-mfa", label: "Allowed: publish with MFA", expects: "allow",
    request: { action: "policy.publish", resource: { type: "policy", id: "bundle-2026-12", tenant_id: "learning-lab", classification: "internal", legal_hold: false },
      context: { purpose_code: "support", purpose: base.purpose }, simulate: "none" },
  },
  {
    id: "read-own", label: "Allowed: read own document", expects: "allow",
    request: { action: "document.read", resource: { type: "document", id: "DOC-1001", tenant_id: "learning-lab", classification: "internal", legal_hold: false },
      context: { purpose_code: "support", purpose: base.purpose }, simulate: "none" },
  },
  {
    id: "cross-tenant", label: "Denied: cross-tenant read", expects: "deny",
    request: { action: "document.read", resource: { type: "document", id: "DOC-9001", tenant_id: "partner-tenant", classification: "internal", legal_hold: false },
      context: { purpose_code: "support", purpose: base.purpose }, simulate: "none" },
  },
  {
    id: "export-analytics", label: "Denied: export for analytics", expects: "deny",
    request: { action: "document.export", resource: { type: "document", id: "DOC-1002", tenant_id: "learning-lab", classification: "internal", legal_hold: false },
      context: { purpose_code: "analytics", purpose: "Monthly dashboard refresh" }, simulate: "none" },
  },
  {
    id: "legal-hold", label: "Denied: write under legal hold", expects: "deny",
    request: { action: "document.write", resource: { type: "document", id: "DOC-1003", tenant_id: "learning-lab", classification: "internal", legal_hold: true },
      context: { purpose_code: "legal", purpose: "Counsel asks for a correction" }, simulate: "none" },
  },
  {
    id: "no-grant", label: "Denied: no role grants write", expects: "deny",
    request: { action: "document.write", resource: { type: "document", id: "DOC-1004", tenant_id: "learning-lab", classification: "internal", legal_hold: false },
      context: { purpose_code: "support", purpose: base.purpose }, simulate: "none" },
  },
  {
    id: "transient", label: "Fault: OPA blip, retried", expects: "retry",
    request: { action: "document.read", resource: { type: "document", id: "DOC-1001", tenant_id: "learning-lab", classification: "internal", legal_hold: false },
      context: { purpose_code: "support", purpose: base.purpose }, simulate: "opa_transient_once" },
  },
  {
    id: "opa-timeout", label: "Fault: OPA timeout, fail closed", expects: "fail-closed",
    request: { action: "document.read", resource: { type: "document", id: "DOC-1001", tenant_id: "learning-lab", classification: "internal", legal_hold: false },
      context: { purpose_code: "support", purpose: base.purpose }, simulate: "opa_timeout" },
  },
  {
    id: "log-unknown", label: "Fault: log ack lost, unknown outcome", expects: "unknown",
    request: { action: "document.read", resource: { type: "document", id: "DOC-1001", tenant_id: "learning-lab", classification: "internal", legal_hold: false },
      context: { purpose_code: "support", purpose: base.purpose }, simulate: "log_timeout" },
  },
];

export function presetById(id: string): Preset | undefined {
  return presets.find((preset) => preset.id === id);
}
