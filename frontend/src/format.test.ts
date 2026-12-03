import { describe, expect, it } from "vitest";
import { effectLabel, explainRule, formatLatency, pathNodes, presetById, presets, ruleExplanations } from "./format";
import type { Decision } from "./types";

const base: Pick<Decision, "effect" | "matched_rule" | "deny_reasons" | "grants" | "recorded"> = {
  effect: "allow", matched_rule: "role.analyst.document.read", deny_reasons: [], grants: ["role.analyst.document.read"], recorded: true,
};

describe("evaluation path", () => {
  it("shows seven idle nodes before any decision", () => {
    const nodes = pathNodes(null);
    expect(nodes).toHaveLength(7);
    expect(nodes.every((node) => node.state === "idle")).toBe(true);
  });

  it("passes every stage for an allowed read", () => {
    const states = pathNodes(base).map((node) => node.state);
    expect(states).toEqual(["pass", "pass", "pass", "pass", "pass", "pass", "pass"]);
  });

  it("marks tenancy as the denying stage for a cross-tenant request", () => {
    const nodes = pathNodes({ ...base, effect: "deny", matched_rule: "tenant.cross_tenant", deny_reasons: ["tenant.cross_tenant"], grants: [] });
    expect(nodes.find((node) => node.id === "tenancy")?.state).toBe("deny");
    expect(nodes.find((node) => node.id === "verdict")?.state).toBe("deny");
  });

  it("marks roles as the denying stage when no grant exists", () => {
    const nodes = pathNodes({ ...base, effect: "deny", matched_rule: "default.no_grant", deny_reasons: [], grants: [] });
    expect(nodes.find((node) => node.id === "roles")?.state).toBe("deny");
    expect(nodes.find((node) => node.id === "tenancy")?.state).toBe("pass");
  });

  it("shows a dependency failure as a failed verdict with no stage decision", () => {
    const nodes = pathNodes({ ...base, effect: "deny", matched_rule: "dependency.opa_timeout", deny_reasons: ["dependency.opa_timeout"], grants: [], recorded: true });
    expect(nodes.find((node) => node.id === "verdict")?.state).toBe("fail");
    expect(nodes.find((node) => node.id === "tenancy")?.state).toBe("idle");
  });

  it("flags an unconfirmed record as unknown rather than recorded", () => {
    const nodes = pathNodes(base, true);
    expect(nodes.find((node) => node.id === "record")?.state).toBe("unknown");
  });
});

describe("labels and explanations", () => {
  it("formats effects in capitals and anything else as pending", () => {
    expect(effectLabel("allow")).toBe("ALLOW");
    expect(effectLabel("deny")).toBe("DENY");
    expect(effectLabel(undefined)).toBe("PENDING");
  });

  it("explains every denial code the policy can emit", () => {
    for (const code of Object.keys(ruleExplanations)) {
      expect(ruleExplanations[code].length).toBeGreaterThan(15);
      expect(explainRule(code)).toBe(ruleExplanations[code]);
    }
  });

  it("explains grants by name without inventing a reason", () => {
    expect(explainRule("role.policy_admin.policy.publish")).toContain("role.policy_admin.policy.publish");
  });

  it("formats latency in milliseconds or seconds", () => {
    expect(formatLatency(12.34)).toBe("12.3 ms");
    expect(formatLatency(2500)).toBe("2.50 s");
    expect(formatLatency(null)).toBe("-");
  });
});

describe("presets", () => {
  it("has unique ids and covers allow, deny and each fault", () => {
    const ids = presets.map((preset) => preset.id);
    expect(new Set(ids).size).toBe(ids.length);
    const expects = new Set(presets.map((preset) => preset.expects));
    expect(expects).toEqual(new Set(["allow", "deny", "retry", "fail-closed", "unknown"]));
  });

  it("looks presets up by id", () => {
    expect(presetById("cross-tenant")?.request.resource.tenant_id).toBe("partner-tenant");
    expect(presetById("missing")).toBeUndefined();
  });
});
