import { CheckCircle2, Clock3, KeyRound, Layers, ScrollText, ShieldX, Users, FileCheck2, Gavel } from "lucide-react";
import type { CSSProperties } from "react";
import { effectLabel, explainRule, pathNodes } from "./format";
import type { NodeState } from "./format";
import type { Decision } from "./types";

const captions: Record<NodeState, string> = {
  idle: "waiting",
  pass: "passed",
  deny: "denied here",
  fail: "no answer",
  unknown: "unconfirmed",
};

const icons = [KeyRound, Layers, ShieldX, Users, FileCheck2, Gavel, ScrollText];

type Props = {
  decision?: Decision | null;
  unknown?: boolean;
  running?: boolean;
  runKey?: string;
};

/**
 * Animated evaluation path: key, input, tenancy, roles, attributes, OPA verdict, decision log.
 * Motion is CSS only and is switched off under prefers-reduced-motion, where final states show at once.
 */
export default function PolicyPath({ decision, unknown = false, running = false, runKey = "idle" }: Props) {
  const nodes = pathNodes(decision, unknown);
  const verdict = running ? "Evaluating the request against OPA" : decision
    ? decision.effect === "allow"
      ? `ALLOW: ${decision.matched_rule} granted the call`
      : `DENY: ${explainRule(decision.matched_rule)}`
    : unknown ? "UNKNOWN: the decision may or may not be recorded" : "Waiting for a decision";
  return (
    <section className="policy-path card" aria-label="Policy evaluation path">
      <div className="path-track" key={runKey}>
        {nodes.map((node, index) => {
          const Icon = icons[index];
          return (
            <div className={`path-node state-${node.state} ${running ? "is-running" : ""}`} key={node.id}
              style={{ "--i": index } as CSSProperties} data-state={node.state}>
              <span className="path-icon">{node.state === "deny" || node.state === "fail" ? <ShieldX size={16} /> :
                node.state === "pass" ? <CheckCircle2 size={16} /> : node.state === "idle" ? <Clock3 size={16} /> : <Icon size={16} />}</span>
              <strong>{node.label}</strong>
              <small>{node.state === "idle" ? captions.idle : `${captions[node.state]} · ${node.caption}`}</small>
            </div>
          );
        })}
        <span className={`path-packet ${running ? "run" : ""}`} aria-hidden="true" />
      </div>
      <p className={`verdict-line ${decision ? `verdict-${decision.effect}` : ""} ${unknown ? "verdict-unknown" : ""}`} role="status">
        {decision && <span className="verdict-word">{effectLabel(decision.effect)}</span>}
        {verdict}
      </p>
    </section>
  );
}
