import { Code2, FileCheck2, Layers, ScrollText, ShieldCheck } from "lucide-react";
import { glossary, tools } from "./knowledge-data";
import PolicyPath from "./PolicyPath";
import type { Decision } from "./types";

export const sourceModules = [
  "authorize", "opa_client", "decision_cache", "db", "contracts", "main",
  "tenancy", "roles", "documents", "context", "decision",
] as const;

const moduleCaptions: Record<string, string> = {
  authorize: "The service: builds the OPA input, evaluates through the cache, fails closed and records the decision.",
  opa_client: "REST client for OPA /v1/data. Deadlines, one bounded retry, and typed timeout and unavailable errors.",
  decision_cache: "Local TTL cache keyed by the SHA-256 of the input. It holds OPA results, never purpose text.",
  db: "The decision log: digests, response snapshots, tenant-scoped reads and the idempotency constraint.",
  contracts: "Versioned Pydantic contracts. Extra fields are forbidden, so a body cannot claim subject attributes.",
  main: "FastAPI routes, key authentication, error envelope, the scenario replay endpoint and the source allowlist.",
  tenancy: "Rego domain: tenant isolation. Denials only. The subject's tenant comes from the key.",
  roles: "Rego domain: the only place grants are made. Each grant is named, so matched_rule is explainable.",
  documents: "Rego domain: clearance, export purpose and legal hold. Attribute denials for documents.",
  context: "Rego domain: contextual step-up. MFA is required for policy publication and restricted data.",
  decision: "Rego entry point: composes the domains, applies precedence and reports the policy version.",
};

export function Lifecycle() {
  return (
    <div className="architecture" aria-label="A decision moves through five gates">
      {[
        ["01", "Bind subject", "Key sets tenant, roles, clearance"],
        ["02", "Build input", "Coded purpose only; no free text"],
        ["03", "Evaluate", "Cache, then OPA REST with a deadline"],
        ["04", "Decide", "Deny by default; precedence on reasons"],
        ["05", "Record", "Digests and rule; unknown is honest"],
      ].map(([number, title, caption], index) => (
        <div className="arch-pair" key={number}>
          <div className={`arch-node node-${index}`}><span>{number}</span><strong>{title}</strong><small>{caption}</small></div>
          {index < 4 && <span className="flow-arrow" aria-hidden="true">→</span>}
        </div>
      ))}
    </div>
  );
}

/** Inline SVG infographic: the request, OPA, and the two possible verdicts. Motion is CSS-only. */
export function DecisionFlowSvg() {
  return (
    <svg className="flow-svg" viewBox="0 0 760 240" role="img" aria-labelledby="flow-title flow-desc">
      <title id="flow-title">Policy decision flow</title>
      <desc id="flow-desc">A request and its key enter the API, which asks OPA. A grant with no denial yields allow. Anything else yields deny, and both are recorded.</desc>
      <g fontFamily="inherit" fontSize="13">
        <rect x="10" y="90" width="150" height="60" rx="12" fill="#1f2d3d" stroke="#2dd4bf" />
        <text x="85" y="116" textAnchor="middle" fill="#e6edf3">Request + key</text>
        <text x="85" y="134" textAnchor="middle" fill="#8b9bb0" fontSize="11">subject bound here</text>
        <rect x="210" y="90" width="150" height="60" rx="12" fill="#1f2d3d" stroke="#60a5fa" />
        <text x="285" y="116" textAnchor="middle" fill="#e6edf3">API input document</text>
        <text x="285" y="134" textAnchor="middle" fill="#8b9bb0" fontSize="11">purpose digested</text>
        <rect x="410" y="90" width="150" height="60" rx="12" fill="#1f2d3d" stroke="#a78bfa" />
        <text x="485" y="116" textAnchor="middle" fill="#e6edf3">OPA + Rego</text>
        <text x="485" y="134" textAnchor="middle" fill="#8b9bb0" fontSize="11">deny by default</text>
        <rect x="600" y="30" width="150" height="54" rx="12" fill="#0f2a27" stroke="#2dd4bf" />
        <text x="675" y="53" textAnchor="middle" fill="#2dd4bf">ALLOW</text>
        <text x="675" y="71" textAnchor="middle" fill="#8b9bb0" fontSize="11">grant, no denial</text>
        <rect x="600" y="150" width="150" height="54" rx="12" fill="#2a1717" stroke="#f87171" />
        <text x="675" y="173" textAnchor="middle" fill="#f87171">DENY</text>
        <text x="675" y="191" textAnchor="middle" fill="#8b9bb0" fontSize="11">no grant or a denial</text>
      </g>
      <path className="flow-line" d="M160 120 L210 120" stroke="#2dd4bf" strokeWidth="2" fill="none" />
      <path className="flow-line" d="M360 120 L410 120" stroke="#60a5fa" strokeWidth="2" fill="none" />
      <path className="flow-line" d="M560 120 L600 57" stroke="#2dd4bf" strokeWidth="2" fill="none" />
      <path className="flow-line" d="M560 120 L600 177" stroke="#f87171" strokeWidth="2" fill="none" />
      <circle className="flow-dot" cx="485" cy="120" r="5" fill="#a78bfa" />
    </svg>
  );
}

export default function Knowledge({ page, module, setModule, source, demo }: {
  page: string; module: string; setModule: (module: string) => void; source: string; demo?: Decision | null;
}) {
  return (
    <section className="fade-in">
      <div className="section-heading"><span className="eyebrow">KNOWLEDGE BASE / P33</span>
        <h1>{page}</h1><p>Authorization as policy code. Deny by default. Every decision explains itself.</p></div>
      {page === "About this Project" && (
        <>
          <article className="hero knowledge-hero">
            <div>
              <span className="pill">AUTHORIZATION / POLICY AS CODE</span>
              <h2>Deny by default.<br />Rego decides.<br />Evidence stays.</h2>
              <p>The API binds who is asking from the key, asks an OPA sidecar for a decision over REST, fails closed when OPA is silent, and records a digest-only log of every answer.</p>
            </div>
            <ShieldCheck size={100} strokeWidth={1} />
          </article>
          <PolicyPath decision={demo ?? null} runKey={demo?.decision_id ?? "about"} />
          <div className="card"><DecisionFlowSvg /></div>
          <Lifecycle />
          <div className="knowledge-grid">
            <article className="card"><ShieldCheck className="teal" /><h2>Grants are explicit</h2>
              <p>Only roles.rego grants access. A call with no grant is denied as default.no_grant, even if no other rule fired.</p></article>
            <article className="card"><Layers className="teal" /><h2>Denials win</h2>
              <p>Tenant isolation, clearance, export purpose, legal hold and MFA can each deny a call that a role would otherwise allow.</p></article>
            <article className="card"><FileCheck2 className="teal" /><h2>Fail closed, say so</h2>
              <p>An OPA timeout is a 503 and a logged denial. A lost log acknowledgement is UNKNOWN_OUTCOME, never a silent allow.</p></article>
            <article className="card"><ScrollText className="teal" /><h2>Evidence without content</h2>
              <p>The log keeps the rule, the policy version, digests and the purpose length. Free-text purpose and API keys are not stored.</p></article>
          </div>
        </>
      )}
      {page === "Term Glossary" && (
        <div className="glossary-grid">
          {glossary.map(([term, definition], index) => (
            <article className="card" key={term}><span className="term-number">{String(index + 1).padStart(2, "0")}</span>
              <h2>{term}</h2><p>{definition}</p></article>
          ))}
        </div>
      )}
      {page === "Tools & Frameworks" && (
        <div className="tools-grid">
          {tools.map(([name, description, tag]) => (
            <article className="card tool-card" key={name}><span className="tag">{tag}</span><Layers size={24} className="teal" />
              <h2>{name}</h2><p>{description}</p></article>
          ))}
        </div>
      )}
      {page === "Code Explained" && (
        <>
          <div className="card code-intro"><Code2 className="teal" /><div><h2>Read the code that is actually running</h2>
            <p>These modules come from an allowlist read by the API process. Keys, environment files and fixtures are never exposed. Rego files appear under their domain names.</p></div></div>
          <div className="tabs" role="tablist">
            {sourceModules.map((name) => (
              <button key={name} role="tab" aria-selected={module === name} className={module === name ? "selected" : ""} onClick={() => setModule(name)}>
                {["tenancy", "roles", "documents", "context", "decision"].includes(name) ? `${name}.rego` : `${name}.py`}
              </button>
            ))}
          </div>
          <div className="code-caption">{moduleCaptions[module]}</div>
          <pre className="source-code"><code>{source || "Connect to the API to load source."}</code></pre>
        </>
      )}
    </section>
  );
}
