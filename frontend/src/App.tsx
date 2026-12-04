import { useCallback, useEffect, useState } from "react";
import type { FormEvent } from "react";
import {
  Activity, ArrowDown, BookOpen, Braces, ChevronRight, CircleHelp, Code2, ExternalLink, Info,
  Layers, LogOut, Play, Send, ShieldCheck, X,
} from "lucide-react";
import type { LucideIcon } from "lucide-react";
import Knowledge from "./Knowledge";
import PolicyPath from "./PolicyPath";
import Quiz from "./Quiz";
import BookLink from "./BookLink";
import { QrCode } from "lucide-react";
import { effectLabel, explainRule, formatLatency, presets, shortId } from "./format";
import type { Preset } from "./format";
import type {
  ApiOperation, AuthorizeRequest, Decision, DecisionRecord, PolicySummary, ScenarioRun, SessionInfo, Simulation, TaxonomyEntry,
} from "./types";

const knowledgePages = ["About this Project", "From the Book", "Code Explained", "Tools & Frameworks", "Term Glossary", "API Explorer"];
const workspacePages = ["Decision Console", "Decision Log"];

const blankRequest: AuthorizeRequest = {
  action: "document.read",
  resource: { type: "document", id: "DOC-1001", tenant_id: "learning-lab", classification: "internal", legal_hold: false },
  context: { purpose_code: "support", purpose: "Support agent reviews a ticket" },
  simulate: "none",
};

function Badge({ effect }: { effect: string }) {
  return <span className={`status status-${effect === "allow" ? "allow" : "deny"}`}><span />{effectLabel(effect)}</span>;
}

export default function App() {
  const [page, setPage] = useState("Decision Console");
  const [key, setKey] = useState("");
  const [keyDraft, setKeyDraft] = useState("");
  const [session, setSession] = useState<SessionInfo | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [policy, setPolicy] = useState<PolicySummary | null>(null);
  const [decision, setDecision] = useState<Decision | null>(null);
  const [unknownOutcome, setUnknownOutcome] = useState(false);
  const [runCount, setRunCount] = useState(0);
  const [records, setRecords] = useState<DecisionRecord[]>([]);
  const [request, setRequest] = useState<AuthorizeRequest>(blankRequest);
  const [replay, setReplay] = useState<ScenarioRun | null>(null);
  const [taxonomy, setTaxonomy] = useState<TaxonomyEntry[]>([]);
  const [module, setModule] = useState("authorize");
  const [source, setSource] = useState("");
  const [operations, setOperations] = useState<ApiOperation[]>([]);
  const [swagger, setSwagger] = useState(false);

  const api = useCallback(async <T,>(path: string, init?: RequestInit): Promise<T> => {
    const response = await fetch(path, {
      ...init,
      headers: { "Content-Type": "application/json", "X-API-Key": key, ...init?.headers },
    });
    const data = await response.json();
    if (!response.ok) throw new Error(`${data.error?.code || response.status}: ${data.error?.message || "Request failed"}`);
    return data;
  }, [key]);

  useEffect(() => {
    if (!session) return;
    let disposed = false;
    void Promise.all([api<PolicySummary>("/api/v1/policy"), api<DecisionRecord[]>("/api/v1/decisions?limit=20"),
      api<TaxonomyEntry[]>("/api/v1/taxonomy")]).then(([summary, history, errors]) => {
      if (disposed) return;
      setPolicy(summary); setRecords(history); setTaxonomy(errors);
    }).catch((failure: unknown) => { if (!disposed) setError(failure instanceof Error ? failure.message : "Loading failed"); });
    return () => { disposed = true; };
  }, [api, session, runCount]);

  useEffect(() => {
    if (page !== "Code Explained" || !session) return;
    let disposed = false;
    setSource("");
    api<{ source: string }>(`/api/v1/code/${module}`).then((result) => { if (!disposed) setSource(result.source); })
      .catch((failure: unknown) => { if (!disposed) setError(failure instanceof Error ? failure.message : "Source loading failed"); });
    return () => { disposed = true; };
  }, [api, module, page, session]);

  useEffect(() => {
    if (page !== "API Explorer") return;
    let disposed = false;
    fetch("/openapi.json").then((response) => response.json()).then((schema: { paths: Record<string, Record<string, { summary?: string }>> }) => {
      if (!disposed) setOperations(Object.entries(schema.paths).flatMap(([path, methods]) =>
        Object.entries(methods).filter(([method]) => ["get", "post"].includes(method))
          .map(([method, operation]) => ({ path, method, summary: operation.summary || path }))));
    }).catch((failure: unknown) => { if (!disposed) setError(failure instanceof Error ? failure.message : "OpenAPI loading failed"); });
    return () => { disposed = true; };
  }, [page]);

  const connect = async (event: FormEvent) => {
    event.preventDefault(); setBusy(true); setError("");
    try {
      const response = await fetch("/api/v1/session", { headers: { "X-API-Key": keyDraft } });
      const result = await response.json();
      if (!response.ok) throw new Error(result.error?.message || "Connection failed");
      setKey(keyDraft); setKeyDraft(""); setSession(result);
    } catch (failure) { setError(failure instanceof Error ? failure.message : "Connection failed"); }
    finally { setBusy(false); }
  };

  const evaluate = async (values: AuthorizeRequest) => {
    if (!session) return;
    setBusy(true); setError(""); setUnknownOutcome(false);
    setDecision(null);
    try {
      const result = await api<Decision>("/api/v1/authorize", {
        method: "POST",
        headers: { "Idempotency-Key": crypto.randomUUID() },
        body: JSON.stringify(values),
      });
      setDecision(result);
      setRunCount((count) => count + 1);
    } catch (failure) {
      const message = failure instanceof Error ? failure.message : "Evaluation failed";
      if (message.startsWith("UNKNOWN_OUTCOME")) setUnknownOutcome(true);
      setError(message);
      setRunCount((count) => count + 1);
    } finally { setBusy(false); }
  };

  const runPreset = (preset: Preset) => {
    setRequest(preset.request);
    setPage("Decision Console");
    void evaluate(preset.request);
  };

  const runReplay = async () => {
    setBusy(true); setError("");
    try { setReplay(await api<ScenarioRun>("/api/v1/scenarios/run", { method: "POST" })); }
    catch (failure) { setError(failure instanceof Error ? failure.message : "Replay failed"); }
    finally { setBusy(false); }
  };

  const nav = (label: string, Icon: LucideIcon, sub = false) => (
    <button key={label} className={`nav-item ${page === label ? "active" : ""} ${sub ? "sub" : ""}`}
      aria-current={page === label ? "page" : undefined} onClick={() => setPage(label)}>
      <Icon size={17} /><span>{label}</span>{page === label && <span className="nav-indicator" />}
    </button>
  );

  const refused = records.filter((item) => item.effect === "deny").length;
  const isOperator = session?.roles.includes("policy_admin") ?? false;

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="brand"><div className="brand-icon"><Layers size={23} /></div><div>AGENT<span>ENGINEERING LABS</span></div></div>
        <div className="project-switch"><span className="project-icon">33</span><div>OPA Authorization<small>Volume 05 / Project 33</small></div><ChevronRight size={15} /></div>
        <nav aria-label="Main navigation">
          <span className="nav-label">WORKSPACE</span>
          {workspacePages.map((label, index) => nav(label, [ShieldCheck, QrCode, Activity][index]))}
          <span className="nav-label knowledge-label"><BookOpen size={13} /> KNOWLEDGE BASE</span>
          {knowledgePages.map((label, index) => nav(label, [Info, QrCode, Code2, Layers, BookOpen, Braces][index], true))}
        </nav>
        <div className="sidebar-bottom">
          {nav("Check My Understanding", CircleHelp)}
          <div className="environment"><span className={`connection-dot ${session ? "online" : ""}`} />
            <div>{session ? `Connected as ${session.roles.join(", ")}` : "Workspace disconnected"}<small>{session ? session.tenant_id : "Connect with your API key"}</small></div>
            {session && <button className="icon-button" aria-label="Disconnect" onClick={() => {
              setKey(""); setSession(null); setPolicy(null); setDecision(null); setRecords([]); setReplay(null); setSource("");
            }}><LogOut size={15} /></button>}</div>
        </div>
      </aside>
      <div className="main-shell">
        <header className="topbar"><div>Projects <ChevronRight size={13} /> <span>P33</span><ChevronRight size={13} /><strong>{page}</strong></div>
          <span className="top-label"><ShieldCheck size={14} /> Deny by default</span></header>
        <main>
          {error && <div className="error-banner" role="alert">{error}<button aria-label="Dismiss error" onClick={() => setError("")}><X size={16} /></button></div>}
          {!session && <form className="connection-card card" onSubmit={(event) => { void connect(event); }}>
            <div><strong>Connect to the decision service</strong><p>Use P33_API_KEY from your local .env (policy admin, MFA), P33_VIEWER_KEY (viewer) or P33_PARTNER_KEY (partner tenant). The key stays in memory and is cleared on refresh.</p></div>
            <label className="sr-only" htmlFor="api-key">API key</label>
            <input id="api-key" type="password" autoComplete="off" placeholder="Enter your API key" value={keyDraft} onChange={(event) => setKeyDraft(event.target.value)} required />
            <button className="primary" disabled={busy}>{busy ? "Connecting..." : "Connect"}</button>
          </form>}

          {page === "Decision Console" && <section className="fade-in">
            <div className="page-title"><div><span className="eyebrow">PROJECT 33 / AUTHORIZATION</span><h1>Ask the policy engine</h1>
              <p>Each request is bound to your key, evaluated by OPA, and recorded. Pick a preset to see an allow, a denial or a fault, then read the matched rule.</p></div>
              <span className="chapter-tag"><BookOpen size={14} /> Chapter 25</span></div>
            <div className="stat-grid">
              {[["POLICY VERSION", policy?.policy_version ?? "-", `${policy?.domains.length ?? 0} Rego domains`, ShieldCheck],
                ["ROLES YOU HOLD", String(session?.roles.length ?? 0).padStart(2, "0"), session ? session.roles.join(", ") : "-", Layers],
                ["DENIED IN YOUR LOG", String(refused).padStart(2, "0"), "Recent decisions", Send],
                ["DECISION CACHE", policy ? `${policy.cache.hits} hit / ${policy.cache.misses} miss` : "-", `TTL ${policy?.cache.ttl_seconds ?? "-"} s`, Activity]].map(([label, value, caption, Icon]) => {
                const MetricIcon = Icon as LucideIcon;
                return <article className="stat-card" key={String(label)}><span>{String(label)}<MetricIcon size={16} /></span><strong>{String(value)}</strong><small>{String(caption)}</small></article>;
              })}
            </div>
            <div className="preset-row" aria-label="Demo presets">
              {presets.map((preset) => (
                <button key={preset.id} className={`preset ${preset.expects === "allow" ? "allow" : "deny"}`} disabled={!session || busy} onClick={() => runPreset(preset)}>
                  <span className="preset-dot" />{preset.label}
                </button>
              ))}
            </div>
            <div className="decision-grid">
              <article className="card configuration">
                <div className="card-heading"><div><span className="eyebrow">01 / REQUEST</span><h2>Authorization request</h2></div><Send size={20} className="teal" /></div>
                <label className="purpose-label">Action
                  <select aria-label="Action" value={request.action} onChange={(event) => setRequest({ ...request, action: event.target.value as AuthorizeRequest["action"],
                    resource: { ...request.resource, type: event.target.value === "policy.publish" ? "policy" : "document" } })}>
                    <option value="document.read">document.read</option><option value="document.write">document.write</option>
                    <option value="document.export">document.export</option><option value="policy.publish">policy.publish</option>
                  </select></label>
                <div className="form-grid">
                  <label>Resource id<input aria-label="Resource id" value={request.resource.id}
                    onChange={(event) => setRequest({ ...request, resource: { ...request.resource, id: event.target.value } })} /></label>
                  <label>Resource tenant<select aria-label="Resource tenant" value={request.resource.tenant_id}
                    onChange={(event) => setRequest({ ...request, resource: { ...request.resource, tenant_id: event.target.value } })}>
                    <option value="learning-lab">learning-lab</option><option value="partner-tenant">partner-tenant</option></select></label>
                  <label>Classification<select aria-label="Classification" value={request.resource.classification}
                    onChange={(event) => setRequest({ ...request, resource: { ...request.resource, classification: event.target.value as AuthorizeRequest["resource"]["classification"] } })}>
                    <option value="internal">internal</option><option value="confidential">confidential</option><option value="restricted">restricted</option></select></label>
                  <label className="checkbox-label"><input type="checkbox" aria-label="Legal hold" checked={request.resource.legal_hold}
                    onChange={(event) => setRequest({ ...request, resource: { ...request.resource, legal_hold: event.target.checked } })} /> Legal hold</label>
                </div>
                <div className="form-grid">
                  <label>Purpose code<select aria-label="Purpose code" value={request.context.purpose_code}
                    onChange={(event) => setRequest({ ...request, context: { ...request.context, purpose_code: event.target.value as AuthorizeRequest["context"]["purpose_code"] } })}>
                    <option value="support">support</option><option value="audit">audit</option><option value="legal">legal</option><option value="analytics">analytics</option></select></label>
                  <label>Simulate (operator)<select aria-label="Simulate" value={request.simulate}
                    onChange={(event) => setRequest({ ...request, simulate: event.target.value as Simulation })}>
                    <option value="none">none</option><option value="opa_transient_once">OPA blip, retried</option>
                    <option value="opa_timeout">OPA timeout, fail closed</option><option value="log_timeout">log ack lost</option></select></label>
                </div>
                <label className="purpose-label">Purpose (free text, digested in the log)
                  <input aria-label="Purpose" minLength={5} maxLength={200} value={request.context.purpose}
                    onChange={(event) => setRequest({ ...request, context: { ...request.context, purpose: event.target.value } })} /></label>
                <div className="boundary-note"><ShieldCheck size={15} /><p>Only the purpose code reaches OPA. The free text is hashed for the log and is never shown back in clear.</p></div>
                <button className="primary send-button" disabled={!session || busy} onClick={() => void evaluate(request)}>
                  <Play size={13} /> {busy ? "Evaluating..." : "Evaluate policy"}
                </button>
              </article>
              <div className="stack">
                <PolicyPath decision={decision} unknown={unknownOutcome} running={busy} runKey={`${decision?.decision_id ?? "none"}-${runCount}-${busy}`} />
                <DecisionPanel decision={decision} unknown={unknownOutcome} />
              </div>
            </div>
          </section>}

          {page === "Decision Log" && <section className="fade-in">
            <div className="section-heading"><span className="eyebrow">OBSERVE / AUDIT / VERIFY</span><h1>Decision Log</h1>
              <p>Tenant-scoped evidence. Operators see every caller in the tenant; other roles see their own decisions. Purpose text never appears; only its digest and length.</p></div>
            {isOperator && <div className="card replay-card">
              <div><h2>Replay the versioned scenarios</h2>
                <p>Runs the 17 fixture scenarios against OPA. Each one names its expected effect and rule. Nothing is recorded in this log.</p></div>
              <button className="primary" disabled={busy} onClick={() => void runReplay()}>Run replay</button>
              {replay && <p className="verdict-line verdict-allow" role="status">{replay.passed} of {replay.total} scenarios passed{replay.failed ? `, ${replay.failed} failed` : ""}.</p>}
            </div>}
            <div className="card history-table">
              {records.length === 0 ? <div className="empty"><Activity /><h3>No decisions yet</h3><p>Evaluate a preset in the Decision Console.</p></div> :
                <table className="log-table"><thead><tr><th>When</th><th>Effect</th><th>Rule</th><th>Caller</th><th>Resource</th><th>Input digest</th><th>Purpose</th></tr></thead><tbody>
                  {records.map((record) => <tr key={record.id}>
                    <td>{new Date(record.created_at).toLocaleTimeString()}<small>{shortId(record.request_id, 12)}</small></td>
                    <td><Badge effect={record.effect} /></td>
                    <td><code>{record.matched_rule}</code><small>{record.policy_version}</small></td>
                    <td>{record.caller_id}<small>{record.action}</small></td>
                    <td>{record.resource_id}<small>{record.resource_tenant_id}</small></td>
                    <td><code>{shortId(record.input_sha256, 12)}</code><small>{record.input_keys.join(", ")}</small></td>
                    <td>{record.purpose_length} chars<small>{shortId(record.purpose_sha256, 10)}</small></td>
                  </tr>)}</tbody></table>}
            </div>
          </section>}

          {page === "API Explorer" && <section className="fade-in">
            <div className="page-title"><div><span className="eyebrow">VERSIONED CONTRACTS / OPENAPI 3.1</span><h1>API Explorer</h1><p>Every endpoint below is loaded from the running service's OpenAPI schema.</p></div>
              <a className="secondary" href="/docs" target="_blank" rel="noreferrer">Open Swagger <ExternalLink size={14} /></a></div>
            <div className="notice">Send X-API-Key on /api routes. POST /api/v1/authorize accepts an Idempotency-Key. Swagger authorization is separate and is not persisted.</div>
            <div className="api-list">{operations.map((operation) => <article className="card api-row" key={`${operation.method}${operation.path}`}>
              <span className={`http-method ${operation.method}`}>{operation.method.toUpperCase()}</span><div><code>{operation.path}</code><p>{operation.summary}</p></div><Braces size={18} className="muted" />
            </article>)}</div>
            <button className="primary" onClick={() => setSwagger(!swagger)}>{swagger ? "Hide" : "Show"} interactive Swagger <ArrowDown size={15} /></button>
            {swagger && <iframe className="swagger-frame" title="Interactive Swagger API documentation" src="/docs" />}
            <div className="knowledge-grid api-examples">
              <article className="card"><h2>Error taxonomy</h2>
                <table className="taxonomy"><thead><tr><th>Code</th><th>Retry</th><th>Meaning</th></tr></thead><tbody>{taxonomy.map((entry) =>
                  <tr key={entry.code}><td><code>{entry.code}</code></td><td>{entry.retryable ? "yes" : "no"}</td><td>{entry.meaning}</td></tr>)}</tbody></table></article>
              <article className="card"><h2>Evaluate a request</h2><pre>{JSON.stringify({
                action: "document.read", resource: { type: "document", id: "DOC-1001", tenant_id: session?.tenant_id || "learning-lab", classification: "internal" },
                context: { purpose_code: "support", purpose: "Support agent reviews a ticket" }, simulate: "none",
              }, null, 2)}</pre></article>
            </div>
          </section>}

          {knowledgePages.filter((label) => label !== "API Explorer" && label !== "From the Book").includes(page) &&
            <Knowledge page={page} module={module} setModule={setModule} source={source} demo={decision} />}
          {page === "From the Book" && <BookLink />}
        {page === "Check My Understanding" && <Quiz />}
          <footer><span>P33 / OPA Authorization Service</span><span>Learning project. Fixture mode by default. No production certification.</span></footer>
        </main>
      </div>
    </div>
  );
}

function DecisionPanel({ decision, unknown }: { decision: Decision | null; unknown: boolean }) {
  if (unknown) return <article className="card evidence-panel"><h2>Outcome unknown</h2>
    <p className="outcome-sentence">The decision may or may not have been recorded. No decision is returned. Retry the same request with the same Idempotency-Key to reconcile.</p></article>;
  if (!decision) return <article className="card evidence-panel"><div className="empty"><ShieldCheck size={40} strokeWidth={1.2} /><h3>No decision yet.</h3>
    <p>Evaluate a request to see the verdict, the rule that produced it and the input document OPA received.</p></div></article>;
  return (
    <article className="card evidence-panel">
      <div className="card-heading"><div><span className="eyebrow">DECISION</span><h2>{decision.matched_rule}</h2></div><Badge effect={decision.effect} /></div>
      <div className={`decision-verdict ${decision.effect}`}>{effectLabel(decision.effect)}</div>
      <p className="outcome-sentence">{explainRule(decision.matched_rule)}</p>
      <div className="mini-metrics">
        <div><strong>{formatLatency(decision.latency_ms)}</strong><span>end to end</span></div>
        <div><strong>{decision.cache_hit ? "hit" : "miss"}</strong><span>decision cache</span></div>
        <div><strong>{decision.policy_version}</strong><span>policy version</span></div>
      </div>
      <h3 className="panel-subheading">Matched rule and grants</h3>
      <p><span className="rule-chip">{decision.matched_rule}</span></p>
      {decision.grants.length > 0 && <p className="muted small">Grants: {decision.grants.map((grant) => <span className="rule-chip" key={grant}>{grant}</span>)}</p>}
      {decision.deny_reasons.length > 0 && <>
        <h3 className="panel-subheading">Denials, in precedence order</h3>
        <ol className="evidence-list">{decision.deny_reasons.map((reason) => <li key={reason}><span className="step-check stage-deny"><X size={12} /></span>
          <div><strong>{reason}</strong><small>{explainRule(reason)}</small></div></li>)}</ol>
      </>}
      <h3 className="panel-subheading">Input document sent to OPA</h3>
      <pre className="output-block input-doc" aria-label="Input document">{JSON.stringify(decision.input, null, 2)}</pre>
      <div className="receipt-footer"><span>Decision {shortId(decision.decision_id, 8)}</span><span>Request {shortId(decision.request_id, 12)}</span></div>
    </article>
  );
}
