import { useEffect, useMemo, useState } from "react";
import {
  fetchActivityLog,
  type ActivityLogEvent,
  type ActivityLogPack,
} from "../api/client";

function display(v: unknown): string {
  if (v === null || v === undefined || v === "") return "NOT RECORDED";
  if (typeof v === "object") return JSON.stringify(v, null, 2);
  return String(v);
}

function outcomeTone(outcome: string): string {
  const o = outcome.toUpperCase();
  if (o === "SUCCESS") return "ok";
  if (o === "FAILURE" || o === "REJECTED") return "bad";
  if (o === "PARTIAL") return "warn";
  return "";
}

function classTone(c: string): string {
  switch (c) {
    case "MODEL":
      return "tone-model";
    case "SCANNER":
      return "tone-scanner";
    case "FALLBACK":
      return "tone-fallback";
    case "AUTHORIZATION":
      return "tone-auth";
    case "EVIDENCE":
      return "tone-evidence";
    default:
      return "tone-orch";
  }
}

export function ActivityLogPage() {
  const [pack, setPack] = useState<ActivityLogPack | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [sessionId, setSessionId] = useState("ALL");
  const [category, setCategory] = useState("ALL");
  const [component, setComponent] = useState("ALL");
  const [tool, setTool] = useState("ALL");
  const [kind, setKind] = useState<"ALL" | "model" | "deterministic">("ALL");
  const [outcome, setOutcome] = useState("ALL");
  const [dateFrom, setDateFrom] = useState("");
  const [dateTo, setDateTo] = useState("");
  const [query, setQuery] = useState("");
  const [selectedId, setSelectedId] = useState<string | null>(null);

  const load = async () => {
    setLoading(true);
    setError(null);
    try {
      const data = await fetchActivityLog();
      setPack(data);
      if (data.default_session_id) setSessionId(data.default_session_id);
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void load();
  }, []);

  const events = pack?.events || [];

  const filterOptions = useMemo(() => {
    const comps = new Set<string>();
    const tools = new Set<string>();
    const outcomes = new Set<string>();
    for (const e of events) {
      comps.add(e.component);
      if (e.tool_name) tools.add(e.tool_name);
      outcomes.add(e.outcome);
    }
    return {
      components: ["ALL", ...[...comps].sort()],
      tools: ["ALL", ...[...tools].sort()],
      outcomes: ["ALL", ...[...outcomes].sort()],
      categories: ["ALL", ...(pack?.category_vocabulary || [])],
      sessions: [
        "ALL",
        ...((pack?.sessions || []).map((s) => String(s.session_id || "")) as string[]),
      ],
    };
  }, [events, pack]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return events.filter((e) => {
      if (sessionId !== "ALL" && e.session_id !== sessionId) return false;
      if (category !== "ALL" && e.category !== category) return false;
      if (component !== "ALL" && e.component !== component) return false;
      if (tool !== "ALL" && e.tool_name !== tool) return false;
      if (kind !== "ALL" && e.selection_kind !== kind) return false;
      if (outcome !== "ALL" && e.outcome !== outcome) return false;
      if (dateFrom && e.timestamp_utc && e.timestamp_utc < dateFrom) return false;
      if (dateTo && e.timestamp_utc && e.timestamp_utc > dateTo) return false;
      if (dateFrom && !e.timestamp_utc) {
        /* keep undated events when filtering by date — they are seq-ordered */
      }
      if (!q) return true;
      const hay = [
        e.event_id,
        e.summary,
        e.category,
        e.component,
        e.tool_name,
        e.details?.execution_id,
        e.details?.observation_id,
        e.parent_event_id,
      ]
        .join(" ")
        .toLowerCase();
      return hay.includes(q);
    });
  }, [events, sessionId, category, component, tool, kind, outcome, dateFrom, dateTo, query]);

  const selected: ActivityLogEvent | null = useMemo(() => {
    if (!filtered.length) return null;
    if (!selectedId) return filtered[0];
    return filtered.find((e) => e.event_id === selectedId) || filtered[0];
  }, [filtered, selectedId]);

  const related = useMemo(() => {
    if (!selected || !pack) return [];
    const id = selected.event_id;
    const parent = selected.parent_event_id;
    const exec = String(selected.details?.execution_id || "");
    const obs = String(selected.details?.observation_id || "");
    return events.filter((e) => {
      if (e.event_id === id) return false;
      if (parent && (e.event_id === parent || e.parent_event_id === id)) return true;
      if (exec && exec !== "NOT RECORDED" && String(e.details?.execution_id) === exec) return true;
      if (obs && obs !== "NOT RECORDED" && String(e.details?.observation_id) === obs) return true;
      return false;
    });
  }, [selected, events, pack]);

  const md = pack?.historical_model_decision || {};
  const toolsAttr = (Array.isArray(md.tools) ? md.tools : []) as Array<Record<string, unknown>>;

  const exportJson = () => {
    const payload = {
      generated_at: new Date().toISOString(),
      schema: "activity_log_export_v2",
      activity_schema_version: pack?.schema_version ?? "activity_log_v2",
      note: "Read-only export of AI Agent Activity Log V2. Does not trigger scan or inference.",
      provenance_note: pack?.provenance_note ?? null,
      default_session_id: pack?.default_session_id ?? null,
      historical_immutable: pack?.historical_immutable ?? true,
      missing_telemetry: pack?.missing_telemetry ?? [],
      telemetry_coverage: pack?.telemetry_coverage ?? null,
      historical_model_decision: pack?.historical_model_decision ?? null,
      filter: {
        session_id: sessionId,
        category,
        component,
        tool,
        selection_kind: kind,
        outcome,
        date_from: dateFrom || null,
        date_to: dateTo || null,
        query: query.trim() || null,
      },
      n_total: events.length,
      n_filtered: filtered.length,
      events: filtered,
    };
    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `websec-activity-log-${Date.now()}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="activity-page" data-testid="activity-log-page">
      <header className="panel activity-hero">
        <div className="panel-b">
          <div className="reports-hero-top">
            <div>
              <h1 className="reports-title">Activity Log</h1>
              <p className="meta-line">Sealed pilot + live session telemetry · read-only</p>
            </div>
            <div className="btn-row">
              <button type="button" className="btn ghost" onClick={() => void load()} disabled={loading}>
                Refresh
              </button>
              <button
                type="button"
                className="btn"
                onClick={exportJson}
                disabled={!pack || loading}
                data-testid="activity-export-json"
              >
                Export JSON
              </button>
              <span className="pill ok">READ-ONLY</span>
              <span className="pill">NO SCAN TRIGGER</span>
              <span className="pill">INFER OFF</span>
              <span className="pill">{pack?.schema_version || "activity_log_v2"}</span>
            </div>
          </div>
          {error ? <p className="meta-line warn-text">{error}</p> : null}
          {loading && !pack ? <p className="meta-line">Loading sealed activity records…</p> : null}
          <div className="activity-session-row">
            <label className="meta-line" htmlFor="activity-session">
              Session
            </label>
            <select
              id="activity-session"
              className="field select-inline"
              value={sessionId}
              onChange={(e) => setSessionId(e.target.value)}
              aria-label="Session ID"
            >
              {filterOptions.sessions.filter(Boolean).map((s) => (
                <option key={s} value={s}>
                  {s === "ALL" ? "All sessions" : s}
                </option>
              ))}
            </select>
            <span className="pill">{filtered.length} events</span>
            <span className="pill">seq ≠ wall-clock</span>
            <span className="meta-line">{pack?.provenance_note}</span>
          </div>
        </div>
      </header>

      {/* B. Model Decision Summary — historical pilot only */}
      <section className="panel reports-section" data-testid="model-decision-summary">
        <div className="panel-h">
          <span>MODEL DECISION SUMMARY</span>
          <span className="pill warn">{String(md.label || "HISTORICAL_PHASE8_PILOT")}</span>
        </div>
        <div className="panel-b">
          <p className="meta-line">{display(md.note)}</p>
          <div className="reports-kpi-row reports-kpi-row-5">
            <div className="reports-kpi accent-ai">
              <span>Model</span>
              <strong>{display(md.model)}</strong>
            </div>
            <div className="reports-kpi accent-ai">
              <span>Candidate</span>
              <strong>{display(md.candidate)}</strong>
            </div>
            <div className="reports-kpi accent-ai">
              <span>Tool selection</span>
              <strong className="warn">{display(md.tool_selection_outcome)}</strong>
            </div>
            <div className="reports-kpi accent-ai">
              <span>Schema-valid</span>
              <strong>{display(md.schema_valid_decisions)}</strong>
            </div>
            <div className="reports-kpi accent-ai">
              <span>Schema failures</span>
              <strong className="warn">{display(md.schema_failures)}</strong>
            </div>
          </div>
          <div className="reports-kpi-row reports-kpi-row-4">
            <div className="reports-kpi">
              <span>Model-confirmed vulns</span>
              <strong className="ok">{display(md.model_confirmed_vulnerabilities ?? 0)}</strong>
            </div>
            <div className="reports-kpi">
              <span>Live inference on Reports</span>
              <strong>{md.live_inference_on_reports === false ? "OFF" : display(md.live_inference_on_reports)}</strong>
            </div>
            <div className="reports-kpi">
              <span>Adapter SHA-256</span>
              <strong>
                <code className="activity-hash">{display(md.adapter_sha256)}</code>
              </strong>
            </div>
            <div className="reports-kpi">
              <span>Source</span>
              <strong>
                <code className="activity-hash">{display(md.source)}</code>
              </strong>
            </div>
          </div>
          <table className="data-table reports-table" aria-label="Tool attribution">
            <thead>
              <tr>
                <th>Tool</th>
                <th>Attribution</th>
                <th>LLM selected</th>
              </tr>
            </thead>
            <tbody>
              {toolsAttr.map((t) => (
                <tr key={String(t.tool)}>
                  <td>{display(t.tool)}</td>
                  <td>
                    <span className={`pill ${t.llm_selected ? "ok" : "warn"}`}>{display(t.attribution)}</span>
                  </td>
                  <td>{t.llm_selected ? "yes" : "no"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      {/* Filters */}
      <section className="panel">
        <div className="panel-b reports-filters">
          <input
            className="field"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Search event ID, execution ID, observation…"
            aria-label="Keyword search"
          />
          <select className="field select-inline" value={category} onChange={(e) => setCategory(e.target.value)} aria-label="Event category">
            {filterOptions.categories.map((c) => (
              <option key={c} value={c}>
                {c === "ALL" ? "All categories" : c}
              </option>
            ))}
          </select>
          <select className="field select-inline" value={component} onChange={(e) => setComponent(e.target.value)} aria-label="Component">
            {filterOptions.components.map((c) => (
              <option key={c} value={c}>
                {c === "ALL" ? "All components" : c}
              </option>
            ))}
          </select>
          <select className="field select-inline" value={tool} onChange={(e) => setTool(e.target.value)} aria-label="Tool name">
            {filterOptions.tools.map((t) => (
              <option key={t} value={t}>
                {t === "ALL" ? "All tools" : t}
              </option>
            ))}
          </select>
          <select
            className="field select-inline"
            value={kind}
            onChange={(e) => setKind(e.target.value as typeof kind)}
            aria-label="Model vs deterministic"
          >
            <option value="ALL">Model + deterministic</option>
            <option value="model">Model events</option>
            <option value="deterministic">Deterministic events</option>
          </select>
          <select className="field select-inline" value={outcome} onChange={(e) => setOutcome(e.target.value)} aria-label="Success/failure">
            {filterOptions.outcomes.map((o) => (
              <option key={o} value={o}>
                {o === "ALL" ? "All outcomes" : o}
              </option>
            ))}
          </select>
          <input
            className="field"
            type="datetime-local"
            value={dateFrom}
            onChange={(e) => setDateFrom(e.target.value)}
            aria-label="Date from"
            title="From (UTC compare on ISO timestamps)"
          />
          <input
            className="field"
            type="datetime-local"
            value={dateTo}
            onChange={(e) => setDateTo(e.target.value)}
            aria-label="Date to"
            title="To"
          />
        </div>
      </section>

      {/* C + D + E */}
      <div className="activity-body">
        <section className="panel activity-timeline" data-testid="activity-timeline">
          <div className="panel-h">
            <span>CHRONOLOGICAL ACTIVITY TIMELINE</span>
            <span className="pill">SEALED RECORDS</span>
          </div>
          <div className="panel-b activity-timeline-body">
            <ul className="activity-list">
              {filtered.map((e) => {
                const active = selected?.event_id === e.event_id;
                return (
                  <li key={e.event_id}>
                    <button
                      type="button"
                      className={`activity-item ${active ? "active" : ""} ${classTone(e.component_class)}`}
                      onClick={() => setSelectedId(e.event_id)}
                    >
                      <div className="activity-item-top">
                        <span className="pill">seq {e.seq}</span>
                        <span className={`pill ${outcomeTone(e.outcome)}`}>{e.category}</span>
                        <span className="pill">{e.component_class}</span>
                        {e.selection_kind ? (
                          <span className={`pill ${e.selection_kind === "model" ? "ok" : "warn"}`}>
                            {e.selection_kind}
                          </span>
                        ) : null}
                        {e.record_kind === "DERIVED_SUMMARY" ? <span className="pill">DERIVED</span> : null}
                        {e.record_kind === "NOT_RECORDED" ? <span className="pill warn">NOT RECORDED</span> : null}
                      </div>
                      <div className="activity-item-summary">{e.summary}</div>
                      <div className="meta-line">
                        <span data-testid="event-seq">#{e.seq}</span>
                        {" · "}
                        <span data-testid="event-time">{e.timestamp_utc || "time NOT RECORDED"}</span>
                        {" · "}
                        {e.event_id}
                        {e.tool_name ? ` · ${e.tool_name}` : ""}
                      </div>
                    </button>
                  </li>
                );
              })}
            </ul>
            {!filtered.length && !loading ? (
              <p className="meta-line">No events match the current filters. Missing events are not treated as success.</p>
            ) : null}
          </div>
        </section>

        <aside className="activity-side">
          <section className="panel activity-detail" data-testid="event-detail-drawer">
            <div className="panel-h">
              <span>EVENT DETAIL</span>
              <span className={`pill ${selected ? outcomeTone(selected.outcome) : ""}`}>
                {selected?.outcome || "—"}
              </span>
            </div>
            <div className="panel-b">
              {selected ? (
                <dl className="kv-list">
                  <div>
                    <dt>Event ID</dt>
                    <dd>
                      <code>{selected.event_id}</code>
                    </dd>
                  </div>
                  <div>
                    <dt>Sequence (order)</dt>
                    <dd data-testid="detail-seq">{selected.seq}</dd>
                  </div>
                  <div>
                    <dt>Timestamp (UTC)</dt>
                    <dd data-testid="detail-timestamp">{display(selected.timestamp_utc)}</dd>
                  </div>
                  <div>
                    <dt>Session ID</dt>
                    <dd>
                      <code>{display(selected.session_id)}</code>
                    </dd>
                  </div>
                  <div>
                    <dt>Event type</dt>
                    <dd>{selected.event_type || selected.category}</dd>
                  </div>
                  <div>
                    <dt>Source component</dt>
                    <dd>
                      {selected.source_component || selected.component} · {selected.component_class}
                    </dd>
                  </div>
                  <div>
                    <dt>Record kind</dt>
                    <dd data-testid="detail-record-kind">{display(selected.record_kind)}</dd>
                  </div>
                  <div>
                    <dt>Source record ID</dt>
                    <dd>
                      <code>{display(selected.source_record_id)}</code>
                    </dd>
                  </div>
                  <div>
                    <dt>Integrity hash</dt>
                    <dd>
                      <code className="activity-hash">{display(selected.integrity_hash)}</code>
                    </dd>
                  </div>
                  <div>
                    <dt>Parent event</dt>
                    <dd>
                      <code>{display(selected.parent_event_id)}</code>
                    </dd>
                  </div>
                  <div>
                    <dt>Cross-system links</dt>
                    <dd data-testid="detail-links">
                      <pre className="activity-pre">{display(selected.links || {})}</pre>
                    </dd>
                  </div>
                  <div>
                    <dt>Model identity</dt>
                    <dd>{display(selected.details.model_identity)}</dd>
                  </div>
                  <div>
                    <dt>Model adapter hash</dt>
                    <dd>
                      <code>{display(selected.details.model_adapter_hash)}</code>
                    </dd>
                  </div>
                  <div>
                    <dt>Prompt / case ref</dt>
                    <dd>{display(selected.details.prompt_case_ref)}</dd>
                  </div>
                  <div>
                    <dt>Raw model input</dt>
                    <dd>
                      <pre className="activity-pre untrusted">{display(selected.details.raw_model_input)}</pre>
                      <span className="meta-line">
                        SHA-256 {display(selected.details.raw_model_input_sha256)}
                      </span>
                    </dd>
                  </div>
                  <div>
                    <dt>Raw model output</dt>
                    <dd>
                      <pre className="activity-pre untrusted">{display(selected.details.raw_model_output)}</pre>
                      <span className="meta-line">
                        Untrusted · SHA-256 {display(selected.details.raw_model_output_sha256)}
                      </span>
                    </dd>
                  </div>
                  <div>
                    <dt>Parsed tool proposal</dt>
                    <dd>
                      <pre className="activity-pre">{display(selected.details.parsed_tool_proposal)}</pre>
                      <span className="meta-line">Parsed fields ≠ raw completion</span>
                    </dd>
                  </div>
                  <div>
                    <dt>Schema validation</dt>
                    <dd data-testid="detail-schema-validation">
                      {display(selected.details.schema_validation_result)}
                    </dd>
                  </div>
                  <div>
                    <dt>Inference timing</dt>
                    <dd>
                      start {display(selected.details.inference_started_at)} · end{" "}
                      {display(selected.details.inference_completed_at)} · duration_ms{" "}
                      {display(selected.details.inference_duration_ms)}
                    </dd>
                  </div>
                  <div>
                    <dt>Validation errors</dt>
                    <dd>
                      <pre className="activity-pre">{display(selected.details.validation_errors)}</pre>
                    </dd>
                  </div>
                  <div>
                    <dt>Authorization decision</dt>
                    <dd>
                      <pre className="activity-pre">{display(selected.details.authorization_decision)}</pre>
                    </dd>
                  </div>
                  <div>
                    <dt>Selected tool</dt>
                    <dd>{display(selected.details.selected_tool)}</dd>
                  </div>
                  <div>
                    <dt>Execution ID</dt>
                    <dd>
                      <code>{display(selected.details.execution_id)}</code>
                    </dd>
                  </div>
                  <div>
                    <dt>Observation / artifact</dt>
                    <dd>
                      <code>{display(selected.details.observation_id)}</code>
                      <br />
                      <code>{display(selected.details.artifact_sha256)}</code>
                    </dd>
                  </div>
                  <div>
                    <dt>Evidence graph ref</dt>
                    <dd>
                      <code>{display(selected.details.evidence_graph_ref)}</code>
                    </dd>
                  </div>
                  <div>
                    <dt>Source artifact</dt>
                    <dd>
                      <code>{display(selected.source_artifact)}</code>
                    </dd>
                  </div>
                  <div>
                    <dt>Artifact integrity ref</dt>
                    <dd>
                      <code>{display(selected.integrity_ref)}</code>
                    </dd>
                  </div>
                  <div>
                    <dt>Schema version</dt>
                    <dd>{display(selected.schema_version)}</dd>
                  </div>
                  <div>
                    <dt>Recorded argv (audit only)</dt>
                    <dd>
                      <pre className="activity-pre untrusted">{display(selected.details.argv_recorded)}</pre>
                      <span className="meta-line">Not executable from this page</span>
                    </dd>
                  </div>
                </dl>
              ) : (
                <p className="meta-line">Select an event to inspect details.</p>
              )}
            </div>
          </section>

          <section className="panel" data-testid="provenance-panel">
            <div className="panel-h">
              <span>PROVENANCE / RELATED</span>
            </div>
            <div className="panel-b">
              {related.length ? (
                <ul className="activity-related">
                  {related.slice(0, 12).map((e) => (
                    <li key={e.event_id}>
                      <button type="button" className="linkish" onClick={() => setSelectedId(e.event_id)}>
                        {e.category} · {e.event_id}
                      </button>
                    </li>
                  ))}
                </ul>
              ) : (
                <p className="meta-line">No related events linked by parent/execution/observation.</p>
              )}
            </div>
          </section>

          <section className="panel" data-testid="missing-telemetry">
            <div className="panel-h">
              <span>MISSING TELEMETRY</span>
              <span className="pill">NOT SUCCESS</span>
            </div>
            <div className="panel-b">
              <ul className="reports-limitations">
                {(pack?.missing_telemetry || []).map((line) => (
                  <li key={line}>{line}</li>
                ))}
              </ul>
            </div>
          </section>
        </aside>
      </div>
    </div>
  );
}
