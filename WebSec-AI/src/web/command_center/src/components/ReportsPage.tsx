import { useMemo, useState } from "react";
import { useCommandCenter } from "../state/CommandCenterContext";
import type { Finding } from "../types";

type Row = Finding & { _bucket: string; _bucketLabel: string };

const BUCKET_LABEL: Record<string, string> = {
  SCANNER_ALERT: "SCANNER_REPORTED",
  SCANNER_REPORTED: "SCANNER_REPORTED",
  CANDIDATE: "CANDIDATE",
  CORROBORATED: "CORROBORATED",
  HUMAN_REVIEW_REQUIRED: "HUMAN_REVIEW_REQUIRED",
  CONFIRMED: "CONFIRMED",
  REJECTED: "REJECTED",
  INCONCLUSIVE: "INCONCLUSIVE",
  EVIDENCE_UNAVAILABLE: "EVIDENCE_UNAVAILABLE",
};

const STATUS_FILTERS = [
  "ALL",
  "SCANNER_REPORTED",
  "CANDIDATE",
  "CORROBORATED",
  "HUMAN_REVIEW_REQUIRED",
  "CONFIRMED",
] as const;

const DISCLAIMER_FALLBACK =
  "Scanner alerts and model-generated outputs are not confirmed vulnerabilities. " +
  "The FROZEN model was used for upstream tool selection, not vulnerability confirmation. " +
  "CONFIRMED status requires human verification.";

function titleOf(f: Finding): string {
  return String(f.normalized_title || f.alert || f.title || f.template_id || f.finding_id || "Untitled");
}

function scannerOf(f: Finding): string {
  return String(f.scanner_source || f.scanner || "NOT AVAILABLE");
}

function endpointOf(f: Finding): string {
  return String(f.endpoint || f.asset || "NOT AVAILABLE");
}

function riskOf(f: Finding): string {
  return String(f.risk || f.severity || f.normalized_category || "NOT AVAILABLE");
}

function riskTone(risk: string): string {
  const r = risk.toLowerCase();
  if (r.includes("high") || r.includes("critical")) return "bad";
  if (r.includes("medium")) return "warn";
  if (r.includes("low") || r.includes("info")) return "ok";
  return "";
}

function idOf(f: Finding, i: number): string {
  return String(f.normalized_finding_id || f.finding_id || f.original_finding_id || `finding-${i}`);
}

function displayVal(v: unknown): string {
  if (v === null || v === undefined || v === "") return "NOT AVAILABLE";
  return String(v);
}

function metricVal(
  pilot: Record<string, unknown> | null | undefined,
  key: string,
  fallback?: unknown,
): string {
  const se = (pilot?.scanner_evidence || {}) as Record<string, unknown>;
  const v = se[key];
  if (v !== null && v !== undefined && v !== "") return String(v);
  if (fallback !== null && fallback !== undefined && fallback !== "") return String(fallback);
  return "NOT AVAILABLE";
}

export function ReportsPage() {
  const { findings, findingsMeta, assessment, status, refresh, connected } = useCommandCenter();
  const [query, setQuery] = useState("");
  const [bucket, setBucket] = useState<string>("ALL");
  const [scanner, setScanner] = useState<string>("ALL");
  const [provenance, setProvenance] = useState<string>("ALL");
  const [reviewStatus, setReviewStatus] = useState<string>("ALL");
  const [selectedId, setSelectedId] = useState<string | null>(null);

  const pilot = findingsMeta.phase8_pilot;
  const ai = (pilot?.ai_contribution || {}) as Record<string, unknown>;
  const execSum = (pilot?.scanner_execution_summary || {}) as Record<string, unknown>;
  const disclaimer = findingsMeta.disclaimer || pilot?.disclaimer || DISCLAIMER_FALLBACK;

  const rows: Row[] = useMemo(() => {
    const rank: Record<string, number> = {
      CONFIRMED: 100,
      CORROBORATED: 80,
      HUMAN_REVIEW_REQUIRED: 70,
      CANDIDATE: 50,
      SCANNER_REPORTED: 45,
      SCANNER_ALERT: 40,
      INCONCLUSIVE: 30,
      REJECTED: 20,
      EVIDENCE_UNAVAILABLE: 10,
    };
    /** Canonicalize cand_* / nf_*_*cand_* to one key so register does not double-count. */
    const canonicalId = (item: Finding): string => {
      const original = String(item.original_finding_id || item.finding_id || "").trim();
      if (original) return original;
      const nf = String(item.normalized_finding_id || "").trim();
      const m = nf.match(/cand_[a-f0-9]+/i);
      if (m) return m[0];
      return nf;
    };
    const byId = new Map<string, Row>();
    for (const [key, pack] of Object.entries(findings || {})) {
      if (key === "SCANNER_ALERT") continue; // prefer SCANNER_REPORTED alias
      for (const item of pack?.items || []) {
        const id = canonicalId(item);
        if (!id) continue;
        const labelKey = key === "SCANNER_ALERT" ? "SCANNER_REPORTED" : key;
        const next: Row = {
          ...item,
          _bucket: labelKey,
          _bucketLabel: BUCKET_LABEL[labelKey] || labelKey,
        };
        const prev = byId.get(id);
        if (!prev || (rank[labelKey] || 0) > (rank[prev._bucket] || 0)) {
          byId.set(id, next);
        }
      }
    }
    return [...byId.values()];
  }, [findings]);

  const scanners = useMemo(() => {
    const s = new Set<string>();
    for (const r of rows) s.add(scannerOf(r));
    return ["ALL", ...[...s].sort()];
  }, [rows]);

  const provenanceOptions = useMemo(() => {
    const s = new Set<string>();
    for (const r of rows) {
      if (r.provenance_class) s.add(String(r.provenance_class));
      if (r.duplicate_correlation_status) s.add(String(r.duplicate_correlation_status));
    }
    return ["ALL", ...[...s].sort()];
  }, [rows]);

  const reviewOptions = useMemo(() => {
    const s = new Set<string>();
    for (const r of rows) {
      if (r.human_review_status) s.add(String(r.human_review_status));
    }
    return ["ALL", ...[...s].sort()];
  }, [rows]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return rows.filter((r) => {
      if (bucket !== "ALL") {
        const want =
          bucket === "SCANNER_REPORTED"
            ? r._bucket === "SCANNER_REPORTED" || r._bucket === "SCANNER_ALERT"
            : r._bucket === bucket;
        if (!want) return false;
      }
      if (scanner !== "ALL" && scannerOf(r) !== scanner) return false;
      if (
        provenance !== "ALL" &&
        r.provenance_class !== provenance &&
        r.duplicate_correlation_status !== provenance
      ) {
        return false;
      }
      if (reviewStatus !== "ALL" && r.human_review_status !== reviewStatus) return false;
      if (!q) return true;
      const hay = [
        titleOf(r),
        scannerOf(r),
        endpointOf(r),
        riskOf(r),
        r._bucketLabel,
        r.scanner_execution_id,
        r.original_observation_ref,
        r.evidence_graph_ref,
        r.duplicate_correlation_status,
        r.human_review_status,
      ]
        .join(" ")
        .toLowerCase();
      return hay.includes(q);
    });
  }, [rows, bucket, scanner, provenance, reviewStatus, query]);

  const selected = useMemo(() => {
    if (!filtered.length) return null;
    if (!selectedId) return filtered[0];
    return filtered.find((r, i) => idOf(r, i) === selectedId) || filtered[0];
  }, [filtered, selectedId]);

  const evidenceMetrics = {
    alerts: metricVal(pilot as Record<string, unknown> | null, "scanner_reported_alerts", findings.SCANNER_REPORTED?.n ?? findings.SCANNER_ALERT?.n),
    review: metricVal(pilot as Record<string, unknown> | null, "human_review_required", findings.HUMAN_REVIEW_REQUIRED?.n),
    corroborated: metricVal(
      pilot as Record<string, unknown> | null,
      "independently_corroborated",
      findings.CORROBORATED?.n ?? findingsMeta.matrix_summary?.n_independent_corroboration,
    ),
    confirmed: metricVal(pilot as Record<string, unknown> | null, "confirmed_vulnerabilities", findings.CONFIRMED?.n ?? 0),
  };

  const toolRows = (Array.isArray(ai.tools) ? ai.tools : []) as Array<Record<string, unknown>>;

  const exportJson = () => {
    const payload = {
      generated_at: new Date().toISOString(),
      target: assessment?.target_recorded || "http://127.0.0.1:3000/",
      assessment_id: assessment?.assessment_id,
      disclaimer,
      confirmed_rule: findingsMeta.confirmed_rule,
      phase8_pilot: pilot,
      note: "Export separates AI tool-selection contribution from scanner evidence. CONFIRMED is human-only.",
      filter: { bucket, scanner, provenance, reviewStatus, query },
      n: filtered.length,
      findings: filtered,
    };
    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `websec-phase8-reports-${Date.now()}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="reports-page">
      <header className="reports-hero panel">
        <div className="panel-b">
          <div className="reports-hero-top">
            <div>
              <p className="reports-kicker">Phase 8 research reports</p>
              <h1 className="reports-title">AI contribution vs scanner evidence</h1>
              <p className="meta-line">
                Target <code>{assessment?.target_recorded || "http://127.0.0.1:3000/"}</code>
                {" · "}
                Assessment <code>{assessment?.assessment_id || "—"}</code>
                {" · "}
                FROZEN model = upstream tool selection only (P2)
              </p>
            </div>
            <div className="btn-row">
              <button type="button" className="btn ghost" onClick={() => void refresh()}>
                Refresh
              </button>
              <button type="button" className="btn" onClick={exportJson}>
                Export JSON
              </button>
            </div>
          </div>
          <div className="reports-banner warn-banner" data-testid="research-disclaimer">
            {disclaimer}
          </div>
          {!connected ? (
            <p className="meta-line warn-text">Backend disconnected — showing last loaded data.</p>
          ) : null}
        </div>
      </header>

      {/* 1. AI Agent Contribution */}
      <section className="panel reports-section" data-testid="ai-contribution">
        <div className="panel-h">
          <span>1 · AI AGENT CONTRIBUTION</span>
          <span className="pill">PHASE 8 PILOT · NOT VULN VALIDATOR</span>
        </div>
        <div className="panel-b">
          <p className="meta-line">
            {displayVal(ai.role) !== "NOT AVAILABLE"
              ? String(ai.role)
              : "Upstream model-driven tool selection using candidate P2. The FROZEN model is not the author or validator of vulnerability findings."}
          </p>
          <div className="reports-kpi-row reports-kpi-row-5">
            <div className="reports-kpi accent-ai">
              <span>Tool selection</span>
              <strong className="warn">{displayVal(ai.tool_selection_result || "PARTIAL")}</strong>
            </div>
            <div className="reports-kpi accent-ai">
              <span>Schema-valid decisions</span>
              <strong>{displayVal(ai.schema_valid_decisions)}</strong>
            </div>
            <div className="reports-kpi accent-ai">
              <span>Schema failures</span>
              <strong className="warn">{displayVal(ai.schema_failures)}</strong>
            </div>
            <div className="reports-kpi accent-ai">
              <span>Model-confirmed vulns</span>
              <strong className="ok">{displayVal(ai.model_confirmed_vulnerabilities ?? 0)}</strong>
            </div>
            <div className="reports-kpi accent-ai">
              <span>Live inference on Reports</span>
              <strong>{ai.live_inference_on_reports === false ? "OFF" : displayVal(ai.live_inference_on_reports)}</strong>
            </div>
          </div>
          <table className="data-table reports-table" aria-label="Model tool selection attribution">
            <thead>
              <tr>
                <th>Tool</th>
                <th>Attribution</th>
                <th>LLM selected</th>
                <th>Selection source</th>
              </tr>
            </thead>
            <tbody>
              {toolRows.length ? (
                toolRows.map((t) => (
                  <tr key={String(t.tool_id)}>
                    <td>{displayVal(t.label || t.tool_id)}</td>
                    <td>
                      <span className={`pill ${t.llm_selected ? "ok" : "warn"}`}>
                        {displayVal(t.attribution)}
                      </span>
                    </td>
                    <td>{t.llm_selected ? "yes" : "no"}</td>
                    <td>
                      <code>{displayVal(t.selection_source)}</code>
                    </td>
                  </tr>
                ))
              ) : (
                <tr>
                  <td colSpan={4}>NOT AVAILABLE</td>
                </tr>
              )}
            </tbody>
          </table>
          <p className="meta-line">
            Source: <code>{displayVal(ai.source)}</code>
            {" · "}
            Do not convert partial tool-selection success into full autonomy.
          </p>
        </div>
      </section>

      {/* 2. Scanner Execution Summary */}
      <section className="panel reports-section" data-testid="scanner-execution">
        <div className="panel-h">
          <span>2 · SCANNER EXECUTION SUMMARY</span>
          <span className="pill">REAL TOOLS · NOT MODEL OUTPUT</span>
        </div>
        <div className="panel-b">
          <div className="reports-kpi-row reports-kpi-row-4">
            <div className="reports-kpi accent-scan">
              <span>Real executions</span>
              <strong>{displayVal(execSum.n_real_executions)}</strong>
            </div>
            <div className="reports-kpi accent-scan">
              <span>Tools executed</span>
              <strong>
                {Array.isArray(execSum.tools_executed)
                  ? (execSum.tools_executed as string[]).join(", ") || "NOT AVAILABLE"
                  : "NOT AVAILABLE"}
              </strong>
            </div>
            <div className="reports-kpi accent-scan">
              <span>LLM-selected executions</span>
              <strong>
                {Array.isArray(execSum.llm_selected_executions)
                  ? (execSum.llm_selected_executions as string[]).join(", ") || "—"
                  : "NOT AVAILABLE"}
              </strong>
            </div>
            <div className="reports-kpi accent-scan">
              <span>All non-mock</span>
              <strong>{execSum.all_non_mock == null ? "NOT AVAILABLE" : String(execSum.all_non_mock)}</strong>
            </div>
          </div>
          <p className="meta-line">
            Deterministic fallbacks:{" "}
            {Array.isArray(execSum.deterministic_executions) &&
            (execSum.deterministic_executions as unknown[]).length
              ? (execSum.deterministic_executions as Array<Record<string, unknown>>)
                  .map((d) => `${d.tool} (${d.source})`)
                  .join(" · ")
              : "NOT AVAILABLE"}
          </p>
        </div>
      </section>

      {/* 3. Evidence Register */}
      <section className="panel reports-section" data-testid="evidence-register">
        <div className="panel-h">
          <span>3 · SCANNER EVIDENCE REGISTER</span>
          <span className="pill">TASK 8.6 METRICS</span>
        </div>
        <div className="panel-b">
          <div className="reports-kpi-row reports-kpi-row-4">
            <div className="reports-kpi">
              <span>Scanner-reported alerts</span>
              <strong>{evidenceMetrics.alerts}</strong>
            </div>
            <div className="reports-kpi">
              <span>Human-review-required</span>
              <strong className="warn">{evidenceMetrics.review}</strong>
            </div>
            <div className="reports-kpi">
              <span>Independently corroborated</span>
              <strong>{evidenceMetrics.corroborated}</strong>
            </div>
            <div className="reports-kpi">
              <span>CONFIRMED vulnerabilities</span>
              <strong className="ok">{evidenceMetrics.confirmed}</strong>
            </div>
          </div>
          <p className="meta-line">
            Precision / recall:{" "}
            <strong>
              {metricVal(pilot as Record<string, unknown> | null, "precision")} /{" "}
              {metricVal(pilot as Record<string, unknown> | null, "recall")}
            </strong>
            {" — "}
            not claimed without ground-truth labels.
          </p>

          <div className="reports-toolbar-inner reports-filters">
            <input
              className="field"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Search title, scanner, execution, observation…"
              aria-label="Search findings"
            />
            <select className="field select-inline" value={bucket} onChange={(e) => setBucket(e.target.value)} aria-label="Verification status">
              {STATUS_FILTERS.map((k) => (
                <option key={k} value={k}>
                  {k === "ALL"
                    ? "All verification states"
                    : `${k} (${
                        k === "SCANNER_REPORTED"
                          ? findings.SCANNER_REPORTED?.n ?? findings.SCANNER_ALERT?.n ?? 0
                          : findings[k]?.n ?? 0
                      })`}
                </option>
              ))}
            </select>
            <select className="field select-inline" value={scanner} onChange={(e) => setScanner(e.target.value)} aria-label="Scanner filter">
              {scanners.map((s) => (
                <option key={s} value={s}>
                  {s === "ALL" ? "All scanners" : s}
                </option>
              ))}
            </select>
            <select
              className="field select-inline"
              value={provenance}
              onChange={(e) => setProvenance(e.target.value)}
              aria-label="Provenance filter"
            >
              {provenanceOptions.map((s) => (
                <option key={s} value={s}>
                  {s === "ALL" ? "All provenance" : s}
                </option>
              ))}
            </select>
            <select
              className="field select-inline"
              value={reviewStatus}
              onChange={(e) => setReviewStatus(e.target.value)}
              aria-label="Review status filter"
            >
              {reviewOptions.map((s) => (
                <option key={s} value={s}>
                  {s === "ALL" ? "All review statuses" : s}
                </option>
              ))}
            </select>
            <span className="pill">{filtered.length} shown</span>
          </div>

          <div className="reports-body">
            <div className="reports-list-body">
              <table className="data-table reports-table">
                <thead>
                  <tr>
                    <th>Finding</th>
                    <th>Status</th>
                    <th>Scanner</th>
                    <th>Execution</th>
                    <th>Observation</th>
                    <th>Correlation</th>
                    <th>Review</th>
                  </tr>
                </thead>
                <tbody>
                  {filtered.map((r, i) => {
                    const rid = idOf(r, i);
                    const active = selectedId ? selectedId === rid : i === 0;
                    return (
                      <tr
                        key={rid}
                        className={active ? "selected-row" : undefined}
                        onClick={() => setSelectedId(rid)}
                        style={{ cursor: "pointer" }}
                      >
                        <td>
                          <div className="simple-list-title">{titleOf(r)}</div>
                          <div className="meta-line">{riskOf(r)}</div>
                        </td>
                        <td>
                          <span className="pill warn">{r._bucketLabel}</span>
                        </td>
                        <td>{scannerOf(r)}</td>
                        <td>
                          <code>{displayVal(r.scanner_execution_id)}</code>
                        </td>
                        <td>
                          <code>{displayVal(r.original_observation_ref || r.observation_id)}</code>
                        </td>
                        <td>{displayVal(r.duplicate_correlation_status)}</td>
                        <td>{displayVal(r.human_review_status)}</td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
              {!filtered.length ? <p className="meta-line">No findings match the current filters.</p> : null}
            </div>

            <aside className="panel reports-detail">
              <div className="panel-h">
                <span>FINDING PROVENANCE</span>
                <span className={`pill ${selected?.confirmed ? "ok" : "warn"}`}>
                  {selected?._bucketLabel || "—"}
                </span>
              </div>
              <div className="panel-b">
                {selected ? (
                  <>
                    <h2 className="reports-detail-title">{titleOf(selected)}</h2>
                    <dl className="kv-list">
                      <div>
                        <dt>Verification status</dt>
                        <dd>{selected._bucketLabel}</dd>
                      </div>
                      <div>
                        <dt>Scanner source</dt>
                        <dd>{scannerOf(selected)}</dd>
                      </div>
                      <div>
                        <dt>Scanner execution ID</dt>
                        <dd>
                          <code>{displayVal(selected.scanner_execution_id)}</code>
                        </dd>
                      </div>
                      <div>
                        <dt>Original observation / artifact</dt>
                        <dd>
                          <code>
                            {displayVal(selected.original_observation_ref || selected.observation_id)}
                          </code>
                          <br />
                          <code>{displayVal(selected.original_artifact_ref || selected.artifact_sha256)}</code>
                        </dd>
                      </div>
                      <div>
                        <dt>Evidence graph reference</dt>
                        <dd>
                          <code>{displayVal(selected.evidence_graph_ref)}</code>
                        </dd>
                      </div>
                      <div>
                        <dt>Duplicate / correlation status</dt>
                        <dd>{displayVal(selected.duplicate_correlation_status)}</dd>
                      </div>
                      <div>
                        <dt>Human review status</dt>
                        <dd>{displayVal(selected.human_review_status)}</dd>
                      </div>
                      <div>
                        <dt>Provenance class</dt>
                        <dd>{displayVal(selected.provenance_class)}</dd>
                      </div>
                      <div>
                        <dt>Confirmed</dt>
                        <dd>{String(selected.confirmed ?? false)} (human-only)</dd>
                      </div>
                      <div>
                        <dt>Risk</dt>
                        <dd>
                          <span className={`pill ${riskTone(riskOf(selected))}`}>{riskOf(selected)}</span>
                        </dd>
                      </div>
                      <div>
                        <dt>Endpoint</dt>
                        <dd>
                          <code>{endpointOf(selected)}</code>
                        </dd>
                      </div>
                    </dl>
                  </>
                ) : (
                  <p className="meta-line">Select a finding to inspect provenance.</p>
                )}
              </div>
            </aside>
          </div>
        </div>
      </section>

      {/* 4. Human Verification Queue */}
      <section className="panel reports-section" data-testid="human-verification">
        <div className="panel-h">
          <span>4 · HUMAN VERIFICATION QUEUE</span>
          <span className="pill warn">ONLY PATH TO CONFIRMED</span>
        </div>
        <div className="panel-b">
          <p className="meta-line">
            {evidenceMetrics.review} item(s) in HUMAN_REVIEW_REQUIRED (Task 8.6 state count). Model output
            and scanner output cannot set CONFIRMED. Authorized human verification workflow only.
          </p>
          <div className="reports-kpi-row reports-kpi-row-3">
            <div className="reports-kpi">
              <span>In queue (state count)</span>
              <strong className="warn">{evidenceMetrics.review}</strong>
            </div>
            <div className="reports-kpi">
              <span>Human-reviewed (pilot)</span>
              <strong>
                {displayVal(
                  (findingsMeta.metrics as Record<string, unknown> | undefined)?.human_reviewed_findings,
                )}
              </strong>
            </div>
            <div className="reports-kpi">
              <span>CONFIRMED</span>
              <strong className="ok">{evidenceMetrics.confirmed}</strong>
            </div>
          </div>
          {findingsMeta.confirmed_rule ? (
            <p className="meta-line">{findingsMeta.confirmed_rule}</p>
          ) : null}
        </div>
      </section>

      {/* 5. Research Limitations */}
      <section className="panel reports-section" data-testid="research-limitations">
        <div className="panel-h">
          <span>5 · RESEARCH LIMITATIONS</span>
          <span className="pill">NO AUTONOMY CLAIMS</span>
        </div>
        <div className="panel-b">
          <ul className="reports-limitations">
            {(pilot?.research_limitations || []).length
              ? (pilot?.research_limitations || []).map((line) => <li key={line}>{line}</li>)
              : [
                  "Model-driven tool selection was partial.",
                  "Nuclei was launched by deterministic fallback.",
                  "3/8 model decisions failed schema validation.",
                  "Live inference on Reports is OFF.",
                  "Scanner alerts are not confirmed vulnerabilities.",
                  "Human verification is required before CONFIRMED.",
                ].map((line) => <li key={line}>{line}</li>)}
          </ul>
          {(status?.missing_backend || []).length ? (
            <p className="meta-line">Backend notes: {(status?.missing_backend || []).join(" · ")}</p>
          ) : null}
        </div>
      </section>
    </div>
  );
}
