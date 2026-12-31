import { useCallback, useEffect, useMemo, useState } from "react";
import { hvGet, hvPost, type HvDashboard } from "../api/humanValidation";

type Tab = "dashboard" | "project" | "review" | "assignments" | "disagreements" | "adjudication";

const DECISIONS = ["SUPPORTED", "NOT_SUPPORTED", "UNDETERMINED"] as const;
const CONFIDENCE = ["HIGH", "MEDIUM", "LOW"] as const;
const FORBIDDEN = ["strategy_e", "checkpoint", "ARM_KEY", "PLACE_KEY", "gold.jsonl", "FROZEN-ckpt"];

function containsLeak(value: unknown): boolean {
  const blob = JSON.stringify(value).toLowerCase();
  return FORBIDDEN.some((token) => blob.includes(token.toLowerCase()));
}

export function HumanValidationPage() {
  const [tab, setTab] = useState<Tab>("dashboard");
  const [dashboard, setDashboard] = useState<HvDashboard | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [projectId, setProjectId] = useState<string | null>(null);
  const [project, setProject] = useState<Record<string, unknown> | null>(null);
  const [cases, setCases] = useState<Array<Record<string, unknown>>>([]);
  const [caseQuery, setCaseQuery] = useState("");
  const [page, setPage] = useState(1);
  const [caseTotal, setCaseTotal] = useState(0);
  const [activeCase, setActiveCase] = useState<Record<string, unknown> | null>(null);
  const [decision, setDecision] = useState("");
  const [confidence, setConfidence] = useState("");
  const [rationale, setRationale] = useState("");
  const [evidence, setEvidence] = useState("");
  const [confirmOpen, setConfirmOpen] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const [assignments, setAssignments] = useState<Record<string, unknown> | null>(null);
  const [reviewerA, setReviewerA] = useState("");
  const [reviewerB, setReviewerB] = useState("");
  const [agreement, setAgreement] = useState<Record<string, unknown> | null>(null);
  const [disagreements, setDisagreements] = useState<Array<Record<string, unknown>>>([]);
  const [adjudications, setAdjudications] = useState<Array<Record<string, unknown>>>([]);
  const [adjDecision, setAdjDecision] = useState("");
  const [adjRationale, setAdjRationale] = useState("");
  const [adjCaseId, setAdjCaseId] = useState<string | null>(null);

  const manager = Boolean(dashboard?.identity.manager);

  const loadDashboard = useCallback(async () => {
    const pack = await hvGet<HvDashboard>("/dashboard");
    setDashboard(pack);
  }, []);

  useEffect(() => {
    loadDashboard().catch((err: Error) => setError(err.message));
  }, [loadDashboard]);

  async function openProject(id: string) {
    setError(null);
    setProjectId(id);
    const detail = await hvGet<Record<string, unknown>>(`/projects/${id}`);
    setProject(detail);
    const list = await hvGet<{ items: Array<Record<string, unknown>>; total: number }>(
      `/projects/${id}/cases?page=1&page_size=25`,
    );
    setCases(list.items);
    setCaseTotal(list.total);
    setPage(1);
    setTab("project");
  }

  async function reloadCases(nextPage = page, query = caseQuery) {
    if (!projectId) return;
    const list = await hvGet<{ items: Array<Record<string, unknown>>; total: number }>(
      `/projects/${projectId}/cases?page=${nextPage}&page_size=25&q=${encodeURIComponent(query)}`,
    );
    setCases(list.items);
    setCaseTotal(list.total);
    setPage(nextPage);
  }

  async function openCase(id: string) {
    setError(null);
    const detail = await hvGet<Record<string, unknown>>(`/cases/${id}`);
    if (containsLeak(detail)) {
      setError("Blind presentation check failed: hidden labels were present.");
      return;
    }
    setActiveCase(detail);
    const draft = (detail.my_draft || detail.my_review) as Record<string, unknown> | null;
    setDecision(String(draft?.decision || ""));
    setConfidence(String(draft?.confidence || ""));
    setRationale(String(draft?.rationale || ""));
    setEvidence(String(draft?.evidence_references || ""));
    setTab("review");
  }

  useEffect(() => {
    if (tab !== "review" || !activeCase || activeCase.my_review) return;
    const handle = window.setTimeout(() => {
      hvPost("/reviews", {
        case_id: activeCase.id,
        decision,
        confidence,
        rationale,
        evidence_references: evidence,
        case_hash: activeCase.content_hash,
        submit: false,
      }).catch(() => undefined);
    }, 800);
    return () => window.clearTimeout(handle);
  }, [tab, activeCase, decision, confidence, rationale, evidence]);

  async function submitReview() {
    if (!activeCase) return;
    if (!decision || !confidence || !rationale.trim()) {
      setError("Decision, confidence, and rationale are required.");
      return;
    }
    setConfirmOpen(false);
    try {
      await hvPost("/reviews", {
        case_id: activeCase.id,
        decision,
        confidence,
        rationale,
        evidence_references: evidence,
        case_hash: activeCase.content_hash,
        submit: true,
      });
      setNotice("Review submitted and locked. Submitted reviews are immutable.");
      await loadDashboard();
      await openCase(String(activeCase.id));
    } catch (err) {
      setError(err instanceof Error ? err.message : "Submit failed");
    }
  }

  async function loadAssignments() {
    if (!projectId) return;
    const pack = await hvGet<Record<string, unknown>>(`/projects/${projectId}/assignments`);
    setAssignments(pack);
    setTab("assignments");
  }

  async function assignAll() {
    if (!projectId) return;
    try {
      await hvPost("/assignments", {
        project_id: projectId,
        assign_all: true,
        reviewer_a: reviewerA.trim(),
        reviewer_b: reviewerB.trim(),
      });
      await loadAssignments();
      await loadDashboard();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Assignment failed");
    }
  }

  async function loadDisagreements() {
    if (!projectId) return;
    const pack = await hvGet<Record<string, unknown>>(`/projects/${projectId}/agreement`);
    const rows = await hvGet<{ items: Array<Record<string, unknown>> }>(`/projects/${projectId}/disagreements`);
    setAgreement(pack);
    setDisagreements(rows.items);
    setTab("disagreements");
  }

  async function loadAdjudications() {
    const pack = await hvGet<{ items: Array<Record<string, unknown>> }>(
      projectId ? `/adjudications?project_id=${projectId}` : "/adjudications",
    );
    setAdjudications(pack.items);
    setTab("adjudication");
  }

  async function submitAdjudication() {
    if (!adjCaseId || !adjDecision || !adjRationale.trim()) {
      setError("Adjudication decision and rationale are required.");
      return;
    }
    try {
      await hvPost("/adjudications", {
        case_id: adjCaseId,
        decision: adjDecision,
        rationale: adjRationale,
      });
      setNotice("Adjudication stored separately. Original reviews were preserved.");
      await loadAdjudications();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Adjudication failed");
    }
  }

  const totals = dashboard?.totals || {};
  const evidenceItems = (activeCase?.evidence as Array<Record<string, unknown>>) || [];
  const assignment = (activeCase?.my_assignment || null) as { slot?: string } | null;
  const canReview = assignment?.slot === "A" || assignment?.slot === "B";
  const locked = Boolean(activeCase?.my_review) || !canReview;

  const kpi = useMemo(
    () => [
      ["Projects", totals.total_validation_projects],
      ["Cases", totals.total_cases],
      ["Assigned", totals.assigned_cases],
      ["Pending reviews", totals.pending_reviews],
      ["Completed reviews", totals.completed_reviews],
      ["Reviewer A", totals.reviewer_a_completion],
      ["Reviewer B", totals.reviewer_b_completion],
      ["Disagreements", totals.disagreement_count],
      ["Adjudication pending", totals.adjudication_pending],
      ["Progress %", totals.validation_progress],
    ],
    [totals],
  );

  return (
    <div className="page-wrap hv-page">
      <div className="panel">
        <div className="panel-h">
          Human Validation
          <div className="panel-h-actions">
            <button type="button" className="btn ghost compact" onClick={() => setTab("dashboard")}>
              Dashboard
            </button>
            {manager ? (
              <>
                <button type="button" className="btn ghost compact" onClick={() => loadAssignments().catch((e: Error) => setError(e.message))} disabled={!projectId}>
                  Assignments
                </button>
                <button type="button" className="btn ghost compact" onClick={() => loadDisagreements().catch((e: Error) => setError(e.message))} disabled={!projectId}>
                  Disagreements
                </button>
              </>
            ) : null}
            <button type="button" className="btn ghost compact" onClick={() => loadAdjudications().catch((e: Error) => setError(e.message))}>
              Adjudication
            </button>
          </div>
        </div>
        <div className="panel-b">
          {dashboard ? (
            <p className="hv-identity">
              Signed in as {dashboard.identity.role} · {dashboard.identity.user_id}
              {dashboard.identity.user_id === "open" ? " · distinct reviewer tokens are required to submit reviews" : ""}
            </p>
          ) : null}
          {error ? (
            <p className="hv-error" role="alert">
              {error}
            </p>
          ) : null}
          {notice ? <p className="hv-notice">{notice}</p> : null}

          {tab === "dashboard" ? (
            <>
              <div className="hv-kpis">
                {kpi.map(([label, value]) => (
                  <div className="kpi-card" key={String(label)}>
                    <span className="kpi-card-label">{label}</span>
                    <strong className="kpi-card-value">{value ?? "—"}</strong>
                  </div>
                ))}
              </div>
              <div className="hv-projects">
                {(dashboard?.projects || []).map((item) => {
                  const stats = (item.statistics || {}) as Record<string, unknown>;
                  return (
                    <button
                      type="button"
                      className="hv-project-card"
                      key={String(item.id)}
                      onClick={() => openProject(String(item.id)).catch((e: Error) => setError(e.message))}
                    >
                      <strong>{String(item.name)}</strong>
                      <span>{String(item.status)}</span>
                      <span>
                        {String(stats.paired_complete ?? 0)} / {String(stats.total_cases ?? 0)} paired reviews
                      </span>
                      <span>{String(stats.validation_progress ?? 0)}% complete</span>
                    </button>
                  );
                })}
              </div>
              <h3>My assigned cases</h3>
              <ul className="hv-list">
                {(dashboard?.my_assignments || []).map((row) => (
                  <li key={String(row.id)}>
                    <button type="button" className="btn ghost compact" onClick={() => openCase(String(row.case_id)).catch((e: Error) => setError(e.message))}>
                      {String(row.project_name)} · {String(row.blinded_id)} · slot {String(row.slot)}
                    </button>
                  </li>
                ))}
              </ul>
            </>
          ) : null}

          {tab === "project" && project ? (
            <>
              <h2>{String(project.name)}</h2>
              <p>{String(project.description)}</p>
              <dl className="hv-dl">
                <dt>Dataset version</dt>
                <dd>{String(project.dataset_version)}</dd>
                <dt>Manifest hash</dt>
                <dd className="hv-mono">{String(project.dataset_manifest_hash)}</dd>
                <dt>Status</dt>
                <dd>{String(project.status)}</dd>
                <dt>Protocol</dt>
                <dd>{String((project.review_protocol as Record<string, unknown> | undefined)?.version || "")}</dd>
                <dt>Export status</dt>
                <dd>{String(project.export_status)}</dd>
                <dt>Progress</dt>
                <dd>{String(project.review_progress)}%</dd>
              </dl>
              <div className="hv-toolbar">
                <label>
                  Search cases
                  <input value={caseQuery} onChange={(e) => setCaseQuery(e.target.value)} />
                </label>
                <button type="button" className="btn compact" onClick={() => reloadCases(1, caseQuery).catch((e: Error) => setError(e.message))}>
                  Filter
                </button>
              </div>
              <table className="hv-table">
                <thead>
                  <tr>
                    <th>Case</th>
                    <th>Status</th>
                    <th></th>
                  </tr>
                </thead>
                <tbody>
                  {cases.map((row) => (
                    <tr key={String(row.id)}>
                      <td>{String(row.blinded_id)}</td>
                      <td>{String(row.status)}</td>
                      <td>
                        <button type="button" className="btn ghost compact" onClick={() => openCase(String(row.id)).catch((e: Error) => setError(e.message))}>
                          Open
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
              <div className="hv-toolbar">
                <button type="button" className="btn ghost compact" disabled={page <= 1} onClick={() => reloadCases(page - 1).catch((e: Error) => setError(e.message))}>
                  Previous
                </button>
                <span>
                  Page {page} · {caseTotal} cases
                </span>
                <button type="button" className="btn ghost compact" disabled={page * 25 >= caseTotal} onClick={() => reloadCases(page + 1).catch((e: Error) => setError(e.message))}>
                  Next
                </button>
              </div>
            </>
          ) : null}

          {tab === "review" && activeCase ? (
            <div className="hv-workspace">
              <h2>{String(activeCase.blinded_id)}</h2>
              <p>{String(activeCase.description)}</p>
              <p className="hv-instructions">{String(activeCase.instructions)}</p>
              {!canReview && !activeCase.my_review ? (
                <p className="hv-warning">This identity is not assigned to review this case.</p>
              ) : null}
              {evidenceItems.map((item) => (
                <section key={String(item.id)} className="hv-evidence">
                  <h3>{String(item.label)}</h3>
                  <pre>{String(item.body)}</pre>
                </section>
              ))}
              <form
                onSubmit={(event) => {
                  event.preventDefault();
                  if (!decision || !confidence || !rationale.trim()) {
                    setError("Decision, confidence, and rationale are required.");
                    return;
                  }
                  setConfirmOpen(true);
                }}
              >
                <fieldset disabled={locked}>
                  <legend>Decision</legend>
                  {DECISIONS.map((value) => (
                    <label key={value}>
                      <input type="radio" name="decision" value={value} checked={decision === value} onChange={() => setDecision(value)} />
                      {value}
                    </label>
                  ))}
                </fieldset>
                <fieldset disabled={locked}>
                  <legend>Confidence</legend>
                  {CONFIDENCE.map((value) => (
                    <label key={value}>
                      <input type="radio" name="confidence" value={value} checked={confidence === value} onChange={() => setConfidence(value)} />
                      {value}
                    </label>
                  ))}
                </fieldset>
                <label>
                  Rationale (required)
                  <textarea value={rationale} onChange={(e) => setRationale(e.target.value)} rows={4} disabled={locked} />
                </label>
                <label>
                  Evidence references
                  <textarea value={evidence} onChange={(e) => setEvidence(e.target.value)} rows={2} disabled={locked} />
                </label>
                <p className="hv-warning">Submitted reviews are immutable.</p>
                <button type="submit" className="btn" disabled={locked}>
                  Submit review
                </button>
              </form>
              {confirmOpen ? (
                <div className="hv-confirm" role="dialog" aria-modal="true">
                  <p>Submit this review? After submission it cannot be edited.</p>
                  <button type="button" className="btn" onClick={() => submitReview()}>
                    Confirm submission
                  </button>
                  <button type="button" className="btn ghost" onClick={() => setConfirmOpen(false)}>
                    Cancel
                  </button>
                </div>
              ) : null}
            </div>
          ) : null}

          {tab === "assignments" && assignments ? (
            <>
              <h2>Reviewer assignment</h2>
              <p>Reviewer A and Reviewer B must be different authenticated user IDs (token fingerprints).</p>
              <div className="hv-toolbar">
                <label>
                  Reviewer A user ID
                  <input value={reviewerA} onChange={(e) => setReviewerA(e.target.value)} />
                </label>
                <label>
                  Reviewer B user ID
                  <input value={reviewerB} onChange={(e) => setReviewerB(e.target.value)} />
                </label>
                <button type="button" className="btn" onClick={() => assignAll()}>
                  Assign all cases
                </button>
              </div>
              <p>
                Active assignments: {Array.isArray(assignments.assignments) ? assignments.assignments.length : 0}
              </p>
            </>
          ) : null}

          {tab === "disagreements" ? (
            <>
              <h2>Disagreement analysis</h2>
              {agreement ? (
                <dl className="hv-dl">
                  <dt>Status</dt>
                  <dd>{String(agreement.status)}</dd>
                  <dt>Explanation</dt>
                  <dd>{String(agreement.explanation)}</dd>
                  <dt>Agreement %</dt>
                  <dd>{agreement.agreement_percentage == null ? "withheld" : String(agreement.agreement_percentage)}</dd>
                  <dt>Cohen's Kappa</dt>
                  <dd>
                    {String((agreement.cohen_kappa as Record<string, unknown> | undefined)?.status)} ·{" "}
                    {(agreement.cohen_kappa as Record<string, unknown> | undefined)?.value == null
                      ? "not calculated"
                      : String((agreement.cohen_kappa as Record<string, unknown>).value)}
                  </dd>
                </dl>
              ) : null}
              <ul className="hv-list">
                {disagreements.map((row) => (
                  <li key={String(row.case_id)}>
                    {String(row.blinded_id)} · A {String((row.review_a as Record<string, unknown>)?.decision)} · B{" "}
                    {String((row.review_b as Record<string, unknown>)?.decision)}
                  </li>
                ))}
              </ul>
            </>
          ) : null}

          {tab === "adjudication" ? (
            <>
              <h2>Adjudication workspace</h2>
              {adjudications.map((row) => {
                const cse = row.case as Record<string, unknown>;
                const reviewA = row.review_a as Record<string, unknown>;
                const reviewB = row.review_b as Record<string, unknown>;
                return (
                  <article key={String(cse.id)} className="hv-evidence">
                    <h3>{String(cse.blinded_id)}</h3>
                    <p>{String(cse.description)}</p>
                    <p>
                      Reviewer A: {String(reviewA.decision)} — {String(reviewA.rationale)}
                    </p>
                    <p>
                      Reviewer B: {String(reviewB.decision)} — {String(reviewB.rationale)}
                    </p>
                    {row.status === "pending" ? (
                      <button type="button" className="btn compact" onClick={() => setAdjCaseId(String(cse.id))}>
                        Adjudicate
                      </button>
                    ) : (
                      <p>Adjudicated: {String((row.adjudication as Record<string, unknown> | undefined)?.decision)}</p>
                    )}
                  </article>
                );
              })}
              {adjCaseId ? (
                <form
                  onSubmit={(event) => {
                    event.preventDefault();
                    submitAdjudication();
                  }}
                >
                  <fieldset>
                    <legend>Final decision</legend>
                    {DECISIONS.map((value) => (
                      <label key={value}>
                        <input type="radio" name="adj" checked={adjDecision === value} onChange={() => setAdjDecision(value)} />
                        {value}
                      </label>
                    ))}
                  </fieldset>
                  <label>
                    Adjudication rationale
                    <textarea value={adjRationale} onChange={(e) => setAdjRationale(e.target.value)} required />
                  </label>
                  <button type="submit" className="btn">
                    Store adjudication
                  </button>
                </form>
              ) : null}
            </>
          ) : null}
        </div>
      </div>
    </div>
  );
}
