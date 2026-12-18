import { useCallback, useEffect, useRef, useState } from "react";
import {
  createAssessment,
  bindAssessmentAuthorization,
  runAssessmentDry,
  cancelAssessment,
  fetchAssessmentActivity,
  fetchAssessmentFindings,
  fetchAssessmentReport,
  reviewAssessmentFinding,
  deleteAssessmentFinding,
  connectAssessmentEventStream,
  type AssessmentStatus,
} from "../api/client";

/**
 * Phase 8.12 + Milestones B–F — End-to-end autonomous assessment panel.
 * Default UI path is DRY_RUN. LIVE/GPU require explicit env + Operator auth.
 * HUMAN_CONFIRMED remains human-only via review controls.
 */
export function AutonomousAgentPanel() {
  const [objective, setObjective] = useState(
    "Bounded DRY_RUN end-to-end assessment of local web lab http://127.0.0.1:3000",
  );
  const [operatorId, setOperatorId] = useState("phase8_12_operator");
  const [status, setStatus] = useState<AssessmentStatus | null>(null);
  const [activity, setActivity] = useState<unknown[]>([]);
  const [findings, setFindings] = useState<Record<string, unknown> | null>(null);
  const [report, setReport] = useState<Record<string, unknown> | null>(null);
  const [liveEvents, setLiveEvents] = useState<unknown[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const stopSse = useRef<(() => void) | null>(null);

  useEffect(() => {
    return () => {
      stopSse.current?.();
    };
  }, []);

  const authTemplate = useCallback(
    (sessionId: string) => ({
      schema_version: "websec_agent_authorization_v1.0.0",
      authorization_id: `auth_ui_${sessionId}`,
      approval_ref: `ui_operator:${operatorId}`,
      owner: operatorId,
      issuer: operatorId,
      session_id: sessionId,
      approved_ips: ["127.0.0.1"],
      approved_hostnames: ["127.0.0.1"],
      approved_urls: ["http://127.0.0.1:3000"],
      approved_cidrs: [] as string[],
      approved_ports: [3000],
      approved_tool_ids: [
        "echo_probe",
        "nmap_scan",
        "zap_passive_or_active",
        "nuclei_scan",
        "mock_scanner_fixture",
      ],
      permitted_action_classes: [
        "offline_probe",
        "passive_web",
        "template_web_safe",
        "network_discovery",
        "detect",
        "version_only",
      ],
      permitted_intensity: "passive",
      excluded_targets: [] as string[],
      allow_real_scanner_execution: false,
      max_timeout_seconds: 60,
      max_tool_invocations: 3,
      max_wall_seconds: 600,
      max_stdout_bytes: 2_000_000,
      expires_at: new Date(Date.now() + 2 * 3600_000).toISOString(),
      revoked: false,
      created_at: new Date().toISOString(),
      user_approval_provenance: { phase: "8.12", ui: true },
      notes: "UI DRY_RUN operator authorization — not LLM-issued",
      invocations_used: 0,
    }),
    [operatorId],
  );

  const refresh = useCallback(async (assessmentId: string) => {
    const act = await fetchAssessmentActivity(assessmentId);
    setActivity((act.activity as unknown[]) || []);
    setFindings(await fetchAssessmentFindings(assessmentId));
    const rep = await fetchAssessmentReport(assessmentId);
    setReport(rep.report);
  }, []);

  const runDryE2E = useCallback(async () => {
    setBusy(true);
    setError(null);
    setLiveEvents([]);
    stopSse.current?.();
    try {
      const created = await createAssessment({
        objective,
        operator_id: operatorId,
        mode: "DRY_RUN",
        auto_approve_dry_run: true,
      });
      const aid = created.assessment.assessment_id;
      const sid = created.assessment.session_id;
      setStatus(created.assessment);

      stopSse.current = connectAssessmentEventStream(aid, {
        onAgent: (ev) => setLiveEvents((prev) => [...prev, ev]),
        onError: (e) => setError(e.message),
      });

      await bindAssessmentAuthorization(aid, authTemplate(sid));
      const started = await runAssessmentDry(aid);
      setStatus(started.assessment);
      if (started.final_report) setReport(started.final_report as Record<string, unknown>);
      await refresh(aid);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }, [objective, operatorId, authTemplate, refresh]);

  const onCancel = useCallback(async () => {
    if (!status?.assessment_id) return;
    setBusy(true);
    try {
      const out = await cancelAssessment(status.assessment_id);
      setStatus(out.assessment);
      await refresh(status.assessment_id);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }, [status, refresh]);

  const onHumanReview = useCallback(
    async (findingId: string, decision: "confirm" | "reject") => {
      if (!status?.assessment_id) return;
      setBusy(true);
      setError(null);
      try {
        await reviewAssessmentFinding(status.assessment_id, findingId, {
          decision,
          reviewer_id: operatorId,
          note: "ui_human_review",
        });
        await refresh(status.assessment_id);
      } catch (e) {
        setError(e instanceof Error ? e.message : String(e));
      } finally {
        setBusy(false);
      }
    },
    [status, operatorId, refresh],
  );

  const onDeleteFinding = useCallback(
    async (findingId: string) => {
      if (!status?.assessment_id) return;
      if (!window.confirm(`Delete finding ${findingId}?`)) return;
      setBusy(true);
      setError(null);
      try {
        await deleteAssessmentFinding(status.assessment_id, findingId);
        await refresh(status.assessment_id);
      } catch (e) {
        setError(e instanceof Error ? e.message : String(e));
      } finally {
        setBusy(false);
      }
    },
    [status, refresh],
  );

  const pending = status?.pending_proposal as
    | { proposal_id?: string; tool_id?: string; attribution?: string; rationale?: string; arguments?: unknown }
    | null
    | undefined;

  return (
    <div className="page-wrap">
      <section className="panel">
        <h2 className="panel-h">Autonomous Assessment (Phase 8.12)</h2>
        <div className="panel-b">
          <p className="meta">
            Mode badge: <strong>DRY_RUN simulation</strong> — does not launch scanners. LIVE feature
            availability is separate from Operator authorization. HUMAN_CONFIRMED remains human-only.
          </p>
          <label>
            Operator ID
            <input value={operatorId} onChange={(e) => setOperatorId(e.target.value)} />
          </label>
          <label>
            Objective
            <textarea value={objective} onChange={(e) => setObjective(e.target.value)} rows={3} />
          </label>
          <div style={{ display: "flex", gap: "0.5rem", flexWrap: "wrap" }}>
            <button type="button" className="btn" disabled={busy} onClick={() => void runDryE2E()}>
              {busy ? "Running…" : "Create + authorize + DRY_RUN e2e"}
            </button>
            <button type="button" className="btn" disabled={busy || !status} onClick={() => void onCancel()}>
              Cancel assessment
            </button>
          </div>
          {error ? <p className="pill bad">{error}</p> : null}
          {status ? (
            <div className="meta">
              <div>
                Assessment: <code>{status.assessment_id}</code>
              </div>
              <div>
                Session: <code>{status.session_id}</code>
              </div>
              <div>
                Status: {status.status} · OODA: {status.ooda_stage || "—"} · Mode: {status.mode}
              </div>
              <div>
                Target: {status.target_url || "http://127.0.0.1:3000"} · Auth bound:{" "}
                {String(status.authorization_bound)}
              </div>
              <div>
                Simulation: {String(status.is_simulation)} · Scanners executed:{" "}
                {String(status.scanners_executed)} · Stop: {status.stop_reason || "—"}
              </div>
              <div>
                Findings: {status.n_findings ?? 0} · Human-review queue: {status.n_review_queue ?? 0}
              </div>
            </div>
          ) : null}
        </div>
      </section>

      {pending ? (
        <section className="panel">
          <h3 className="panel-h">Proposed action (awaiting approval)</h3>
          <div className="panel-b meta">
            <div>
              Attribution: <strong>{String(pending.attribution)}</strong> (DETERMINISTIC_FALLBACK ≠
              model claim)
            </div>
            <div>
              Tool: <code>{String(pending.tool_id)}</code>
            </div>
            <div>Rationale: {String(pending.rationale || "")}</div>
            <pre style={{ whiteSpace: "pre-wrap", fontSize: "0.8rem" }}>
              {JSON.stringify(pending.arguments, null, 2)}
            </pre>
          </div>
        </section>
      ) : null}

      {liveEvents.length ? (
        <section className="panel">
          <h3 className="panel-h">SSE activity stream (real events)</h3>
          <pre className="panel-b" style={{ whiteSpace: "pre-wrap", fontSize: "0.75rem", maxHeight: 240, overflow: "auto" }}>
            {JSON.stringify(liveEvents.slice(-40), null, 2)}
          </pre>
        </section>
      ) : null}

      {activity.length ? (
        <section className="panel">
          <h3 className="panel-h">Activity Log</h3>
          <pre className="panel-b" style={{ whiteSpace: "pre-wrap", fontSize: "0.75rem", maxHeight: 280, overflow: "auto" }}>
            {JSON.stringify(activity, null, 2)}
          </pre>
        </section>
      ) : null}

      {findings ? (
        <section className="panel">
          <h3 className="panel-h">Findings / human review queue (Milestone D)</h3>
          <div className="panel-b">
            {((findings.findings as Array<Record<string, unknown>>) || []).map((f) => (
              <div key={String(f.finding_id)} className="meta" style={{ marginBottom: "0.75rem" }}>
                <div>
                  Finding <code>{String(f.finding_id)}</code> — {String(f.title || "")} ·{" "}
                  {String(f.verification_state || "")}
                </div>
                <div style={{ display: "flex", gap: "0.5rem", marginTop: "0.35rem", flexWrap: "wrap" }}>
                  <button
                    type="button"
                    className="btn danger compact"
                    disabled={busy}
                    onClick={() => void onDeleteFinding(String(f.finding_id))}
                  >
                    Delete
                  </button>
                </div>
              </div>
            ))}
            {((findings.review_queue as Array<Record<string, unknown>>) || [])
              .filter((r) => r.status === "PENDING")
              .map((r) => (
                <div key={String(r.review_id)} className="meta" style={{ marginBottom: "0.75rem" }}>
                  <div>
                    Finding <code>{String(r.finding_id)}</code> — {String(r.title || "")}
                  </div>
                  <div style={{ display: "flex", gap: "0.5rem", marginTop: "0.35rem" }}>
                    <button
                      type="button"
                      className="btn"
                      disabled={busy}
                      onClick={() => void onHumanReview(String(r.finding_id), "confirm")}
                    >
                      Human confirm
                    </button>
                    <button
                      type="button"
                      className="btn"
                      disabled={busy}
                      onClick={() => void onHumanReview(String(r.finding_id), "reject")}
                    >
                      Human reject
                    </button>
                    <button
                      type="button"
                      className="btn danger compact"
                      disabled={busy}
                      onClick={() => void onDeleteFinding(String(r.finding_id))}
                    >
                      Delete
                    </button>
                  </div>
                </div>
              ))}
            <pre style={{ whiteSpace: "pre-wrap", fontSize: "0.75rem", maxHeight: 280, overflow: "auto" }}>
              {JSON.stringify(findings, null, 2)}
            </pre>
          </div>
        </section>
      ) : null}

      {report ? (
        <section className="panel">
          <h3 className="panel-h">Final assessment report</h3>
          <pre className="panel-b" style={{ whiteSpace: "pre-wrap", fontSize: "0.75rem", maxHeight: 320, overflow: "auto" }}>
            {JSON.stringify(report, null, 2)}
          </pre>
        </section>
      ) : null}
    </div>
  );
}
