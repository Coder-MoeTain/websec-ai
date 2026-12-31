import { useCallback, useEffect, useRef, useState } from "react";
import {
  createAssessment,
  bindAssessmentAuthorization,
  runAssessmentDry,
  cancelAssessment,
  fetchAssessmentActivity,
  fetchAssessmentFindings,
  fetchAssessmentReport,
  connectAssessmentEventStream,
  type AssessmentStatus,
} from "../api/client";
import { artexText } from "../i18n/artex";
import { readLocale } from "../i18n/shell";

/** Bounded DRY_RUN autonomous assessment (no live scanners). */
export function AutonomousAgentPanel() {
  const [objective, setObjective] = useState(
    "DRY_RUN assessment of http://127.0.0.1:3000",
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

  useEffect(() => () => stopSse.current?.(), []);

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
      max_tool_invocations: 8,
      max_wall_seconds: 600,
      max_stdout_bytes: 2_000_000,
      expires_at: new Date(Date.now() + 2 * 3600_000).toISOString(),
      revoked: false,
      created_at: new Date().toISOString(),
      user_approval_provenance: { phase: "8.12", ui: true },
      notes: "UI DRY_RUN operator authorization",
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
      const message = e instanceof Error ? e.message : String(e);
      setError(message.includes("objective_refused") ? artexText(readLocale(), "goal_refused") : message);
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

  const running = busy || status?.status === "RUNNING";

  return (
    <div className="page-wrap">
      {running ? (
        <div className="agent-working-banner" role="status">
          <span className="agent-pulse" aria-hidden />
          <div className="agent-working-copy">
            <strong>Agent working</strong>
            <span>
              {status?.ooda_stage || status?.status || "DRY_RUN"}
            </span>
          </div>
        </div>
      ) : null}

      <section className="panel">
        <div className="panel-h">
          <span>Autonomous (DRY_RUN)</span>
          <span className="pill">{status?.status || "idle"}</span>
        </div>
        <div className="panel-b auto-form">
          <label>
            Operator
            <input className="field" value={operatorId} onChange={(e) => setOperatorId(e.target.value)} />
          </label>
          <label>
            Objective
            <textarea className="field" value={objective} onChange={(e) => setObjective(e.target.value)} rows={2} />
          </label>
          <div className="btn-row">
            <button type="button" className="btn" disabled={busy} onClick={() => void runDryE2E()}>
              {busy ? "Running…" : "Start DRY_RUN"}
            </button>
            <button type="button" className="btn ghost" disabled={busy || !status} onClick={() => void onCancel()}>
              Cancel
            </button>
          </div>
          {error ? <p className="pill bad">{error}</p> : null}
          {status ? (
            <div className="meta-line">
              {status.assessment_id} · findings {status.n_findings ?? 0} · review{" "}
              {status.n_review_queue ?? 0}
            </div>
          ) : null}
        </div>
      </section>

      {liveEvents.length || activity.length ? (
        <section className="panel">
          <div className="panel-h">
            <span>Activity</span>
            <span className="pill">{liveEvents.length || activity.length}</span>
          </div>
        </section>
      ) : null}

      {findings ? (
        <section className="panel">
          <div className="panel-h">
            <span>Findings</span>
            <span className="pill">{String((findings as { n_findings?: number }).n_findings ?? "")}</span>
          </div>
          <p className="panel-b meta-line">Recheck from Overview.</p>
        </section>
      ) : null}
    </div>
  );
}
