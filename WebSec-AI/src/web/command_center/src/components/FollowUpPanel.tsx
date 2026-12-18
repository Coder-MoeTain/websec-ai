import { useMemo, useState } from "react";
import { useCommandCenter } from "../state/CommandCenterContext";
import type { ToolRecommendation } from "../api/client";

const TOOL_LABELS: Record<string, string> = {
  nmap_scan: "Nmap",
  zap_passive_or_active: "OWASP ZAP",
  nuclei_scan: "Nuclei",
  nikto_scan: "Nikto",
  lynis_audit: "Lynis",
  prowler_scan: "Prowler",
  sqlmap_scan: "SQLMap",
  ffuf_scan: "FFUF",
  testssl_scan: "testssl.sh",
  whatweb_scan: "WhatWeb",
  httpx_probe: "httpx",
  katana_crawl: "Katana",
  wafw00f_detect: "Wafw00f",
  dalfox_scan: "Dalfox",
  gitleaks_scan: "Gitleaks",
  semgrep_scan: "Semgrep",
};

function toolLabel(id: string | null | undefined): string {
  if (!id) return "—";
  return TOOL_LABELS[id] || id;
}

function statusPillClass(status: string): string {
  if (status === "AWAITING_REVIEW" || status === "VALIDATED") return "warn";
  if (status.startsWith("REJECTED")) return "bad";
  return "muted";
}

/**
 * Follow-up Recommendations — AI proposal ≠ human selection ≠ approval ≠ execution.
 */
export function FollowUpPanel() {
  const { findings, recommendations, executions, mode, liveEvents, events } = useCommandCenter();
  const [expandedId, setExpandedId] = useState<string | null>(null);

  const rows = useMemo(() => {
    const list = recommendations?.recommendations || [];
    return list.slice(0, 8);
  }, [recommendations]);

  const legacyProposal = useMemo(() => {
    if (mode === "LIVE_SESSION") {
      const proposed = [...liveEvents].reverse().find((e) => e.event_type === "tool.proposed");
      if (!proposed?.tool_id) return null;
      const executed = executions.some(
        (ex) => ex.tool_id === proposed.tool_id && (ex.status === "COMPLETED" || ex.exit_code === 0),
      );
      return { tool: proposed.tool_id, executed };
    }
    const proposal = [...events].reverse().find((e) => e.category === "TOOL_PROPOSAL");
    if (!proposal?.tool_name) return null;
    return {
      tool: proposal.tool_name,
      executed: executions.some((ex) => ex.tool_id === proposal.tool_name),
    };
  }, [mode, liveEvents, events, executions]);

  const primaryFinding = useMemo(() => {
    const alert = findings.SCANNER_ALERT?.items?.[0] || findings.CANDIDATE?.items?.[0];
    if (!alert) return null;
    return {
      title: alert.normalized_title || alert.alert || alert.title || alert.normalized_finding_id || "—",
      id: alert.normalized_finding_id || alert.finding_id || "—",
    };
  }, [findings]);

  return (
    <section className="panel followup-panel" data-testid="followup-panel">
      <div className="panel-h">
        <span>Follow-up Recommendations</span>
        <span className="pill">Recommendation ≠ execution</span>
      </div>
      <div className="panel-b">
        <p className="meta-line followup-note">
          AI recommendation, human selection, approved action, and tool execution are tracked
          separately. No recommendation starts a scanner.
        </p>

        {rows.length === 0 ? (
          <div className="followup-grid">
            <div className="followup-cell">
              <span className="followup-label">Finding</span>
              <strong>{primaryFinding?.title || "No finding selected"}</strong>
            </div>
            <div className="followup-cell">
              <span className="followup-label">Recommended tool</span>
              <strong>{legacyProposal ? toolLabel(legacyProposal.tool) : "—"}</strong>
              <span className="meta-line">No recommendation yet</span>
            </div>
          </div>
        ) : (
          <ul className="rec-list" data-testid="recommendation-list">
            {rows.map((rec: ToolRecommendation) => {
              const open = expandedId === rec.recommendation_id;
              const status = rec.recommendation_status || "AWAITING_REVIEW";
              return (
                <li key={rec.recommendation_id} className="rec-row" data-testid="recommendation-row">
                  <button
                    type="button"
                    className="rec-row-main"
                    onClick={() =>
                      setExpandedId(open ? null : rec.recommendation_id)
                    }
                    aria-expanded={open}
                  >
                    <div className="rec-col">
                      <span className="followup-label">Finding</span>
                      <strong>{rec.finding_title || rec.finding_id}</strong>
                    </div>
                    <div className="rec-col">
                      <span className="followup-label">Recommended tool</span>
                      <strong>{toolLabel(rec.recommended_tool_id)}</strong>
                    </div>
                    <div className="rec-col rec-col-reason">
                      <span className="followup-label">Reason</span>
                      <span className="meta-line">{rec.recommendation_reason}</span>
                    </div>
                    <div className="rec-col rec-col-status">
                      <span className={`pill ${statusPillClass(status)}`} data-testid="rec-status">
                        {rec.display_status || status.replace(/_/g, " ")}
                      </span>
                    </div>
                  </button>
                  {open ? (
                    <div className="rec-detail" data-testid="recommendation-detail">
                      <dl className="rec-dl">
                        <div>
                          <dt>finding_id</dt>
                          <dd>{rec.finding_id}</dd>
                        </div>
                        <div>
                          <dt>finding_category</dt>
                          <dd>{rec.finding_category}</dd>
                        </div>
                        <div>
                          <dt>recommended_tool_id</dt>
                          <dd>{rec.recommended_tool_id || "—"}</dd>
                        </div>
                        <div>
                          <dt>expected_evidence</dt>
                          <dd>{rec.expected_evidence}</dd>
                        </div>
                        <div>
                          <dt>confidence</dt>
                          <dd>{rec.confidence}</dd>
                        </div>
                        <div>
                          <dt>authorization_requirement</dt>
                          <dd>{rec.authorization_requirement}</dd>
                        </div>
                        <div>
                          <dt>AI recommendation</dt>
                          <dd>{JSON.stringify(rec.ai_recommendation || rec.lifecycle?.ai_recommendation || {})}</dd>
                        </div>
                        <div>
                          <dt>Human selection</dt>
                          <dd>{rec.human_selection == null ? "Not selected" : JSON.stringify(rec.human_selection)}</dd>
                        </div>
                        <div>
                          <dt>Approved action</dt>
                          <dd>{rec.approved_action == null ? "Not approved" : JSON.stringify(rec.approved_action)}</dd>
                        </div>
                        <div>
                          <dt>Actual tool execution</dt>
                          <dd>
                            {rec.actual_tool_execution == null
                              ? "Not executed"
                              : JSON.stringify(rec.actual_tool_execution)}
                          </dd>
                        </div>
                        <div>
                          <dt>evidence_refs</dt>
                          <dd>{(rec.evidence_refs || []).join(", ") || "—"}</dd>
                        </div>
                        <div>
                          <dt>model</dt>
                          <dd>
                            {rec.model_identity} · {rec.inference_mode}
                          </dd>
                        </div>
                      </dl>
                    </div>
                  ) : null}
                </li>
              );
            })}
          </ul>
        )}
      </div>
    </section>
  );
}
