import { useMemo, useState } from "react";
import { useCommandCenter } from "../state/CommandCenterContext";
import type { ToolRecommendation } from "../api/client";

const TOOL_LABELS: Record<string, string> = {
  nmap_scan: "Nmap",
  zap_passive_or_active: "ZAP",
  nuclei_scan: "Nuclei",
  nikto_scan: "Nikto",
  lynis_audit: "Lynis",
  prowler_scan: "Prowler",
  sqlmap_scan: "SQLMap",
};

function toolLabel(id: string | null | undefined): string {
  if (!id) return "—";
  return TOOL_LABELS[id] || id;
}

/**
 * Follow-up tools the agent can run against findings (lab auth required).
 */
export function FollowUpPanel() {
  const {
    findings,
    recommendations,
    mode,
    liveEvents,
    agentWorking,
    runLiveRecheck,
    runLiveAgenticCycle,
  } = useCommandCenter();
  const [expandedId, setExpandedId] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);

  const rows = useMemo(() => (recommendations?.recommendations || []).slice(0, 8), [recommendations]);

  const primaryFinding = useMemo(() => {
    const alert = findings.SCANNER_ALERT?.items?.[0] || findings.CANDIDATE?.items?.[0];
    if (!alert) return null;
    return {
      title: alert.normalized_title || alert.alert || alert.title || alert.normalized_finding_id || "—",
      id: String(alert.normalized_finding_id || alert.finding_id || ""),
    };
  }, [findings]);

  const lastProposal = useMemo(() => {
    if (mode !== "LIVE_SESSION") return null;
    const proposed = [...liveEvents].reverse().find((e) => e.event_type === "tool.proposed");
    return proposed?.tool_id || null;
  }, [mode, liveEvents]);

  async function runRecheck(toolId?: string, findingId?: string) {
    setBusy(true);
    setErr(null);
    try {
      await runLiveRecheck({ tool_id: toolId, finding_id: findingId });
    } catch (e) {
      setErr((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="panel followup-panel" data-testid="followup-panel">
      <div className="panel-h">
        <span>Agent tools</span>
        <span className="pill">{rows.length || (lastProposal ? 1 : 0)}</span>
      </div>
      <div className="panel-b">
        <div className="btn-row" style={{ marginBottom: 10 }}>
          <button
            type="button"
            className="btn"
            disabled={busy || agentWorking}
            onClick={() => void runLiveAgenticCycle().catch((e) => setErr((e as Error).message))}
          >
            Run agent
          </button>
          <button
            type="button"
            className="btn ghost"
            disabled={busy || agentWorking}
            onClick={() => void runRecheck(lastProposal || "nuclei_scan", primaryFinding?.id)}
          >
            Recheck vulns
          </button>
        </div>
        {err ? <p className="meta-line warn-text">{err}</p> : null}

        {rows.length === 0 ? (
          <div className="followup-grid">
            <div className="followup-cell">
              <span className="followup-label">Finding</span>
              <strong>{primaryFinding?.title || "None yet"}</strong>
            </div>
            <div className="followup-cell">
              <span className="followup-label">Next tool</span>
              <strong>{toolLabel(lastProposal)}</strong>
            </div>
          </div>
        ) : (
          <ul className="rec-list" data-testid="recommendation-list">
            {rows.map((rec: ToolRecommendation) => {
              const open = expandedId === rec.recommendation_id;
              return (
                <li key={rec.recommendation_id} className="rec-row" data-testid="recommendation-row">
                  <button
                    type="button"
                    className="rec-row-main"
                    onClick={() => setExpandedId(open ? null : rec.recommendation_id)}
                    aria-expanded={open}
                  >
                    <div className="rec-col">
                      <span className="followup-label">Finding</span>
                      <strong>{rec.finding_title || rec.finding_id}</strong>
                    </div>
                    <div className="rec-col">
                      <span className="followup-label">Tool</span>
                      <strong>{toolLabel(rec.recommended_tool_id)}</strong>
                    </div>
                  </button>
                  <div className="btn-row" style={{ padding: "0 12px 10px" }}>
                    <button
                      type="button"
                      className="btn compact"
                      disabled={busy || agentWorking || !rec.recommended_tool_id}
                      onClick={() =>
                        void runRecheck(rec.recommended_tool_id || undefined, rec.finding_id)
                      }
                    >
                      Run tool
                    </button>
                  </div>
                  {open ? (
                    <div className="rec-detail" data-testid="recommendation-detail">
                      <dl className="rec-dl">
                        <div>
                          <dt>expected</dt>
                          <dd>{rec.expected_evidence}</dd>
                        </div>
                        <div>
                          <dt>status</dt>
                          <dd>{rec.display_status || rec.recommendation_status}</dd>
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
