import { useMemo } from "react";
import { useCommandCenter } from "../state/CommandCenterContext";

/**
 * Follow-up Analysis — recommendations vs executions.
 * Never presents an unexecuted recommendation as a completed tool run.
 */
export function FollowUpPanel() {
  const { findings, events, executions, mode, liveEvents } = useCommandCenter();

  const original = useMemo(() => {
    const alert = findings.SCANNER_ALERT?.items?.[0] || findings.CANDIDATE?.items?.[0];
    if (!alert) return null;
    return {
      title: alert.normalized_title || alert.alert || alert.title || alert.normalized_finding_id || "—",
      source: alert.scanner || alert.scanner_source || "—",
      id: alert.normalized_finding_id || alert.finding_id || "—",
    };
  }, [findings]);

  const recommendation = useMemo(() => {
    // Only show as recommendation when a proposal exists without matching completed execution for that tool
    if (mode === "LIVE_SESSION") {
      const proposed = [...liveEvents].reverse().find((e) => e.event_type === "tool.proposed");
      if (!proposed?.tool_id) return null;
      const executed = executions.some(
        (ex) => ex.tool_id === proposed.tool_id && (ex.status === "COMPLETED" || ex.exit_code === 0),
      );
      return {
        tool: proposed.tool_id,
        reason: "Live tool proposal (not an authorization)",
        executed,
        source: "AI-selected" as const,
      };
    }
    const proposal = [...events].reverse().find((e) => e.category === "TOOL_PROPOSAL");
    if (!proposal?.tool_name) return null;
    const executed = executions.some((ex) => ex.tool_id === proposal.tool_name);
    return {
      tool: proposal.tool_name,
      reason: proposal.summary || "Recorded proposal",
      executed,
      source: (proposal.selection_source === "deterministic"
        ? "Deterministic fallback"
        : "AI-selected") as "AI-selected" | "Deterministic fallback",
    };
  }, [mode, liveEvents, events, executions]);

  const lastExec = executions[0] || null;

  return (
    <section className="panel followup-panel" data-testid="followup-panel">
      <div className="panel-h">
        <span>Follow-up Analysis</span>
        <span className="pill">Recommendation ≠ execution</span>
      </div>
      <div className="panel-b followup-grid">
        <div className="followup-cell">
          <span className="followup-label">Original finding</span>
          <strong>{original?.title || "No finding selected"}</strong>
          {original ? (
            <span className="meta-line">
              {original.source} · {original.id}
            </span>
          ) : null}
        </div>
        <div className="followup-cell">
          <span className="followup-label">Recommended next tool</span>
          <strong>{recommendation?.tool || "—"}</strong>
          <span className="meta-line">{recommendation?.reason || "No recommendation yet"}</span>
          {recommendation ? (
            <span className={`pill ${recommendation.executed ? "ok" : "warn"}`}>
              {recommendation.executed ? "Also executed" : "Not executed"}
            </span>
          ) : null}
        </div>
        <div className="followup-cell">
          <span className="followup-label">Attribution</span>
          <strong>{recommendation?.source || "—"}</strong>
          <span className="meta-line">Model proposal is not an authorization token</span>
        </div>
        <div className="followup-cell">
          <span className="followup-label">Last execution</span>
          <strong>
            {lastExec
              ? `${lastExec.tool_id} · ${lastExec.status || (lastExec.exit_code === 0 ? "COMPLETED" : "—")}`
              : "None"}
          </strong>
          {lastExec?.observation_id ? (
            <span className="meta-line">obs {lastExec.observation_id}</span>
          ) : (
            <span className="meta-line">No new evidence from follow-up</span>
          )}
        </div>
      </div>
    </section>
  );
}
