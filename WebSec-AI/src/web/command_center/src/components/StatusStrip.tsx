import { useCommandCenter } from "../state/CommandCenterContext";

export function StatusStrip() {
  const { status, assessment, mode, liveSessionId, liveSessionStatus, findings, tools, toolRuntime } =
    useCommandCenter();
  const liveAuth = Boolean(status?.live_authorization?.live_session_authorized);
  const gateOpen = Boolean(status?.live_authorization?.live_scan_gate_open);
  const target =
    mode === "LIVE_SESSION"
      ? "http://127.0.0.1:3000"
      : assessment?.target_recorded || "http://127.0.0.1:3000";
  const done = tools.filter((t) => {
    const st = String(toolRuntime[String(t.tool_id)] || t.status);
    return st === "COMPLETED";
  }).length;
  const candidates =
    (findings.SCANNER_ALERT?.n ?? 0) +
    (findings.CANDIDATE?.n ?? 0) +
    (findings.CORROBORATED?.n ?? 0);
  const confirmed = findings.CONFIRMED?.n ?? 0;
  const sessionLabel =
    mode === "LIVE_SESSION"
      ? liveSessionStatus?.status || (liveSessionId ? "READY" : "NO SESSION")
      : assessment?.status || "—";

  return (
    <section className="status-strip" aria-label="Assessment summary">
      <div className="kpi">
        <span className="kpi-label">Target</span>
        <strong className="kpi-value mono">{target}</strong>
      </div>
      <div className="kpi">
        <span className="kpi-label">Mode</span>
        <strong className={`kpi-value ${mode === "LIVE_SESSION" ? "warn" : ""}`}>
          {mode === "LIVE_SESSION" ? "Live" : "Replay"}
        </strong>
      </div>
      <div className="kpi">
        <span className="kpi-label">Session</span>
        <strong className="kpi-value">{sessionLabel}</strong>
      </div>
      <div className="kpi">
        <span className="kpi-label">Auth / Gate</span>
        <strong className={`kpi-value ${liveAuth && gateOpen ? "ok" : "warn"}`}>
          {liveAuth ? "Authorized" : "No auth"} · {gateOpen ? "Gate on" : "Gate off"}
        </strong>
      </div>
      <div className="kpi">
        <span className="kpi-label">Tools done</span>
        <strong className="kpi-value">
          {done}/{tools.length || 0}
        </strong>
      </div>
      <div className="kpi">
        <span className="kpi-label">Findings</span>
        <strong className="kpi-value">
          {candidates} alerts · {confirmed} confirmed
        </strong>
      </div>
    </section>
  );
}
