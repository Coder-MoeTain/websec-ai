import { useCommandCenter } from "../state/CommandCenterContext";
import { toolLabel } from "../lib/liveActivity";

const VIEWS = [
  ["command", "Overview"],
  ["scan", "Live Assessment"],
  ["autonomous", "Autonomous"],
  ["findings", "Findings"],
  ["activity", "Activity Log"],
  ["tools", "Security Tools"],
  ["reports", "Reports"],
] as const;

export function TopNav() {
  const { view, setView, connected, backendError, status, mode, agentWorking, agentCurrentTool } =
    useCommandCenter();
  const liveAuth = Boolean(status?.live_authorization?.live_session_authorized);

  return (
    <header className="topnav">
      <div className="brand">WEBSEC-AI</div>
      <nav className="topnav-links" aria-label="Primary">
        {VIEWS.map(([id, label]) => (
          <button
            key={id}
            type="button"
            className={`nav-btn ${view === id ? "active" : ""}`}
            onClick={() => setView(id)}
          >
            {label}
          </button>
        ))}
        <button
          type="button"
          className={`nav-btn ${view === "settings" ? "active" : ""}`}
          onClick={() => setView("settings")}
        >
          Settings
        </button>
      </nav>
      <div className="nav-spacer" />
      {agentWorking ? (
        <span className="pill live agent-nav-pill" data-testid="nav-agent-working">
          <span className="dot pulse-dot" />
          AGENT{agentCurrentTool ? ` · ${toolLabel(agentCurrentTool)}` : ""}
        </span>
      ) : null}
      <span className={`pill ${connected ? "ok" : "bad"}`}>
        <span className="dot" />
        {connected ? "API" : "OFF"}
      </span>
      <span className={`pill ${liveAuth ? "ok" : "warn"}`}>
        {liveAuth ? "LAB AUTH" : "NO AUTH"}
      </span>
      <span className={`pill ${mode === "LIVE_SESSION" ? "warn" : "ok"}`}>
        {mode === "LIVE_SESSION" ? "LIVE" : "REPLAY"}
      </span>
      {backendError ? (
        <span className="pill bad" title={backendError}>
          ERR
        </span>
      ) : null}
    </header>
  );
}
