import { useState } from "react";
import { useCommandCenter } from "../state/CommandCenterContext";

export function AssessmentControls() {
  const {
    mode,
    setMode,
    prepare,
    startReplay,
    stopReplay,
    replaying,
    status,
    refresh,
    runLiveSeededCycle,
    runLiveAgenticCycle,
    cancelLive,
    liveSessionId,
    liveSessionStatus,
    agentWorking,
  } = useCommandCenter();
  const [msg, setMsg] = useState("");
  const [busy, setBusy] = useState(false);

  function brief(result: unknown): string {
    const r = (result || {}) as Record<string, unknown>;
    const session = (r.session || {}) as Record<string, unknown>;
    const status = session.status || r.mode || r.session_id || r.error;
    return status ? String(status) : r.ok === false ? "failed" : "ok";
  }

  const gateOpen = Boolean(status?.live_authorization?.live_scan_gate_open);
  const sessionStatus = String(liveSessionStatus?.status || "idle");
  const runBlocked = busy || agentWorking;

  return (
    <section
      className={`panel assessment-controls assessment-controls-wide ${mode === "LIVE_SESSION" ? "live-mode" : ""}`}
      id="assessment-controls"
    >
      <div className="panel-h">
        <span>Controls</span>
        <span className={`pill ${mode === "LIVE_SESSION" ? "warn" : "ok"}`}>
          {mode === "LIVE_SESSION" ? "LIVE" : "REPLAY"}
        </span>
      </div>
      <div className="panel-b assessment-controls-body">
        <div className="control-grid">
          <div className="control-block">
            <label className="control-label">Mode</label>
            <div className="mode-toggle">
              <button
                type="button"
                className={`btn ${mode === "RECORDED_PILOT_REPLAY" ? "" : "ghost"}`}
                onClick={() => setMode("RECORDED_PILOT_REPLAY")}
              >
                Replay
              </button>
              <button
                type="button"
                className={`btn ${mode === "LIVE_SESSION" ? "" : "ghost"}`}
                onClick={() => setMode("LIVE_SESSION")}
              >
                Live lab
              </button>
            </div>
          </div>

          {mode === "LIVE_SESSION" ? (
            <>
              <div className="control-block">
                <label className="control-label">Lab</label>
                <div className="status-chips">
                  <span className={`pill ${gateOpen ? "ok" : "bad"}`}>
                    SCAN {gateOpen ? "ON" : "OFF"}
                  </span>
                  <span className={`pill ${agentWorking ? "live" : ""}`}>{sessionStatus}</span>
                  {liveSessionId ? <span className="pill">SESSION</span> : null}
                </div>
              </div>

              <div className="control-block">
                <label className="control-label">Agent</label>
                <div className="btn-row">
                  <button
                    type="button"
                    className="btn"
                    disabled={runBlocked}
                    onClick={async () => {
                      setBusy(true);
                      try {
                        setMsg(brief(await runLiveAgenticCycle()));
                      } finally {
                        setBusy(false);
                      }
                    }}
                  >
                    {agentWorking ? "Running…" : "Run agent"}
                  </button>
                  <button
                    type="button"
                    className="btn ghost"
                    disabled={runBlocked}
                    onClick={async () => {
                      setBusy(true);
                      try {
                        setMsg(brief(await runLiveSeededCycle()));
                      } finally {
                        setBusy(false);
                      }
                    }}
                  >
                    Single tool
                  </button>
                  <button
                    type="button"
                    className="btn danger"
                    disabled={!liveSessionId || busy}
                    onClick={async () => {
                      setBusy(true);
                      try {
                        setMsg(brief(await cancelLive()));
                      } finally {
                        setBusy(false);
                      }
                    }}
                  >
                    Stop
                  </button>
                </div>
              </div>
            </>
          ) : (
            <div className="control-block">
              <label className="control-label">Replay</label>
              <div className="btn-row">
                <button type="button" className="btn" onClick={() => void refresh()}>
                  Refresh
                </button>
                <button
                  type="button"
                  className="btn ghost"
                  onClick={async () => setMsg(brief(await prepare()))}
                >
                  Prepare
                </button>
                <button type="button" className="btn" disabled={replaying} onClick={() => startReplay()}>
                  Play
                </button>
                <button type="button" className="btn ghost" disabled={!replaying} onClick={stopReplay}>
                  Stop
                </button>
              </div>
            </div>
          )}
        </div>

        {msg ? <p className="meta-line">{msg}</p> : null}
      </div>
    </section>
  );
}
