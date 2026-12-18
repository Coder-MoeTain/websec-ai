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
    beginLiveSession,
    runLiveSeededCycle,
    runLiveAgenticCycle,
    cancelLive,
    liveSessionId,
    liveSessionStatus,
  } = useCommandCenter();
  const [msg, setMsg] = useState<string>("");
  const [approvalRef, setApprovalRef] = useState("CC-LIVE-USER-APPROVAL-127.0.0.1:3000");
  const [confirmLive, setConfirmLive] = useState(false);
  const [busy, setBusy] = useState(false);

  const liveAuth = Boolean(
    status?.live_authorization?.live_session_authorized ||
      liveSessionStatus?.live_session_authorized,
  );
  const gateOpen = Boolean(status?.live_authorization?.live_scan_gate_open);
  const sessionStatus = String(liveSessionStatus?.status || "—");
  const authBound =
    Boolean(liveSessionId) &&
    ["AUTHORIZED", "RUNNING", "COMPLETED", "BLOCKED"].includes(sessionStatus);

  const runDisabledReason = !liveSessionId
    ? "Create and bind a live session first"
    : !authBound && sessionStatus === "CREATED"
      ? "Authorization not bound yet"
      : !gateOpen
        ? "Live scan gate is closed (WEBSEC_CC_ALLOW_LIVE_SCAN=0)"
        : busy
          ? "Operation in progress"
          : "";

  const cancelDisabledReason = !liveSessionId
    ? "No live session to cancel"
    : busy
      ? "Operation in progress"
      : "";

  return (
    <section
      className={`panel assessment-controls assessment-controls-wide ${mode === "LIVE_SESSION" ? "live-mode" : ""}`}
      id="assessment-controls"
    >
      <div className="panel-h">
        <span>ASSESSMENT CONTROLS</span>
        <span className={`pill ${mode === "LIVE_SESSION" ? "warn" : "ok"}`}>{mode}</span>
      </div>
      <div className="panel-b assessment-controls-body">
        <div className="control-grid">
          <div className="control-block">
            <label className="control-label">1. Mode</label>
            <div className="mode-toggle">
              <button
                type="button"
                className={`btn ${mode === "RECORDED_PILOT_REPLAY" ? "" : "ghost"}`}
                onClick={() => setMode("RECORDED_PILOT_REPLAY")}
              >
                RECORDED PILOT REPLAY
              </button>
              <button
                type="button"
                className={`btn ${mode === "LIVE_SESSION" ? "" : "ghost"}`}
                onClick={() => setMode("LIVE_SESSION")}
              >
                LIVE SESSION
              </button>
            </div>
          </div>

          {mode === "LIVE_SESSION" ? (
            <>
              <div className="control-block">
                <label className="control-label" htmlFor="cc-live-approval-ref">
                  2. Approval reference
                </label>
                <input
                  id="cc-live-approval-ref"
                  className="field"
                  value={approvalRef}
                  onChange={(e) => setApprovalRef(e.target.value)}
                  placeholder="Fresh session approval ref (do not reuse pilot)"
                />
              </div>

              <div className="control-block">
                <label className="control-label">3. Bind authorization</label>
                <div className="btn-row">
                  <button
                    type="button"
                    className="btn"
                    disabled={busy || approvalRef.trim().length < 3}
                    title={
                      approvalRef.trim().length < 3
                        ? "Approval ref must be at least 3 characters"
                        : "Creates session and binds default lab authorization_v1"
                    }
                    onClick={() => setConfirmLive(true)}
                  >
                    Create + bind…
                  </button>
                  <button type="button" className="btn ghost" onClick={() => void refresh()}>
                    Refresh
                  </button>
                </div>
              </div>

              <div className="control-block">
                <label className="control-label">4. Status</label>
                <div className="status-chips">
                  <span className={`pill ${authBound ? "ok" : "warn"}`}>
                    {authBound ? "AUTH BOUND" : "AUTH OPEN"}
                  </span>
                  <span className={`pill ${gateOpen ? "ok" : "bad"}`}>
                    SCAN {gateOpen ? "ON" : "OFF"}
                  </span>
                  <span className="pill">{sessionStatus}</span>
                </div>
              </div>

              <div className="control-block">
                <label className="control-label">5. Run</label>
                <div className="btn-row">
                  <button
                    type="button"
                    className="btn"
                    disabled={Boolean(runDisabledReason)}
                    title={runDisabledReason || "Start seeded cycle"}
                    onClick={async () => {
                      setBusy(true);
                      try {
                        setMsg(JSON.stringify(await runLiveSeededCycle(), null, 2));
                      } finally {
                        setBusy(false);
                      }
                    }}
                  >
                    Run seeded cycle
                  </button>
                  <button
                    type="button"
                    className="btn"
                    disabled={Boolean(runDisabledReason)}
                    title={
                      runDisabledReason ||
                      "Full agentic: FROZEN planner → LIVE scanners → report (lab only)"
                    }
                    onClick={async () => {
                      setBusy(true);
                      try {
                        setMsg(JSON.stringify(await runLiveAgenticCycle(), null, 2));
                      } finally {
                        setBusy(false);
                      }
                    }}
                  >
                    Run agentic assessment
                  </button>
                  <button
                    type="button"
                    className="btn danger"
                    disabled={Boolean(cancelDisabledReason)}
                    title={cancelDisabledReason || "Cancel session"}
                    onClick={async () => {
                      setBusy(true);
                      try {
                        setMsg(JSON.stringify(await cancelLive(), null, 2));
                      } finally {
                        setBusy(false);
                      }
                    }}
                  >
                    Cancel
                  </button>
                </div>
                {runDisabledReason ? (
                  <p className="meta-line warn-text">Disabled: {runDisabledReason}</p>
                ) : null}
              </div>
            </>
          ) : (
            <div className="control-block">
              <label className="control-label">Actions</label>
              <div className="btn-row">
                <button type="button" className="btn" onClick={() => void refresh()}>
                  Refresh
                </button>
                <button
                  type="button"
                  className="btn ghost"
                  onClick={async () => setMsg(JSON.stringify(await prepare(), null, 2))}
                >
                  Prepare
                </button>
                <button type="button" className="btn" disabled={replaying} onClick={() => startReplay()}>
                  Replay
                </button>
                <button type="button" className="btn ghost" disabled={!replaying} onClick={stopReplay}>
                  Stop
                </button>
              </div>
            </div>
          )}
        </div>

        {confirmLive ? (
          <div className="finding-card confirm-card">
            <p>
              Bind live auth for <strong>http://127.0.0.1:3000/</strong> only (no auto-scan).
            </p>
            <div className="btn-row">
              <button
                type="button"
                className="btn danger"
                disabled={busy}
                onClick={async () => {
                  setBusy(true);
                  try {
                    const r = await beginLiveSession(approvalRef.trim());
                    setMsg(JSON.stringify(r, null, 2));
                    setConfirmLive(false);
                  } finally {
                    setBusy(false);
                  }
                }}
              >
                Confirm
              </button>
              <button type="button" className="btn ghost" onClick={() => setConfirmLive(false)}>
                Cancel
              </button>
            </div>
          </div>
        ) : null}

        {msg ? (
          <pre className="terminal compact-terminal" aria-label="Action result">
            {msg}
          </pre>
        ) : null}
      </div>
    </section>
  );
}
