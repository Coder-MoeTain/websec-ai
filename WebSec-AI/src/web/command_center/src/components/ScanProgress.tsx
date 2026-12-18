import { useCommandCenter } from "../state/CommandCenterContext";

export function ScanProgress() {
  const { assessment, toolRuntime, elapsedMs, replaying, selectedTool, brain } = useCommandCenter();
  const statuses = Object.values(toolRuntime);
  const completed = statuses.filter((s) => s === "COMPLETED").length;
  const failed = statuses.filter((s) => s === "FAILED").length;
  const blocked = statuses.filter((s) => s === "BLOCKED" || s === "NOT_INSTALLED").length;
  const pct = assessment?.progress_percent;
  const showPct = typeof pct === "number" && Number.isFinite(pct);

  return (
    <section className="panel">
      <div className="panel-h">
        <span>PROGRESS</span>
        <span className="pill">{assessment?.status || "UNKNOWN"}</span>
      </div>
      <div className="panel-b">
        <div className="count-row">
          <div className="count-chip">
            <span>Done</span>
            <strong className="ok">{completed}</strong>
          </div>
          <div className="count-chip">
            <span>Failed</span>
            <strong className="bad">{failed}</strong>
          </div>
          <div className="count-chip">
            <span>Blocked</span>
            <strong className="warn">{blocked}</strong>
          </div>
          <div className="count-chip">
            <span>Alerts</span>
            <strong>{assessment?.candidate_findings ?? "—"}</strong>
          </div>
        </div>
        <p className="meta-line">
          Stage <strong>{brain}</strong>
          {" · "}
          Tool <strong>{selectedTool || "—"}</strong>
          {" · "}
          Elapsed <strong>{(elapsedMs / 1000).toFixed(1)}s</strong>
          {replaying ? " (running)" : ""}
        </p>
        <div className="progress-track" aria-label="progress">
          {showPct ? (
            <div style={{ width: `${pct}%`, height: "100%", background: "var(--cyan)" }} />
          ) : (
            <div className="progress-indeterminate" title="No trustworthy percent from backend" />
          )}
        </div>
        <p className="meta-line">
          {showPct
            ? `Backend progress ${pct}%`
            : "Indeterminate — backend did not provide a measurable percentage"}
        </p>
      </div>
    </section>
  );
}
