import { useEffect, useRef } from "react";
import { useCommandCenter } from "../state/CommandCenterContext";
import { describeLiveEvent, toolLabel } from "../lib/liveActivity";

export function AgentWorkingBanner() {
  const { agentWorking, agentCurrentTool, liveSessionStatus, liveEvents, cancelLive } =
    useCommandCenter();
  const listRef = useRef<HTMLOListElement>(null);

  const steps = liveEvents.slice(-8).map(describeLiveEvent);
  const latest = steps[steps.length - 1];

  useEffect(() => {
    const el = listRef.current;
    if (el) el.scrollTop = el.scrollHeight;
  }, [latest?.id, steps.length]);

  if (!agentWorking) return null;
  const tool = toolLabel(agentCurrentTool);
  const progress =
    typeof liveSessionStatus?.progress_percent === "number"
      ? liveSessionStatus.progress_percent
      : null;
  const pct = progress == null ? 35 : Math.max(6, Math.min(100, progress));
  const headline = latest?.text || "Starting the lab agent";

  return (
    <div className="agent-working-banner" data-testid="agent-working-banner" role="status">
      <span className="agent-pulse" aria-hidden />
      <div className="agent-working-copy">
        <strong>Agent working</strong>
        <span className="agent-now">
          {headline}
          {tool && !headline.includes(tool) ? ` · ${tool}` : ""}
          {progress != null ? ` · ${progress}%` : ""}
        </span>
        <div
          className={`agent-progress ${progress == null ? "indeterminate" : ""}`}
          role="progressbar"
          aria-valuemin={0}
          aria-valuemax={100}
          aria-valuenow={progress ?? undefined}
        >
          <span style={{ width: `${pct}%` }} />
        </div>
        <ol className="agent-step-list" data-testid="agent-live-steps" ref={listRef}>
          {steps.length ? (
            steps.map((step) => (
              <li key={step.id}>
                {step.time ? <time>{step.time}</time> : null}
                <span>{step.text}</span>
              </li>
            ))
          ) : (
            <li>
              <span>Starting the lab agent</span>
            </li>
          )}
        </ol>
      </div>
      <button type="button" className="btn danger" onClick={() => void cancelLive()}>
        Stop
      </button>
    </div>
  );
}
