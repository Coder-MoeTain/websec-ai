import { useMemo } from "react";
import { useCommandCenter } from "../state/CommandCenterContext";

const STAGES = [
  { id: "session", label: "SESSION" },
  { id: "auth", label: "AUTH" },
  { id: "tool", label: "TOOL" },
  { id: "exec", label: "EXEC" },
  { id: "obs", label: "OBS" },
  { id: "evidence", label: "EVIDENCE" },
  { id: "review", label: "REVIEW" },
] as const;

type StageId = (typeof STAGES)[number]["id"];

function stageDone(
  id: StageId,
  opts: {
    liveSessionId: string | null;
    liveAuthorized: boolean;
    hasTool: boolean;
    hasExec: boolean;
    hasObs: boolean;
    hasEvidence: boolean;
    hasFindings: boolean;
  },
): boolean {
  switch (id) {
    case "session":
      return Boolean(opts.liveSessionId);
    case "auth":
      return opts.liveAuthorized;
    case "tool":
      return opts.hasTool;
    case "exec":
      return opts.hasExec;
    case "obs":
      return opts.hasObs;
    case "evidence":
      return opts.hasEvidence;
    case "review":
      return opts.hasFindings;
    default:
      return false;
  }
}

export function WorkflowStatus() {
  const {
    mode,
    liveSessionId,
    liveSessionStatus,
    liveEvents,
    events,
    selectedTool,
    executions,
    evidence,
    findings,
    assessment,
  } = useCommandCenter();

  const liveAuthorized = Boolean(
    liveSessionStatus?.live_session_authorized ||
      (liveSessionStatus?.status &&
        ["AUTHORIZED", "RUNNING", "COMPLETED", "BLOCKED"].includes(String(liveSessionStatus.status))),
  );

  const derived = useMemo(() => {
    if (mode === "LIVE_SESSION") {
      const types = new Set(liveEvents.map((e) => e.event_type));
      return {
        hasTool:
          Boolean(selectedTool) ||
          types.has("tool.proposed") ||
          types.has("tool.schema_validated"),
        hasExec:
          types.has("tool.execution_started") ||
          types.has("tool.execution_completed") ||
          types.has("tool.execution_failed") ||
          types.has("tool.execution_blocked") ||
          executions.length > 0,
        hasObs: types.has("observation.created") || liveEvents.some((e) => Boolean(e.observation_id)),
        hasEvidence: Boolean(evidence?.nodes?.length),
        hasFindings: Object.values(findings).some((b) => (b?.n || 0) > 0),
      };
    }
    const cats = new Set(events.map((e) => e.category));
    return {
      hasTool: cats.has("TOOL_PROPOSAL") || Boolean(selectedTool),
      hasExec: cats.has("EXECUTION") || executions.length > 0,
      hasObs: cats.has("OBSERVATION") || events.some((e) => Boolean(e.observation_id)),
      hasEvidence: Boolean(evidence?.nodes?.length),
      hasFindings: Object.values(findings).some((b) => (b?.n || 0) > 0),
    };
  }, [mode, liveEvents, events, selectedTool, executions, evidence, findings]);

  const opts = {
    liveSessionId: mode === "LIVE_SESSION" ? liveSessionId : mode === "RECORDED_PILOT_REPLAY" ? "recorded" : null,
    liveAuthorized: mode === "LIVE_SESSION" ? liveAuthorized : events.some((e) => e.category === "AUTHORIZATION" && e.ok !== false),
    ...derived,
  };

  // Active = first incomplete stage (only after prior done), for subtle highlight
  let activeId: StageId | null = null;
  for (const s of STAGES) {
    if (!stageDone(s.id, opts)) {
      activeId = s.id;
      break;
    }
  }

  return (
    <section className="panel workflow-panel" aria-label="Workflow status">
      <div className="panel-h">
        <span>WORKFLOW</span>
        <span className="pill">{mode === "LIVE_SESSION" ? "LIVE" : "REPLAY"}</span>
      </div>
      <div className="panel-b workflow-track">
        {STAGES.map((s, i) => {
          const done = stageDone(s.id, opts);
          const active = s.id === activeId;
          return (
            <div key={s.id} className="workflow-step-wrap">
              <div
                className={`workflow-step ${done ? "done" : ""} ${active ? "active" : ""}`}
                title={done ? "Completed from backend evidence" : active ? "Waiting for backend evidence" : "Not started"}
              >
                <span className="workflow-dot" />
                <span className="workflow-label">{s.label}</span>
              </div>
              {i < STAGES.length - 1 ? <span className="workflow-arrow" aria-hidden>→</span> : null}
            </div>
          );
        })}
        <p className="meta-line">
          {typeof assessment?.progress_percent === "number"
            ? `Progress ${assessment.progress_percent}%`
            : "Progress: Indeterminate"}
        </p>
      </div>
    </section>
  );
}
