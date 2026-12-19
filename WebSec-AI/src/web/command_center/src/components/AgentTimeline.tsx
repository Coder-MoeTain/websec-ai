import { useMemo, useState } from "react";
import { useCommandCenter } from "../state/CommandCenterContext";
import { describeLiveEvent, toolLabel } from "../lib/liveActivity";
import type { AgentEvent, LiveEvent } from "../types";

type TimelineRow = {
  id: string;
  title: string;
  tool: string | null;
  status: string;
  attribution: "AI-selected" | "Deterministic fallback" | "Human-selected" | null;
  time: string;
  raw: AgentEvent | LiveEvent | Record<string, unknown>;
};

function shortTitle(category: string, summary: string, tool: string | null): string {
  const c = category.toUpperCase();
  const t = tool || "";
  if (c.includes("TOOL_PROPOSAL") || c.includes("TOOL.PROPOSED")) return t ? `AI selected ${prettyTool(t)}` : "AI tool proposal";
  if (c.includes("EXECUTION") && (summary.toLowerCase().includes("complet") || c.includes("COMPLETED"))) {
    return t ? `${prettyTool(t)} completed` : "Tool completed";
  }
  if (c.includes("EXECUTION") || c.includes("EXECUTION_STARTED") || c.includes("TOOL.EXECUTION")) {
    return t ? `${prettyTool(t)} started` : "Tool execution";
  }
  if (c.includes("FALLBACK") || summary.toLowerCase().includes("fallback")) {
    return t ? `${prettyTool(t)} via fallback` : "Deterministic fallback";
  }
  if (c.includes("OBSERVATION") || c.includes("EVIDENCE")) return "Evidence saved";
  if (c.includes("RECHECK")) return t ? `Recheck via ${prettyTool(t)}` : "Finding recheck";
  if (c.includes("FINDING")) return "Findings updated";
  if (c.includes("AUTHORIZATION")) return t ? `Authorization · ${prettyTool(t)}` : "Authorization check";
  if (c.includes("BLOCK")) return "Blocked";
  if (c.includes("ERROR") || c.includes("FAIL")) return t ? `${prettyTool(t)} failed` : "Error";
  // Fall back to first clause of summary, trimmed
  const short = summary.split(/[.(]/)[0]?.trim() || category;
  return short.length > 64 ? `${short.slice(0, 61)}…` : short;
}

function prettyTool(id: string): string {
  return toolLabel(id);
}

function attributionOf(e: {
  selection_source?: string | null;
  category?: string;
  event_type?: string;
  summary?: string;
}): TimelineRow["attribution"] {
  const src = String(e.selection_source || "").toLowerCase();
  const blob = `${e.category || ""} ${e.event_type || ""} ${e.summary || ""}`.toLowerCase();
  if (src.includes("human") || blob.includes("human-selected")) return "Human-selected";
  if (src.includes("deterministic") || blob.includes("fallback") || blob.includes("deterministic")) {
    return "Deterministic fallback";
  }
  if (
    blob.includes("tool_proposal") ||
    blob.includes("tool.proposed") ||
    blob.includes("proposed") ||
    src.includes("llm") ||
    src.includes("model")
  ) {
    return "AI-selected";
  }
  return null;
}

function statusOf(e: { ok?: boolean; category?: string; event_type?: string; summary?: string }): string {
  const blob = `${e.category || ""} ${e.event_type || ""}`.toUpperCase();
  if (e.ok === false || blob.includes("FAIL") || blob.includes("REJECT") || blob.includes("BLOCK")) return "Failed";
  if (blob.includes("COMPLETED") || blob.includes("OBSERVATION") || blob.includes("APPROVED")) return "OK";
  if (blob.includes("STARTED") || blob.includes("RUNNING") || blob.includes("PROPOSAL")) return "Info";
  return "Info";
}

export function AgentTimeline() {
  const { events, liveEvents, mode, executions, agentWorking } = useCommandCenter();
  const [activeId, setActiveId] = useState<string | null>(null);

  const rows = useMemo((): TimelineRow[] => {
    if (mode === "LIVE_SESSION") {
      return liveEvents.map((e) => {
        const tool = e.tool_id || null;
        const described = describeLiveEvent(e);
        return {
          id: e.event_id,
          title: described.text,
          tool,
          status: statusOf({ event_type: e.event_type, summary: String(e.payload?.reason || e.payload?.error || "") }),
          attribution: attributionOf({ event_type: e.event_type, summary: String(e.payload?.note || "") }),
          time: described.time || (e.timestamp ? e.timestamp.replace("T", " ").slice(0, 19) : "Time not recorded"),
          raw: e,
        };
      });
    }
    return events.map((e) => ({
      id: e.event_id,
      title: shortTitle(e.category, e.summary, e.tool_name || null),
      tool: e.tool_name || null,
      status: statusOf(e),
      attribution: attributionOf(e),
      time: e.timestamp ? e.timestamp.replace("T", " ").slice(0, 19) : "Time not recorded",
      raw: e,
    }));
  }, [events, liveEvents, mode]);

  const active = rows.find((r) => r.id === activeId) || null;
  const activeExec =
    active && "execution_id" in active.raw && active.raw.execution_id
      ? executions.find((ex) => ex.execution_id === active.raw.execution_id)
      : null;

  return (
    <section
      className={`panel timeline-panel ${agentWorking ? "timeline-live" : ""}`}
      data-testid="agent-timeline"
    >
      <div className="panel-h">
        <span>Agent activity</span>
        <span className={`pill ${agentWorking ? "live" : ""}`}>
          {agentWorking
            ? describeLiveEvent(liveEvents[liveEvents.length - 1] || {
                event_id: "pending",
                seq: 0,
                session_id: "",
                timestamp: "",
                event_type: "agent.state_changed",
                payload: { message: "Starting the lab agent" },
                source: "LIVE_SESSION",
                recorded: false,
              }).text
            : mode === "LIVE_SESSION"
              ? `${liveEvents.length} events`
              : `${events.length} events`}
        </span>
      </div>
      <div className="panel-b">
        {rows.length ? (
          <ul className="timeline-clean">
            {[...rows].reverse().map((e) => (
              <li key={e.id}>
                <button
                  type="button"
                  className={`timeline-item ${activeId === e.id ? "active" : ""}`}
                  onClick={() => setActiveId(activeId === e.id ? null : e.id)}
                >
                  <span className={`timeline-dot ${e.status === "Failed" ? "bad" : e.status === "OK" ? "ok" : ""}`} />
                  <div className="timeline-body">
                    <div className="timeline-title">{e.title}</div>
                    <div className="meta-line">
                      {e.tool ? <span>{prettyTool(e.tool)} · </span> : null}
                      <span className={`pill compact-pill ${e.status === "Failed" ? "bad" : e.status === "OK" ? "ok" : ""}`}>
                        {e.status}
                      </span>
                      {e.attribution ? <span className="pill compact-pill">{e.attribution}</span> : null}
                    </div>
                    <div className="meta-line">{e.time}</div>
                  </div>
                </button>
              </li>
            ))}
          </ul>
        ) : (
          <p className="empty-state">
            {agentWorking ? "Starting the lab agent…" : mode === "LIVE_SESSION" ? "No live events yet." : "No events yet."}
          </p>
        )}

        {active ? (
          <aside className="detail-drawer" data-testid="timeline-detail-drawer">
            <div className="panel-h">
              <span>Event detail</span>
              <button type="button" className="btn ghost compact" onClick={() => setActiveId(null)}>
                Close
              </button>
            </div>
            <dl className="kv-list compact-kv">
              <div>
                <dt>Title</dt>
                <dd>{active.title}</dd>
              </div>
              <div>
                <dt>Time</dt>
                <dd>{active.time}</dd>
              </div>
              <div>
                <dt>Attribution</dt>
                <dd>{active.attribution || "NOT RECORDED"}</dd>
              </div>
              {"summary" in active.raw ? (
                <div>
                  <dt>Summary</dt>
                  <dd>{String((active.raw as AgentEvent).summary)}</dd>
                </div>
              ) : null}
              {"execution_id" in active.raw && (active.raw as AgentEvent).execution_id ? (
                <div>
                  <dt>Execution</dt>
                  <dd>
                    <code>{String((active.raw as AgentEvent).execution_id)}</code>
                  </dd>
                </div>
              ) : null}
              {"observation_id" in active.raw && (active.raw as AgentEvent).observation_id ? (
                <div>
                  <dt>Observation</dt>
                  <dd>
                    <code>{String((active.raw as AgentEvent).observation_id)}</code>
                  </dd>
                </div>
              ) : null}
              {activeExec?.artifact_sha256 ? (
                <div>
                  <dt>Artifact</dt>
                  <dd>
                    <code>{activeExec.artifact_sha256.slice(0, 12)}</code>
                  </dd>
                </div>
              ) : null}
            </dl>
          </aside>
        ) : null}
      </div>
    </section>
  );
}
