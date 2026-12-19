import { useCommandCenter } from "../state/CommandCenterContext";
import { describeLiveEvent } from "../lib/liveActivity";
import { isToolOnline } from "../lib/toolStatus";

export function OverviewKpis() {
  const { tools, toolRuntime, findings, agentWorking, liveEvents } =
    useCommandCenter();

  const toolsOnline = tools.filter((t) => {
    const id = String(t.tool_id);
    return isToolOnline(t, String(toolRuntime[id] || t.status || ""));
  }).length;

  const findingsDetected =
    (findings.SCANNER_ALERT?.n ?? 0) +
    (findings.CANDIDATE?.n ?? 0) +
    (findings.CORROBORATED?.n ?? 0);

  const cards = [
    {
      id: "agent",
      label: "Agent",
      value: agentWorking ? "WORKING" : "IDLE",
      tone: agentWorking ? "live" : "ok",
      hint: agentWorking
        ? (liveEvents.length
            ? describeLiveEvent(liveEvents[liveEvents.length - 1]).text
            : "Starting the lab agent")
        : "Ready",
    },
    { id: "tools", label: "Tools online", value: toolsOnline, tone: toolsOnline > 0 ? "ok" : "warn" },
    { id: "findings", label: "Findings", value: findingsDetected, tone: "" },
    {
      id: "review",
      label: "Live events",
      value: liveEvents.length,
      tone: agentWorking ? "live" : "",
    },
  ] as const;

  return (
    <section className="kpi-grid" aria-label="Operations summary" data-testid="overview-kpis">
      {cards.map((c) => (
        <div key={c.id} className={`kpi-card ${c.tone}`} data-testid={`kpi-${c.id}`}>
          <span className="kpi-card-label">{c.label}</span>
          <strong className="kpi-card-value">{c.value}</strong>
          {"hint" in c && c.hint ? <span className="kpi-card-hint">{c.hint}</span> : null}
        </div>
      ))}
    </section>
  );
}
