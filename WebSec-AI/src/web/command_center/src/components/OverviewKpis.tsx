import { useCommandCenter } from "../state/CommandCenterContext";
import { isToolOnline } from "../lib/toolStatus";

export function OverviewKpis() {
  const { tools, toolRuntime, findings } = useCommandCenter();

  const toolsOnline = tools.filter((t) => {
    const id = String(t.tool_id);
    return isToolOnline(t, String(toolRuntime[id] || t.status || ""));
  }).length;

  // Findings detected = scanner-reported + candidates — never CONFIRMED
  const findingsDetected =
    (findings.SCANNER_ALERT?.n ?? 0) +
    (findings.CANDIDATE?.n ?? 0) +
    (findings.CORROBORATED?.n ?? 0);

  const needsReview = findings.HUMAN_REVIEW_REQUIRED?.n ?? 0;
  const confirmed = findings.CONFIRMED?.n ?? 0;

  const cards = [
    { id: "tools", label: "Tools Online", value: toolsOnline, tone: toolsOnline > 0 ? "ok" : "warn" },
    { id: "findings", label: "Findings Detected", value: findingsDetected, tone: "" },
    { id: "review", label: "Needs Human Review", value: needsReview, tone: needsReview > 0 ? "warn" : "" },
    {
      id: "confirmed",
      label: "Confirmed Vulnerabilities",
      value: confirmed,
      tone: confirmed > 0 ? "bad" : "ok",
      hint: "Human verification only",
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
