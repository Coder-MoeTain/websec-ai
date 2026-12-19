import { useEffect, useMemo, useState } from "react";
import { fetchStats } from "../api/client";
import { assetInventory, coverageRows, severityOf, titleOf, uniqueFindings } from "../lib/engagement";
import { useCommandCenter } from "../state/CommandCenterContext";

function severityBucket(raw: string): string {
  const s = raw.toLowerCase();
  if (s.includes("critical")) return "Critical";
  if (s.includes("high")) return "High";
  if (s.includes("medium")) return "Medium";
  if (s.includes("low")) return "Low";
  if (s.includes("info")) return "Info";
  return "Unspecified";
}

export function DashboardEngagement() {
  const { findings, executions, tools, events, setView, assessment } = useCommandCenter();
  const [stats, setStats] = useState<Record<string, unknown> | null>(null);
  const unique = useMemo(() => uniqueFindings(findings), [findings]);
  useEffect(() => {
    void fetchStats()
      .then(setStats)
      .catch(() => undefined);
  }, []);
  const assets = useMemo(() => assetInventory(findings, "http://127.0.0.1:3000"), [findings]);
  const coverage = useMemo(() => coverageRows(tools, findings, executions), [tools, findings, executions]);
  const ran = coverage.filter((row) => row.executions > 0).length;
  const severity = useMemo(() => {
    const counts = new Map<string, number>();
    for (const { finding } of unique) {
      const key = severityBucket(severityOf(finding));
      counts.set(key, (counts.get(key) || 0) + 1);
    }
    return ["Critical", "High", "Medium", "Low", "Info", "Unspecified"]
      .map((label) => ({ label, n: counts.get(label) || 0 }))
      .filter((row) => row.n > 0 || ["High", "Medium", "Low"].includes(row.label));
  }, [unique]);
  const maxSev = Math.max(1, ...severity.map((row) => row.n));

  return (
    <div className="dashboard-engagement" data-testid="dashboard-engagement">
      <section className="panel">
        <div className="panel-h">
          <span>Finding severity</span>
          <button type="button" className="btn ghost compact" onClick={() => setView("findings")}>
            Open findings
          </button>
        </div>
        <div className="panel-b">
          <div className="severity-bars">
            {severity.map((row) => (
              <div key={row.label} className="severity-bar">
                <span>{row.label}</span>
                <div className="severity-track">
                  <i style={{ width: `${(row.n / maxSev) * 100}%` }} />
                </div>
                <strong>{row.n}</strong>
              </div>
            ))}
          </div>
          <p className="meta-line">
            Unique recorded findings: {Number(stats?.n_findings_unique ?? unique.length)}. Scanner alerts are not confirmed truth.
            Confirmed: {Number(stats?.n_confirmed ?? 0)}.
          </p>
        </div>
      </section>
      <section className="panel">
        <div className="panel-h">
          <span>Lab coverage</span>
          <button type="button" className="btn ghost compact" onClick={() => setView("coverage")}>
            Open coverage
          </button>
        </div>
        <div className="panel-b">
          <div className="coverage-meter">
            <div className="coverage-meter-fill" style={{ width: `${tools.length ? (ran / tools.length) * 100 : 0}%` }} />
          </div>
          <p className="meta-line">
            {ran}/{tools.length || 0} catalog tools have a recorded execution. Assets with findings: {assets.length}.
          </p>
          <p className="meta-line">Current task: {assessment?.assessment_id || "—"}</p>
        </div>
      </section>
      <section className="panel">
        <div className="panel-h">
          <span>Recent findings</span>
        </div>
        <div className="panel-b">
          <ul className="simple-list">
            {unique.slice(0, 6).map(({ finding }) => (
              <li key={String(finding.normalized_finding_id || finding.finding_id || titleOf(finding, "finding"))}>
                <div className="simple-list-title">{titleOf(finding, "finding")}</div>
                <div className="meta-line">
                  {severityOf(finding)} · {String(finding.scanner || finding.scanner_source || "—")}
                </div>
              </li>
            ))}
          </ul>
          {!unique.length ? <p className="empty-state">No findings loaded yet.</p> : null}
        </div>
      </section>
      <section className="panel">
        <div className="panel-h">
          <span>Recent tool executions</span>
          <button type="button" className="btn ghost compact" onClick={() => setView("executions")}>
            Open executions
          </button>
        </div>
        <div className="panel-b">
          <ul className="simple-list">
            {executions.slice(0, 6).map((ex) => (
              <li key={ex.execution_id}>
                <div className="simple-list-title">{ex.tool_id}</div>
                <div className="meta-line">
                  {ex.execution_id} · exit {ex.exit_code ?? "—"}
                </div>
              </li>
            ))}
          </ul>
          {!executions.length ? <p className="empty-state">No recorded executions.</p> : null}
          <p className="meta-line">Timeline events: {events.length}</p>
          <p className="meta-line">
            Backend stats: assets {String(stats?.n_assets ?? "—")} · tools {String(stats?.n_tools ?? tools.length)} · workspace files{" "}
            {String(stats?.n_workspace_files ?? "—")}
          </p>
          <ul className="simple-list" data-testid="dashboard-recent-activity">
            {events.slice(0, 5).map((ev) => (
              <li key={ev.event_id}>
                <div className="simple-list-title">{ev.summary}</div>
              </li>
            ))}
          </ul>
        </div>
      </section>
    </div>
  );
}
