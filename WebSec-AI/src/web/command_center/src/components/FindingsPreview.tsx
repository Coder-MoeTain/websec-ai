import { useMemo } from "react";
import { useCommandCenter } from "../state/CommandCenterContext";

export function FindingsPreview() {
  const { findings, setView } = useCommandCenter();
  const top = useMemo(() => {
    const buckets = ["SCANNER_ALERT", "CANDIDATE", "CORROBORATED", "HUMAN_REVIEW_REQUIRED"] as const;
    const rows: { title: string; scanner: string; bucket: string }[] = [];
    for (const b of buckets) {
      for (const f of findings[b]?.items || []) {
        rows.push({
          title: String(f.normalized_title || f.alert || f.title || f.template_id || "Finding"),
          scanner: String(f.scanner || f.scanner_source || "—"),
          bucket: b.replaceAll("_", " "),
        });
        if (rows.length >= 8) return rows;
      }
    }
    return rows;
  }, [findings]);

  const counts = [
    ["Alerts", findings.SCANNER_ALERT?.n ?? 0],
    ["Candidates", findings.CANDIDATE?.n ?? 0],
    ["Review", findings.HUMAN_REVIEW_REQUIRED?.n ?? 0],
    ["Confirmed", findings.CONFIRMED?.n ?? 0],
  ] as const;

  return (
    <section className="panel">
      <div className="panel-h">
        <span>FINDINGS SNAPSHOT</span>
        <button type="button" className="btn ghost" onClick={() => setView("findings")}>
          Open all
        </button>
      </div>
      <div className="panel-b">
        <div className="count-row">
          {counts.map(([label, n]) => (
            <div key={label} className="count-chip">
              <span>{label}</span>
              <strong>{n}</strong>
            </div>
          ))}
        </div>
        <p className="meta-line">Scanner alerts are not confirmed vulnerabilities.</p>
        {top.length ? (
          <ul className="simple-list">
            {top.map((r, i) => (
              <li key={`${r.title}-${i}`}>
                <div className="simple-list-title">{r.title}</div>
                <div className="meta-line">
                  {r.scanner} · {r.bucket}
                </div>
              </li>
            ))}
          </ul>
        ) : (
          <p className="meta-line">No findings loaded yet. Refresh status or open Findings.</p>
        )}
      </div>
    </section>
  );
}
