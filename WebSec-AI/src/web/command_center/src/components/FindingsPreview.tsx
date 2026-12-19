import { useMemo } from "react";
import { scannerOf, titleOf, uniqueFindings } from "../lib/engagement";
import { useCommandCenter } from "../state/CommandCenterContext";

export function FindingsPreview() {
  const { findings, setView } = useCommandCenter();
  const unique = useMemo(() => uniqueFindings(findings), [findings]);
  const top = useMemo(
    () =>
      unique.slice(0, 8).map(({ finding, bucket }) => ({
        title: titleOf(finding, "Finding"),
        scanner: scannerOf(finding),
        bucket: bucket.replaceAll("_", " "),
      })),
    [unique],
  );

  const counts = [
    ["Unique", unique.length],
    ["Review", findings.HUMAN_REVIEW_REQUIRED?.n ?? 0],
    ["Corroborated", findings.CORROBORATED?.n ?? 0],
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
