import { useMemo, useState } from "react";
import { deleteFinding } from "../api/client";
import { useCommandCenter } from "../state/CommandCenterContext";
import type { Finding } from "../types";

const FILTERS = [
  { key: "ALL", label: "All" },
  { key: "SCANNER_ALERT", label: "Scanner-reported" },
  { key: "CORROBORATED", label: "Corroborated" },
  { key: "HUMAN_REVIEW_REQUIRED", label: "Recheck" },
  { key: "CONFIRMED", label: "Confirmed" },
  { key: "CANDIDATE", label: "Candidate" },
  { key: "REJECTED", label: "Rejected" },
] as const;

function statusLabel(bucketKey: string, f: Finding): string {
  const v = (f.verification_status || f.state || "").toUpperCase();
  if (v.includes("CONFIRM")) return "Confirmed";
  if (v.includes("HUMAN") || bucketKey === "HUMAN_REVIEW_REQUIRED") return "Recheck";
  if (v.includes("CORROBOR") || bucketKey === "CORROBORATED") return "Corroborated";
  if (bucketKey === "SCANNER_ALERT" || v.includes("SCANNER")) return "Scanner-reported";
  if (bucketKey === "CANDIDATE") return "Candidate";
  if (bucketKey === "REJECTED") return "Rejected";
  return bucketKey.replace(/_/g, " ");
}

function statusTone(label: string): string {
  if (label === "Confirmed") return "bad";
  if (label === "Recheck") return "warn";
  if (label === "Corroborated") return "ok";
  return "";
}

function findingIdOf(f: Finding, fallback: string): string {
  return String(
    f.normalized_finding_id || f.finding_id || f.original_finding_id || fallback,
  );
}

export function FindingPanel() {
  const { findings, evidence, setView, refresh, runLiveRecheck, agentWorking } =
    useCommandCenter();
  const [filter, setFilter] = useState<(typeof FILTERS)[number]["key"]>("ALL");
  const [active, setActive] = useState<Finding | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const items = useMemo(() => {
    if (filter === "ALL") {
      const order = ["HUMAN_REVIEW_REQUIRED", "CORROBORATED", "SCANNER_ALERT", "CANDIDATE", "CONFIRMED", "REJECTED"];
      const out: Array<{ f: Finding; bucket: string }> = [];
      for (const key of order) {
        for (const f of findings[key]?.items || []) out.push({ f, bucket: key });
      }
      return out;
    }
    return (findings[filter]?.items || []).map((f) => ({ f, bucket: filter }));
  }, [findings, filter]);

  const confirmed = findings.CONFIRMED?.n ?? 0;

  async function onDelete(f: Finding, fallback: string) {
    const id = findingIdOf(f, fallback);
    if (!id || id.startsWith("row-")) {
      setError("Cannot delete: finding has no stable id.");
      return;
    }
    if (!window.confirm(`Delete finding ${id} from Command Center view?`)) return;
    setBusyId(id);
    setError(null);
    try {
      await deleteFinding(id);
      if (active === f) setActive(null);
      await refresh();
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusyId(null);
    }
  }

  return (
    <section className="panel findings-panel" data-testid="findings-panel">
      <div className="panel-h">
        <span>Findings</span>
        <span className="pill">Confirmed {confirmed}</span>
      </div>
      <div className="panel-b">
        <div className="filter-row">
          {FILTERS.map((b) => (
            <button
              key={b.key}
              type="button"
              className={`btn ghost compact ${filter === b.key ? "active" : ""}`}
              onClick={() => setFilter(b.key)}
            >
              {b.label}
              {b.key !== "ALL" ? ` · ${findings[b.key]?.n ?? 0}` : ""}
            </button>
          ))}
        </div>

        {error ? <p className="empty-state" style={{ color: "var(--danger, #ff3b5c)" }}>{error}</p> : null}

        <ul className="finding-list">
          {items.slice(0, 50).map(({ f, bucket }, i) => {
            const id = findingIdOf(f, `row-${i}`);
            const title = f.normalized_title || f.alert || f.title || f.template_id || id;
            const verify = statusLabel(bucket, f);
            const sev = f.severity || f.original_severity || f.risk || "—";
            const isOpen = active === f;
            return (
              <li key={id + String(i)}>
                <div className={`finding-row-wrap ${isOpen ? "active" : ""}`}>
                  <button
                    type="button"
                    className={`finding-row ${isOpen ? "active" : ""}`}
                    onClick={() => setActive(isOpen ? null : f)}
                  >
                    <div className="finding-row-top">
                      <strong className="finding-title">{title}</strong>
                      <span className={`pill compact-pill ${statusTone(verify)}`}>{verify}</span>
                    </div>
                    <div className="meta-line">
                      <span className="pill compact-pill">{sev}</span>
                      {" · "}
                      {f.endpoint || f.asset || "—"}
                      {" · "}
                      {f.scanner || f.scanner_source || "—"}
                    </div>
                  </button>
                  <button
                    type="button"
                    className="btn danger compact finding-delete"
                    data-testid={`delete-finding-${id}`}
                    disabled={busyId === id || id.startsWith("row-")}
                    title="Delete this finding from Command Center view"
                    onClick={(e) => {
                      e.stopPropagation();
                      void onDelete(f, `row-${i}`);
                    }}
                  >
                    {busyId === id ? "…" : "Delete"}
                  </button>
                </div>
                {isOpen ? (
                  <div className="finding-detail" data-testid="finding-detail">
                    <dl className="kv-list compact-kv">
                      <div>
                        <dt>Finding ID</dt>
                        <dd>
                          <code>{id}</code>
                        </dd>
                      </div>
                      <div>
                        <dt>Verification</dt>
                        <dd>{verify}</dd>
                      </div>
                      <div>
                        <dt>Observation</dt>
                        <dd>
                          <code>{f.observation_id || f.original_observation_ref || "NOT RECORDED"}</code>
                        </dd>
                      </div>
                      <div>
                        <dt>Artifact</dt>
                        <dd>
                          <code>{f.artifact_sha256 || f.original_artifact_ref || "NOT RECORDED"}</code>
                        </dd>
                      </div>
                      <div>
                        <dt>Evidence graph</dt>
                        <dd>
                          <code>{f.evidence_graph_ref || "NOT RECORDED"}</code>
                          {evidence?.nodes?.length ? (
                            <button type="button" className="btn ghost compact" onClick={() => setView("evidence")}>
                              Open graph ({evidence.nodes.length} nodes)
                            </button>
                          ) : null}
                        </dd>
                      </div>
                      <div>
                        <dt>Actions</dt>
                        <dd className="btn-row">
                          <button
                            type="button"
                            className="btn compact"
                            disabled={agentWorking || busyId === id}
                            onClick={() => {
                              setBusyId(id);
                              setError(null);
                              void runLiveRecheck({
                                finding_id: id,
                                tool_id: "nuclei_scan",
                              })
                                .catch((e) => setError((e as Error).message))
                                .finally(() => setBusyId(null));
                            }}
                          >
                            Recheck
                          </button>
                          <button
                            type="button"
                            className="btn danger compact"
                            disabled={busyId === id}
                            onClick={() => void onDelete(f, `row-${i}`)}
                          >
                            Delete
                          </button>
                        </dd>
                      </div>
                    </dl>
                  </div>
                ) : null}
              </li>
            );
          })}
        </ul>
        {!items.length ? <p className="empty-state">No findings in this filter.</p> : null}
      </div>
    </section>
  );
}
