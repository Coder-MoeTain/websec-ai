import { useEffect, useMemo, useState } from "react";
import { deleteFinding, fetchFindingLineage, fetchFindingRetests, fetchFindingsAssetTree } from "../api/client";
import { downloadText, findingMarkdown, findingsCsv } from "../lib/engagement";
import { useCommandCenter } from "../state/CommandCenterContext";
import type { EvidenceEdge, EvidenceNode, Finding } from "../types";

const FILTERS = [
  { key: "ALL", label: "All" },
  { key: "SCANNER_ALERT", label: "Scanner-reported" },
  { key: "CORROBORATED", label: "Corroborated" },
  { key: "HUMAN_REVIEW_REQUIRED", label: "Recheck" },
  { key: "CONFIRMED", label: "Confirmed" },
  { key: "CANDIDATE", label: "Candidate" },
  { key: "REJECTED", label: "Rejected" },
] as const;

const ALL_ORDER = [
  "HUMAN_REVIEW_REQUIRED",
  "CORROBORATED",
  "SCANNER_ALERT",
  "CANDIDATE",
  "CONFIRMED",
  "REJECTED",
] as const;

function present(value: unknown): boolean {
  return value != null && String(value).trim() !== "";
}

function findingKeys(f: Finding): string[] {
  return [f.finding_id, f.original_finding_id, f.normalized_finding_id]
    .map((v) => (v == null ? "" : String(v)))
    .filter(Boolean);
}

function findingIdOf(f: Finding, fallback: string): string {
  return String(
    f.normalized_finding_id || f.finding_id || f.original_finding_id || fallback,
  );
}

function rowIdentity(f: Finding, fallback: string): string {
  if (present(f.normalized_finding_id)) return `n:${f.normalized_finding_id}`;
  const title = f.alert || f.normalized_title || f.title || f.template_id || "";
  const asset = f.endpoint || f.asset || "";
  const fid = f.finding_id || f.original_finding_id || fallback;
  return `f:${fid}|${title}|${asset}|${f.observation_id || ""}`;
}

function agreed(values: Array<string | undefined>): string | undefined {
  const uniq = [...new Set(values.filter((v): v is string => Boolean(v && v.trim())))];
  return uniq.length === 1 ? uniq[0] : undefined;
}

function mergeFinding(base: Finding, extra: Finding): Finding {
  const out: Finding = { ...base };
  for (const [key, value] of Object.entries(extra) as Array<[keyof Finding, Finding[keyof Finding]]>) {
    if (!present(out[key]) && present(value)) {
      (out as Record<string, unknown>)[key] = value;
    }
  }
  return out;
}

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

function severityOf(f: Finding): string {
  const raw = f.severity || f.original_severity || f.risk;
  return present(raw) ? String(raw) : "Not recorded";
}

function severityTone(sev: string): string {
  const s = sev.toLowerCase();
  if (s.startsWith("critical") || s.startsWith("high")) return "bad";
  if (s.startsWith("medium")) return "warn";
  if (s.startsWith("low") || s.startsWith("info")) return "ok";
  if (s.includes("critical")) return "bad";
  if (s.includes("medium")) return "warn";
  if (s.includes("low") || s.includes("info")) return "ok";
  return "";
}

function titleOf(f: Finding, id: string): string {
  if (present(f.normalized_title)) return String(f.normalized_title);
  if (present(f.alert)) return String(f.alert);
  if (present(f.title)) return String(f.title);
  if (present(f.template_id)) return String(f.template_id).replace(/[-_]/g, " ");
  return id;
}

function assetOf(f: Finding): string {
  if (present(f.endpoint)) return String(f.endpoint);
  if (present(f.asset)) return String(f.asset);
  return "—";
}

function scannerOf(f: Finding): string {
  return String(f.scanner || f.scanner_source || "—");
}

export function FindingPanel() {
  const { findings, evidence, setView, refresh, runLiveRecheck, agentWorking } =
    useCommandCenter();
  const [filter, setFilter] = useState<(typeof FILTERS)[number]["key"]>("ALL");
  const [query, setQuery] = useState("");
  const [severity, setSeverity] = useState("ALL");
  const [scanner, setScanner] = useState("ALL");
  const [asset, setAsset] = useState("ALL");
  const [active, setActive] = useState<Finding | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [sort, setSort] = useState<"severity" | "title" | "asset" | "scanner">("severity");
  const [page, setPage] = useState(0);
  const [layout, setLayout] = useState<"list" | "group" | "tree">("list");
  const [detailTab, setDetailTab] = useState<"overview" | "report" | "lineage" | "retests">("overview");
  const [reportMode, setReportMode] = useState<"preview" | "source">("preview");
  const [lineage, setLineage] = useState<{ nodes: EvidenceNode[]; edges: EvidenceEdge[] } | null>(null);
  const [retests, setRetests] = useState<Array<Record<string, unknown>>>([]);
  const [tree, setTree] = useState<{ root: string; nodes: Array<{ asset: string; n_findings: number; scanners: string[] }> } | null>(null);
  const pageSize = 12;

  useEffect(() => {
    if (layout !== "tree") return;
    void fetchFindingsAssetTree()
      .then((pack) => setTree({ root: pack.root, nodes: pack.nodes || [] }))
      .catch(() => setTree(null));
  }, [layout]);

  const catalog = useMemo(() => {
    const byId = new Map<string, Finding[]>();
    for (const key of ALL_ORDER) {
      for (const row of findings[key]?.items || []) {
        for (const id of findingKeys(row)) {
          const list = byId.get(id) || [];
          list.push(row);
          byId.set(id, list);
        }
      }
    }
    return byId;
  }, [findings]);

  const items = useMemo(() => {
    const enrich = (f: Finding, bucket: string) => {
      const matches: Finding[] = [];
      const seenMatch = new Set<Finding>();
      for (const id of findingKeys(f)) {
        for (const hit of catalog.get(id) || []) {
          if (!seenMatch.has(hit)) {
            seenMatch.add(hit);
            matches.push(hit);
          }
        }
      }
      const merged: Finding = { ...f };
      const risk = agreed(matches.map((m) => m.risk || m.severity || m.original_severity));
      const title = agreed(matches.map((m) => m.normalized_title || m.alert || m.title));
      const asset = agreed(matches.map((m) => m.endpoint || m.asset));
      const scanner = agreed(matches.map((m) => m.scanner || m.scanner_source));
      if (!present(merged.risk) && risk) merged.risk = risk;
      if (!present(merged.normalized_title) && !present(merged.alert) && title) merged.normalized_title = title;
      if (!present(merged.endpoint) && !present(merged.asset) && asset) merged.endpoint = asset;
      if (!present(merged.scanner) && !present(merged.scanner_source) && scanner) merged.scanner = scanner;
      return { f: mergeFinding(merged, f), bucket };
    };

    if (filter === "ALL") {
      const seen = new Set<string>();
      const seenSourceIds = new Set<string>();
      const out: Array<{ f: Finding; bucket: string }> = [];
      for (const key of ALL_ORDER) {
        for (const [i, row] of (findings[key]?.items || []).entries()) {
          const identity = rowIdentity(row, `${key}-${i}`);
          if (seen.has(identity)) continue;
          const sourceIds = [row.finding_id, row.original_finding_id].filter(Boolean).map(String);
          if (key === "SCANNER_ALERT" && sourceIds.some((id) => seenSourceIds.has(id))) continue;
          seen.add(identity);
          for (const id of sourceIds) seenSourceIds.add(id);
          if (row.normalized_finding_id) seen.add(`n:${row.normalized_finding_id}`);
          out.push(enrich(row, key));
        }
      }
      return out;
    }
    return (findings[filter]?.items || []).map((f) => enrich(f, filter));
  }, [catalog, findings, filter]);

  useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    const wanted = params.get("finding");
    if (!wanted) return;
    const hit = items.find(({ f }, i) => findingIdOf(f, `row-${i}`) === wanted || findingKeys(f).includes(wanted));
    if (hit) setActive(hit.f);
  }, [items]);

  const visible = useMemo(() => {
    const q = query.trim().toLowerCase();
    const rank = (sev: string) => {
      const s = sev.toLowerCase();
      if (s.includes("critical")) return 0;
      if (s.includes("high")) return 1;
      if (s.includes("medium")) return 2;
      if (s.includes("low")) return 3;
      if (s.includes("info")) return 4;
      return 5;
    };
    const rows = items.filter(({ f }) => {
      if (severity !== "ALL" && severityOf(f) !== severity) return false;
      if (scanner !== "ALL" && scannerOf(f) !== scanner) return false;
      if (asset !== "ALL" && assetOf(f) !== asset) return false;
      if (!q) return true;
      const hay = [
        titleOf(f, ""),
        assetOf(f),
        scannerOf(f),
        severityOf(f),
        f.normalized_finding_id,
        f.finding_id,
        f.observation_id,
      ]
        .filter(Boolean)
        .join(" ")
        .toLowerCase();
      return hay.includes(q);
    });
    rows.sort((a, b) => {
      if (sort === "title") return titleOf(a.f, "").localeCompare(titleOf(b.f, ""));
      if (sort === "asset") return assetOf(a.f).localeCompare(assetOf(b.f));
      if (sort === "scanner") return scannerOf(a.f).localeCompare(scannerOf(b.f));
      return rank(severityOf(a.f)) - rank(severityOf(b.f)) || titleOf(a.f, "").localeCompare(titleOf(b.f, ""));
    });
    return rows;
  }, [items, query, severity, scanner, asset, sort]);

  const pageCount = Math.max(1, Math.ceil(visible.length / pageSize));
  const safePage = Math.min(page, pageCount - 1);
  const paged = useMemo(
    () => visible.slice(safePage * pageSize, safePage * pageSize + pageSize),
    [visible, safePage],
  );

  const severityStats = useMemo(() => {
    const counts = new Map<string, number>();
    for (const { f } of items) {
      const sev = severityOf(f);
      counts.set(sev, (counts.get(sev) || 0) + 1);
    }
    return [...counts.entries()].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]));
  }, [items]);

  const facet = useMemo(() => {
    const severities = new Set<string>();
    const scanners = new Set<string>();
    const assets = new Set<string>();
    for (const { f } of items) {
      severities.add(severityOf(f));
      scanners.add(scannerOf(f));
      assets.add(assetOf(f));
    }
    return {
      severities: [...severities].sort(),
      scanners: [...scanners].sort(),
      assets: [...assets].sort(),
    };
  }, [items]);

  const allCount = useMemo(() => {
    const seen = new Set<string>();
    const seenSourceIds = new Set<string>();
    let n = 0;
    for (const key of ALL_ORDER) {
      for (const [i, row] of (findings[key]?.items || []).entries()) {
        const identity = rowIdentity(row, `${key}-${i}`);
        if (seen.has(identity)) continue;
        const sourceIds = [row.finding_id, row.original_finding_id].filter(Boolean).map(String);
        if (key === "SCANNER_ALERT" && sourceIds.some((id) => seenSourceIds.has(id))) continue;
        seen.add(identity);
        for (const id of sourceIds) seenSourceIds.add(id);
        if (row.normalized_finding_id) seen.add(`n:${row.normalized_finding_id}`);
        n += 1;
      }
    }
    return n;
  }, [findings]);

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
        <div className="count-row" data-testid="finding-severity-stats">
          {severityStats.map(([label, n]) => (
            <button
              key={label}
              type="button"
              className={`count-chip ${severity === label ? "active" : ""}`}
              onClick={() => {
                setSeverity(severity === label ? "ALL" : label);
                setPage(0);
              }}
            >
              <span>{label}</span>
              <strong>{n}</strong>
            </button>
          ))}
        </div>
        <div className="filter-row">
          {FILTERS.map((b) => (
            <button
              key={b.key}
              type="button"
              className={`btn ghost compact ${filter === b.key ? "active" : ""}`}
              onClick={() => setFilter(b.key)}
            >
              {b.label}
              {b.key !== "ALL" ? ` · ${findings[b.key]?.n ?? 0}` : ` · ${allCount}`}
            </button>
          ))}
          <button
            type="button"
            className={`btn ghost compact ${layout === "list" ? "active" : ""}`}
            onClick={() => setLayout("list")}
          >
            List view
          </button>
          <button
            type="button"
            className={`btn ghost compact ${layout === "group" ? "active" : ""}`}
            onClick={() => setLayout("group")}
          >
            Group by asset
          </button>
          <button
            type="button"
            className={`btn ghost compact ${layout === "tree" ? "active" : ""}`}
            onClick={() => setLayout("tree")}
          >
            Asset tree
          </button>
        </div>
        <div className="filter-row">
          <input
            className="field"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Search title, asset, scanner, observation…"
            aria-label="Search findings"
          />
          <select aria-label="Filter severity" value={severity} onChange={(e) => setSeverity(e.target.value)}>
            <option value="ALL">All severities</option>
            {facet.severities.map((s) => (
              <option key={s} value={s}>
                {s}
              </option>
            ))}
          </select>
          <select aria-label="Filter scanner" value={scanner} onChange={(e) => setScanner(e.target.value)}>
            <option value="ALL">All scanners</option>
            {facet.scanners.map((s) => (
              <option key={s} value={s}>
                {s}
              </option>
            ))}
          </select>
          <select aria-label="Filter asset" value={asset} onChange={(e) => setAsset(e.target.value)}>
            <option value="ALL">All assets</option>
            {facet.assets.map((s) => (
              <option key={s} value={s}>
                {s}
              </option>
            ))}
          </select>
          <select aria-label="Sort findings" value={sort} onChange={(e) => setSort(e.target.value as typeof sort)}>
            <option value="severity">Sort: severity</option>
            <option value="title">Sort: title</option>
            <option value="asset">Sort: asset</option>
            <option value="scanner">Sort: scanner</option>
          </select>
          <button
            type="button"
            className="btn ghost compact"
            onClick={() =>
              downloadText(
                "websec-findings.csv",
                findingsCsv(visible.map(({ f, bucket }) => ({ finding: f, bucket }))),
                "text/csv",
              )
            }
          >
            Export CSV
          </button>
          <button
            type="button"
            className="btn ghost compact"
            onClick={() =>
              downloadText(
                "websec-findings.json",
                JSON.stringify(
                  visible.map(({ f, bucket }) => ({ ...f, bucket })),
                  null,
                  2,
                ),
                "application/json",
              )
            }
          >
            Export JSON
          </button>
          <button
            type="button"
            className="btn ghost compact"
            onClick={() =>
              downloadText(
                "websec-findings.md",
                visible.map(({ f, bucket }) => findingMarkdown(f, bucket)).join("\n\n---\n\n"),
                "text/markdown",
              )
            }
          >
            Export findings MD
          </button>
        </div>

        {error ? <p className="empty-state" style={{ color: "var(--danger, #ff3b5c)" }}>{error}</p> : null}

        {layout === "list" ? (
        <div className="finding-table-wrap">
          <table className="finding-table">
            <thead>
              <tr>
                <th>Severity</th>
                <th>Finding</th>
                <th>Asset</th>
                <th>Status</th>
                <th>Scanner</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              {paged.map(({ f, bucket }, i) => {
                const id = findingIdOf(f, `row-${i}`);
                const title = titleOf(f, id);
                const verify = statusLabel(bucket, f);
                const sev = severityOf(f);
                const isOpen = active === f;
                return (
                  <tr key={id + String(i)} className={isOpen ? "active" : ""}>
                    <td>
                      <span className={`pill compact-pill ${severityTone(sev)}`}>{sev}</span>
                    </td>
                    <td>
                      <button type="button" className="finding-title-btn" onClick={() => setActive(isOpen ? null : f)}>
                        <strong className="finding-title">{title}</strong>
                      </button>
                      {isOpen ? (
                        <div className="finding-detail" data-testid="finding-detail">
                          <div className="filter-row">
                            {(["overview", "report", "lineage", "retests"] as const).map((tab) => (
                              <button
                                key={tab}
                                type="button"
                                className={`btn ghost compact ${detailTab === tab ? "active" : ""}`}
                                onClick={() => {
                                  setDetailTab(tab);
                                  if (tab === "lineage") {
                                    const localNodes = (evidence?.nodes || []).filter((n) =>
                                      `${n.id} ${n.label}`.includes(id),
                                    );
                                    const localEdges = (evidence?.edges || []).filter(
                                      (e) => String(e.from).includes(id) || String(e.to).includes(id),
                                    );
                                    setLineage({ nodes: localNodes, edges: localEdges });
                                    void fetchFindingLineage(id)
                                      .then((pack) => setLineage({ nodes: pack.nodes || [], edges: pack.edges || [] }))
                                      .catch(() => undefined);
                                  }
                                  if (tab === "retests") {
                                    void fetchFindingRetests(id)
                                      .then((pack) => setRetests(pack.retests || []))
                                      .catch(() => setRetests([]));
                                  }
                                }}
                              >
                                {tab === "overview" ? "Overview" : tab === "report" ? "Report" : tab === "lineage" ? "Lineage" : "Retests"}
                              </button>
                            ))}
                            <button
                              type="button"
                              className="btn ghost compact"
                              onClick={() => {
                                const url = new URL(window.location.href);
                                url.searchParams.set("finding", id);
                                window.history.replaceState({}, "", url.toString());
                              }}
                            >
                              Open detail
                            </button>
                          </div>
                          {detailTab === "report" ? (
                            <>
                              <div className="filter-row">
                                <button
                                  type="button"
                                  className={`btn ghost compact ${reportMode === "preview" ? "active" : ""}`}
                                  onClick={() => setReportMode("preview")}
                                >
                                  Preview
                                </button>
                                <button
                                  type="button"
                                  className={`btn ghost compact ${reportMode === "source" ? "active" : ""}`}
                                  onClick={() => setReportMode("source")}
                                >
                                  Source
                                </button>
                              </div>
                              {reportMode === "preview" ? (
                                <div className="md-preview" data-testid="finding-report">
                                  {findingMarkdown(f, bucket)
                                    .split("\n")
                                    .map((line, idx) => {
                                      if (line.startsWith("# ")) return <h3 key={idx}>{line.slice(2)}</h3>;
                                      if (line.startsWith("- ")) return <div key={idx}>• {line.slice(2)}</div>;
                                      if (!line.trim()) return <br key={idx} />;
                                      return <p key={idx}>{line}</p>;
                                    })}
                                </div>
                              ) : (
                                <pre className="exec-stdout" data-testid="finding-report-source">
                                  {findingMarkdown(f, bucket)}
                                </pre>
                              )}
                            </>
                          ) : null}
                          {detailTab === "retests" ? (
                            <div data-testid="finding-retests">
                              <p className="meta-line">Recorded lab rechecks. A recheck never auto-confirms a finding.</p>
                              <ul>
                                {retests.map((row, idx) => (
                                  <li key={String(row.seq || idx)}>
                                    {String(row.event_type || "recheck")} · {String(row.tool_id || "tool")} · {String(row.status || "recorded")}
                                  </li>
                                ))}
                              </ul>
                              {!retests.length ? <p className="empty-state">No recorded rechecks for this finding.</p> : null}
                            </div>
                          ) : null}
                          {detailTab === "lineage" ? (
                            <div data-testid="finding-lineage">
                              <p className="meta-line">Recorded observation and artifact links for this finding.</p>
                              <ul>
                                {(lineage?.nodes || []).map((node) => (
                                  <li key={node.id}>
                                    {node.type}: {node.label}
                                  </li>
                                ))}
                              </ul>
                              {!(lineage?.nodes || []).length ? (
                                <p className="empty-state">No lineage nodes recorded for this finding.</p>
                              ) : null}
                            </div>
                          ) : null}
                          {detailTab === "overview" ? (
                          <dl className="kv-list compact-kv">
                            <div>
                              <dt>Finding ID</dt>
                              <dd>
                                <code>{id}</code>
                                <button
                                  type="button"
                                  className="btn ghost compact"
                                  onClick={() => void navigator.clipboard?.writeText(id)}
                                >
                                  Copy ID
                                </button>
                              </dd>
                            </div>
                            <div>
                              <dt>Risk</dt>
                              <dd>{severityOf(f)}</dd>
                            </div>
                            <div>
                              <dt>Asset</dt>
                              <dd>
                                <code>{assetOf(f)}</code>
                              </dd>
                            </div>
                            <div>
                              <dt>Scanner</dt>
                              <dd>{scannerOf(f)}</dd>
                            </div>
                            <div>
                              <dt>Category</dt>
                              <dd>{f.normalized_category || f.category || f.template_id || "NOT RECORDED"}</dd>
                            </div>
                            <div>
                              <dt>Human review</dt>
                              <dd>{f.human_review_status || (f.human_reviewed ? "reviewed" : "NOT REVIEWED")}</dd>
                            </div>
                            <div>
                              <dt>Note</dt>
                              <dd>{f.note || "Scanner-reported observation, not confirmed truth."}</dd>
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
                              <dt>Execution</dt>
                              <dd>
                                <code>{f.scanner_execution_id || "NOT RECORDED"}</code>
                              </dd>
                            </div>
                            <div>
                              <dt>Provenance</dt>
                              <dd>{f.provenance_class || f.duplicate_correlation_status || "NOT RECORDED"}</dd>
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
                              <dt>Report</dt>
                              <dd>
                                <button
                                  type="button"
                                  className="btn ghost compact"
                                  onClick={() =>
                                    downloadText(`${id}.md`, findingMarkdown(f, bucket), "text/markdown")
                                  }
                                >
                                  Export Markdown
                                </button>
                                <button type="button" className="btn ghost compact" onClick={() => setView("assets")}>
                                  Open asset
                                </button>
                              </dd>
                            </div>
                          </dl>
                          ) : null}
                        </div>
                      ) : null}
                    </td>
                    <td className="finding-asset">{assetOf(f)}</td>
                    <td>
                      <span className={`pill compact-pill ${statusTone(verify)}`}>{verify}</span>
                    </td>
                    <td>{scannerOf(f)}</td>
                    <td className="finding-actions-cell">
                      <div className="finding-actions">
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
                          className="btn danger compact finding-delete"
                          data-testid={`delete-finding-${id}`}
                          disabled={busyId === id || id.startsWith("row-")}
                          title="Delete this finding from Command Center view"
                          onClick={() => void onDelete(f, `row-${i}`)}
                        >
                          {busyId === id ? "…" : "Delete"}
                        </button>
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
        ) : null}
        {layout === "tree" ? (
          <div className="asset-tree" data-testid="finding-asset-tree">
            <strong>{tree?.root || "http://127.0.0.1:3000"}</strong>
            <ul>
              {(tree?.nodes?.length
                ? tree.nodes
                : [...new Set(visible.map(({ f }) => assetOf(f)))].map((assetName) => ({
                    asset: assetName,
                    n_findings: visible.filter(({ f }) => assetOf(f) === assetName).length,
                    scanners: [],
                  }))
              ).map((node) => (
                <li key={node.asset}>
                  <button type="button" className="finding-title-btn" onClick={() => setAsset(node.asset)}>
                    {node.asset} · {node.n_findings} finding(s)
                  </button>
                  <ul>
                    {visible
                      .filter(({ f }) => assetOf(f) === node.asset || (node.asset === "—" && assetOf(f) === "—"))
                      .map(({ f }, i) => {
                        const id = findingIdOf(f, `tree-${i}`);
                        return (
                          <li key={id + String(i)}>
                            <button
                              type="button"
                              className="finding-title-btn"
                              onClick={() => {
                                setActive(f);
                                setLayout("list");
                              }}
                            >
                              {titleOf(f, id)}
                            </button>
                          </li>
                        );
                      })}
                  </ul>
                </li>
              ))}
            </ul>
          </div>
        ) : null}
        {layout === "group" ? (
          <div className="finding-groups" data-testid="finding-groups">
            {[...new Set(visible.map(({ f }) => assetOf(f)))].map((groupAsset) => (
              <div key={groupAsset} className="finding-group">
                <strong>{groupAsset}</strong>
                <ul>
                  {visible
                    .filter(({ f }) => assetOf(f) === groupAsset)
                    .map(({ f }, i) => {
                      const id = findingIdOf(f, `group-${i}`);
                      return (
                        <li key={id + String(i)}>
                          <button type="button" className="finding-title-btn" onClick={() => setActive(f)}>
                            {titleOf(f, id)}
                          </button>
                        </li>
                      );
                    })}
                </ul>
              </div>
            ))}
          </div>
        ) : null}
        {!visible.length ? <p className="empty-state">No findings in this filter.</p> : null}
        {layout === "list" && visible.length ? (
          <div className="filter-row pager-row">
            <button type="button" className="btn ghost compact" disabled={safePage <= 0} onClick={() => setPage((p) => Math.max(0, p - 1))}>
              Previous
            </button>
            <span className="meta-line">
              Page {safePage + 1} / {pageCount} · {visible.length} finding(s)
            </span>
            <button
              type="button"
              className="btn ghost compact"
              disabled={safePage + 1 >= pageCount}
              onClick={() => setPage((p) => p + 1)}
            >
              Next
            </button>
          </div>
        ) : null}
      </div>
    </section>
  );
}
