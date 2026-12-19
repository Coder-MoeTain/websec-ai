import { useEffect, useMemo, useState } from "react";
import {
  fetchActivityLog,
  fetchAuthorization,
  fetchCommandStats,
  fetchCoverage,
  fetchLlmRecords,
  fetchLlmSummary,
  fetchLogs,
  fetchLogsHistory,
  fetchNotifications,
  fetchStderr,
  fetchTaskDetail,
  fetchTasks,
  fetchWorkspace,
  fetchWorkspaceFile,
  fetchWorkspaceList,
  workspaceDownloadUrl,
  type ActivityLogEvent,
  type WorkspaceEntry,
  type WorkspaceFile,
} from "../api/client";
import {
  assetInventory,
  assetOf,
  buildNotices,
  coverageLedger,
  coverageRows,
  findingIdOf,
  scannerOf,
  titleOf,
  uniqueFindings,
} from "../lib/engagement";
import { useCommandCenter } from "../state/CommandCenterContext";

function labTarget(status: ReturnType<typeof useCommandCenter>["status"]): string {
  return String(status?.assessment?.target_recorded || "http://127.0.0.1:3000");
}

const TASK_TABS = [
  { id: "overview", label: "Overview" },
  { id: "sessions", label: "Sessions" },
  { id: "findings", label: "Task findings" },
  { id: "assets", label: "Task assets" },
  { id: "coverage", label: "Task coverage" },
  { id: "executions", label: "Task executions" },
  { id: "retests", label: "Retests" },
  { id: "scope", label: "Scope" },
  { id: "reports", label: "Task reports" },
] as const;

export function TasksPage() {
  const { assessment, executions, mode, liveSessionId, status, findings, events, tools, setView } = useCommandCenter();
  const [tab, setTab] = useState<(typeof TASK_TABS)[number]["id"]>("overview");
  const [taskQuery, setTaskQuery] = useState("");
  const [taskRows, setTaskRows] = useState<Array<Record<string, unknown>>>([]);
  const [selectedTask, setSelectedTask] = useState<string | null>(null);
  const [taskDetail, setTaskDetail] = useState<Record<string, unknown> | null>(null);
  const unique = uniqueFindings(findings);
  const findingCount = unique.length;
  const assets = assetInventory(findings, labTarget(status));
  const coverage = coverageRows(tools, findings, executions);

  useEffect(() => {
    void fetchTasks()
      .then((pack) => {
        if (pack.tasks?.length) setTaskRows(pack.tasks);
      })
      .catch(() => undefined);
  }, []);

  useEffect(() => {
    const id = selectedTask || assessment?.assessment_id;
    if (!id) return;
    void fetchTaskDetail(String(id))
      .then(setTaskDetail)
      .catch(() => setTaskDetail(null));
  }, [selectedTask, assessment?.assessment_id]);

  const listedTasks = taskRows.length
    ? taskRows
    : [
        {
          id: assessment?.assessment_id || "asmt_lab",
          name: "Recorded Phase 8 lab pilot",
          status: assessment?.status,
          target: labTarget(status),
          n_findings: findingCount,
          n_executions: executions.length,
        },
      ];
  const visibleTasks = listedTasks.filter((row) => {
    const hay = `${row.id || ""} ${row.name || ""} ${row.target || ""} ${row.status || ""}`.toLowerCase();
    return hay.includes(taskQuery.trim().toLowerCase());
  });
  const sessions = Array.isArray((taskDetail as { sessions?: { sessions?: unknown[] } } | null)?.sessions?.sessions)
    ? ((taskDetail as { sessions: { sessions: Array<Record<string, unknown>> } }).sessions.sessions)
    : [];
  const retests = Array.isArray((taskDetail as { retests?: { retests?: unknown[] } } | null)?.retests?.retests)
    ? ((taskDetail as { retests: { retests: Array<Record<string, unknown>> } }).retests.retests)
    : [];
  const scope = ((taskDetail as { scope?: Record<string, unknown> } | null)?.scope || {}) as Record<string, unknown>;
  return (
    <div className="page-wrap" data-testid="tasks-page">
      <div className="panel">
        <div className="panel-h">Assessment tasks</div>
        <div className="panel-b">
          <p className="meta-line">
            Lab-only assessment records. This list does not start scanners or open a pentest planner.
          </p>
          <div className="filter-row">
            <input
              className="field"
              value={taskQuery}
              onChange={(e) => setTaskQuery(e.target.value)}
              placeholder="Search tasks…"
              aria-label="Search tasks"
            />
          </div>
          <div className="engagement-kpis">
            <div className="kpi-card">
              <span className="kpi-card-label">Current task</span>
              <strong className="kpi-card-value research-value">{assessment?.assessment_id || "—"}</strong>
            </div>
            <div className="kpi-card">
              <span className="kpi-card-label">Status</span>
              <strong className="kpi-card-value research-value">{assessment?.status || "—"}</strong>
            </div>
            <div className="kpi-card">
              <span className="kpi-card-label">Executions</span>
              <strong className="kpi-card-value research-value">{String(assessment?.n_executions ?? executions.length)}</strong>
            </div>
          </div>
          <div className="finding-table-wrap">
            <table className="finding-table">
              <thead>
                <tr>
                  <th>Task</th>
                  <th>Status</th>
                  <th>Target</th>
                  <th>Findings</th>
                  <th>Executions</th>
                </tr>
              </thead>
              <tbody>
                {visibleTasks.map((row) => (
                  <tr
                    key={String(row.id)}
                    className={String(row.id) === String(selectedTask || assessment?.assessment_id || "asmt_lab") ? "active" : ""}
                  >
                    <td>
                      <button type="button" className="finding-title-btn" onClick={() => setSelectedTask(String(row.id))}>
                        <code>{String(row.id)}</code>
                      </button>
                    </td>
                    <td>{String(row.status || "—")}</td>
                    <td>
                      <code>{String(row.target || labTarget(status))}</code>
                    </td>
                    <td>{String(row.n_findings ?? findingCount)}</td>
                    <td>{String(row.n_executions ?? executions.length)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <div className="filter-row" data-testid="task-tabs">
            {TASK_TABS.map((item) => (
              <button
                key={item.id}
                type="button"
                className={`btn ghost compact ${tab === item.id ? "active" : ""}`}
                onClick={() => setTab(item.id)}
              >
                {item.label}
              </button>
            ))}
          </div>
          {tab === "overview" ? (
          <dl className="kv-list">
            <div>
              <dt>Mode</dt>
              <dd>{mode}</dd>
            </div>
            <div>
              <dt>Live session</dt>
              <dd>
                <code>{liveSessionId || "NOT OPEN"}</code>
              </dd>
            </div>
            <div>
              <dt>Tools executed</dt>
              <dd>{(assessment?.tools_executed || []).join(", ") || "NOT RECORDED"}</dd>
            </div>
            <div>
              <dt>Timeline events</dt>
              <dd>{events.length}</dd>
            </div>
            <div>
              <dt>Outcome</dt>
              <dd>Confirmed findings stay 0 until human verification.</dd>
            </div>
          </dl>
          ) : null}
          {tab === "sessions" ? (
            <ul className="simple-list" data-testid="task-sessions">
              <li>
                <div className="simple-list-title">{liveSessionId || "No live session open"}</div>
                <div className="meta-line">Current Command Center session</div>
              </li>
              {sessions.map((row) => (
                <li key={String(row.session_id)}>
                  <div className="simple-list-title">{String(row.session_id)}</div>
                  <div className="meta-line">
                    {String(row.status || "—")} · {String(row.target_url || labTarget(status))}
                  </div>
                </li>
              ))}
            </ul>
          ) : null}
          {tab === "findings" ? (
            <ul className="simple-list">
              {unique.slice(0, 20).map(({ finding }) => (
                <li key={findingIdOf(finding)}>
                  <div className="simple-list-title">{titleOf(finding, findingIdOf(finding))}</div>
                  <div className="meta-line">
                    {scannerOf(finding)} · {assetOf(finding)}
                  </div>
                </li>
              ))}
            </ul>
          ) : null}
          {tab === "assets" ? (
            <ul className="simple-list">
              {assets.map((row) => (
                <li key={row.asset}>
                  <div className="simple-list-title">{row.asset}</div>
                  <div className="meta-line">{row.findings} finding(s)</div>
                </li>
              ))}
            </ul>
          ) : null}
          {tab === "coverage" ? (
            <ul className="simple-list">
              {coverage.map((row) => (
                <li key={row.toolId}>
                  <div className="simple-list-title">{row.name}</div>
                  <div className="meta-line">
                    {row.executions} execution(s) · {row.findings} finding(s)
                  </div>
                </li>
              ))}
            </ul>
          ) : null}
          {tab === "executions" ? (
          <div className="finding-table-wrap">
            <table className="finding-table">
              <thead>
                <tr>
                  <th>Execution</th>
                  <th>Tool</th>
                  <th>Observation</th>
                </tr>
              </thead>
              <tbody>
                {executions.map((ex) => (
                  <tr key={ex.execution_id}>
                    <td>
                      <code>{ex.execution_id}</code>
                    </td>
                    <td>{ex.tool_id}</td>
                    <td>
                      <code>{ex.observation_id || "NOT RECORDED"}</code>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          ) : null}
          {tab === "retests" ? (
            <div data-testid="task-retests">
              <p className="meta-line">Recorded lab rechecks only. A recheck never auto-confirms a finding.</p>
              <ul className="simple-list">
                {retests.map((row, i) => (
                  <li key={String(row.seq || i)}>
                    <div className="simple-list-title">{String(row.finding_id || "finding")}</div>
                    <div className="meta-line">
                      {String(row.tool_id || "tool")} · {String(row.status || row.event_type || "recorded")}
                    </div>
                  </li>
                ))}
              </ul>
              {!retests.length ? <p className="empty-state">No recorded rechecks yet.</p> : null}
            </div>
          ) : null}
          {tab === "scope" ? (
            <dl className="kv-list" data-testid="task-scope">
              <div>
                <dt>Target</dt>
                <dd>
                  <code>{String(scope.target || labTarget(status))}</code>
                </dd>
              </div>
              <div>
                <dt>Approved URLs</dt>
                <dd>{Array.isArray(scope.approved_urls) ? (scope.approved_urls as string[]).join(", ") : labTarget(status)}</dd>
              </div>
              <div>
                <dt>Constraints</dt>
                <dd>Local lab only. Shell, exploit, intercept, and traffic rewrite stay disabled.</dd>
              </div>
            </dl>
          ) : null}
          {tab === "reports" ? (
            <p className="meta-line">Open Reports for AI contribution versus scanner evidence. Findings stay unconfirmed until human verification.</p>
          ) : null}
          <div className="engagement-actions">
            <button type="button" className="btn" onClick={() => setView("scan")}>
              Open Live Assessment
            </button>
            <button type="button" className="btn ghost" onClick={() => setView("executions")}>
              Tool executions
            </button>
            <button type="button" className="btn ghost" onClick={() => setView("findings")}>
              Findings
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}

export function AssetsPage() {
  const { findings, status, setView } = useCommandCenter();
  const [query, setQuery] = useState("");
  const [kind, setKind] = useState<"ALL" | "host" | "endpoint">("ALL");
  const [selected, setSelected] = useState<string | null>(null);
  const rows = useMemo(() => assetInventory(findings, labTarget(status)), [findings, status]);
  const hostCount = rows.filter((row) => row.asset === labTarget(status) || /^https?:\/\/[^/]+\/?$/.test(row.asset)).length;
  const endpointCount = rows.length - hostCount;
  const visible = rows.filter((row) => {
    if (!row.asset.toLowerCase().includes(query.trim().toLowerCase())) return false;
    const isHost = row.asset === labTarget(status) || /^https?:\/\/[^/]+\/?$/.test(row.asset);
    if (kind === "host") return isHost;
    if (kind === "endpoint") return !isHost;
    return true;
  });
  const related = uniqueFindings(findings).filter(({ finding }) => {
    const asset = assetOf(finding) === "—" ? labTarget(status) : assetOf(finding);
    return selected ? asset === selected : false;
  });
  return (
    <div className="page-wrap" data-testid="assets-page">
      <div className="panel">
        <div className="panel-h">Lab asset inventory</div>
        <div className="panel-b">
          <p className="meta-line">
            Authorized local lab assets derived from recorded findings. External recon and asset sync are out of scope.
          </p>
          <div className="engagement-kpis" data-testid="asset-counts">
            <div className="kpi-card">
              <span className="kpi-card-label">Assets</span>
              <strong className="kpi-card-value research-value">{rows.length}</strong>
            </div>
            <div className="kpi-card">
              <span className="kpi-card-label">Hosts</span>
              <strong className="kpi-card-value research-value">{hostCount}</strong>
            </div>
            <div className="kpi-card">
              <span className="kpi-card-label">Endpoints</span>
              <strong className="kpi-card-value research-value">{endpointCount}</strong>
            </div>
          </div>
          <div className="filter-row">
            <input
              className="field"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Search assets…"
              aria-label="Search assets"
            />
            <button type="button" className={`btn ghost compact ${kind === "ALL" ? "active" : ""}`} onClick={() => setKind("ALL")}>
              All
            </button>
            <button type="button" className={`btn ghost compact ${kind === "host" ? "active" : ""}`} onClick={() => setKind("host")}>
              Lab hosts
            </button>
            <button type="button" className={`btn ghost compact ${kind === "endpoint" ? "active" : ""}`} onClick={() => setKind("endpoint")}>
              Endpoints
            </button>
          </div>
          <div className="asset-tree" data-testid="asset-tree">
            <strong>{labTarget(status)}</strong>
            <ul>
              {visible.map((row) => (
                <li key={row.asset}>
                  <button type="button" className="finding-title-btn" onClick={() => setSelected(row.asset)}>
                    {row.asset} · {row.findings} finding(s)
                  </button>
                </li>
              ))}
            </ul>
          </div>
          <div className="finding-table-wrap">
            <table className="finding-table">
              <thead>
                <tr>
                  <th>Asset</th>
                  <th>Findings</th>
                  <th>Scanners</th>
                  <th>Statuses</th>
                </tr>
              </thead>
              <tbody>
                {visible.map((row) => (
                  <tr key={row.asset} className={selected === row.asset ? "active" : ""}>
                    <td>
                      <button type="button" className="finding-title-btn" onClick={() => setSelected(row.asset)}>
                        <code>{row.asset}</code>
                      </button>
                    </td>
                    <td>{row.findings}</td>
                    <td>{row.scanners.join(", ") || "—"}</td>
                    <td>{row.statuses.join(", ") || "lab target"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          {selected ? (
            <div className="finding-detail" data-testid="asset-detail">
              <p className="meta-line">
                Findings on <code>{selected}</code>
              </p>
              <dl className="kv-list compact-kv">
                <div>
                  <dt>Kind</dt>
                  <dd>{selected === labTarget(status) || /^https?:\/\/[^/]+\/?$/.test(selected) ? "host" : "endpoint"}</dd>
                </div>
                <div>
                  <dt>Findings</dt>
                  <dd>{related.length}</dd>
                </div>
              </dl>
              <ul>
                {related.map(({ finding }) => {
                  const id = findingIdOf(finding);
                  return (
                    <li key={id}>
                      <button type="button" className="finding-title-btn" onClick={() => setView("findings")}>
                        {titleOf(finding, id)} · {scannerOf(finding)}
                      </button>
                    </li>
                  );
                })}
              </ul>
              {!related.length ? <p className="empty-state">No findings recorded on this asset.</p> : null}
              <button type="button" className="btn ghost compact" onClick={() => setView("findings")}>
                Open findings
              </button>
            </div>
          ) : null}
        </div>
      </div>
    </div>
  );
}

export function CoveragePage() {
  const { tools, findings, executions, status } = useCommandCenter();
  const rows = useMemo(() => coverageRows(tools, findings, executions), [tools, findings, executions]);
  const ledger = useMemo(() => coverageLedger(findings, labTarget(status)), [findings, status]);
  const [graphNote, setGraphNote] = useState("Recorded task → asset → tool links.");
  useEffect(() => {
    void fetchCoverage()
      .then((pack) => {
        if (typeof pack.note === "string") setGraphNote(pack.note);
      })
      .catch(() => undefined);
  }, []);
  return (
    <div className="page-wrap" data-testid="coverage-page">
      <div className="panel">
        <div className="panel-h">Tool coverage</div>
        <div className="panel-b">
          <p className="meta-line">
            Which authorized lab tools ran, and how many unique findings they reported. Coverage is not confirmation.
          </p>
          <div className="severity-bars">
            {rows.map((row) => (
              <div key={row.toolId} className="severity-bar">
                <span>{row.name}</span>
                <div className="severity-track">
                  <i style={{ width: `${Math.min(100, row.executions * 25)}%` }} />
                </div>
                <strong>{row.findings}</strong>
              </div>
            ))}
          </div>
          <div className="finding-table-wrap">
            <table className="finding-table">
              <thead>
                <tr>
                  <th>Tool</th>
                  <th>Status</th>
                  <th>Executions</th>
                  <th>Findings</th>
                </tr>
              </thead>
              <tbody>
                {rows.map((row) => (
                  <tr key={row.toolId}>
                    <td>{row.name}</td>
                    <td>
                      <span className={`pill compact-pill ${row.available ? "ok" : "warn"}`}>{row.status}</span>
                    </td>
                    <td>{row.executions}</td>
                    <td>{row.findings}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>
      <div className="panel">
        <div className="panel-h">Coverage graph</div>
        <div className="panel-b">
          <p className="meta-line">{graphNote} This is not an exploration or intercept graph.</p>
          <ul className="simple-list" data-testid="coverage-graph">
            {ledger.map((row) => (
              <li key={row.asset}>
                <div className="simple-list-title">{labTarget(status)} covers {row.asset}</div>
                <div className="meta-line">{row.tools.join(", ") || "no tool recorded"} · {row.findings} finding(s)</div>
              </li>
            ))}
          </ul>
        </div>
      </div>
      <div className="panel">
        <div className="panel-h">Asset coverage ledger</div>
        <div className="panel-b">
          <div className="finding-table-wrap">
            <table className="finding-table" data-testid="coverage-ledger">
              <thead>
                <tr>
                  <th>Asset</th>
                  <th>Tools</th>
                  <th>Findings</th>
                </tr>
              </thead>
              <tbody>
                {ledger.map((row) => (
                  <tr key={row.asset}>
                    <td>
                      <code>{row.asset}</code>
                    </td>
                    <td>{row.tools.join(", ") || "—"}</td>
                    <td>{row.findings}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </div>
  );
}

export function WorkspacePage() {
  const { status, evidence, executions, findingsMeta, findings, setView } = useCommandCenter();
  const findingCount = uniqueFindings(findings).length;
  const [entries, setEntries] = useState<WorkspaceEntry[]>([]);
  const [query, setQuery] = useState("");
  const [folder, setFolder] = useState("ALL");
  const [dirPath, setDirPath] = useState("");
  const [dirEntries, setDirEntries] = useState<Array<{ path: string; name: string; kind: string; size: number }>>([]);
  const [selected, setSelected] = useState<WorkspaceFile | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    void fetchWorkspace()
      .then((pack) => setEntries(pack.entries || []))
      .catch((e) => setError((e as Error).message));
  }, []);

  useEffect(() => {
    void fetchWorkspaceList(dirPath)
      .then((pack) => setDirEntries(pack.entries || []))
      .catch(() => setDirEntries([]));
  }, [dirPath]);

  const folders = [...new Set(entries.map((row) => row.folder).filter(Boolean))];
  const visible = entries.filter((row) => {
    if (folder !== "ALL" && row.folder !== folder && !row.folder.startsWith(`${folder}/`)) return false;
    return row.path.toLowerCase().includes(query.trim().toLowerCase());
  });

  return (
    <div className="page-wrap" data-testid="workspace-page">
      <div className="panel">
        <div className="panel-h">Lab workspace</div>
        <div className="panel-b">
          <p className="meta-line">Recorded reports, evidence, and research artifacts for the local lab. Files are read-only.</p>
          <dl className="kv-list">
            <div>
              <dt>Pilot records</dt>
              <dd>{status?.pilot_dir_exists ? "available" : "missing"}</dd>
            </div>
            <div>
              <dt>Task 8.6 records</dt>
              <dd>{status?.task86_dir_exists ? "available" : "missing"}</dd>
            </div>
            <div>
              <dt>Evidence nodes</dt>
              <dd>{evidence?.nodes?.length || 0}</dd>
            </div>
            <div>
              <dt>Executions</dt>
              <dd>{executions.length}</dd>
            </div>
            <div>
              <dt>Unique findings</dt>
              <dd>{findingCount}</dd>
            </div>
            <div>
              <dt>Confirmed rule</dt>
              <dd>{findingsMeta.confirmed_rule || "Human verification required"}</dd>
            </div>
          </dl>
          {error ? <p className="empty-state">{error}</p> : null}
          <div className="filter-row" data-testid="workspace-breadcrumbs">
            <button type="button" className="btn ghost compact" onClick={() => setDirPath("")}>
              workspace
            </button>
            {dirPath
              .split("/")
              .filter(Boolean)
              .map((part, index, parts) => {
                const next = parts.slice(0, index + 1).join("/");
                return (
                  <button key={next} type="button" className="btn ghost compact" onClick={() => setDirPath(next)}>
                    {part}
                  </button>
                );
              })}
          </div>
          <ul className="simple-list" data-testid="workspace-dir">
            {dirEntries.map((row) => (
              <li key={row.path}>
                <button
                  type="button"
                  className="finding-title-btn"
                  onClick={() => {
                    if (row.kind === "dir") setDirPath(row.path);
                    else {
                      void fetchWorkspaceFile(row.path)
                        .then(setSelected)
                        .catch((e) => setError((e as Error).message));
                    }
                  }}
                >
                  {row.kind === "dir" ? "Folder" : "File"} · {row.path}
                </button>
              </li>
            ))}
          </ul>
          <div className="filter-row">
            <input
              className="field"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Search workspace files…"
              aria-label="Search workspace files"
            />
            <button type="button" className={`btn ghost compact ${folder === "ALL" ? "active" : ""}`} onClick={() => setFolder("ALL")}>
              All folders
            </button>
            {folders.slice(0, 12).map((name) => (
              <button
                key={name}
                type="button"
                className={`btn ghost compact ${folder === name ? "active" : ""}`}
                onClick={() => setFolder(name)}
              >
                {name}
              </button>
            ))}
          </div>
          <div className="finding-table-wrap">
            <table className="finding-table" data-testid="workspace-files">
              <thead>
                <tr>
                  <th>File</th>
                  <th>Kind</th>
                  <th>Size</th>
                  <th></th>
                </tr>
              </thead>
              <tbody>
                {visible.slice(0, 80).map((row) => (
                  <tr key={row.path} className={selected?.path === row.path ? "active" : ""}>
                    <td>
                      <button
                        type="button"
                        className="finding-title-btn"
                        onClick={() => {
                          void fetchWorkspaceFile(row.path)
                            .then(setSelected)
                            .catch((e) => setError((e as Error).message));
                        }}
                      >
                        <code>{row.path}</code>
                      </button>
                    </td>
                    <td>{row.kind}</td>
                    <td>{row.size}</td>
                    <td>
                      <a className="btn ghost compact" href={workspaceDownloadUrl(row.path)}>
                        Download
                      </a>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          {!visible.length ? <p className="empty-state">No workspace files matched.</p> : null}
          {selected ? (
            <pre className="exec-stdout" data-testid="workspace-preview">
              {selected.binary
                ? `Binary artifact · ${selected.size} bytes · SHA-256 ${selected.sha256 || "NOT RECORDED"}`
                : `${selected.preview || ""}${selected.truncated ? "\n… truncated" : ""}${
                    selected.sha256 ? `\n\nSHA-256 ${selected.sha256}` : ""
                  }`}
            </pre>
          ) : null}
          <div className="finding-table-wrap">
            <table className="finding-table" data-testid="workspace-artifacts">
              <thead>
                <tr>
                  <th>Artifact</th>
                  <th>Tool</th>
                  <th>SHA-256</th>
                </tr>
              </thead>
              <tbody>
                {executions.map((ex) => (
                  <tr key={ex.execution_id}>
                    <td>
                      <code>{ex.execution_id}</code>
                    </td>
                    <td>{ex.tool_id}</td>
                    <td>
                      <code>{ex.artifact_sha256 || "NOT RECORDED"}</code>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <div className="engagement-actions">
            <button type="button" className="btn" onClick={() => setView("reports")}>
              Open reports
            </button>
            <button type="button" className="btn ghost" onClick={() => setView("evidence")}>
              Open evidence
            </button>
            <button type="button" className="btn ghost" onClick={() => setView("research")}>
              Open research
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}

export function ExecutionsPage() {
  const { executions, loadTerminal, terminal, setView } = useCommandCenter();
  const [query, setQuery] = useState("");
  const [tool, setTool] = useState("ALL");
  const [stderr, setStderr] = useState("");
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [page, setPage] = useState(0);
  const [cmdStats, setCmdStats] = useState<Record<string, unknown> | null>(null);
  const selected = executions.find((ex) => ex.execution_id === selectedId) || null;
  const tools = [...new Set(executions.map((ex) => ex.tool_id))];
  const visible = executions.filter((ex) => {
    if (tool !== "ALL" && ex.tool_id !== tool) return false;
    const q = query.trim().toLowerCase();
    if (!q) return true;
    return `${ex.execution_id} ${ex.tool_id} ${ex.observation_id || ""}`.toLowerCase().includes(q);
  });
  const pageSize = 12;
  const pageCount = Math.max(1, Math.ceil(visible.length / pageSize));
  const paged = visible.slice(page * pageSize, page * pageSize + pageSize);
  const errors = Number(cmdStats?.n_nonzero_exit ?? executions.filter((ex) => (ex.exit_code ?? 0) !== 0).length);
  useEffect(() => {
    void fetchCommandStats()
      .then(setCmdStats)
      .catch(() => undefined);
  }, []);
  return (
    <div className="page-wrap" data-testid="executions-page">
      <div className="panel">
        <div className="panel-h">Recorded tool executions</div>
        <div className="panel-b">
          <p className="meta-line">
            Read-only execution history for the authorized lab. Traffic interception and request rewrite are not part of this console.
          </p>
          <div className="engagement-kpis">
            <div className="kpi-card">
              <span className="kpi-card-label">Executions</span>
              <strong className="kpi-card-value research-value">{executions.length}</strong>
            </div>
            <div className="kpi-card">
              <span className="kpi-card-label">Tools</span>
              <strong className="kpi-card-value research-value">{tools.length}</strong>
            </div>
            <div className="kpi-card">
              <span className="kpi-card-label">Non-zero exits</span>
              <strong className="kpi-card-value research-value">{errors}</strong>
            </div>
          </div>
          <div className="filter-row">
            <input
              className="field"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Search executions…"
              aria-label="Search executions"
            />
            <select aria-label="Filter execution tool" value={tool} onChange={(e) => setTool(e.target.value)}>
              <option value="ALL">All tools</option>
              {tools.map((id) => (
                <option key={id} value={id}>
                  {id}
                </option>
              ))}
            </select>
          </div>
          <div className="finding-table-wrap">
            <table className="finding-table">
              <thead>
                <tr>
                  <th>Execution</th>
                  <th>Tool</th>
                  <th>Exit</th>
                  <th>Duration</th>
                  <th>Observation</th>
                  <th></th>
                </tr>
              </thead>
              <tbody>
                {paged.map((ex) => (
                  <tr key={ex.execution_id}>
                    <td>
                      <code>{ex.execution_id}</code>
                    </td>
                    <td>{ex.tool_id}</td>
                    <td>{ex.exit_code ?? "—"}</td>
                    <td>{ex.duration_ms != null ? `${ex.duration_ms} ms` : "—"}</td>
                    <td>
                      <code>{ex.observation_id || "NOT RECORDED"}</code>
                    </td>
                    <td>
                      <button
                        type="button"
                        className="btn compact"
                        onClick={() => {
                          setSelectedId(ex.execution_id);
                          void loadTerminal(ex.execution_id);
                          void fetchStderr(ex.execution_id)
                            .then(setStderr)
                            .catch(() => setStderr(""));
                        }}
                      >
                        View output
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          {!visible.length ? <p className="empty-state">No recorded executions.</p> : null}
          {visible.length ? (
            <div className="filter-row pager-row">
              <button type="button" className="btn ghost compact" disabled={page <= 0} onClick={() => setPage((p) => Math.max(0, p - 1))}>
                Previous
              </button>
              <span className="meta-line">
                Page {page + 1} / {pageCount} · {visible.length} execution(s)
              </span>
              <button type="button" className="btn ghost compact" disabled={page + 1 >= pageCount} onClick={() => setPage((p) => p + 1)}>
                Next
              </button>
            </div>
          ) : null}
          {selected ? (
            <dl className="kv-list compact-kv" data-testid="execution-detail">
              <div>
                <dt>Execution</dt>
                <dd>
                  <code>{selected.execution_id}</code>
                </dd>
              </div>
              <div>
                <dt>Argv</dt>
                <dd>
                  <code>{(selected.argv || []).join(" ") || "NOT RECORDED"}</code>
                </dd>
              </div>
              <div>
                <dt>Stdout SHA-256</dt>
                <dd>
                  <code>{selected.stdout_sha256 || "NOT RECORDED"}</code>
                </dd>
              </div>
              <div>
                <dt>Artifact SHA-256</dt>
                <dd>
                  <code>{selected.artifact_sha256 || "NOT RECORDED"}</code>
                </dd>
              </div>
            </dl>
          ) : null}
          {terminal.executionId ? (
            <>
              <div className="engagement-actions">
                <button
                  type="button"
                  className="btn ghost compact"
                  onClick={() => void navigator.clipboard?.writeText(terminal.stdout || "")}
                >
                  Copy stdout
                </button>
              </div>
              <pre className="exec-stdout" data-testid="execution-stdout">
                {terminal.stdout || "No stdout recorded."}
              </pre>
              {stderr ? (
                <pre className="exec-stdout" data-testid="execution-stderr">
                  {stderr}
                </pre>
              ) : null}
            </>
          ) : null}
          <button type="button" className="btn ghost" onClick={() => setView("activity")}>
            Open activity log
          </button>
        </div>
      </div>
    </div>
  );
}

export function LlmPage() {
  const { status } = useCommandCenter();
  const [chat, setChat] = useState<Record<string, unknown> | null>(null);
  const [error, setError] = useState<string | null>(null);
  const model = status?.model || {};
  const chatModel = ((chat?.model || {}) as Record<string, unknown>) || {};

  useEffect(() => {
    void fetch("/api/chat-bridge/status", { credentials: "same-origin" })
      .then(async (r) => {
        const body = (await r.json()) as Record<string, unknown>;
        if (!r.ok) throw new Error(String(body.message || body.error || `HTTP ${r.status}`));
        setChat(body);
      })
      .catch((e) => setError((e as Error).message));
  }, []);

  return (
    <div className="page-wrap" data-testid="llm-page">
      <div className="panel">
        <div className="panel-h">Local LLM</div>
        <div className="panel-b">
          <p className="meta-line">
            FROZEN local research model only. Remote multi-provider LLM routing is not enabled.
          </p>
          <dl className="kv-list">
            <div>
              <dt>Base</dt>
              <dd>{String(model.base || "Qwen3.5-9B")}</dd>
            </div>
            <div>
              <dt>Adapter</dt>
              <dd>{String(model.adapter || "FROZEN LoRA")}</dd>
            </div>
            <div>
              <dt>Frozen</dt>
              <dd>{model.frozen === false ? "no" : "yes"}</dd>
            </div>
            <div>
              <dt>Prompt</dt>
              <dd>{String(model.prompt_candidate || "P2")}</dd>
            </div>
            <div>
              <dt>Chat prototype</dt>
              <dd>
                {error
                  ? error
                  : chat
                    ? String(chatModel.loaded ? "loaded" : chat.status || "reachable")
                    : "checking"}
              </dd>
            </div>
            <div>
              <dt>GPU</dt>
              <dd>{chat ? String(chatModel.gpu ?? chat.gpu ?? chat.device ?? "NOT RECORDED") : "—"}</dd>
            </div>
            <div>
              <dt>Profile</dt>
              <dd>{String(chatModel.interactive_default_profile || "detailed")}</dd>
            </div>
          </dl>
        </div>
      </div>
    </div>
  );
}

export function ApprovalsPage() {
  const { status } = useCommandCenter();
  const [auth, setAuth] = useState<Record<string, unknown> | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [records, setRecords] = useState<ActivityLogEvent[]>([]);
  const live = status?.live_authorization || {};

  useEffect(() => {
    void fetchAuthorization()
      .then(setAuth)
      .catch((e) => setError((e as Error).message));
    void fetchActivityLog()
      .then((pack) =>
        setRecords(
          (pack.events || []).filter(
            (e) => e.component_class === "AUTHORIZATION" || String(e.category).includes("AUTHORIZATION"),
          ),
        ),
      )
      .catch(() => undefined);
  }, []);

  return (
    <div className="page-wrap" data-testid="approvals-page">
      <div className="panel">
        <div className="panel-h">Lab approval records</div>
        <div className="panel-b">
          <p className="meta-line">
            Authorization history for the local lab. Intercept/MITM approval workflows are not included.
          </p>
          {error ? <p className="empty-state">{error}</p> : null}
          <dl className="kv-list">
            <div>
              <dt>Live authorized</dt>
              <dd>{live.live_session_authorized ? "yes" : "no"}</dd>
            </div>
            <div>
              <dt>Scan gate</dt>
              <dd>{live.live_scan_gate_open ? "open" : "closed"}</dd>
            </div>
            <div>
              <dt>Infer gate</dt>
              <dd>{live.live_infer_gate_open ? "open" : "closed"}</dd>
            </div>
            <div>
              <dt>Pilot approval</dt>
              <dd>
                <code>{String(auth?.approval_ref || status?.authorization?.approval_ref || "NOT RECORDED")}</code>
              </dd>
            </div>
            <div>
              <dt>Approved URLs</dt>
              <dd>{Array.isArray(auth?.approved_urls) ? (auth?.approved_urls as string[]).join(", ") : "NOT RECORDED"}</dd>
            </div>
            <div>
              <dt>Note</dt>
              <dd>{String(auth?.note || "A new assessment requires separate explicit user approval.")}</dd>
            </div>
          </dl>
          <div className="finding-table-wrap">
            <table className="finding-table" data-testid="approval-records">
              <thead>
                <tr>
                  <th>Seq</th>
                  <th>Summary</th>
                  <th>Tool</th>
                  <th>Outcome</th>
                </tr>
              </thead>
              <tbody>
                {records.map((ev) => (
                  <tr key={ev.event_id}>
                    <td>{ev.seq}</td>
                    <td>{ev.summary}</td>
                    <td>{ev.tool_name || "—"}</td>
                    <td>{ev.outcome}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          {!records.length ? <p className="empty-state">No authorization events recorded.</p> : null}
        </div>
      </div>
    </div>
  );
}

export function LogsPage() {
  const { status, events, backendError, connected, liveSessionId } = useCommandCenter();
  const [query, setQuery] = useState("");
  const [klass, setKlass] = useState("ALL");
  const [logEvents, setLogEvents] = useState<ActivityLogEvent[]>([]);
  const [tick, setTick] = useState(0);
  const [page, setPage] = useState(0);
  const [historyTotal, setHistoryTotal] = useState(0);
  const [liveLines, setLiveLines] = useState<string[]>([]);
  const [streaming, setStreaming] = useState(false);
  const pageSize = 40;

  useEffect(() => {
    void fetchLogsHistory(page * pageSize, pageSize, query, klass === "ALL" ? "" : klass)
      .then((pack) => {
        if (pack.events?.length) {
          setLogEvents(pack.events);
          setHistoryTotal(pack.n || pack.events.length);
          return;
        }
        return fetchLogs(query, klass === "ALL" ? "" : klass).then((fallback) => {
          if (fallback.events?.length) {
            setLogEvents(fallback.events);
            setHistoryTotal(fallback.n || fallback.events.length);
          } else {
            return fetchActivityLog().then((activity) => {
              setLogEvents(activity.events || []);
              setHistoryTotal((activity.events || []).length);
            });
          }
        });
      })
      .catch(() => {
        void fetchActivityLog()
          .then((pack) => {
            setLogEvents(pack.events || []);
            setHistoryTotal((pack.events || []).length);
          })
          .catch(() => undefined);
      });
  }, [tick, page, query, klass]);

  useEffect(() => {
    const timer = window.setInterval(() => setTick((n) => n + 1), 15000);
    return () => window.clearInterval(timer);
  }, []);

  const visible = logEvents.filter((ev) => {
    if (klass !== "ALL" && ev.component_class !== klass) return false;
    const q = query.trim().toLowerCase();
    if (!q) return true;
    return `${ev.summary} ${ev.tool_name || ""} ${ev.component_class}`.toLowerCase().includes(q);
  });
  const classes = [...new Set(logEvents.map((ev) => ev.component_class))];
  const pageCount = Math.max(1, Math.ceil((historyTotal || visible.length) / pageSize));

  const startLiveReplay = () => {
    setStreaming(true);
    setLiveLines([]);
    const source = new EventSource("/api/research/command-center/logs/stream?delay_ms=40");
    source.addEventListener("log", (event) => {
      try {
        const row = JSON.parse((event as MessageEvent).data) as ActivityLogEvent;
        setLiveLines((prev) => [...prev.slice(-199), `${row.component_class} ${row.summary}`]);
      } catch {
        /* ignore malformed replay lines */
      }
    });
    source.addEventListener("done", () => {
      source.close();
      setStreaming(false);
    });
    source.onerror = () => {
      source.close();
      setStreaming(false);
    };
  };

  return (
    <div className="page-wrap" data-testid="logs-page">
      <div className="panel">
        <div className="panel-h">System logs</div>
        <div className="panel-b">
          <dl className="kv-list">
            <div>
              <dt>API</dt>
              <dd>{connected ? "connected" : "offline"}</dd>
            </div>
            <div>
              <dt>Backend error</dt>
              <dd>{backendError || "none"}</dd>
            </div>
            <div>
              <dt>Live session</dt>
              <dd>
                <code>{liveSessionId || "NOT OPEN"}</code>
              </dd>
            </div>
            <div>
              <dt>Missing backend</dt>
              <dd>{(status?.missing_backend || []).join("; ") || "none"}</dd>
            </div>
          </dl>
          <div className="filter-row">
            <input
              className="field"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Search logs…"
              aria-label="Search logs"
            />
            <select aria-label="Filter log class" value={klass} onChange={(e) => setKlass(e.target.value)}>
              <option value="ALL">All classes</option>
              {classes.map((c) => (
                <option key={c} value={c}>
                  {c}
                </option>
              ))}
            </select>
            <button type="button" className="btn ghost compact" onClick={() => setTick((n) => n + 1)}>
              Refresh logs
            </button>
            <button type="button" className="btn ghost compact" disabled={streaming} onClick={startLiveReplay}>
              {streaming ? "Replaying…" : "Live replay"}
            </button>
            <button
              type="button"
              className="btn ghost compact"
              onClick={() => {
                const text = visible.map((ev) => `${ev.seq} ${ev.component_class} ${ev.summary}`).join("\n");
                const blob = new Blob([text], { type: "text/plain" });
                const url = URL.createObjectURL(blob);
                const a = document.createElement("a");
                a.href = url;
                a.download = "websec-logs.txt";
                a.click();
                URL.revokeObjectURL(url);
              }}
            >
              Export logs
            </button>
          </div>
          <ol className="timeline compact-log">
            {visible.map((ev) => (
              <li key={ev.event_id}>
                <strong>{ev.component_class}</strong> {ev.summary}
              </li>
            ))}
          </ol>
          {liveLines.length ? (
            <ol className="timeline compact-log" data-testid="logs-live">
              {liveLines.map((line, i) => (
                <li key={`${line}-${i}`}>{line}</li>
              ))}
            </ol>
          ) : null}
          {visible.length ? (
            <div className="filter-row pager-row">
              <button type="button" className="btn ghost compact" disabled={page <= 0} onClick={() => setPage((p) => Math.max(0, p - 1))}>
                Previous
              </button>
              <span className="meta-line">
                Page {page + 1} / {pageCount}
              </span>
              <button type="button" className="btn ghost compact" disabled={page + 1 >= pageCount} onClick={() => setPage((p) => p + 1)}>
                Next
              </button>
            </div>
          ) : null}
          {!visible.length && !events.length ? <p className="empty-state">No timeline events recorded.</p> : null}
        </div>
      </div>
    </div>
  );
}

export function NotificationsPage() {
  const { connected, backendError, status, tools, findings, setView } = useCommandCenter();
  const [remote, setRemote] = useState<Array<{ id: string; tone: string; title: string; detail: string; view?: string }>>([]);
  const notices = useMemo(
    () =>
      buildNotices({
        connected,
        backendError,
        liveAuthorized: Boolean(status?.live_authorization?.live_session_authorized),
        liveGateOpen: Boolean(status?.live_authorization?.live_scan_gate_open ?? status?.sse?.live_scan_gate_open),
        tools,
        findings,
      }),
    [connected, backendError, status, tools, findings],
  );
  useEffect(() => {
    void fetchNotifications()
      .then((pack) => {
        if (pack.notices?.length) setRemote(pack.notices);
      })
      .catch(() => undefined);
  }, []);
  const viewFor = (id: string, view?: string) => {
    if (view) return view;
    if (id.includes("auth")) return "approvals";
    if (id.includes("tool")) return "tools";
    if (id.includes("review") || id.includes("finding")) return "findings";
    if (id.includes("scan")) return "settings";
    return "command";
  };
  const rows = remote.length ? remote : notices;
  return (
    <div className="page-wrap" data-testid="notifications-page">
      <div className="panel">
        <div className="panel-h">Local notifications</div>
        <div className="panel-b">
          <p className="meta-line">Local in-app notices only. External chat-app pentest control is not enabled.</p>
          <ul className="notice-list">
            {rows.map((n) => (
              <li key={n.id} className={`notice ${n.tone}`}>
                <button
                  type="button"
                  className="finding-title-btn"
                  onClick={() => setView(viewFor(n.id, "view" in n ? n.view : undefined) as Parameters<typeof setView>[0])}
                >
                  <strong>{n.title}</strong>
                </button>
                <p>{n.detail}</p>
              </li>
            ))}
          </ul>
        </div>
      </div>
    </div>
  );
}

export function LlmRecordsPage() {
  const [events, setEvents] = useState<ActivityLogEvent[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [selected, setSelected] = useState<ActivityLogEvent | null>(null);
  const [query, setQuery] = useState("");
  const [tool, setTool] = useState("ALL");
  const [page, setPage] = useState(0);
  const [summary, setSummary] = useState<Record<string, unknown> | null>(null);

  useEffect(() => {
    void fetchLlmRecords()
      .then((pack) => {
        if (pack.records?.length) {
          setEvents(pack.records);
          return;
        }
        return fetchActivityLog().then((fallback) =>
          setEvents((fallback.events || []).filter((e) => e.component_class === "MODEL")),
        );
      })
      .catch(() =>
        fetchActivityLog()
          .then((pack) => setEvents((pack.events || []).filter((e) => e.component_class === "MODEL")))
          .catch((e) => setError((e as Error).message)),
      )
      .finally(() => setLoading(false));
    void fetchLlmSummary()
      .then(setSummary)
      .catch(() => undefined);
  }, []);

  const tools = [...new Set(events.map((e) => e.tool_name).filter(Boolean))] as string[];
  const visible = events.filter((ev) => {
    if (tool !== "ALL" && ev.tool_name !== tool) return false;
    const q = query.trim().toLowerCase();
    if (!q) return true;
    return `${ev.summary} ${ev.tool_name || ""}`.toLowerCase().includes(q);
  });

  return (
    <div className="page-wrap" data-testid="llm-records-page">
      <div className="panel">
        <div className="panel-h">LLM recording</div>
        <div className="panel-b">
          <p className="meta-line">
            Read-only FROZEN model decision records. This page does not start inference or capture third-party provider traffic.
            Tokens: {String(summary?.tokens || "NOT RECORDED")}.
          </p>
          {error ? <p className="empty-state">{error}</p> : null}
          <div className="filter-row">
            <input
              className="field"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Search model records…"
              aria-label="Search model records"
            />
            <select aria-label="Filter model record tool" value={tool} onChange={(e) => setTool(e.target.value)}>
              <option value="ALL">All tools</option>
              {tools.map((id) => (
                <option key={id} value={id}>
                  {id}
                </option>
              ))}
            </select>
          </div>
          <div className="finding-table-wrap">
            <table className="finding-table">
              <thead>
                <tr>
                  <th>Seq</th>
                  <th>Summary</th>
                  <th>Tool</th>
                  <th>Outcome</th>
                </tr>
              </thead>
              <tbody>
                {visible.slice(page * 20, page * 20 + 20).map((ev) => (
                  <tr key={ev.event_id} className={selected?.event_id === ev.event_id ? "active" : ""}>
                    <td>{ev.seq}</td>
                    <td>
                      <button type="button" className="finding-title-btn" onClick={() => setSelected(ev)}>
                        {ev.summary}
                      </button>
                    </td>
                    <td>{ev.tool_name || "—"}</td>
                    <td>{ev.outcome}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          {loading ? <p className="empty-state">Loading model records…</p> : null}
          {!loading && !visible.length && !error ? <p className="empty-state">No model records available.</p> : null}
          {visible.length > 20 ? (
            <div className="filter-row pager-row">
              <button type="button" className="btn ghost compact" disabled={page <= 0} onClick={() => setPage((p) => Math.max(0, p - 1))}>
                Previous
              </button>
              <span className="meta-line">Page {page + 1}</span>
              <button
                type="button"
                className="btn ghost compact"
                disabled={(page + 1) * 20 >= visible.length}
                onClick={() => setPage((p) => p + 1)}
              >
                Next
              </button>
            </div>
          ) : null}
          {selected ? (
            <>
              <button
                type="button"
                className="btn ghost compact"
                onClick={() => void navigator.clipboard?.writeText(JSON.stringify(selected.details || selected, null, 2))}
              >
                Copy record
              </button>
              <pre className="exec-stdout" data-testid="llm-record-detail">
                {JSON.stringify(selected.details || selected, null, 2)}
              </pre>
            </>
          ) : null}
        </div>
      </div>
    </div>
  );
}

export function AgentsPage() {
  const [agent, setAgent] = useState<Record<string, unknown> | null>(null);
  const [registry, setRegistry] = useState<Record<string, unknown> | null>(null);
  const [catalog, setCatalog] = useState<Array<Record<string, unknown>>>([]);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    void Promise.all([
      fetch("/api/agent/status", { credentials: "same-origin" }).then((r) => r.json()),
      fetch("/api/agent/foundation/registry", { credentials: "same-origin" }).then((r) => r.json()),
      fetch("/api/research/command-center/agents", { credentials: "same-origin" }).then((r) => r.json()),
    ])
      .then(([a, r, c]) => {
        setAgent(a as Record<string, unknown>);
        setRegistry(r as Record<string, unknown>);
        const rows = (c as { agents?: Array<Record<string, unknown>> }).agents;
        if (Array.isArray(rows)) setCatalog(rows);
      })
      .catch((e) => setError((e as Error).message));
  }, []);

  const tools = Array.isArray(registry?.tools) ? (registry?.tools as Array<Record<string, unknown>>) : [];
  return (
    <div className="page-wrap" data-testid="agents-page">
      <div className="panel">
        <div className="panel-h">Lab agents</div>
        <div className="panel-b">
          <p className="meta-line">
            Read-only status for the passive WebSec agent and dry-run foundation. Pentest planner/worker agents are not enabled.
          </p>
          {error ? <p className="empty-state">{error}</p> : null}
          <dl className="kv-list">
            <div>
              <dt>Passive only</dt>
              <dd>{String(agent?.passive_only ?? "—")}</dd>
            </div>
            <div>
              <dt>Active scan</dt>
              <dd>{String(agent?.active_scan ?? "—")}</dd>
            </div>
            <div>
              <dt>Foundation tools</dt>
              <dd>{tools.length || String((registry?.summary as Record<string, unknown> | undefined)?.n_tools ?? "—")}</dd>
            </div>
            <div>
              <dt>Arbitrary shell</dt>
              <dd>{String(((registry?.safety as Record<string, unknown> | undefined)?.arbitrary_shell) ?? false)}</dd>
            </div>
          </dl>
          <ul className="simple-list" data-testid="agent-catalog">
            {catalog.map((row) => (
              <li key={String(row.key || row.name)}>
                <div className="simple-list-title">{String(row.name || row.key)}</div>
                <div className="meta-line">
                  {String(row.mode || "status")} · {String(row.note || "")}
                </div>
              </li>
            ))}
          </ul>
          <ul className="simple-list" data-testid="agent-tools">
            {tools.map((tool, i) => (
              <li key={String(tool.tool_id || tool.name || i)}>
                <div className="simple-list-title">{String(tool.name || tool.tool_id || "tool")}</div>
                <div className="meta-line">{String(tool.tool_id || tool.category || "foundation")}</div>
              </li>
            ))}
          </ul>
        </div>
      </div>
    </div>
  );
}

export function ChatBotPage() {
  const [status, setStatus] = useState<Record<string, unknown> | null>(null);
  const [error, setError] = useState<string | null>(null);
  const { setView } = useCommandCenter();

  useEffect(() => {
    void fetch("/api/chat-bridge/status", { credentials: "same-origin" })
      .then(async (r) => {
        const body = (await r.json()) as Record<string, unknown>;
        if (!r.ok) throw new Error(String(body.message || body.error || `HTTP ${r.status}`));
        setStatus(body);
      })
      .catch((e) => setError((e as Error).message));
  }, []);

  const model = (status?.model || {}) as Record<string, unknown>;
  return (
    <div className="page-wrap" data-testid="chatbot-page">
      <div className="panel">
        <div className="panel-h">Local chat bot</div>
        <div className="panel-b">
          <p className="meta-line">
            Localhost FROZEN chat bridge only. External chat-app control planes are not connected.
          </p>
          {error ? <p className="empty-state">{error}</p> : null}
          <dl className="kv-list">
            <div>
              <dt>Bind</dt>
              <dd>
                <code>{String(status?.bind || "127.0.0.1")}</code>
              </dd>
            </div>
            <div>
              <dt>Loaded</dt>
              <dd>{String(model.loaded ?? status?.loaded ?? "—")}</dd>
            </div>
            <div>
              <dt>GPU</dt>
              <dd>{String(model.gpu ?? "—")}</dd>
            </div>
            <div>
              <dt>Profile</dt>
              <dd>{String(model.interactive_default_profile || "detailed")}</dd>
            </div>
          </dl>
          <button type="button" className="btn" onClick={() => setView("chat")}>
            Open Chat
          </button>
        </div>
      </div>
    </div>
  );
}

export function EngagementShortcuts() {
  const { assessment, findings, tools, setView } = useCommandCenter();
  const findingCount = uniqueFindings(findings).length;
  const assets = assetInventory(findings, "http://127.0.0.1:3000").length;
  return (
    <div className="engagement-kpis" data-testid="engagement-shortcuts">
      <button type="button" className="kpi-card" onClick={() => setView("tasks")}>
        <span className="kpi-card-label">Task</span>
        <strong className="kpi-card-value research-value">{assessment?.assessment_id || "—"}</strong>
      </button>
      <button type="button" className="kpi-card" onClick={() => setView("findings")}>
        <span className="kpi-card-label">Findings</span>
        <strong className="kpi-card-value research-value">{findingCount}</strong>
      </button>
      <button type="button" className="kpi-card" onClick={() => setView("assets")}>
        <span className="kpi-card-label">Assets</span>
        <strong className="kpi-card-value research-value">{assets}</strong>
      </button>
      <button type="button" className="kpi-card" onClick={() => setView("coverage")}>
        <span className="kpi-card-label">Tools</span>
        <strong className="kpi-card-value research-value">{tools.length}</strong>
      </button>
    </div>
  );
}