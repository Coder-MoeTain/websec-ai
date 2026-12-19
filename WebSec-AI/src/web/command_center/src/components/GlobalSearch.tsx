import { useEffect, useMemo, useState } from "react";
import { fetchSearch, fetchWorkspace } from "../api/client";
import { assetInventory, findingIdOf, titleOf, uniqueFindings } from "../lib/engagement";
import { useCommandCenter } from "../state/CommandCenterContext";
import type { View } from "../state/CommandCenterContext";

type Hit = { kind: string; id: string; title: string; view: View; detail?: string };

const VIEW_OK = new Set<View>([
  "command",
  "chat",
  "scan",
  "autonomous",
  "tasks",
  "findings",
  "assets",
  "coverage",
  "workspace",
  "evidence",
  "executions",
  "tools",
  "reports",
  "activity",
  "llm",
  "llm-records",
  "agents",
  "chatbot",
  "research",
  "approvals",
  "notifications",
  "logs",
  "settings",
]);

export function GlobalSearch() {
  const { findings, executions, tools, status, setView } = useCommandCenter();
  const [open, setOpen] = useState(false);
  const [query, setQuery] = useState("");
  const [remote, setRemote] = useState<Hit[]>([]);
  const [files, setFiles] = useState<Array<{ path: string; name: string }>>([]);

  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "k") {
        event.preventDefault();
        setOpen(true);
      }
      if (event.key === "Escape") setOpen(false);
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  useEffect(() => {
    if (!open) return;
    void fetchWorkspace()
      .then((pack) => setFiles((pack.entries || []).map((row) => ({ path: row.path, name: row.name }))))
      .catch(() => setFiles([]));
  }, [open]);

  useEffect(() => {
    const q = query.trim();
    if (!open || !q) {
      setRemote([]);
      return;
    }
    const handle = window.setTimeout(() => {
      void fetchSearch(q)
        .then((pack) =>
          setRemote(
            (pack.hits || [])
              .filter((hit) => VIEW_OK.has(hit.view as View))
              .map((hit) => ({ ...hit, view: hit.view as View })),
          ),
        )
        .catch(() => setRemote([]));
    }, 180);
    return () => window.clearTimeout(handle);
  }, [open, query]);

  const localHits = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return [] as Hit[];
    const hits: Hit[] = [];
    const add = (hit: Hit) => {
      if (`${hit.id} ${hit.title} ${hit.detail || ""}`.toLowerCase().includes(q)) hits.push(hit);
    };
    for (const { finding } of uniqueFindings(findings)) {
      const id = findingIdOf(finding);
      add({ kind: "finding", id, title: titleOf(finding, id), view: "findings", detail: finding.scanner || finding.scanner_source });
    }
    for (const row of assetInventory(findings, String(status?.assessment?.target_recorded || "http://127.0.0.1:3000"))) {
      add({ kind: "asset", id: row.asset, title: row.asset, view: "assets", detail: `${row.findings} findings` });
    }
    for (const ex of executions) {
      add({ kind: "execution", id: ex.execution_id, title: ex.tool_id, view: "executions", detail: ex.observation_id });
    }
    for (const tool of tools) {
      add({
        kind: "tool",
        id: String(tool.tool_id || ""),
        title: String(tool.name || tool.tool_id || ""),
        view: "tools",
        detail: String(tool.status || ""),
      });
    }
    for (const file of files) {
      add({ kind: "file", id: file.path, title: file.name || file.path, view: "workspace", detail: file.path });
    }
    return hits.slice(0, 20);
  }, [query, findings, executions, tools, status, files]);

  const hits = remote.length ? remote : localHits;

  return (
    <>
      <button type="button" className="artex-icon-btn" aria-label="Global search" onClick={() => setOpen(true)}>
        Search
      </button>
      {open ? (
        <div className="search-overlay" data-testid="global-search" role="dialog" aria-label="Global search">
          <div className="search-panel">
            <input
              className="field"
              autoFocus
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Search findings, assets, tools, files…"
              aria-label="Global search query"
            />
            <ul className="search-hits">
              {hits.map((hit) => (
                <li key={`${hit.kind}-${hit.id}`}>
                  <button
                    type="button"
                    className="finding-title-btn"
                    onClick={() => {
                      setView(hit.view);
                      setOpen(false);
                    }}
                  >
                    <strong>{hit.title}</strong>
                    <span className="meta-line">
                      {hit.kind} · {hit.id}
                    </span>
                  </button>
                </li>
              ))}
            </ul>
            {!hits.length && query.trim() ? <p className="empty-state">No matches.</p> : null}
            <button type="button" className="btn ghost compact" onClick={() => setOpen(false)}>
              Close search
            </button>
          </div>
        </div>
      ) : null}
    </>
  );
}
