import { useEffect, useMemo, useRef, useState } from "react";
import { useCommandCenter } from "../state/CommandCenterContext";

function execStatusClass(status?: string, exit?: number): string {
  const s = (status || "").toUpperCase();
  if (s === "RUNNING") return "warn";
  if (s === "COMPLETED" || exit === 0) return "ok";
  if (s === "FAILED" || s === "BLOCKED" || s === "CANCELLED" || (exit != null && exit !== 0)) return "bad";
  return "";
}

export function LiveTerminal() {
  const { executions, terminal, setTerminalPause, loadTerminal } = useCommandCenter();
  const [query, setQuery] = useState("");
  const [tab, setTab] = useState<"stdout" | "stderr">("stdout");
  const preRef = useRef<HTMLPreElement>(null);

  const selected = useMemo(
    () => executions.find((e) => e.execution_id === terminal.executionId) || executions[0],
    [executions, terminal.executionId],
  );

  useEffect(() => {
    if (selected && !terminal.executionId) {
      void loadTerminal(selected.execution_id);
    }
  }, [selected, terminal.executionId, loadTerminal]);

  useEffect(() => {
    if (!terminal.pause && preRef.current) {
      preRef.current.scrollTop = preRef.current.scrollHeight;
    }
  }, [terminal.stdout, terminal.stderr, terminal.pause, tab]);

  const raw = tab === "stderr" ? terminal.stderr || "" : terminal.stdout || "";
  const filtered = query
    ? raw
        .split("\n")
        .filter((l) => l.toLowerCase().includes(query.toLowerCase()))
        .join("\n")
    : raw;

  const statusLabel =
    selected?.status ||
    (selected?.exit_code === 0 ? "COMPLETED" : selected?.exit_code != null ? "FAILED" : "—");

  return (
    <section className="panel execution-panel">
      <div className="panel-h">
        <span>TERMINAL</span>
        <div className="panel-h-actions">
          <select
            value={terminal.executionId || selected?.execution_id || ""}
            onChange={(e) => void loadTerminal(e.target.value)}
            className="field select-inline"
            aria-label="Select execution"
          >
            {executions.length === 0 ? <option value="">No executions</option> : null}
            {executions.map((ex) => (
              <option key={ex.execution_id} value={ex.execution_id}>
                {ex.tool_id} · {ex.execution_id.slice(0, 12)}
              </option>
            ))}
          </select>
          <button type="button" className="btn ghost compact" onClick={() => setTerminalPause(!terminal.pause)}>
            {terminal.pause ? "Resume" : "Pause"}
          </button>
          <button
            type="button"
            className="btn ghost compact"
            onClick={() => navigator.clipboard?.writeText(raw)}
          >
            Copy
          </button>
        </div>
      </div>
      <div className="panel-b">
        {selected ? (
          <dl className="kv-list exec-meta compact-kv">
            <div>
              <dt>Tool</dt>
              <dd>{selected.tool_id}</dd>
            </div>
            <div>
              <dt>Exec</dt>
              <dd>
                <code>{selected.execution_id.slice(0, 18)}…</code>
              </dd>
            </div>
            <div>
              <dt>Status</dt>
              <dd>
                <span className={`pill ${execStatusClass(selected.status, selected.exit_code)}`}>
                  {statusLabel}
                </span>
                {selected.is_mock ? <span className="pill warn">MOCK</span> : <span className="pill ok">REAL</span>}
              </dd>
            </div>
            <div>
              <dt>SHA</dt>
              <dd>
                <code>
                  {(selected.artifact_sha256 || selected.stdout_sha256 || "—").toString().slice(0, 16)}
                  {(selected.artifact_sha256 || selected.stdout_sha256) ? "…" : ""}
                </code>
              </dd>
            </div>
          </dl>
        ) : (
          <p className="meta-line">No execution selected.</p>
        )}

        <div className="filter-row">
          <button
            type="button"
            className={`btn ghost ${tab === "stdout" ? "active" : ""}`}
            onClick={() => setTab("stdout")}
          >
            stdout
          </button>
          <button
            type="button"
            className={`btn ghost ${tab === "stderr" ? "active" : ""}`}
            onClick={() => setTab("stderr")}
          >
            stderr
          </button>
          <input
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Search…"
            className="field search-inline"
          />
        </div>
        {selected?.timed_out ? <p className="meta-line warn-text">TIMED OUT</p> : null}
        <pre ref={preRef} className="terminal execution-terminal">
          {filtered || (tab === "stderr" ? "(no stderr)" : "(no stdout)")}
        </pre>
      </div>
    </section>
  );
}
