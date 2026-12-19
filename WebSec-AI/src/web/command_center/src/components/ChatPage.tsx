import { FormEvent, useEffect, useMemo, useRef, useState } from "react";
import { fetchChatMentions } from "../api/client";

type EvidenceItem = Record<string, unknown>;
type ChatTurn = { role: "user" | "assistant"; content: string; meta?: string };
type Conversation = { id: string; title: string; updated: string; turns: ChatTurn[]; pinned?: boolean };

const STORE_KEY = "websec_cc_chats";

function loadConversations(): Conversation[] {
  try {
    const raw = localStorage.getItem(STORE_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw) as Conversation[];
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

function saveConversations(items: Conversation[]) {
  try {
    localStorage.setItem(STORE_KEY, JSON.stringify(items.slice(0, 20)));
  } catch {
    /* ignore */
  }
}

function newConversation(): Conversation {
  return {
    id: `c_${Date.now()}`,
    title: "New conversation",
    updated: new Date().toISOString(),
    turns: [],
  };
}

function evidenceLabel(item: EvidenceItem, index: number): string {
  const labels = (item.labels || {}) as Record<string, unknown>;
  return String(
    labels.name || labels.cve_id || labels.cwe_id || item.title || item.name || item.record_identifier || item.doc_id || `Evidence ${index + 1}`,
  );
}

function adapterPrefix(value: unknown): string {
  const text = String(value || "");
  return text ? `${text.slice(0, 12)}…` : "—";
}

export function ChatPage() {
  const [status, setStatus] = useState<Record<string, unknown> | null>(null);
  const [offline, setOffline] = useState<string | null>(null);
  const [conversations, setConversations] = useState<Conversation[]>(() => {
    const existing = loadConversations();
    return existing.length ? existing : [newConversation()];
  });
  const [activeId, setActiveId] = useState(() => conversations[0]?.id);
  const [draft, setDraft] = useState("");
  const [busy, setBusy] = useState(false);
  const [enableRag, setEnableRag] = useState(true);
  const [enableStream, setEnableStream] = useState(true);
  const [profile, setProfile] = useState("detailed");
  const [error, setError] = useState<string | null>(null);
  const [warning, setWarning] = useState<string | null>(null);
  const [evidence, setEvidence] = useState<EvidenceItem[]>([]);
  const [timing, setTiming] = useState<string>("—");
  const [foundation, setFoundation] = useState("dry-run only · active blocked");
  const [jobId, setJobId] = useState<string | null>(null);
  const [listQuery, setListQuery] = useState("");
  const [mentions, setMentions] = useState<Array<{ kind: string; id: string; title: string }>>([]);
  const scroller = useRef<HTMLDivElement | null>(null);
  const abortRef = useRef<AbortController | null>(null);

  useEffect(() => {
    const at = draft.lastIndexOf("@");
    if (at < 0 || /\s/.test(draft.slice(at + 1))) {
      setMentions([]);
      return;
    }
    const q = draft.slice(at + 1);
    void fetchChatMentions(q)
      .then((pack) => setMentions((pack.mentions || []).slice(0, 8)))
      .catch(() => setMentions([]));
  }, [draft]);

  const active = useMemo(
    () => conversations.find((c) => c.id === activeId) || conversations[0],
    [conversations, activeId],
  );
  const visibleConversations = useMemo(() => {
    const q = listQuery.trim().toLowerCase();
    return [...conversations]
      .filter((c) => !q || c.title.toLowerCase().includes(q) || c.turns.some((t) => t.content.toLowerCase().includes(q)))
      .sort((a, b) => Number(Boolean(b.pinned)) - Number(Boolean(a.pinned)) || b.updated.localeCompare(a.updated));
  }, [conversations, listQuery]);

  useEffect(() => {
    saveConversations(conversations);
  }, [conversations]);

  useEffect(() => {
    void fetch("/api/chat-bridge/status", { credentials: "same-origin" })
      .then(async (r) => {
        const body = await r.json();
        if (!r.ok || body.ok === false) {
          setOffline(String(body.message || body.error || `HTTP ${r.status}`));
          setStatus(null);
          return;
        }
        setOffline(null);
        setStatus(body);
      })
      .catch((e: Error) => setOffline(e.message));
  }, []);

  useEffect(() => {
    const el = scroller.current;
    if (!el) return;
    if (typeof el.scrollTo === "function") {
      el.scrollTo({ top: el.scrollHeight });
    } else {
      el.scrollTop = el.scrollHeight;
    }
  }, [active?.turns, busy]);

  function updateActive(mutator: (c: Conversation) => Conversation) {
    setConversations((prev) => prev.map((c) => (c.id === active?.id ? mutator(c) : c)));
  }

  function deleteConversation(id: string) {
    setConversations((prev) => {
      const next = prev.filter((c) => c.id !== id);
      const ensured = next.length ? next : [newConversation()];
      if (activeId === id) setActiveId(ensured[0].id);
      return ensured;
    });
  }

  async function loadModel() {
    setError(null);
    try {
      const r = await fetch("/api/chat-bridge/load", { method: "POST", credentials: "same-origin" });
      const body = await r.json();
      if (!r.ok || body.ok === false) throw new Error(body.message || body.error || `HTTP ${r.status}`);
      setStatus((prev) => ({ ...(prev || {}), model: body.model }));
      setOffline(null);
    } catch (e) {
      setError((e as Error).message);
    }
  }

  async function runSideAction(kind: "workflow" | "dry-run") {
    if (!active || busy) return;
    const question = draft.trim() || active.title || "Authorized defensive review";
    setBusy(true);
    setError(null);
    setWarning(null);
    try {
      if (kind === "workflow") {
        const r = await fetch("/api/chat-bridge/workflow", {
          method: "POST",
          credentials: "same-origin",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            question,
            synthetic_logs: "fail x3 from 203.0.113.9 then success from 10.0.0.5",
            enable_rag: enableRag,
            enable_agent: true,
          }),
        });
        const body = await r.json();
        if (!r.ok || body.error) throw new Error(body.message || body.error || `HTTP ${r.status}`);
        updateActive((c) => ({
          ...c,
          updated: new Date().toISOString(),
          turns: [
            ...c.turns,
            {
              role: "assistant",
              content: String(body.executive_report || ""),
              meta: `workflow · ${body.latency_s ?? "—"}s`,
            },
          ],
        }));
        if (Array.isArray(body.evidence)) setEvidence(body.evidence as EvidenceItem[]);
        setTiming(`workflow · ${body.latency_s ?? "—"}s`);
      } else {
        setFoundation("running dry-run…");
        const r = await fetch("/api/chat-bridge/dry-run", {
          method: "POST",
          credentials: "same-origin",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ query: question, force_live: false }),
        });
        const body = await r.json();
        if (!r.ok || body.ok === false) throw new Error(body.message || body.error || `HTTP ${r.status}`);
        const session = (body.session || {}) as Record<string, unknown>;
        const report = (session.report || {}) as Record<string, unknown>;
        const summary = String(report.executive_summary || JSON.stringify(body).slice(0, 1200));
        updateActive((c) => ({
          ...c,
          updated: new Date().toISOString(),
          turns: [...c.turns, { role: "assistant", content: summary, meta: "foundation dry-run" }],
        }));
        setTiming(`dry-run · ${String(session.state || "done")}`);
        setFoundation(`dry-run ${String(session.state || "done")} · active blocked`);
      }
    } catch (e) {
      setError((e as Error).message);
      if (kind === "dry-run") setFoundation("dry-run error");
    } finally {
      setBusy(false);
    }
  }

  async function cancelChat() {
    if (jobId) {
      try {
        await fetch("/api/chat-bridge/cancel", {
          method: "POST",
          credentials: "same-origin",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ job_id: jobId }),
        });
      } catch {
        /* abort locally even if cancel proxy fails */
      }
    }
    abortRef.current?.abort();
  }

  async function sendOnce(message: string, history: Array<{ role: string; content: string }>, signal: AbortSignal) {
    const r = await fetch("/api/chat-bridge/chat", {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ message, history, enable_rag: enableRag, profile }),
      signal,
    });
    const body = await r.json();
    if (!r.ok || body.ok === false) throw new Error(body.message || body.error || `HTTP ${r.status}`);
    const answer = String(body.answer || "");
    updateActive((c) => {
      const turns = [...c.turns];
      turns[turns.length - 1] = {
        role: "assistant",
        content: answer,
        meta: [`profile=${body.profile || profile}`, body.latency_s != null ? `${body.latency_s}s` : null]
          .filter(Boolean)
          .join(" · "),
      };
      return { ...c, turns };
    });
    if (Array.isArray(body.evidence)) setEvidence(body.evidence as EvidenceItem[]);
    if (body.warning) setWarning(String(body.warning));
    setTiming(`${body.latency_s ?? "—"}s · profile=${body.profile || profile}`);
  }

  async function sendStream(message: string, history: Array<{ role: string; content: string }>, signal: AbortSignal) {
    const r = await fetch("/api/chat-bridge/chat_stream", {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json", Accept: "text/event-stream" },
      body: JSON.stringify({ message, history, enable_rag: enableRag, profile }),
      signal,
    });
    if (!r.ok || !r.body) throw new Error(`stream HTTP ${r.status}`);
    const reader = r.body.getReader();
    const decoder = new TextDecoder();
    let buffer = "";
    let full = "";
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });
      const parts = buffer.split("\n\n");
      buffer = parts.pop() || "";
      for (const part of parts) {
        const line = part.split("\n").find((l) => l.startsWith("data: "));
        if (!line) continue;
        const evt = JSON.parse(line.slice(6)) as {
          type?: string;
          text?: string;
          answer?: string;
          error?: string;
          total_s?: number;
          ttft_s?: number;
          output_tokens?: number;
          profile?: string;
          job_id?: string;
          warning?: string;
          evidence?: EvidenceItem[] | null;
          cancelled?: boolean;
        };
        if (evt.type === "meta") {
          if (evt.job_id) setJobId(evt.job_id);
          if (Array.isArray(evt.evidence)) setEvidence(evt.evidence);
          if (evt.warning) setWarning(evt.warning);
        } else if (evt.type === "ttft" && evt.ttft_s != null) {
          setTiming(`TTFT ${evt.ttft_s}s`);
        } else if (evt.type === "token" && evt.text) {
          full += evt.text;
          updateActive((c) => {
            const turns = [...c.turns];
            turns[turns.length - 1] = { role: "assistant", content: full };
            return { ...c, turns };
          });
        } else if (evt.type === "done") {
          const answer = evt.answer != null ? evt.answer : full.trim();
          updateActive((c) => {
            const turns = [...c.turns];
            turns[turns.length - 1] = {
              role: "assistant",
              content: answer,
              meta: [
                evt.cancelled ? "cancelled" : evt.profile,
                evt.ttft_s != null ? `TTFT ${evt.ttft_s}s` : null,
                evt.total_s != null ? `${evt.total_s}s` : null,
                evt.output_tokens != null ? `${evt.output_tokens} tok` : null,
              ]
                .filter(Boolean)
                .join(" · "),
            };
            return { ...c, turns };
          });
          if (evt.warning) setWarning(evt.warning);
          setTiming(
            [
              evt.cancelled ? "cancelled" : "done",
              evt.profile,
              evt.total_s != null ? `${evt.total_s}s` : null,
              evt.output_tokens != null ? `${evt.output_tokens} tok` : null,
            ]
              .filter(Boolean)
              .join(" · "),
          );
        } else if (evt.type === "error") {
          throw new Error(evt.error || "stream error");
        }
      }
    }
  }

  async function onSubmit(ev: FormEvent) {
    ev.preventDefault();
    const message = draft.trim();
    if (!message || !active || busy) return;
    setDraft("");
    setBusy(true);
    setError(null);
    setWarning(null);
    setEvidence([]);
    setTiming(enableStream ? "streaming…" : "waiting…");
    const history = active.turns.map((t) => ({ role: t.role, content: t.content }));
    updateActive((c) => ({
      ...c,
      title: c.turns.length ? c.title : message.slice(0, 48),
      updated: new Date().toISOString(),
      turns: [...c.turns, { role: "user", content: message }, { role: "assistant", content: "" }],
    }));

    const abort = new AbortController();
    abortRef.current = abort;

    try {
      if (enableStream) {
        await sendStream(message, history, abort.signal);
      } else {
        await sendOnce(message, history, abort.signal);
      }
    } catch (e) {
      if ((e as Error).name === "AbortError") {
        setTiming("cancelled");
      } else {
        setError((e as Error).message);
        updateActive((c) => {
          const turns = [...c.turns];
          if (turns[turns.length - 1]?.role === "assistant" && !turns[turns.length - 1].content) {
            turns[turns.length - 1] = { role: "assistant", content: `Error: ${(e as Error).message}` };
          }
          return { ...c, turns };
        });
      }
    } finally {
      setBusy(false);
      setJobId(null);
      abortRef.current = null;
    }
  }

  const model = (status?.model || {}) as Record<string, unknown>;
  const loaded = Boolean(model.loaded);
  const statusLabel = offline
    ? "CHAT OFFLINE"
    : loaded
      ? `FROZEN LOADED · GPU ${String(model.gpu ?? "—")} · ${adapterPrefix(model.adapter_sha256)}`
      : "MODEL IDLE";

  return (
    <div className="chat-shell" data-testid="chat-page">
      <aside className="chat-list">
        <button
          type="button"
          className="btn chat-new"
          onClick={() => {
            const next = newConversation();
            setConversations((prev) => [next, ...prev]);
            setActiveId(next.id);
          }}
        >
          + New conversation
        </button>
        <input
          className="field chat-search"
          value={listQuery}
          onChange={(e) => setListQuery(e.target.value)}
          placeholder="Search conversations…"
          aria-label="Search conversations"
        />
        <ul>
          {visibleConversations.map((c) => (
            <li key={c.id} className="chat-list-row">
              <button
                type="button"
                className={`chat-list-item ${c.id === active?.id ? "active" : ""}`}
                onClick={() => setActiveId(c.id)}
              >
                <strong>
                  {c.pinned ? "Pinned · " : ""}
                  {c.title}
                </strong>
                <span>{new Date(c.updated).toLocaleString()}</span>
              </button>
              <button
                type="button"
                className="btn ghost compact chat-delete"
                aria-label={`${c.pinned ? "Unpin" : "Pin"} conversation ${c.title}`}
                onClick={() =>
                  setConversations((prev) => prev.map((row) => (row.id === c.id ? { ...row, pinned: !row.pinned } : row)))
                }
              >
                {c.pinned ? "Unpin" : "Pin"}
              </button>
              <button
                type="button"
                className="btn ghost compact chat-delete"
                aria-label={`Delete conversation ${c.title}`}
                onClick={() => deleteConversation(c.id)}
              >
                Delete
              </button>
            </li>
          ))}
        </ul>
      </aside>
      <section className="chat-main">
        <div className="chat-toolbar">
          <span className={`pill ${offline ? "bad" : loaded ? "ok" : "warn"}`}>{statusLabel}</span>
          <label>
            Profile
            <select value={profile} onChange={(e) => setProfile(e.target.value)}>
              <option value="quick">Quick (192)</option>
              <option value="standard">Standard (320)</option>
              <option value="detailed">Detailed (640)</option>
              <option value="research">Research (768)</option>
            </select>
          </label>
          <label className="chat-check">
            <input type="checkbox" checked={enableRag} onChange={(e) => setEnableRag(e.target.checked)} />
            RAG evidence
          </label>
          <label className="chat-check">
            <input type="checkbox" checked={enableStream} onChange={(e) => setEnableStream(e.target.checked)} />
            Stream tokens
          </label>
          <button type="button" className="btn ghost compact" onClick={() => void loadModel()}>
            Load FROZEN model
          </button>
          <button type="button" className="btn ghost compact" disabled={!busy} onClick={() => void cancelChat()}>
            Cancel
          </button>
          <button type="button" className="btn ghost compact" disabled={busy || Boolean(offline)} onClick={() => void runSideAction("workflow")}>
            Safe workflow
          </button>
          <button type="button" className="btn ghost compact" disabled={busy || Boolean(offline)} onClick={() => void runSideAction("dry-run")}>
            Agent dry-run
          </button>
        </div>
        {offline ? (
          <p className="empty-state">
            Chatbot server is not reachable. Start it on 127.0.0.1:8787, then refresh.
          </p>
        ) : null}
        {error ? <p className="empty-state warn-text">{error}</p> : null}
        {warning ? <p className="empty-state warn-text">{warning}</p> : null}
        <div className="chat-messages" ref={scroller}>
          {(active?.turns || []).map((turn, i) => (
            <div key={`${turn.role}-${i}`} className={`chat-bubble ${turn.role}`}>
              <div>{turn.content || (busy && i === (active?.turns.length || 0) - 1 ? "…" : "")}</div>
              {turn.meta ? <small>{turn.meta}</small> : null}
            </div>
          ))}
          {!active?.turns.length ? (
            <p className="empty-state">Ask a defensive cybersecurity question to start.</p>
          ) : null}
        </div>
        {mentions.length ? (
          <ul className="simple-list" data-testid="chat-mentions">
            {mentions.map((row) => (
              <li key={`${row.kind}-${row.id}`}>
                <button
                  type="button"
                  className="finding-title-btn"
                  onClick={() => {
                    const at = draft.lastIndexOf("@");
                    const prefix = at >= 0 ? draft.slice(0, at) : draft;
                    setDraft(`${prefix}@${row.kind}:${row.id} `);
                    setMentions([]);
                  }}
                >
                  {row.kind} · {row.title}
                </button>
              </li>
            ))}
          </ul>
        ) : null}
        <form className="chat-composer" onSubmit={(e) => void onSubmit(e)}>
          <textarea
            value={draft}
            onChange={(e) => setDraft(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Enter" && !e.shiftKey) {
                e.preventDefault();
                e.currentTarget.form?.requestSubmit();
              }
            }}
            placeholder="Ask a defensive cybersecurity question… Enter to send, Shift+Enter for a new line."
            rows={2}
            required
          />
          <button type="submit" className="btn" disabled={busy || Boolean(offline)}>
            {busy ? "Sending…" : "Send"}
          </button>
        </form>
      </section>
      <aside className="chat-evidence" data-testid="chat-evidence">
        <h2>Evidence</h2>
        <p className="meta-line">{timing}</p>
        <h2>Agent foundation</h2>
        <p className="meta-line">{foundation}</p>
        {evidence.length ? (
          <ul>
            {evidence.map((item, i) => (
              <li key={String(item.doc_id || i)}>
                <strong>{evidenceLabel(item, i)}</strong>
                <span>
                  {[item.source, item.match, item.doc_id].filter(Boolean).map(String).join(" · ")}
                </span>
              </li>
            ))}
          </ul>
        ) : (
          <p className="empty-state">No retrieved evidence for this turn.</p>
        )}
      </aside>
    </div>
  );
}
