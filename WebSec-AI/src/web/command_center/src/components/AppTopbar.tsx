import { Bell, Moon, Sun } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { t } from "../i18n/shell";
import { buildNotices } from "../lib/engagement";
import { useCommandCenter } from "../state/CommandCenterContext";
import { toolLabel } from "../lib/liveActivity";
import { GlobalSearch } from "./GlobalSearch";

const TITLES: Record<string, { title: string; hint: string }> = {
  command: { title: "Dashboard", hint: "Operations overview for the authorized lab." },
  chat: { title: "Chat", hint: "Defensive questions against the live Strategy E chat model." },
  scan: { title: "Live Assessment", hint: "Authorized local lab assessment controls." },
  autonomous: { title: "Autonomous", hint: "Passive agent workflow with evidence." },
  tasks: { title: "Tasks", hint: "Recorded lab assessment tasks." },
  findings: { title: "Findings", hint: "Scanner-reported observations, not confirmed truth." },
  assets: { title: "Assets", hint: "Authorized lab asset inventory." },
  coverage: { title: "Coverage", hint: "Which lab tools ran and what they reported." },
  workspace: { title: "Workspace", hint: "Reports, evidence, and research artifacts." },
  evidence: { title: "Evidence", hint: "Linked observations and artifacts." },
  executions: { title: "Tool Execution", hint: "Recorded scanner execution history." },
  tools: { title: "Security Tools", hint: "Tool availability and runtime status." },
  reports: { title: "Reports", hint: "AI contribution versus scanner evidence." },
  activity: { title: "Activity Log", hint: "Recorded agent and tool events." },
  llm: { title: "LLM", hint: "FROZEN local model and chat prototype status." },
  "llm-records": { title: "LLM Recording", hint: "Read-only FROZEN model decision records." },
  agents: { title: "Agent", hint: "Passive lab agent and dry-run foundation status." },
  chatbot: { title: "Chat bot", hint: "Localhost Strategy E chat bridge status." },
  research: { title: "Research", hint: "Dataset, model, training, and evaluation status." },
  "human-validation": { title: "Human Validation", hint: "Blinded human review for research ground truth." },
  artex: { title: "ARTEX", hint: "Compare two accounts, try the request gate." },
  approvals: { title: "Approvals", hint: "Lab authorization records." },
  notifications: { title: "Notifications", hint: "Local lab alerts and review items." },
  logs: { title: "Logs", hint: "Console and timeline status." },
  settings: { title: "Settings", hint: "Lab gates, display, and frozen model." },
};

function readTheme(): "light" | "dark" {
  if (typeof document === "undefined") return "light";
  return document.documentElement.dataset.theme === "dark" ? "dark" : "light";
}

export function AppTopbar() {
  const {
    view,
    setView,
    connected,
    backendError,
    status,
    mode,
    agentWorking,
    agentCurrentTool,
    locale,
    setLocale,
    tools,
    findings,
  } = useCommandCenter();
  const liveAuth = Boolean(status?.live_authorization?.live_session_authorized);
  const [theme, setTheme] = useState<"light" | "dark">(readTheme);
  const meta = TITLES[view] || TITLES.command;
  const notices = useMemo(
    () =>
      buildNotices({
        connected,
        backendError,
        liveAuthorized: liveAuth,
        liveGateOpen: Boolean(status?.live_authorization?.live_scan_gate_open ?? status?.sse?.live_scan_gate_open),
        tools,
        findings,
      }),
    [connected, backendError, liveAuth, status, tools, findings],
  );
  const alertCount = notices.filter((n) => n.tone !== "ok").length;

  useEffect(() => {
    document.documentElement.dataset.theme = theme;
    try {
      localStorage.setItem("websec_cc_theme", theme);
    } catch {
      /* ignore */
    }
  }, [theme]);

  return (
    <header className="artex-topbar">
      <div className="artex-page-meta">
        <p className="artex-breadcrumb" data-testid="page-breadcrumb">
          Command Center / {t(locale, meta.title)}
        </p>
        <p className="artex-page-title">{t(locale, meta.title)}</p>
        <p>{t(locale, meta.hint)}</p>
      </div>
      <div className="artex-top-actions">
        <GlobalSearch />
        {agentWorking ? (
          <span className="pill live agent-nav-pill" data-testid="nav-agent-working">
            <span className="dot pulse-dot" />
            AGENT{agentCurrentTool ? ` · ${toolLabel(agentCurrentTool)}` : ""}
          </span>
        ) : null}
        <span className={`pill ${connected ? "ok" : "bad"}`}>
          <span className="dot" />
          {connected ? "API" : "OFF"}
        </span>
        <span className={`pill ${liveAuth ? "ok" : "warn"}`}>{liveAuth ? "LAB AUTH" : "NO AUTH"}</span>
        <span className={`pill ${mode === "LIVE_SESSION" ? "warn" : "ok"}`}>
          {mode === "LIVE_SESSION" ? "LIVE" : "REPLAY"}
        </span>
        {backendError ? (
          <span className="pill bad" title={backendError}>
            ERR
          </span>
        ) : null}
        <button
          type="button"
          className="artex-icon-btn"
          aria-label={`${t(locale, "Notifications")}${alertCount ? ` (${alertCount})` : ""}`}
          onClick={() => setView("notifications")}
        >
          <Bell size={16} />
          {alertCount ? <span className="notify-count">{alertCount}</span> : null}
        </button>
        <label className="locale-switch">
          <span className="sr-only">Language</span>
          <select
            aria-label="Language"
            value={locale}
            onChange={(e) => setLocale(e.target.value === "my" ? "my" : "en")}
          >
            <option value="en">EN</option>
            <option value="my">MY</option>
          </select>
        </label>
        <button
          type="button"
          className="artex-icon-btn"
          aria-label={theme === "light" ? "Switch to dark mode" : "Switch to light mode"}
          onClick={() => setTheme(theme === "light" ? "dark" : "light")}
        >
          {theme === "light" ? <Moon size={16} /> : <Sun size={16} />}
        </button>
      </div>
    </header>
  );
}
