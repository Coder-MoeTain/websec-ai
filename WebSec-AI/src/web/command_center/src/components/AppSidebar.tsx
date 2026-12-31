import {
  Activity,
  BellRing,
  Bot,
  Brain,
  Bug,
  ClipboardCheck,
  ClipboardList,
  FileText,
  FolderOpen,
  LayoutDashboard,
  MessageSquare,
  Network,
  Radio,
  ScrollText,
  Send,
  Settings2,
  Shield,
  ShieldCheck,
  Target,
  Terminal,
  Wrench,
} from "lucide-react";
import { t } from "../i18n/shell";
import { useCommandCenter } from "../state/CommandCenterContext";

const GROUPS = [
  {
    label: "Overview",
    items: [
      { id: "command", label: "Dashboard", icon: LayoutDashboard },
      { id: "chat", label: "Chat", icon: MessageSquare },
    ],
  },
  {
    label: "Engagements",
    items: [
      { id: "tasks", label: "Tasks", icon: Target },
      { id: "scan", label: "Live Assessment", icon: Shield },
      { id: "autonomous", label: "Autonomous", icon: Bot },
      { id: "findings", label: "Findings", icon: Bug },
      { id: "assets", label: "Assets", icon: Network },
      { id: "coverage", label: "Coverage", icon: ClipboardList },
      { id: "workspace", label: "Workspace", icon: FolderOpen },
    ],
  },
  {
    label: "Evidence",
    items: [
      { id: "activity", label: "Activity Log", icon: Activity },
      { id: "evidence", label: "Evidence", icon: Network },
      { id: "executions", label: "Tool Execution", icon: Terminal },
      { id: "llm-records", label: "LLM Recording", icon: Radio },
      { id: "tools", label: "Security Tools", icon: Wrench },
      { id: "reports", label: "Reports", icon: FileText },
    ],
  },
  {
    label: "AI & Tools",
    items: [
      { id: "llm", label: "LLM", icon: Brain },
      { id: "agents", label: "Agent", icon: Bot },
      { id: "research", label: "Research", icon: Terminal },
      { id: "human-validation", label: "Human Validation", icon: ClipboardCheck },
    ],
  },
  {
    label: "Guardrails",
    items: [
      { id: "artex", label: "ARTEX", icon: ShieldCheck },
      { id: "approvals", label: "Approvals", icon: ClipboardList },
    ],
  },
  {
    label: "Administration",
    items: [
      { id: "notifications", label: "Notifications", icon: BellRing },
      { id: "chatbot", label: "Chat bot", icon: Send },
      { id: "logs", label: "Logs", icon: ScrollText },
      { id: "settings", label: "Settings", icon: Settings2 },
    ],
  },
] as const;

export function AppSidebar() {
  const { view, setView, locale } = useCommandCenter();

  return (
    <aside className="artex-sidebar" aria-label="Primary">
      <div className="artex-brand">
        <span className="artex-logo" aria-hidden="true">
          W
        </span>
        <div>
          <strong>WEBSEC-AI</strong>
          <span>{t(locale, "Security console")}</span>
        </div>
      </div>
      <nav className="artex-nav">
        {GROUPS.map((group) => (
          <div key={group.label} className="artex-nav-group">
            <p>{t(locale, group.label)}</p>
            {group.items.map((item) => {
              const Icon = item.icon;
              const active = view === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  className={`artex-nav-item ${active ? "active" : ""}`}
                  onClick={() => setView(item.id)}
                >
                  <Icon size={16} strokeWidth={1.8} />
                  <span>{t(locale, item.label)}</span>
                </button>
              );
            })}
          </div>
        ))}
      </nav>
    </aside>
  );
}
