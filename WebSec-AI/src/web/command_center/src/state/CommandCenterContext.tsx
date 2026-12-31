import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from "react";
import {
  authorizeLiveSession,
  cancelLiveSession,
  connectEventStream,
  connectLiveEventStream,
  createLiveSession,
  fetchAssessment,
  fetchEvidenceGraph,
  fetchExecutions,
  fetchFindings,
  fetchLiveEvents,
  fetchLiveSession,
  fetchPhase8Reports,
  fetchRecommendations,
  fetchStatus,
  type RecommendationsPack,
  type Phase8ReportsPack,
  fetchStderr,
  fetchStdout,
  fetchTimeline,
  prepareAssessment,
  recheckLiveFinding,
  startAssessmentBlocked,
  startLiveSession,
} from "../api/client";
import { readLocale, type Locale } from "../i18n/shell";
import { localLiveEvent } from "../lib/liveActivity";
import type {
  AgentEvent,
  AssessmentProgress,
  BrainState,
  CommandCenterStatus,
  EvidenceEdge,
  EvidenceNode,
  Finding,
  LiveEvent,
  SessionMode,
  ToolExecution,
  ToolUiStatus,
} from "../types";

export type View =
  | "command"
  | "chat"
  | "scan"
  | "autonomous"
  | "tasks"
  | "findings"
  | "assets"
  | "coverage"
  | "workspace"
  | "evidence"
  | "executions"
  | "tools"
  | "reports"
  | "activity"
  | "llm"
  | "llm-records"
  | "agents"
  | "chatbot"
  | "research"
  | "human-validation"
  | "artex"
  | "approvals"
  | "notifications"
  | "logs"
  | "settings";

const VIEW_PATHS: Partial<Record<View, string>> = {
  activity: "/command-center/activity-log/",
  chat: "/command-center/chat/",
  research: "/command-center/research/",
  "human-validation": "/command-center/human-validation/",
  artex: "/command-center/artex/",
  evidence: "/command-center/evidence/",
  findings: "/command-center/findings/",
  tasks: "/command-center/tasks/",
  assets: "/command-center/assets/",
  coverage: "/command-center/coverage/",
  workspace: "/command-center/workspace/",
  executions: "/command-center/executions/",
  llm: "/command-center/llm/",
  "llm-records": "/command-center/llm-records/",
  agents: "/command-center/agents/",
  chatbot: "/command-center/chatbot/",
  approvals: "/command-center/approvals/",
  notifications: "/command-center/notifications/",
  logs: "/command-center/logs/",
};

const DEEP_LINK_MARKERS = [
  "/activity-log",
  "/command-center/chat",
  "/command-center/research",
  "/command-center/human-validation",
  "/command-center/artex",
  "/command-center/evidence",
  "/command-center/findings",
  "/command-center/tasks",
  "/command-center/assets",
  "/command-center/coverage",
  "/command-center/workspace",
  "/command-center/executions",
  "/command-center/llm",
  "/command-center/llm-records",
  "/command-center/agents",
  "/command-center/chatbot",
  "/command-center/approvals",
  "/command-center/notifications",
  "/command-center/logs",
];

function viewFromPathname(pathname: string): View | null {
  if (pathname.includes("/activity-log")) return "activity";
  if (pathname.includes("/command-center/chatbot")) return "chatbot";
  if (pathname.includes("/command-center/chat")) return "chat";
  if (pathname.includes("/command-center/research")) return "research";
  if (pathname.includes("/command-center/human-validation")) return "human-validation";
  if (pathname.includes("/command-center/artex")) return "artex";
  if (pathname.includes("/command-center/evidence")) return "evidence";
  if (pathname.includes("/command-center/findings")) return "findings";
  if (pathname.includes("/command-center/tasks")) return "tasks";
  if (pathname.includes("/command-center/assets")) return "assets";
  if (pathname.includes("/command-center/coverage")) return "coverage";
  if (pathname.includes("/command-center/workspace")) return "workspace";
  if (pathname.includes("/command-center/executions")) return "executions";
  if (pathname.includes("/command-center/llm-records")) return "llm-records";
  if (pathname.includes("/command-center/llm")) return "llm";
  if (pathname.includes("/command-center/agents")) return "agents";
  if (pathname.includes("/command-center/approvals")) return "approvals";
  if (pathname.includes("/command-center/notifications")) return "notifications";
  if (pathname.includes("/command-center/logs")) return "logs";
  return null;
}

function pathForView(v: View): string | null {
  return VIEW_PATHS[v] ?? null;
}

function isDeepLinkedPath(pathname: string): boolean {
  return DEEP_LINK_MARKERS.some((marker) => pathname.includes(marker));
}

type Ctx = {
  view: View;
  setView: (v: View) => void;
  locale: Locale;
  setLocale: (locale: Locale) => void;
  mode: SessionMode;
  setMode: (m: SessionMode) => void;
  connected: boolean;
  backendError: string | null;
  status: CommandCenterStatus | null;
  brain: BrainState;
  tools: Array<Record<string, unknown>>;
  toolRuntime: Record<string, ToolUiStatus>;
  selectedTool: string | null;
  assessment: AssessmentProgress | null;
  events: AgentEvent[];
  liveEvents: LiveEvent[];
  liveSessionId: string | null;
  liveSessionStatus: Record<string, unknown> | null;
  executions: ToolExecution[];
  terminal: { executionId: string | null; stdout: string; stderr: string; pause: boolean };
  setTerminalPause: (p: boolean) => void;
  loadTerminal: (executionId: string) => Promise<void>;
  findings: Record<string, { n: number; items: Finding[] }>;
  findingsMeta: {
    metrics: Record<string, unknown>;
    matrix_summary: Record<string, unknown>;
    confirmed_rule: string;
    disclaimer: string;
    phase8_pilot: Phase8ReportsPack | null;
  };
  recommendations: RecommendationsPack | null;
  evidence: { nodes: EvidenceNode[]; edges: EvidenceEdge[]; note: string } | null;
  traffic: { kind: "request" | "response" | "evidence" | "blocked"; tool: string | null } | null;
  reducedMotion: boolean;
  prefer2d: boolean;
  setPrefer2d: (v: boolean) => void;
  replaying: boolean;
  startReplay: () => void;
  stopReplay: () => void;
  beginLiveSession: (approvalRef: string) => Promise<Record<string, unknown>>;
  runLiveSeededCycle: () => Promise<Record<string, unknown>>;
  runLiveAgenticCycle: () => Promise<Record<string, unknown>>;
  runLiveRecheck: (opts?: {
    finding_id?: string;
    tool_id?: string;
  }) => Promise<Record<string, unknown>>;
  cancelLive: () => Promise<Record<string, unknown>>;
  prepare: () => Promise<Record<string, unknown>>;
  tryStartBlocked: () => Promise<Record<string, unknown>>;
  refresh: () => Promise<void>;
  elapsedMs: number;
  agentWorking: boolean;
  agentBrainState: string;
  agentCurrentTool: string | null;
};

const CommandCenterContext = createContext<Ctx | null>(null);

export function useCommandCenter() {
  const c = useContext(CommandCenterContext);
  if (!c) throw new Error("CommandCenterProvider required");
  return c;
}

export function CommandCenterProvider({ children }: { children: ReactNode }) {
  const [view, setViewState] = useState<View>(() => {
    if (typeof window !== "undefined") {
      return viewFromPathname(window.location.pathname) || "command";
    }
    return "command";
  });
  const setView = useCallback((v: View) => {
    setViewState(v);
    if (typeof window === "undefined") return;
    const next = pathForView(v);
    if (next) {
      if (window.location.pathname !== next) {
        window.history.pushState({ view: v }, "", next);
      }
      return;
    }
    // Leaving a deep-linked page restores the base console URL.
    if (isDeepLinkedPath(window.location.pathname)) {
      window.history.pushState({ view: v }, "", "/command-center/");
    }
  }, []);
  const [locale, setLocaleState] = useState<Locale>(() => readLocale());
  const setLocale = useCallback((next: Locale) => {
    setLocaleState(next);
    try {
      localStorage.setItem("websec_cc_locale", next);
    } catch {
      /* ignore */
    }
  }, []);
  const [mode, setMode] = useState<SessionMode>("RECORDED_PILOT_REPLAY");
  const [connected, setConnected] = useState(false);
  const [backendError, setBackendError] = useState<string | null>(null);
  const [status, setStatus] = useState<CommandCenterStatus | null>(null);
  const [brain, setBrain] = useState<BrainState>("IDLE");
  const [tools, setTools] = useState<Array<Record<string, unknown>>>([]);
  const [toolRuntime, setToolRuntime] = useState<Record<string, ToolUiStatus>>({});
  const [selectedTool, setSelectedTool] = useState<string | null>(null);
  const [assessment, setAssessment] = useState<AssessmentProgress | null>(null);
  const [events, setEvents] = useState<AgentEvent[]>([]);
  const [liveEvents, setLiveEvents] = useState<LiveEvent[]>([]);
  const [liveSessionId, setLiveSessionId] = useState<string | null>(null);
  const [liveSessionStatus, setLiveSessionStatus] = useState<Record<string, unknown> | null>(null);
  const [runPending, setRunPending] = useState(false);
  const sessionRef = useRef<string | null>(null);
  const liveSeqRef = useRef(0);
  const [executions, setExecutions] = useState<ToolExecution[]>([]);
  const [terminal, setTerminal] = useState({
    executionId: null as string | null,
    stdout: "",
    stderr: "",
    pause: false,
  });
  const [findings, setFindings] = useState<Record<string, { n: number; items: Finding[] }>>({});
  const [findingsMeta, setFindingsMeta] = useState<{
    metrics: Record<string, unknown>;
    matrix_summary: Record<string, unknown>;
    confirmed_rule: string;
    disclaimer: string;
    phase8_pilot: Phase8ReportsPack | null;
  }>({
    metrics: {},
    matrix_summary: {},
    confirmed_rule: "",
    disclaimer: "",
    phase8_pilot: null,
  });
  const [recommendations, setRecommendations] = useState<RecommendationsPack | null>(null);
  const [evidence, setEvidence] = useState<{
    nodes: EvidenceNode[];
    edges: EvidenceEdge[];
    note: string;
  } | null>(null);
  const [traffic, setTraffic] = useState<Ctx["traffic"]>(null);
  const [prefer2d, setPrefer2d] = useState(() => {
    try {
      const raw = localStorage.getItem("websec_cc_prefer_2d");
      if (raw === "0") return false;
      if (raw === "1") return true;
    } catch {
      /* ignore */
    }
    return true;
  });
  const [replaying, setReplaying] = useState(false);
  const [elapsedMs, setElapsedMs] = useState(0);
  const stopRef = useRef<null | (() => void)>(null);
  const liveStopRef = useRef<null | (() => void)>(null);
  const tickRef = useRef<number | null>(null);

  const applyLiveEvent = useCallback((ev: LiveEvent) => {
    setLiveEvents((prev) => (prev.some((x) => x.event_id === ev.event_id) ? prev : [...prev, ev]));
    const tool = ev.tool_id || null;
    const t = ev.event_type;
    if (t === "agent.state_changed") {
      const bs = String((ev.payload || {}).brain_state || "IDLE") as BrainState;
      setBrain(bs);
      setLiveSessionStatus((s) => ({
        ...(s || {}),
        status: bs === "IDLE" ? String(s?.status || "AUTHORIZED") : "RUNNING",
        brain_state: bs,
        current_tool: tool ?? s?.current_tool ?? null,
      }));
    }
    if (t === "tool.proposed" && tool) {
      setSelectedTool(tool);
      setToolRuntime((m) => ({ ...m, [tool]: "SELECTED" }));
      setBrain("TOOL_SELECTION");
      setLiveSessionStatus((s) => ({
        ...(s || {}),
        status: "RUNNING",
        brain_state: "TOOL_SELECTION",
        current_tool: tool,
      }));
    }
    if (t === "authorization.rejected") {
      if (tool) setToolRuntime((m) => ({ ...m, [tool]: "BLOCKED" }));
      setTraffic({ kind: "blocked", tool });
      setBrain("ERROR");
    }
    if (t === "authorization.approved" && tool) {
      setToolRuntime((m) => ({ ...m, [tool]: "AUTHORIZATION_PENDING" }));
    }
    if (t === "tool.execution_started" && tool) {
      setToolRuntime((m) => ({ ...m, [tool]: "RUNNING" }));
      setSelectedTool(tool);
      setBrain("SENDING_COMMAND");
      setTraffic({ kind: "request", tool });
      setLiveSessionStatus((s) => ({
        ...(s || {}),
        status: "RUNNING",
        brain_state: "SENDING_COMMAND",
        current_tool: tool,
      }));
    }
    if (t === "tool.execution_blocked" && tool) {
      setToolRuntime((m) => ({ ...m, [tool]: "BLOCKED" }));
      setTraffic({ kind: "blocked", tool });
      setBrain("ERROR");
    }
    if (t === "tool.execution_completed" && tool) {
      setToolRuntime((m) => ({ ...m, [tool]: "COMPLETED" }));
      setTraffic({ kind: "evidence", tool });
      setBrain("RECEIVING_RESULT");
    }
    if (t === "tool.execution_failed" && tool) {
      setToolRuntime((m) => ({ ...m, [tool]: "FAILED" }));
      setBrain("ERROR");
    }
    if (t === "observation.created" || t === "finding.batch_updated") {
      setBrain("ANALYZING");
      setTraffic({ kind: "response", tool });
    }
    if (t === "finding.recheck_requested") {
      setBrain("TOOL_SELECTION");
      setLiveSessionStatus((s) => ({
        ...(s || {}),
        status: "RUNNING",
        brain_state: "TOOL_SELECTION",
        current_tool: tool,
      }));
    }
    if (typeof ev.seq === "number") liveSeqRef.current = Math.max(liveSeqRef.current, ev.seq);
    if (t === "assessment.completed" || t === "assessment.cancelled") {
      setRunPending(false);
      setBrain("IDLE");
      setTraffic(null);
      const doneStatus =
        t === "assessment.cancelled"
          ? "CANCELLED"
          : String((ev.payload || {}).status || "COMPLETED");
      setLiveSessionStatus((s) => ({
        ...(s || {}),
        status: doneStatus,
        brain_state: "IDLE",
        current_tool: null,
      }));
    }
  }, []);

  const reducedMotion =
    typeof window !== "undefined" &&
    window.matchMedia?.("(prefers-reduced-motion: reduce)").matches;

  const refresh = useCallback(async () => {
    try {
      const st = await fetchStatus();
      setStatus(st);
      setTools(st.tools || []);
      setAssessment(st.assessment);
      setConnected(true);
      setBackendError(null);
      const rt: Record<string, ToolUiStatus> = {};
      for (const t of st.tools || []) {
        rt[String(t.tool_id)] = String(t.status) as ToolUiStatus;
      }
      setToolRuntime(rt);
      const [tl, ex, fd, eg, as, p8, rec] = await Promise.all([
        fetchTimeline(),
        fetchExecutions(),
        fetchFindings(),
        fetchEvidenceGraph(),
        fetchAssessment(),
        fetchPhase8Reports().catch(() => null),
        fetchRecommendations(true).catch(() => null),
      ]);
      setEvents(tl.events);
      setExecutions(ex.executions);
      setFindings(fd.buckets);
      const pilot = fd.phase8_pilot || p8;
      setFindingsMeta({
        metrics: (fd.metrics || {}) as Record<string, unknown>,
        matrix_summary: ((fd as { matrix_summary?: Record<string, unknown> }).matrix_summary ||
          {}) as Record<string, unknown>,
        confirmed_rule: fd.confirmed_rule || pilot?.confirmed_rule || "",
        disclaimer: fd.disclaimer || pilot?.disclaimer || "",
        phase8_pilot: pilot,
      });
      setRecommendations(rec);
      setEvidence(eg);
      setAssessment(as);
    } catch (e) {
      setConnected(false);
      setBackendError((e as Error).message);
    }
  }, []);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  useEffect(() => {
    const onPop = () => {
      const fromPath = viewFromPathname(window.location.pathname);
      setViewState(fromPath || "command");
    };
    window.addEventListener("popstate", onPop);
    return () => window.removeEventListener("popstate", onPop);
  }, []);

  const stopReplay = useCallback(() => {
    stopRef.current?.();
    stopRef.current = null;
    setReplaying(false);
    if (tickRef.current) window.clearInterval(tickRef.current);
    tickRef.current = null;
    setBrain("IDLE");
    setTraffic(null);
  }, []);

  const stopLiveStream = useCallback(() => {
    liveStopRef.current?.();
    liveStopRef.current = null;
  }, []);

  const startReplay = useCallback(() => {
    stopReplay();
    stopLiveStream();
    setMode("RECORDED_PILOT_REPLAY");
    setLiveEvents([]);
    setReplaying(true);
    setElapsedMs(0);
    const started = Date.now();
    tickRef.current = window.setInterval(() => setElapsedMs(Date.now() - started), 250);
    stopRef.current = connectEventStream({
      onAgent: (payload) => {
        setBrain(payload.brain_state);
        setEvents((prev) => {
          if (prev.some((e) => e.event_id === payload.event.event_id)) return prev;
          return [...prev, { ...payload.event, summary: `[RECORDED] ${payload.event.summary}` }];
        });
        const tool = payload.event.tool_name || null;
        if (payload.event.category === "TOOL_PROPOSAL" && tool) {
          setSelectedTool(tool);
          setToolRuntime((m) => ({ ...m, [tool]: "SELECTED" }));
        }
        if (payload.event.category === "AUTHORIZATION") {
          if (tool) {
            setToolRuntime((m) => ({
              ...m,
              [tool]: payload.event.ok === false ? "BLOCKED" : "AUTHORIZATION_PENDING",
            }));
          }
          if (payload.event.ok === false) setTraffic({ kind: "blocked", tool });
        }
        if (payload.event.category === "EXECUTION" && tool && payload.event.execution_id) {
          setToolRuntime((m) => ({ ...m, [tool]: "COMPLETED" }));
          setSelectedTool(tool);
          setTraffic({ kind: "request", tool });
          setTimeout(() => setTraffic({ kind: "response", tool }), 400);
          setTimeout(() => setTraffic({ kind: "evidence", tool }), 800);
          void fetchStdout(payload.event.execution_id!).then((stdout) => {
            setTerminal((t) => ({
              ...t,
              executionId: payload.event.execution_id!,
              stdout,
            }));
          });
        }
        if (payload.event.category === "BLOCKED" && tool) {
          setToolRuntime((m) => ({ ...m, [tool]: "BLOCKED" }));
          setTraffic({ kind: "blocked", tool });
        }
        if (payload.event.category === "ERROR") setBrain("ERROR");
        if (payload.event.category === "OBSERVATION") setBrain("RECEIVING_RESULT");
        if (payload.event.category === "COMPLETED") {
          setBrain("IDLE");
          setTraffic(null);
        }
      },
      onDone: () => stopReplay(),
      onError: (err) => {
        setBackendError(err.message);
      },
    });
  }, [stopReplay, stopLiveStream]);

  const openLabStream = useCallback(
    (sid: string) => {
      stopLiveStream();
      if (typeof EventSource === "undefined") return;
      try {
        liveStopRef.current = connectLiveEventStream(sid, {
          onLive: (ev) => applyLiveEvent(ev),
        });
      } catch {
        liveStopRef.current = null;
      }
    },
    [stopLiveStream, applyLiveEvent],
  );

  const ensureLiveLabSession = useCallback(
    async (approvalRef = "CC-LAB-127.0.0.1:3000") => {
      if (sessionRef.current) return sessionRef.current;
      stopReplay();
      setMode("LIVE_SESSION");
      liveSeqRef.current = 0;
      setLiveEvents([localLiveEvent("Opening the lab session at 127.0.0.1:3000")]);
      setEvents([]);
      const created = await createLiveSession({
        target_url: "http://127.0.0.1:3000",
        user_approval_ref: approvalRef,
        objective: "Passive authorized assessment of local vulnerable lab",
      });
      if (!created.ok || !created.session?.session_id) {
        throw new Error(String(created.error || "lab_session_failed"));
      }
      const sid = String(created.session.session_id);
      const authz = await authorizeLiveSession(sid, {
        use_default_lab_template: true,
        allow_real_scanner_execution: true,
        approval_ref: approvalRef,
      });
      sessionRef.current = sid;
      setLiveSessionId(sid);
      setLiveSessionStatus(authz.session || created.session);
      setLiveEvents((prev) => [
        ...prev,
        localLiveEvent("Lab session ready · http://127.0.0.1:3000", sid),
      ]);
      openLabStream(sid);
      return sid;
    },
    [stopReplay, openLabStream],
  );

  const beginLiveSession = useCallback(
    async (approvalRef: string) => {
      sessionRef.current = null;
      const sid = await ensureLiveLabSession(approvalRef);
      return { ok: true, session_id: sid };
    },
    [ensureLiveLabSession],
  );

  const runLiveSeededCycle = useCallback(async () => {
    const sid = await ensureLiveLabSession();
    const seed = {
      schema_version: "websec_tool_selection_decision_v1.0.0",
      session_id: sid,
      decision_id: `dec_ui_${Date.now()}`,
      decision_kind: "tool_proposal",
      assessment_objective: "Discover service on authorized local lab port 3000",
      proposal: {
        schema_version: "websec_tool_proposal_v1.0.0",
        session_id: sid,
        proposal_id: `prop_ui_${Date.now()}`,
        objective: "Port/service discovery of 127.0.0.1:3000",
        tool_id: "nmap_scan",
        tool_arguments: { operation: "port_scan", target: "127.0.0.1", ports: "3000" },
        target_scope: { host: "127.0.0.1", port: 3000, url: "http://127.0.0.1:3000" },
        rationale: "Need service discovery before web assessment",
        expected_observation: "open_ports_and_service_banner",
        risk_class: "passive",
        required_authorization: {
          needs_lab_authorization: true,
          needs_real_scanner_flag: true,
        },
        expected_artifact_types: ["application/xml", "text/plain"],
        stop_condition: "single_host_port_3000_complete",
      },
    };
    setRunPending(true);
    setBrain("PLANNING");
    try {
      const result = await startLiveSession(sid, { seed_decision: seed, run_async: false });
      if (result?.ok === false) {
        setRunPending(false);
        setBrain("ERROR");
        return result;
      }
      setLiveSessionStatus(result.session || { status: "RUNNING", brain_state: "PLANNING" });
      const ev = await fetchLiveEvents(sid, 0);
      for (const e of ev.events || []) applyLiveEvent(e);
      return result;
    } catch (err) {
      setRunPending(false);
      setBrain("ERROR");
      throw err;
    }
  }, [ensureLiveLabSession, applyLiveEvent]);

  const runLiveAgenticCycle = useCallback(async () => {
    setRunPending(true);
    setMode("LIVE_SESSION");
    setBrain("PLANNING");
    try {
      const sid = await ensureLiveLabSession();
      setLiveEvents((prev) => [...prev, localLiveEvent("Agent run started", sid)]);
      const result = await startLiveSession(sid, {
        agentic: true,
        run_async: true,
      });
      if (result?.ok === false) {
        setRunPending(false);
        setBrain("ERROR");
        return result;
      }
      setLiveSessionStatus(result.session || { status: "RUNNING", brain_state: "PLANNING" });
      const ev = await fetchLiveEvents(sid, 0);
      for (const e of ev.events || []) applyLiveEvent(e);
      return result;
    } catch (err) {
      setRunPending(false);
      setBrain("ERROR");
      throw err;
    }
  }, [ensureLiveLabSession, applyLiveEvent]);

  const runLiveRecheck = useCallback(
    async (opts?: { finding_id?: string; tool_id?: string }) => {
      setRunPending(true);
      setMode("LIVE_SESSION");
      setBrain("TOOL_SELECTION");
      try {
        const sid = await ensureLiveLabSession();
        const allowed = new Set(["nmap_scan", "zap_passive_or_active", "nuclei_scan"]);
        const toolId = opts?.tool_id && allowed.has(opts.tool_id) ? opts.tool_id : "nuclei_scan";
        const result = await recheckLiveFinding(sid, {
          finding_id: opts?.finding_id,
          tool_id: toolId,
          run_async: true,
        });
        setLiveSessionStatus(
          (result.session as Record<string, unknown>) || {
            status: "RUNNING",
            brain_state: "TOOL_SELECTION",
            current_tool: toolId,
          },
        );
        return result as Record<string, unknown>;
      } catch (err) {
        setRunPending(false);
        setBrain("ERROR");
        throw err;
      }
    },
    [ensureLiveLabSession],
  );

  const cancelLive = useCallback(async () => {
    const sid = sessionRef.current || liveSessionId;
    if (!sid) return { ok: false };
    setRunPending(false);
    const r = await cancelLiveSession(sid);
    setLiveSessionStatus(r.session || null);
    setBrain("IDLE");
    stopLiveStream();
    return r;
  }, [liveSessionId, stopLiveStream]);

  const liveStatus = String(liveSessionStatus?.status || "");
  const agentWorking = runPending || liveStatus === "RUNNING";
  const serverBrain = String(liveSessionStatus?.brain_state || "");
  const agentBrainState =
    agentWorking && (serverBrain === "" || serverBrain === "IDLE")
      ? brain === "IDLE"
        ? "STARTING"
        : brain
      : serverBrain || brain || "IDLE";

  useEffect(() => {
    if (!agentWorking) return;
    let stop = false;
    let inFlight = false;
    const tick = async () => {
      const sid = sessionRef.current;
      if (!sid || stop || inFlight) return;
      inFlight = true;
      try {
        const snap = await fetchLiveSession(sid);
        if (stop) return;
        const session = (snap.session || snap) as Record<string, unknown>;
        setLiveSessionStatus(session);
        const ev = await fetchLiveEvents(sid, liveSeqRef.current);
        if (stop) return;
        for (const e of ev.events || []) applyLiveEvent(e);
        const st = String(session.status || "");
        if (st === "COMPLETED" || st === "FAILED" || st === "CANCELLED" || st === "BLOCKED") {
          setRunPending(false);
        }
      } catch {
        /* stream/poll can miss a beat; the next tick retries */
      } finally {
        inFlight = false;
      }
    };
    void tick();
    const id = window.setInterval(() => void tick(), 400);
    return () => {
      stop = true;
      window.clearInterval(id);
    };
  }, [agentWorking, liveSessionId, applyLiveEvent]);
  const agentCurrentTool =
    typeof liveSessionStatus?.current_tool === "string"
      ? liveSessionStatus.current_tool
      : selectedTool;

  const loadTerminal = useCallback(async (executionId: string) => {
    const [stdout, stderr] = await Promise.all([
      fetchStdout(executionId).catch(() => ""),
      fetchStderr(executionId).catch(() => ""),
    ]);
    setTerminal((t) => ({ ...t, executionId, stdout, stderr }));
  }, []);

  const value = useMemo<Ctx>(
    () => ({
      view,
      setView,
      locale,
      setLocale,
      mode,
      setMode,
      connected,
      backendError,
      status,
      brain,
      tools,
      toolRuntime,
      selectedTool,
      assessment,
      events,
      liveEvents,
      liveSessionId,
      liveSessionStatus,
      executions,
      terminal,
      setTerminalPause: (p) => setTerminal((t) => ({ ...t, pause: p })),
      loadTerminal,
      findings,
      findingsMeta,
      recommendations,
      evidence,
      traffic,
      reducedMotion: !!reducedMotion,
      prefer2d: prefer2d || !!reducedMotion,
      setPrefer2d,
      replaying,
      startReplay,
      stopReplay,
      beginLiveSession,
      runLiveSeededCycle,
      runLiveAgenticCycle,
      runLiveRecheck,
      cancelLive,
      prepare: prepareAssessment,
      tryStartBlocked: startAssessmentBlocked,
      refresh,
      elapsedMs,
      agentWorking,
      agentBrainState,
      agentCurrentTool,
    }),
    [
      view,
      locale,
      setLocale,
      mode,
      connected,
      backendError,
      status,
      brain,
      tools,
      toolRuntime,
      selectedTool,
      assessment,
      events,
      liveEvents,
      liveSessionId,
      liveSessionStatus,
      executions,
      terminal,
      loadTerminal,
      findingsMeta,
      findings,
      recommendations,
      evidence,
      traffic,
      reducedMotion,
      prefer2d,
      replaying,
      startReplay,
      stopReplay,
      beginLiveSession,
      runLiveSeededCycle,
      runLiveAgenticCycle,
      runLiveRecheck,
      cancelLive,
      refresh,
      elapsedMs,
      agentWorking,
      agentBrainState,
      agentCurrentTool,
    ],
  );

  return (
    <CommandCenterContext.Provider value={value}>{children}</CommandCenterContext.Provider>
  );
}
