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
  fetchPhase8Reports,
  fetchRecommendations,
  fetchStatus,
  type RecommendationsPack,
  type Phase8ReportsPack,
  fetchStderr,
  fetchStdout,
  fetchTimeline,
  prepareAssessment,
  startAssessmentBlocked,
  startLiveSession,
} from "../api/client";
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

type View =
  | "command"
  | "scan"
  | "autonomous"
  | "findings"
  | "evidence"
  | "tools"
  | "reports"
  | "activity"
  | "settings";

function viewFromPathname(pathname: string): View | null {
  if (pathname.includes("/activity-log")) return "activity";
  return null;
}

function pathForView(v: View): string | null {
  if (v === "activity") return "/command-center/activity-log/";
  return null;
}

type Ctx = {
  view: View;
  setView: (v: View) => void;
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
  cancelLive: () => Promise<Record<string, unknown>>;
  prepare: () => Promise<Record<string, unknown>>;
  tryStartBlocked: () => Promise<Record<string, unknown>>;
  refresh: () => Promise<void>;
  elapsedMs: number;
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
    // Leaving activity-log deep link restores base CC URL without breaking other view-state pages.
    if (window.location.pathname.includes("/activity-log")) {
      window.history.pushState({ view: v }, "", "/command-center/");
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
    }
    if (t === "tool.proposed" && tool) {
      setSelectedTool(tool);
      setToolRuntime((m) => ({ ...m, [tool]: "SELECTED" }));
      setBrain("TOOL_SELECTION");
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
    if (t === "observation.created") {
      setBrain("ANALYZING");
      setTraffic({ kind: "response", tool });
    }
    if (t === "assessment.completed" || t === "assessment.cancelled") {
      setBrain("IDLE");
      setTraffic(null);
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

  const beginLiveSession = useCallback(
    async (approvalRef: string) => {
      stopReplay();
      stopLiveStream();
      setMode("LIVE_SESSION");
      setLiveEvents([]);
      setEvents([]);
      const created = await createLiveSession({
        target_url: "http://127.0.0.1:3000",
        user_approval_ref: approvalRef,
        objective: "Passive authorized assessment of local vulnerable lab",
      });
      if (!created.ok) return created;
      const sid = created.session.session_id as string;
      setLiveSessionId(sid);
      const authz = await authorizeLiveSession(sid, {
        use_default_lab_template: true,
        allow_real_scanner_execution: true,
        approval_ref: approvalRef,
      });
      setLiveSessionStatus(authz.session || created.session);
      liveStopRef.current = connectLiveEventStream(sid, {
        onLive: (ev) => applyLiveEvent(ev),
        onError: (err) => setBackendError(err.message),
      });
      return { created, authz };
    },
    [stopReplay, stopLiveStream, applyLiveEvent],
  );

  const runLiveSeededCycle = useCallback(async () => {
    if (!liveSessionId) return { ok: false, error: "no_live_session" };
    const seed = {
      schema_version: "websec_tool_selection_decision_v1.0.0",
      session_id: liveSessionId,
      decision_id: `dec_ui_${Date.now()}`,
      decision_kind: "tool_proposal",
      assessment_objective: "Discover service on authorized local lab port 3000",
      proposal: {
        schema_version: "websec_tool_proposal_v1.0.0",
        session_id: liveSessionId,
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
    const result = await startLiveSession(liveSessionId, { seed_decision: seed, run_async: false });
    setLiveSessionStatus(result.session || null);
    // Pull events in case SSE missed sync start
    const ev = await fetchLiveEvents(liveSessionId, 0);
    for (const e of ev.events || []) applyLiveEvent(e);
    return result;
  }, [liveSessionId, applyLiveEvent]);

  const runLiveAgenticCycle = useCallback(async () => {
    if (!liveSessionId) return { ok: false, error: "no_live_session" };
    const result = await startLiveSession(liveSessionId, {
      agentic: true,
      run_async: false,
    });
    setLiveSessionStatus(result.session || null);
    const ev = await fetchLiveEvents(liveSessionId, 0);
    for (const e of ev.events || []) applyLiveEvent(e);
    return result;
  }, [liveSessionId, applyLiveEvent]);

  const cancelLive = useCallback(async () => {
    if (!liveSessionId) return { ok: false };
    const r = await cancelLiveSession(liveSessionId);
    setLiveSessionStatus(r.session || null);
    stopLiveStream();
    return r;
  }, [liveSessionId, stopLiveStream]);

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
      cancelLive,
      prepare: prepareAssessment,
      tryStartBlocked: startAssessmentBlocked,
      refresh,
      elapsedMs,
    }),
    [
      view,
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
      cancelLive,
      refresh,
      elapsedMs,
    ],
  );

  return (
    <CommandCenterContext.Provider value={value}>{children}</CommandCenterContext.Provider>
  );
}
