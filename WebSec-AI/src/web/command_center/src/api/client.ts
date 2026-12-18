import type {
  AgentEvent,
  AssessmentProgress,
  CommandCenterStatus,
  EvidenceEdge,
  EvidenceNode,
  Finding,
  StreamPayload,
  ToolExecution,
} from "../types";

const BASE = "/api/research/command-center";

async function getJson<T>(path: string): Promise<T> {
  const r = await fetch(`${BASE}${path}`, { credentials: "same-origin" });
  if (!r.ok) {
    const detail = await r.text();
    throw new Error(`HTTP ${r.status}: ${detail.slice(0, 200)}`);
  }
  return r.json() as Promise<T>;
}

export async function fetchStatus(): Promise<CommandCenterStatus> {
  return getJson("/status");
}

export async function fetchTools() {
  return getJson<{ tools: Array<Record<string, unknown>> }>("/tools");
}

export async function fetchAuthorization() {
  return getJson<Record<string, unknown>>("/authorization");
}

export async function fetchAssessment(): Promise<AssessmentProgress> {
  return getJson("/assessment");
}

export async function fetchExecutions(): Promise<{ executions: ToolExecution[] }> {
  return getJson("/executions");
}

export async function fetchStdout(executionId: string): Promise<string> {
  const r = await fetch(`${BASE}/executions/${encodeURIComponent(executionId)}/stdout`, {
    credentials: "same-origin",
  });
  if (!r.ok) throw new Error(`stdout ${r.status}`);
  return r.text();
}

export async function fetchStderr(executionId: string): Promise<string> {
  const r = await fetch(`${BASE}/executions/${encodeURIComponent(executionId)}/stderr`, {
    credentials: "same-origin",
  });
  if (!r.ok) throw new Error(`stderr ${r.status}`);
  return r.text();
}

export async function fetchTimeline(): Promise<{ events: AgentEvent[] }> {
  return getJson("/timeline");
}

export async function fetchFindings(): Promise<{
  buckets: Record<string, { n: number; items: Finding[] }>;
  metrics: Record<string, unknown>;
  matrix_summary?: Record<string, unknown>;
  confirmed_rule: string;
  disclaimer?: string;
  phase8_pilot?: Phase8ReportsPack;
  observation_execution_index?: Record<
    string,
    { execution_id?: string; tool_id?: string; artifact_sha256?: string }
  >;
}> {
  return getJson("/findings");
}

export type ToolRecommendation = {
  recommendation_id: string;
  finding_id: string;
  finding_category: string;
  finding_title: string;
  recommended_tool_id: string | null;
  recommendation_reason: string;
  expected_evidence: string;
  confidence: string;
  authorization_requirement: string;
  recommendation_status: string;
  display_status?: string;
  evidence_refs?: string[];
  ai_recommendation?: Record<string, unknown>;
  human_selection?: Record<string, unknown> | null;
  approved_action?: Record<string, unknown> | null;
  actual_tool_execution?: Record<string, unknown> | null;
  lifecycle?: Record<string, unknown>;
  model_identity?: string;
  recommendation_source?: string;
  inference_mode?: string;
  registry_validated?: boolean;
  is_execution?: boolean;
};

export type RecommendationsPack = {
  schema_version: string;
  executes_tools: boolean;
  is_execution: boolean;
  model_identity: string;
  n_recommendations: number;
  recommendations: ToolRecommendation[];
  lifecycle_note: string;
  distinctions?: Record<string, string>;
};

export async function fetchRecommendations(autoAnalyze = true): Promise<RecommendationsPack> {
  return getJson(`/recommendations?auto_analyze=${autoAnalyze ? "true" : "false"}`);
}

export type Phase8ReportsPack = {
  disclaimer: string;
  ai_contribution: Record<string, unknown>;
  scanner_evidence: Record<string, unknown>;
  scanner_execution_summary: Record<string, unknown>;
  research_limitations: string[];
  confirmed_rule: string;
  status_vocabulary: string[];
};

export async function fetchPhase8Reports(): Promise<Phase8ReportsPack> {
  return getJson("/reports/phase8");
}

export type ActivityLogLinks = {
  model_inference_id?: string | null;
  proposal_id?: string | null;
  authorization_id?: string | null;
  execution_id?: string | null;
  observation_id?: string | null;
  artifact_sha256?: string | null;
  evidence_graph_ref?: string | null;
};

export type ActivityLogEvent = {
  schema_version?: string;
  event_id: string;
  timestamp_utc: string | null;
  seq: number;
  session_id: string;
  event_type?: string;
  category: string;
  source_component?: string;
  component: string;
  component_class: string;
  selection_kind?: string | null;
  outcome: string;
  summary: string;
  parent_event_id?: string | null;
  source_record_id?: string | null;
  tool_name?: string | null;
  source_artifact?: string;
  integrity_ref?: string | null;
  integrity_hash?: string | null;
  record_kind?: string;
  read_only?: boolean;
  links?: ActivityLogLinks;
  details: Record<string, unknown>;
};

export type ActivityLogPack = {
  schema_version?: string;
  read_only: boolean;
  triggers_scan: boolean;
  triggers_inference: boolean;
  live_infer_default?: boolean;
  historical_immutable?: boolean;
  sessions: Array<Record<string, unknown>>;
  default_session_id: string;
  events: ActivityLogEvent[];
  historical_event_ids?: string[];
  historical_model_decision: Record<string, unknown>;
  missing_telemetry: string[];
  telemetry_coverage?: Record<string, unknown>;
  categories_present: string[];
  category_vocabulary: string[];
  provenance_note: string;
};

export async function fetchActivityLog(): Promise<ActivityLogPack> {
  return getJson("/activity-log");
}

export async function fetchEvidenceGraph(): Promise<{
  nodes: EvidenceNode[];
  edges: EvidenceEdge[];
  note: string;
}> {
  return getJson("/evidence-graph");
}

export async function prepareAssessment() {
  const r = await fetch(`${BASE}/assessment/prepare`, {
    method: "POST",
    credentials: "same-origin",
  });
  return r.json();
}

export async function startAssessmentBlocked() {
  const r = await fetch(`${BASE}/assessment/start`, {
    method: "POST",
    credentials: "same-origin",
  });
  return r.json();
}

const LIVE = `${BASE}/live`;

export async function createLiveSession(body: {
  target_url: string;
  user_approval_ref: string;
  objective?: string;
}) {
  const r = await fetch(`${LIVE}/sessions`, {
    method: "POST",
    credentials: "same-origin",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  return r.json();
}

export async function authorizeLiveSession(
  sessionId: string,
  body: {
    use_default_lab_template?: boolean;
    allow_real_scanner_execution?: boolean;
    approval_ref?: string;
  },
) {
  const r = await fetch(`${LIVE}/sessions/${encodeURIComponent(sessionId)}/authorize`, {
    method: "POST",
    credentials: "same-origin",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  return r.json();
}

export async function startLiveSession(
  sessionId: string,
  body: { seed_decision?: Record<string, unknown>; run_async?: boolean } = {},
) {
  const r = await fetch(`${LIVE}/sessions/${encodeURIComponent(sessionId)}/start`, {
    method: "POST",
    credentials: "same-origin",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  return r.json();
}

export async function cancelLiveSession(sessionId: string) {
  const r = await fetch(`${LIVE}/sessions/${encodeURIComponent(sessionId)}/cancel`, {
    method: "POST",
    credentials: "same-origin",
  });
  return r.json();
}

export async function fetchLiveSession(sessionId: string) {
  return getJson<Record<string, unknown>>(`/live/sessions/${encodeURIComponent(sessionId)}`);
}

export async function fetchLiveEvents(sessionId: string, sinceSeq = 0) {
  return getJson<{ events: import("../types").LiveEvent[] }>(
    `/live/sessions/${encodeURIComponent(sessionId)}/events?since_seq=${sinceSeq}`,
  );
}

export async function fetchLiveGates() {
  return getJson<{
    live_scan_gate_open: boolean;
    live_infer_gate_open: boolean;
    policy?: Record<string, unknown>;
    note?: string;
    infer_toggle_writable?: boolean;
  }>("/live/gates");
}

export async function updateLiveGates(body: { allow_live_infer: boolean }) {
  const r = await fetch(`${BASE}/live/gates`, {
    method: "POST",
    credentials: "same-origin",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  if (!r.ok) {
    const detail = await r.text();
    throw new Error(`HTTP ${r.status}: ${detail.slice(0, 200)}`);
  }
  return r.json() as Promise<{
    ok: boolean;
    live_scan_gate_open: boolean;
    live_infer_gate_open: boolean;
    policy?: Record<string, unknown>;
    note?: string;
  }>;
}

export type SseHandlers = {
  onMeta?: (data: Record<string, unknown>) => void;
  onAgent?: (data: StreamPayload) => void;
  onDone?: () => void;
  onError?: (err: Error) => void;
};

export type LiveSseHandlers = {
  onMeta?: (data: Record<string, unknown>) => void;
  onLive?: (data: import("../types").LiveEvent) => void;
  onDone?: () => void;
  onError?: (err: Error) => void;
};

export function connectLiveEventStream(
  sessionId: string,
  handlers: LiveSseHandlers,
  sinceSeq = 0,
): () => void {
  const es = new EventSource(
    `${LIVE}/sessions/${encodeURIComponent(sessionId)}/events/stream?since_seq=${sinceSeq}&poll_ms=250`,
  );
  const seen = new Set<string>();
  es.addEventListener("meta", (ev) => {
    try {
      handlers.onMeta?.(JSON.parse((ev as MessageEvent).data));
    } catch (e) {
      handlers.onError?.(e as Error);
    }
  });
  es.addEventListener("live", (ev) => {
    try {
      const data = JSON.parse((ev as MessageEvent).data) as import("../types").LiveEvent;
      const key = `${data.seq}:${data.event_id}`;
      if (seen.has(key)) return;
      seen.add(key);
      handlers.onLive?.(data);
    } catch (e) {
      handlers.onError?.(e as Error);
    }
  });
  es.addEventListener("done", () => {
    handlers.onDone?.();
    es.close();
  });
  es.onerror = () => handlers.onError?.(new Error("live_sse_connection_error"));
  return () => es.close();
}

/** Connect to recorded-pilot SSE. Deduplicates by event_id+seq. */
export function connectEventStream(handlers: SseHandlers): () => void {
  const es = new EventSource(`${BASE}/events/stream?delay_ms=400`);
  const seen = new Set<string>();

  es.addEventListener("meta", (ev) => {
    try {
      handlers.onMeta?.(JSON.parse((ev as MessageEvent).data));
    } catch (e) {
      handlers.onError?.(e as Error);
    }
  });
  es.addEventListener("agent", (ev) => {
    try {
      const data = JSON.parse((ev as MessageEvent).data) as StreamPayload;
      const key = `${data.seq}:${data.event?.event_id}`;
      if (seen.has(key)) return;
      seen.add(key);
      handlers.onAgent?.(data);
    } catch (e) {
      handlers.onError?.(e as Error);
    }
  });
  es.addEventListener("done", () => {
    handlers.onDone?.();
    es.close();
  });
  es.onerror = () => {
    handlers.onError?.(new Error("sse_connection_error"));
  };
  return () => es.close();
}
