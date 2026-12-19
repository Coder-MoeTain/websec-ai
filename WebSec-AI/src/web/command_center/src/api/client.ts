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
  deleted_overlay?: { n_deleted?: number; path?: string };
  observation_execution_index?: Record<
    string,
    { execution_id?: string; tool_id?: string; artifact_sha256?: string }
  >;
}> {
  return getJson("/findings");
}

export async function deleteFinding(findingId: string): Promise<{
  ok: boolean;
  finding_id?: string;
  already_deleted?: boolean;
  n_deleted?: number;
  error?: string;
}> {
  const r = await fetch(`${BASE}/findings/${encodeURIComponent(findingId)}`, {
    method: "DELETE",
    credentials: "same-origin",
  });
  if (!r.ok) {
    const detail = await r.text();
    throw new Error(`HTTP ${r.status}: ${detail.slice(0, 200)}`);
  }
  return r.json();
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

export type WorkspaceEntry = {
  path: string;
  name: string;
  folder: string;
  size: number;
  kind: "text" | "binary" | string;
  mtime?: string;
};

export type WorkspacePack = {
  read_only: boolean;
  writable: boolean;
  n_entries: number;
  entries: WorkspaceEntry[];
  note?: string;
};

export type WorkspaceFile = {
  path: string;
  binary: boolean;
  size: number;
  preview: string | null;
  truncated: boolean;
  sha256?: string | null;
};

export async function fetchWorkspace(): Promise<WorkspacePack> {
  return getJson("/workspace");
}

export async function fetchWorkspaceList(path = ""): Promise<{
  path: string;
  parent?: string;
  entries: Array<{ path: string; name: string; kind: string; size: number }>;
}> {
  const suffix = path ? `?path=${encodeURIComponent(path)}` : "";
  return getJson(`/workspace/list${suffix}`);
}

export async function fetchWorkspaceFile(path: string): Promise<WorkspaceFile> {
  return getJson(`/workspace/read?path=${encodeURIComponent(path)}`);
}

export function workspaceDownloadUrl(path: string): string {
  return `${BASE}/workspace/download?path=${encodeURIComponent(path)}`;
}

export async function fetchStats() {
  return getJson<Record<string, unknown>>("/stats");
}

export async function fetchTasks() {
  return getJson<{ tasks: Array<Record<string, unknown>>; active?: string }>("/tasks");
}

export async function fetchFindingDetail(findingId: string) {
  return getJson<{
    finding: Finding;
    finding_id: string;
    title: string;
    report_markdown?: string;
    lineage?: { nodes: EvidenceNode[]; edges: EvidenceEdge[]; note?: string };
  }>(`/findings/item/${encodeURIComponent(findingId)}`);
}

export async function fetchFindingLineage(findingId: string) {
  return getJson<{ nodes: EvidenceNode[]; edges: EvidenceEdge[]; note?: string }>(
    `/findings/item/${encodeURIComponent(findingId)}/lineage`,
  );
}

export async function fetchFindingRetests(findingId: string) {
  return getJson<{ n: number; retests: Array<Record<string, unknown>>; note?: string }>(
    `/findings/item/${encodeURIComponent(findingId)}/retests`,
  );
}

export async function fetchFindingsAssetTree() {
  return getJson<{ root: string; n_nodes: number; nodes: Array<{ asset: string; n_findings: number; scanners: string[] }> }>(
    "/findings/asset-tree",
  );
}

export async function fetchTaskDetail(taskId: string) {
  return getJson<Record<string, unknown>>(`/tasks/${encodeURIComponent(taskId)}`);
}

export async function fetchLogsHistory(offset = 0, limit = 80, query = "", klass = "") {
  const params = new URLSearchParams();
  params.set("offset", String(offset));
  params.set("limit", String(limit));
  if (query) params.set("q", query);
  if (klass) params.set("klass", klass);
  return getJson<{ n: number; offset: number; limit: number; events: ActivityLogEvent[] }>(
    `/logs/history?${params.toString()}`,
  );
}

export async function fetchAudit() {
  return getJson<Record<string, unknown>>("/audit");
}

export async function fetchReportPack() {
  return getJson<Record<string, unknown>>("/report");
}

export async function fetchChatMentions(query = "") {
  const suffix = query ? `?q=${encodeURIComponent(query)}` : "";
  return getJson<{ n: number; mentions: Array<{ kind: string; id: string; title: string; view: string }> }>(
    `/chat/mentions${suffix}`,
  );
}

export async function fetchAgents() {
  return getJson<{ agents: Array<Record<string, unknown>>; note?: string }>("/agents");
}

export async function fetchLlmSummary() {
  return getJson<Record<string, unknown>>("/llm/context/summary");
}

export async function fetchFindingsExport(format: "json" | "csv" | "md" = "json") {
  return getJson<Record<string, unknown>>(`/findings/export?format=${encodeURIComponent(format)}`);
}

export async function fetchAssets() {
  return getJson<{ n_assets: number; assets: Array<Record<string, unknown>> }>("/assets");
}

export async function fetchAssetCounts() {
  return getJson<Record<string, number>>("/assets/counts");
}

export async function fetchCommands(query = "", toolId = "") {
  const params = new URLSearchParams();
  if (query) params.set("q", query);
  if (toolId) params.set("tool_id", toolId);
  const suffix = params.toString() ? `?${params.toString()}` : "";
  return getJson<{ n: number; commands: ToolExecution[]; stats: Record<string, unknown> }>(`/commands${suffix}`);
}

export async function fetchCommandStats() {
  return getJson<Record<string, unknown>>("/commands/stats");
}

export async function fetchLlmRecords(query = "") {
  const suffix = query ? `?q=${encodeURIComponent(query)}` : "";
  return getJson<{ n: number; records: ActivityLogEvent[] }>(`/llm/records${suffix}`);
}

export async function fetchLogs(query = "", klass = "") {
  const params = new URLSearchParams();
  if (query) params.set("q", query);
  if (klass) params.set("klass", klass);
  const suffix = params.toString() ? `?${params.toString()}` : "";
  return getJson<{ n: number; events: ActivityLogEvent[]; classes?: string[] }>(`/logs${suffix}`);
}

export async function fetchNotifications() {
  return getJson<{ n: number; notices: Array<{ id: string; tone: string; title: string; detail: string; view?: string }> }>(
    "/notifications",
  );
}

export async function fetchSearch(query: string) {
  return getJson<{ query: string; n: number; hits: Array<{ kind: string; id: string; title: string; view: string; detail?: string }> }>(
    `/search?q=${encodeURIComponent(query)}`,
  );
}

export async function fetchCoverage() {
  return getJson<Record<string, unknown>>("/coverage");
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
  body: {
    seed_decision?: Record<string, unknown>;
    run_async?: boolean;
    /** Phase 10 unified agentic runtime (FROZEN planner + OODA). */
    agentic?: boolean;
  } = {},
) {
  const r = await fetch(`${LIVE}/sessions/${encodeURIComponent(sessionId)}/start`, {
    method: "POST",
    credentials: "same-origin",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  return r.json();
}

export async function recheckLiveFinding(
  sessionId: string,
  body: { finding_id?: string; tool_id?: string; run_async?: boolean } = {},
) {
  const r = await fetch(`${LIVE}/sessions/${encodeURIComponent(sessionId)}/recheck`, {
    method: "POST",
    credentials: "same-origin",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      finding_id: body.finding_id,
      tool_id: body.tool_id ?? "nuclei_scan",
      run_async: body.run_async ?? true,
    }),
  });
  if (!r.ok) {
    const detail = await r.text();
    throw new Error(`HTTP ${r.status}: ${detail.slice(0, 200)}`);
  }
  return r.json() as Promise<{
    ok: boolean;
    mode?: string;
    finding_id?: string | null;
    tool_id?: string | null;
    started_async?: boolean;
    session?: Record<string, unknown>;
  }>;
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
    production_mode?: boolean;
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
    production_mode?: boolean;
    infer_toggle_writable?: boolean;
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

/* ---------- Phase 8.11 autonomous agent ---------- */

export type AutonomousSessionStatus = {
  session_id: string;
  status: string;
  mode: string;
  brain_state: string;
  invocations_used: number;
  stop_reason?: string | null;
  is_simulation?: boolean;
  scanners_executed_any?: boolean;
  budget_remaining?: Record<string, unknown>;
};

async function postJson<T>(path: string, body: unknown): Promise<T> {
  const r = await fetch(`${BASE}${path}`, {
    method: "POST",
    credentials: "same-origin",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  if (!r.ok) {
    const detail = await r.text();
    throw new Error(`HTTP ${r.status}: ${detail.slice(0, 300)}`);
  }
  return r.json() as Promise<T>;
}

export async function createAutonomousSession(body: {
  objective: string;
  operator_id: string;
  mode?: string;
  target_url?: string;
  session_policy?: Record<string, unknown>;
}): Promise<{ ok: boolean; status: AutonomousSessionStatus }> {
  return postJson("/autonomous/sessions", body);
}

export async function bindAutonomousAuthorization(
  sessionId: string,
  authorization: Record<string, unknown>,
): Promise<{ ok: boolean; status: AutonomousSessionStatus }> {
  return postJson(`/autonomous/sessions/${encodeURIComponent(sessionId)}/authorization`, {
    authorization,
  });
}

export async function startAutonomousSession(
  sessionId: string,
): Promise<{ ok: boolean; status: AutonomousSessionStatus; assessment_report?: unknown }> {
  return postJson(`/autonomous/sessions/${encodeURIComponent(sessionId)}/start`, {});
}

export async function fetchAutonomousHistory(sessionId: string): Promise<Record<string, unknown>> {
  return getJson(`/autonomous/sessions/${encodeURIComponent(sessionId)}/history`);
}

export async function fetchAutonomousObservations(
  sessionId: string,
): Promise<Record<string, unknown>> {
  return getJson(`/autonomous/sessions/${encodeURIComponent(sessionId)}/observations`);
}

export async function cancelAutonomousSession(sessionId: string): Promise<Record<string, unknown>> {
  return postJson(`/autonomous/sessions/${encodeURIComponent(sessionId)}/cancel`, {});
}

/* ---------- Phase 8.12 end-to-end assessments ---------- */

export type AssessmentStatus = {
  assessment_id: string;
  session_id: string;
  status: string;
  mode: string;
  ooda_stage?: string;
  target_url?: string;
  stop_reason?: string | null;
  is_simulation?: boolean;
  scanners_executed?: boolean;
  pending_proposal?: Record<string, unknown> | null;
  n_findings?: number;
  n_review_queue?: number;
  authorization_bound?: boolean;
};

export async function createAssessment(body: {
  objective: string;
  operator_id: string;
  mode?: string;
  target_url?: string;
  auto_approve_dry_run?: boolean;
  max_iterations?: number;
  session_policy?: Record<string, unknown>;
}): Promise<{ ok: boolean; assessment: AssessmentStatus }> {
  return postJson("/autonomous/assessments", body);
}

export async function bindAssessmentAuthorization(
  assessmentId: string,
  authorization: Record<string, unknown>,
): Promise<{ ok: boolean; assessment: AssessmentStatus }> {
  return postJson(`/autonomous/assessments/${encodeURIComponent(assessmentId)}/authorization`, {
    authorization,
  });
}

export async function runAssessmentDry(
  assessmentId: string,
): Promise<{
  ok: boolean;
  assessment: AssessmentStatus;
  final_report?: unknown;
  scanners_executed?: boolean;
}> {
  return postJson(`/autonomous/assessments/${encodeURIComponent(assessmentId)}/run-dry`, {});
}

export async function cancelAssessment(
  assessmentId: string,
): Promise<{ ok: boolean; assessment: AssessmentStatus }> {
  return postJson(`/autonomous/assessments/${encodeURIComponent(assessmentId)}/cancel`, {});
}

export async function fetchAssessmentActivity(
  assessmentId: string,
): Promise<Record<string, unknown>> {
  return getJson(`/autonomous/assessments/${encodeURIComponent(assessmentId)}/activity`);
}

export async function fetchAssessmentFindings(
  assessmentId: string,
): Promise<Record<string, unknown>> {
  return getJson(`/autonomous/assessments/${encodeURIComponent(assessmentId)}/findings`);
}

export async function fetchAssessmentReport(
  assessmentId: string,
): Promise<{ ok: boolean; report: Record<string, unknown> }> {
  return getJson(`/autonomous/assessments/${encodeURIComponent(assessmentId)}/report`);
}

export async function reviewAssessmentFinding(
  assessmentId: string,
  findingId: string,
  body: { decision: string; reviewer_id: string; note?: string },
): Promise<Record<string, unknown>> {
  return postJson(
    `/autonomous/assessments/${encodeURIComponent(assessmentId)}/findings/${encodeURIComponent(findingId)}/review`,
    body,
  );
}

export async function deleteAssessmentFinding(
  assessmentId: string,
  findingId: string,
): Promise<Record<string, unknown>> {
  const r = await fetch(
    `${BASE}/autonomous/assessments/${encodeURIComponent(assessmentId)}/findings/${encodeURIComponent(findingId)}`,
    { method: "DELETE", credentials: "same-origin" },
  );
  if (!r.ok) {
    const detail = await r.text();
    throw new Error(`HTTP ${r.status}: ${detail.slice(0, 200)}`);
  }
  return r.json();
}

export async function dualReviewAssessmentFinding(
  assessmentId: string,
  findingId: string,
  body: { decision: string; reviewer_id: string; note?: string },
): Promise<Record<string, unknown>> {
  return postJson(
    `/autonomous/assessments/${encodeURIComponent(assessmentId)}/findings/${encodeURIComponent(findingId)}/dual-review`,
    body,
  );
}

export async function runAssessmentE2E(body: {
  objective: string;
  operator_id: string;
  authorization: Record<string, unknown>;
  mode?: string;
  auto_approve?: boolean;
  ground_truth?: Record<string, unknown>[];
}): Promise<Record<string, unknown>> {
  return postJson("/autonomous/assessments/e2e", body);
}

export async function approveAssessmentProposal(
  assessmentId: string,
  proposalId: string,
  authorization?: Record<string, unknown>,
): Promise<Record<string, unknown>> {
  return postJson(
    `/autonomous/assessments/${encodeURIComponent(assessmentId)}/proposals/${encodeURIComponent(proposalId)}/approve`,
    { authorization: authorization ?? null },
  );
}

export async function denyAssessmentProposal(
  assessmentId: string,
  proposalId: string,
  reason = "operator_denied",
): Promise<Record<string, unknown>> {
  return postJson(
    `/autonomous/assessments/${encodeURIComponent(assessmentId)}/proposals/${encodeURIComponent(proposalId)}/deny`,
    { reason },
  );
}

export function connectAssessmentEventStream(
  assessmentId: string,
  handlers: {
    onMeta?: (data: unknown) => void;
    onAgent?: (data: unknown) => void;
    onEnd?: () => void;
    onError?: (err: Error) => void;
  },
  sinceSeq = 0,
): () => void {
  const es = new EventSource(
    `${BASE}/autonomous/assessments/${encodeURIComponent(assessmentId)}/events/stream?delay_ms=200&since_seq=${sinceSeq}`,
  );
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
      const data = JSON.parse((ev as MessageEvent).data) as { seq?: number; event_id?: string };
      const key = `${data.seq}:${data.event_id}`;
      if (seen.has(key)) return;
      seen.add(key);
      handlers.onAgent?.(data);
    } catch (e) {
      handlers.onError?.(e as Error);
    }
  });
  es.addEventListener("end", () => {
    handlers.onEnd?.();
    es.close();
  });
  es.onerror = () => handlers.onError?.(new Error("assessment_sse_connection_error"));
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
