/** Typed contracts for Phase 8 Command Center — mirrors backend payloads. */

export type BrainState =
  | "IDLE"
  | "THINKING"
  | "TOOL_SELECTION"
  | "SENDING_COMMAND"
  | "RECEIVING_RESULT"
  | "ANALYZING"
  | "ERROR";

export type ToolUiStatus =
  | "IDLE"
  | "SELECTED"
  | "WAITING"
  | "AUTHORIZATION_PENDING"
  | "RUNNING"
  | "COMPLETED"
  | "FAILED"
  | "BLOCKED"
  | "OUT_OF_SCOPE"
  | "NOT_INSTALLED";

export type AgentEventCategory =
  | "REQUEST"
  | "PLAN"
  | "TOOL_PROPOSAL"
  | "VALIDATION"
  | "AUTHORIZATION"
  | "COMMAND"
  | "EXECUTION"
  | "OBSERVATION"
  | "ANALYSIS"
  | "REPLANNING"
  | "FINDING"
  | "BLOCKED"
  | "ERROR"
  | "COMPLETED";

export interface AgentEvent {
  event_id: string;
  category: AgentEventCategory;
  timestamp: string | null;
  summary: string;
  tool_name?: string | null;
  execution_id?: string | null;
  observation_id?: string | null;
  ok?: boolean;
  authorization_id?: string;
  selection_source?: string;
}

export interface ToolProposal {
  tool_id: string;
  schema_ok?: boolean;
  validation_reasons?: string[];
}

export interface ToolExecution {
  execution_id: string;
  tool_id: string;
  version?: string;
  argv?: string[];
  exit_code?: number;
  timed_out?: boolean;
  started_at?: string;
  completed_at?: string;
  duration_ms?: number;
  stdout_sha256?: string;
  stderr_sha256?: string;
  observation_id?: string;
  artifact_ref?: string;
  artifact_sha256?: string;
  is_mock?: boolean;
  status?: ToolUiStatus;
}

export interface ObservationRef {
  observation_id: string;
  artifact_sha256?: string;
}

export interface ArtifactRef {
  artifact_sha256: string;
  cas_ref?: string;
}

export interface Finding {
  finding_id?: string;
  normalized_finding_id?: string;
  original_finding_id?: string;
  title?: string;
  normalized_title?: string;
  alert?: string;
  severity?: string;
  original_severity?: string;
  scanner_source?: string;
  scanner?: string;
  asset?: string;
  endpoint?: string;
  verification_status?: string;
  state?: string;
  observation_id?: string;
  artifact_sha256?: string;
  risk?: string;
  template_id?: string;
  category?: string;
  normalized_category?: string;
  human_reviewed?: boolean;
  confirmed?: boolean;
  note?: string;
  independent_corroboration?: boolean;
  /** Additive Phase 8 Reports provenance (from findings API enrichment). */
  scanner_execution_id?: string;
  original_observation_ref?: string;
  original_artifact_ref?: string;
  evidence_graph_ref?: string;
  evidence_refs?: string[];
  duplicate_correlation_status?: string;
  human_review_status?: string;
  provenance_class?: string;
}

export interface EvidenceNode {
  id: string;
  type: string;
  label: string;
  meta?: Record<string, unknown>;
}

export interface EvidenceEdge {
  from: string;
  to: string;
  rel: string;
}

export interface AssessmentProgress {
  assessment_id: string;
  status: string;
  mode: string;
  progress_percent: number | null;
  progress_mode: string;
  n_executions: number;
  tools_executed: string[];
  candidate_findings?: number;
  corroborated?: number;
  confirmed?: number;
  current_tool?: string | null;
  current_stage?: string | null;
  elapsed_ms?: number | null;
}

export interface StreamPayload {
  seq: number;
  type: string;
  brain_state: BrainState;
  event: AgentEvent;
  progress_percent: number | null;
  source: string;
  mock_fixture: boolean;
}

export type SessionMode = "LIVE_SESSION" | "RECORDED_PILOT_REPLAY";

export interface LiveEvent {
  schema_version?: string;
  event_id: string;
  seq: number;
  session_id: string;
  timestamp: string;
  event_type: string;
  execution_id?: string | null;
  tool_id?: string | null;
  observation_id?: string | null;
  artifact_sha256?: string | null;
  payload?: Record<string, unknown>;
  source: "LIVE_SESSION";
  recorded: false;
}

export interface CommandCenterStatus {
  ok: boolean;
  model: Record<string, unknown>;
  authorization: Record<string, unknown>;
  live_authorization?: Record<string, unknown>;
  assessment: AssessmentProgress;
  tools: Array<Record<string, unknown>>;
  sse: {
    endpoint?: string;
    recorded_replay?: string;
    live_session?: string;
    mode: string;
    live_scan_stream: boolean;
    live_scan_gate_open?: boolean;
  };
  missing_backend: string[];
  pilot_dir_exists: boolean;
  task86_dir_exists: boolean;
}
