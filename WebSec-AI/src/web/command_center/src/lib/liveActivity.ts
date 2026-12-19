import type { LiveEvent } from "../types";

const TOOL_LABELS: Record<string, string> = {
  nmap_scan: "Nmap",
  zap_passive_or_active: "ZAP",
  nuclei_scan: "Nuclei",
  nikto_scan: "Nikto",
  lynis_audit: "Lynis",
  prowler_scan: "Prowler",
  sqlmap_scan: "SQLMap",
  ffuf_scan: "FFUF",
  testssl_scan: "testssl.sh",
  whatweb_scan: "WhatWeb",
  httpx_probe: "httpx",
  katana_crawl: "Katana",
  wafw00f_detect: "Wafw00f",
  dalfox_scan: "Dalfox",
  gitleaks_scan: "Gitleaks",
  semgrep_scan: "Semgrep",
};

const BRAIN_TEXT: Record<string, string> = {
  PLANNING: "Choosing the next tool",
  STARTING: "Starting the lab agent",
  THINKING: "Planning the next step",
  TOOL_SELECTION: "Selecting a tool",
  SENDING_COMMAND: "Running a tool",
  RECEIVING_RESULT: "Reading tool output",
  ANALYZING: "Checking the results",
  ERROR: "A step failed",
  IDLE: "Waiting",
};

export function toolLabel(id: string | null | undefined): string {
  if (!id) return "";
  return TOOL_LABELS[id] || id;
}

export function localLiveEvent(message: string, sessionId = ""): LiveEvent {
  return {
    event_id: `local_${Date.now()}_${Math.random().toString(16).slice(2, 8)}`,
    seq: 0,
    session_id: sessionId,
    timestamp: new Date().toISOString(),
    event_type: "agent.state_changed",
    tool_id: null,
    payload: { message, brain_state: "PLANNING" },
    source: "LIVE_SESSION",
    recorded: false,
  };
}

export function describeLiveEvent(event: LiveEvent): { id: string; text: string; time: string } {
  const payload = event.payload || {};
  const tool = toolLabel(event.tool_id);
  const message = typeof payload.message === "string" ? payload.message.trim() : "";
  const summary = typeof payload.summary === "string" ? payload.summary.trim() : "";
  const error = typeof payload.error === "string" ? payload.error.trim() : "";
  const reason = typeof payload.reason === "string" ? payload.reason.trim() : "";
  const detail = summary || error || reason;
  const kind = event.event_type;

  let text = message;
  if (!text && kind === "tool.execution_started") text = tool ? `${tool} started` : "Tool started";
  if (!text && kind === "tool.execution_completed") {
    text = tool ? `${tool} finished` : "Tool finished";
    if (detail && detail !== "completed") text = `${text} · ${detail}`;
  }
  if (!text && kind === "tool.execution_failed") {
    text = tool ? `${tool} failed` : "Tool failed";
    if (detail) text = `${text} · ${detail}`;
  }
  if (!text && kind === "tool.proposed") text = tool ? `Selected ${tool}` : "Selected a tool";
  if (!text && kind === "tool.schema_validated") text = tool ? `${tool} proposal checked` : "Proposal checked";
  if (!text && kind === "tool.execution_blocked") text = tool ? `${tool} blocked` : "Step blocked";
  if (!text && kind === "finding.recheck_requested") text = tool ? `Rechecking with ${tool}` : "Rechecking a finding";
  if (!text && kind === "finding.created") text = "New finding recorded";
  if (!text && kind === "finding.batch_updated") text = "Findings updated";
  if (!text && kind === "observation.created") text = tool ? `${tool} evidence saved` : "Evidence saved";
  if (!text && kind === "evidence_graph.updated") text = "Evidence graph updated";
  if (!text && kind === "assessment.started") text = "Agent run started";
  if (!text && kind === "assessment.completed") {
    const st = String(payload.status || "");
    if (st === "FAILED") {
      text = "Agent run failed";
      if (error) text = `${text} · ${error.slice(0, 120)}`;
    } else {
      text = "Agent run finished";
    }
  }
  if (!text && kind === "assessment.cancelled") text = "Agent run stopped";
  if (!text && kind === "authorization.approved") text = tool ? `${tool} authorized` : "Lab authorization approved";
  if (!text && kind === "authorization.rejected") text = tool ? `${tool} authorization rejected` : "Lab authorization rejected";
  if (!text && kind === "agent.state_changed") {
    const brain = String(payload.brain_state || "");
    text = BRAIN_TEXT[brain] || (tool ? `${tool} updated` : "Agent updated");
  }
  if (!text) text = tool ? `${tool} · ${kind}` : kind.replaceAll("_", " ");

  const time = event.timestamp ? event.timestamp.slice(11, 19) : "";
  return { id: event.event_id, text, time };
}
