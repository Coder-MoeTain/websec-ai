/** Shared Security Tools status mapping — UI labels, not authorization tokens. */

export type ToolClass = "REAL" | "MOCK" | "OFFLINE";

export function classifyTool(t: Record<string, unknown>, runtime: string): ToolClass {
  const explicit = String(t.tool_class || "").toUpperCase();
  if (explicit === "REAL" || explicit === "MOCK" || explicit === "OFFLINE") {
    return explicit as ToolClass;
  }
  if (t.is_mock === true) return "MOCK";
  const st = runtime.toUpperCase();
  const scope = String(t.scope_status || "").toUpperCase();
  const install = String(t.installation_status || "").toUpperCase();
  if (scope === "OUT_OF_SCOPE" || install === "NOT_INSTALLED" || st === "NOT_INSTALLED" || t.available === false) {
    return "OFFLINE";
  }
  if (st === "OUT_OF_SCOPE" || st === "BLOCKED") return "OFFLINE";
  return "REAL";
}

/** One clear availability label for compact rows. */
export function availabilityLabel(runtime: string, t: Record<string, unknown>): string {
  const scope = String(t.scope_status || "").toUpperCase();
  const install = String(t.installation_status || "").toUpperCase();
  const s = runtime.toUpperCase();
  if (scope === "OUT_OF_SCOPE" || s === "OUT_OF_SCOPE") return "Out of scope";
  if (install === "NOT_INSTALLED" || s === "NOT_INSTALLED") return "Not available";
  if (s === "UNAVAILABLE_IN_RUNTIME" || String(t.runtime_status).toUpperCase() === "UNAVAILABLE") {
    if (install === "INSTALLED") return "Unavailable in runtime";
  }
  if (String(t.authorization_status).toUpperCase() === "REQUIRES_AUTHORIZATION" && s === "IDLE") {
    return "Needs authorization";
  }
  if (s === "REQUIRES_AUTHORIZATION") return "Needs authorization";
  if (s === "BLOCKED") return String(t.detail || t.unavailable_reason || "Blocked");
  if (s === "FAILED" || s === "EXECUTION_FAILED" || String(t.last_execution_status) === "EXECUTION_FAILED") {
    return "Execution failed";
  }
  if (s === "RUNNING") return "Running";
  if (s === "COMPLETED" || String(t.last_execution_status) === "COMPLETED") return "Available";
  if (s === "SELECTED" || s === "WAITING" || s === "IDLE") {
    return t.available === false ? "Not available" : "Available";
  }
  if (t.available === true) return "Available";
  return runtime || "Unknown";
}

export function availabilityTone(label: string, runtime: string): string {
  const s = runtime.toUpperCase();
  if (s === "COMPLETED" || label === "Available") return "ok";
  if (s === "OUT_OF_SCOPE" || s === "RUNNING" || s === "REQUIRES_AUTHORIZATION" || label === "Out of scope") {
    return "warn";
  }
  if (
    s === "NOT_INSTALLED" ||
    s === "BLOCKED" ||
    s === "FAILED" ||
    s === "EXECUTION_FAILED" ||
    s === "UNAVAILABLE_IN_RUNTIME" ||
    label === "Not available"
  ) {
    return "bad";
  }
  return "";
}

export function statusReason(t: Record<string, unknown>, status: string): string | null {
  if (t.unavailable_reason) return String(t.unavailable_reason);
  const detail = String(t.detail || "");
  const s = status.toUpperCase();
  if (s === "OUT_OF_SCOPE" || String(t.scope_status).toUpperCase() === "OUT_OF_SCOPE") {
    return "Outside web-lab scope";
  }
  if (s === "NOT_INSTALLED" || String(t.installation_status).toUpperCase() === "NOT_INSTALLED") {
    return detail || "Executable not found in Agent runtime";
  }
  if (s === "BLOCKED") return detail || "Blocked";
  if (s === "UNAVAILABLE_IN_RUNTIME") return detail || "Installed elsewhere but not in this runtime";
  return detail || null;
}

export function isToolOnline(t: Record<string, unknown>, runtime: string): boolean {
  const klass = classifyTool(t, runtime);
  if (klass !== "REAL") return false;
  const s = runtime.toUpperCase();
  const scope = String(t.scope_status || "").toUpperCase();
  if (scope === "OUT_OF_SCOPE") return false;
  return !["NOT_INSTALLED", "OUT_OF_SCOPE", "BLOCKED", "FAILED", "UNAVAILABLE_IN_RUNTIME"].includes(s);
}

export function lastRunLabel(t: Record<string, unknown>): string {
  const last = String(t.last_execution_status || "").toUpperCase();
  if (last === "COMPLETED") return "Completed";
  if (last === "EXECUTION_FAILED") return "Failed";
  if (last === "NOT_RUN") return "Not run";
  if (t.duration_ms != null) return `${Math.round(Number(t.duration_ms))} ms`;
  return "—";
}
