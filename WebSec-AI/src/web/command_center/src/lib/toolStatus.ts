/** Shared Security Tools status mapping — UI labels, not authorization tokens. */

export type ToolClass = "REAL" | "MOCK" | "OFFLINE";

export function classifyTool(t: Record<string, unknown>, runtime: string): ToolClass {
  if (t.is_mock === true) return "MOCK";
  const st = runtime.toUpperCase();
  if (st === "NOT_INSTALLED" || st === "OUT_OF_SCOPE" || t.available === false) return "OFFLINE";
  if (st === "BLOCKED" && t.available !== true) return "OFFLINE";
  return "REAL";
}

/** One clear availability label for compact rows. */
export function availabilityLabel(runtime: string, t: Record<string, unknown>): string {
  const s = runtime.toUpperCase();
  if (s === "OUT_OF_SCOPE") return "Out of scope";
  if (s === "NOT_INSTALLED") return "Not available";
  if (s === "UNAVAILABLE_IN_RUNTIME") return "Unavailable in runtime";
  if (s === "REQUIRES_AUTHORIZATION") return "Needs authorization";
  if (s === "BLOCKED") return String(t.detail || "Blocked");
  if (s === "FAILED" || s === "EXECUTION_FAILED") return "Execution failed";
  if (s === "RUNNING") return "Running";
  if (s === "COMPLETED") return "Available";
  if (s === "SELECTED" || s === "WAITING" || s === "IDLE") {
    return t.available === false ? "Not available" : "Available";
  }
  if (t.available === true) return "Available";
  return runtime || "Unknown";
}

export function availabilityTone(label: string, runtime: string): string {
  const s = runtime.toUpperCase();
  if (s === "COMPLETED" || label === "Available") return "ok";
  if (s === "OUT_OF_SCOPE" || s === "RUNNING" || s === "REQUIRES_AUTHORIZATION") return "warn";
  if (
    s === "NOT_INSTALLED" ||
    s === "BLOCKED" ||
    s === "FAILED" ||
    s === "EXECUTION_FAILED" ||
    s === "UNAVAILABLE_IN_RUNTIME"
  ) {
    return "bad";
  }
  return "";
}

export function statusReason(t: Record<string, unknown>, status: string): string | null {
  const detail = String(t.detail || "");
  const s = status.toUpperCase();
  if (s === "OUT_OF_SCOPE") return "Outside web-lab scope";
  if (s === "NOT_INSTALLED") return detail || "Executable not found in Agent runtime";
  if (s === "BLOCKED") return detail || "Blocked";
  if (s === "UNAVAILABLE_IN_RUNTIME") return detail || "Installed elsewhere but not in this runtime";
  return detail || null;
}

export function isToolOnline(t: Record<string, unknown>, runtime: string): boolean {
  const klass = classifyTool(t, runtime);
  if (klass !== "REAL") return false;
  const s = runtime.toUpperCase();
  return !["NOT_INSTALLED", "OUT_OF_SCOPE", "BLOCKED", "FAILED", "UNAVAILABLE_IN_RUNTIME"].includes(s);
}
