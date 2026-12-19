import type { Finding, ToolExecution } from "../types";

const BUCKETS = [
  "HUMAN_REVIEW_REQUIRED",
  "CORROBORATED",
  "SCANNER_ALERT",
  "CANDIDATE",
  "CONFIRMED",
  "REJECTED",
] as const;

export function findingIdOf(f: Finding, fallback = "unknown"): string {
  return String(f.normalized_finding_id || f.finding_id || f.original_finding_id || fallback);
}

export function titleOf(f: Finding, id: string): string {
  return String(f.normalized_title || f.alert || f.title || f.template_id || id);
}

export function assetOf(f: Finding): string {
  return String(f.endpoint || f.asset || "").trim() || "—";
}

export function scannerOf(f: Finding): string {
  return String(f.scanner || f.scanner_source || "—");
}

function mergeFindingFields(base: Finding, extra: Finding): Finding {
  const out: Finding = { ...base };
  for (const [key, value] of Object.entries(extra) as Array<[keyof Finding, Finding[keyof Finding]]>) {
    const current = out[key];
    const empty = current == null || String(current).trim() === "";
    if (empty && value != null && String(value).trim() !== "") {
      (out as Record<string, unknown>)[key as string] = value;
    }
  }
  return out;
}

function sameFindingRecord(a: Finding, b: Finding): boolean {
  if (a.normalized_finding_id && b.normalized_finding_id && a.normalized_finding_id === b.normalized_finding_id) {
    return true;
  }
  const aIds = [a.finding_id, a.original_finding_id, a.normalized_finding_id].filter(Boolean).map(String);
  const bIds = [b.finding_id, b.original_finding_id, b.normalized_finding_id].filter(Boolean).map(String);
  const shared = aIds.some((id) => bIds.includes(id));
  if (!shared) return false;
  return titleOf(a, "") === titleOf(b, "");
}

export function uniqueFindings(
  findings: Record<string, { n: number; items: Finding[] }>,
): Array<{ finding: Finding; bucket: string }> {
  const seen = new Set<string>();
  const seenSourceIds = new Set<string>();
  const out: Array<{ finding: Finding; bucket: string }> = [];
  for (const bucket of BUCKETS) {
    for (const [i, finding] of (findings[bucket]?.items || []).entries()) {
      const identity = finding.normalized_finding_id
        ? `n:${finding.normalized_finding_id}`
        : `f:${finding.finding_id || finding.original_finding_id || `${bucket}-${i}`}|${finding.alert || finding.normalized_title || finding.title || ""}|${finding.endpoint || finding.asset || ""}`;
      if (seen.has(identity)) continue;
      const sourceIds = [finding.finding_id, finding.original_finding_id].filter(Boolean).map(String);
      if (bucket === "SCANNER_ALERT" && sourceIds.some((id) => seenSourceIds.has(id))) continue;
      seen.add(identity);
      for (const id of sourceIds) seenSourceIds.add(id);
      out.push({ finding, bucket });
    }
  }
  const catalog: Finding[] = [];
  for (const bucket of Object.keys(findings)) {
    catalog.push(...(findings[bucket]?.items || []));
  }
  return out.map((row) => ({
    ...row,
    finding: catalog.reduce((acc, extra) => (sameFindingRecord(acc, extra) ? mergeFindingFields(acc, extra) : acc), row.finding),
  }));
}

export type AssetRow = {
  asset: string;
  findings: number;
  scanners: string[];
  statuses: string[];
};

export function assetInventory(
  findings: Record<string, { n: number; items: Finding[] }>,
  labTarget: string,
): AssetRow[] {
  const map = new Map<string, AssetRow>();
  const ensure = (asset: string) => {
    const key = asset || labTarget;
    const row = map.get(key) || { asset: key, findings: 0, scanners: [], statuses: [] };
    map.set(key, row);
    return row;
  };
  ensure(labTarget);
  for (const { finding, bucket } of uniqueFindings(findings)) {
    const row = ensure(assetOf(finding) === "—" ? labTarget : assetOf(finding));
    row.findings += 1;
    const scanner = scannerOf(finding);
    if (scanner !== "—" && !row.scanners.includes(scanner)) row.scanners.push(scanner);
    const status = String(finding.verification_status || bucket);
    if (!row.statuses.includes(status)) row.statuses.push(status);
  }
  return [...map.values()].sort((a, b) => b.findings - a.findings || a.asset.localeCompare(b.asset));
}

export function severityOf(f: Finding): string {
  const raw = f.severity || f.original_severity || f.risk;
  return raw != null && String(raw).trim() ? String(raw) : "Not recorded";
}

export function findingMarkdown(f: Finding, bucket = ""): string {
  const id = findingIdOf(f);
  return [
    `# ${titleOf(f, id)}`,
    "",
    `- Finding ID: ${id}`,
    `- Severity: ${severityOf(f)}`,
    `- Asset: ${assetOf(f)}`,
    `- Scanner: ${scannerOf(f)}`,
    `- Status: ${f.verification_status || bucket || "NOT RECORDED"}`,
    `- Category: ${f.normalized_category || f.category || f.template_id || "NOT RECORDED"}`,
    `- Human review: ${f.human_review_status || "NOT REVIEWED"}`,
    `- Observation: ${f.observation_id || f.original_observation_ref || "NOT RECORDED"}`,
    `- Artifact: ${f.artifact_sha256 || f.original_artifact_ref || "NOT RECORDED"}`,
    `- Execution: ${f.scanner_execution_id || "NOT RECORDED"}`,
    "",
    f.note || "Scanner-reported observation, not confirmed truth.",
    "",
    "CONFIRMED status requires human verification.",
  ].join("\n");
}

export function findingsCsv(rows: Array<{ finding: Finding; bucket: string }>): string {
  const header = ["finding_id", "title", "severity", "asset", "scanner", "status", "observation_id"];
  const lines = [header.join(",")];
  for (const { finding, bucket } of rows) {
    const vals = [
      findingIdOf(finding),
      titleOf(finding, findingIdOf(finding)),
      severityOf(finding),
      assetOf(finding),
      scannerOf(finding),
      finding.verification_status || bucket,
      finding.observation_id || "",
    ].map((v) => `"${String(v).replace(/"/g, '""')}"`);
    lines.push(vals.join(","));
  }
  return lines.join("\n");
}

export function downloadText(filename: string, text: string, mime: string) {
  const blob = new Blob([text], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

export type CoverageLedgerRow = {
  asset: string;
  tools: string[];
  findings: number;
};

export function coverageLedger(
  findings: Record<string, { n: number; items: Finding[] }>,
  labTarget: string,
): CoverageLedgerRow[] {
  const map = new Map<string, CoverageLedgerRow>();
  for (const { finding } of uniqueFindings(findings)) {
    const asset = assetOf(finding) === "—" ? labTarget : assetOf(finding);
    const row = map.get(asset) || { asset, tools: [], findings: 0 };
    row.findings += 1;
    const scanner = scannerOf(finding);
    if (scanner !== "—" && !row.tools.includes(scanner)) row.tools.push(scanner);
    map.set(asset, row);
  }
  return [...map.values()].sort((a, b) => b.findings - a.findings || a.asset.localeCompare(b.asset));
}

export type CoverageRow = {
  toolId: string;
  name: string;
  status: string;
  available: boolean;
  findings: number;
  executions: number;
};

export function coverageRows(
  tools: Array<Record<string, unknown>>,
  findings: Record<string, { n: number; items: Finding[] }>,
  executions: ToolExecution[],
): CoverageRow[] {
  const unique = uniqueFindings(findings);
  return tools.map((tool) => {
    const toolId = String(tool.tool_id || "");
    return {
      toolId,
      name: String(tool.name || toolId),
      status: String(tool.status || "UNKNOWN"),
      available: Boolean(tool.available),
      findings: unique.filter(({ finding }) => scannerOf(finding) === toolId).length,
      executions: executions.filter((ex) => ex.tool_id === toolId).length,
    };
  });
}

export type Notice = {
  id: string;
  tone: "ok" | "warn" | "bad";
  title: string;
  detail: string;
};

export function buildNotices(opts: {
  connected: boolean;
  backendError: string | null;
  liveAuthorized: boolean;
  liveGateOpen: boolean;
  tools: Array<Record<string, unknown>>;
  findings: Record<string, { n: number; items: Finding[] }>;
}): Notice[] {
  const notices: Notice[] = [];
  if (!opts.connected) {
    notices.push({
      id: "backend-offline",
      tone: "bad",
      title: "Backend offline",
      detail: opts.backendError || "Command Center cannot reach the research API.",
    });
  }
  if (!opts.liveAuthorized) {
    notices.push({
      id: "lab-auth",
      tone: "warn",
      title: "Lab authorization required",
      detail: "Live assessment stays blocked until an operator records approval for the local lab target.",
    });
  }
  if (!opts.liveGateOpen) {
    notices.push({
      id: "scan-gate",
      tone: "warn",
      title: "Live scanner gate closed",
      detail: "Scanner start remains disabled by Command Center policy.",
    });
  }
  for (const tool of opts.tools) {
    const status = String(tool.status || "");
    if (status === "NOT_INSTALLED" || status === "FAILED") {
      notices.push({
        id: `tool-${tool.tool_id}`,
        tone: status === "FAILED" ? "bad" : "warn",
        title: `${tool.name || tool.tool_id}: ${status}`,
        detail: String(tool.detail || "Tool is not ready for the authorized lab."),
      });
    }
  }
  const recheck = uniqueFindings(opts.findings).filter(
    ({ bucket, finding }) =>
      bucket === "HUMAN_REVIEW_REQUIRED" || String(finding.human_review_status || "").includes("REVIEW"),
  ).length;
  if (recheck > 0) {
    notices.push({
      id: "human-review",
      tone: "warn",
      title: `${recheck} finding(s) need human review`,
      detail: "Scanner-reported items stay unconfirmed until a human verification workflow.",
    });
  }
  if (!notices.length) {
    notices.push({
      id: "ok",
      tone: "ok",
      title: "No blocking alerts",
      detail: "Lab console is connected. Review findings before treating them as confirmed.",
    });
  }
  return notices;
}
