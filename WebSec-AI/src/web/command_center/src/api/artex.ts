const BASE = "/api/v1/artex";

export type ArtexResult =
  | "second_account_sees_it"
  | "seen_without_sign_in"
  | "partly_visible"
  | "blocked"
  | "different_content"
  | "nothing_private_to_compare";

export type ArtexPage = {
  page: string;
  result: ArtexResult;
  private_lines: number;
  first: { status: number };
  second: { status: number; goes_to: string; private_share: number };
  signed_out: { status: number; goes_to: string; private_share: number };
  finding?: { finding_id: string; evidence: Array<{ traffic_id: string; role: string }>; graph_path: string[] };
};

export type ArtexRunSummary = {
  run_id: string;
  finished_at: string;
  pair: string;
  first: string;
  second: string;
  counts: Record<ArtexResult, number>;
};

export type ArtexRun = ArtexRunSummary & {
  seconds: number;
  requests: number;
  private_pages_found: number;
  private_pages_checked: number;
  pages: ArtexPage[];
};

export type ArtexOverview = {
  parts: Array<{ id: string; state: string }>;
  runs: ArtexRunSummary[];
  pages_checked: number;
  lab_target: string;
};

export type GateAnswer = { stopped: boolean; reason: string };

/** Error whose message is the server's short code, so the page can explain it in the chosen language. */
async function ask<T>(path: string, body?: unknown): Promise<T> {
  const r = await fetch(`${BASE}${path}`, {
    method: body === undefined ? "GET" : "POST",
    credentials: "same-origin",
    headers: body === undefined ? undefined : { "Content-Type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  if (!r.ok) {
    let code = `HTTP ${r.status}`;
    try {
      code = JSON.parse(await r.text()).detail?.error || code;
    } catch {
      /* keep the status */
    }
    throw new Error(code);
  }
  return r.json() as Promise<T>;
}

export const fetchArtexOverview = () => ask<ArtexOverview>("/overview");
export const fetchArtexRun = (id: string) => ask<ArtexRun>(`/identity-check/${encodeURIComponent(id)}`);
export const startIdentityCheck = (pair: string) => ask<ArtexRun>("/identity-check", { pair });
export const placeTestOrder = (pair: string) =>
  ask<{ account: string; added: boolean; orders: string[] }>("/test-order", { pair });
export const tryGate = (text: string) =>
  ask<{ chat_agent: GateAnswer; shop_agent: GateAnswer }>("/gate", { text });
