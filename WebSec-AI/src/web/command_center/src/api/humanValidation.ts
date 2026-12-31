const BASE = "/api/human-validation";

async function parse(response: Response) {
  const text = await response.text();
  let body: unknown = null;
  try {
    body = text ? JSON.parse(text) : null;
  } catch {
    body = { message: text.slice(0, 200) };
  }
  if (!response.ok) {
    const detail = (body as { detail?: { message?: string } | string })?.detail;
    const message =
      typeof detail === "string"
        ? detail
        : detail?.message || `HTTP ${response.status}`;
    throw new Error(message);
  }
  return body;
}

export async function hvGet<T>(path: string): Promise<T> {
  const response = await fetch(`${BASE}${path}`, { credentials: "same-origin" });
  return parse(response) as Promise<T>;
}

export async function hvPost<T>(path: string, payload?: unknown): Promise<T> {
  const response = await fetch(`${BASE}${path}`, {
    method: "POST",
    credentials: "same-origin",
    headers: { "Content-Type": "application/json" },
    body: payload === undefined ? undefined : JSON.stringify(payload),
  });
  return parse(response) as Promise<T>;
}

export type HvDashboard = {
  identity: { user_id: string; role: string; manager: boolean };
  totals: Record<string, number>;
  projects: Array<Record<string, unknown>>;
  my_assignments: Array<Record<string, unknown>>;
};
