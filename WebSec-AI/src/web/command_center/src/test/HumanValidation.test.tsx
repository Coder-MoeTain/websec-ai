import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";
import App from "../App";
import {
  MOCK_FIXTURE_ACTIVITY_LOG,
  MOCK_FIXTURE_EVENTS,
  MOCK_FIXTURE_FINDINGS,
  MOCK_FIXTURE_PHASE8_REPORTS,
  MOCK_FIXTURE_RECOMMENDATIONS,
  MOCK_FIXTURE_STATUS,
} from "./fixtures";

const dashboard = {
  identity: { user_id: "abc123", role: "analyst", manager: false },
  totals: {
    total_validation_projects: 3,
    total_cases: 236,
    assigned_cases: 20,
    pending_reviews: 40,
    completed_reviews: 0,
    reviewer_a_completion: 0,
    reviewer_b_completion: 0,
    disagreement_count: 0,
    adjudication_pending: 0,
    validation_progress: 0,
  },
  projects: [
    {
      id: "proj-vs",
      name: "VulnShop Ground Truth",
      status: "imported",
      statistics: { paired_complete: 0, total_cases: 20, validation_progress: 0 },
    },
  ],
  my_assignments: [{ id: "as1", case_id: "case-1", project_name: "VulnShop Ground Truth", blinded_id: "VS01", slot: "A" }],
};

const casePayload = {
  id: "case-1",
  blinded_id: "VS01",
  description: "routes/products.js::GET /products",
  instructions: "Judge whether the candidate weakness class is supported by the shown source.",
  content_hash: "abc",
  evidence: [{ id: "e1", label: "Source", body: "SELECT p.* FROM products p WHERE p.name LIKE '%${q}%'" }],
  context: { candidate_classes: ["SQL_INJECTION"] },
  my_assignment: { slot: "A", status: "assigned" },
  my_draft: null,
  my_review: null,
};

function mockFetch(url: string, init?: RequestInit) {
  if (url.includes("/human-validation/dashboard")) return dashboard;
  if (url.includes("/human-validation/cases/case-1")) return casePayload;
  if (url.includes("/human-validation/reviews") && init?.method === "POST") {
    const body = JSON.parse(String(init.body || "{}"));
    if (body.submit && !String(body.rationale || "").trim()) {
      return { __error: "rationale is required." };
    }
    return { id: "rev1", locked: Boolean(body.submit), decision: body.decision };
  }
  if (url.includes("/chat-bridge/status")) {
    return { ok: true, bind: "127.0.0.1", status: "loaded", loaded: true, gpu: 1, device: "cuda:1", model: { loaded: true } };
  }
  if (url.includes("/agent/foundation/registry")) return { ok: true, tools: [], safety: { arbitrary_shell: false }, summary: { n_tools: 0 } };
  if (url.includes("/agent/status")) return { passive_only: true, active_scan: false, tools: [] };
  if (url.includes("/authorization")) return { live_session_authorized: false, approval_ref: "MOCK_FIXTURE", approved_urls: [] };
  if (url.includes("/model")) return MOCK_FIXTURE_STATUS.model;
  if (url.includes("/status")) return MOCK_FIXTURE_STATUS;
  if (url.includes("/activity-log")) return MOCK_FIXTURE_ACTIVITY_LOG;
  if (url.includes("/recommendations")) return MOCK_FIXTURE_RECOMMENDATIONS;
  if (url.includes("/timeline")) return MOCK_FIXTURE_EVENTS;
  if (url.includes("/executions") && !url.includes("stdout") && !url.includes("stderr")) return { executions: [] };
  if (url.includes("/reports/phase8")) return MOCK_FIXTURE_PHASE8_REPORTS;
  if (url.includes("/findings")) return MOCK_FIXTURE_FINDINGS;
  if (url.includes("/evidence-graph")) return { nodes: [], edges: [], note: "MOCK_FIXTURE" };
  if (url.includes("/assessment")) return MOCK_FIXTURE_STATUS.assessment;
  return {};
}

describe("Human Validation Center UI", () => {
  beforeEach(() => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = String(input);
        const body = mockFetch(url, init);
        const failed = Boolean((body as { __error?: string }).__error);
        return {
          ok: !failed,
          status: failed ? 400 : 200,
          json: async () => body,
          text: async () => JSON.stringify(failed ? { detail: { message: (body as { __error: string }).__error } } : body),
        } as Response;
      }),
    );
    window.matchMedia = vi.fn().mockImplementation((query: string) => ({
      matches: String(query).includes("prefers-reduced-motion"),
      media: query,
      addEventListener: vi.fn(),
      removeEventListener: vi.fn(),
    })) as unknown as typeof window.matchMedia;
  });

  it("shows the dashboard from API totals and opens a blinded workspace", async () => {
    const user = userEvent.setup();
    render(<App />);
    await user.click(await screen.findByRole("button", { name: /Human Validation/i }));
    expect(await screen.findByText("VulnShop Ground Truth")).toBeInTheDocument();
    expect(screen.getByText("236")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /VS01/i }));
    expect(await screen.findByText(/candidate weakness class/i)).toBeInTheDocument();
    expect(screen.queryByText(/strategy_e/i)).not.toBeInTheDocument();
    expect(screen.queryByText(/PLACE_KEY/i)).not.toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /Submit review/i }));
    expect(await screen.findByRole("alert")).toHaveTextContent(/rationale are required/i);
  });

  it("requires confirmation before locking a complete review", async () => {
    const user = userEvent.setup();
    render(<App />);
    await user.click(await screen.findByRole("button", { name: /Human Validation/i }));
    await user.click(await screen.findByRole("button", { name: /VS01/i }));
    await user.click(screen.getByLabelText("SUPPORTED"));
    await user.click(screen.getByLabelText("HIGH"));
    await user.type(screen.getByLabelText(/Rationale/i), "The query concatenates user input.");
    await user.click(screen.getByRole("button", { name: /Submit review/i }));
    expect(await screen.findByRole("dialog")).toHaveTextContent(/cannot be edited/i);
    await user.click(screen.getByRole("button", { name: /Confirm submission/i }));
    await waitFor(() => {
      expect(screen.getByText(/Review submitted and locked/i)).toBeInTheDocument();
    });
  });
});
