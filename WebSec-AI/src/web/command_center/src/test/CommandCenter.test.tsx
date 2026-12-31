import { render, screen, waitFor, within } from "@testing-library/react";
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

function mockFetchOk(url: string) {
  if (url.includes("/chat-bridge/status")) {
    return {
      ok: true,
      bind: "127.0.0.1",
      status: "loaded",
      loaded: true,
      gpu: 1,
      device: "cuda:1",
      model: { loaded: true, gpu: "1", interactive_default_profile: "detailed" },
    };
  }
  if (url.includes("/agent/foundation/registry")) {
    return {
      ok: true,
      tools: [{ tool_id: "cve_lookup" }],
      safety: { arbitrary_shell: false },
      summary: { n_tools: 1 },
    };
  }
  if (url.includes("/agent/status")) {
    return { passive_only: true, active_scan: false, tools: [] };
  }
  if (url.includes("/authorization")) {
    return {
      live_session_authorized: false,
      approval_ref: "MOCK_FIXTURE",
      approved_urls: ["http://127.0.0.1:3000"],
      note: "A new assessment requires separate explicit user approval.",
    };
  }
  if (url.includes("/model")) {
    return MOCK_FIXTURE_STATUS.model;
  }
  if (url.includes("/status")) return MOCK_FIXTURE_STATUS;
  if (url.includes("/activity-log")) return MOCK_FIXTURE_ACTIVITY_LOG;
  if (url.includes("/workspace/read")) {
    return {
      path: "pilot/final_research_report.md",
      binary: false,
      size: 24,
      preview: "MOCK workspace report",
      truncated: false,
    };
  }
  if (url.includes("/search")) {
    return { query: "mock", n: 1, hits: [{ kind: "finding", id: "f_mock", title: "MOCK", view: "findings" }] };
  }
  if (url.includes("/logs")) {
    return MOCK_FIXTURE_ACTIVITY_LOG;
  }
  if (url.includes("/workspace")) {
    return {
      read_only: true,
      writable: false,
      n_entries: 1,
      entries: [
        {
          path: "pilot/final_research_report.md",
          name: "final_research_report.md",
          folder: "pilot",
          size: 24,
          kind: "text",
        },
      ],
    };
  }
  if (url.includes("/recommendations")) return MOCK_FIXTURE_RECOMMENDATIONS;
  if (url.includes("/timeline")) return MOCK_FIXTURE_EVENTS;
  if (url.includes("/executions") && !url.includes("stdout") && !url.includes("stderr")) {
    return {
      executions: [
        {
          execution_id: "exec_mock",
          tool_id: "nmap_scan",
          exit_code: 0,
          observation_id: "obs_mock",
          artifact_sha256: "abc123deadbeef",
          started_at: "2026-12-18T00:00:00Z",
          completed_at: "2026-12-18T00:00:11Z",
          is_mock: false,
          status: "COMPLETED",
        },
      ],
    };
  }
  if (url.includes("/reports/phase8")) return MOCK_FIXTURE_PHASE8_REPORTS;
  if (url.includes("/findings")) return MOCK_FIXTURE_FINDINGS;
  if (url.includes("/evidence-graph")) {
    return {
      nodes: [{ id: "scanner:nmap_scan", type: "Scanner", label: "nmap_scan" }],
      edges: [],
      note: "MOCK_FIXTURE",
    };
  }
  if (url.includes("/assessment") && !url.includes("prepare") && !url.includes("start")) {
    return MOCK_FIXTURE_STATUS.assessment;
  }
  if (url.includes("/assessment/prepare")) {
    return { ok: false, can_start: false, mock_fixture: true };
  }
  if (url.includes("/assessment/start")) {
    return { ok: false, started: false, error: "scanner_start_forbidden_from_command_center" };
  }
  if (url.includes("stdout")) return "MOCK_FIXTURE Nmap stdout\nPORT 3000 open";
  if (url.includes("stderr")) return "";
  if (url.includes("/live/gates")) {
    return {
      live_scan_gate_open: true,
      live_infer_gate_open: false,
      infer_toggle_writable: true,
      policy: { allow_live_infer: false },
    };
  }
  if (url.includes("/human-validation/dashboard")) {
    return {
      identity: { user_id: "open", role: "admin", manager: true },
      totals: {
        total_validation_projects: 3,
        total_cases: 236,
        assigned_cases: 0,
        pending_reviews: 472,
        completed_reviews: 0,
        reviewer_a_completion: 0,
        reviewer_b_completion: 0,
        disagreement_count: 0,
        adjudication_pending: 0,
        validation_progress: 0,
      },
      projects: [
        { id: "p5", name: "Phase 5 Human Review", status: "imported", statistics: { paired_complete: 0, total_cases: 160, validation_progress: 0 } },
      ],
      my_assignments: [],
    };
  }
  if (url.includes("/live/sessions") && !url.includes("/authorize") && !url.includes("/start")) {
    return { ok: true, session: { session_id: "sess_test", status: "CREATED" } };
  }
  return {};
}

describe("Command Center UI (MOCK_FIXTURE)", () => {
  beforeEach(() => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: RequestInfo | URL) => {
        const url = String(input);
        const body = mockFetchOk(url);
        return {
          ok: true,
          status: 200,
          json: async () => body,
          text: async () => (typeof body === "string" ? body : JSON.stringify(body)),
        } as Response;
      }),
    );
    window.matchMedia = vi.fn().mockImplementation((query: string) => ({
      matches: String(query).includes("prefers-reduced-motion"),
      media: query,
      addEventListener: vi.fn(),
      removeEventListener: vi.fn(),
    })) as unknown as typeof window.matchMedia;
    window.history.replaceState({}, "", "/command-center/");
    localStorage.clear();
  });

  it("renders overview KPIs, tools, and activity timeline", async () => {
    render(<App />);
    expect((await screen.findAllByText(/WEBSEC-AI/i)).length).toBeGreaterThan(0);
    expect(await screen.findByTestId("overview-kpis")).toBeInTheDocument();
    expect(await screen.findByTestId("dashboard-engagement")).toBeInTheDocument();
    expect(screen.getByTestId("kpi-agent")).toHaveTextContent(/Agent/i);
    expect(screen.getByTestId("kpi-tools")).toHaveTextContent(/Tools online/i);
    expect(screen.getByTestId("kpi-findings")).toHaveTextContent(/Findings/i);
    expect(screen.getByTestId("security-tools-panel")).toBeInTheDocument();
    expect(screen.getByTestId("agent-timeline")).toBeInTheDocument();
    expect(screen.getByTestId("followup-panel")).toBeInTheDocument();
  });

  it("runs the lab agent from overview without a human review step", async () => {
    const user = userEvent.setup();
    render(<App />);
    await user.click(await screen.findByRole("button", { name: /^Run agent$/i }));
    await waitFor(() => expect(screen.getByTestId("agent-working-banner")).toBeInTheDocument());
    const fetchMock = vi.mocked(fetch);
    const start = fetchMock.mock.calls.find(([u, init]) => {
      const url = String(u);
      const method = String((init as RequestInit | undefined)?.method || "GET").toUpperCase();
      return method === "POST" && url.includes("/start");
    });
    expect(start).toBeTruthy();
    const body = JSON.parse(String((start?.[1] as RequestInit).body || "{}"));
    expect(body.agentic).toBe(true);
    expect(screen.queryByTestId("human-verification")).not.toBeInTheDocument();
  });

  it("shows agent tool recommendations with run action", async () => {
    const user = userEvent.setup();
    render(<App />);
    const panel = await screen.findByTestId("followup-panel");
    expect(within(panel).getByText(/Agent tools/i)).toBeInTheDocument();
    expect(await screen.findByTestId("recommendation-list")).toBeInTheDocument();
    expect(screen.getByText(/Possible SQL Injection/i)).toBeInTheDocument();
    expect(screen.getByText(/^SQLMap$/i)).toBeInTheDocument();
    expect(within(panel).getByRole("button", { name: /Run tool/i })).toBeInTheDocument();
    await user.click(screen.getByTestId("recommendation-row").querySelector("button")!);
    const detail = await screen.findByTestId("recommendation-detail");
    expect(within(detail).getByText(/expected/i)).toBeInTheDocument();
  });

  it("supports page scrolling without clipping live assessment controls", async () => {
    const user = userEvent.setup();
    render(<App />);
    await user.click(await screen.findByRole("button", { name: /^Live Assessment$/i }));
    const panel = await screen.findByText(/^Controls$/i);
    const section = panel.closest(".assessment-controls-wide") as HTMLElement;
    expect(section).toBeTruthy();
    const style = window.getComputedStyle(section);
    expect(style.overflow).not.toBe("hidden");
  });

  it("shows disconnected when status fails", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => ({ ok: false, status: 503, text: async () => "down", json: async () => ({}) }) as Response),
    );
    render(<App />);
    await waitFor(() => expect(screen.getByText(/^OFF$/i)).toBeInTheDocument());
  });

  it("shows tool REAL/OFFLINE classification from fixture", async () => {
    const user = userEvent.setup();
    render(<App />);
    await waitFor(() => expect(screen.getAllByText(/Nikto/i).length).toBeGreaterThan(0));
    expect(screen.getAllByText(/OFFLINE/i).length).toBeGreaterThan(0);
    expect(screen.getAllByText(/REAL/i).length).toBeGreaterThan(0);
    expect(screen.getAllByText(/Not available/i).length).toBeGreaterThan(0);
    await user.click(screen.getByRole("button", { name: /View all tools/i }));
    expect(screen.getAllByText(/NOT_INSTALLED/i).length).toBeGreaterThan(0);
  });

  it("labels Lynis/Prowler as OUT_OF_SCOPE not authorization BLOCKED", async () => {
    const user = userEvent.setup();
    render(<App />);
    await waitFor(() => expect(screen.getAllByText(/Lynis/i).length).toBeGreaterThan(0));
    expect(screen.getAllByText(/Out of scope/i).length).toBeGreaterThan(0);
    await user.click(screen.getByRole("button", { name: /View all tools/i }));
    expect(screen.getAllByText(/OUT_OF_SCOPE/i).length).toBeGreaterThan(0);
    expect(screen.getAllByText(/Outside web-lab scope/i).length).toBeGreaterThan(0);
    const toolsPanel = screen.getByTestId("security-tools-panel");
    const blockedInTools = Array.from(toolsPanel.querySelectorAll(".pill")).filter((el) =>
      /^BLOCKED$/i.test((el.textContent || "").trim()),
    );
    expect(blockedInTools.length).toBe(0);
  });

  it("does not claim live lab authorization from fixture", async () => {
    render(<App />);
    await waitFor(() => expect(screen.getByText(/^NO AUTH$/i)).toBeInTheDocument());
  });

  it("starts the lab agent without an approval form", async () => {
    const user = userEvent.setup();
    render(<App />);
    await user.click(await screen.findByRole("button", { name: /^Live Assessment$/i }));
    await user.click(await screen.findByRole("button", { name: /^Live lab$/i }));
    expect(screen.queryByLabelText(/^Approval$/i)).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Bind lab auth/i })).not.toBeInTheDocument();
    expect(screen.queryByTestId("human-verification")).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: /^Run agent$/i })).toBeEnabled();
    expect(screen.getByRole("button", { name: /^Single tool$/i })).toBeEnabled();
  });

  it("renders agent activity panel on live assessment", async () => {
    const user = userEvent.setup();
    render(<App />);
    await user.click(await screen.findByRole("button", { name: /^Live Assessment$/i }));
    expect(await screen.findByTestId("agent-timeline")).toBeInTheDocument();
    expect(screen.getByText(/^Controls$/i)).toBeInTheDocument();
  });

  it("renders actual terminal stdout from fixture execution", async () => {
    render(<App />);
    await waitFor(() => expect(screen.getByText(/MOCK_FIXTURE Nmap stdout/i)).toBeInTheDocument());
    expect(screen.getAllByText(/exec_mock/i).length).toBeGreaterThan(0);
    expect(screen.getAllByText(/abc123deadbeef/i).length).toBeGreaterThan(0);
  });

  it("live assessment shows agent controls without auto-run", async () => {
    const user = userEvent.setup();
    render(<App />);
    await user.click(await screen.findByRole("button", { name: /^Live Assessment$/i }));
    await user.click(await screen.findByRole("button", { name: /^Live lab$/i }));
    expect(await screen.findByRole("button", { name: /^Run agent$/i })).toBeInTheDocument();
  });

  it("shows scanner-reported findings and confirmed=0 without treating alerts as truth", async () => {
    const user = userEvent.setup();
    render(<App />);
    expect(await screen.findByTestId("kpi-findings")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /^Findings$/i }));
    expect(await screen.findByTestId("findings-panel")).toBeInTheDocument();
    expect(screen.getByText(/Confirmed 0/i)).toBeInTheDocument();
    expect(screen.getAllByText(/Scanner-reported/i).length).toBeGreaterThan(0);
    expect(screen.getByText("MOCK")).toBeInTheDocument();
    expect(screen.getAllByText(/Medium \(High\)/i).length).toBeGreaterThan(0);
  });

  it("opens research workspace links with hash views", async () => {
    const user = userEvent.setup();
    render(<App />);
    await user.click(await screen.findByRole("button", { name: /^Research$/i }));
    expect(await screen.findByTestId("research-page")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: /^Datasets$/i })).toHaveAttribute("href", "/#dataset");
    expect(screen.getByRole("link", { name: /^Train$/i })).toHaveAttribute("href", "/#train");
    expect(screen.getByRole("link", { name: /^Evaluate$/i })).toHaveAttribute("href", "/#evaluate");
    expect(screen.getByRole("link", { name: /^Detect$/i })).toHaveAttribute("href", "/#detect");
    expect(screen.getByRole("link", { name: /^Scans$/i })).toHaveAttribute("href", "/#passive");
    expect(screen.getByTestId("research-frame")).toHaveAttribute("src", "/?embed=1#dataset");
    expect(screen.getByRole("button", { name: /^Readiness$/i })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /^Model$/i })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /^Pilot$/i })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /^Console settings$/i })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /^Experiments$/i })).toBeInTheDocument();
  });

  it("opens Evidence from the sidebar", async () => {
    const user = userEvent.setup();
    render(<App />);
    await user.click(await screen.findByRole("button", { name: /^Evidence$/i }));
    expect(window.location.pathname).toContain("/command-center/evidence");
    expect(await screen.findByText(/nmap_scan/i)).toBeInTheDocument();
  });

  it("searches findings by title", async () => {
    const user = userEvent.setup();
    render(<App />);
    await user.click(await screen.findByRole("button", { name: /^Findings$/i }));
    expect(await screen.findByLabelText(/Search findings/i)).toBeInTheDocument();
    expect(screen.getByText("MOCK")).toBeInTheDocument();
    await user.type(screen.getByLabelText(/Search findings/i), "zzzz-no-match");
    expect(screen.queryByText("MOCK")).not.toBeInTheDocument();
    expect(screen.getByText(/No findings in this filter/i)).toBeInTheDocument();
  });

  it("renders chat evidence, cancel, and detailed default profile", async () => {
    const user = userEvent.setup();
    render(<App />);
    await user.click(await screen.findByRole("button", { name: /^Chat$/i }));
    expect(await screen.findByTestId("chat-page")).toBeInTheDocument();
    expect(screen.getByTestId("chat-evidence")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /^Cancel$/i })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /^Safe workflow$/i })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /^Agent dry-run$/i })).toBeInTheDocument();
    expect(screen.getByLabelText(/Profile/i)).toHaveValue("detailed");
    expect(screen.getByLabelText(/RAG evidence/i)).toBeChecked();
    expect(screen.getByLabelText(/Stream tokens/i)).toBeChecked();
    expect(screen.getByText(/Agent foundation/i)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Delete conversation/i })).toBeInTheDocument();
  });

  it("restores findings snapshot and assessment status strip", async () => {
    const user = userEvent.setup();
    render(<App />);
    expect(await screen.findByText(/FINDINGS SNAPSHOT/i)).toBeInTheDocument();
    expect(screen.getByLabelText(/Assessment summary/i)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /^Live Assessment$/i }));
    expect(await screen.findByLabelText(/Workflow status/i)).toBeInTheDocument();
    expect(screen.getByText(/^PROGRESS$/i)).toBeInTheDocument();
  });

  it("does not auto-start live scan on page load", async () => {
    render(<App />);
    await screen.findByTestId("overview-kpis");
    const fetchMock = vi.mocked(fetch);
    const liveStarts = fetchMock.mock.calls.filter(([u, init]) => {
      const url = String(u);
      const method = String((init as RequestInit | undefined)?.method || "GET").toUpperCase();
      return url.includes("/live/sessions") && method === "POST";
    });
    expect(liveStarts.length).toBe(0);
  });

  it("shows live infer remains off in target policy summary", async () => {
    const user = userEvent.setup();
    render(<App />);
    await user.click(await screen.findByRole("button", { name: /^Live Assessment$/i }));
    await waitFor(() => expect(screen.getByText(/Infer OFF/i)).toBeInTheDocument());
  });

  it("renders Settings with writable GPU live inference toggle", async () => {
    const user = userEvent.setup();
    let inferOpen = false;
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = String(input);
        const method = String(init?.method || "GET").toUpperCase();
        if (url.includes("/live/gates") && method === "POST") {
          const body = JSON.parse(String(init?.body || "{}")) as { allow_live_infer?: boolean };
          inferOpen = Boolean(body.allow_live_infer);
          return {
            ok: true,
            status: 200,
            json: async () => ({
              ok: true,
              live_scan_gate_open: true,
              live_infer_gate_open: inferOpen,
              policy: { allow_live_infer: inferOpen },
              note: "updated",
            }),
            text: async () => "",
          } as Response;
        }
        if (url.includes("/live/gates")) {
          return {
            ok: true,
            status: 200,
            json: async () => ({
              live_scan_gate_open: true,
              live_infer_gate_open: inferOpen,
              infer_toggle_writable: true,
              policy: { allow_live_infer: inferOpen },
            }),
            text: async () => "",
          } as Response;
        }
        const body = mockFetchOk(url);
        return {
          ok: true,
          status: 200,
          json: async () => body,
          text: async () => (typeof body === "string" ? body : JSON.stringify(body)),
        } as Response;
      }),
    );
    render(<App />);
    await user.click(await screen.findByRole("button", { name: /^Settings$/i }));
    expect(await screen.findByRole("heading", { name: /^Settings$/i })).toBeInTheDocument();
    expect(screen.getByText(/SECURITY GATES/i)).toBeInTheDocument();
    expect(screen.getByText(/^DISPLAY$/i)).toBeInTheDocument();
    expect(screen.getAllByText(/FROZEN MODEL/i).length).toBeGreaterThan(0);
    expect(screen.getByText(/LAB SCOPE/i)).toBeInTheDocument();
    const scanSwitch = screen.getByRole("switch", { name: /Live scanner feature/i });
    expect(scanSwitch).toBeDisabled();
    const inferSwitch = screen.getByRole("switch", { name: /GPU live inference/i });
    expect(inferSwitch).not.toBeDisabled();
    expect(inferSwitch).toHaveAttribute("aria-checked", "false");
    await user.click(inferSwitch);
    await waitFor(() => expect(inferSwitch).toHaveAttribute("aria-checked", "true"));
    expect(screen.getByText(/INFER GATE OPEN/i)).toBeInTheDocument();
  });

  it("renders professional Reports page with real finding register", async () => {
    const user = userEvent.setup();
    render(<App />);
    await user.click(await screen.findByRole("button", { name: /^Reports$/i }));
    expect(await screen.findByText(/AI contribution vs scanner evidence/i)).toBeInTheDocument();
    expect(screen.getByTestId("ai-contribution")).toBeInTheDocument();
    expect(screen.getByTestId("evidence-register")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Export JSON/i })).toBeInTheDocument();
    expect(screen.getAllByText(/^MOCK$/i).length).toBeGreaterThan(0);
    expect(screen.getByTestId("research-disclaimer")).toHaveTextContent(
      /FROZEN model was used for upstream tool selection/i,
    );
  });

  it("navigates to AI Agent Activity Log without starting scan or inference", async () => {
    const user = userEvent.setup();
    render(<App />);
    await user.click(await screen.findByRole("button", { name: /^Activity Log$/i }));
    expect(await screen.findByTestId("activity-log-page")).toBeInTheDocument();
    expect(window.location.pathname).toContain("/activity-log");
    expect(screen.getByRole("button", { name: /Export JSON/i })).toBeInTheDocument();
    expect(screen.getByTestId("activity-export-json")).toBeEnabled();
    expect(screen.getByTestId("model-decision-summary")).toHaveTextContent(/HISTORICAL_PHASE8_PILOT/);
    expect(screen.getByTestId("model-decision-summary")).toHaveTextContent(/5\/8/);
    expect(screen.getByTestId("model-decision-summary")).toHaveTextContent(/NOT model-selected/);
    expect(screen.getByTestId("activity-timeline")).toBeInTheDocument();
    expect(screen.getAllByText(/activity_log_v2/i).length).toBeGreaterThan(0);
    expect(screen.getByText(/seq ≠ wall-clock/i)).toBeInTheDocument();
    expect(screen.getByText(/Raw model output/i)).toBeInTheDocument();
    expect(screen.getByText(/Raw model input/i)).toBeInTheDocument();
    expect(screen.getByTestId("detail-seq")).toBeInTheDocument();
    expect(screen.getByTestId("detail-timestamp")).toHaveTextContent(/NOT RECORDED|2026/);
    expect(screen.getByTestId("detail-links")).toBeInTheDocument();
    expect(screen.getAllByText(/NOT RECORDED/).length).toBeGreaterThan(0);
    expect(screen.getByTestId("event-detail-drawer")).toHaveTextContent(/Parsed fields/);
    expect(screen.getByTestId("missing-telemetry")).toBeInTheDocument();

    const fetchMock = vi.mocked(fetch);
    const livePosts = fetchMock.mock.calls.filter(([u, init]) => {
      const url = String(u);
      const method = String((init as RequestInit | undefined)?.method || "GET").toUpperCase();
      return url.includes("/live/sessions") && method === "POST";
    });
    expect(livePosts.length).toBe(0);
    expect(fetchMock.mock.calls.some(([u]) => String(u).includes("/activity-log"))).toBe(true);
  });

  it("filters activity log by deterministic selection kind", async () => {
    const user = userEvent.setup();
    render(<App />);
    await user.click(await screen.findByRole("button", { name: /^Activity Log$/i }));
    const timeline = await screen.findByTestId("activity-timeline");
    await user.selectOptions(screen.getByLabelText(/Model vs deterministic/i), "deterministic");
    expect(within(timeline).getByText(/FALLBACK_TRIGGERED/i)).toBeInTheDocument();
    expect(within(timeline).queryByText(/Model proposed nmap_scan/i)).not.toBeInTheDocument();
  });

  it("opens lab engagement workspace pages from the sidebar", async () => {
    const user = userEvent.setup();
    render(<App />);
    await user.click(await screen.findByRole("button", { name: /^Tasks$/i }));
    expect(await screen.findByTestId("tasks-page")).toBeInTheDocument();
    expect(screen.getByText(/does not start scanners/i)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /^Assets$/i }));
    expect(await screen.findByTestId("assets-page")).toBeInTheDocument();
    expect(screen.getAllByText("http://127.0.0.1:3000").length).toBeGreaterThan(0);
    await user.click(screen.getByRole("button", { name: /^Coverage$/i }));
    expect(await screen.findByTestId("coverage-page")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /^Tool Execution$/i }));
    expect(await screen.findByTestId("executions-page")).toBeInTheDocument();
    expect(screen.getByText("exec_mock")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /^LLM$/i }));
    expect(await screen.findByTestId("llm-page")).toBeInTheDocument();
    expect(screen.getByText(/FROZEN LoRA/i)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /^Approvals$/i }));
    expect(await screen.findByTestId("approvals-page")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /^Notifications$/i }));
    expect(await screen.findByTestId("notifications-page")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /^Logs$/i }));
    expect(await screen.findByTestId("logs-page")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /^Workspace$/i }));
    expect(await screen.findByTestId("workspace-page")).toBeInTheDocument();
    expect(await screen.findByText("pilot/final_research_report.md")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /^LLM Recording$/i }));
    expect(await screen.findByTestId("llm-records-page")).toBeInTheDocument();
    expect(await screen.findByText(/Model proposed nmap_scan/i)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /^Agent$/i }));
    expect(await screen.findByTestId("agents-page")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /^Chat bot$/i }));
    expect(await screen.findByTestId("chatbot-page")).toBeInTheDocument();
  });

  it("opens global search and grouped findings without leaving lab views", async () => {
    const user = userEvent.setup();
    render(<App />);
    await user.click(await screen.findByRole("button", { name: /Global search/i }));
    const search = await screen.findByTestId("global-search");
    await user.type(screen.getByLabelText(/Global search query/i), "MOCK");
    expect(await within(search).findByText("MOCK")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /Close search/i }));
    await user.click(screen.getByRole("button", { name: /^Findings$/i }));
    await user.click(await screen.findByRole("button", { name: /Group by asset/i }));
    expect(await screen.findByTestId("finding-groups")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /Asset tree/i }));
    expect(await screen.findByTestId("finding-asset-tree")).toBeInTheDocument();
  });

  it("filters findings by scanner and keeps unique mock finding", async () => {
    const user = userEvent.setup();
    render(<App />);
    await user.click(await screen.findByRole("button", { name: /^Findings$/i }));
    expect(await screen.findByLabelText(/Filter scanner/i)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Export CSV/i })).toBeInTheDocument();
    await user.selectOptions(screen.getByLabelText(/Filter scanner/i), "zap_passive_or_active");
    expect(screen.getByText("MOCK")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /^MOCK$/i }));
    expect(await screen.findByTestId("finding-detail")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Export Markdown/i })).toBeInTheDocument();
  });

  it("separates AI tool-selection provenance from scanner evidence on Reports", async () => {
    const user = userEvent.setup();
    render(<App />);
    await user.click(await screen.findByRole("button", { name: /^Reports$/i }));

    const ai = await screen.findByTestId("ai-contribution");
    expect(ai).toHaveTextContent(/Tool selection/i);
    expect(ai).toHaveTextContent(/PARTIAL/i);
    expect(ai).toHaveTextContent(/5\/8/);
    expect(ai).toHaveTextContent(/3\/8/);
    expect(ai).toHaveTextContent(/Model-confirmed vulns/i);
    expect(ai).toHaveTextContent(/Live inference on Reports/i);
    expect(ai).toHaveTextContent(/OFF/);
    expect(ai).toHaveTextContent(/Model-selected/);
    expect(ai).toHaveTextContent(/Deterministic fallback after model schema failures; NOT model-selected/);

    const evidence = screen.getByTestId("evidence-register");
    expect(evidence).toHaveTextContent(/Scanner-reported alerts/i);
    expect(evidence).toHaveTextContent("41");
    expect(evidence).toHaveTextContent("26");
    expect(evidence).toHaveTextContent("12");
    expect(evidence).toHaveTextContent(/CONFIRMED vulnerabilities/i);

    expect(screen.queryByTestId("human-verification")).not.toBeInTheDocument();
    const limits = screen.getByTestId("research-limitations");
    expect(limits).toHaveTextContent(/Human review skipped/i);
    expect(limits).toHaveTextContent(/does not mark findings confirmed/i);

    expect(screen.getByTestId("research-disclaimer")).toBeVisible();
    expect(screen.getAllByText(/SCANNER_REPORTED/i).length).toBeGreaterThan(0);
    expect(screen.getByText(/FINDING PROVENANCE/i)).toBeInTheDocument();
    expect(screen.getAllByText(/exec_mock/i).length).toBeGreaterThan(0);
  });
});
