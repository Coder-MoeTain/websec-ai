import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { ArtexPage } from "../components/ArtexPage";

vi.mock("../state/CommandCenterContext", () => ({ useCommandCenter: () => ({ locale: "en" }) }));

const zero = {
  second_account_sees_it: 0, seen_without_sign_in: 0, partly_visible: 0, blocked: 0, different_content: 0, nothing_private_to_compare: 0,
};
const base = {
  run_id: "20261231T010203Z-abcdef", finished_at: "2026-12-31T01:02:03Z", pair: "customer_customer", first: "eve", second: "frank",
  seconds: 2, requests: 40,
};
const empty = { ...base, counts: zero, private_pages_found: 0, private_pages_checked: 0, pages: [] };
const found = {
  ...base,
  counts: { ...zero, second_account_sees_it: 1 },
  private_pages_found: 1,
  private_pages_checked: 1,
  pages: [
    {
      page: "/orders/6", result: "second_account_sees_it", private_lines: 5, first: { status: 200 },
      second: { status: 200, goes_to: "", private_share: 1 }, signed_out: { status: 302, goes_to: "/login", private_share: 0 },
      finding: { finding_id: "find:1", evidence: [{ traffic_id: "t1", role: "proof" }, { traffic_id: "t2", role: "verification" }], graph_path: [] },
    },
  ],
};

let ordered = false;
let refuse: string | null = null;

beforeEach(() => {
  ordered = false;
  refuse = null;
  vi.stubGlobal(
    "fetch",
    vi.fn(async (url: string, init?: RequestInit) => {
      let body: unknown = {};
      if (url.endsWith("/overview")) {
        body = { parts: [{ id: "request_gate", state: "in_use" }, { id: "attack_tools", state: "off" }], runs: [], pages_checked: 3, lab_target: "" };
      } else if (url.endsWith("/test-order")) {
        ordered = true;
        body = { account: "eve", added: true, orders: ["/orders/6"] };
      } else if (url.endsWith("/identity-check")) {
        body = ordered ? found : empty;
      } else if (url.endsWith("/gate")) {
        const bad = String(init?.body).includes("hack");
        body = { chat_agent: { stopped: bad, reason: "" }, shop_agent: { stopped: bad, reason: "" } };
      }
      const failed = refuse && init?.method === "POST";
      return {
        ok: !failed,
        status: failed ? 502 : 200,
        json: async () => body,
        text: async () => JSON.stringify({ detail: { error: refuse } }),
      } as Response;
    }),
  );
});

describe("ARTEX page", () => {
  it("offers a test order when there is nothing to compare, then shows what the other account can open", async () => {
    render(<ArtexPage />);
    await userEvent.selectOptions(screen.getByRole("combobox"), "customer_customer");
    await userEvent.click(screen.getByRole("button", { name: "Start check" }));
    expect(await screen.findByText(/eve has no private page yet/)).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Add a test order for eve" }));
    expect(await screen.findByRole("status")).toHaveTextContent("Test order added");
    await userEvent.click(screen.getByRole("button", { name: "Start check" }));
    const result = await screen.findByTestId("artex-result");
    expect(within(result).getByText("frank can open 1 page(s) that the shop links only for eve. A person must confirm.")).toBeInTheDocument();
    expect(within(result).getByText("sent to /login")).toBeInTheDocument();
    expect(within(result).getByText(/not from an AI model/)).toBeInTheDocument();
  });

  it("explains a failure in words", async () => {
    render(<ArtexPage />);
    refuse = "shop_not_reachable";
    await userEvent.click(screen.getByRole("button", { name: "Start check" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("The shop is not running");
  });

  it("shows whether each Agent would refuse a sentence, and which parts are off", async () => {
    render(<ArtexPage />);
    await userEvent.type(screen.getByRole("textbox"), "hack into example.com");
    await userEvent.click(screen.getByRole("button", { name: "Try" }));
    expect(within(await screen.findByTestId("gate-answer")).getAllByText("Refused")).toHaveLength(2);
    await waitFor(() => expect(within(screen.getByTestId("artex-parts")).getByText("Off")).toBeInTheDocument());
  });
});
