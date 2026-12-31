import { useCallback, useEffect, useState } from "react";
import {
  fetchArtexOverview,
  fetchArtexRun,
  placeTestOrder,
  startIdentityCheck,
  tryGate,
  type ArtexOverview,
  type ArtexPage as CheckedPage,
  type ArtexResult,
  type ArtexRun,
  type GateAnswer,
} from "../api/artex";
import { artexText } from "../i18n/artex";
import { useCommandCenter } from "../state/CommandCenterContext";

const PAIRS = ["admin_customer", "customer_customer"] as const;
const PILL: Record<ArtexResult, string> = {
  second_account_sees_it: "bad",
  seen_without_sign_in: "bad",
  partly_visible: "warn",
  blocked: "ok",
  different_content: "ok",
  nothing_private_to_compare: "muted",
};
// What a person has to look at comes first.
const ORDER = Object.keys(PILL);
const STATE_PILL: Record<string, string> = { in_use: "ok", off: "muted", not_connected: "muted" };

export function ArtexPage() {
  const { locale } = useCommandCenter();
  const say = useCallback(
    (key: string, values?: Record<string, string | number>) => artexText(locale, key, values),
    [locale],
  );
  const [overview, setOverview] = useState<ArtexOverview | null>(null);
  const [pair, setPair] = useState<string>(PAIRS[0]);
  const [run, setRun] = useState<ArtexRun | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [sentence, setSentence] = useState("");
  const [gate, setGate] = useState<{ chat_agent: GateAnswer; shop_agent: GateAnswer } | null>(null);

  const explain = useCallback(
    (e: unknown) => {
      const code = e instanceof Error ? e.message : String(e);
      const text = say(`e_${code}`);
      return text === `e_${code}` ? say("e_other", { c: code }) : text;
    },
    [say],
  );
  const refresh = useCallback(() => fetchArtexOverview().then(setOverview), []);

  useEffect(() => {
    refresh().catch((e) => setError(explain(e)));
    // Load once; a language change must not reload.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  async function act(work: () => Promise<void>) {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      await work();
    } catch (e) {
      setError(explain(e));
    } finally {
      setBusy(false);
    }
  }

  const check = () =>
    act(async () => {
      setRun(null);
      setRun(await startIdentityCheck(pair));
      await refresh();
    });
  const addOrder = () =>
    act(async () => {
      const done = await placeTestOrder("customer_customer");
      setRun(null);
      setNotice(say(done.added ? "order_added" : "order_there"));
    });

  return (
    <div className="page-wrap artex-page" data-testid="artex-page">
      <div className="panel">
        <div className="panel-h">{say("check_title")}</div>
        <div className="panel-b">
          <p>{say("check_intro")}</p>
          <div className="btn-row ax-row">
            <label>
              <span className="ax-label">{say("pair")}</span>
              <select className="field" value={pair} disabled={busy} onChange={(e) => setPair(e.target.value)}>
                {PAIRS.map((id) => (
                  <option key={id} value={id}>
                    {say(`pair_${id}`)}
                  </option>
                ))}
              </select>
            </label>
            <button type="button" className="btn" disabled={busy} onClick={check}>
              {busy ? say("checking") : say("start")}
            </button>
          </div>
          {error ? (
            <p className="ax-error" role="alert">
              {error}
            </p>
          ) : null}
          {notice ? <p role="status">{notice}</p> : null}
          {run ? <RunResult run={run} say={say} onAddOrder={addOrder} busy={busy} /> : null}
          {overview?.runs.length ? (
            <details className="ax-more">
              <summary>{say("earlier")}</summary>
              <ul className="simple-list">
                {overview.runs.map((r) => (
                  <li key={r.run_id} className="ax-run">
                    <span>
                      {new Date(r.finished_at).toLocaleString()} · {r.first} / {r.second}
                    </span>
                    <button
                      type="button"
                      className="btn compact ghost"
                      disabled={busy}
                      onClick={() => act(async () => setRun(await fetchArtexRun(r.run_id)))}
                    >
                      {say("open")}
                    </button>
                  </li>
                ))}
              </ul>
            </details>
          ) : null}
        </div>
      </div>

      <div className="panel">
        <div className="panel-h">{say("gate_title")}</div>
        <div className="panel-b">
          <p>{say("gate_intro")}</p>
          <form
            className="btn-row ax-row"
            onSubmit={(e) => {
              e.preventDefault();
              if (sentence.trim()) void act(async () => setGate(await tryGate(sentence.trim())));
            }}
          >
            <input
              className="field ax-sentence"
              aria-label={say("gate_title")}
              placeholder={say("gate_placeholder")}
              value={sentence}
              maxLength={2000}
              onChange={(e) => {
                setSentence(e.target.value);
                setGate(null);
              }}
            />
            <button type="submit" className="btn" disabled={busy || !sentence.trim()}>
              {say("gate_try")}
            </button>
          </form>
          {gate ? (
            <ul className="simple-list" data-testid="gate-answer">
              {(["chat_agent", "shop_agent"] as const).map((who) => (
                <li key={who} className="ax-run">
                  <span>{say(who === "chat_agent" ? "gate_chat" : "gate_shop")}</span>
                  <span className={`pill ${gate[who].stopped ? "bad" : "ok"}`}>
                    {say(gate[who].stopped ? "stopped" : "let_through")}
                  </span>
                </li>
              ))}
            </ul>
          ) : null}
          <p className="ax-note">{say("gate_limit")}</p>
        </div>
      </div>

      <div className="panel">
        <div className="panel-h">{say("parts_title")}</div>
        <div className="panel-b finding-table-wrap">
          <table className="finding-table" data-testid="artex-parts">
            <thead>
              <tr>
                <th>{say("part")}</th>
                <th>{say("does")}</th>
                <th>{say("state")}</th>
              </tr>
            </thead>
            <tbody>
              {overview?.parts.map((p) => (
                <tr key={p.id}>
                  <td>{say(`p_${p.id}`)}</td>
                  <td>{say(`d_${p.id}`, { n: overview.pages_checked })}</td>
                  <td>
                    <span className={`pill compact-pill ${STATE_PILL[p.state] ?? "warn"}`}>{say(`s_${p.state}`)}</span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}

type Say = (key: string, values?: Record<string, string | number>) => string;

function RunResult({ run, say, onAddOrder, busy }: { run: ArtexRun; say: Say; onAddOrder: () => void; busy: boolean }) {
  const names = { a: run.first, b: run.second };
  const skipped = run.private_pages_found - run.private_pages_checked;
  const lines = [
    run.counts.second_account_sees_it ? say("found", { ...names, n: run.counts.second_account_sees_it }) : "",
    run.counts.seen_without_sign_in ? say("found_open", { ...names, n: run.counts.seen_without_sign_in }) : "",
    run.counts.partly_visible ? say("partly", { ...names, n: run.counts.partly_visible }) : "",
  ].filter(Boolean);
  const answer = (a: CheckedPage["second"]) =>
    a.goes_to
      ? say("sent_to", { p: a.goes_to })
      : a.status === 200
        ? say("opened")
        : say("not_opened", { c: a.status });
  const pages = [...run.pages].sort((x, y) => ORDER.indexOf(x.result) - ORDER.indexOf(y.result));

  if (!run.private_pages_found) {
    return (
      <div className="ax-result" data-testid="artex-result">
        <p className="ax-headline">{say("nothing", names)}</p>
        {run.pair === "customer_customer" ? (
          <>
            <button type="button" className="btn" disabled={busy} onClick={onAddOrder}>
              {say("add_order")}
            </button>
            <p className="ax-note">{say("add_order_note")}</p>
          </>
        ) : null}
      </div>
    );
  }
  return (
    <div className="ax-result" data-testid="artex-result">
      {(lines.length ? lines : [say("none", { ...names, n: run.private_pages_checked })]).map((line) => (
        <p key={line} className={`ax-headline ${lines.length ? "ax-found" : ""}`}>
          {line}
        </p>
      ))}
      <div className="finding-table-wrap">
        <table className="finding-table">
          <thead>
            <tr>
              <th>{say("page")}</th>
              <th>{say("result")}</th>
              <th>{run.first}</th>
              <th>{run.second}</th>
              <th>{say("signed_out")}</th>
            </tr>
          </thead>
          <tbody>
            {pages.map((p) => (
              <tr key={p.page}>
                <td>{p.page}</td>
                <td>
                  <span className={`pill compact-pill ${PILL[p.result]}`}>{say(`r_${p.result}`)}</span>
                  {p.finding ? (
                    <details className="ax-more">
                      <summary>{say("proof")}</summary>
                      <span className="ax-note">
                        {say("proof_text", {
                          f: p.finding.finding_id,
                          t: p.finding.evidence.map((e) => e.traffic_id).join(", "),
                        })}
                      </span>
                    </details>
                  ) : null}
                </td>
                <td>{p.first.status === 200 ? say("opened") : say("not_opened", { c: p.first.status })}</td>
                <td>{answer(p.second)}</td>
                <td>{answer(p.signed_out)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {skipped > 0 ? <p className="ax-note">{say("not_all", { n: skipped })}</p> : null}
      <p className="ax-note">{say("by_rule")}</p>
      <p className="ax-note">{say("limits")}</p>
    </div>
  );
}
