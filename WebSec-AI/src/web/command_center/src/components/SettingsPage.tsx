import { useCallback, useEffect, useState } from "react";
import { fetchLiveGates, updateLiveGates } from "../api/client";
import { useCommandCenter } from "../state/CommandCenterContext";

type GatesPayload = {
  live_scan_gate_open: boolean;
  live_infer_gate_open: boolean;
  production_mode?: boolean;
  policy?: Record<string, unknown>;
  note?: string;
  infer_toggle_writable?: boolean;
};

function ToggleRow({
  label,
  description,
  checked,
  onChange,
  disabled,
  disabledReason,
}: {
  label: string;
  description: string;
  checked: boolean;
  onChange?: (next: boolean) => void;
  disabled?: boolean;
  disabledReason?: string;
}) {
  return (
    <div className={`settings-toggle ${disabled ? "is-disabled" : ""}`}>
      <div>
        <strong>{label}</strong>
        <p className="meta-line">{description}</p>
        {disabled && disabledReason ? <p className="meta-line warn-text">{disabledReason}</p> : null}
      </div>
      <button
        type="button"
        role="switch"
        aria-checked={checked}
        aria-label={label}
        className={`switch ${checked ? "on" : ""}`}
        disabled={disabled || !onChange}
        title={disabled ? disabledReason || "Read-only" : label}
        onClick={() => onChange?.(!checked)}
      >
        <span className="switch-knob" />
        <span className="switch-label">{checked ? "ON" : "OFF"}</span>
      </button>
    </div>
  );
}

export function SettingsPage() {
  const {
    prefer2d,
    setPrefer2d,
    reducedMotion,
    status,
    connected,
    backendError,
    refresh,
    mode,
    liveSessionId,
    locale,
    setLocale,
  } = useCommandCenter();

  const [gates, setGates] = useState<GatesPayload | null>(null);
  const [gatesError, setGatesError] = useState<string | null>(null);
  const [gatesLoading, setGatesLoading] = useState(false);
  const [inferSaving, setInferSaving] = useState(false);
  const [copied, setCopied] = useState<string | null>(null);

  const model = status?.model || {};
  const hash = String(model.adapter_sha256_prefix || model.adapter_sha256 || "—");
  const frozen = model.frozen === true || String(model.adapter || "").toUpperCase().includes("FROZEN");
  const policy = (gates?.policy || {}) as Record<string, unknown>;
  const defaultTarget =
    (policy.default_target as { url?: string } | undefined)?.url || "http://127.0.0.1:3000/";

  const loadGates = useCallback(async () => {
    setGatesLoading(true);
    setGatesError(null);
    try {
      const g = (await fetchLiveGates()) as GatesPayload;
      setGates(g);
    } catch (e) {
      setGatesError((e as Error).message);
    } finally {
      setGatesLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadGates();
  }, [loadGates]);

  // Prefer status live_authorization when gates fetch is empty
  const scanOpen =
    gates?.live_scan_gate_open ?? Boolean(status?.live_authorization?.live_scan_gate_open);
  const inferOpen =
    gates?.live_infer_gate_open ?? Boolean(status?.live_authorization?.live_infer_gate_open);

  const copyText = async (key: string, value: string) => {
    try {
      await navigator.clipboard?.writeText(value);
      setCopied(key);
      window.setTimeout(() => setCopied(null), 1200);
    } catch {
      /* ignore */
    }
  };

  const setPrefer2dPersist = (next: boolean) => {
    setPrefer2d(next);
    try {
      localStorage.setItem("websec_cc_prefer_2d", next ? "1" : "0");
    } catch {
      /* ignore */
    }
  };

  const productionMode =
    gates?.production_mode === true || Boolean(policy.production_mode);
  const inferWritable = gates?.infer_toggle_writable !== false && !productionMode;

  const setLiveInfer = async (next: boolean) => {
    if (!inferWritable) {
      setGatesError("WEBSEC_PRODUCTION=1 blocks gate changes.");
      return;
    }
    setInferSaving(true);
    setGatesError(null);
    try {
      const res = (await updateLiveGates({ allow_live_infer: next })) as GatesPayload & {
        ok?: boolean;
      };
      setGates({
        live_scan_gate_open: res.live_scan_gate_open,
        live_infer_gate_open: res.live_infer_gate_open,
        production_mode: res.production_mode,
        policy: res.policy,
        note: res.note,
        infer_toggle_writable: res.infer_toggle_writable !== false,
      });
      await refresh();
    } catch (e) {
      setGatesError((e as Error).message);
    } finally {
      setInferSaving(false);
    }
  };

  return (
    <div className="settings-page">
      <header className="panel settings-hero">
        <div className="panel-b">
          <div className="settings-hero-top">
            <div>
              <p className="reports-kicker">Operator configuration</p>
              <h1 className="reports-title">Settings</h1>
              <p className="meta-line">Lab gates and display. Scanners start only when the agent runs.</p>
            </div>
            <div className="btn-row">
              <button type="button" className="btn ghost" onClick={() => void refresh()}>
                Refresh status
              </button>
              <button
                type="button"
                className="btn"
                disabled={gatesLoading}
                onClick={() => void loadGates()}
              >
                {gatesLoading ? "Loading gates…" : "Refresh gates"}
              </button>
            </div>
          </div>
          <div className="settings-status-row">
            <span className={`pill ${connected ? "ok" : "bad"}`}>
              <span className="dot" />
              {connected ? "BACKEND CONNECTED" : "DISCONNECTED"}
            </span>
            <span className={`pill ${scanOpen ? "ok" : "bad"}`}>
              Live scan {scanOpen ? "ON" : "OFF"}
            </span>
            <span className={`pill ${inferOpen ? "warn" : "ok"}`}>
              Live infer {inferOpen ? "ON" : "OFF"}
            </span>
            <span className={`pill ${productionMode ? "bad" : "ok"}`}>
              {productionMode ? "PRODUCTION FAIL-CLOSED" : "LAB MODE"}
            </span>
            <span className={`pill ${frozen ? "ok" : "warn"}`}>
              {frozen ? "FROZEN MODEL" : "MODEL"}
            </span>
            <span className="pill">{mode}</span>
          </div>
          {backendError ? <p className="meta-line warn-text">Backend error: {backendError}</p> : null}
          {gatesError ? <p className="meta-line warn-text">Gates error: {gatesError}</p> : null}
        </div>
      </header>

      <div className="settings-grid">
        <section className="panel">
          <div className="panel-h">
            <span>DISPLAY</span>
            <span className="pill">LOCAL PREFERENCE</span>
          </div>
          <div className="panel-b">
            <ToggleRow
              label="Simple 2D / list mode"
              description="Prefer readable tables and 2D fallbacks over WebGL scenes. Recommended for operational review."
              checked={prefer2d}
              onChange={setPrefer2dPersist}
              disabled={reducedMotion}
              disabledReason={
                reducedMotion
                  ? "Forced ON because prefers-reduced-motion is enabled in the browser."
                  : undefined
              }
            />
            <ToggleRow
              label="Reduced motion"
              description="Detected from your OS/browser accessibility setting. Not changeable here."
              checked={reducedMotion}
              disabled
              disabledReason="Controlled by the operating system / browser."
            />
            <label className="locale-switch">
              Language
              <select
                aria-label="Settings language"
                value={locale}
                onChange={(e) => setLocale(e.target.value === "my" ? "my" : "en")}
              >
                <option value="en">English</option>
                <option value="my">Myanmar</option>
              </select>
            </label>
            <p className="meta-line">
              Session id: <code>{liveSessionId || "none"}</code>
            </p>
          </div>
        </section>

        <section className="panel">
          <div className="panel-h">
            <span>SECURITY GATES</span>
            <span className={`pill ${inferOpen ? "warn" : "ok"}`}>
              {inferOpen ? "INFER GATE OPEN" : "INFER GATE CLOSED"}
            </span>
          </div>
          <div className="panel-b">
            <div className="settings-banner">
              {productionMode
                ? "Production mode forces scan and infer off."
                : "Infer toggle does not start a scan. The agent binds the lab session itself."}
            </div>
            <ToggleRow
              label="Live scanner feature"
              description="WEBSEC_CC_ALLOW_LIVE_SCAN — feature enablement only; still requires session authorization_v1."
              checked={Boolean(scanOpen)}
              disabled
              disabledReason={
                productionMode
                  ? "Forced OFF by WEBSEC_PRODUCTION=1."
                  : "Set WEBSEC_CC_ALLOW_LIVE_SCAN=0 to disable immediately (restart API)."
              }
            />
            <ToggleRow
              label="GPU live inference"
              description="WEBSEC_CC_ALLOW_LIVE_INFER — opens the FROZEN model live-inference feature gate for Command Center live sessions."
              checked={Boolean(inferOpen)}
              disabled={
                !inferWritable || inferSaving || gatesLoading || !connected
              }
              disabledReason={
                productionMode
                  ? "Forced OFF by WEBSEC_PRODUCTION=1; gate toggle locked."
                  : !connected
                    ? "Backend disconnected."
                    : inferSaving
                      ? "Updating gate…"
                      : undefined
              }
              onChange={(next) => void setLiveInfer(next)}
            />
            {gatesError ? <p className="meta-line warn-text">{gatesError}</p> : null}
            <dl className="kv-list">
              <div>
                <dt>Fail-closed production</dt>
                <dd className="hash-row">
                  <code>WEBSEC_PRODUCTION=1</code>
                  <button
                    type="button"
                    className="btn ghost compact"
                    onClick={() => void copyText("prod", "WEBSEC_PRODUCTION=1")}
                  >
                    {copied === "prod" ? "Copied" : "Copy"}
                  </button>
                </dd>
              </div>
              <div>
                <dt>Disable live scan</dt>
                <dd className="hash-row">
                  <code>WEBSEC_CC_ALLOW_LIVE_SCAN=0</code>
                  <button
                    type="button"
                    className="btn ghost compact"
                    onClick={() => void copyText("scan", "WEBSEC_CC_ALLOW_LIVE_SCAN=0")}
                  >
                    {copied === "scan" ? "Copied" : "Copy"}
                  </button>
                </dd>
              </div>
              <div>
                <dt>Infer env override</dt>
                <dd className="hash-row">
                  <code>{inferOpen ? "WEBSEC_CC_ALLOW_LIVE_INFER=1" : "WEBSEC_CC_ALLOW_LIVE_INFER=0"}</code>
                  <button
                    type="button"
                    className="btn ghost compact"
                    onClick={() =>
                      void copyText(
                        "infer",
                        inferOpen ? "WEBSEC_CC_ALLOW_LIVE_INFER=1" : "WEBSEC_CC_ALLOW_LIVE_INFER=0",
                      )
                    }
                  >
                    {copied === "infer" ? "Copied" : "Copy"}
                  </button>
                </dd>
              </div>
              <div>
                <dt>Policy note</dt>
                <dd>{gates?.note || status?.live_authorization?.note || "—"}</dd>
              </div>
            </dl>
          </div>
        </section>

        <section className="panel">
          <div className="panel-h">
            <span>LAB SCOPE</span>
            <span className="pill ok">FAIL CLOSED</span>
          </div>
          <div className="panel-b">
            <dl className="kv-list">
              <div>
                <dt>Allowed target</dt>
                <dd>
                  <code>{defaultTarget}</code>
                </dd>
              </div>
              <div>
                <dt>Max tool invocations</dt>
                <dd>{String(policy.max_tool_invocations_per_session ?? 8)}</dd>
              </div>
              <div>
                <dt>Authorization</dt>
                <dd>Fresh session-bound authorization_v1 required; historical pilot auth rejected</dd>
              </div>
              <div>
                <dt>Denied</dt>
                <dd>
                  {(Array.isArray(policy.denied) ? (policy.denied as string[]) : [])
                    .slice(0, 8)
                    .join(", ") ||
                    "external targets, other ports, shell, exploit, brute force, DoS, destructive, intrusive"}
                </dd>
              </div>
              <div>
                <dt>Permitted modes</dt>
                <dd>
                  {policy.permitted_modes
                    ? JSON.stringify(policy.permitted_modes)
                    : "nmap port-3000 · ZAP passive · Nuclei safe templates"}
                </dd>
              </div>
            </dl>
          </div>
        </section>

        <section className="panel">
          <div className="panel-h">
            <span>FROZEN MODEL</span>
            <span className={`pill ${frozen ? "ok" : "warn"}`}>{frozen ? "PROTECTED" : "CHECK"}</span>
          </div>
          <div className="panel-b">
            <dl className="kv-list">
              <div>
                <dt>Identity</dt>
                <dd>
                  {String(model.base || "Qwen3.5-9B")} + {String(model.adapter || "FROZEN LoRA")}
                </dd>
              </div>
              <div>
                <dt>Adapter hash</dt>
                <dd className="hash-row">
                  <code>{hash}</code>
                  <button
                    type="button"
                    className="btn ghost compact"
                    onClick={() => void copyText("hash", hash)}
                  >
                    {copied === "hash" ? "Copied" : "Copy"}
                  </button>
                </dd>
              </div>
              <div>
                <dt>Prompt candidate</dt>
                <dd>{String(model.prompt_candidate || "P2")}</dd>
              </div>
              <div>
                <dt>Settings policy</dt>
                <dd>This page does not train, promote, or unfreeze the model.</dd>
              </div>
            </dl>
          </div>
        </section>
      </div>

      <section className="panel">
        <div className="panel-h">
          <span>KEYBOARD SHORTCUTS</span>
        </div>
        <div className="panel-b">
          <dl className="kv-list" data-testid="keyboard-shortcuts">
            <div>
              <dt>Global search</dt>
              <dd>
                <code>Ctrl+K</code>
              </dd>
            </div>
            <div>
              <dt>Close search</dt>
              <dd>
                <code>Esc</code>
              </dd>
            </div>
            <div>
              <dt>Chat send</dt>
              <dd>
                <code>Enter</code> · new line <code>Shift+Enter</code>
              </dd>
            </div>
            <div>
              <dt>Chat mentions</dt>
              <dd>
                Type <code>@</code> to mention a recorded finding or lab asset
              </dd>
            </div>
          </dl>
        </div>
      </section>

      <section className="panel">
        <div className="panel-h">
          <span>OPERATOR NOTES</span>
        </div>
        <div className="panel-b">
          <ul className="settings-notes">
            <li>Page load does not start scanners.</li>
            <li>
              Missing backends: {(status?.missing_backend || []).join(" · ") || "none"}
            </li>
          </ul>
        </div>
      </section>
    </div>
  );
}
