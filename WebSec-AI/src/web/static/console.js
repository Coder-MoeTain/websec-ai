(() => {
  const state = {
    view: "overview",
    status: null,
    dataset: null,
    researchDatasets: null,
    researchSelected: null,
    researchDetail: null,
    researchFiles: null,
    researchPreview: null,
    researchPath: "",
    researchTab: "library",
    researchBusy: false,
    validationProfile: null,
    fullAudit: null,
    trainProgress: null,
    trainHistory: [],
    trainEvents: [],
    gpuStats: null,
    evalLatest: null,
    evalTab: "overview",
    cweSort: "samples",
    experiments: [],
    selectedExperiment: null,
    compareExperiments: [],
    experimentDetails: {},
    trainLogOffset: 0,
    evalLogOffset: 0,
    eventOffset: 0,
    pollTimer: null,
    pollBusy: false,
    detectBusy: false,
    evalJobStatus: "idle",
    trainMounted: false,
    evalMounted: false,
    trainLogStickToBottom: true,
    role: null,
    openAccess: true,
    sessionReady: false,
    detectDraft: "",
    detectLanguage: "python",
    assessmentId: null,
    assessmentBusy: false,
    assessmentSession: 0,
    assessmentRefreshPending: false,
  };

  const titleMap = {
    overview: ["Security overview", "Browse research datasets, review assessments, and inspect model evidence.", "Workspace"],
    issues: ["Issues", "Triage recorded observations. Findings are not confirmed vulnerabilities.", "Security operations"],
    repositories: ["Repositories", "Explore the source context linked to saved assessments.", "Security operations"],
    reports: ["Reports", "Download published passive and static assessment evidence.", "Workspace"],
    settings: ["Settings", "Appearance and session preferences.", "System"],
    documentation: ["API Documentation", "Read the existing authenticated console API contract.", "Documentation"],
    readiness: ["Training readiness", "Readiness, splits, checkpoints, and device.", "Research"],
    dataset: ["Datasets", "Inspect acquired research datasets and preview records inside them.", "Data"],
    train: ["Train", "Live fine-tuning progress, metrics, resources, and checkpoints.", "Research"],
    model: ["Model", "Fine-tuned checkpoint, bound threshold, and validation metrics from the completed run.", "Research"],
    experiments: ["Experiments", "Archived training runs with validation history.", "Research"],
    evaluate: ["Evaluate", "Protocol-separated metrics, curves, and group performance.", "Research"],
    detect: ["Detect", "Classify pasted source with a fine-tuned checkpoint when one exists.", "Research"],
    pilot: ["Pilot", "Review recorded scope, testing evidence, and model readiness.", "Research"],
    passive: ["Scans", "Import and review offline evidence. No traffic is sent to target applications.", "Workspace"],
  };

  const $ = (sel) => document.querySelector(sel);
  const toastEl = $("#toast");

  function toast(message, kind) {
    toastEl.textContent = message;
    toastEl.className = `toast${kind ? ` toast-${kind}` : ""}`;
    toastEl.hidden = false;
    clearTimeout(toastEl._t);
    toastEl._t = setTimeout(() => { toastEl.hidden = true; }, 4200);
  }

  function setRole(role, { openAccess = false } = {}) {
    state.role = role || null;
    state.openAccess = !!openAccess;
    const el = $("#session-role");
    if (el) el.textContent = openAccess ? "Local" : (role || "Signed out");
    const logout = $("#logout-button");
    if (logout) logout.hidden = openAccess || !role;
  }

  function authHeaders() {
    return { "Content-Type": "application/json" };
  }

  function requireSuccess(res, body, path) {
    if (res.ok) return;
    // Discard rendered evidence and in-memory state when a session expires.
    if (res.status === 401 && state.sessionReady && path !== "/api/auth/session") {
      state.sessionReady = false;
      window.location.reload();
    }
    const detail = body && body.detail;
    const message = (body && body.message)
      || (typeof detail === "string" ? detail : (detail && (detail.message || detail.error)))
      || (Array.isArray(detail) && "Check the submitted fields and try again.")
      || res.statusText;
    const err = new Error(message || "Request failed");
    err.status = res.status;
    err.detail = detail;
    throw err;
  }

  async function api(path, { headers, ...options } = {}) {
    const res = await fetch(path, {
      ...options, credentials: "same-origin", headers: { ...authHeaders(), ...headers },
    });
    const body = await res.json().catch(() => null);
    requireSuccess(res, body, path);
    return body;
  }

  const isAssessmentId = value => typeof value === "string" && /^[a-f0-9]{32}$/.test(value);
  const assessmentJob = value => value && isAssessmentId(value.job_id)
    && ["queued", "running", "cancelling", "cancelled", "succeeded", "failed"].includes(value.status);

  async function downloadAssessment(event) {
    const link = event.target.closest("a[data-assessment-export]");
    if (!link || event.defaultPrevented || event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return;
    event.preventDefault();
    if (link.getAttribute("aria-busy") === "true") return;
    link.setAttribute("aria-busy", "true");
    try {
      const formats = { json: "application/json", html: "text/html", md: "text/markdown" };
      const path = link.getAttribute("href");
      const match = /^\/api\/passive\/jobs\/([a-f0-9]{32})\/report\?fmt=(json|html|md)$/.exec(path);
      if (!match) throw new Error("Invalid report link.");
      const response = await fetch(path, { credentials: "same-origin" });
      if (!response.ok) requireSuccess(response, await response.json().catch(() => null), path);
      if (response.headers.get("content-type")?.split(";", 1)[0] !== formats[match[2]]) {
        throw new Error("The server did not return the requested report format.");
      }
      const url = URL.createObjectURL(await response.blob());
      const download = document.createElement("a");
      download.href = url;
      download.download = `passive-${match[1]}.${match[2]}`;
      download.click();
      // Allow the browser to start reading the URL before releasing it.
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    } catch (error) {
      toast(`Report download failed: ${error.message}`, "error");
    } finally {
      link.removeAttribute("aria-busy");
    }
  }

  function setBadge(text, kind) {
    const el = $("#global-badge");
    el.className = `badge badge-${kind || "muted"}`;
    el.textContent = text;
    el.hidden = !["readiness", "train", "model", "evaluate", "experiments"].includes(state.view);
  }

  function switchView(name, { history = true, focus = true } = {}) {
    if (!state.sessionReady || !Object.hasOwn(titleMap, name)) return;
    if (history && state.view !== name) window.history.pushState(null, "", `#${name}`);
    if (state.view !== name) state.assessmentSession++;
    state.view = name;
    document.querySelectorAll(".nav-item[data-dash-action][aria-current]").forEach(btn => {
      btn.removeAttribute("aria-current");
      btn.classList.remove("is-active");
    });
    document.querySelectorAll(".nav-item[data-view]").forEach((btn) => {
      const active = btn.dataset.view === name;
      btn.classList.toggle("is-active", active);
      if (active) {
        btn.setAttribute("aria-current", "page");
        const group = btn.closest(".dash-research");
        if (group) group.open = true;
      } else btn.removeAttribute("aria-current");
    });
    document.querySelectorAll(".view").forEach((section) => {
      const show = section.id === `view-${name}`;
      section.hidden = !show;
      section.classList.toggle("is-visible", show);
    });
    const [title, desc, kicker] = titleMap[name];
    $("#view-title").textContent = title;
    $("#dash-crumb").textContent = name === "overview" ? "Dashboard" : title;
    $("#global-badge").hidden = !["readiness", "train", "model", "evaluate", "experiments"].includes(name);
    $("#view-desc").textContent = desc;
    const kickerEl = $("#view-kicker");
    if (kickerEl) kickerEl.textContent = kicker || "Workspace";
    if (name === "train") state.trainMounted = false;
    if (name === "evaluate") state.evalMounted = false;
    document.querySelector(".app")?.classList.remove("is-nav-open");
    $("#nav-toggle")?.setAttribute("aria-expanded", "false");
    if (state.pollTimer) schedulePoll();
    render();
    if (focus) {
      window.scrollTo(0, 0);
      document.getElementById("main-stage")?.focus({ preventScroll: true });
    }
  }

  function esc(value) {
    return String(value ?? "")
      .replaceAll("&", "&amp;")
      .replaceAll("<", "&lt;")
      .replaceAll(">", "&gt;")
      .replaceAll('"', "&quot;");
  }

  function fmt(value, digits = 4) {
    if (value === null || value === undefined || Number.isNaN(value)) return "N/A";
    if (typeof value === "number") return value.toFixed(digits);
    return String(value);
  }

  function fmtSec(value) {
    if (value === null || value === undefined) return "—";
    const s = Math.max(0, Number(value));
    if (!Number.isFinite(s)) return "—";
    const m = Math.floor(s / 60);
    const r = Math.floor(s % 60);
    return m ? `${m}m ${r}s` : `${r}s`;
  }

  function emptyState(title, message) {
    return `<div class="empty-state"><strong>${esc(title)}</strong><p>${esc(message)}</p></div>`;
  }

  function kpiCard(label, value, hint) {
    return `<div class="kpi-card"><p class="kpi-value">${esc(value)}</p><p class="kpi-label">${esc(label)}</p>${hint ? `<p class="kpi-hint">${esc(hint)}</p>` : ""}</div>`;
  }

  function metricCard(label, value, hint) {
    return `<div class="metric-card"><p class="metric-value">${esc(value)}</p><p class="metric-label">${esc(label)}</p>${hint ? `<p class="muted tiny">${esc(hint)}</p>` : ""}</div>`;
  }

  function progressBar(pct, indeterminate) {
    if (indeterminate || pct === null || pct === undefined) {
      return `<div class="progress indeterminate" role="progressbar" aria-valuetext="preparing"><span></span></div>`;
    }
    const width = Math.max(0, Math.min(100, Number(pct)));
    return `<div class="progress" role="progressbar" aria-valuenow="${width}" aria-valuemin="0" aria-valuemax="100"><span style="width:${width}%"></span></div>`;
  }

  function lineChart(seriesList, { xKey, width = 640, height = 220, yLabel = "" } = {}) {
    const points = [];
    seriesList.forEach((series) => {
      (series.data || []).forEach((row, index) => {
        const y = row[series.y];
        if (y === null || y === undefined || Number.isNaN(Number(y))) return;
        points.push({ series: series.name, x: row[xKey] ?? index + 1, y: Number(y), color: series.color });
      });
    });
    if (!points.length) {
      return `<div class="chart-empty muted">No data yet.</div>`;
    }
    const xs = points.map((p) => Number(p.x));
    const ys = points.map((p) => Number(p.y));
    const minX = Math.min(...xs);
    const maxX = Math.max(...xs);
    const minY = Math.min(...ys);
    const maxY = Math.max(...ys);
    const pad = { l: 42, r: 12, t: 16, b: 28 };
    const innerW = width - pad.l - pad.r;
    const innerH = height - pad.t - pad.b;
    const spanX = maxX === minX ? 1 : maxX - minX;
    const spanY = maxY === minY ? 1 : maxY - minY;
    const sx = (x) => pad.l + ((x - minX) / spanX) * innerW;
    const sy = (y) => pad.t + (1 - (y - minY) / spanY) * innerH;
    const axis = getComputedStyle(document.documentElement).getPropertyValue("--line").trim() || "#d3dde5";
    const paths = seriesList.map((series) => {
      const rows = (series.data || [])
        .map((row, index) => ({ x: row[xKey] ?? index + 1, y: row[series.y] }))
        .filter((row) => row.y !== null && row.y !== undefined && !Number.isNaN(Number(row.y)));
      if (!rows.length) return "";
      const d = rows.map((row, i) => `${i ? "L" : "M"}${sx(row.x).toFixed(1)},${sy(Number(row.y)).toFixed(1)}`).join(" ");
      return `<path d="${d}" fill="none" stroke="${series.color}" stroke-width="2" />`;
    }).join("");
    const legend = seriesList.map((s) => `<span class="legend-item"><i style="background:${s.color}"></i>${esc(s.name)}</span>`).join("");
    return `<div class="chart">
      <svg viewBox="0 0 ${width} ${height}" role="img" aria-label="${esc(yLabel || "chart")}">
        <line x1="${pad.l}" y1="${pad.t}" x2="${pad.l}" y2="${height - pad.b}" stroke="${axis}" />
        <line x1="${pad.l}" y1="${height - pad.b}" x2="${width - pad.r}" y2="${height - pad.b}" stroke="${axis}" />
        <text x="8" y="14" class="chart-axis">${esc(yLabel)}</text>
        <text x="${pad.l}" y="${height - 8}" class="chart-axis">${esc(minX)}</text>
        <text x="${width - pad.r - 20}" y="${height - 8}" class="chart-axis">${esc(maxX)}</text>
        ${paths}
      </svg>
      <div class="legend">${legend}</div>
    </div>`;
  }

  function tableFromRows(rows) {
    if (!rows || !rows.length) return emptyState("No rows", "No report rows found for this view.");
    const keys = Object.keys(rows[0]);
    const heading = (key) => String(key).replaceAll("_", " ");
    return `<div class="table-wrap"><table><thead><tr>${keys.map((k) => `<th>${esc(heading(k))}</th>`).join("")}</tr></thead>
      <tbody>${rows.map((row) => `<tr>${keys.map((k) => `<td>${esc(row[k])}</td>`).join("")}</tr>`).join("")}</tbody></table></div>`;
  }

  function renderOverview() {
    const root = $("#view-readiness");
    const s = state.status;
    if (!s) {
      root.innerHTML = `<div class="panel"><div class="skeleton" style="height:10rem"></div></div>`;
      return;
    }
    const decision = s.readiness?.decision || {};
    const ready = !!decision.ready_for_baseline_training;
    const counts = s.readiness?.sample_counts || {};
    const completion = s.completion || {};
    const cp = s.checkpoints || {};
    const device = s.readiness?.device || {};
    const blockers = decision.blockers || [];
    root.innerHTML = `
      <div class="hero-strip">
        <div class="hero-card accent">
          <p class="hero-label">Training readiness</p>
          <p class="hero-value">${ready ? "Ready for baseline training" : "Blocked"}</p>
          <p class="hero-meta">${ready ? "Train/validation splits and pretrained CodeBERT look usable." : "Resolve blockers before a full fine-tune."}</p>
          <div style="margin-top:0.75rem"><span class="status-chip ${ready ? "ok" : "warn"}">${ready ? "Ready" : "Action needed"}</span></div>
        </div>
        <div class="hero-card">
          <p class="hero-label">Compute</p>
          <p class="hero-value">${esc(device.device || "unknown")}${device.gpu_name ? ` · ${esc(device.gpu_name)}` : ""}</p>
          <p class="hero-meta">CUDA ${device.cuda_available ? "available" : "unavailable"}${device.torch_cuda_version ? ` · torch ${esc(device.torch_cuda_version)}` : ""}</p>
        </div>
        <div class="hero-card">
          <p class="hero-label">Checkpoints</p>
          <p class="hero-value">${cp.finetuned_best_present ? "Fine-tuned best.pt" : (cp.frozen_head_present ? "Frozen head" : "Base only")}</p>
          <p class="hero-meta">Pretrained CodeBERT ${cp.pretrained_present ? "present" : "missing"}</p>
        </div>
      </div>
      <div class="kpi-row">
        ${kpiCard("Train", counts.train ?? "—", "In-domain split")}
        ${kpiCard("Validation", counts.validation ?? "—", "Model selection")}
        ${kpiCard("Test", counts.test ?? "—", "Held out")}
        ${kpiCard("Validated", completion.validated_records ?? "—", "Audited records")}
      </div>
      <div class="grid" style="margin-top:1rem">
        <div class="panel span-6">
          <div class="panel-head"><h2>Readiness blockers</h2></div>
          ${blockers.length
            ? `<ul class="list-plain">${blockers.map((b) => `<li>${esc(b)}</li>`).join("")}</ul>`
            : emptyState("No blockers", "Baseline training can proceed when you explicitly start it.")}
          ${device.hint ? `<div class="callout" style="margin-top:0.9rem"><p>${esc(device.hint)}</p></div>` : ""}
          <div class="quick-nav">
            <button type="button" class="btn btn-ghost" data-jump="dataset">Dataset</button>
            <button type="button" class="btn btn-ghost" data-jump="train">Train</button>
            <button type="button" class="btn btn-ghost" data-jump="evaluate">Evaluate</button>
            <button type="button" class="btn btn-primary" data-jump="detect">Detect</button>
          </div>
        </div>
        <div class="panel span-6">
          <div class="panel-head"><h2>Checkpoint inventory</h2></div>
          <div class="resource-grid">
            <div class="resource-item"><span>Pretrained CodeBERT</span><strong>${cp.pretrained_present ? "present" : "missing"}</strong></div>
            <div class="resource-item"><span>Fine-tuned best.pt</span><strong>${cp.finetuned_best_present ? "present" : "absent"}</strong></div>
            <div class="resource-item"><span>Frozen head</span><strong>${cp.frozen_head_present ? "present" : "absent"}</strong></div>
            <div class="resource-item"><span>Output dir</span><strong class="mono tiny">${esc(cp.output_dir || "—")}</strong></div>
          </div>
        </div>
      </div>`;
    root.querySelectorAll("[data-jump]").forEach((btn) => {
      btn.onclick = () => switchView(btn.dataset.jump);
    });
    setBadge(ready ? "Baseline ready" : "Not ready", ready ? "ok" : "warn");
  }

  function statusChip(status) {
    const tone = ({ Acquired: "ok", Partial: "warn", Pending: "muted", Missing: "bad" })[status] || "muted";
    return `<span class="chip chip-${tone}">${esc(status || "—")}</span>`;
  }

  function renderCoverageMatrices() {
    const d = state.dataset;
    if (!d) return `<div class="panel"><div class="skeleton" style="height:8rem"></div></div>`;
    const nonsynth = d.train_verified_non_synthetic_by_language || {};
    const chips = Object.entries(nonsynth)
      .sort((a, b) => Number(b[1]) - Number(a[1]) || String(a[0]).localeCompare(String(b[0])))
      .map(([lang, count]) => `<span class="chip"><strong>${esc(lang)}</strong> ${esc(count)}</span>`)
      .join("");
    const acceptance = d.acceptance || {};
    return `
      <div class="kpi-row">
        ${kpiCard("Validated", d.validated_records ?? "—")}
        ${kpiCard("Train langs", Object.keys(d.train_language_counts || {}).length || "—")}
        ${kpiCard("Train CWEs", Object.keys(d.train_cwe_counts || {}).length || "—")}
        ${kpiCard("Matrix rows", (d.language_cwe_matrix || []).length || "—")}
      </div>
      <div class="page-section panel">
        <div class="panel-head"><div><h2>Non-synthetic train by language</h2>
          <p class="muted tiny">Verified non-synthetic counts from the completion report.</p></div></div>
        <div class="chip-row">${chips || `<span class="muted">No language counts available.</span>`}</div>
        ${acceptance.initial_finetune_ready != null ? `<div class="callout" style="margin-top:1rem"><p>Initial fine-tune ready: <strong>${acceptance.initial_finetune_ready ? "yes" : "no"}</strong></p></div>` : ""}
      </div>
      <div class="page-section panel"><div class="panel-head"><h2>Language × CWE</h2></div>${tableFromRows(d.language_cwe_matrix)}</div>
      <div class="page-section panel"><div class="panel-head"><h2>Source × split</h2></div>${tableFromRows(d.source_split_matrix)}</div>`;
  }

  function renderPreviewBody(preview) {
    if (!preview) return `<p class="muted">Select a file to preview its contents.</p>`;
    if (preview.kind === "csv") {
      const head = (preview.headers || []).map((h) => `<th>${esc(h)}</th>`).join("");
      const body = (preview.rows || []).map((row) => `<tr>${(preview.headers || []).map((_, i) => `<td>${esc(row[i] ?? "")}</td>`).join("")}</tr>`).join("");
      return `<div class="ds-preview-meta">${preview.truncated ? "<span class=\"chip chip-warn\">Preview truncated</span>" : ""}</div>
        <div class="ds-table-wrap"><table class="ds-data-table"><thead><tr>${head}</tr></thead><tbody>${body || "<tr><td colspan=\"99\">No rows</td></tr>"}</tbody></table></div>`;
    }
    if (preview.kind === "json" || preview.kind === "jsonl") {
      return `<div class="ds-preview-meta">
          ${preview.structure ? `<span class="chip">${esc(preview.structure)}</span>` : ""}
          ${preview.focus ? `<span class="chip">${esc(preview.focus)}</span>` : ""}
          ${preview.length != null ? `<span class="chip">${esc(preview.length)} items</span>` : ""}
          ${preview.truncated ? `<span class="chip chip-warn">Preview truncated</span>` : ""}
        </div><pre class="ds-code">${esc(JSON.stringify(preview.sample, null, 2))}</pre>`;
    }
    if (preview.kind === "zip") {
      return `<div class="ds-preview-meta"><span class="chip">${esc(preview.entries)} zip entries</span>
        ${preview.truncated ? `<span class="chip chip-warn">Showing first ${esc((preview.sample || []).length)}</span>` : ""}</div>
        <ul class="ds-zip-list">${(preview.sample || []).map((name) => `<li><code>${esc(name)}</code></li>`).join("")}</ul>`;
    }
    if (preview.kind === "text") {
      return `${preview.truncated ? `<div class="ds-preview-meta"><span class="chip chip-warn">Preview truncated</span></div>` : ""}
        <pre class="ds-code">${esc(preview.text || "")}</pre>`;
    }
    return `<p class="muted">${esc(preview.note || "No preview available for this file type.")}</p>`;
  }

  function renderDatasetBrowser() {
    const list = state.researchDatasets;
    if (!list) return `<div class="panel"><div class="skeleton" style="height:10rem"></div></div>`;
    const datasets = list.datasets || [];
    const totals = list.totals || {};
    if (!state.researchSelected) {
      return `
        <div class="kpi-row">
          ${kpiCard("Datasets", totals.count ?? datasets.length)}
          ${kpiCard("On disk", totals.present ?? "—")}
          ${kpiCard("Raw size", totals.bytes != null ? `${(totals.bytes / (1024 * 1024)).toFixed(1)} MB` : "—")}
        </div>
        <div class="ds-grid">
          ${datasets.map((item) => `
            <button type="button" class="ds-card" data-ds-open="${esc(item.id)}">
              <div class="ds-card-top"><strong>${esc(item.id)}</strong>${statusChip(item.status)}</div>
              <p class="muted tiny">${esc(item.domain || "—")} · ${esc(item.format || "—")} · ${esc(item.purpose || "—")}</p>
              <p class="ds-card-meta">${item.present ? `${esc(item.file_count)} files · ${esc(item.size_label)}` : "Not found under datasets/raw"}</p>
              <p class="tiny mono">${esc(item.path || "—")}</p>
            </button>`).join("") || `<div class="panel"><p class="muted">No datasets in the registry yet.</p></div>`}
        </div>`;
    }

    const detail = state.researchDetail;
    const files = state.researchFiles;
    const preview = state.researchPreview;
    if (!detail) return `<div class="panel"><div class="skeleton" style="height:10rem"></div></div>`;

    const crumbs = [
      `<button type="button" class="ds-crumb" data-ds-home="1">All datasets</button>`,
      `<button type="button" class="ds-crumb" data-ds-open="${esc(detail.id)}">${esc(detail.id)}</button>`,
      ...((files?.crumbs || []).map((c) => `<button type="button" class="ds-crumb" data-ds-dir="${esc(c.path)}">${esc(c.name)}</button>`)),
    ].join(` <span class="muted">/</span> `);

    const entries = (files?.entries || detail.entries || []).map((entry) => `
      <tr>
        <td>${entry.type === "dir"
          ? `<button type="button" class="ds-link" data-ds-dir="${esc(entry.path)}">📁 ${esc(entry.name)}</button>`
          : `<button type="button" class="ds-link" data-ds-file="${esc(entry.path)}">📄 ${esc(entry.name)}</button>`}</td>
        <td>${esc(entry.type)}</td>
        <td class="mono">${esc(entry.size_label || "—")}</td>
      </tr>`).join("");

    const notes = (detail.notes || []).map((note) => `
      <details class="details"><summary>${esc(note.name)}</summary><pre class="ds-code">${esc(note.text || "")}</pre></details>`).join("");

    return `
      <div class="ds-toolbar">${crumbs}
        <button type="button" class="btn btn-ghost" data-ds-home="1">Back to library</button>
      </div>
      <div class="kpi-row">
        ${kpiCard("Status", detail.status || "—")}
        ${kpiCard("Files", detail.file_count ?? "—")}
        ${kpiCard("Size", detail.size_label || "—")}
        ${kpiCard("Purpose", detail.purpose || "—")}
      </div>
      <div class="ds-detail-grid">
        <div class="panel">
          <div class="panel-head"><div><h2>${esc(detail.id)}</h2>
            <p class="muted tiny">${esc(detail.domain || "")} · ${esc(detail.format || "")} · ${esc(detail.license || "")}</p></div>
            ${statusChip(detail.status)}</div>
          <p class="tiny"><a href="${esc(detail.source_url || "#")}" target="_blank" rel="noopener noreferrer">${esc(detail.source_url || "")}</a></p>
          <p class="tiny mono">${esc(detail.path || "missing")}</p>
          ${notes}
          <div class="panel-head" style="margin-top:1rem"><h2>Files</h2>
            <p class="muted tiny">${esc(files?.path ? `/${files.path}` : "/")} · ${esc(files?.total ?? (detail.entries || []).length)} entries</p></div>
          <div class="ds-table-wrap"><table class="ds-data-table">
            <thead><tr><th>Name</th><th>Type</th><th>Size</th></tr></thead>
            <tbody>${entries || `<tr><td colspan="3">Empty folder</td></tr>`}</tbody>
          </table></div>
        </div>
        <div class="panel">
          <div class="panel-head"><div><h2>Data preview</h2>
            <p class="muted tiny">${preview ? esc(preview.path || preview.name || "") : "Click a file to inspect records"}</p></div>
            ${preview ? `<span class="chip">${esc(preview.size_label || "")}</span>` : ""}</div>
          ${state.researchBusy ? `<p class="muted">Loading preview…</p>` : renderPreviewBody(preview?.preview)}
        </div>
      </div>`;
  }

  function verdictChip(verdict) {
    const tone = ({ ready: "ok", usable_with_limits: "warn", not_ready: "bad", missing: "muted" })[verdict] || "muted";
    return `<span class="chip chip-${tone}">${esc(verdict || "—")}</span>`;
  }

  function renderFullAuditPanel() {
    const audit = state.fullAudit;
    if (!audit) {
      return `<div class="panel" style="margin-top:1rem">
        <div class="panel-head"><div><h2>Full research audit</h2>
          <p class="muted tiny">Structure · duplicates · SHA-256 · train/test leakage · Cybench corpus</p></div>
          <button type="button" class="btn btn-primary" data-ds-full-audit="1" ${state.researchBusy ? "disabled" : ""}>Run full audit</button></div>
        <p class="muted">No full audit report yet.</p>
      </div>`;
    }
    const overall = audit.overall || {};
    const dup = audit.duplicate_file_detection || {};
    const man = audit.sha256_integrity_manifest?.summary || {};
    const leak = audit.train_test_leakage_audit || {};
    const cyb = audit.cybench_task_corpus_validation || {};
    return `<div class="panel" style="margin-top:1rem">
      <div class="panel-head"><div><h2>Full research audit</h2>
        <p class="muted tiny">${esc(audit.generated_at || "")} · ${esc(overall.summary || "")}</p></div>
        <button type="button" class="btn btn-primary" data-ds-full-audit="1" ${state.researchBusy ? "disabled" : ""}>${state.researchBusy ? "Running…" : "Re-run full audit"}</button></div>
      <div class="kpi-row">
        ${kpiCard("Overall", overall.verdict || "—")}
        ${kpiCard("SHA-256 hashed", man.hashed ?? "—")}
        ${kpiCard("Duplicate groups", dup.duplicate_groups ?? "—")}
        ${kpiCard("Cybench missing", cyb.tasks_missing ?? "—")}
      </div>
      <ul class="ds-check-list">
        <li>Leakage audit: <strong>${leak.ok ? "PASS" : "FAIL"}</strong></li>
        <li>Cybench corpus: <strong>${cyb.ok ? "PASS" : "FAIL"}</strong> — ${esc(cyb.detail || "")}</li>
        <li>Manifest: <code>${esc(audit.sha256_integrity_manifest?.manifest_path || "—")}</code></li>
        <li>Report: <code>${esc(audit.outputs?.markdown || "datasets/reports/dataset_full_audit.md")}</code></li>
      </ul>
    </div>`;
  }

  function renderValidationProfile() {
    const report = state.validationProfile;
    if (!report) {
      return `<div class="panel">
        <div class="panel-head"><div><h2>Dataset Validation & Profiling</h2>
          <p class="muted tiny">Inspect each acquired dataset and score research usability.</p></div>
          <div class="row" style="gap:0.5rem">
            <button type="button" class="btn btn-primary" data-ds-validate="1">Run validation</button>
            <button type="button" class="btn btn-ghost" data-ds-full-audit="1">Run full audit</button>
          </div></div>
        <p class="muted">No validation report yet. Click Run validation or Run full audit.</p>
        ${renderFullAuditPanel()}
      </div>`;
    }
    const summary = report.summary || {};
    const rows = (report.datasets || []).map((item) => `
      <tr>
        <td><strong>${esc(item.dataset_id)}</strong><div class="tiny muted">${esc(item.purpose || "")}</div></td>
        <td>${verdictChip(item.verdict)}</td>
        <td>${esc(Number(item.score || 0).toFixed(2))}</td>
        <td>${esc(item.summary || "")}</td>
        <td class="mono tiny">${esc(item.path || "—")}</td>
      </tr>`).join("");
    const details = (report.datasets || []).map((item) => {
      const checks = (item.checks || []).map((c) =>
        `<li class="${c.ok ? "ds-check-pass" : "ds-check-fail"}">[${c.ok ? "PASS" : "FAIL"}] ${esc(c.name)} — ${esc(c.detail)}</li>`).join("");
      const blockers = (item.blockers || []).map((b) => `<li>${esc(b)}</li>`).join("");
      const warnings = (item.warnings || []).map((w) => `<li>${esc(w)}</li>`).join("");
      const recs = (item.recommendations || []).map((r) => `<li>${esc(r)}</li>`).join("");
      return `<details class="details ds-val-details">
        <summary>${esc(item.dataset_id)} ${verdictChip(item.verdict)}</summary>
        <p>${esc(item.summary || "")}</p>
        ${blockers ? `<h3>Blockers</h3><ul>${blockers}</ul>` : ""}
        ${warnings ? `<h3>Warnings</h3><ul>${warnings}</ul>` : ""}
        <h3>Checks</h3><ul class="ds-check-list">${checks || "<li>None</li>"}</ul>
        <h3>Metrics</h3><pre class="ds-code">${esc(JSON.stringify(item.metrics || {}, null, 2))}</pre>
        ${recs ? `<h3>Recommendations</h3><ul>${recs}</ul>` : ""}
      </details>`;
    }).join("");
    return `
      <div class="panel">
        <div class="panel-head"><div><h2>Dataset Validation & Profiling</h2>
          <p class="muted tiny">Generated ${esc(report.generated_at || "—")}</p></div>
          <div class="row" style="gap:0.5rem">
            <button type="button" class="btn btn-ghost" data-ds-validate="1" ${state.researchBusy ? "disabled" : ""}>Re-run validation</button>
            <button type="button" class="btn btn-primary" data-ds-full-audit="1" ${state.researchBusy ? "disabled" : ""}>Run full audit</button>
          </div></div>
        <div class="kpi-row">
          ${kpiCard("Ready", summary.ready ?? "—")}
          ${kpiCard("Limited", summary.usable_with_limits ?? "—")}
          ${kpiCard("Not ready", summary.not_ready_or_missing ?? "—")}
          ${kpiCard("Research-usable", summary.research_usable ?? "—")}
        </div>
        <div class="ds-table-wrap"><table class="ds-data-table">
          <thead><tr><th>Dataset</th><th>Verdict</th><th>Score</th><th>Summary</th><th>Path</th></tr></thead>
          <tbody>${rows}</tbody>
        </table></div>
      </div>
      ${renderFullAuditPanel()}
      <div class="page-section">${details}</div>`;
  }

  function renderDataset() {
    const root = $("#view-dataset");
    const tab = state.researchTab || "library";
    const body = tab === "coverage" ? renderCoverageMatrices()
      : tab === "validation" ? renderValidationProfile()
      : renderDatasetBrowser();
    root.innerHTML = `
      <div class="ds-tabs" role="tablist">
        <button type="button" class="btn ${tab === "library" ? "btn-primary" : "btn-ghost"}" data-ds-tab="library">Dataset library</button>
        <button type="button" class="btn ${tab === "validation" ? "btn-primary" : "btn-ghost"}" data-ds-tab="validation">Validation & profiling</button>
        <button type="button" class="btn ${tab === "coverage" ? "btn-primary" : "btn-ghost"}" data-ds-tab="coverage">Training coverage</button>
      </div>
      <div class="ds-tab-body">${body}</div>`;
    bindDatasetBrowser(root);
  }

  function bindDatasetBrowser(root) {
    root.querySelectorAll("[data-ds-tab]").forEach((btn) => {
      btn.onclick = () => {
        state.researchTab = btn.dataset.dsTab;
        renderDataset();
      };
    });
    root.querySelectorAll("[data-ds-home]").forEach((btn) => {
      btn.onclick = () => {
        state.researchSelected = null;
        state.researchDetail = null;
        state.researchFiles = null;
        state.researchPreview = null;
        state.researchPath = "";
        renderDataset();
      };
    });
    root.querySelectorAll("[data-ds-open]").forEach((btn) => {
      btn.onclick = () => openResearchDataset(btn.dataset.dsOpen);
    });
    root.querySelectorAll("[data-ds-dir]").forEach((btn) => {
      btn.onclick = () => openResearchDir(btn.dataset.dsDir);
    });
    root.querySelectorAll("[data-ds-file]").forEach((btn) => {
      btn.onclick = () => openResearchPreview(btn.dataset.dsFile);
    });
    root.querySelectorAll("[data-ds-validate]").forEach((btn) => {
      btn.onclick = () => runValidationProfile();
    });
    root.querySelectorAll("[data-ds-full-audit]").forEach((btn) => {
      btn.onclick = () => runFullAudit();
    });
  }

  async function runFullAudit() {
    state.researchBusy = true;
    state.researchTab = "validation";
    renderDataset();
    try {
      const payload = await api("/api/research-datasets/full-audit/run", { method: "POST", body: "{}" });
      state.fullAudit = payload.report || payload;
      toast(`Full audit: ${payload.overall?.verdict || "done"}`);
    } catch (err) {
      toast(err.message);
    } finally {
      state.researchBusy = false;
      renderDataset();
    }
  }

  async function runValidationProfile() {
    state.researchBusy = true;
    state.researchTab = "validation";
    renderDataset();
    try {
      const payload = await api("/api/research-datasets/validation-profile/run", { method: "POST", body: "{}" });
      state.validationProfile = payload.report || payload;
      toast(`Validation complete — ${payload.summary?.research_usable ?? "?"} research-usable`);
    } catch (err) {
      toast(err.message);
    } finally {
      state.researchBusy = false;
      renderDataset();
    }
  }

  async function openResearchDataset(id) {
    state.researchSelected = id;
    state.researchPath = "";
    state.researchPreview = null;
    state.researchBusy = true;
    renderDataset();
    try {
      const [detail, files] = await Promise.all([
        api(`/api/research-datasets/${encodeURIComponent(id)}`),
        api(`/api/research-datasets/${encodeURIComponent(id)}/files?path=`),
      ]);
      state.researchDetail = detail;
      state.researchFiles = files;
    } catch (err) {
      toast(err.message);
      state.researchSelected = null;
    } finally {
      state.researchBusy = false;
      renderDataset();
    }
  }

  async function openResearchDir(path) {
    if (!state.researchSelected) return;
    state.researchPath = path || "";
    state.researchPreview = null;
    state.researchBusy = true;
    renderDataset();
    try {
      state.researchFiles = await api(`/api/research-datasets/${encodeURIComponent(state.researchSelected)}/files?path=${encodeURIComponent(path || "")}`);
    } catch (err) {
      toast(err.message);
    } finally {
      state.researchBusy = false;
      renderDataset();
    }
  }

  async function openResearchPreview(path) {
    if (!state.researchSelected) return;
    state.researchBusy = true;
    renderDataset();
    try {
      state.researchPreview = await api(`/api/research-datasets/${encodeURIComponent(state.researchSelected)}/preview?path=${encodeURIComponent(path)}`);
    } catch (err) {
      toast(err.message);
      state.researchPreview = null;
    } finally {
      state.researchBusy = false;
      renderDataset();
    }
  }

  function bindTrainControls() {
    $("#btn-full-train").onclick = () => openTrainConfirm();
    $("#btn-smoke-train").onclick = () => startTrain({ smoke: true });
    $("#btn-stop-train").onclick = async () => {
      try {
        await api("/api/train/stop", { method: "POST", body: "{}" });
        toast("Stop requested");
        await refreshTrainDashboard();
      } catch (err) { toast(err.message); }
    };
  }

  function renderTrain() {
    const root = $("#view-train");
    if (!state.trainMounted) {
      const readOnly = !state.openAccess && state.role !== "admin";
      const s = state.status;
      const cfg = s?.train_config || {};
      const sft = s?.sft_training || {};
      const gpus = s?.gpu_inventory?.gpus || [];
      const blockers = s?.readiness?.decision?.blockers || [];
      const detected = s?.readiness?.device || {};
      const cudaUnavailable = detected.cuda_available === false && !(s?.gpu_inventory?.cuda_available);
      const defaultPipeline = sft.default_pipeline || "qwen_sft";
      const configOptions = (sft.configs || []).filter((c) => c.present !== false);
      root.innerHTML = `
        <div class="stack" id="train-dashboard">
          <div class="panel">
            <div class="panel-head">
              <div>
                <h2>Launch controls</h2>
                <p class="muted tiny">Training never starts automatically. Prefer Qwen SFT on 2× H200 for research fine-tunes.</p>
              </div>
            </div>
            <div class="action-bar">
              <label class="field">Pipeline
                <select id="train-pipeline">
                  <option value="qwen_sft" ${defaultPipeline === "qwen_sft" ? "selected" : ""}>Qwen3.5 SFT (GPU LoRA / QLoRA)</option>
                  <option value="codebert" ${defaultPipeline === "codebert" ? "selected" : ""}>CodeBERT vuln classifier</option>
                </select>
              </label>
              <label class="field">SFT config
                <select id="train-sft-config">
                  ${configOptions.map((c) => `<option value="${esc(c.path)}" ${c.path === sft.default_config ? "selected" : ""}>${esc(c.id || c.path)}</option>`).join("") || `<option value="${esc(sft.default_config || "")}">${esc(sft.default_config || "no configs")}</option>`}
                </select>
              </label>
              <label class="field">Device
                <select id="train-device">
                  <option value="auto">auto (prefer GPU)</option>
                  <option value="cuda" ${cudaUnavailable ? "disabled" : ""}>${cudaUnavailable ? "cuda (unavailable)" : "cuda"}</option>
                  <option value="cpu">cpu</option>
                  <option value="mps">mps</option>
                </select>
              </label>
              <label class="field">Epochs
                <input id="train-epochs" type="number" min="1" step="1"
                  value="${esc(sft.default_epochs ?? cfg.epochs ?? 2)}"
                  placeholder="e.g. ${esc(sft.default_epochs ?? cfg.epochs ?? 2)}" aria-describedby="train-epochs-help" />
              </label>
              <label class="field">Smoke max steps
                <input id="train-smoke-steps" type="number" min="1" placeholder="e.g. 2" value="2" />
              </label>
              <label class="field check-inline" id="train-freeze-wrap">
                <input id="train-freeze" type="checkbox" /> Freeze encoder
              </label>
              <button class="btn btn-primary" id="btn-smoke-train" type="button" ${readOnly ? "disabled" : ""}>Run smoke</button>
              <button class="btn btn-danger-quiet" id="btn-full-train" type="button" ${readOnly ? "disabled" : ""}>Start full fine-tune</button>
              <button class="btn btn-danger" id="btn-stop-train" type="button" ${readOnly ? "disabled" : ""}>Stop</button>
            </div>
            ${readOnly ? '<p class="muted tiny">Only administrators can start or stop training.</p>' : ""}
            <p class="muted tiny" id="train-epochs-help">Epoch count applies to both Qwen SFT and CodeBERT. Leave blank only if you want the configured default.</p>
            <div id="train-gpu-stats" class="gpu-stats-panel" style="margin-top:0.9rem">
              ${renderGpuStatsPanel({ gpus, summary: null, sampled_at: null, basePresent: sft.base_model_present, cudaUnavailable })}
            </div>
            ${cudaUnavailable ? `<p class="muted tiny">This console cannot use CUDA. On Docker, switch to the GPU console after any current job finishes.</p>` : ""}
            ${blockers.length ? `<div class="callout" style="margin-top:0.9rem"><p>CodeBERT full run blocked until: ${blockers.map((b) => esc(b)).join("; ")}</p></div>` : ""}
            <details class="details"><summary>CodeBERT training config</summary><pre class="mono">${esc(JSON.stringify(cfg, null, 2))}</pre></details>
            <details class="details"><summary>Qwen SFT launcher</summary><pre class="mono">${esc(JSON.stringify(sft, null, 2))}</pre></details>
          </div>
          <div id="train-live"></div>
          <div class="panel" id="train-log-panel">
            <div class="panel-head"><h2>Raw log</h2><p class="muted tiny">Persists across live metric refreshes. Auto-scrolls only while you stay at the bottom.</p></div>
            <div id="train-log" class="log" style="min-height:160px;max-height:280px"></div>
          </div>
        </div>`;
      bindTrainControls();
      state.trainMounted = true;
      state.trainLogOffset = 0;
      const logEl = $("#train-log");
      if (logEl) {
        logEl.textContent = "";
        logEl.onscroll = () => {
          const nearBottom = logEl.scrollHeight - logEl.scrollTop - logEl.clientHeight < 24;
          state.trainLogStickToBottom = nearBottom;
        };
      }
      const deviceSelect = $("#train-device");
      if (deviceSelect && (detected.cuda_available || s?.gpu_inventory?.cuda_available)) deviceSelect.value = "cuda";
      else if (deviceSelect && detected.device === "mps") deviceSelect.value = "mps";
      const syncPipelineFields = () => {
        const pipeline = $("#train-pipeline")?.value || "qwen_sft";
        const isQwen = pipeline === "qwen_sft";
        const freezeWrap = $("#train-freeze-wrap");
        const sftCfg = $("#train-sft-config");
        if (freezeWrap) freezeWrap.style.display = isQwen ? "none" : "";
        if (sftCfg) sftCfg.disabled = !isQwen;
      };
      $("#train-pipeline")?.addEventListener("change", syncPipelineFields);
      syncPipelineFields();
      if (detected.hint && detected.torch_cpu_only_build) toast(detected.hint);
      refreshGpuStats();
    }
    updateTrainLive();
  }

  function renderGpuStatsPanel({ gpus = [], summary = null, sampled_at = null, basePresent = null, cudaUnavailable = false } = {}) {
    if (!gpus.length) {
      return `<div class="panel-head" style="margin:0 0 0.5rem"><div><h2 style="margin:0">GPU usage</h2><p class="muted tiny">Live host statistics</p></div></div>
        <div class="resource-item"><span>GPUs</span><strong>${cudaUnavailable ? "unavailable" : "detecting…"}</strong></div>
        ${basePresent == null ? "" : `<div class="resource-item" style="margin-top:0.55rem"><span>Qwen base</span><strong>${basePresent ? "present" : "missing"}</strong></div>`}`;
    }
    const cards = gpus.map((g) => gpuStatCard(g)).join("");
    const summaryHtml = summary ? `
      <div class="gpu-summary">
        <div class="gpu-summary-item"><span>Avg util</span><strong>${summary.avg_utilization_percent == null ? "—" : esc(summary.avg_utilization_percent) + "%"}</strong></div>
        <div class="gpu-summary-item"><span>Peak util</span><strong>${summary.max_utilization_percent == null ? "—" : esc(summary.max_utilization_percent) + "%"}</strong></div>
        <div class="gpu-summary-item"><span>Avg VRAM</span><strong>${summary.avg_memory_utilization_percent == null ? "—" : esc(summary.avg_memory_utilization_percent) + "%"}</strong></div>
        <div class="gpu-summary-item"><span>Max temp</span><strong>${summary.max_temperature_c == null ? "—" : esc(summary.max_temperature_c) + "°C"}</strong></div>
        <div class="gpu-summary-item"><span>Power</span><strong>${summary.total_power_watts == null ? "—" : esc(summary.total_power_watts) + " W"}</strong></div>
        <div class="gpu-summary-item"><span>VRAM</span><strong>${summary.memory_used_bytes == null ? "—" : `${esc(formatBytes(summary.memory_used_bytes))} / ${esc(formatBytes(summary.memory_total_bytes))}`}</strong></div>
      </div>` : "";
    return `
      <div class="panel-head" style="margin:0 0 0.55rem">
        <div>
          <h2 style="margin:0">GPU usage</h2>
          <p class="muted tiny">${gpus.length} device${gpus.length === 1 ? "" : "s"}${sampled_at ? ` · updated ${esc(formatClock(sampled_at))}` : ""}</p>
        </div>
        ${basePresent == null ? "" : `<span class="status-chip ${basePresent ? "ok" : "warn"}">base ${basePresent ? "ready" : "missing"}</span>`}
      </div>
      ${summaryHtml}
      <div class="gpu-card-grid">${cards}</div>`;
  }

  function gpuStatCard(gpu) {
    if (!gpu || !gpu.available) {
      return `<div class="gpu-card"><div class="gpu-card-title"><strong>GPU</strong><span class="status-chip muted">unavailable</span></div><p class="muted tiny">${esc(gpu?.reason || "No data")}</p></div>`;
    }
    const util = gpu.utilization_percent;
    const memPct = gpu.memory_utilization_percent ?? (
      gpu.memory?.total_bytes ? Math.round(1000 * (gpu.memory.used_bytes || 0) / gpu.memory.total_bytes) / 10 : null
    );
    const power = gpu.power_watts == null ? "—" : `${fmt(gpu.power_watts, 0)} W${gpu.power_limit_watts != null ? ` / ${fmt(gpu.power_limit_watts, 0)} W` : ""}`;
    return `<div class="gpu-card">
      <div class="gpu-card-title">
        <strong>GPU ${esc(gpu.index ?? "")} · ${esc(gpu.name || "CUDA")}</strong>
        <span class="status-chip ${utilTone(util)}">${util == null ? "util n/a" : `${esc(util)}%`}</span>
      </div>
      <div class="gpu-meter"><span>Compute</span>${thinBar(util)}</div>
      <div class="gpu-meter"><span>VRAM ${memPct == null ? "" : `(${esc(memPct)}%)`}</span>${thinBar(memPct)}</div>
      <div class="gpu-meta">
        <span>Mem ${esc(formatBytes(gpu.memory?.used_bytes))} / ${esc(formatBytes(gpu.memory?.total_bytes))}</span>
        <span>${gpu.temperature_c == null ? "temp n/a" : `${esc(gpu.temperature_c)}°C`}</span>
        <span>${esc(power)}</span>
      </div>
    </div>`;
  }

  function thinBar(pct) {
    if (pct === null || pct === undefined || Number.isNaN(Number(pct))) {
      return `<div class="progress thin muted-bar" role="progressbar" aria-valuetext="unavailable"><span style="width:0%"></span></div>`;
    }
    const width = Math.max(0, Math.min(100, Number(pct)));
    return `<div class="progress thin" role="progressbar" aria-valuenow="${width}" aria-valuemin="0" aria-valuemax="100"><span style="width:${width}%"></span></div>`;
  }

  function utilTone(util) {
    if (util == null) return "muted";
    if (util >= 85) return "run";
    if (util >= 40) return "ok";
    return "muted";
  }

  function formatClock(iso) {
    try {
      const d = new Date(iso);
      if (Number.isNaN(d.getTime())) return iso;
      return d.toLocaleTimeString();
    } catch (_err) {
      return iso;
    }
  }

  async function refreshGpuStats() {
    const host = $("#train-gpu-stats");
    if (!host) return;
    try {
      const data = await api("/api/train/gpus");
      state.gpuStats = data;
      const sft = state.status?.sft_training || {};
      host.innerHTML = renderGpuStatsPanel({
        gpus: data.gpus || [],
        summary: data.summary,
        sampled_at: data.sampled_at,
        basePresent: sft.base_model_present,
        cudaUnavailable: data.cuda_available === false,
      });
    } catch (_err) {
      /* keep last rendered snapshot */
    }
  }

  function applyTrainLogs(logs) {
    const logEl = $("#train-log");
    if (!logEl || !logs) return;
    if (!logs.lines?.length) {
      if (typeof logs.next_offset === "number") state.trainLogOffset = logs.next_offset;
      return;
    }
    const stick = state.trainLogStickToBottom;
    const prefix = logEl.textContent ? "\n" : "";
    logEl.textContent += prefix + logs.lines.join("\n");
    state.trainLogOffset = logs.next_offset;
    if (stick) logEl.scrollTop = logEl.scrollHeight;
  }

  function updateTrainLive() {
    const host = $("#train-live");
    if (!host) return;
    const bundle = state.trainProgress || {};
    const job = bundle.job || {};
    const p = bundle.progress || {};
    const resources = bundle.resources || {};
    const checkpoints = bundle.checkpoints || {};
    const status = p.status || job.status || "idle";
    const preparing = ["preparing", "loading_model", "tokenizing_data"].includes(p.phase);
    const history = state.trainHistory || [];
    const steps = history.filter((h) => h.kind === "step");
    const epochs = history.filter((h) => h.kind === "epoch");
    const events = state.trainEvents || [];

    host.innerHTML = `
      <div class="grid">
        <div class="panel span-8">
          <div class="row between">
            <div>
              <h2>Live job</h2>
              <p class="mono" style="margin:0.2rem 0 0">${esc(job.job_id || p.job_id || "—")}</p>
              <p class="muted" style="margin:0.35rem 0 0">${esc(p.message || "Idle. Start a smoke run or full fine-tune.")}</p>
            </div>
            <span class="status-chip ${statusBadge(status)}">${esc(status)}</span>
          </div>
          <div class="meta-grid">
            <div class="meta-item"><span>Pipeline</span><strong>${esc(p.pipeline || job.pipeline || "codebert")}</strong></div>
            <div class="meta-item"><span>Mode</span><strong>${esc(p.mode || job.mode || "—")}</strong></div>
            <div class="meta-item"><span>Device</span><strong>${esc(p.device || job.device || "—")}${p.nproc || job.nproc ? ` ×${esc(p.nproc || job.nproc)}` : ""}</strong></div>
            <div class="meta-item"><span>Epoch</span><strong>${esc(p.epoch ?? "—")} / ${esc(p.total_epochs ?? "—")}</strong></div>
            <div class="meta-item"><span>Step</span><strong>${esc(p.optimizer_step ?? 0)} / ${esc(p.total_optimizer_steps ?? "—")}</strong></div>
            <div class="meta-item"><span>Batch</span><strong>${esc(p.batch ?? "—")} / ${esc(p.total_batches ?? "—")}</strong></div>
            <div class="meta-item"><span>Samples</span><strong>${esc(p.train_samples ?? "—")} · ${esc(p.validation_samples ?? "—")}</strong></div>
            <div class="meta-item"><span>Elapsed</span><strong>${esc(fmtSec(p.elapsed_seconds))}</strong></div>
            <div class="meta-item"><span>ETA</span><strong>${esc(fmtSec(p.estimated_remaining_seconds))}</strong></div>
            ${p.config || job.config ? `<div class="meta-item"><span>Config</span><strong class="tiny mono">${esc(p.config || job.config)}</strong></div>` : ""}
          </div>
          <p class="muted tiny">Overall progress</p>
          ${progressBar(p.overall_progress, preparing && (p.overall_progress === null || p.overall_progress === undefined))}
          <p class="muted tiny">Epoch progress</p>
          ${progressBar(p.epoch_progress, preparing && (p.epoch_progress === null || p.epoch_progress === undefined))}
        </div>
        <div class="panel span-4">
          <div class="panel-head"><h2>Checkpoints</h2></div>
          ${checkpointBlock(checkpoints.best, "best.pt", "Best")}
          ${checkpointBlock(checkpoints.last, "last.pt", "Last")}
          <p class="muted tiny">Pretrained CodeBERT is never overwritten.</p>
        </div>
      </div>
      <div class="page-section">
        <div class="section-head"><div><h2 class="section-title" style="margin:0">Live metrics</h2></div></div>
        <div class="metric-grid">
          ${metricCard("Step loss (accum window)", fmt(p.step_train_loss ?? p.train_loss))}
          ${metricCard("Epoch mean train loss", fmt(p.epoch_mean_train_loss))}
          ${metricCard("Val loss", fmt(p.validation_loss))}
          ${metricCard("Val accuracy", fmt(p.validation_accuracy))}
          ${metricCard("Val precision", fmt(p.validation_precision))}
          ${metricCard("Val recall", fmt(p.validation_recall))}
          ${metricCard("Val F1", fmt(p.validation_f1))}
          ${metricCard("Val macro F1", fmt(p.validation_macro_f1))}
          ${metricCard("Learning rate", fmt(p.learning_rate, 6))}
          ${metricCard("Best val macro F1", fmt(p.best_validation_macro_f1))}
        </div>
      </div>
      <div class="grid">
        <div class="panel span-6"><h2>Step loss (accumulation window)</h2><p class="muted tiny">Mean batch loss over the current gradient-accumulation window — not a cumulative run average.</p>${lineChart([{ name: "step_loss", y: "train_loss", color: "#0f766e", data: steps }], { xKey: "optimizer_step", yLabel: "step loss" })}</div>
        <div class="panel span-6"><h2>Epoch mean train / validation loss</h2>${lineChart([
          { name: "epoch_mean_train", y: "train_loss", color: "#0f766e", data: epochs },
          { name: "validation", y: "validation_loss", color: "#b54708", data: epochs.map((e) => ({ epoch: e.epoch, validation_loss: e.validation_loss ?? e.validation?.loss })) },
        ], { xKey: "epoch", yLabel: "loss" })}</div>
        <div class="panel span-6"><h2>Validation accuracy</h2>${lineChart([{ name: "accuracy", y: "accuracy", color: "#115e59", data: epochs.map((e) => ({ epoch: e.epoch, accuracy: e.validation?.accuracy })) }], { xKey: "epoch", yLabel: "acc" })}</div>
        <div class="panel span-6"><h2>Validation F-scores</h2>${lineChart([
          { name: "precision", y: "precision", color: "#0f766e", data: epochs.map((e) => ({ epoch: e.epoch, precision: e.validation?.precision })) },
          { name: "recall", y: "recall", color: "#b54708", data: epochs.map((e) => ({ epoch: e.epoch, recall: e.validation?.recall })) },
          { name: "f1", y: "f1", color: "#1d4ed8", data: epochs.map((e) => ({ epoch: e.epoch, f1: e.validation?.f1 })) },
          { name: "macro_f1", y: "macro_f1", color: "#0f766e", data: epochs.map((e) => ({ epoch: e.epoch, macro_f1: e.validation?.macro_f1 })) },
        ], { xKey: "epoch", yLabel: "score" })}</div>
        <div class="panel span-6"><h2>Learning rate</h2>${lineChart([{ name: "lr", y: "learning_rate", color: "#334155", data: steps.length ? steps : epochs }], { xKey: steps.length ? "optimizer_step" : "epoch", yLabel: "lr" })}</div>
        <div class="panel span-6">
          <h2>Resources</h2>
          <div class="resource-grid">
            <div class="resource-item"><span>CPU</span><strong>${resources.cpu_percent == null ? "unavailable" : esc(resources.cpu_percent) + "%"}</strong></div>
            <div class="resource-item"><span>RAM</span><strong>${resources.ram ? `${esc(resources.ram.percent)}%` : "unavailable"}</strong></div>
            <div class="resource-item"><span>MPS</span><strong>${esc(resourceMpsText(resources.mps))}</strong></div>
            <div class="resource-item"><span>Batch / seq</span><strong>${esc(p.batch_size ?? "—")} / ${esc(p.max_sequence_length ?? "—")}</strong></div>
            <div class="resource-item"><span>Epochs</span><strong>${esc(p.total_epochs ?? job.epochs ?? "—")}</strong></div>
          </div>
          <div style="margin-top:0.75rem">
            ${renderGpuStatsPanel({
              gpus: resources.gpus || state.gpuStats?.gpus || [],
              summary: resources.gpu_summary || state.gpuStats?.summary || null,
              sampled_at: resources.sampled_at || state.gpuStats?.sampled_at || null,
            })}
          </div>
        </div>
      </div>
      <div class="panel">
        <div class="panel-head"><h2>Activity timeline</h2></div>
        <ol class="timeline">
          ${events.slice().reverse().slice(0, 40).map((ev) => `<li><span class="mono tiny">${esc(ev.timestamp || "")}</span><strong>${esc(ev.event)}</strong></li>`).join("") || `<li><span class="muted">No events yet.</span><span></span></li>`}
        </ol>
      </div>`;
  }

  function statusBadge(status) {
    if (["completed", "succeeded"].includes(status)) return "ok";
    if (["failed", "abandoned"].includes(status)) return "bad";
    if (["running", "training", "validating", "preparing", "stopping", "saving_checkpoint"].includes(status)) return "run";
    if (["cancelled"].includes(status)) return "warn";
    return "muted";
  }

  function checkpointBlock(meta, label, kind) {
    if (!meta || !meta.present) {
      return `<div class="ckpt"><div class="ckpt-title"><strong>${esc(label)}</strong><span class="status-chip muted">absent</span></div><p class="muted tiny">Not created yet.</p></div>`;
    }
    const cm = meta.checkpoint_metadata || {};
    return `<div class="ckpt">
      <div class="ckpt-title"><strong>${esc(label)}</strong><span class="status-chip ${kind === "Best" ? "ok" : "muted"}">${esc(kind || "checkpoint")}</span></div>
      <p class="tiny mono">${esc(meta.path)}</p>
      <p class="tiny muted">size ${esc(formatBytes(meta.size_bytes))} · ${esc(meta.modified_at || "")}</p>
      <p class="tiny">epoch ${esc(cm.epoch ?? meta.reported_epoch ?? "—")} · macro F1 ${esc(fmt(cm.validation_macro_f1 ?? meta.reported_score))}</p>
    </div>`;
  }

  function formatBytes(n) {
    if (n == null) return "—";
    const units = ["B", "KB", "MB", "GB"];
    let v = Number(n);
    let i = 0;
    while (v >= 1024 && i < units.length - 1) { v /= 1024; i += 1; }
    return `${v.toFixed(i ? 1 : 0)} ${units[i]}`;
  }

  function resourceGpuText(gpu) {
    if (!gpu) return "unavailable";
    if (!gpu.available) return gpu.reason || "unavailable";
    const util = gpu.utilization_percent == null ? "util unavailable" : `${gpu.utilization_percent}% util`;
    const mem = gpu.memory ? `${formatBytes(gpu.memory.used_bytes)} / ${formatBytes(gpu.memory.total_bytes)}` : "memory unavailable";
    return `${gpu.name || "CUDA"} · ${util} · ${mem}`;
  }

  function resourceMpsText(mps) {
    if (!mps) return "unavailable";
    if (!mps.available) return mps.reason || "unavailable";
    return mps.reason || "available";
  }

  function openTrainConfirm() {
    const dialog = $("#confirm-train");
    dialog.returnValue = "";
    dialog.showModal();
    const onClose = () => {
      dialog.removeEventListener("close", onClose);
      if (dialog.returnValue === "confirm") startTrain({ smoke: false });
    };
    dialog.addEventListener("close", onClose);
  }

  async function startTrain({ smoke }) {
    const device = $("#train-device")?.value || "auto";
    const pipeline = $("#train-pipeline")?.value || "qwen_sft";
    const config = $("#train-sft-config")?.value || null;
    const freeze = pipeline === "codebert" && !!$("#train-freeze")?.checked;
    const epochField = $("#train-epochs");
    const epochs = epochField?.value ? Number(epochField.value) : null;
    if (epochField?.validity.badInput || (epochs !== null && (!Number.isSafeInteger(epochs) || epochs < 1))) {
      toast("Epochs must be a positive whole number");
      epochField?.focus();
      return;
    }
    let max_steps = null;
    if (smoke) {
      const raw = $("#train-smoke-steps")?.value;
      max_steps = raw ? Number(raw) : 2;
      if (!Number.isFinite(max_steps) || max_steps < 1) {
        toast("Smoke max steps must be a positive integer");
        return;
      }
    }
    try {
      const body = { confirm: true, freeze_encoder: freeze, max_steps, device, pipeline };
      if (epochs !== null) body.epochs = epochs;
      if (pipeline === "qwen_sft" && config) body.config = config;
      await api("/api/train/start", {
        method: "POST",
        body: JSON.stringify(body),
      });
      state.trainLogOffset = 0;
      state.eventOffset = 0;
      state.trainLogStickToBottom = true;
      const logEl = $("#train-log");
      if (logEl) logEl.textContent = "";
      toast(smoke ? `${pipeline} smoke started` : `${pipeline} full fine-tune started`);
      await refreshTrainDashboard();
      schedulePoll();
    } catch (err) {
      toast(err.message);
    }
  }

  function pickModelMetrics(protocol, { allowMajority = false } = {}) {
    if (!protocol) return null;
    for (const key of ["codebert_finetuned", "codebert_trained_head"]) {
      const block = protocol[key];
      if (block && block.status === "scored" && (block.samples != null || block.macro_f1 != null)) {
        return { ...block, _source: key };
      }
    }
    if (!allowMajority) return null;
    const majority = protocol.majority_class_baseline;
    if (majority && majority.status !== "not_run" && majority.samples != null && majority.accuracy != null) {
      return { ...majority, _source: "majority_class_baseline" };
    }
    return null;
  }

  function protocolKindLabel(name) {
    const map = {
      in_domain: "In-domain evaluation",
      cross_project: "Cross-project evaluation",
      external_juliet: "External dataset evaluation (Juliet)",
      language_slice: "Language slices (not LOLO)",
      cross_language: "Language slices (not LOLO)",
      lolo: "True leave-one-language-out",
    };
    return map[name] || name;
  }

  function oneClassWarning(model) {
    if (!model) return "";
    const preds = model.predicted_label_counts || {};
    const oneClass = model.one_class_prediction
      || ((preds.secure || 0) === 0 && (preds.vulnerable || 0) > 0)
      || ((preds.vulnerable || 0) === 0 && (preds.secure || 0) > 0)
      || (model.true_negative === 0 && model.false_negative === 0)
      || (model.true_positive === 0 && model.false_positive === 0);
    if (!oneClass) return "";
    return `<div class="callout" style="border-color:var(--danger);background:var(--danger-soft)"><p><strong>One-class prediction warning.</strong> At the applied threshold the model predicted only one class. Accuracy and F1 can be misleading; inspect ROC-AUC, PR-AUC, and class-wise recall.</p></div>`;
  }

  function protocolMetricsGrid(model) {
    if (!model) return "";
    const secureRecall = model.secure_recall ?? model.specificity;
    const vulnRecall = model.vulnerable_recall ?? model.recall;
    const labels = model.label_counts || {};
    const preds = model.predicted_label_counts || {
      secure: (model.true_negative || 0) + (model.false_negative || 0),
      vulnerable: (model.true_positive || 0) + (model.false_positive || 0),
    };
    return `<div class="metric-grid">
      ${metricCard("Secure-class recall", fmt(secureRecall))}
      ${metricCard("Vulnerable-class recall", fmt(vulnRecall))}
      ${metricCard("False positives", model.false_positive ?? "—")}
      ${metricCard("False negatives", model.false_negative ?? "—")}
      ${metricCard("ROC-AUC", fmt(model.roc_auc))}
      ${metricCard("PR-AUC", fmt(model.pr_auc ?? model.average_precision))}
      ${metricCard("Class dist. secure", labels.secure ?? "—")}
      ${metricCard("Class dist. vuln", labels.vulnerable ?? "—")}
      ${metricCard("Pred dist. secure", preds.secure ?? "—")}
      ${metricCard("Pred dist. vuln", preds.vulnerable ?? "—")}
      ${metricCard("Macro F1", fmt(model.macro_f1))}
      ${metricCard("Precision", fmt(model.precision))}
      ${metricCard("FPR", fmt(model.false_positive_rate))}
      ${metricCard("FNR", fmt(model.false_negative_rate))}
      ${metricCard("Accuracy", fmt(model.accuracy))}
      ${metricCard("MCC", fmt(model.mcc))}
    </div>`;
  }

  function externalProtocolBanner(block, model) {
    if (!block) return "";
    const roc = model?.roc_auc;
    const tn = model?.true_negative;
    const warn = model && (roc != null && Number(roc) < 0.5 || tn === 0 || model.one_class_prediction);
    const style = warn
      ? "border-color:var(--danger);background:var(--danger-soft)"
      : "border-color:var(--warn);background:var(--warn-soft)";
    return `<div class="callout" style="${style}">
      <p><strong>External Juliet evaluation</strong> — held-out synthetic suite. Not used for training or threshold selection.</p>
      <p class="tiny">Samples ${esc(block.samples ?? model?.samples ?? "—")} · FP ${esc(model?.false_positive ?? "—")} · FN ${esc(model?.false_negative ?? "—")} · TN ${esc(model?.true_negative ?? "—")} · ROC-AUC ${esc(fmt(model?.roc_auc))} · PR-AUC ${esc(fmt(model?.pr_auc ?? model?.average_precision))} · secure recall ${esc(fmt(model?.secure_recall ?? model?.specificity))} · vuln recall ${esc(fmt(model?.vulnerable_recall ?? model?.recall))}</p>
      ${roc != null && Number(roc) < 0.5 ? `<p class="tiny"><strong>Warning:</strong> ROC-AUC below 0.5 indicates inverted ranking vs labels (distribution-shift failure). Do not flip labels to inflate metrics.</p>` : ""}
      ${tn === 0 ? `<p class="tiny"><strong>Warning:</strong> True negatives are zero — every secure sample was predicted vulnerable at the applied threshold.</p>` : ""}
      ${oneClassWarning(model)}
    </div>`;
  }

  function loloPlanHtml(lolo) {
    const experiments = lolo?.experiments || lolo || null;
    if (!experiments || typeof experiments !== "object") {
      return `<div class="callout"><p>No LOLO plan loaded in evaluation results. Run <span class="mono">python -m src.training.cross_language_lolo --plan-only</span>. Language slices above are not LOLO.</p></div>`;
    }
    const entries = experiments.experiments ? Object.entries(experiments.experiments) : Object.entries(experiments);
    return `<div class="table-wrap"><table><thead><tr><th>held-out</th><th>status</th><th>train n</th><th>eval n</th><th>note</th></tr></thead><tbody>
      ${entries.map(([lang, block]) => `<tr><td>${esc(lang)}</td><td>${esc(block.status || "—")}</td><td>${esc(block.train_samples ?? "—")}</td><td>${esc(block.eval_samples ?? "—")}</td><td class="tiny">${esc(block.note || (block.assessment?.reasons || []).join("; ") || "")}</td></tr>`).join("")}
    </tbody></table></div>`;
  }

  function protocolCardHtml(name, block) {
    if (!block) return "";
    if (name === "cross_language" || name === "language_slice") {
      return `<div class="protocol-card"><h3>${esc(protocolKindLabel(name))}</h3>
        <p class="muted tiny">Not leave-one-language-out.</p>
        <ul class="list-plain">${Object.entries(block).map(([lang, b]) => `<li>${esc(lang)}: ${esc(b.status || b.dashboard_status || "—")} · ${esc(b.samples ?? b.assessment?.records ?? "—")} samples · ${esc((b.assessment?.reasons || []).join("; ") || "")}</li>`).join("")}</ul></div>`;
    }
    if (name === "lolo") {
      return `<div class="protocol-card"><h3>${esc(protocolKindLabel(name))}</h3>${loloPlanHtml(block)}</div>`;
    }
    const m = pickModelMetrics(block);
    const external = name === "external_juliet";
    return `<div class="protocol-card">
      <h3>${esc(protocolKindLabel(name))}</h3>
      <p>${esc(block.dashboard_status || block.status || "—")} · samples ${esc(block.samples ?? m?.samples ?? "—")}</p>
      <p class="muted">${esc((block.assessment?.reasons || []).join("; ") || "")}</p>
      ${external ? externalProtocolBanner(block, m) : ""}
      ${oneClassWarning(m)}
      ${m ? protocolMetricsGrid(m) : `<p class="muted tiny">No fine-tuned metrics.</p>`}
      ${m ? confusionMatrixHtml(m) : ""}
    </div>`;
  }

  function freshnessBanner(freshness) {
    if (!freshness) return "";
    const stale = !!freshness.stale;
    return `<div class="callout" style="${stale ? "border-color:var(--warn);background:var(--warn-soft)" : ""}">
      <p><strong>${stale ? "Evaluation required — model or dataset changed." : "Evaluation freshness"}</strong></p>
      <p class="tiny">Train job: <span class="mono">${esc(freshness.latest_training_job_id || "—")}</span></p>
      <p class="tiny">Checkpoint SHA-256: <span class="mono">${esc(freshness.latest_checkpoint_sha256 || "—")}</span></p>
      <p class="tiny">Evaluation ID: <span class="mono">${esc(freshness.latest_evaluation_id || "—")}</span> · ${esc(freshness.evaluated_at || "not evaluated")}</p>
      <p class="tiny">Dataset manifest: <span class="mono">${esc(freshness.dataset_manifest_sha256 || "—")}</span></p>
      <p class="tiny">${esc(freshness.message || "")}</p>
    </div>`;
  }

  function renderEvaluate() {
    const root = $("#view-evaluate");
    if (!state.evalMounted) {
      const readOnly = !state.openAccess && !["researcher", "admin"].includes(state.role);
      root.innerHTML = `
        <div class="stack">
          <div class="panel">
            <div class="panel-head">
              <div>
                <h2>Evaluation controls</h2>
                <p class="muted tiny">Protocols stay separate. Test data is never used for training.</p>
              </div>
            </div>
            <div class="action-bar">
              <label class="field">Device
                <select id="eval-device"><option value="auto">auto</option><option value="cpu">cpu</option><option value="cuda">cuda</option></select>
              </label>
              <button class="btn btn-primary" id="btn-eval-run" type="button" ${readOnly ? "disabled" : ""}>Run evaluation</button>
              <button class="btn btn-ghost" id="btn-eval-refresh" type="button">Refresh latest</button>
            </div>
            ${readOnly ? '<p class="muted tiny">Only researchers and administrators can run evaluations.</p>' : ""}
            <p id="eval-job-status" class="muted" style="margin:0.75rem 0 0.5rem"></p>
            <div id="eval-log" class="log" style="min-height:100px;max-height:160px"></div>
          </div>
          <div class="tabs" id="eval-tabs" role="tablist" aria-label="Evaluation sections">
            ${["overview","metrics","confusion","curves","language","cwe","calibration","threshold","stats","protocols","details"].map((t) =>
              `<button type="button" class="tab ${state.evalTab === t ? "is-active" : ""}" data-eval-tab="${t}" role="tab" aria-selected="${state.evalTab === t ? "true" : "false"}">${esc(t)}</button>`).join("")}
          </div>
          <div id="eval-body" class="panel"></div>
        </div>`;
      $("#btn-eval-run").onclick = async () => {
        try {
          await api("/api/evaluate/run", { method: "POST", body: JSON.stringify({ device: $("#eval-device").value }) });
          state.evalLogOffset = 0;
          state.evalJobStatus = "running";
          schedulePoll();
          toast("Evaluation started");
        } catch (err) { toast(err.message); }
      };
      $("#btn-eval-refresh").onclick = () => loadEvalLatest(true);
      $("#eval-tabs").onclick = (ev) => {
        const btn = ev.target.closest("[data-eval-tab]");
        if (!btn) return;
        state.evalTab = btn.dataset.evalTab;
        document.querySelectorAll("#eval-tabs .tab").forEach((el) => {
          const active = el === btn;
          el.classList.toggle("is-active", active);
          el.setAttribute("aria-selected", active ? "true" : "false");
        });
        renderEvalBody();
      };
      state.evalMounted = true;
      loadEvalLatest(true);
    }
    renderEvalBody();
  }

  function renderEvalBody() {
    const body = $("#eval-body");
    if (!body) return;
    const latest = state.evalLatest;
    const freshness = latest?.freshness || state.status?.evaluation_freshness;
    if (!latest || !latest.present) {
      body.innerHTML = `${freshnessBanner(freshness)}${emptyState("No evaluation yet", latest?.message || "Run evaluation to populate metrics, curves, and protocol reports.")}`;
      return;
    }
    const protocols = latest.results?.protocols || {};
    const inDomain = protocols.in_domain || {};
    const model = pickModelMetrics(inDomain, { allowMajority: false });
    const majority = inDomain.majority_class_baseline;
    if (state.evalTab === "overview") {
      const recall = model?.recall;
      const lowRecall = recall != null && Number(recall) < 0.5;
      const identity = latest.model_identity || latest.results?.model_identity || {};
      const thr = latest.results?.classification_threshold || {};
      const external = protocols.external_juliet || {};
      const externalModel = pickModelMetrics(external, { allowMajority: false });
      body.innerHTML = `
        ${freshnessBanner(freshness)}
        ${externalProtocolBanner(external, externalModel)}
        <div class="panel-head">
          <div>
            <h2>In-domain overview</h2>
            <p class="muted tiny">Status ${esc(inDomain.dashboard_status || inDomain.status || "—")} · samples ${esc(inDomain.samples ?? "—")} · protocol <strong>in_domain</strong> (not external / not LOLO)</p>
            <p class="tiny mono">Eval ${esc(latest.evaluation_id || latest.results?.evaluation_id || "—")} · ckpt ${esc(latest.checkpoint_sha256 || latest.results?.checkpoint_sha256 || "—")}</p>
            <p class="tiny muted">Train job ${esc(identity.training_job_id || freshness?.latest_training_job_id || "—")} · threshold ${esc(thr.threshold ?? 0.5)} (${esc(thr.criterion || thr.source || "default")})</p>
          </div>
          ${model ? `<span class="status-chip ${model._source === "codebert_finetuned" ? "ok" : "muted"}">${esc(model._source || "model")}</span>` : `<span class="status-chip warn">finetuned not scored</span>`}
        </div>
        ${lowRecall ? `<div class="callout" style="border-color:var(--danger);background:var(--danger-soft)"><p><strong>Low vulnerability recall.</strong> The model misses many vulnerable samples (recall ${esc(fmt(recall))}). Do not judge this model by accuracy alone.</p></div>` : ""}
        ${oneClassWarning(model)}
        ${model ? protocolMetricsGrid(model)
          : `<div class="callout"><p>${esc(inDomain.codebert_finetuned?.reason || "Fine-tuned metrics unavailable. Majority baseline is shown separately and is not a fine-tuned result.")}</p></div>`}
        ${model ? `<div class="panel-head" style="margin-top:1rem"><h2>Confusion matrix</h2></div>${confusionMatrixHtml(model)}` : ""}
        ${majority && majority.status !== "not_run" ? `<details class="details" style="margin-top:1rem"><summary>Majority-class baseline (not the fine-tuned model)</summary><div class="metric-grid">${metricCard("Macro F1", fmt(majority.macro_f1))}${metricCard("Accuracy", fmt(majority.accuracy))}${metricCard("Recall", fmt(majority.recall))}</div></details>` : ""}`;
      return;
    }
    if (state.evalTab === "metrics") {
      const shown = model || pickModelMetrics(inDomain, { allowMajority: true });
      body.innerHTML = shown
        ? `${shown._source === "majority_class_baseline" ? `<div class="callout"><p>Showing majority-class baseline — not a fine-tuned result.</p></div>` : ""}<div class="table-wrap"><table><tbody>
            ${Object.entries(shown).filter(([k, v]) => typeof v !== "object").map(([k, v]) => `<tr><th>${esc(String(k).replaceAll("_", " "))}</th><td>${esc(fmt(v))}</td></tr>`).join("")}
          </tbody></table></div>`
        : emptyState("No metrics", "N/A");
      return;
    }
    if (state.evalTab === "confusion") {
      body.innerHTML = `<div class="panel-head"><h2>Confusion matrix</h2></div>${confusionMatrixHtml(model)}`;
      return;
    }
    if (state.evalTab === "curves") {
      body.innerHTML = curvesHtml(model);
      return;
    }
    if (state.evalTab === "language") {
      const slices = latest.results?.protocols?.language_slice || latest.results?.protocols?.cross_language || {};
      const lolo = latest.results?.protocols?.lolo || latest.lolo_plan || null;
      body.innerHTML = `<div class="panel-head"><h2>Language slices (not LOLO)</h2>
        <p class="muted tiny">These scores come from a multilingual-trained checkpoint evaluated on language subsets. They are <strong>not</strong> leave-one-language-out results.</p></div>
        ${languageSliceTable(slices)}
        <div class="panel-head" style="margin-top:1rem"><h2>True LOLO experiments</h2>
          <p class="muted tiny">LOLO requires excluding the held-out language from train/validation, training a separate checkpoint, and evaluating only that language.</p></div>
        ${loloPlanHtml(lolo)}
        <div class="panel-head" style="margin-top:1rem"><h2>In-domain per-language metrics</h2></div>
        ${groupTableHtml(model?.per_language, "language")}`;
      return;
    }
    if (state.evalTab === "cwe") {
      body.innerHTML = `<div class="panel-head"><h2>Per-CWE performance</h2></div>${groupTableHtml(model?.per_cwe, "cwe")}`;
      const sortEl = $("#cwe-sort");
      if (sortEl) {
        sortEl.onchange = () => {
          state.cweSort = sortEl.value;
          renderEvalBody();
        };
      }
      return;
    }
    if (state.evalTab === "calibration") {
      body.innerHTML = `<div class="panel-head"><h2>Calibration</h2></div>${calibrationHtml(model?.calibration)}`;
      return;
    }
    if (state.evalTab === "threshold") {
      const thr = latest.results?.classification_threshold || {};
      const cal = state.evalThreshold || null;
      body.innerHTML = `
        <div class="panel-head"><h2>Operating threshold</h2>
          <p class="muted tiny">Test evaluation applies a fixed threshold. Selection must use validation only.</p>
        </div>
        <div class="metric-grid">
          ${metricCard("Applied threshold", thr.threshold ?? 0.5)}
          ${metricCard("Criterion", thr.criterion || thr.source || "default")}
          ${metricCard("Source", thr.source || "—")}
        </div>
        ${cal ? `<h3 style="margin-top:1rem">Validation calibration selections</h3>
          <ul class="list-plain">
            ${Object.entries(cal.selections || {}).map(([name, row]) => `<li><strong>${esc(name)}</strong>: thr=${esc(row.threshold ?? "—")} P=${esc(fmt(row.precision))} R=${esc(fmt(row.recall))} F1=${esc(fmt(row.f1))} FNR=${esc(fmt(row.false_negative_rate))} FPR=${esc(fmt(row.false_positive_rate))} ${row.status === "unavailable" ? esc(row.reason || "unavailable") : ""}</li>`).join("")}
          </ul>
          <p class="muted tiny">${esc(cal.note || "")}</p>`
          : `<div class="callout"><p>Run <span class="mono">python -m src.training.threshold_calibration</span> to generate validation threshold curves. Test data is never used for selection.</p></div>`}`;
      return;
    }
    if (state.evalTab === "stats") {
      const boot = model?.bootstrap_macro_f1 || {};
      const comps = latest.results?.comparisons || [];
      body.innerHTML = `
        <div class="panel-head"><h2>Statistical analysis</h2></div>
        <div class="metric-grid">
          ${metricCard("Point macro F1", fmt(boot.point))}
          ${metricCard("CI low", fmt(boot.low))}
          ${metricCard("CI high", fmt(boot.high))}
          ${metricCard("Resamples", boot.resamples ?? "N/A")}
          ${metricCard("Seed", boot.seed ?? "N/A")}
        </div>
        <h3 style="margin-top:1rem">McNemar comparisons</h3>
        <ul class="list-plain">${comps.map((c) => `<li>${esc(c.protocol || "")}: ${esc(c.first || "")} vs ${esc(c.second || "")} — ${esc(c.status)}${c.p_value != null ? ` p=${esc(fmt(c.p_value))}` : ""}${c.reason ? ` (${esc(c.reason)})` : ""}</li>`).join("") || "<li class='muted'>None</li>"}</ul>`;
      return;
    }
    if (state.evalTab === "protocols") {
      const order = ["in_domain", "cross_project", "external_juliet", "language_slice", "cross_language", "lolo"];
      const names = [...new Set([...order, ...Object.keys(protocols)])];
      body.innerHTML = `
        <div class="callout"><p><strong>Protocol legend.</strong> In-domain = same distribution test. Cross-project = held-out repositories. External = Juliet suite (not used for training or threshold selection). Language slices ≠ LOLO. True LOLO needs a separate held-out-language retrain.</p></div>
        ${names.map((name) => protocolCardHtml(name, protocols[name])).join("") || emptyState("No protocols", "No protocol results found.")}`;
      return;
    }
    body.innerHTML = `<pre class="mono" style="white-space:pre-wrap;margin:0">${esc(JSON.stringify({ model_selection: latest.results?.model_selection, comparisons: latest.results?.comparisons }, null, 2))}</pre>`;
  }

  function confusionMatrixHtml(model) {
    if (!model) return emptyState("No matrix", "Confusion matrix unavailable.");
    const tn = model.true_negative, fp = model.false_positive, fn = model.false_negative, tp = model.true_positive;
    const total = (tn || 0) + (fp || 0) + (fn || 0) + (tp || 0) || 1;
    return `<div class="cm">
      <div class="cm-axis"></div><div class="cm-axis">Pred Secure</div><div class="cm-axis">Pred Vulnerable</div>
      <div class="cm-axis">Actual Secure</div><div class="cm-cell">${esc(tn)}<span>${esc(((tn || 0) / total * 100).toFixed(1))}%</span></div><div class="cm-cell">${esc(fp)}<span>${esc(((fp || 0) / total * 100).toFixed(1))}%</span></div>
      <div class="cm-axis">Actual Vulnerable</div><div class="cm-cell">${esc(fn)}<span>${esc(((fn || 0) / total * 100).toFixed(1))}%</span></div><div class="cm-cell">${esc(tp)}<span>${esc(((tp || 0) / total * 100).toFixed(1))}%</span></div>
    </div>`;
  }

  function curvesHtml(model) {
    const curves = model?.probability_curves;
    if (!curves || curves.status !== "computed") {
      return emptyState("Curves unavailable", curves?.reason || "ROC/PR unavailable.");
    }
    const roc = (curves.roc_curve?.fpr || []).map((fpr, i) => ({ x: fpr, y: curves.roc_curve.tpr[i] }));
    const pr = (curves.pr_curve?.recall || []).map((recall, i) => ({ x: recall, y: curves.pr_curve.precision[i] }));
    return `<div class="grid">
      <div class="span-6"><h3>ROC (AUC ${esc(fmt(curves.roc_auc))})</h3>${lineChart([{ name: "ROC", y: "y", color: "#0f766e", data: roc }], { xKey: "x", yLabel: "TPR" })}</div>
      <div class="span-6"><h3>PR (AP ${esc(fmt(curves.average_precision))})</h3>${lineChart([{ name: "PR", y: "y", color: "#b54708", data: pr }], { xKey: "x", yLabel: "Precision" })}<p class="muted tiny">Prevalence baseline ${esc(fmt(curves.positive_prevalence))}</p></div>
    </div>`;
  }

  function groupTableHtml(group, kind) {
    if (!group) return emptyState("No group metrics", "N/A");
    let rows = Object.entries(group).map(([key, metrics]) => {
      const secure = (metrics.true_negative || 0) + (metrics.false_positive || 0);
      const vulnerable = (metrics.true_positive || 0) + (metrics.false_negative || 0);
      return {
        key,
        samples: metrics.samples || 0,
        secure,
        vulnerable,
        accuracy: metrics.accuracy,
        precision: metrics.precision,
        recall: metrics.recall,
        f1: metrics.f1,
        macro_f1: metrics.macro_f1,
        fpr: metrics.false_positive_rate,
        fp: metrics.false_positive,
        fn: metrics.false_negative,
        note: (metrics.samples || 0) < 10 ? "insufficient samples" : "",
      };
    });
    if (kind === "cwe") {
      const sortKey = state.cweSort || "samples";
      rows = rows.slice().sort((a, b) => {
        if (sortKey === "cwe") return String(a.key).localeCompare(String(b.key));
        const av = a[sortKey];
        const bv = b[sortKey];
        if (av == null && bv == null) return 0;
        if (av == null) return 1;
        if (bv == null) return -1;
        return Number(bv) - Number(av);
      });
    }
    const display = rows.map((row) => ({
      [kind]: row.key,
      samples: row.samples,
      secure: row.secure,
      vulnerable: row.vulnerable,
      accuracy: fmt(row.accuracy),
      precision: fmt(row.precision),
      recall: fmt(row.recall),
      f1: fmt(row.f1),
      macro_f1: fmt(row.macro_f1),
      fpr: fmt(row.fpr),
      fp: row.fp,
      fn: row.fn,
      note: row.note,
    }));
    const sortControls = kind === "cwe"
      ? `<label class="field" style="max-width:12rem;margin-bottom:0.75rem">Sort CWE by
          <select id="cwe-sort">
            ${["cwe","samples","f1","recall","fpr"].map((k) => `<option value="${k}" ${state.cweSort === k || (!state.cweSort && k === "samples") ? "selected" : ""}>${k}</option>`).join("")}
          </select>
        </label>`
      : "";
    return `${sortControls}${tableFromRows(display)}`;
  }

  function languageSliceTable(slices) {
    const rows = Object.entries(slices || {}).map(([lang, block]) => {
      const ft = block.codebert_finetuned || {};
      return {
        language: lang,
        status: block.dashboard_status || (ft.status === "scored" ? "EVALUATED" : block.status === "insufficient_data" ? "INSUFFICIENT_DATA" : "NOT_EVALUATED"),
        samples: block.samples,
        vulnerable: block.vulnerable_samples ?? "—",
        secure: block.secure_samples ?? "—",
        synthetic: block.synthetic_samples ?? "—",
        non_synthetic: block.non_synthetic_samples ?? "—",
        precision: fmt(ft.precision),
        recall: fmt(ft.recall),
        f1: fmt(ft.f1),
        reason: block.assessment_reason || (block.assessment?.reasons || []).join("; ") || ft.reason || "",
      };
    });
    return rows.length ? tableFromRows(rows) : emptyState("No language slices", "No cross-language slice report available.");
  }

  function calibrationHtml(cal) {
    if (!cal || cal.ece == null) return emptyState("Calibration unavailable", "ECE and reliability bins are not available for this result.");
    const bins = (cal.bin_counts || []).map((b, i) => ({ x: i + 1, accuracy: b.accuracy, confidence: b.confidence }));
    return `<p class="muted">ECE ${esc(fmt(cal.ece))} · bins ${esc(cal.bins)}</p>
      ${lineChart([
        { name: "accuracy", y: "accuracy", color: "#0f766e", data: bins },
        { name: "confidence", y: "confidence", color: "#b54708", data: bins },
      ], { xKey: "x", yLabel: "rate" })}`;
  }

  async function loadEvalLatest(forceRender) {
    try {
      state.evalLatest = await api("/api/evaluate/latest");
      try {
        state.evalThreshold = await api("/api/evaluate/threshold");
      } catch (_) {
        state.evalThreshold = null;
      }
      if (forceRender || state.view === "evaluate") renderEvalBody();
    } catch (err) {
      toast(err.message);
    }
  }

  function experimentCompareRows(details) {
    return details.map((detail) => {
      const progress = detail.progress || {};
      const summary = detail.summary || {};
      const epochs = (detail.history || []).filter((h) => h.kind === "epoch");
      const last = epochs[epochs.length - 1] || {};
      const val = last.validation || {};
      return {
        job_id: detail.job_id,
        duration_s: summary.duration_seconds ?? progress.elapsed_seconds,
        epochs: epochs.length || progress.epoch || summary.epochs,
        best_val_macro_f1: summary.best_validation_macro_f1 ?? progress.best_validation_macro_f1,
        val_recall: progress.validation_recall ?? val.recall,
        val_precision: progress.validation_precision ?? val.precision,
        false_negatives: val.false_negative ?? progress.validation_false_negatives,
        in_domain_macro_f1: summary.in_domain_macro_f1 ?? "—",
        cross_project_macro_f1: summary.cross_project_macro_f1 ?? "—",
        note: "Eval comparison only when protocols and test records match.",
      };
    });
  }

  function renderExperiments() {
    const root = $("#view-experiments");
    const rows = state.experiments || [];
    root.innerHTML = `
      <div class="stack">
        <div class="split-pane">
          <div class="panel">
            <div class="panel-head">
              <div>
                <h2>Training experiments</h2>
                <p class="muted tiny">Select a run for detail. Check multiple rows to compare compatible metrics.</p>
              </div>
            </div>
            ${rows.length ? `<div class="table-wrap"><table>
              <thead><tr><th></th><th>Job</th><th>Status</th><th>Mode</th><th>Device</th><th>Macro F1</th><th>Archived</th></tr></thead>
              <tbody>
                ${rows.map((r) => `<tr class="click-row ${state.selectedExperiment === r.job_id ? "is-selected" : ""}" data-exp="${esc(r.job_id)}">
                  <td><input type="checkbox" data-compare="${esc(r.job_id)}" ${state.compareExperiments.includes(r.job_id) ? "checked" : ""} /></td>
                  <td class="mono">${esc(r.job_id)}</td>
                  <td><span class="status-chip ${statusBadge(r.status)}">${esc(r.status)}</span></td>
                  <td>${esc(r.mode)}</td>
                  <td>${esc(r.device)}</td>
                  <td>${esc(fmt(r.best_validation_macro_f1))}</td>
                  <td>${esc(r.archived_at || "")}</td>
                </tr>`).join("")}
              </tbody>
            </table></div>` : emptyState("No experiments yet", "Completed training runs will appear here after archival.")}
            <div class="action-bar" style="margin-top:0.75rem">
              <button class="btn btn-ghost" id="btn-exp-compare" type="button">Compare selected</button>
            </div>
          </div>
          <div class="panel" id="exp-detail">
            ${emptyState("Select an experiment", "Choose a row to load summary cards and epoch history.")}
          </div>
        </div>
        <div class="panel" id="exp-compare">${emptyState("Comparison", "Select two or more experiments and click Compare selected.")}</div>
      </div>`;
    root.querySelectorAll("[data-compare]").forEach((box) => {
      box.onclick = (ev) => ev.stopPropagation();
      box.onchange = () => {
        const id = box.dataset.compare;
        if (box.checked) {
          if (!state.compareExperiments.includes(id)) state.compareExperiments.push(id);
        } else {
          state.compareExperiments = state.compareExperiments.filter((x) => x !== id);
        }
      };
    });
    const compareBtn = $("#btn-exp-compare");
    if (compareBtn) {
      compareBtn.onclick = async () => {
        const ids = state.compareExperiments.slice(0, 6);
        if (ids.length < 2) {
          toast("Select at least two experiments to compare");
          return;
        }
        try {
          const details = [];
          for (const id of ids) {
            if (!state.experimentDetails[id]) {
              state.experimentDetails[id] = await api(`/api/experiments/${encodeURIComponent(id)}`);
            }
            details.push(state.experimentDetails[id]);
          }
          const compareRows = experimentCompareRows(details);
          $("#exp-compare").innerHTML = `
            <div class="panel-head"><h2>Experiment comparison</h2><p class="muted tiny">Only validation metrics from archives are compared here. In-domain / cross-project cells stay blank unless those evaluation protocols were recorded against identical test records.</p></div>
            ${tableFromRows(compareRows)}`;
        } catch (err) { toast(err.message); }
      };
    }
    root.querySelectorAll("[data-exp]").forEach((row) => {
      row.onclick = async () => {
        state.selectedExperiment = row.dataset.exp;
        root.querySelectorAll("[data-exp]").forEach((el) => {
          el.classList.toggle("is-selected", el.dataset.exp === state.selectedExperiment);
        });
        try {
          const detail = await api(`/api/experiments/${encodeURIComponent(row.dataset.exp)}`);
          state.experimentDetails[detail.job_id] = detail;
          const epochs = (detail.history || []).filter((h) => h.kind === "epoch");
          const progress = detail.progress || {};
          const summary = detail.summary || {};
          const last = epochs[epochs.length - 1] || {};
          $("#exp-detail").innerHTML = `
            <div class="panel-head"><h2>${esc(detail.job_id)}</h2><span class="status-chip ${statusBadge(summary.status || progress.status)}">${esc(summary.status || progress.status || "—")}</span></div>
            <div class="metric-grid">
              ${metricCard("Best macro F1", fmt(summary.best_validation_macro_f1 ?? progress.best_validation_macro_f1))}
              ${metricCard("Val recall", fmt(progress.validation_recall ?? last.validation?.recall))}
              ${metricCard("Val precision", fmt(progress.validation_precision ?? last.validation?.precision))}
              ${metricCard("False negatives", last.validation?.false_negative ?? "—")}
              ${metricCard("Duration (s)", fmt(summary.duration_seconds ?? progress.elapsed_seconds))}
              ${metricCard("Epochs", epochs.length)}
              ${metricCard("Mode", progress.mode || summary.mode || "—")}
              ${metricCard("Device", progress.device || "—")}
            </div>
            <h3 style="margin-top:1rem">Epoch history</h3>
            ${epochs.length ? tableFromRows(epochs.map((e) => ({
              epoch: e.epoch,
              epoch_mean_train_loss: fmt(e.epoch_mean_train_loss ?? e.train_loss),
              val_loss: fmt(e.validation_loss ?? e.validation?.loss),
              val_macro_f1: fmt(e.validation?.macro_f1),
              val_recall: fmt(e.validation?.recall),
              false_negatives: e.validation?.false_negative ?? "—",
            }))) : emptyState("No epoch rows", "This archive has no epoch history.")}
          `;
        } catch (err) { toast(err.message); }
      };
    });
  }

  const DETECT_EXAMPLES = {
    python: "query = \"SELECT * FROM users WHERE name = '\" + username + \"'\"\ncursor.execute(query)",
    javascript: "const query = \"SELECT * FROM users WHERE name = '\" + username + \"'\";\ndb.query(query);",
    php: "$query = \"SELECT * FROM users WHERE name = '\" . $username . \"'\";\nmysqli_query($conn, $query);",
    java: "String query = \"SELECT * FROM users WHERE name = '\" + username + \"'\";\nstmt.execute(query);",
  };

  function paintDetectResult(payload) {
    const vuln = payload.probabilities.vulnerable;
    const secure = payload.probabilities.secure;
    const threshold = Number(payload.classification_threshold);
    const limits = (payload.limitations || []).map((item) => `<li>${esc(item)}</li>`).join("");
    const card = $("#detect-result");
    card.classList.toggle("is-vuln", payload.label === 1);
    card.classList.toggle("is-secure", payload.label !== 1);
    card.innerHTML = `
      <div>
        <span class="result-pill ${payload.label === 1 ? "result-vuln" : "result-secure"}">${esc(payload.label_name)}</span>
        <p class="result-headline">${payload.label === 1 ? "Classified as vulnerable" : "Classified as secure"}</p>
        <p class="muted">Latency ${esc(Number(payload.latency_ms || 0).toFixed(1))} ms · threshold ${esc(Number.isFinite(threshold) ? threshold.toFixed(2) : "—")}</p>
      </div>
      <div>
        <div class="detect-prob-label"><span>Vulnerable probability</span><strong>${esc((vuln * 100).toFixed(1))}%</strong></div>
        <div class="meter"><span style="width:${Math.round(vuln * 100)}%"></span></div>
      </div>
      <div class="resource-grid">
        <div class="resource-item"><span>Secure</span><strong>${esc((secure * 100).toFixed(1))}%</strong></div>
        <div class="resource-item"><span>Vulnerable</span><strong>${esc((vuln * 100).toFixed(1))}%</strong></div>
        <div class="resource-item"><span>Decision</span><strong>${esc(payload.decision || "threshold")}</strong></div>
        <div class="resource-item"><span>Truncated</span><strong>${payload.truncated ? "Yes" : "No"}</strong></div>
      </div>
      ${limits ? `<ul class="limitation-list">${limits}</ul>` : ""}
      <p class="muted tiny">${esc(payload.note || "")}</p>`;
  }

  async function runDetect() {
    const code = $("#detect-code");
    const btn = $("#btn-detect");
    if (!btn || btn.disabled || state.detectBusy) return;
    const source = code?.value || "";
    state.detectDraft = source;
    state.detectLanguage = $("#detect-lang")?.value || state.detectLanguage;
    if (!source.trim()) {
      toast("Paste source before classifying", "warn");
      code?.focus();
      return;
    }
    if (btn) {
      btn.disabled = true;
      btn.classList.add("is-busy");
      btn.textContent = "Classifying…";
      btn.setAttribute("aria-busy", "true");
    }
    state.detectBusy = true;
    try {
      const payload = await api("/api/detect", {
        method: "POST",
        body: JSON.stringify({ source_code: source, language: state.detectLanguage }),
      });
      paintDetectResult(payload);
      toast(`Classified as ${payload.label_name}`, payload.label === 1 ? "warn" : "ok");
    } catch (err) {
      const limited = err.status === 429;
      toast(limited ? "Too many background refreshes. Wait a moment, then classify again." : err.message, "danger");
    } finally {
      state.detectBusy = false;
      if (btn) {
        btn.disabled = false;
        btn.classList.remove("is-busy");
        btn.textContent = "Classify";
        btn.removeAttribute("aria-busy");
      }
    }
  }

  function renderDetect() {
    const root = $("#view-detect");
    root.innerHTML = `
      <div class="split-pane">
        <div class="panel stack">
          <div class="panel-head">
            <div>
              <h2>Source input</h2>
              <p class="muted tiny">Paste a snippet, then classify. Ctrl+Enter runs the check.</p>
            </div>
          </div>
          <div class="action-bar">
            <label class="field">Language
              <select id="detect-lang">
                <option value="python">python</option>
                <option value="javascript">javascript</option>
                <option value="php">php</option>
                <option value="java">java</option>
              </select>
            </label>
            <button class="btn btn-ghost" id="btn-detect-example" type="button">Load example</button>
            <button class="btn btn-primary" id="btn-detect" type="button" disabled>Classify</button>
          </div>
          ${state.role === "viewer" && !state.openAccess ? '<p class="muted tiny">Classification requires analyst access or higher.</p>' : ""}
          <label class="field">Source code
            <textarea id="detect-code" placeholder="Paste a function or query here"></textarea>
          </label>
          <div id="detect-checkpoint" class="callout"><p class="muted">Checking checkpoint…</p></div>
        </div>
        <div class="panel">
          <div class="panel-head"><h2>Result</h2><p class="muted tiny">Vulnerable when probability is at or above the bound threshold.</p></div>
          <div id="detect-result" class="detect-result-card">
            ${emptyState("No classification yet", "Paste source and classify when a fine-tuned checkpoint is available.")}
          </div>
        </div>
      </div>`;
    const lang = $("#detect-lang");
    const code = $("#detect-code");
    if (lang) lang.value = state.detectLanguage || "python";
    if (code) code.value = state.detectDraft || "";
    lang?.addEventListener("change", () => { state.detectLanguage = lang.value; });
    code?.addEventListener("input", () => { state.detectDraft = code.value; });
    code?.addEventListener("keydown", (ev) => {
      if ((ev.ctrlKey || ev.metaKey) && ev.key === "Enter") {
        ev.preventDefault();
        runDetect();
      }
    });
    $("#btn-detect-example").onclick = () => {
      const chosen = $("#detect-lang").value;
      state.detectLanguage = chosen;
      state.detectDraft = DETECT_EXAMPLES[chosen] || DETECT_EXAMPLES.python;
      $("#detect-code").value = state.detectDraft;
      $("#detect-code").focus();
    };
    const note = $("#detect-checkpoint");
    const classify = $("#btn-detect");
    const result = $("#detect-result");
    Promise.all([api("/api/detect/checkpoint"), api("/api/evaluate/threshold")]).then(([cp, threshold]) => {
      if (!note.isConnected) return;
      const usable = ["finetuned", "frozen_head"].includes(cp?.mode);
      const bound = threshold?.binding?.accepted === true;
      classify.disabled = (!state.openAccess && state.role === "viewer") || !usable || !bound;
      const message = usable && !bound ? "Classification is unavailable: the validation threshold does not match the current checkpoint, dataset, and configuration."
        : cp?.message || "Checkpoint status is unavailable.";
      note.textContent = message;
      if (!usable || !bound) result.innerHTML = emptyState("Classification unavailable", message);
    }).catch((err) => {
      note.textContent = `Checkpoint status unavailable: ${err.message}`;
    });
    classify.onclick = () => runDetect();
  }

  function render() {
    dashboard.render();
    if (state.view === "readiness") renderOverview();
    if (state.view === "dataset") renderDataset();
    if (state.view === "train") renderTrain();
    if (state.view === "model") renderModel();
    if (state.view === "experiments") renderExperiments();
    if (state.view === "evaluate") renderEvaluate();
    if (state.view === "detect") renderDetect();
    if (state.view === "pilot") renderPilot();
    if (state.view === "passive") renderAssessments();
  }

  function renderModel() {
    const root = $("#view-model");
    root.innerHTML = `<div class="panel"><div class="skeleton" style="height:8rem"></div></div>`;
    api("/api/model").then((payload) => {
      const checkpoint = payload.checkpoint || {};
      const run = payload.run || {};
      const threshold = payload.threshold || {};
      const best = (payload.epochs || []).find((row) => row.selected) || null;
      const labels = threshold.label_mapping || {};
      if (!payload.present) {
        root.innerHTML = `<div class="panel">${emptyState("No fine-tuned checkpoint", "Finish a training run to write best.pt. This page reads that file and the recorded validation metrics.")}</div>`;
        return;
      }
      const rows = (payload.epochs || []).map((row) => `<tr class="${row.selected ? "is-selected" : ""}">
        <td>${esc(row.epoch)}${row.selected ? " · selected" : ""}</td>
        <td>${esc(fmt(row.train_loss))}</td>
        <td>${esc(fmt(row.validation_loss))}</td>
        <td>${esc(fmt(row.accuracy))}</td>
        <td>${esc(fmt(row.precision))}</td>
        <td>${esc(fmt(row.recall))}</td>
        <td>${esc(fmt(row.f1))}</td>
        <td>${esc(fmt(row.macro_f1))}</td>
      </tr>`).join("");
      const matrix = best ? `
        <div class="resource-grid">
          <div class="resource-item"><span>True negative</span><strong>${esc(best.true_negative)}</strong></div>
          <div class="resource-item"><span>False positive</span><strong>${esc(best.false_positive)}</strong></div>
          <div class="resource-item"><span>False negative</span><strong>${esc(best.false_negative)}</strong></div>
          <div class="resource-item"><span>True positive</span><strong>${esc(best.true_positive)}</strong></div>
        </div>` : "";
      root.innerHTML = `
        <div class="grid">
          <div class="panel span-8">
            <div class="panel-head"><h2>Fine-tuned checkpoint</h2><p class="muted tiny">${esc(run.note || "Validation metrics from the completed fine-tune.")}</p></div>
            <div class="meta-grid">
              <div class="meta-item"><span>File</span><strong>${esc(checkpoint.path || "best.pt")}</strong></div>
              <div class="meta-item"><span>Size</span><strong>${esc(fmtBytes(checkpoint.size_bytes))}</strong></div>
              <div class="meta-item"><span>Saved</span><strong>${esc(checkpoint.modified_at || "—")}</strong></div>
              <div class="meta-item"><span>Recorded training job</span><strong>${esc(run.job_id || "—")}</strong></div>
              <div class="meta-item"><span>Mode</span><strong>${esc(run.mode || "—")}</strong></div>
              <div class="meta-item"><span>Device</span><strong>${esc(run.device || "—")}${run.gpu_name ? ` · ${esc(run.gpu_name)}` : ""}</strong></div>
              <div class="meta-item"><span>Best epoch</span><strong>${esc(run.best_epoch ?? "—")}</strong></div>
              <div class="meta-item"><span>Best val macro F1</span><strong>${esc(fmt(run.best_validation_macro_f1))}</strong></div>
              <div class="meta-item"><span>Duration</span><strong>${esc(fmtSec(run.duration_seconds))}</strong></div>
              <div class="meta-item"><span>Records</span><strong>${esc(run.train_records ?? "—")} train · ${esc(run.validation_records ?? "—")} validation</strong></div>
              <div class="meta-item"><span>Sequence length</span><strong>${esc(run.max_sequence_length ?? "—")}</strong></div>
              <div class="meta-item"><span>Encoder</span><strong>${run.freeze_encoder ? "frozen" : "fine-tuned"}</strong></div>
            </div>
          </div>
          <div class="panel span-4">
            <div class="panel-head"><h2>Operating point</h2></div>
            <p class="hero-value">${threshold.accepted ? esc(threshold.threshold) : "Unavailable"}</p>
            <p class="muted tiny">${threshold.present && !threshold.accepted
              ? `Recorded threshold ${esc(threshold.threshold)} cannot be used with the current artifacts: ${esc((threshold.errors || []).join(", "))}.`
              : esc(threshold.criterion || threshold.message || "No bound threshold is recorded.")}</p>
            <div class="resource-grid">
              <div class="resource-item"><span>Split</span><strong>${esc(threshold.split || "—")}</strong></div>
              <div class="resource-item"><span>Validation samples</span><strong>${esc(threshold.validation_sample_count ?? "—")}</strong></div>
              ${threshold.input_policy ? `<div class="resource-item"><span>Calibration input</span><strong>${esc(String(threshold.input_policy).replaceAll("_", " "))}</strong></div>` : ""}
              ${threshold.calibrated_at ? `<div class="resource-item"><span>Calibrated at</span><strong>${esc(threshold.calibrated_at)}</strong></div>` : ""}
              <div class="resource-item"><span>Labels</span><strong>${esc(labels["0"] || "secure")} / ${esc(labels["1"] || "vulnerable")}</strong></div>
            </div>
            ${threshold.checkpoint_sha256 ? `<p class="mono tiny" style="overflow-wrap:anywhere">Recorded checkpoint: ${esc(threshold.checkpoint_sha256)}</p>` : ""}
            ${threshold.model_version ? `<p class="mono tiny" style="overflow-wrap:anywhere">Model version: ${esc(threshold.model_version)}</p>` : ""}
            ${threshold.current_checkpoint_sha256 && !threshold.accepted ? `<p class="mono tiny" style="overflow-wrap:anywhere">Current checkpoint: ${esc(threshold.current_checkpoint_sha256)}</p>` : ""}
          </div>
        </div>
        <div class="panel">
          <div class="panel-head"><h2>Validation by epoch</h2><p class="muted tiny">The selected row is the checkpoint kept as best.pt.</p></div>
          ${rows ? `<div class="table-wrap"><table><thead><tr><th>Epoch</th><th>Train loss</th><th>Val loss</th><th>Accuracy</th><th>Precision</th><th>Recall</th><th>F1</th><th>Macro F1</th></tr></thead><tbody>${rows}</tbody></table></div>` : emptyState("No epoch history", "A completed fine-tune writes reports/training_summary.json.")}
        </div>
        <div class="grid">
          <div class="panel span-6">
            <div class="panel-head"><h2>Selected epoch counts</h2><p class="muted tiny">Validation confusion counts for epoch ${esc(run.best_epoch ?? "—")}.</p></div>
            ${matrix || emptyState("No counts", "Epoch validation counts appear after a completed run.")}
          </div>
          <div class="panel span-6">
            <div class="panel-head"><h2>Limits</h2></div>
            <ul class="limitation-list">${(payload.limitations || []).map((item) => `<li>${esc(item)}</li>`).join("")}</ul>
          </div>
        </div>`;
    }).catch((err) => {
      root.innerHTML = `<div class="panel">${emptyState("Model unavailable", err.message)}</div>`;
    });
  }

  function fmtBytes(value) {
    const size = Number(value);
    if (!Number.isFinite(size) || size < 0) return "—";
    if (size < 1024) return `${size} B`;
    if (size < 1024 * 1024) return `${(size / 1024).toFixed(1)} KB`;
    return `${(size / (1024 * 1024)).toFixed(1)} MB`;
  }

  function renderPilot() {
    const root = $("#view-pilot");
    root.innerHTML = `<div class="panel"><div class="skeleton" style="height:8rem"></div></div>`;
    api("/api/pilot/status").then((payload) => {
      const tools = payload.tools || {};
      const toolCards = ["zap", "semgrep", "codeql", "model"].map((name) => {
        const tool = tools[name] || {};
        const detail = tool.reason || tool.message || (tool.version ? `Version ${tool.version}` : "");
        return `<div class="resource-item resource-tool"><span><strong class="tool-name">${esc(name)}</strong>${detail ? `<small>${esc(detail)}</small>` : ""}</span><strong>${esc(tool.status || "not_run")}</strong></div>`;
      }).join("");
      const phases = (payload.phases || []).map((item) => {
        const counts = Object.entries(item.counts || {}).filter(([, value]) => value != null)
          .map(([name, value]) => `${pilotLabel(name)}: ${value}`).join(" · ");
        return `<div class="resource-item resource-tool">
          <span><strong>Phase ${esc(item.phase)}: ${esc(pilotLabel(item.name))}</strong>
          ${item.detail ? `<small>${esc(item.detail)}</small>` : ""}
          ${counts ? `<small>${esc(counts)}</small>` : ""}</span>
          <strong>${esc(item.status)}</strong></div>`;
      }).join("");
      const findings = payload.findings || [];
      const confirmed = findings.filter((item) => item.published_as_confirmed === true && (item.static || item.dast)).length;
      const endpointRows = (payload.endpoints || []).map((item) => ({
        method: item.method,
        endpoint: item.url,
        state: item.state === "scanned" && !(item.tested === true && item.request_evidence_ref)
          ? "scanned (legacy; request evidence unavailable)" : pilotLabel(item.state),
        request_evidence: item.request_evidence_ref || "—",
        scope_notes: (item.reasons || []).join("; "),
      }));
      const tested = (payload.endpoints || []).filter(
        (item) => item.state === "scanned" && item.tested === true && item.request_evidence_ref
      ).length;
      root.innerHTML = `
        <div class="grid">
          <div class="panel span-6">
            <div class="panel-head"><h2>Authorization and tools</h2>
              <button type="button" class="btn btn-ghost" id="pilot-refresh">Refresh saved evidence</button></div>
            <p class="muted">${payload.status === "not_run" ? "No pilot report is recorded yet." :
              `Recorded case${payload.application ? `: ${esc(payload.application)}` : ""}${payload.decision ? ` · ${esc(payload.decision)}` : ""}`}</p>
            <div class="resource-grid">${toolCards}</div>
            <p class="muted tiny">Tool readiness is separate from results in the saved case.</p>
          </div>
          <div class="panel span-6">
            <div class="panel-head"><h2>Phases</h2></div>
            ${phases ? `<div class="resource-grid">${phases}</div>` : emptyState("No phases", "Run the pilot recorder to write phases.json.")}
          </div>
          <div class="panel span-12">
            <div class="panel-head"><h2>Endpoint coverage</h2></div>
            ${endpointRows.length ? `<p>${endpointRows.length} discovered · ${tested} tested with recorded request evidence</p>${tableFromRows(endpointRows)}`
              : emptyState("No endpoints recorded", "The saved case contains no endpoint inventory entries. Discovery and alerts alone do not count as tests.")}
          </div>
          <div class="panel span-6">
            <div class="panel-head"><h2>Findings and manual review</h2></div>
            ${findings.length ? `<p>${findings.length} records · ${confirmed} confirmed by manual review</p>${findings.map(renderPilotFinding).join("")}`
              : emptyState("No findings recorded", "Static and DAST evidence, model scores, and reviewer decisions appear here when the case contains them.")}
          </div>
          <div class="panel span-6">
            <div class="panel-head"><h2>Model evaluation</h2></div>
            ${renderPilotEvaluation(payload.metrics?.ai, payload.prediction_summary)}
          </div>
        </div>
        <div class="panel" id="zap-evidence" aria-live="polite">
          <h2>OWASP ZAP evidence</h2><p class="muted">Loading saved snapshot…</p>
        </div>`;
      root.querySelector("#pilot-refresh").addEventListener("click", renderPilot);
      renderZapEvidence(root.querySelector("#zap-evidence"));
    }).catch((err) => {
      root.innerHTML = `<div class="panel">${emptyState("Pilot unavailable", err.message)}</div>`;
    });
  }

  function renderAssessments() {
    const root = $("#view-passive");
    const canManage = state.openAccess || ["researcher", "admin"].includes(state.role);
    if (!root.querySelector("#assessment-history")) {
      root.innerHTML = `
        <div class="panel">
          <div class="panel-head"><h2>Assessment history</h2></div>
          <p>Imports process captured evidence only. Cancelling an import does not stop ZAP.</p>
          <form id="assessment-upload" class="dash-upload">
            <fieldset><legend>New passive assessment</legend>
            <details id="assessment-source"><summary>Link repository evidence</summary>
              <p>These labels link this import to a repository and revision; no repository is cloned.</p>
              <div class="row">
                <label>Repository identifier <input id="assessment-repository" type="text" maxlength="180" placeholder="team/project"></label>
                <label>Revision <input id="assessment-revision" type="text" maxlength="96" placeholder="Commit or branch"></label>
              </div>
            </details>
            <div class="row"><label>Capture format <select id="assessment-kind">
              <option value="har">HAR</option><option value="zap">ZAP JSON</option>
              <option value="http">HTTP records</option><option value="assessment">Assessment evidence</option>
            </select></label>
            <input id="assessment-file" type="file" accept=".json,.har" aria-label="Captured evidence file" required>
            <button type="submit" class="btn btn-primary">Queue import</button></div>
            <p id="assessment-upload-status" role="status"></p></fieldset>
          </form>
          <p id="assessment-state" role="status"></p>
          <div id="assessment-history"></div>
        </div>
        <div id="assessment-detail"></div>`;
      const uploadForm = root.querySelector("#assessment-upload");
      const uploadStatus = root.querySelector("#assessment-upload-status");
      let submissionKey = null;
      uploadForm.addEventListener("input", () => { submissionKey = null; uploadStatus.textContent = ""; });
      uploadForm.addEventListener("change", () => { submissionKey = null; });
      uploadForm.addEventListener("submit", async (event) => {
        event.preventDefault();
        const form = event.currentTarget;
        const fields = form.querySelector("fieldset");
        const file = root.querySelector("#assessment-file").files[0];
        if (!file || fields.disabled) return;
        const repository = root.querySelector("#assessment-repository").value.trim();
        const revision = root.querySelector("#assessment-revision").value.trim();
        const kind = root.querySelector("#assessment-kind").value;
        const badRepo = repository && (!/^[\w.-]+(?:\/[\w.-]+)*$/.test(repository) || repository.split("/").some(part => part === "." || part === ".."));
        const badRevision = revision && !/^[\w./-]+$/.test(revision);
        if (Boolean(repository) !== Boolean(revision) || (form.dataset.linkRepository && !repository) || badRepo || badRevision) {
          root.querySelector("#assessment-source").open = true;
          root.querySelector(badRepo || !repository ? "#assessment-repository" : "#assessment-revision").focus();
          uploadStatus.textContent = badRepo || badRevision ? "Use a repository identifier such as team/project and a valid commit or branch."
            : "Provide a repository identifier and revision together.";
          return;
        }
        if (file.size > 1_000_000) {
          uploadStatus.textContent = "Evidence exceeds the 1 MB upload limit.";
          return;
        }
        const query = repository ? `?${new URLSearchParams({ repository, revision })}` : "";
        fields.disabled = true;
        uploadStatus.textContent = "Uploading evidence…";
        try {
          submissionKey ||= Array.from(crypto.getRandomValues(new Uint8Array(16)),
            (byte) => byte.toString(16).padStart(2, "0")).join("");
          const job = await api(`/api/passive/jobs/${kind}${query}`, {
            method: "POST", headers: {
              "Content-Type": "application/octet-stream", "X-WebSec-Assessment": "1",
              "Idempotency-Key": submissionKey,
            },
            body: file,
          });
          if (!assessmentJob(job)) throw new Error("The server did not return a valid assessment job.");
          state.assessmentId = job.job_id;
          form.reset();
          delete form.dataset.linkRepository;
          dashboard.invalidate();
          submissionKey = null;
          uploadStatus.textContent = job.status === "queued" ? "Evidence queued." : `Evidence submission is ${job.status}.`;
        } catch (error) {
          uploadStatus.textContent = error.message;
        } finally {
          fields.disabled = false;
          refreshAssessments();
        }
      });
      root.addEventListener("click", async (event) => {
        const view = event.target.closest("[data-assessment]");
        const cancel = event.target.closest("[data-cancel-assessment]");
        const audit = event.target.closest("[data-assessment-audit]");
        if (view) {
          state.assessmentId = view.dataset.assessment;
          await refreshAssessments();
        }
        if (cancel) {
          cancel.disabled = true;
          try {
            const job = await api(`/api/passive/jobs/${encodeURIComponent(cancel.dataset.cancelAssessment)}/cancel`, {
              method: "POST", headers: { "X-WebSec-Assessment": "1" },
            });
            if (!assessmentJob(job) || job.job_id !== cancel.dataset.cancelAssessment) throw new Error("Invalid cancellation response.");
            toast(job.status === "cancelled" ? "Assessment cancelled." : `Assessment status: ${job.status}.`, "ok");
            dashboard.invalidate();
          } catch (error) {
            toast(error.message, "error");
          } finally {
            cancel.disabled = false;
            refreshAssessments();
          }
        }
        if (audit) {
          const output = root.querySelector("#assessment-audit-output");
          try {
            const data = await api(`/api/passive/audit?job_id=${encodeURIComponent(audit.dataset.assessmentAudit)}`);
            output.textContent = JSON.stringify(data.events, null, 2);
          } catch (error) {
            output.textContent = error.message;
          }
        }
      });
    }
    root.querySelector("#assessment-upload").hidden = !canManage;
    refreshAssessments();
  }

  function evidenceSection(title, key, items) {
    if (!items?.length) return `<details data-evidence-section="${key}"><summary>${title} (0)</summary><p>None recorded.</p></details>`;
    const cards = items.slice(0, 60).map((item) => {
      const label = typeof item === "string" ? item : item.title || item.path || item.url || item.tool || item.snippet_id;
      return `<li><details><summary>${esc(label || "Evidence record")}</summary><pre>${esc(JSON.stringify(item, null, 2))}</pre></details></li>`;
    }).join("");
    return `<details data-evidence-section="${key}"><summary>${title} (${items.length})</summary><ul>${cards}</ul>
      ${items.length > 60 ? "<p>The full list is in the downloadable report.</p>" : ""}</details>`;
  }

  async function refreshAssessments() {
    if (state.view !== "passive") return;
    if (state.assessmentBusy) {
      state.assessmentRefreshPending = true;
      return;
    }
    const status = $("#assessment-state");
    if (!status) return;
    const history = $("#assessment-history");
    const detail = $("#assessment-detail");
    const session = state.assessmentSession;
    state.assessmentBusy = true;
    try {
      const data = await api("/api/passive/jobs");
      if (state.view !== "passive" || session !== state.assessmentSession) return;
      if (!Array.isArray(data?.jobs) || !data.jobs.every(assessmentJob)) throw new Error("The server returned invalid assessment history.");
      const worker = data.worker || {};
      status.textContent = `Worker: ${worker.status || "unknown"}${worker.last_seen ? ` · ${worker.last_seen}` : ""}`;
      const selected = state.assessmentId || data.jobs[0]?.job_id;
      const historyMarkup = data.jobs.length ? `<ul>${data.jobs.map((job) =>
        `<li><button type="button" class="btn btn-ghost" data-assessment="${esc(job.job_id)}"
          aria-pressed="${job.job_id === selected}">${esc(job.status)} · ${esc(job.created_at || job.job_id)}</button></li>`).join("")}</ul>`
        : "<p>No assessments have been queued.</p>";
      if (history._lastMarkup !== historyMarkup) {
        const focused = document.activeElement?.dataset.assessment;
        history.innerHTML = historyMarkup;
        history._lastMarkup = historyMarkup;
        if (isAssessmentId(focused)) {
          history.querySelector(`[data-assessment="${focused}"]`)?.focus();
        }
      }
      if (!selected) { detail.replaceChildren(); delete detail.dataset.renderKey; return; }
      if (detail.dataset.jobId !== selected) {
        detail.dataset.jobId = selected;
        delete detail.dataset.renderKey;
        detail.innerHTML = '<p role="status">Loading assessment…</p>';
      }
      const job = await api(`/api/passive/jobs/${encodeURIComponent(selected)}`);
      if (state.view !== "passive" || session !== state.assessmentSession ||
          (state.assessmentId && state.assessmentId !== selected)) return;
      if (!assessmentJob(job) || job.job_id !== selected) throw new Error("The server returned invalid assessment details.");
      const result = job.result;
      const live = ["queued", "running", "cancelling"].includes(job.status);
      const key = `${selected}:${job.status}:${job.updated_at || ""}:${job.attempts || ""}`;
      if (detail.dataset.renderKey === key) return;
      detail.dataset.renderKey = key;
      const canManage = state.openAccess || ["researcher", "admin"].includes(state.role);
      const canAudit = state.openAccess || state.role === "admin";
      const endpoint = `/api/passive/jobs/${encodeURIComponent(selected)}`;
      detail.innerHTML = `<section class="panel">
        <div class="panel-head"><h2>Assessment · ${esc(job.status)}</h2></div>
        <p>Job ${esc(selected)} · Attempt ${esc(job.attempts ?? 0)}${result?.source_binding?.repository
          ? ` · Repository ${esc(result.source_binding.repository)} · Revision ${esc(result.source_binding.commit)}` : ""}</p>
        ${job.error ? `<p>${esc(job.error)}</p>` : ""}
        ${live && canManage ? `<button type="button" class="btn btn-ghost" data-cancel-assessment="${esc(selected)}">Cancel assessment</button>` : ""}
        ${canAudit ? `<button type="button" class="btn btn-ghost" data-assessment-audit="${esc(selected)}">Load audit log</button><pre id="assessment-audit-output"></pre>` : ""}
        ${result ? `
          <p>Tested coverage: not established. Scanner observations and model predictions are not confirmations.</p>
          <div class="row">${["json", "html", "md"].map((fmt) =>
            `<a class="btn btn-ghost" href="${endpoint}/report?fmt=${fmt}" data-assessment-export="${fmt}">Download ${fmt.toUpperCase()}</a>`).join("")}</div>
          ${evidenceSection("Route inventory", "routes", result.routes)}
          ${evidenceSection("Traffic evidence", "traffic", result.traffic)}
          ${evidenceSection("ZAP alerts and provenance", "zap", result.alerts)}
          ${evidenceSection("Static analysis", "static", result.static)}
          ${evidenceSection("AI analysis", "ai", result.predictions)}
          ${evidenceSection("Model version and threshold", "model", result.model ? [result.model] : [])}
          ${evidenceSection("Correlated findings and risk rationale", "findings", result.findings)}
          ${evidenceSection("Tool execution and import status", "tools", result.tools)}
          ${evidenceSection("Limitations and warnings", "warnings", [...(result.limitations || []), ...(result.warnings || [])])}` : ""}
      </section>`;
    } catch (error) {
      if (state.view !== "passive" || session !== state.assessmentSession) return;
      status.textContent = error.message;
      delete detail.dataset.renderKey;
      delete detail.dataset.jobId;
      delete history._lastMarkup;
      history.replaceChildren();
      detail.replaceChildren();
    } finally {
      state.assessmentBusy = false;
      if (state.assessmentRefreshPending) {
        state.assessmentRefreshPending = false;
        queueMicrotask(refreshAssessments);
      }
    }
  }

  function pilotLabel(value) {
    return String(value ?? "unknown").replaceAll("_", " ");
  }

  function renderPilotFinding(item) {
    const { dast, static: source, review } = item;
    const confirmed = item.published_as_confirmed === true && (dast || source);
    const manual = confirmed ? "confirmed" : item.manual_status === "confirmed"
      ? "confirmation not published" : pilotLabel(item.manual_status || "not_tested");
    const text = (label, value) => value == null || value === "" ? "" : `<p>${label}: ${esc(value)}</p>`;
    return `<details class="protocol-card">
      <summary>${esc(item.finding_id || "Finding")} · ${esc(manual)}</summary>
      ${dast ? `<h3>DAST (${esc(dast.phase || "phase unknown")})</h3>
        <p>${esc(dast.method)} ${esc(dast.url)}</p>
        ${text("Category", dast.category)}${text("Alert evidence", dast.evidence_ref)}` : ""}
      ${source ? `<h3>Static analysis${source.tool ? ` (${esc(source.tool)})` : ""}</h3>
        ${text("Title", source.title)}
        ${text("Rule", source.rule_id)}${text("CWE", source.cwe)}${text("File", source.path)}
        ${text("Line", source.start_line)}${text("Severity", source.severity)}
        ${text("Static confidence", source.confidence)}${text("Static evidence", source.evidence_ref)}` : ""}
      ${(item.ai || []).map((score) => `<h3>CodeBERT prediction</h3>
        <p>${esc(score.snippet_id)} · ${esc(score.label_name)} · Vulnerable score ${esc(fmt(score.p_vulnerable))}</p>
        ${text("Threshold", score.classification_threshold)}${text("Model", score.model_version)}
        ${text("Checkpoint SHA-256", score.checkpoint_sha256)}`).join("")}
      ${text("Reviewer evidence", review?.evidence_ref)}${text("Duplicate of", review?.duplicate_of)}
      ${(item.review_errors || []).length ? `<ul>${item.review_errors.map((error) => `<li>${esc(error)}</li>`).join("")}</ul>` : ""}
    </details>`;
  }

  function renderPilotEvaluation(evaluation, summary) {
    const scored = summary?.scored;
    const summaryLine = scored == null ? "" : `<p>Source snippets scored in this case: ${esc(scored)}</p>`;
    if (evaluation?.status !== "computed") {
      return summaryLine + emptyState("No adjudicated metrics", evaluation?.reason || "Scored snippets and reviewer labels are both required.");
    }
    const metrics = (group, values) => ({
      group,
      precision: fmt(values?.precision),
      recall: fmt(values?.recall),
      f1: fmt(values?.f1),
    });
    return `${summaryLine}<p>Adjudicated samples: ${esc(evaluation.samples)}</p>
      ${tableFromRows([metrics("Overall", evaluation.overall),
        ...Object.entries(evaluation.by_language || {}).map(([language, values]) => metrics(language, values))])}`;
  }

  async function renderZapEvidence(root) {
    try {
      const report = await api("/api/pilot/zap");
      if (report.status !== "imported") {
        root.innerHTML = `<h2>OWASP ZAP evidence</h2><p class="muted">No ZAP snapshot imported. Use
          <code>python -m src.pilot.zap.evidence</code> to read an existing local ZAP session.</p>`;
        return;
      }
      const urls = report.discovered_urls || [];
      const alerts = report.alerts || [];
      const wait = report.passive_wait;
      root.innerHTML = `
        <div class="panel-head"><h2>OWASP ZAP evidence</h2>
          <div class="row">
            <a class="btn btn-ghost" href="/api/pilot/zap?download=true">Download JSON</a>
            <a class="btn btn-ghost" href="/api/pilot/zap?fmt=html">Download HTML</a>
            <a class="btn btn-ghost" href="/api/pilot/zap?fmt=md">Download Markdown</a>
          </div>
        </div>
        <p>${esc(report.target)} · ZAP ${esc(report.version)} · Imported ${esc(report.imported_at)}</p>
        <p>Session-wide passive queue at import: ${esc(report.passive_queue_remaining)}.
          Discovered URLs: ${urls.length}. Tested endpoints: not established.
          Alerts requiring validation: ${alerts.length}.</p>
        ${wait ? `<p class="muted">Waited ${esc(wait.elapsed_seconds)} seconds (${esc(wait.polls)} checks) for the existing passive queue to empty.</p>` : ""}
        ${report.truncated ? `<p class="muted">The import reached its size or record limit.</p>` : ""}
        <details><summary>Discovered URLs</summary>
          <ul>${urls.map((url) => `<li>${esc(url)}</li>`).join("") || "<li>None recorded.</li>"}</ul>
        </details>
        ${alerts.map((alert) => `<details class="protocol-card">
          <summary>${esc(alert.alert || "ZAP alert")} · ${esc(alert.risk || "Unknown risk")}</summary>
          <p>${esc(alert.method || "")} ${esc(alert.url)}</p>
          <p>Confidence: ${esc(alert.confidence || "Unknown")} · Needs validation</p>
          ${alert.evidence ? `<p>Evidence: <code>${esc(alert.evidence)}</code></p>` : ""}
        </details>`).join("")}
        <ul class="limitation-list">${(report.limitations || []).map((note) => `<li>${esc(note)}</li>`).join("")}</ul>`;
    } catch (err) {
      root.innerHTML = `<h2>OWASP ZAP evidence</h2>${emptyState("Could not load the saved snapshot", err.message)}`;
    }
  }

  async function refreshStatus() {
    state.status = await api("/api/status");
    if (state.view === "readiness") renderOverview();
  }

  async function refreshDataset() {
    const [summary, research, validation, audit] = await Promise.all([
      api("/api/dataset/summary"),
      api("/api/research-datasets"),
      api("/api/research-datasets/validation-profile").catch(() => null),
      api("/api/research-datasets/full-audit").catch(() => null),
    ]);
    state.dataset = summary;
    state.researchDatasets = research;
    if (validation) state.validationProfile = validation;
    if (audit) state.fullAudit = audit;
    if (state.view === "dataset") render();
  }

  async function refreshTrainDashboard() {
    const [progress, history, events, logs] = await Promise.all([
      api("/api/train/progress"),
      api("/api/train/history?limit=5000"),
      api(`/api/train/events?offset=0&limit=500`),
      api(`/api/train/logs?offset=${state.trainLogOffset}`),
    ]);
    state.trainProgress = progress;
    state.trainHistory = history.history || [];
    state.trainEvents = events.events || [];
    if (state.view === "train") {
      updateTrainLive();
      await refreshGpuStats();
    }
    applyTrainLogs(logs);
    const status = progress.progress?.status || progress.job?.status;
    if (["training", "validating", "preparing", "running", "saving_checkpoint", "stopping"].includes(status)) {
      setBadge("Training", "run");
    }
  }

  async function refreshExperiments() {
    const data = await api("/api/experiments");
    state.experiments = data.experiments || [];
    if (state.view === "experiments") renderExperiments();
  }

  const LIVE_TRAIN = ["running", "training", "preparing", "validating", "saving_checkpoint", "stopping"];
  const LIVE_EVAL = ["running", "stopping"];

  function trainIsLive() {
    return LIVE_TRAIN.includes(state.trainProgress?.job?.status) || LIVE_TRAIN.includes(state.trainProgress?.progress?.status);
  }

  function workIsLive() {
    return trainIsLive() || LIVE_EVAL.includes(state.evalJobStatus);
  }

  function schedulePoll() {
    clearInterval(state.pollTimer);
    const delay = document.hidden ? 30000 : (workIsLive() ? 2000 : state.view === "passive" ? 3500 : 15000);
    state.pollTimer = setInterval(pollJobs, delay);
  }

  async function pollJobs() {
    if (!state.sessionReady || document.hidden || state.pollBusy || state.detectBusy) return;
    if (state.view === "passive") await refreshAssessments();
    const live = workIsLive();
    if (!live && state.view !== "train" && state.view !== "evaluate" && state.view !== "experiments") return;
    state.pollBusy = true;
    try {
      if (live || state.view === "train") await refreshTrainDashboard();
      if (state.view === "evaluate" || LIVE_EVAL.includes(state.evalJobStatus)) {
        const ev = await api("/api/evaluate/status");
        const previous = state.evalJobStatus;
        state.evalJobStatus = ev.status || "idle";
        const evalStatus = $("#eval-job-status");
        if (evalStatus) evalStatus.innerHTML = `Job: <strong>${esc(state.evalJobStatus)}</strong>`;
        if (LIVE_EVAL.includes(state.evalJobStatus)) {
          const elogs = await api(`/api/evaluate/logs?offset=${state.evalLogOffset}`);
          const elog = $("#eval-log");
          if (elog && elogs.lines?.length) {
            elog.textContent += (elog.textContent ? "\n" : "") + elogs.lines.join("\n");
            state.evalLogOffset = elogs.next_offset;
            elog.scrollTop = elog.scrollHeight;
          }
        }
        if (state.evalJobStatus === "succeeded" && previous !== "succeeded") await loadEvalLatest(true);
      }
      if (state.view === "experiments" && trainIsLive()) await refreshExperiments();
    } catch (_) {
      /* keep polling quietly */
    } finally {
      state.pollBusy = false;
      schedulePoll();
    }
  }

  function currentTheme() {
    return document.documentElement.getAttribute("data-theme") === "dark" ? "dark" : "light";
  }

  function syncThemeLabel(theme) {
    const label = $("#theme-label");
    const toggle = $("#theme-toggle");
    if (label) label.textContent = theme === "dark" ? "Light mode" : "Dark mode";
    if (toggle) {
      toggle.setAttribute("aria-label", theme === "dark" ? "Switch to light mode" : "Switch to dark mode");
      toggle.title = theme === "dark" ? "Switch to light mode" : "Switch to dark mode";
    }
  }

  function applyTheme(theme) {
    const next = theme === "dark" ? "dark" : "light";
    document.documentElement.setAttribute("data-theme", next);
    try { localStorage.setItem("websec-theme", next); } catch (_) { /* ignore */ }
    syncThemeLabel(next);
  }

  function toggleTheme() {
    applyTheme(currentTheme() === "dark" ? "light" : "dark");
  }

  const canManageAssessments = () => state.sessionReady && (state.openAccess || ["researcher", "admin"].includes(state.role));
  const viewFromHash = () => {
    const name = window.location.hash.slice(1);
    return Object.hasOwn(titleMap, name) ? name : "overview";
  };
  const dashboard = window.WebSecDashboard.init({
    api, getView: () => state.view, canManage: canManageAssessments,
    role: () => state.sessionReady ? (state.openAccess ? "Local" : state.role) : null,
    theme: currentTheme, toggleTheme,
    openJob(id) {
      state.assessmentId = id;
      switchView("passive");
    },
    navigate(name, action) {
      switchView(name);
      if (!action || !canManageAssessments()) return;
      const form = $("#assessment-upload");
      if (!form) return;
      const source = $("#assessment-source");
      source.open = action === "repository" || !!$("#assessment-repository").value || !!$("#assessment-revision").value;
      if (action === "repository") form.dataset.linkRepository = "1";
      else delete form.dataset.linkRepository;
      $(action === "repository" ? "#assessment-repository" : "#assessment-kind").focus();
    },
  });

  async function refreshAll() {
    const who = await api("/api/auth/status");
    setRole(who.role, { openAccess: !!who.open_access });
    state.sessionReady = !!who.authenticated;
    if (!state.sessionReady) {
      if (who.open_access) {
        // Local open mode should never show the token gate.
        document.querySelector(".app").inert = false;
        $("#auth-gate").hidden = true;
        setRole("admin", { openAccess: true });
        state.sessionReady = true;
      } else {
        document.querySelector(".app").inert = true;
        $("#auth-gate").hidden = false;
        setBadge("Signed out", "muted");
        if (who.auth_configured) {
          $("#auth-token").focus();
        } else {
          $("#auth-token").disabled = true;
          $("#auth-submit").disabled = true;
          showAuthError("The server operator must configure a console access token.");
        }
        return;
      }
    }
    document.querySelector(".app").inert = false;
    $("#auth-gate").hidden = true;
    switchView(viewFromHash(), { history: false, focus: false });
    const results = await Promise.allSettled([refreshStatus(), refreshDataset(), refreshTrainDashboard(), refreshExperiments()]);
    if (results.some(result => result.status === "rejected")) setBadge("Research data incomplete", "warn");
  }

  document.querySelectorAll(".nav-item[data-view]").forEach((btn) => {
    btn.addEventListener("click", () => {
      if (btn.dataset.view === "settings") dashboard.resetSettings();
      switchView(btn.dataset.view);
    });
  });
  document.addEventListener("click", downloadAssessment);
  window.addEventListener("hashchange", () => switchView(viewFromHash(), { history: false }));

  const themeToggle = $("#theme-toggle");
  if (themeToggle) themeToggle.addEventListener("click", toggleTheme);
  syncThemeLabel(currentTheme());

  function showAuthError(message) {
    const error = $("#auth-error");
    error.textContent = message;
    error.hidden = !message;
  }

  $("#auth-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    const button = $("#auth-submit");
    if (button.disabled) return;
    const input = $("#auth-token");
    button.disabled = true;
    showAuthError("");
    try {
      const body = JSON.stringify({ token: input.value });
      input.value = "";
      await api("/api/auth/session", { method: "POST", body });
      const who = await api("/api/auth/status");
      if (!who.authenticated) throw new Error("The browser did not accept the session cookie.");
      window.location.reload();
      return;
    } catch (error) {
      showAuthError(error.message);
      button.disabled = false;
      input.focus();
    }
  });

  async function logout() {
    try {
      await api("/api/auth/logout", { method: "POST", body: "{}" });
      window.location.reload();
    } catch (error) {
      if (error.status !== 401) toast(error.message, "bad");
    }
  }

  try { localStorage.removeItem("websec_api_token"); } catch (_) { /* ignore */ }
  const navToggle = $("#nav-toggle");
  if (navToggle) navToggle.addEventListener("click", () => {
    const open = document.querySelector(".app")?.classList.toggle("is-nav-open");
    navToggle.setAttribute("aria-expanded", open ? "true" : "false");
  });
  $("#rail-collapse")?.addEventListener("click", (event) => {
    const collapsed = document.querySelector(".app").classList.toggle("dash-rail-collapsed");
    const label = collapsed ? "Expand sidebar" : "Collapse sidebar";
    event.currentTarget.title = label;
    event.currentTarget.setAttribute("aria-label", label);
    event.currentTarget.querySelector(".theme-label").textContent = label;
  });
  document.addEventListener("keydown", (ev) => {
    if (ev.key === "Escape" && document.querySelector(".app")?.classList.contains("is-nav-open")) {
      document.querySelector(".app").classList.remove("is-nav-open");
      navToggle?.setAttribute("aria-expanded", "false");
      navToggle?.focus();
    }
    const tag = document.activeElement?.tagName;
    const typing = tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT" || document.activeElement?.isContentEditable;
    if (typing || document.querySelector("dialog[open]") || ev.metaKey || ev.ctrlKey || ev.altKey) return;
    const pages = { "1": "overview", "2": "dataset", "3": "train", "4": "model", "5": "experiments", "6": "evaluate", "7": "detect", "8": "pilot", "9": "passive" };
    if (pages[ev.key]) {
      ev.preventDefault();
      switchView(pages[ev.key]);
    }
  });
  const logoutButton = $("#logout-button");
  if (logoutButton) logoutButton.addEventListener("click", () => logout());

  document.addEventListener("visibilitychange", () => {
    if (!document.hidden) pollJobs();
  });

  (async () => {
    try {
      await refreshAll();
      if (state.sessionReady) schedulePoll();
    } catch (err) {
      setBadge("Error", "bad");
      toast(err.message);
    }
  })();
})();
