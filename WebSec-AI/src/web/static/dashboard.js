(() => {
  "use strict";
  const SEVERITIES = ["Critical", "High", "Medium", "Low", "Informational", "Unknown"];
  const TYPES = ["SQL Injection", "Cross-Site Scripting", "Command Injection", "Path Traversal",
    "Insecure Direct Object Reference", "Other findings"];
  const LANGUAGES = ["PHP", "Python", "Java", "JavaScript", "Other", "Unknown"];
  const SEV_COLORS = ["#f26b91", "#ffae6f", "#a487fa", "#5fbbdf", "#55cda2", "#737688"];
  const TYPE_COLORS = ["#986afa", "#55cda2", "#ffae60", "#6dbaff", "#f585aa", "#737688"];
  const LANG_COLORS = ["#a287fa", "#67d5a5", "#ffae60", "#6dbaff", "#f585aa", "#737688"];
  const icons = {
    scan: "M8 3H4v5m12-5h4v5M4 16v5h4m12-5v5h-4M7 12h10",
    filter: "M3 5h18l-7 8v5l-4 2v-7Z",
    issue: "M12 3 2 20h20L12 3Zm0 6v4m0 3h.01",
    model: "m12 3 8 4.5v9L12 21l-8-4.5v-9L12 3Zm0 9 8-4.5M12 12 4 7.5m8 4.5v9",
    refresh: "M20 7v5h-5M4 17v-5h5m-4-1a7 7 0 0 1 12-4l3 5m-16 0 3 5a7 7 0 0 0 12-4",
    trend: "M4 18h16M6 14l4-4 3 3 5-6",
    arrow: "M5 12h14m-5-5 5 5-5 5",
  };
  const icon = key => `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="${icons[key]}"/></svg>`;
  const esc = value => String(value ?? "").replaceAll("&", "&amp;").replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;").replaceAll('"', "&quot;").replaceAll("'", "&#39;");
  const num = value => Number.isFinite(value) ? value.toLocaleString() : "—";
  const pct = value => Number.isFinite(value) ? `${(value * 100).toFixed(1)}%` : "—";
  const date = value => {
    const time = value == null ? NaN : new Date(typeof value === "number" ? value * 1000 : value);
    return Number.isFinite(+time) ? new Intl.DateTimeFormat(undefined, { dateStyle: "medium" }).format(time) : "—";
  };
  const elapsed = value => Number.isFinite(value) ? `${value >= 60 ? `${Math.floor(value / 60)}m ` : ""}${value % 60}s` : "—";
  const object = value => value !== null && typeof value === "object" && !Array.isArray(value);
  const count = value => Number.isSafeInteger(value) && value >= 0;
  const counts = (value, keys = []) => object(value) && keys.every(key => count(value[key]))
    && Object.values(value).every(count);
  const jobId = value => typeof value === "string" && /^[a-f0-9]{32}$/.test(value);
  const protocols = { validation: "Validation", calibration: "Calibration", held_out: "Archived test", independent: "Independent test" };
  const scanRow = row => object(row) && jobId(row.job_id) && typeof row.status === "string";

  function validate(kind, data) {
    const valid = kind === "assessment" ? object(data) &&
      counts(data.scans, ["total", "published", "completed_30d"]) &&
      counts(data.findings, ["total", "awaiting_review", "suspected_false_positive", "reviewed", "confirmed_false_positive"]) &&
      count(data.reports_included) && count(data.reports_unavailable) && count(data.repository_count) &&
      object(data.charts) && ["type", "severity", "language"].every(key => counts(data.charts[key])) &&
      ["activity", "reports"].every(key => Array.isArray(data[key]) && data[key].every(scanRow)) &&
      Array.isArray(data.repositories) && data.repositories.every(row => object(row) &&
        typeof row.name === "string" && count(row.total) && counts(row.severity)) &&
      Array.isArray(data.issues) && data.issues.every(row => scanRow(row) && count(row.finding_index) &&
        typeof row.title === "string" && SEVERITIES.includes(row.severity) && LANGUAGES.includes(row.language))
      : object(data) && object(data.results) && Object.keys(protocols).every(key => {
        const row = data.results[key];
        return object(row) && typeof row.title === "string" && typeof row.note === "string" && object(row.metrics)
          && Object.values(row.metrics).every(value => Number.isFinite(value) && value >= 0 && value <= 1);
      });
    if (!valid) throw new Error("The server returned an invalid dashboard response.");
    return data;
  }

  const action = (name, label) => `<button type="button" class="dash-text-button" data-dash-action="${name}">${label}${icon("arrow")}</button>`;
  const severityClass = severity => severity.toLowerCase();
  const severityBadge = severity => `<span class="dash-severity dash-${severityClass(SEVERITIES.includes(severity) ? severity : "Unknown")}">${esc(severity)}</span>`;
  const formatStatus = status => ({ needs_validation: "Needs review", succeeded: "Completed", not_tested: "Not tested" })[status]
    || String(status || "Unknown").replaceAll("_", " ");
  const statusBadge = status => `<span class="dash-status ${["succeeded", "confirmed"].includes(status) ? "dash-success" : ["failed", "cancelled"].includes(status) ? "dash-failed" : ""}">${esc(formatStatus(status))}</span>`;
  const placeholder = (title, text, glyph = "scan") => `<div class="dash-empty"><span>${icon(glyph)}</span><div><strong>${title}</strong><p>${text}</p></div></div>`;
  const panel = (title, subtitle, body, extra = "") => `<article class="dash-panel"><header class="dash-panel-head"><div><h2>${title}</h2><p>${subtitle}</p></div>${extra}</header>${body}</article>`;
  const summaryCard = (title, value, note, glyph, tone) => `<article class="dash-summary ${tone}">
    <div><h2>${title}</h2><span class="dash-card-icon">${icon(glyph)}</span></div>
    <strong>${esc(value)}</strong><p>${note}</p></article>`;
  const table = (label, headings, rows) => `<div class="dash-table-wrap" role="region" aria-label="${label}" tabindex="0"><table class="dash-table" aria-label="${label}">
    <thead><tr>${headings.map(title => `<th scope="col">${title}</th>`).join("")}</tr></thead><tbody>${rows}</tbody></table></div>`;
  const points = (values, labels, colors) => labels.map((label, index) => ({ label, count: values?.[label] || 0, color: colors[index] }));
  const legend = rows => `<ul class="dash-legend">${rows.map(({ label, count, color }) =>
    `<li><i style="--series:${color}"></i><span>${label}</span><b>${num(count)}</b></li>`).join("")}</ul>`;
  const distribution = (rows, max = rows.reduce((sum, item) => sum + item.count, 0)) =>
    `<div class="dash-distribution" aria-hidden="true">${rows.filter(({ count }) => count > 0).map(({ count, color }) =>
      `<i style="--series:${color};--segment:${100 * count / max}%"></i>`).join("")}</div>`;
  const blankPlot = text => `<p class="dash-plot-empty">${text}</p>`;

  function vulnerabilityDonut(values) {
    const rows = points(values, TYPES, TYPE_COLORS);
    const total = rows.reduce((sum, item) => sum + item.count, 0);
    let degrees = 0;
    const stops = rows.filter(({ count }) => count > 0).map(({ count, color }) => {
      const start = degrees;
      degrees += 360 * count / total;
      return `${color} ${start}deg ${degrees}deg`;
    });
    const paint = total ? `conic-gradient(${stops.join(",")})` : "var(--dash-track)";
    return panel("Issues by vulnerability type", "Mapped from recorded CWE identifiers", `<div class="dash-donut-layout">
      <div class="dash-donut" style="--donut:${paint}" aria-hidden="true"><div><strong>${num(total)}</strong><span>Findings</span></div></div>
      ${legend(rows)}</div>${total ? "" : blankPlot("No findings recorded in published reports.")}`);
  }

  function severityDistribution(values) {
    const rows = points(values, SEVERITIES, SEV_COLORS);
    return panel("Issues by severity", "Recorded tool ratings, not confirmations",
      `${distribution(rows)}${legend(rows)}${rows.some(p => p.count) ? "" : blankPlot("No severity observations yet.")}`);
  }

  function languageChart(values) {
    const rows = points(values, LANGUAGES, LANG_COLORS);
    const max = Math.max(1, ...rows.map(p => p.count));
    return panel("Issues by language", "Based on recorded source filenames", `<ul class="dash-language">
      ${rows.map(p => `<li><span>${p.label}</span>${distribution([p], max)}<b>${num(p.count)}</b></li>`).join("")}</ul>
      ${rows.some(p => p.count) ? "" : blankPlot("No language observations yet.")}`);
  }

  function repositoryStatistics(rows, count, compact, available) {
    const shown = rows.slice(0, compact ? 5 : 100);
    if (!shown.length) return placeholder(available ? "No repositories in this report window" : "Repository data unavailable",
      available ? "Repository names appear after linked evidence is processed." : "Check the assessment data status above.");
    const max = Math.max(1, ...shown.map(row => row.total));
    return `<ul class="dash-repositories">${shown.map(row => {
      const series = points(row.severity, SEVERITIES, SEV_COLORS);
      return `<li><div><strong>${esc(row.name)}</strong><span>${num(row.total)} findings</span></div>
        <div role="img" aria-label="${esc(series.map(p => `${p.label}: ${p.count}`).join(", "))}">${distribution(series, max)}</div></li>`;
    }).join("")}</ul>
    <div class="dash-inline-legend" aria-hidden="true">${SEVERITIES.map((label, i) => `<span><i style="--series:${SEV_COLORS[i]}"></i>${label}</span>`).join("")}</div>
    ${count > shown.length ? `<p class="dash-plot-empty">Showing ${shown.length} of ${num(count)} linked repositories.</p>` : ""}`;
  }

  function criticalIssuesList(issues, empty, critical = false) {
    if (!issues.length) return placeholder(critical ? "No critical or high issues in the report window" : "No issues to display", empty, "issue");
    const rows = issues.map((item) => `<tr><td><button type="button" class="dash-finding" data-dash-finding="${item.finding_index}" data-finding-job="${esc(item.job_id)}">${esc(item.title)}</button>
      <small>${esc(item.cwe || "No CWE recorded")} · ${esc(item.language)}</small></td><td>${esc(item.repository || "Unlinked")}</td>
      <td>${severityBadge(item.severity)}</td><td>${esc(num(item.risk))}</td><td class="dash-source">${esc(item.path ? `${item.path}${item.line ? `:${item.line}` : ""}` : "—")}</td>
      <td>${statusBadge(item.status)}</td></tr>`).join("");
    return table("Issue observations", ["Issue", "Repository", "Severity", "Risk /10", "Source location", "Status"], rows);
  }

  function recentScanTable(rows, reportsOnly, available) {
    if (!rows.length) return placeholder(available ? `No ${reportsOnly ? "published reports" : "assessments"} yet` : "Activity unavailable",
      available ? "Completed imports publish a downloadable evidence report." : "Check the assessment data status above.");
    return table(reportsOnly ? "Published reports" : "Recent scans",
      ["Repository", "Status", "Submitted", "Findings", "Duration", reportsOnly ? "Download" : "Details"], rows.map(row =>
        `<tr><td>${esc(row.repository || "Unlinked")}</td><td>${statusBadge(row.status)}</td><td>${date(row.at)}</td><td>${num(row.findings)}</td>
        <td>${elapsed(row.duration_seconds)}</td><td>${reportsOnly ?
          ["json", "html", "md"].map(fmt =>
            `<a href="/api/passive/jobs/${encodeURIComponent(row.job_id)}/report?fmt=${fmt}" data-assessment-export="${fmt}">${fmt.toUpperCase()}</a>`).join(" · ") :
          `<button type="button" class="dash-text-button" data-dash-job="${esc(row.job_id)}">Open${icon("arrow")}</button>`}</td></tr>`).join(""));
  }

  function modelPerformanceCard(model, protocol) {
    const record = model?.results?.[protocol];
    const metrics = record?.metrics || {};
    const names = { precision: "Precision", recall: "Recall", f1: "F1", macro_f1: "Macro F1", false_positive_rate: "False-positive rate" };
    const controls = `<label class="dash-protocol"><span class="dash-sr-only">Evaluation protocol</span><select id="dash-protocol">
      ${Object.entries(protocols).map(([key, title]) => `<option value="${key}"${key === protocol ? " selected" : ""}>${title}</option>`).join("")}</select></label>`;
    const registry = model?.registry;
    return panel("Model performance", "Protocol-specific evidence", `${record ? `<div class="dash-model-record">
      <strong>${esc(record.title)}</strong><span>Evaluation date: ${date(record.at)}</span><p>${esc(record.version || "No model version recorded")}</p></div>
      ${Object.keys(metrics).length ? `<dl class="dash-model-metrics">${Object.entries(names).map(([key, title]) =>
        `<div><dt>${title}</dt><dd>${pct(metrics[key])}</dd></div>`).join("")}</dl>` : blankPlot("No metrics recorded for this protocol.")}
      <p class="dash-plot-empty">${esc(record.note)}</p>` : placeholder("Model evidence unavailable", "No evaluation evidence is loaded.", "model")}
      ${registry ? `<div class="dash-copy dash-registry"><strong>Research model registry</strong>
        <p>${esc(registry.model_version)} · ${esc(formatStatus(registry.policy))} · Research only</p>
        <code class="dash-source">${esc(registry.checkpoint_sha256)}</code>
        ${registry.research_page === true ? '<p><a href="/research/codebert-v22">Open V2.2 advisory inference</a></p>' : ""}</div>` : ""}`, controls);
  }

  function init({ api, getView, navigate, openJob, canManage, role, theme, toggleTheme }) {
    const sections = new Set(["overview", "issues", "repositories", "reports", "settings", "documentation"]);
    const dashboard = { assessment: null, model: null, assessmentError: null, modelError: null, loading: false,
      fetched: 0, protocol: null, settings: "general", filter: "", severity: "", language: "" };
    const dialog = document.querySelector("#dash-dialog");
    const dialogContent = document.querySelector("#dash-dialog-content");
    const findView = view => document.getElementById(`view-${view}`);
    const commands = [["overview", "Dashboard"], ["dataset", "Datasets"], ["passive", "Scans"], ["reports", "Reports"],
      ["readiness", "Readiness"], ["train", "Train"], ["model", "Model"], ["evaluate", "Evaluate"],
      ["detect", "Detect"], ["pilot", "Pilot"], ["settings", "Settings"],
      ["scan", "Start Manual Scan"], ["repository", "Link Repository Evidence"]];

    async function refresh() {
      if (dashboard.loading) return;
      dashboard.loading = true;
      draw();
      await Promise.all(["assessment", "model"].map(async key => {
        try {
          dashboard[key] = validate(key, await api(`/api/dashboard/${key === "assessment" ? "assessments" : "model"}`));
          dashboard[`${key}Error`] = null;
        } catch (error) {
          dashboard[key] = null;
          dashboard[`${key}Error`] = error.status === 403 ?
            `Your role cannot view ${key === "assessment" ? "assessment" : "model"} evidence.` : error.message;
        }
      }));
      dashboard.loading = false;
      dashboard.fetched = Date.now();
      if (!dashboard.protocol && dashboard.model) {
        dashboard.protocol = ["calibration", "validation", "held_out"].find(
          key => Object.keys(dashboard.model.results[key]?.metrics || {}).length) || "calibration";
      }
      draw();
      if (dialog.open && dialog.dataset.mode === "notifications") showActivity();
    }

    function assessmentNotice() {
      if (dashboard.assessmentError) return `<div class="dash-notice" role="status">Assessment data unavailable: ${esc(dashboard.assessmentError)}</div>`;
      const data = dashboard.assessment;
      if (!data) return "";
      return `<div class="dash-scope"><span><i></i> Passive assessment workspace</span><span>${num(data.reports_included)} of ${num(data.scans.published)} published reports in issue analytics${data.reports_unavailable ? ` · ${num(data.reports_unavailable)} unreadable` : ""} · Findings may repeat across reports</span></div>`;
    }

    function overview() {
      const data = dashboard.assessment;
      const findings = data?.findings;
      const charts = data?.charts;
      const assessmentEmpty = "Assessment data was not loaded.";
      const model = dashboard.model;
      const analytics = charts ?
        `${vulnerabilityDonut(charts.type)}${severityDistribution(charts.severity)}${languageChart(charts.language)}` :
        [["Issues by vulnerability type", "Recorded CWEs"], ["Issues by severity", "Recorded tool ratings"], ["Issues by language", "Recorded source filenames"]]
          .map(([title, note]) => panel(title, note, placeholder("Analytics unavailable", assessmentEmpty))).join("");
      return `<div class="dash-toolbar">${assessmentNotice()}${refreshButton()}</div>
        ${dashboard.modelError ? `<div class="dash-notice" role="status">Model data unavailable: ${esc(dashboard.modelError)}</div>` : ""}
        <div class="dash-kpis">
          ${summaryCard("Total scans", num(data?.scans?.total), data ? `${num(data.scans.completed_30d)} completed in the last 30 days` : "Passive assessment imports", "scan", "dash-violet")}
          ${summaryCard("False positives", num(findings?.suspected_false_positive), findings ? `Scanner-marked · ${num(findings.reviewed)} reviewed · ${num(findings.confirmed_false_positive)} confirmed false positives` : "No review data loaded", "filter", "dash-gold")}
          ${summaryCard("Potential vulnerabilities", num(findings?.total), findings ? `${num(findings.awaiting_review)} awaiting review in the report window` : "Recorded observations", "issue", "dash-rose")}
          ${summaryCard("Model analysis", model?.latest_version || "—", `${esc(model?.status || "Evaluation unavailable")} · Last scored assessment: ${date(data?.latest_analysis?.at)}`, "model", "dash-green")}
        </div>
        <div class="dash-analytics">${analytics}</div>
        ${panel("Most critical issues", "Critical and high observations ordered by recorded triage priority",
          data ? criticalIssuesList(data.issues.filter(row => ["Critical", "High"].includes(row.severity)).slice(0, 5),
            "High-priority findings will appear here after evidence is processed.", true) : placeholder("Issues unavailable", assessmentEmpty),
          action("issues", "View issues"))}
        <div class="dash-two">
          ${panel("Issues by repository", "Severity distribution of repository-linked findings", repositoryStatistics(data?.repositories || [], data?.repository_count, true, !!data), action("repositories", "View all"))}
          <div id="dash-model-panel">${modelPerformanceCard(model, dashboard.protocol || "calibration")}</div>
        </div>
        ${panel("Recent scan activity", "Latest passive assessment imports", recentScanTable(data?.activity || [], false, !!data), action("passive", "View scans"))}`;
    }

    function refreshButton() {
      return `${dashboard.loading ? '<span role="status" class="dash-sr-only">Refreshing dashboard data…</span>' : ""}
        <button type="button" class="dash-icon-button" data-dash-action="refresh" ${dashboard.loading ? "disabled" : ""} aria-label="Refresh dashboard data" title="Refresh dashboard data">${icon("refresh")}</button>`;
    }

    function draw() {
      const view = getView();
      if (!sections.has(view)) return;
      const root = findView(view);
      if (view === "settings") { drawSettings(root); return; }
      if (view === "documentation") { drawDocs(root); return; }
      const data = dashboard.assessment;
      if (dashboard.loading && !dashboard.fetched) {
        root.innerHTML = `<div role="status" class="dash-loading"><span>Loading assessment and model evidence…</span><div class="dash-kpis" aria-hidden="true">${'<div class="dash-skeleton"></div>'.repeat(4)}</div></div>`;
        return;
      }
      if (view === "overview") { root.innerHTML = overview(); return; }
      const tools = `<div class="dash-toolbar">${assessmentNotice()}${refreshButton()}</div>`;
      if (view === "issues") {
        root.innerHTML = `${tools}${panel("Issue inventory", "Up to 100 highest-priority observations in the report window",
          `<label class="dash-filter">Filter issues <input type="search" id="dash-issue-filter" placeholder="Title, CWE, repository, status…" value="${esc(dashboard.filter)}"></label>
           <div class="row">${issueSelect("severity", "Severity", SEVERITIES)}${issueSelect("language", "Language", LANGUAGES)}</div><div id="dash-filter-results" aria-live="polite"></div>`)}`;
        filterIssues();
      } else if (view === "repositories") {
        root.innerHTML = `${tools}${panel("Repository evidence", "Read-only groups derived from saved evidence. Standalone repository creation, editing and deletion are not implemented.",
          repositoryStatistics(data?.repositories || [], data?.repository_count, false, !!data), canManage() ? action("repository", "Link repository evidence") : "")}`;
      } else {
        root.innerHTML = `${tools}${panel("Published reports", "Recent completed assessments; see Scans for full recent job history.",
          recentScanTable((data?.reports || []).filter(row => row.status === "succeeded"), true, !!data), action("passive", "Open scans"))}`;
      }
    }

    function issueSelect(key, label, options) {
      return `<div class="dash-filter"><label for="dash-issue-${key}">${label}</label> <select id="dash-issue-${key}">
        <option value="">All ${key === "severity" ? "severities" : "languages"}</option>${options.map(value =>
          `<option${value === dashboard[key] ? " selected" : ""}>${value}</option>`).join("")}</select></div>`;
    }

    function filterIssues() {
      const filter = dashboard.filter.toLowerCase().trim();
      const data = dashboard.assessment;
      const matched = (data?.issues || []).filter(row => (!dashboard.severity || dashboard.severity === row.severity) &&
        (!dashboard.language || dashboard.language === row.language) &&
        [row.title, row.cwe, row.repository, row.path, row.severity, row.language, formatStatus(row.status)].some(value => String(value || "").toLowerCase().includes(filter)));
      document.querySelector("#dash-filter-results").innerHTML = criticalIssuesList(matched,
        !data ? "Assessment data is unavailable." : filter || dashboard.severity || dashboard.language
          ? "No observations match the filters." : "No findings have been published in this report window.");
    }

    function drawSettings(root) {
      root.innerHTML = panel("Settings", "Workspace preferences", `<div class="dash-copy">
        <p>Signed in as <strong>${esc(role() || "—")}</strong>.</p>
        <p>Appearance is saved in this browser.</p>
        <button class="btn btn-ghost" type="button" data-dash-action="theme">Switch to ${theme() === "dark" ? "light" : "dark"} theme</button>
        <p class="dash-plot-empty" style="margin-top:1rem">Access tokens and roles are configured by the server operator and are never shown here.</p>
      </div>`);
    }

    function drawDocs(root) {
      root.innerHTML = panel("API documentation", "WebSec-AI OpenAPI contract",
        `<div class="dash-copy"><p>Use your configured bearer token or the browser’s signed-in session. Existing API permissions apply.</p>
        <p><a href="/openapi.json">OpenAPI schema (JSON)</a></p><dl class="dash-endpoints">
          <div><dt><code>GET /api/dashboard/assessments</code></dt><dd>Assessment analytics, issue observations, and recent jobs</dd></div>
          <div><dt><code>GET /api/dashboard/model</code></dt><dd>Protocol-separated model evidence</dd></div>
          <div><dt><code>GET /api/passive/jobs</code></dt><dd>Assessment history</dd></div>
          <div><dt><code>GET /api/passive/jobs/{job_id}/report</code></dt><dd>Published evidence report</dd></div>
        </dl></div>`);
    }

    function openDialog(mode, title, body) {
      dialog.dataset.mode = mode;
      document.querySelector("#dash-dialog-title").textContent = title;
      dialogContent.innerHTML = body;
      document.querySelector("#logout-button").classList.toggle("dash-logout-visible", mode === "profile");
      if (!dialog.open) dialog.showModal();
    }

    async function showFinding(job, index) {
      const item = dashboard.assessment?.issues.find(row => row.job_id === job && row.finding_index === index);
      if (!item) return;
      openDialog("finding", item.title, '<p role="status">Loading finding evidence…</p>');
      // Check the specific body node so an older response cannot update a new dialog.
      const request = dialogContent.firstElementChild;
      const current = () => dialog.open && dialog.dataset.mode === "finding" && dialogContent.firstElementChild === request;
      try {
        const payload = await api(`/api/passive/jobs/${encodeURIComponent(job)}`);
        const finding = payload?.result?.findings?.[index];
        if (payload?.job_id !== job || payload.status !== "succeeded" || !object(finding)) {
          throw new Error("The published finding is unavailable.");
        }
        if (!current()) return;
        const field = (label, value) => `<div><dt>${label}</dt><dd>${esc(value || "Not recorded")}</dd></div>`;
        dialogContent.innerHTML = `<p>Recorded observation; not a confirmed vulnerability.</p><dl class="dash-endpoints">
          ${field("Severity", item.severity)}${field("Status", formatStatus(item.status))}
          ${field("Source", item.path ? `${item.path}${item.line ? `:${item.line}` : ""}` : null)}
          ${field("Language", item.language)}${field("CWE", item.cwe)}
          ${field("Risk rationale", finding.risk?.rationale)}${field("Evidence rationale", finding.rationale)}
          </dl><button type="button" class="btn btn-ghost" data-dash-job="${esc(job)}">Open assessment</button>`;
      } catch (error) {
        if (current()) {
          request.setAttribute("role", "alert");
          request.textContent = error.message || "Unable to load finding evidence.";
        }
      }
    }

    function showActivity() {
      const data = dashboard.assessment;
      openDialog("notifications", "Recent activity", dashboard.loading && !dashboard.fetched ? '<p role="status">Loading…</p>' :
        data?.activity?.length ? `<ul class="dash-notifications">${data.activity.slice(0, 6).map(row =>
          `<li><button class="dash-text-button" type="button" data-dash-job="${esc(row.job_id)}">${esc(row.repository || "Unlinked assessment")}${icon("arrow")}</button>
          ${statusBadge(row.status)}<small>${date(row.at)}</small></li>`).join("")}</ul>` :
          `<p>${esc(dashboard.assessmentError || "No recent activity.")}</p>`);
    }

    function showSearch() {
      openDialog("search", "Search workspace", `<label class="dash-filter">Find a page or action
        <input id="dash-command" type="search" autocomplete="off" placeholder="Search pages and actions…"></label><div id="dash-command-results" class="dash-command-results"></div>`);
      updateCommands("");
      document.querySelector("#dash-command").focus();
    }

    function updateCommands(query) {
      const results = commands.filter(([key, title]) => (canManage() || !["scan", "repository"].includes(key))
        && title.toLowerCase().includes(query.trim().toLowerCase()));
      document.querySelector("#dash-command-results").innerHTML = results.length ? results.map(([key, title]) =>
        action(key, title)).join("") : "<p>No matching commands.</p>";
    }

    function perform(name) {
      if (!role()) return;
      if (name === "search") { showSearch(); return; }
      if (name === "notifications") { showActivity(); if (!dashboard.fetched) refresh(); return; }
      if (name === "profile") { openDialog("profile", "Session profile", `<p>Signed in as <strong>${esc(role())}</strong>.</p>`); return; }
      if (dialog.open) dialog.close();
      if (name === "refresh") { refresh(); return; }
      if (name === "theme") { toggleTheme(); draw(); return; }
      if (name === "scan" || name === "repository") {
        if (canManage()) navigate("passive", name);
        return;
      }
      if (name === "settings") {
        navigate("settings");
        return;
      }
      navigate(name);
    }

    document.addEventListener("click", event => {
      const actionTarget = event.target.closest("[data-dash-action]");
      if (actionTarget) perform(actionTarget.dataset.dashAction);
      const finding = event.target.closest("[data-dash-finding]");
      if (finding) showFinding(finding.dataset.findingJob, Number(finding.dataset.dashFinding));
      const job = event.target.closest("[data-dash-job]");
      if (job) { if (dialog.open) dialog.close(); openJob(job.dataset.dashJob); }
      const setting = event.target.closest("[data-dash-setting]");
      if (setting) { dashboard.settings = setting.dataset.dashSetting; draw(); document.querySelector(`[data-dash-setting="${dashboard.settings}"]`)?.focus(); }
    });
    document.addEventListener("input", event => {
      if (event.target.id === "dash-issue-filter") { dashboard.filter = event.target.value; filterIssues(); }
      if (event.target.id === "dash-command") updateCommands(event.target.value);
    });
    document.addEventListener("change", event => {
      for (const key of ["severity", "language"]) {
        if (event.target.id === `dash-issue-${key}`) {
          dashboard[key] = event.target.value;
          filterIssues();
          return;
        }
      }
      if (event.target.id !== "dash-protocol") return;
      dashboard.protocol = event.target.value;
      document.querySelector("#dash-model-panel").innerHTML = modelPerformanceCard(dashboard.model, dashboard.protocol);
      document.querySelector("#dash-protocol")?.focus();
    });
    document.addEventListener("keydown", event => {
      if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "k" && role()) {
        event.preventDefault();
        showSearch();
      } else if (event.key === "Enter" && event.target.id === "dash-command") {
        event.preventDefault();
        document.querySelector("#dash-command-results button")?.click();
      }
    });

    return { render() {
      document.querySelectorAll('[data-dash-action="scan"], [data-dash-action="repository"]').forEach(button => { button.hidden = !canManage(); });
      if (!sections.has(getView())) return;
      if (!["settings", "documentation"].includes(getView()) && !dashboard.loading && Date.now() - dashboard.fetched > 45000) refresh();
      else draw();
    }, invalidate() { dashboard.fetched = 0; }, resetSettings() { dashboard.settings = "general"; } };
  }

  window.WebSecDashboard = { init };
})();
