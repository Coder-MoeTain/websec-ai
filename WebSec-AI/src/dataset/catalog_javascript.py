"""Authored JavaScript pairs. These are synthetic examples, not incidents."""

from __future__ import annotations

PAIRS = [
    {
        "scenario": "account-lookup",
        "cwe_id": "CWE-89",
        "explanation": "The account id is concatenated into the SQL string.",
        "remediation": "Send the SQL with placeholders and pass the values separately.",
        "vulnerable_focus": "db.query(sql)",
        "secure_focus": "db.query(sql, [accountId, cleaned])",
        "vulnerable_code": """function loadAccount(db, accountId, tenant) {
  const cleaned = String(tenant || "").trim();
  if (!cleaned) {
    return null;
  }
  const sql = "SELECT id, email, status FROM accounts WHERE id = '" + accountId + "' AND tenant = '" + cleaned + "'";
  return db.query(sql);
}
""",
        "secure_code": """function loadAccount(db, accountId, tenant) {
  const cleaned = String(tenant || "").trim();
  if (!cleaned) {
    return null;
  }
  const sql = "SELECT id, email, status FROM accounts WHERE id = ? AND tenant = ?";
  return db.query(sql, [accountId, cleaned]);
}
""",
    },
    {
        "scenario": "invoice-report",
        "cwe_id": "CWE-89",
        "explanation": "The invoice status filter is concatenated into the query.",
        "remediation": "Bind the status value instead of concatenating it.",
        "vulnerable_focus": "db.query(sql)",
        "secure_focus": "db.query(sql, [status, bounded])",
        "vulnerable_code": """function listInvoices(db, status, limit) {
  let bounded = Number(limit);
  if (!Number.isInteger(bounded) || bounded < 1 || bounded > 100) {
    bounded = 20;
  }
  const sql = "SELECT id, total_cents FROM invoices WHERE status = '" + status + "' LIMIT " + bounded;
  return db.query(sql);
}
""",
        "secure_code": """function listInvoices(db, status, limit) {
  let bounded = Number(limit);
  if (!Number.isInteger(bounded) || bounded < 1 || bounded > 100) {
    bounded = 20;
  }
  const sql = "SELECT id, total_cents FROM invoices WHERE status = ? LIMIT ?";
  return db.query(sql, [status, bounded]);
}
""",
    },
    {
        "scenario": "profile-bio",
        "cwe_id": "CWE-79",
        "explanation": "The biography is interpolated into an HTML string that the response sends.",
        "remediation": "Escape HTML metacharacters before inserting the biography.",
        "vulnerable_focus": "res.send(`<article>",
        "secure_focus": "escapeHtml",
        "vulnerable_code": """function renderProfile(res, profile) {
  const name = profile.name || "member";
  const bio = profile.bio || "";
  res.send(`<article><h1>${name}</h1><section>${bio}</section></article>`);
}
""",
        "secure_code": """function renderProfile(res, profile) {
  const name = escapeHtml(profile.name || "member");
  const bio = escapeHtml(profile.bio || "");
  res.send(`<article><h1>${name}</h1><section>${bio}</section></article>`);
}

function escapeHtml(value) {
  return String(value)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}
""",
    },
    {
        "scenario": "search-results",
        "cwe_id": "CWE-79",
        "explanation": "The search term is inserted into the HTML heading.",
        "remediation": "Escape the term before sending the heading.",
        "vulnerable_focus": "res.send(`<p>Results",
        "secure_focus": "escapeHtml",
        "vulnerable_code": """function renderSearchHeading(res, term, count) {
  const cleaned = String(term || "").trim();
  res.send(`<p>Results for ${cleaned} (${count})</p>`);
}
""",
        "secure_code": """function renderSearchHeading(res, term, count) {
  const cleaned = escapeHtml(String(term || "").trim());
  res.send(`<p>Results for ${cleaned} (${count})</p>`);
}

function escapeHtml(value) {
  return String(value).replace(/[&<>"]/g, (ch) => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;"
  })[ch]);
}
""",
    },
    {
        "scenario": "image-convert",
        "cwe_id": "CWE-78",
        "explanation": "The upload name is placed in a shell command string.",
        "remediation": "Call the converter with an argument array and shell set to false.",
        "vulnerable_focus": "shell: true",
        "secure_focus": "shell: false",
        "vulnerable_code": """const { execFile } = require("child_process");
const path = require("path");

function convertUpload(uploadName, workDir) {
  const source = path.join(workDir, uploadName);
  const destination = path.join(workDir, uploadName + ".png");
  const command = "convert " + source + " " + destination;
  return execFile(command, { shell: true });
}
""",
        "secure_code": """const { execFile } = require("child_process");
const path = require("path");

function convertUpload(uploadName, workDir) {
  if (!uploadName || uploadName.includes("/") || uploadName.includes("..")) {
    throw new Error("upload name must be a single path segment");
  }
  const source = path.join(workDir, uploadName);
  const destination = path.join(workDir, uploadName + ".png");
  return execFile("convert", [source, destination], { shell: false });
}
""",
    },
    {
        "scenario": "backup-directory",
        "cwe_id": "CWE-78",
        "explanation": "The report directory is concatenated into a shell command.",
        "remediation": "Pass tar and the paths as an argument vector.",
        "vulnerable_focus": "shell: true",
        "secure_focus": "shell: false",
        "vulnerable_code": """const { execFile } = require("child_process");

function archiveReport(reportDir, archivePath) {
  const command = "tar -cf " + archivePath + " " + reportDir;
  return execFile(command, { shell: true });
}
""",
        "secure_code": """const { execFile } = require("child_process");

function archiveReport(reportDir, archivePath) {
  return execFile("tar", ["-cf", archivePath, reportDir], { shell: false });
}
""",
    },
    {
        "scenario": "invoice-download",
        "cwe_id": "CWE-22",
        "explanation": "The invoice name is joined to the storage root and read with no containment check.",
        "remediation": "Resolve the path and reject it when it leaves the storage root.",
        "vulnerable_focus": "fs.readFileSync(filePath",
        "secure_focus": "path.resolve",
        "vulnerable_code": """const fs = require("fs");
const path = require("path");

function readInvoice(storageRoot, invoiceName) {
  const filePath = path.join(storageRoot, invoiceName);
  return fs.readFileSync(filePath, "utf8");
}
""",
        "secure_code": """const fs = require("fs");
const path = require("path");

function readInvoice(storageRoot, invoiceName) {
  const root = path.resolve(storageRoot);
  const filePath = path.resolve(storageRoot, invoiceName);
  if (filePath !== root && !filePath.startsWith(root + path.sep)) {
    throw new Error("invoice path escapes storage");
  }
  return fs.readFileSync(filePath, "utf8");
}
""",
    },
    {
        "scenario": "template-include",
        "cwe_id": "CWE-22",
        "explanation": "The template name from the caller is joined and read directly.",
        "remediation": "Allow only known template file names.",
        "vulnerable_focus": "fs.readFileSync(filePath",
        "secure_focus": "allowed",
        "vulnerable_code": """const fs = require("fs");
const path = require("path");

function readTemplate(templateRoot, templateName) {
  const filePath = path.join(templateRoot, templateName);
  return fs.readFileSync(filePath, "utf8");
}
""",
        "secure_code": """const fs = require("fs");
const path = require("path");

function readTemplate(templateRoot, templateName) {
  const allowed = new Set(["invoice.html", "receipt.html", "profile.html"]);
  if (!allowed.has(templateName)) {
    throw new Error("unknown template");
  }
  const filePath = path.join(templateRoot, templateName);
  return fs.readFileSync(filePath, "utf8");
}
""",
    },
    {
        "scenario": "job-import",
        "cwe_id": "CWE-502",
        "explanation": "The job payload is passed to node-serialize unserialize.",
        "remediation": "Parse JSON and copy only the expected fields.",
        "vulnerable_focus": "unserialize(",
        "secure_focus": "JSON.parse",
        "vulnerable_code": """const serialize = require("node-serialize");

function loadJob(payload) {
  const job = serialize.unserialize(payload);
  if (!job || typeof job !== "object") {
    throw new Error("job must be an object");
  }
  return job;
}
""",
        "secure_code": """function loadJob(payload) {
  const job = JSON.parse(payload);
  if (!job || typeof job !== "object" || Array.isArray(job)) {
    throw new Error("job must be an object");
  }
  const allowed = new Set(["job_id", "report_name"]);
  for (const field of Object.keys(job)) {
    if (!allowed.has(field)) {
      throw new Error("unexpected job field");
    }
  }
  return { job_id: job.job_id, report_name: job.report_name };
}
""",
    },
    {
        "scenario": "session-restore",
        "cwe_id": "CWE-502",
        "explanation": "The cookie is unserialized into a session object.",
        "remediation": "Use the cookie as an opaque id and load the session from the server-side store.",
        "vulnerable_focus": "unserialize(",
        "secure_focus": "sessions.get",
        "vulnerable_code": """const serialize = require("node-serialize");

function restoreSession(cookieValue) {
  const session = serialize.unserialize(Buffer.from(cookieValue, "base64").toString());
  return session && typeof session === "object" ? session : {};
}
""",
        "secure_code": """function restoreSession(cookieValue, sessions) {
  if (!/^[A-Za-z0-9]{32}$/.test(cookieValue)) {
    throw new Error("session id is malformed");
  }
  return sessions.get(cookieValue) || {};
}
""",
    },
    {
        "scenario": "webhook-delivery",
        "cwe_id": "CWE-918",
        "explanation": "The server requests the caller-supplied webhook URL.",
        "remediation": "Allow only HTTPS hosts on the webhook allowlist.",
        "vulnerable_focus": "fetch(targetUrl",
        "secure_focus": "allowed",
        "vulnerable_code": """async function deliverWebhook(targetUrl, body) {
  const response = await fetch(targetUrl, { method: "POST", body });
  return response.text();
}
""",
        "secure_code": """async function deliverWebhook(targetUrl, body) {
  const parts = new URL(targetUrl);
  const allowed = new Set(["hooks.billing.example", "hooks.audit.example"]);
  if (parts.protocol !== "https:" || !allowed.has(parts.hostname)) {
    throw new Error("webhook destination is not allowed");
  }
  const response = await fetch(targetUrl, { method: "POST", body });
  return response.text();
}
""",
    },
    {
        "scenario": "link-preview",
        "cwe_id": "CWE-918",
        "explanation": "The preview route fetches the submitted URL on the server.",
        "remediation": "Check the host against an allowlist before fetching.",
        "vulnerable_focus": "fetch(pageUrl",
        "secure_focus": "allowed",
        "vulnerable_code": """async function fetchPreview(pageUrl) {
  const response = await fetch(pageUrl);
  const text = await response.text();
  return text.slice(0, 2000);
}
""",
        "secure_code": """async function fetchPreview(pageUrl) {
  const parts = new URL(pageUrl);
  const allowed = new Set(["docs.example", "status.example"]);
  if (parts.protocol !== "https:" || !allowed.has(parts.hostname)) {
    throw new Error("preview destination is not allowed");
  }
  const response = await fetch(pageUrl);
  const text = await response.text();
  return text.slice(0, 2000);
}
""",
    },
    {
        "scenario": "admin-refund",
        "cwe_id": "CWE-287",
        "explanation": "The refund route creates a refund without an authentication check.",
        "remediation": "Reject the request when the session is not authenticated.",
        "vulnerable_focus": "refunds.create",
        "secure_focus": "authenticated",
        "vulnerable_code": """function createRefund(refunds, request) {
  const invoiceId = String(request.body.invoice_id || "");
  const amount = Number(request.body.amount_cents || 0);
  return refunds.create(invoiceId, amount);
}
""",
        "secure_code": """function createRefund(refunds, request) {
  const user = request.session && request.session.user;
  if (!user || user.authenticated !== true) {
    const error = new Error("authentication required");
    error.statusCode = 401;
    throw error;
  }
  const invoiceId = String(request.body.invoice_id || "");
  const amount = Number(request.body.amount_cents || 0);
  return refunds.create(invoiceId, amount, user.id);
}
""",
    },
    {
        "scenario": "api-token",
        "cwe_id": "CWE-287",
        "explanation": "The export handler does not verify the API token.",
        "remediation": "Compare the presented token with the stored hash before exporting.",
        "vulnerable_focus": "ledger.export",
        "secure_focus": "timingSafeEqual",
        "vulnerable_code": """function exportLedger(ledger, request) {
  const accepted = request.get("Accept") || "text/csv";
  return ledger.export(accepted);
}
""",
        "secure_code": """const crypto = require("crypto");

function exportLedger(ledger, tokens, request) {
  const presented = request.get("X-Api-Token") || "";
  const record = tokens.findByPrefix(presented.slice(0, 8));
  const digest = crypto.createHash("sha256").update(presented).digest("hex");
  const valid = record && crypto.timingSafeEqual(Buffer.from(record.tokenHash), Buffer.from(digest));
  if (!valid) {
    const error = new Error("authentication required");
    error.statusCode = 401;
    throw error;
  }
  const accepted = request.get("Accept") || "text/csv";
  return ledger.export(accepted);
}
""",
    },
    {
        "scenario": "invoice-update",
        "cwe_id": "CWE-862",
        "explanation": "The handler checks authentication and then updates the invoice without an authorization check.",
        "remediation": "Require ownership or the billing-admin role before updating the invoice.",
        "vulnerable_focus": "invoice.update",
        "secure_focus": "billing-admin",
        "vulnerable_code": """function updateInvoice(invoices, request, invoiceId) {
  if (!request.user || request.user.authenticated !== true) {
    throw Object.assign(new Error("authentication required"), { statusCode: 401 });
  }
  const invoice = invoices.get(invoiceId);
  invoice.update(request.body);
}
""",
        "secure_code": """function updateInvoice(invoices, request, invoiceId) {
  if (!request.user || request.user.authenticated !== true) {
    throw Object.assign(new Error("authentication required"), { statusCode: 401 });
  }
  const invoice = invoices.get(invoiceId);
  const roles = request.user.roles || [];
  if (invoice.ownerId !== request.user.id && !roles.includes("billing-admin")) {
    throw Object.assign(new Error("not allowed to update this invoice"), { statusCode: 403 });
  }
  invoice.update(request.body);
}
""",
    },
    {
        "scenario": "delete-project",
        "cwe_id": "CWE-862",
        "explanation": "Project deletion is available to every authenticated user.",
        "remediation": "Require the project-admin role after authentication.",
        "vulnerable_focus": "projects.delete",
        "secure_focus": "project-admin",
        "vulnerable_code": """function deleteProject(projects, request, projectId) {
  if (!request.user || request.user.authenticated !== true) {
    throw Object.assign(new Error("authentication required"), { statusCode: 401 });
  }
  projects.delete(projectId);
}
""",
        "secure_code": """function deleteProject(projects, request, projectId) {
  if (!request.user || request.user.authenticated !== true) {
    throw Object.assign(new Error("authentication required"), { statusCode: 401 });
  }
  const roles = request.user.roles || [];
  if (!roles.includes("project-admin")) {
    throw Object.assign(new Error("not allowed to delete this project"), { statusCode: 403 });
  }
  projects.delete(projectId);
}
""",
    },
    {
        "scenario": "database-password",
        "cwe_id": "CWE-798",
        "explanation": "The database password is a literal in the connection helper.",
        "remediation": "Read the password from the environment.",
        "vulnerable_focus": "ledger-db-example",
        "secure_focus": "process.env",
        "vulnerable_code": """function connectLedger(factory) {
  const password = "ledger-db-example";
  return factory({ host: "db.internal", user: "ledger_app", password, database: "ledger" });
}
""",
        "secure_code": """function connectLedger(factory) {
  const password = process.env.LEDGER_DB_PASSWORD;
  if (!password) {
    throw new Error("database password is not configured");
  }
  return factory({ host: "db.internal", user: "ledger_app", password, database: "ledger" });
}
""",
    },
    {
        "scenario": "api-client",
        "cwe_id": "CWE-798",
        "explanation": "The billing token is hardcoded in the client factory.",
        "remediation": "Load the token from the environment.",
        "vulnerable_focus": "tok_live_example",
        "secure_focus": "process.env",
        "vulnerable_code": """function billingClient(factory) {
  const token = "tok_live_example_4f8a";
  return factory("https://billing.internal", token);
}
""",
        "secure_code": """function billingClient(factory) {
  const token = process.env.BILLING_API_TOKEN;
  if (!token) {
    throw new Error("billing token is not configured");
  }
  return factory("https://billing.internal", token);
}
""",
    },
    {
        "scenario": "password-storage",
        "cwe_id": "CWE-327",
        "explanation": "The password is stored as an MD5 hex digest.",
        "remediation": "Use scrypt with a random salt.",
        "vulnerable_focus": "createHash(\"md5\")",
        "secure_focus": "scryptSync",
        "vulnerable_code": """const crypto = require("crypto");

function storePassword(users, userId, password) {
  const digest = crypto.createHash("md5").update(password).digest("hex");
  users.setPasswordDigest(userId, digest);
}
""",
        "secure_code": """const crypto = require("crypto");

function storePassword(users, userId, password) {
  const salt = crypto.randomBytes(16);
  const derived = crypto.scryptSync(password, salt, 32);
  users.setPasswordDigest(userId, salt.toString("hex") + ":" + derived.toString("hex"));
}
""",
    },
    {
        "scenario": "report-encryption",
        "cwe_id": "CWE-327",
        "explanation": "AES-ECB encrypts each block independently and does not authenticate the ciphertext.",
        "remediation": "Use AES-GCM with a random nonce.",
        "vulnerable_focus": "aes-128-ecb",
        "secure_focus": "aes-256-gcm",
        "vulnerable_code": """const crypto = require("crypto");

function encryptReport(report, key) {
  const cipher = crypto.createCipheriv("aes-128-ecb", key, null);
  return Buffer.concat([cipher.update(report), cipher.final()]);
}
""",
        "secure_code": """const crypto = require("crypto");

function encryptReport(report, key) {
  const nonce = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", key, nonce);
  const ciphertext = Buffer.concat([cipher.update(report), cipher.final()]);
  const tag = cipher.getAuthTag();
  return Buffer.concat([nonce, tag, ciphertext]);
}
""",
    },
]
