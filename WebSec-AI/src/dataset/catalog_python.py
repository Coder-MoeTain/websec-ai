"""Authored Python pairs. These are synthetic examples, not incidents."""

from __future__ import annotations

PAIRS = [
    {
        "scenario": "account-lookup",
        "cwe_id": "CWE-89",
        "explanation": "The account id is concatenated into the SQL text sent to the database.",
        "remediation": "Pass the SQL with placeholders and supply the account id as a bound parameter.",
        "vulnerable_focus": "cursor.execute(sql)",
        "secure_focus": "cursor.execute(sql, (account_id, tenant))",
        "vulnerable_code": '''import sqlite3

def load_account(connection: sqlite3.Connection, account_id: str, tenant: str):
    tenant = tenant.strip()
    if not tenant:
        return None
    sql = (
        "SELECT id, email, status FROM accounts "
        "WHERE id = '" + account_id + "' AND tenant = '" + tenant + "'"
    )
    cursor = connection.cursor()
    cursor.execute(sql)
    return cursor.fetchone()
''',
        "secure_code": '''import sqlite3

def load_account(connection: sqlite3.Connection, account_id: str, tenant: str):
    tenant = tenant.strip()
    if not tenant:
        return None
    sql = "SELECT id, email, status FROM accounts WHERE id = ? AND tenant = ?"
    cursor = connection.cursor()
    cursor.execute(sql, (account_id, tenant))
    return cursor.fetchone()
''',
    },
    {
        "scenario": "invoice-report",
        "cwe_id": "CWE-89",
        "explanation": "The status filter is built into the query string instead of being bound.",
        "remediation": "Use a placeholder for the status filter.",
        "vulnerable_focus": "cursor.execute(sql)",
        "secure_focus": "cursor.execute(sql, (status, limit))",
        "vulnerable_code": '''import sqlite3

def list_invoices(connection: sqlite3.Connection, status: str, limit: int):
    if limit < 1 or limit > 100:
        limit = 20
    sql = "SELECT id, total_cents FROM invoices WHERE status = '" + status + "' LIMIT " + str(limit)
    cursor = connection.cursor()
    cursor.execute(sql)
    return cursor.fetchall()
''',
        "secure_code": '''import sqlite3

def list_invoices(connection: sqlite3.Connection, status: str, limit: int):
    if limit < 1 or limit > 100:
        limit = 20
    sql = "SELECT id, total_cents FROM invoices WHERE status = ? LIMIT ?"
    cursor = connection.cursor()
    cursor.execute(sql, (status, limit))
    return cursor.fetchall()
''',
    },
    {
        "scenario": "profile-bio",
        "cwe_id": "CWE-79",
        "explanation": "The biography is inserted into an HTML response without encoding.",
        "remediation": "HTML-encode the name and biography before building the page.",
        "vulnerable_focus": "return \"<article>",
        "secure_focus": "html.escape",
        "vulnerable_code": '''def render_profile(profile: dict) -> str:
    name = profile.get("name") or "member"
    bio = profile.get("bio") or ""
    return "<article><h1>" + name + "</h1><section>" + bio + "</section></article>"
''',
        "secure_code": '''import html

def render_profile(profile: dict) -> str:
    name = html.escape(profile.get("name") or "member")
    bio = html.escape(profile.get("bio") or "")
    return "<article><h1>" + name + "</h1><section>" + bio + "</section></article>"
''',
    },
    {
        "scenario": "search-results",
        "cwe_id": "CWE-79",
        "explanation": "The search term is placed into the HTML heading without encoding.",
        "remediation": "Escape the search term for HTML text.",
        "vulnerable_focus": "return f\"<p>",
        "secure_focus": "html.escape",
        "vulnerable_code": '''def render_search_heading(term: str, count: int) -> str:
    term = term.strip()
    return f"<p>Results for {term} ({count})</p>"
''',
        "secure_code": '''import html

def render_search_heading(term: str, count: int) -> str:
    safe = html.escape(term.strip())
    return f"<p>Results for {safe} ({count})</p>"
''',
    },
    {
        "scenario": "image-convert",
        "cwe_id": "CWE-78",
        "explanation": "The upload name is interpolated into a shell command.",
        "remediation": "Invoke the converter with an argument list and shell=False.",
        "vulnerable_focus": "shell=True",
        "secure_focus": "shell=False",
        "vulnerable_code": '''import os
import subprocess

def convert_upload(upload_name: str, work_dir: str) -> int:
    source = os.path.join(work_dir, upload_name)
    destination = os.path.join(work_dir, upload_name + ".png")
    command = "convert " + source + " " + destination
    completed = subprocess.run(command, shell=True, check=False)
    return completed.returncode
''',
        "secure_code": '''import os
import subprocess

def convert_upload(upload_name: str, work_dir: str) -> int:
    if not upload_name or "/" in upload_name or "\\\\" in upload_name or ".." in upload_name:
        raise ValueError("upload name must be a single path segment")
    source = os.path.join(work_dir, upload_name)
    destination = os.path.join(work_dir, upload_name + ".png")
    completed = subprocess.run(["convert", source, destination], shell=False, check=False)
    return completed.returncode
''',
    },
    {
        "scenario": "backup-directory",
        "cwe_id": "CWE-78",
        "explanation": "The report directory is concatenated into a shell string passed to tar.",
        "remediation": "Pass tar and the paths as separate arguments.",
        "vulnerable_focus": "shell=True",
        "secure_focus": "shell=False",
        "vulnerable_code": '''import subprocess

def archive_report(report_dir: str, archive_path: str) -> int:
    command = "tar -cf " + archive_path + " " + report_dir
    completed = subprocess.run(command, shell=True, check=False)
    return completed.returncode
''',
        "secure_code": '''import subprocess

def archive_report(report_dir: str, archive_path: str) -> int:
    completed = subprocess.run(["tar", "-cf", archive_path, report_dir], shell=False, check=False)
    return completed.returncode
''',
    },
    {
        "scenario": "invoice-download",
        "cwe_id": "CWE-22",
        "explanation": "The invoice name is joined to the storage root and opened without a containment check.",
        "remediation": "Resolve both paths and reject a result that is outside the storage root.",
        "vulnerable_focus": "open(path",
        "secure_focus": "os.path.realpath",
        "vulnerable_code": '''import os

def read_invoice(storage_root: str, invoice_name: str) -> str:
    path = os.path.join(storage_root, invoice_name)
    with open(path, encoding="utf-8") as handle:
        return handle.read()
''',
        "secure_code": '''import os

def read_invoice(storage_root: str, invoice_name: str) -> str:
    root = os.path.realpath(storage_root)
    path = os.path.realpath(os.path.join(storage_root, invoice_name))
    if path != root and not path.startswith(root + os.sep):
        raise ValueError("invoice path escapes storage")
    with open(path, encoding="utf-8") as handle:
        return handle.read()
''',
    },
    {
        "scenario": "template-include",
        "cwe_id": "CWE-22",
        "explanation": "The template name is joined onto the template directory and opened.",
        "remediation": "Accept only template names from a fixed allowlist.",
        "vulnerable_focus": "open(path",
        "secure_focus": "allowed",
        "vulnerable_code": '''import os

def read_template(template_root: str, template_name: str) -> str:
    path = os.path.join(template_root, template_name)
    with open(path, encoding="utf-8") as handle:
        return handle.read()
''',
        "secure_code": '''import os

def read_template(template_root: str, template_name: str) -> str:
    allowed = {"invoice.html", "receipt.html", "profile.html"}
    if template_name not in allowed:
        raise ValueError("unknown template")
    path = os.path.join(template_root, template_name)
    with open(path, encoding="utf-8") as handle:
        return handle.read()
''',
    },
    {
        "scenario": "job-import",
        "cwe_id": "CWE-502",
        "explanation": "The job body is passed to pickle.loads, which reconstructs arbitrary objects.",
        "remediation": "Parse JSON and reject any field that is not part of the job schema.",
        "vulnerable_focus": "pickle.loads",
        "secure_focus": "json.loads",
        "vulnerable_code": '''import pickle

def load_job(payload: bytes) -> dict:
    job = pickle.loads(payload)
    if not isinstance(job, dict):
        raise ValueError("job must be an object")
    return job
''',
        "secure_code": '''import json

def load_job(payload: bytes) -> dict:
    job = json.loads(payload.decode("utf-8"))
    if not isinstance(job, dict):
        raise ValueError("job must be an object")
    allowed = {"job_id", "report_name"}
    if not set(job).issubset(allowed):
        raise ValueError("unexpected job field")
    return job
''',
    },
    {
        "scenario": "session-restore",
        "cwe_id": "CWE-502",
        "explanation": "The cookie value is unpickled and used as the session object.",
        "remediation": "Treat the cookie as an opaque session id and load server-side session state.",
        "vulnerable_focus": "pickle.loads",
        "secure_focus": "sessions.get",
        "vulnerable_code": '''import base64
import pickle

def restore_session(cookie_value: str) -> dict:
    raw = base64.b64decode(cookie_value)
    session = pickle.loads(raw)
    return session if isinstance(session, dict) else {}
''',
        "secure_code": '''import re

def restore_session(cookie_value: str, sessions) -> dict:
    if re.fullmatch(r"[A-Za-z0-9]{32}", cookie_value) is None:
        raise ValueError("session id is malformed")
    session = sessions.get(cookie_value)
    return session or {}
''',
    },
    {
        "scenario": "webhook-delivery",
        "cwe_id": "CWE-918",
        "explanation": "The server posts to the caller-supplied URL without a destination check.",
        "remediation": "Allow only HTTPS hosts on the webhook allowlist.",
        "vulnerable_focus": "urlopen",
        "secure_focus": "allowed",
        "vulnerable_code": '''import urllib.request

def deliver_webhook(target_url: str, body: bytes) -> bytes:
    request = urllib.request.Request(target_url, data=body, method="POST")
    with urllib.request.urlopen(request, timeout=5) as response:
        return response.read(100000)
''',
        "secure_code": '''import urllib.parse
import urllib.request

def deliver_webhook(target_url: str, body: bytes) -> bytes:
    parts = urllib.parse.urlparse(target_url)
    allowed = {"hooks.billing.example", "hooks.audit.example"}
    if parts.scheme != "https" or parts.hostname not in allowed:
        raise ValueError("webhook destination is not allowed")
    request = urllib.request.Request(target_url, data=body, method="POST")
    with urllib.request.urlopen(request, timeout=5) as response:
        return response.read(100000)
''',
    },
    {
        "scenario": "link-preview",
        "cwe_id": "CWE-918",
        "explanation": "The preview helper fetches the submitted URL directly.",
        "remediation": "Require an allowlisted HTTPS host before fetching.",
        "vulnerable_focus": "urlopen",
        "secure_focus": "allowed",
        "vulnerable_code": '''import urllib.request

def fetch_preview(page_url: str) -> bytes:
    with urllib.request.urlopen(page_url, timeout=5) as response:
        return response.read(2000)
''',
        "secure_code": '''import urllib.parse
import urllib.request

def fetch_preview(page_url: str) -> bytes:
    parts = urllib.parse.urlparse(page_url)
    allowed = {"docs.example", "status.example"}
    if parts.scheme != "https" or parts.hostname not in allowed:
        raise ValueError("preview destination is not allowed")
    with urllib.request.urlopen(page_url, timeout=5) as response:
        return response.read(2000)
''',
    },
    {
        "scenario": "admin-refund",
        "cwe_id": "CWE-287",
        "explanation": "The refund function creates a refund without checking that the caller authenticated.",
        "remediation": "Require an authenticated user before creating the refund.",
        "vulnerable_focus": "refunds.create",
        "secure_focus": "authenticated",
        "vulnerable_code": '''def create_refund(refunds, request_body: dict) -> str:
    invoice_id = str(request_body.get("invoice_id", ""))
    amount = int(request_body.get("amount_cents", 0))
    return refunds.create(invoice_id, amount)
''',
        "secure_code": '''def create_refund(refunds, session: dict, request_body: dict) -> str:
    if not session.get("authenticated") or not session.get("user_id"):
        raise PermissionError("authentication required")
    invoice_id = str(request_body.get("invoice_id", ""))
    amount = int(request_body.get("amount_cents", 0))
    return refunds.create(invoice_id, amount, session["user_id"])
''',
    },
    {
        "scenario": "api-token",
        "cwe_id": "CWE-287",
        "explanation": "The export function ignores the API token header.",
        "remediation": "Verify the presented token against the stored hash before exporting.",
        "vulnerable_focus": "ledger.export",
        "secure_focus": "hmac.compare_digest",
        "vulnerable_code": '''def export_ledger(ledger, headers: dict) -> str:
    accepted = headers.get("Accept", "text/csv")
    return ledger.export(accepted)
''',
        "secure_code": '''import hashlib
import hmac

def export_ledger(ledger, tokens, headers: dict) -> str:
    presented = headers.get("X-Api-Token", "")
    record = tokens.find_by_prefix(presented[:8])
    digest = hashlib.sha256(presented.encode()).hexdigest()
    if record is None or not hmac.compare_digest(record["token_hash"], digest):
        raise PermissionError("authentication required")
    accepted = headers.get("Accept", "text/csv")
    return ledger.export(accepted)
''',
    },
    {
        "scenario": "invoice-update",
        "cwe_id": "CWE-862",
        "explanation": "Authentication is checked, but the invoice update does not check ownership or role.",
        "remediation": "Allow the update only for the invoice owner or a billing administrator.",
        "vulnerable_focus": "invoice.update",
        "secure_focus": "billing-admin",
        "vulnerable_code": '''def update_invoice(invoices, user: dict, invoice_id: str, changes: dict) -> None:
    if not user.get("authenticated"):
        raise PermissionError("authentication required")
    invoice = invoices.get(invoice_id)
    invoice.update(changes)
''',
        "secure_code": '''def update_invoice(invoices, user: dict, invoice_id: str, changes: dict) -> None:
    if not user.get("authenticated"):
        raise PermissionError("authentication required")
    invoice = invoices.get(invoice_id)
    roles = user.get("roles") or []
    if invoice.owner_id != user.get("id") and "billing-admin" not in roles:
        raise PermissionError("not allowed to update this invoice")
    invoice.update(changes)
''',
    },
    {
        "scenario": "delete-project",
        "cwe_id": "CWE-862",
        "explanation": "Any authenticated user reaches the delete operation because no role is checked.",
        "remediation": "Require the project-admin role in addition to authentication.",
        "vulnerable_focus": "projects.delete",
        "secure_focus": "project-admin",
        "vulnerable_code": '''def delete_project(projects, user: dict, project_id: str) -> None:
    if not user.get("authenticated"):
        raise PermissionError("authentication required")
    projects.delete(project_id)
''',
        "secure_code": '''def delete_project(projects, user: dict, project_id: str) -> None:
    if not user.get("authenticated"):
        raise PermissionError("authentication required")
    if "project-admin" not in (user.get("roles") or []):
        raise PermissionError("not allowed to delete this project")
    projects.delete(project_id)
''',
    },
    {
        "scenario": "database-password",
        "cwe_id": "CWE-798",
        "explanation": "The database password is a string literal in the connection helper.",
        "remediation": "Read the password from the environment.",
        "vulnerable_focus": "ledger-db-example",
        "secure_focus": "os.environ",
        "vulnerable_code": '''def connect_ledger(connect):
    password = "ledger-db-example"
    return connect(host="db.internal", user="ledger_app", password=password, database="ledger")
''',
        "secure_code": '''import os

def connect_ledger(connect):
    password = os.environ["LEDGER_DB_PASSWORD"]
    return connect(host="db.internal", user="ledger_app", password=password, database="ledger")
''',
    },
    {
        "scenario": "api-client",
        "cwe_id": "CWE-798",
        "explanation": "The billing client embeds an API token in source.",
        "remediation": "Load the token from the environment when the process starts.",
        "vulnerable_focus": "tok_live_example",
        "secure_focus": "os.environ",
        "vulnerable_code": '''def billing_client(client_factory):
    token = "tok_live_example_4f8a"
    return client_factory("https://billing.internal", token)
''',
        "secure_code": '''import os

def billing_client(client_factory):
    token = os.environ["BILLING_API_TOKEN"]
    return client_factory("https://billing.internal", token)
''',
    },
    {
        "scenario": "password-storage",
        "cwe_id": "CWE-327",
        "explanation": "The password is stored as MD5, which is not a password hashing function.",
        "remediation": "Derive the stored value with PBKDF2-HMAC-SHA256 and a random salt.",
        "vulnerable_focus": "hashlib.md5",
        "secure_focus": "pbkdf2_hmac",
        "vulnerable_code": '''import hashlib

def store_password(users, user_id: str, password: str) -> None:
    digest = hashlib.md5(password.encode()).hexdigest()
    users.set_password_digest(user_id, digest)
''',
        "secure_code": '''import hashlib
import os

def store_password(users, user_id: str, password: str) -> None:
    salt = os.urandom(16)
    derived = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 200_000)
    users.set_password_digest(user_id, salt.hex() + ":" + derived.hex())
''',
    },
    {
        "scenario": "report-encryption",
        "cwe_id": "CWE-327",
        "explanation": "AES is used in ECB mode, which encrypts identical blocks to identical ciphertext.",
        "remediation": "Use AES-GCM with a fresh nonce so the ciphertext is authenticated.",
        "vulnerable_focus": "modes.ECB",
        "secure_focus": "modes.GCM",
        "vulnerable_code": '''from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

def encrypt_report(report: bytes, key: bytes) -> bytes:
    cipher = Cipher(algorithms.AES(key), modes.ECB())
    encryptor = cipher.encryptor()
    padded = report + bytes([16 - (len(report) % 16)]) * (16 - (len(report) % 16))
    return encryptor.update(padded) + encryptor.finalize()
''',
        "secure_code": '''import os
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

def encrypt_report(report: bytes, key: bytes) -> bytes:
    nonce = os.urandom(12)
    cipher = Cipher(algorithms.AES(key), modes.GCM(nonce))
    encryptor = cipher.encryptor()
    ciphertext = encryptor.update(report) + encryptor.finalize()
    return nonce + encryptor.tag + ciphertext
''',
    },
]
