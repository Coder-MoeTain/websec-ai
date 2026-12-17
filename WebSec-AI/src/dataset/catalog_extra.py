"""Additional authored pairs.

Every pair is synthetic. These snippets are not incidents, advisories, or
records copied from a project. They exist so PHP, Python, and JavaScript, and
the sparse CWE classes, are not represented by a single template.
"""

from __future__ import annotations

_PRIORITY = ("CWE-502", "CWE-918", "CWE-287", "CWE-862")


def _pair(scenario: str, cwe_id: str, explanation: str, remediation: str, vulnerable_focus: str, secure_focus: str, vulnerable_code: str, secure_code: str) -> dict:
    return {
        "scenario": scenario,
        "cwe_id": cwe_id,
        "explanation": explanation,
        "remediation": remediation,
        "vulnerable_focus": vulnerable_focus,
        "secure_focus": secure_focus,
        "vulnerable_code": vulnerable_code,
        "secure_code": secure_code,
    }


PYTHON = [
    _pair(
        "cache-entry",
        "CWE-502",
        "A cache value is restored with pickle, so the bytes can construct objects.",
        "Store JSON and accept only the documented cache fields.",
        "pickle.loads",
        "allowed_fields",
        """import pickle

def read_cache(blob: bytes) -> dict:
    value = pickle.loads(blob)
    return value if isinstance(value, dict) else {}
""",
        """import json

def read_cache(blob: bytes) -> dict:
    value = json.loads(blob.decode("utf-8"))
    if not isinstance(value, dict):
        raise ValueError("cache entry must be an object")
    allowed_fields = {"key", "expires"}
    if not set(value).issubset(allowed_fields):
        raise ValueError("unexpected cache field")
    return value
""",
    ),
    _pair(
        "plugin-state",
        "CWE-502",
        "Plugin state from the request is unpickled before it is stored.",
        "Accept a JSON object and copy only the plugin id and version.",
        "pickle.loads",
        "plugin_id",
        """import pickle

def save_plugin_state(raw: bytes, store) -> None:
    state = pickle.loads(raw)
    store.write(state)
""",
        """import json

def save_plugin_state(raw: bytes, store) -> None:
    state = json.loads(raw.decode("utf-8"))
    if not isinstance(state, dict):
        raise ValueError("plugin state must be an object")
    plugin_id = str(state.get("plugin_id") or "")
    version = str(state.get("version") or "")
    if not plugin_id or not version:
        raise ValueError("plugin id and version are required")
    store.write({"plugin_id": plugin_id, "version": version})
""",
    ),
    _pair(
        "preview-fetch",
        "CWE-918",
        "The preview URL is fetched with no restriction on host or scheme.",
        "Allow only https hosts that are on the preview allowlist.",
        "urlopen",
        "allowed_hosts",
        """import urllib.request

def fetch_preview(target: str) -> bytes:
    with urllib.request.urlopen(target, timeout=5) as response:
        return response.read(200000)
""",
        """import urllib.request
from urllib.parse import urlparse

def fetch_preview(target: str) -> bytes:
    parsed = urlparse(target)
    allowed_hosts = {"cdn.example.com", "images.example.com"}
    if parsed.scheme != "https" or parsed.hostname not in allowed_hosts:
        raise ValueError("preview host is not allowed")
    with urllib.request.urlopen(target, timeout=5) as response:
        return response.read(200000)
""",
    ),
    _pair(
        "avatar-proxy",
        "CWE-918",
        "The avatar proxy downloads whatever URL the profile supplies.",
        "Reject destinations that are not on the avatar host allowlist.",
        "urlopen",
        "allowed_hosts",
        """import urllib.request

def download_avatar(image_url: str) -> bytes:
    request = urllib.request.Request(image_url, method="GET")
    with urllib.request.urlopen(request, timeout=5) as response:
        return response.read(500000)
""",
        """import urllib.request
from urllib.parse import urlparse

def download_avatar(image_url: str) -> bytes:
    parsed = urlparse(image_url)
    allowed_hosts = {"avatars.example.com"}
    if parsed.scheme != "https" or parsed.hostname not in allowed_hosts:
        raise ValueError("avatar host is not allowed")
    request = urllib.request.Request(image_url, method="GET")
    with urllib.request.urlopen(request, timeout=5) as response:
        return response.read(500000)
""",
    ),
    _pair(
        "password-reset",
        "CWE-287",
        "The reset completes without checking the one-time token.",
        "Require a matching unused reset token before changing the password.",
        "update_password",
        "token_matches",
        """def reset_password(users, email: str, new_password: str) -> None:
    if len(new_password) < 12:
        raise ValueError("password is too short")
    users.update_password(email, new_password)
""",
        """def reset_password(users, email: str, token: str, new_password: str) -> None:
    if len(new_password) < 12:
        raise ValueError("password is too short")
    record = users.find_reset(email)
    token_matches = record is not None and record["token"] == token and not record["used"]
    if not token_matches:
        raise PermissionError("reset token was not accepted")
    users.update_password(email, new_password)
    users.mark_reset_used(email)
""",
    ),
    _pair(
        "staff-login",
        "CWE-287",
        "The staff page opens when the user name is non-empty.",
        "Accept the session only after the password check returns success.",
        "open_staff",
        "password_ok",
        """def open_staff(user_name: str) -> str:
    if not user_name.strip():
        raise ValueError("user name is required")
    return "staff-home"
""",
        """def open_staff(user_name: str, password: str, directory) -> str:
    if not user_name.strip():
        raise ValueError("user name is required")
    password_ok = directory.verify(user_name, password)
    if not password_ok:
        raise PermissionError("authentication failed")
    return "staff-home"
""",
    ),
    _pair(
        "document-acl",
        "CWE-862",
        "Any signed-in user can read a document by id.",
        "After authentication, allow the read only if the user owns the document or has an explicit grant.",
        "documents.read",
        "can_read",
        """def read_document(documents, user_id: str, document_id: str) -> dict:
    if not user_id:
        raise PermissionError("authentication required")
    return documents.read(document_id)
""",
        """def read_document(documents, grants, user_id: str, document_id: str) -> dict:
    if not user_id:
        raise PermissionError("authentication required")
    document = documents.read(document_id)
    can_read = document["owner_id"] == user_id or grants.exists(user_id, document_id)
    if not can_read:
        raise PermissionError("not allowed to read this document")
    return document
""",
    ),
    _pair(
        "transfer-owner",
        "CWE-862",
        "The transfer runs for any caller who names a project.",
        "Require the caller to be the current owner before changing ownership.",
        "projects.transfer",
        "is_owner",
        """def transfer_project(projects, project_id: str, new_owner: str) -> None:
    if not new_owner.strip():
        raise ValueError("new owner is required")
    projects.transfer(project_id, new_owner)
""",
        """def transfer_project(projects, actor_id: str, project_id: str, new_owner: str) -> None:
    if not new_owner.strip():
        raise ValueError("new owner is required")
    project = projects.get(project_id)
    is_owner = project["owner_id"] == actor_id
    if not is_owner:
        raise PermissionError("only the owner can transfer this project")
    projects.transfer(project_id, new_owner)
""",
    ),
    _pair(
        "comment-search",
        "CWE-89",
        "The comment search term is concatenated into the SQL statement.",
        "Bind the search term as a parameter.",
        "cursor.execute(sql)",
        'cursor.execute(sql, ("%" + term + "%",))',
        """import sqlite3

def search_comments(connection: sqlite3.Connection, term: str):
    sql = "SELECT id, body FROM comments WHERE body LIKE '%" + term + "%'"
    cursor = connection.cursor()
    cursor.execute(sql)
    return cursor.fetchall()
""",
        """import sqlite3

def search_comments(connection: sqlite3.Connection, term: str):
    sql = "SELECT id, body FROM comments WHERE body LIKE ?"
    cursor = connection.cursor()
    cursor.execute(sql, ("%" + term + "%",))
    return cursor.fetchall()
""",
    ),
    _pair(
        "export-table",
        "CWE-79",
        "Comment text is placed into an HTML table without encoding.",
        "HTML-encode the comment before inserting it into the cell.",
        "return row",
        "html.escape",
        """def render_comment_row(comment: dict) -> str:
    row = "<tr><td>" + str(comment.get("author") or "") + "</td><td>" + str(comment.get("body") or "") + "</td></tr>"
    return row
""",
        """import html

def render_comment_row(comment: dict) -> str:
    author = html.escape(str(comment.get("author") or ""))
    body = html.escape(str(comment.get("body") or ""))
    return "<tr><td>" + author + "</td><td>" + body + "</td></tr>"
""",
    ),
    _pair(
        "archive-unpack",
        "CWE-78",
        "The archive name is interpolated into a shell command.",
        "Pass the archive path as an argument list and do not use a shell.",
        "os.system",
        "subprocess.run",
        """import os

def unpack_archive(archive_name: str, destination: str) -> None:
    os.system("tar -xf " + archive_name + " -C " + destination)
""",
        """import subprocess

def unpack_archive(archive_name: str, destination: str) -> None:
    subprocess.run(["tar", "-xf", archive_name, "-C", destination], check=True)
""",
    ),
    _pair(
        "log-read",
        "CWE-22",
        "The log name is joined onto the log directory without checking the result.",
        "Resolve the path and reject it when it leaves the log directory.",
        "return path.read_text",
        "is_relative_to",
        """from pathlib import Path

def read_log(log_root: Path, log_name: str) -> str:
    path = log_root / log_name
    return path.read_text(encoding="utf-8")
""",
        """from pathlib import Path

def read_log(log_root: Path, log_name: str) -> str:
    root = log_root.resolve()
    path = (log_root / log_name).resolve()
    if not path.is_relative_to(root):
        raise ValueError("log path escapes the log directory")
    return path.read_text(encoding="utf-8")
""",
    ),
]


PHP = [
    _pair(
        "cache-entry",
        "CWE-502",
        "A cache blob is passed to unserialize.",
        "Decode JSON and reject fields outside the cache schema.",
        "unserialize(",
        "allowed",
        """<?php
function readCache(string $blob): array
{
    $value = unserialize($blob);
    return is_array($value) ? $value : [];
}
""",
        """<?php
function readCache(string $blob): array
{
    $value = json_decode($blob, true);
    if (!is_array($value)) {
        throw new RuntimeException('cache entry must be an object');
    }
    $allowed = ['key' => true, 'expires' => true];
    foreach (array_keys($value) as $field) {
        if (!isset($allowed[$field])) {
            throw new RuntimeException('unexpected cache field');
        }
    }
    return $value;
}
""",
    ),
    _pair(
        "plugin-state",
        "CWE-502",
        "Plugin state from the client is unserialized and stored.",
        "Decode JSON and copy only the plugin id and version.",
        "unserialize(",
        "plugin_id",
        """<?php
function savePluginState(string $raw, PluginStore $store): void
{
    $state = unserialize($raw);
    $store->write($state);
}
""",
        """<?php
function savePluginState(string $raw, PluginStore $store): void
{
    $state = json_decode($raw, true);
    if (!is_array($state)) {
        throw new RuntimeException('plugin state must be an object');
    }
    $pluginId = (string) ($state['plugin_id'] ?? '');
    $version = (string) ($state['version'] ?? '');
    if ($pluginId === '' || $version === '') {
        throw new RuntimeException('plugin id and version are required');
    }
    $store->write(['plugin_id' => $pluginId, 'version' => $version]);
}
""",
    ),
    _pair(
        "preview-fetch",
        "CWE-918",
        "The preview target is passed to file_get_contents with no host check.",
        "Allow only https hosts on the preview allowlist.",
        "file_get_contents",
        "allowedHosts",
        """<?php
function fetchPreview(string $target): string
{
    $body = file_get_contents($target);
    return $body === false ? '' : substr($body, 0, 200000);
}
""",
        """<?php
function fetchPreview(string $target): string
{
    $parts = parse_url($target);
    $allowedHosts = ['cdn.example.com' => true, 'images.example.com' => true];
    $host = $parts['host'] ?? '';
    if (($parts['scheme'] ?? '') !== 'https' || !isset($allowedHosts[$host])) {
        throw new RuntimeException('preview host is not allowed');
    }
    $body = file_get_contents($target);
    return $body === false ? '' : substr($body, 0, 200000);
}
""",
    ),
    _pair(
        "avatar-proxy",
        "CWE-918",
        "The avatar URL is downloaded without a destination check.",
        "Reject avatar URLs whose host is not on the allowlist.",
        "file_get_contents",
        "allowedHosts",
        """<?php
function downloadAvatar(string $imageUrl): string
{
    $body = file_get_contents($imageUrl);
    if ($body === false) {
        throw new RuntimeException('avatar download failed');
    }
    return substr($body, 0, 500000);
}
""",
        """<?php
function downloadAvatar(string $imageUrl): string
{
    $parts = parse_url($imageUrl);
    $allowedHosts = ['avatars.example.com' => true];
    $host = $parts['host'] ?? '';
    if (($parts['scheme'] ?? '') !== 'https' || !isset($allowedHosts[$host])) {
        throw new RuntimeException('avatar host is not allowed');
    }
    $body = file_get_contents($imageUrl);
    if ($body === false) {
        throw new RuntimeException('avatar download failed');
    }
    return substr($body, 0, 500000);
}
""",
    ),
    _pair(
        "password-reset",
        "CWE-287",
        "The password is changed without checking a reset token.",
        "Require a matching unused reset token before the update.",
        "updatePassword",
        "hash_equals",
        """<?php
function resetPassword(UserStore $users, string $email, string $newPassword): void
{
    if (strlen($newPassword) < 12) {
        throw new RuntimeException('password is too short');
    }
    $users->updatePassword($email, $newPassword);
}
""",
        """<?php
function resetPassword(UserStore $users, string $email, string $token, string $newPassword): void
{
    if (strlen($newPassword) < 12) {
        throw new RuntimeException('password is too short');
    }
    $record = $users->findReset($email);
    $matches = is_array($record) && hash_equals((string) $record['token'], $token) && empty($record['used']);
    if (!$matches) {
        throw new RuntimeException('reset token was not accepted');
    }
    $users->updatePassword($email, $newPassword);
    $users->markResetUsed($email);
}
""",
    ),
    _pair(
        "staff-login",
        "CWE-287",
        "The staff page is returned whenever the user name is non-empty.",
        "Open the page only after the directory verifies the password.",
        "return 'staff-home'",
        "verify(",
        """<?php
function openStaff(string $userName): string
{
    if (trim($userName) === '') {
        throw new RuntimeException('user name is required');
    }
    return 'staff-home';
}
""",
        """<?php
function openStaff(string $userName, string $password, Directory $directory): string
{
    if (trim($userName) === '') {
        throw new RuntimeException('user name is required');
    }
    if (!$directory->verify($userName, $password)) {
        throw new RuntimeException('authentication failed');
    }
    return 'staff-home';
}
""",
    ),
    _pair(
        "document-acl",
        "CWE-862",
        "A signed-in user can read any document id.",
        "Allow the read only for the owner or an explicit grant.",
        "return $documents",
        "canRead",
        """<?php
function readDocument(DocumentStore $documents, string $userId, string $documentId): array
{
    if ($userId === '') {
        throw new RuntimeException('authentication required');
    }
    return $documents->read($documentId);
}
""",
        """<?php
function readDocument(DocumentStore $documents, GrantStore $grants, string $userId, string $documentId): array
{
    if ($userId === '') {
        throw new RuntimeException('authentication required');
    }
    $document = $documents->read($documentId);
    $canRead = ($document['owner_id'] ?? '') === $userId || $grants->exists($userId, $documentId);
    if (!$canRead) {
        throw new RuntimeException('not allowed to read this document');
    }
    return $document;
}
""",
    ),
    _pair(
        "transfer-owner",
        "CWE-862",
        "Any caller who names a project can change its owner.",
        "Require the caller to be the current owner.",
        "transfer(",
        "isOwner",
        """<?php
function transferProject(ProjectStore $projects, string $projectId, string $newOwner): void
{
    if (trim($newOwner) === '') {
        throw new RuntimeException('new owner is required');
    }
    $projects->transfer($projectId, $newOwner);
}
""",
        """<?php
function transferProject(ProjectStore $projects, string $actorId, string $projectId, string $newOwner): void
{
    if (trim($newOwner) === '') {
        throw new RuntimeException('new owner is required');
    }
    $project = $projects->get($projectId);
    $isOwner = ($project['owner_id'] ?? '') === $actorId;
    if (!$isOwner) {
        throw new RuntimeException('only the owner can transfer this project');
    }
    $projects->transfer($projectId, $newOwner);
}
""",
    ),
    _pair(
        "comment-search",
        "CWE-89",
        "The comment search term is concatenated into SQL.",
        "Bind the search term as a parameter.",
        "->query($sql)",
        "execute([",
        """<?php
function searchComments(PDO $db, string $term): array
{
    $sql = "SELECT id, body FROM comments WHERE body LIKE '%" . $term . "%'";
    return $db->query($sql)->fetchAll();
}
""",
        """<?php
function searchComments(PDO $db, string $term): array
{
    $statement = $db->prepare('SELECT id, body FROM comments WHERE body LIKE ?');
    $statement->execute(['%' . $term . '%']);
    return $statement->fetchAll();
}
""",
    ),
    _pair(
        "export-table",
        "CWE-79",
        "Comment text is written into an HTML row without encoding.",
        "HTML-encode the author and the body.",
        "return $row",
        "htmlspecialchars",
        """<?php
function renderCommentRow(array $comment): string
{
    $row = '<tr><td>' . ($comment['author'] ?? '') . '</td><td>' . ($comment['body'] ?? '') . '</td></tr>';
    return $row;
}
""",
        """<?php
function renderCommentRow(array $comment): string
{
    $author = htmlspecialchars((string) ($comment['author'] ?? ''), ENT_QUOTES, 'UTF-8');
    $body = htmlspecialchars((string) ($comment['body'] ?? ''), ENT_QUOTES, 'UTF-8');
    return '<tr><td>' . $author . '</td><td>' . $body . '</td></tr>';
}
""",
    ),
    _pair(
        "archive-unpack",
        "CWE-78",
        "The archive name is interpolated into a shell command.",
        "Pass arguments to the process API without a shell.",
        "shell_exec",
        "proc_open",
        """<?php
function unpackArchive(string $archiveName, string $destination): void
{
    shell_exec('tar -xf ' . $archiveName . ' -C ' . $destination);
}
""",
        """<?php
function unpackArchive(string $archiveName, string $destination): void
{
    $command = ['tar', '-xf', $archiveName, '-C', $destination];
    $process = proc_open($command, [], $pipes);
    if (!is_resource($process)) {
        throw new RuntimeException('could not start tar');
    }
    $status = proc_close($process);
    if ($status !== 0) {
        throw new RuntimeException('tar failed');
    }
}
""",
    ),
    _pair(
        "log-read",
        "CWE-22",
        "The log name is joined to the log directory without a containment check.",
        "Reject the path when its real location leaves the log directory.",
        "file_get_contents",
        "realpath",
        """<?php
function readLog(string $logRoot, string $logName): string
{
    return (string) file_get_contents($logRoot . '/' . $logName);
}
""",
        """<?php
function readLog(string $logRoot, string $logName): string
{
    $root = realpath($logRoot);
    $path = realpath($logRoot . '/' . $logName);
    if ($root === false || $path === false || !str_starts_with($path, $root . DIRECTORY_SEPARATOR)) {
        throw new RuntimeException('log path escapes the log directory');
    }
    return (string) file_get_contents($path);
}
""",
    ),
]


JAVASCRIPT = [
    _pair(
        "cache-entry",
        "CWE-502",
        "A cache buffer is decoded with node-serialize, which can construct objects.",
        "Parse JSON and accept only the documented fields.",
        "serialize.unserialize",
        "allowed",
        """const serialize = require("node-serialize");

function readCache(blob) {
  const value = serialize.unserialize(blob.toString("utf8"));
  return value && typeof value === "object" ? value : {};
}
""",
        """function readCache(blob) {
  const value = JSON.parse(blob.toString("utf8"));
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw new Error("cache entry must be an object");
  }
  const allowed = new Set(["key", "expires"]);
  for (const field of Object.keys(value)) {
    if (!allowed.has(field)) {
      throw new Error("unexpected cache field");
    }
  }
  return value;
}
""",
    ),
    _pair(
        "plugin-state",
        "CWE-502",
        "Plugin state submitted by the client is unserialized.",
        "Parse JSON and copy only the plugin id and version.",
        "serialize.unserialize",
        "plugin_id",
        """const serialize = require("node-serialize");

function savePluginState(raw, store) {
  const state = serialize.unserialize(raw.toString("utf8"));
  store.write(state);
}
""",
        """function savePluginState(raw, store) {
  const state = JSON.parse(raw.toString("utf8"));
  if (!state || typeof state !== "object") {
    throw new Error("plugin state must be an object");
  }
  const pluginId = String(state.plugin_id || "");
  const version = String(state.version || "");
  if (!pluginId || !version) {
    throw new Error("plugin id and version are required");
  }
  store.write({ plugin_id: pluginId, version });
}
""",
    ),
    _pair(
        "preview-fetch",
        "CWE-918",
        "The preview URL is fetched with no host restriction.",
        "Allow only https hosts on the preview allowlist.",
        "fetch(target)",
        "allowedHosts",
        """async function fetchPreview(target) {
  const response = await fetch(target);
  return Buffer.from(await response.arrayBuffer()).subarray(0, 200000);
}
""",
        """async function fetchPreview(target) {
  const parsed = new URL(target);
  const allowedHosts = new Set(["cdn.example.com", "images.example.com"]);
  if (parsed.protocol !== "https:" || !allowedHosts.has(parsed.hostname)) {
    throw new Error("preview host is not allowed");
  }
  const response = await fetch(target);
  return Buffer.from(await response.arrayBuffer()).subarray(0, 200000);
}
""",
    ),
    _pair(
        "avatar-proxy",
        "CWE-918",
        "The avatar proxy downloads the profile-supplied URL.",
        "Reject avatar hosts that are not on the allowlist.",
        "fetch(imageUrl)",
        "allowedHosts",
        """async function downloadAvatar(imageUrl) {
  const response = await fetch(imageUrl);
  if (!response.ok) {
    throw new Error("avatar download failed");
  }
  return Buffer.from(await response.arrayBuffer()).subarray(0, 500000);
}
""",
        """async function downloadAvatar(imageUrl) {
  const parsed = new URL(imageUrl);
  const allowedHosts = new Set(["avatars.example.com"]);
  if (parsed.protocol !== "https:" || !allowedHosts.has(parsed.hostname)) {
    throw new Error("avatar host is not allowed");
  }
  const response = await fetch(imageUrl);
  if (!response.ok) {
    throw new Error("avatar download failed");
  }
  return Buffer.from(await response.arrayBuffer()).subarray(0, 500000);
}
""",
    ),
    _pair(
        "password-reset",
        "CWE-287",
        "The reset updates the password without checking a token.",
        "Require a matching unused reset token before the update.",
        "updatePassword",
        "tokenMatches",
        """async function resetPassword(users, email, newPassword) {
  if (newPassword.length < 12) {
    throw new Error("password is too short");
  }
  await users.updatePassword(email, newPassword);
}
""",
        """async function resetPassword(users, email, token, newPassword) {
  if (newPassword.length < 12) {
    throw new Error("password is too short");
  }
  const record = await users.findReset(email);
  const tokenMatches = record && record.token === token && !record.used;
  if (!tokenMatches) {
    throw new Error("reset token was not accepted");
  }
  await users.updatePassword(email, newPassword);
  await users.markResetUsed(email);
}
""",
    ),
    _pair(
        "staff-login",
        "CWE-287",
        "The staff page opens when the user name is non-empty.",
        "Require a successful password verification first.",
        "return \"staff-home\"",
        "verify(",
        """function openStaff(userName) {
  if (!userName.trim()) {
    throw new Error("user name is required");
  }
  return "staff-home";
}
""",
        """function openStaff(userName, password, directory) {
  if (!userName.trim()) {
    throw new Error("user name is required");
  }
  if (!directory.verify(userName, password)) {
    throw new Error("authentication failed");
  }
  return "staff-home";
}
""",
    ),
    _pair(
        "document-acl",
        "CWE-862",
        "Any signed-in user can read a document by id.",
        "Allow the read only for the owner or an explicit grant.",
        "documents.read",
        "canRead",
        """async function readDocument(documents, userId, documentId) {
  if (!userId) {
    throw new Error("authentication required");
  }
  return documents.read(documentId);
}
""",
        """async function readDocument(documents, grants, userId, documentId) {
  if (!userId) {
    throw new Error("authentication required");
  }
  const document = await documents.read(documentId);
  const canRead = document.owner_id === userId || (await grants.exists(userId, documentId));
  if (!canRead) {
    throw new Error("not allowed to read this document");
  }
  return document;
}
""",
    ),
    _pair(
        "transfer-owner",
        "CWE-862",
        "Any caller who names a project can change its owner.",
        "Require the caller to be the current owner.",
        "projects.transfer",
        "isOwner",
        """async function transferProject(projects, projectId, newOwner) {
  if (!newOwner.trim()) {
    throw new Error("new owner is required");
  }
  await projects.transfer(projectId, newOwner);
}
""",
        """async function transferProject(projects, actorId, projectId, newOwner) {
  if (!newOwner.trim()) {
    throw new Error("new owner is required");
  }
  const project = await projects.get(projectId);
  const isOwner = project.owner_id === actorId;
  if (!isOwner) {
    throw new Error("only the owner can transfer this project");
  }
  await projects.transfer(projectId, newOwner);
}
""",
    ),
    _pair(
        "comment-search",
        "CWE-89",
        "The comment search term is concatenated into SQL.",
        "Bind the search term as a parameter.",
        "db.query(sql)",
        "db.query(sql, [",
        """async function searchComments(db, term) {
  const sql = "SELECT id, body FROM comments WHERE body LIKE '%" + term + "%'";
  return db.query(sql);
}
""",
        """async function searchComments(db, term) {
  const sql = "SELECT id, body FROM comments WHERE body LIKE ?";
  return db.query(sql, ["%" + term + "%"]);
}
""",
    ),
    _pair(
        "export-table",
        "CWE-79",
        "Comment text is inserted into HTML without encoding.",
        "Escape the author and the body for HTML.",
        "return row",
        "escapeHtml",
        """function renderCommentRow(comment) {
  const row = "<tr><td>" + (comment.author || "") + "</td><td>" + (comment.body || "") + "</td></tr>";
  return row;
}
""",
        """function renderCommentRow(comment) {
  const escapeHtml = (value) => String(value).replace(/[&<>"]/g, (ch) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[ch]));
  const author = escapeHtml(comment.author || "");
  const body = escapeHtml(comment.body || "");
  return "<tr><td>" + author + "</td><td>" + body + "</td></tr>";
}
""",
    ),
    _pair(
        "archive-unpack",
        "CWE-78",
        "The archive name is interpolated into a shell command.",
        "Pass the arguments as an array without a shell.",
        "exec(",
        "execFile(",
        """const { exec } = require("child_process");

function unpackArchive(archiveName, destination) {
  exec("tar -xf " + archiveName + " -C " + destination);
}
""",
        """const { execFile } = require("child_process");

function unpackArchive(archiveName, destination) {
  execFile("tar", ["-xf", archiveName, "-C", destination]);
}
""",
    ),
    _pair(
        "log-read",
        "CWE-22",
        "The log name is joined to the log directory without a containment check.",
        "Resolve the path and reject it when it leaves the log directory.",
        "readFileSync",
        "startsWith",
        """const path = require("path");
const fs = require("fs");

function readLog(logRoot, logName) {
  return fs.readFileSync(path.join(logRoot, logName), "utf8");
}
""",
        """const path = require("path");
const fs = require("fs");

function readLog(logRoot, logName) {
  const root = path.resolve(logRoot);
  const full = path.resolve(logRoot, logName);
  if (!full.startsWith(root + path.sep)) {
    throw new Error("log path escapes the log directory");
  }
  return fs.readFileSync(full, "utf8");
}
""",
    ),
]


JAVA = [
    _pair(
        "cache-entry",
        "CWE-502",
        "A cache blob is restored with ObjectInputStream.",
        "Read JSON text and accept only the documented fields.",
        "ObjectInputStream",
        "allowed",
        """import java.io.ByteArrayInputStream;
import java.io.ObjectInputStream;

public final class CacheEntry {
    public Object readCache(byte[] blob) throws Exception {
        try (ObjectInputStream input = new ObjectInputStream(new ByteArrayInputStream(blob))) {
            return input.readObject();
        }
    }
}
""",
        """import java.nio.charset.StandardCharsets;
import java.util.Set;

public final class CacheEntry {
    public String readCache(byte[] blob) {
        String text = new String(blob, StandardCharsets.UTF_8);
        Set<String> allowed = Set.of("key", "expires");
        if (!text.contains("key") || !allowed.contains("key")) {
            throw new IllegalArgumentException("cache field is not allowed");
        }
        return text;
    }
}
""",
    ),
    _pair(
        "plugin-state",
        "CWE-502",
        "Plugin bytes from the request are deserialized as a Java object.",
        "Copy only the plugin id and version from a restricted parser.",
        "readObject",
        "pluginId",
        """import java.io.ByteArrayInputStream;
import java.io.ObjectInputStream;

public final class PluginState {
    public Object save(byte[] raw) throws Exception {
        try (ObjectInputStream input = new ObjectInputStream(new ByteArrayInputStream(raw))) {
            return input.readObject();
        }
    }
}
""",
        """import java.nio.charset.StandardCharsets;

public final class PluginState {
    public String save(byte[] raw) {
        String text = new String(raw, StandardCharsets.UTF_8);
        String pluginId = text.contains("plugin_id") ? "present" : "";
        if (pluginId.isEmpty()) {
            throw new IllegalArgumentException("plugin id is required");
        }
        return pluginId;
    }
}
""",
    ),
    _pair(
        "preview-fetch",
        "CWE-918",
        "The preview target is opened with no host check.",
        "Allow only https hosts on the preview allowlist.",
        "openStream",
        "allowed",
        """import java.net.URI;
import java.net.URL;

public final class PreviewFetch {
    public byte[] fetch(String target) throws Exception {
        return URI.create(target).toURL().openStream().readAllBytes();
    }
}
""",
        """import java.net.URI;
import java.util.Set;

public final class PreviewFetch {
    public byte[] fetch(String target) throws Exception {
        URI uri = URI.create(target);
        Set<String> allowed = Set.of("cdn.example.com", "images.example.com");
        if (!"https".equals(uri.getScheme()) || !allowed.contains(uri.getHost())) {
            throw new IllegalArgumentException("preview host is not allowed");
        }
        return uri.toURL().openStream().readAllBytes();
    }
}
""",
    ),
    _pair(
        "avatar-proxy",
        "CWE-918",
        "The avatar URL is downloaded as supplied by the profile.",
        "Reject hosts that are not on the avatar allowlist.",
        "openStream",
        "allowed",
        """import java.net.URI;

public final class AvatarProxy {
    public byte[] download(String imageUrl) throws Exception {
        return URI.create(imageUrl).toURL().openStream().readNBytes(500000);
    }
}
""",
        """import java.net.URI;
import java.util.Set;

public final class AvatarProxy {
    public byte[] download(String imageUrl) throws Exception {
        URI uri = URI.create(imageUrl);
        Set<String> allowed = Set.of("avatars.example.com");
        if (!"https".equals(uri.getScheme()) || !allowed.contains(uri.getHost())) {
            throw new IllegalArgumentException("avatar host is not allowed");
        }
        return uri.toURL().openStream().readNBytes(500000);
    }
}
""",
    ),
    _pair(
        "password-reset",
        "CWE-287",
        "The password update does not check a reset token.",
        "Require a matching unused token before updating the password.",
        "updatePassword",
        "tokenMatches",
        """public final class PasswordReset {
    public void reset(UserStore users, String email, String newPassword) {
        if (newPassword.length() < 12) {
            throw new IllegalArgumentException("password is too short");
        }
        users.updatePassword(email, newPassword);
    }
}
""",
        """public final class PasswordReset {
    public void reset(UserStore users, String email, String token, String newPassword) {
        if (newPassword.length() < 12) {
            throw new IllegalArgumentException("password is too short");
        }
        ResetRecord record = users.findReset(email);
        boolean tokenMatches = record != null && record.token().equals(token) && !record.used();
        if (!tokenMatches) {
            throw new SecurityException("reset token was not accepted");
        }
        users.updatePassword(email, newPassword);
        users.markResetUsed(email);
    }
}
""",
    ),
    _pair(
        "staff-login",
        "CWE-287",
        "The staff page opens when the user name is non-empty.",
        "Require the directory to verify the password first.",
        "return \"staff-home\"",
        "verify(",
        """public final class StaffLogin {
    public String open(String userName) {
        if (userName.isBlank()) {
            throw new IllegalArgumentException("user name is required");
        }
        return "staff-home";
    }
}
""",
        """public final class StaffLogin {
    public String open(String userName, String password, Directory directory) {
        if (userName.isBlank()) {
            throw new IllegalArgumentException("user name is required");
        }
        if (!directory.verify(userName, password)) {
            throw new SecurityException("authentication failed");
        }
        return "staff-home";
    }
}
""",
    ),
    _pair(
        "document-acl",
        "CWE-862",
        "Any signed-in user can read a document by id.",
        "Allow the read only for the owner or an explicit grant.",
        "documents.read",
        "canRead",
        """public final class DocumentAcl {
    public Document read(DocumentStore documents, String userId, String documentId) {
        if (userId.isBlank()) {
            throw new SecurityException("authentication required");
        }
        return documents.read(documentId);
    }
}
""",
        """public final class DocumentAcl {
    public Document read(DocumentStore documents, GrantStore grants, String userId, String documentId) {
        if (userId.isBlank()) {
            throw new SecurityException("authentication required");
        }
        Document document = documents.read(documentId);
        boolean canRead = document.ownerId().equals(userId) || grants.exists(userId, documentId);
        if (!canRead) {
            throw new SecurityException("not allowed to read this document");
        }
        return document;
    }
}
""",
    ),
    _pair(
        "transfer-owner",
        "CWE-862",
        "Any caller who names a project can change its owner.",
        "Require the caller to be the current owner.",
        "projects.transfer",
        "isOwner",
        """public final class TransferOwner {
    public void transfer(ProjectStore projects, String projectId, String newOwner) {
        if (newOwner.isBlank()) {
            throw new IllegalArgumentException("new owner is required");
        }
        projects.transfer(projectId, newOwner);
    }
}
""",
        """public final class TransferOwner {
    public void transfer(ProjectStore projects, String actorId, String projectId, String newOwner) {
        if (newOwner.isBlank()) {
            throw new IllegalArgumentException("new owner is required");
        }
        Project project = projects.get(projectId);
        boolean isOwner = project.ownerId().equals(actorId);
        if (!isOwner) {
            throw new SecurityException("only the owner can transfer this project");
        }
        projects.transfer(projectId, newOwner);
    }
}
""",
    ),
]


EXTRA_PAIRS = {
    "python": PYTHON,
    "php": PHP,
    "javascript": JAVASCRIPT,
    "java": JAVA,
}

assert all(pair["cwe_id"] for pairs in EXTRA_PAIRS.values() for pair in pairs)
assert set(_PRIORITY).issubset({pair["cwe_id"] for pairs in EXTRA_PAIRS.values() for pair in pairs})
