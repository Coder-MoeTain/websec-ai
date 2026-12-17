"""Authored PHP pairs. These are synthetic examples, not incidents."""

from __future__ import annotations

PAIRS = [
    {
        "scenario": "account-lookup",
        "cwe_id": "CWE-89",
        "explanation": "The account id from the request is concatenated into the SQL statement.",
        "remediation": "Prepare the statement and bind the account id and tenant as parameters.",
        "vulnerable_focus": "$db->query(",
        "secure_focus": "bind_param",
        "vulnerable_code": """<?php
function loadAccount(mysqli $db, string $accountId, string $tenant): ?array
{
    $tenant = trim($tenant);
    if ($tenant === '') {
        return null;
    }
    $sql = "SELECT id, email, status FROM accounts WHERE id = '" . $accountId . "' AND tenant = '" . $tenant . "'";
    $result = $db->query($sql);
    if ($result === false) {
        return null;
    }
    $row = $result->fetch_assoc();
    return $row === null ? null : $row;
}
""",
        "secure_code": """<?php
function loadAccount(mysqli $db, string $accountId, string $tenant): ?array
{
    $tenant = trim($tenant);
    if ($tenant === '') {
        return null;
    }
    $statement = $db->prepare('SELECT id, email, status FROM accounts WHERE id = ? AND tenant = ?');
    if ($statement === false) {
        return null;
    }
    $statement->bind_param('ss', $accountId, $tenant);
    $statement->execute();
    $result = $statement->get_result();
    $row = $result->fetch_assoc();
    $statement->close();
    return $row === null ? null : $row;
}
""",
    },
    {
        "scenario": "invoice-report",
        "cwe_id": "CWE-89",
        "explanation": "The report filter is inserted into the SQL text with string concatenation.",
        "remediation": "Keep the SQL text fixed and bind the status filter.",
        "vulnerable_focus": "$db->query(",
        "secure_focus": "bind_param",
        "vulnerable_code": """<?php
function listInvoices(mysqli $db, string $status, int $limit): array
{
    if ($limit < 1 || $limit > 100) {
        $limit = 20;
    }
    $sql = "SELECT id, total_cents FROM invoices WHERE status = '" . $status . "' ORDER BY id DESC LIMIT " . $limit;
    $result = $db->query($sql);
    if ($result === false) {
        return [];
    }
    return $result->fetch_all(MYSQLI_ASSOC);
}
""",
        "secure_code": """<?php
function listInvoices(mysqli $db, string $status, int $limit): array
{
    if ($limit < 1 || $limit > 100) {
        $limit = 20;
    }
    $statement = $db->prepare('SELECT id, total_cents FROM invoices WHERE status = ? ORDER BY id DESC LIMIT ?');
    if ($statement === false) {
        return [];
    }
    $statement->bind_param('si', $status, $limit);
    $statement->execute();
    $result = $statement->get_result();
    return $result->fetch_all(MYSQLI_ASSOC);
}
""",
    },
    {
        "scenario": "profile-bio",
        "cwe_id": "CWE-79",
        "explanation": "The profile biography is written into the HTML page without encoding.",
        "remediation": "Encode the biography for HTML body context before inserting it.",
        "vulnerable_focus": "<section>",
        "secure_focus": "htmlspecialchars",
        "vulnerable_code": """<?php
function renderProfile(array $profile): string
{
    $name = $profile['name'] ?? 'member';
    $bio = $profile['bio'] ?? '';
    return "<article><h1>" . $name . "</h1><section>" . $bio . "</section></article>";
}
""",
        "secure_code": """<?php
function renderProfile(array $profile): string
{
    $name = htmlspecialchars($profile['name'] ?? 'member', ENT_QUOTES, 'UTF-8');
    $bio = htmlspecialchars($profile['bio'] ?? '', ENT_QUOTES, 'UTF-8');
    return "<article><h1>" . $name . "</h1><section>" . $bio . "</section></article>";
}
""",
    },
    {
        "scenario": "search-results",
        "cwe_id": "CWE-79",
        "explanation": "The search term is echoed into the results page as HTML.",
        "remediation": "Encode the search term before placing it in the page.",
        "vulnerable_focus": "echo '<p>Results for '",
        "secure_focus": "htmlspecialchars",
        "vulnerable_code": """<?php
function renderSearchHeading(string $term, int $count): void
{
    $term = trim($term);
    echo '<p>Results for ' . $term . ' (' . $count . ')</p>';
}
""",
        "secure_code": """<?php
function renderSearchHeading(string $term, int $count): void
{
    $safe = htmlspecialchars(trim($term), ENT_QUOTES, 'UTF-8');
    echo '<p>Results for ' . $safe . ' (' . $count . ')</p>';
}
""",
    },
    {
        "scenario": "image-convert",
        "cwe_id": "CWE-78",
        "explanation": "The uploaded file name is concatenated into a shell command.",
        "remediation": "Pass the converter and its arguments as an argument vector without a shell.",
        "vulnerable_focus": "shell_exec(",
        "secure_focus": "proc_open",
        "vulnerable_code": """<?php
function convertUpload(string $uploadName, string $workDir): string
{
    $source = $workDir . '/' . $uploadName;
    $destination = $workDir . '/' . $uploadName . '.png';
    $command = 'convert ' . $source . ' ' . $destination;
    $output = shell_exec($command);
    return is_string($output) ? $output : '';
}
""",
        "secure_code": """<?php
function convertUpload(string $uploadName, string $workDir): string
{
    if ($uploadName === '' || str_contains($uploadName, '/') || str_contains($uploadName, '..')) {
        throw new InvalidArgumentException('upload name must be a single path segment');
    }
    $source = $workDir . '/' . $uploadName;
    $destination = $workDir . '/' . $uploadName . '.png';
    $command = ['convert', $source, $destination];
    $process = proc_open($command, [1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
    if (!is_resource($process)) {
        throw new RuntimeException('converter failed to start');
    }
    $output = stream_get_contents($pipes[1]);
    fclose($pipes[1]);
    fclose($pipes[2]);
    proc_close($process);
    return is_string($output) ? $output : '';
}
""",
    },
    {
        "scenario": "backup-directory",
        "cwe_id": "CWE-78",
        "explanation": "The selected backup directory is concatenated into a shell command string.",
        "remediation": "Run tar with an argument list and reject directory values that contain shell metacharacters by not using a shell at all.",
        "vulnerable_focus": "shell_exec(",
        "secure_focus": "proc_open",
        "vulnerable_code": """<?php
function archiveReport(string $reportDir, string $archivePath): void
{
    $command = 'tar -cf ' . $archivePath . ' ' . $reportDir;
    shell_exec($command);
}
""",
        "secure_code": """<?php
function archiveReport(string $reportDir, string $archivePath): void
{
    $command = ['tar', '-cf', $archivePath, $reportDir];
    $process = proc_open($command, [1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
    if (!is_resource($process)) {
        throw new RuntimeException('archiver failed to start');
    }
    fclose($pipes[1]);
    fclose($pipes[2]);
    $status = proc_close($process);
    if ($status !== 0) {
        throw new RuntimeException('archiver returned a failure status');
    }
}
""",
    },
    {
        "scenario": "invoice-download",
        "cwe_id": "CWE-22",
        "explanation": "The requested file name is joined to the storage directory without checking that the result stays inside that directory.",
        "remediation": "Resolve the path and reject it when it is not inside the storage root.",
        "vulnerable_focus": "file_get_contents(",
        "secure_focus": "realpath",
        "vulnerable_code": """<?php
function readInvoice(string $storageRoot, string $invoiceName): string
{
    $path = $storageRoot . '/' . $invoiceName;
    $contents = file_get_contents($path);
    if ($contents === false) {
        throw new RuntimeException('invoice could not be read');
    }
    return $contents;
}
""",
        "secure_code": """<?php
function readInvoice(string $storageRoot, string $invoiceName): string
{
    $root = realpath($storageRoot);
    $path = realpath($storageRoot . '/' . $invoiceName);
    if ($root === false || $path === false || ($path !== $root && !str_starts_with($path, $root . DIRECTORY_SEPARATOR))) {
        throw new InvalidArgumentException('invoice path escapes storage');
    }
    $contents = file_get_contents($path);
    if ($contents === false) {
        throw new RuntimeException('invoice could not be read');
    }
    return $contents;
}
""",
    },
    {
        "scenario": "template-include",
        "cwe_id": "CWE-22",
        "explanation": "The template name from the request is appended to the template directory and included.",
        "remediation": "Allow only template names that match a fixed list of files in the template directory.",
        "vulnerable_focus": "include $path",
        "secure_focus": "in_array",
        "vulnerable_code": """<?php
function renderTemplate(string $templateRoot, string $templateName, array $view): void
{
    $path = $templateRoot . '/' . $templateName;
    include $path;
}
""",
        "secure_code": """<?php
function renderTemplate(string $templateRoot, string $templateName, array $view): void
{
    $allowed = ['invoice.php', 'receipt.php', 'profile.php'];
    if (!in_array($templateName, $allowed, true)) {
        throw new InvalidArgumentException('unknown template');
    }
    $path = $templateRoot . '/' . $templateName;
    include $path;
}
""",
    },
    {
        "scenario": "job-import",
        "cwe_id": "CWE-502",
        "explanation": "The request body is passed to unserialize, which can reconstruct PHP objects.",
        "remediation": "Decode JSON and accept only the expected job fields.",
        "vulnerable_focus": "unserialize(",
        "secure_focus": "json_decode",
        "vulnerable_code": """<?php
function loadJob(string $payload): array
{
    $job = unserialize($payload);
    return is_array($job) ? $job : [];
}
""",
        "secure_code": """<?php
function loadJob(string $payload): array
{
    $job = json_decode($payload, true);
    if (!is_array($job)) {
        throw new InvalidArgumentException('job must be a JSON object');
    }
    $allowed = ['job_id', 'report_name'];
    foreach (array_keys($job) as $field) {
        if (!in_array($field, $allowed, true)) {
            throw new InvalidArgumentException('unexpected job field');
        }
    }
    return $job;
}
""",
    },
    {
        "scenario": "session-restore",
        "cwe_id": "CWE-502",
        "explanation": "The session cookie value is unserialized and treated as the session object.",
        "remediation": "Store session state server-side and keep only an opaque session identifier in the cookie.",
        "vulnerable_focus": "unserialize(",
        "secure_focus": "$sessions->find",
        "vulnerable_code": """<?php
function restoreSession(string $cookieValue): array
{
    $session = unserialize(base64_decode($cookieValue));
    return is_array($session) ? $session : [];
}
""",
        "secure_code": """<?php
function restoreSession(string $cookieValue, SessionRepository $sessions): array
{
    if (!preg_match('/^[A-Za-z0-9]{32}$/', $cookieValue)) {
        throw new InvalidArgumentException('session id is malformed');
    }
    $session = $sessions->find($cookieValue);
    return $session ?? [];
}
""",
    },
    {
        "scenario": "webhook-delivery",
        "cwe_id": "CWE-918",
        "explanation": "The server requests the URL supplied by the caller without checking the destination.",
        "remediation": "Allow only HTTPS destinations whose host is on the webhook allowlist.",
        "vulnerable_focus": "file_get_contents(",
        "secure_focus": "in_array",
        "vulnerable_code": """<?php
function deliverWebhook(string $targetUrl, string $body): string
{
    $context = stream_context_create(['http' => ['method' => 'POST', 'content' => $body, 'timeout' => 5]]);
    $response = file_get_contents($targetUrl, false, $context);
    if ($response === false) {
        throw new RuntimeException('webhook delivery failed');
    }
    return $response;
}
""",
        "secure_code": """<?php
function deliverWebhook(string $targetUrl, string $body): string
{
    $parts = parse_url($targetUrl);
    $host = $parts['host'] ?? '';
    $allowed = ['hooks.billing.example', 'hooks.audit.example'];
    if (($parts['scheme'] ?? '') !== 'https' || !in_array($host, $allowed, true)) {
        throw new InvalidArgumentException('webhook destination is not allowed');
    }
    $context = stream_context_create(['http' => ['method' => 'POST', 'content' => $body, 'timeout' => 5]]);
    $response = file_get_contents($targetUrl, false, $context);
    if ($response === false) {
        throw new RuntimeException('webhook delivery failed');
    }
    return $response;
}
""",
    },
    {
        "scenario": "link-preview",
        "cwe_id": "CWE-918",
        "explanation": "The preview feature fetches whatever URL the caller submits.",
        "remediation": "Require HTTPS and an allowlisted host before the server fetches the URL.",
        "vulnerable_focus": "file_get_contents(",
        "secure_focus": "in_array",
        "vulnerable_code": """<?php
function fetchPreview(string $pageUrl): string
{
    $response = file_get_contents($pageUrl, false, stream_context_create(['http' => ['timeout' => 5]]));
    if ($response === false) {
        return '';
    }
    return substr($response, 0, 2000);
}
""",
        "secure_code": """<?php
function fetchPreview(string $pageUrl): string
{
    $parts = parse_url($pageUrl);
    $allowed = ['docs.example', 'status.example'];
    if (($parts['scheme'] ?? '') !== 'https' || !in_array($parts['host'] ?? '', $allowed, true)) {
        throw new InvalidArgumentException('preview destination is not allowed');
    }
    $response = file_get_contents($pageUrl, false, stream_context_create(['http' => ['timeout' => 5]]));
    if ($response === false) {
        return '';
    }
    return substr($response, 0, 2000);
}
""",
    },
    {
        "scenario": "admin-refund",
        "cwe_id": "CWE-287",
        "explanation": "The refund action runs without checking that the caller has an authenticated session.",
        "remediation": "Reject the request when the session has no authenticated user.",
        "vulnerable_focus": "createRefund(",
        "secure_focus": "authenticated",
        "vulnerable_code": """<?php
function createRefund(RefundService $refunds, array $request): string
{
    $invoiceId = (string) ($request['invoice_id'] ?? '');
    $amount = (int) ($request['amount_cents'] ?? 0);
    return $refunds->create($invoiceId, $amount);
}
""",
        "secure_code": """<?php
function createRefund(RefundService $refunds, array $session, array $request): string
{
    if (empty($session['authenticated']) || empty($session['user_id'])) {
        throw new RuntimeException('authentication required');
    }
    $invoiceId = (string) ($request['invoice_id'] ?? '');
    $amount = (int) ($request['amount_cents'] ?? 0);
    return $refunds->create($invoiceId, $amount, $session['user_id']);
}
""",
    },
    {
        "scenario": "api-token",
        "cwe_id": "CWE-287",
        "explanation": "The export route accepts a request without verifying the presented API token.",
        "remediation": "Compare the presented token with the stored token hash before exporting data.",
        "vulnerable_focus": "exportLedger(",
        "secure_focus": "hash_equals",
        "vulnerable_code": """<?php
function exportLedger(Ledger $ledger, array $headers): string
{
    $format = $headers['Accept'] ?? 'text/csv';
    return $ledger->export($format);
}
""",
        "secure_code": """<?php
function exportLedger(Ledger $ledger, TokenStore $tokens, array $headers): string
{
    $presented = $headers['X-Api-Token'] ?? '';
    $record = $tokens->findByPrefix(substr($presented, 0, 8));
    if ($record === null || !hash_equals($record['token_hash'], hash('sha256', $presented))) {
        throw new RuntimeException('authentication required');
    }
    $format = $headers['Accept'] ?? 'text/csv';
    return $ledger->export($format);
}
""",
    },
    {
        "scenario": "invoice-update",
        "cwe_id": "CWE-862",
        "explanation": "The caller is authenticated, but the update does not check that they own the invoice or hold the billing role.",
        "remediation": "Authorize the authenticated user for this invoice before applying the change.",
        "vulnerable_focus": "$invoice->update(",
        "secure_focus": "billing-admin",
        "vulnerable_code": """<?php
function updateInvoice(InvoiceRepository $invoices, array $user, string $invoiceId, array $changes): void
{
    if (empty($user['authenticated'])) {
        throw new RuntimeException('authentication required');
    }
    $invoice = $invoices->get($invoiceId);
    $invoice->update($changes);
}
""",
        "secure_code": """<?php
function updateInvoice(InvoiceRepository $invoices, array $user, string $invoiceId, array $changes): void
{
    if (empty($user['authenticated'])) {
        throw new RuntimeException('authentication required');
    }
    $invoice = $invoices->get($invoiceId);
    $roles = $user['roles'] ?? [];
    if ($invoice->ownerId !== ($user['id'] ?? '') && !in_array('billing-admin', $roles, true)) {
        throw new RuntimeException('not allowed to update this invoice');
    }
    $invoice->update($changes);
}
""",
    },
    {
        "scenario": "delete-project",
        "cwe_id": "CWE-862",
        "explanation": "Any authenticated user can delete a project because the route never checks a role.",
        "remediation": "Require the project-admin role after the authentication check.",
        "vulnerable_focus": "$projects->delete(",
        "secure_focus": "project-admin",
        "vulnerable_code": """<?php
function deleteProject(ProjectRepository $projects, array $user, string $projectId): void
{
    if (empty($user['authenticated'])) {
        throw new RuntimeException('authentication required');
    }
    $projects->delete($projectId);
}
""",
        "secure_code": """<?php
function deleteProject(ProjectRepository $projects, array $user, string $projectId): void
{
    if (empty($user['authenticated'])) {
        throw new RuntimeException('authentication required');
    }
    if (!in_array('project-admin', $user['roles'] ?? [], true)) {
        throw new RuntimeException('not allowed to delete this project');
    }
    $projects->delete($projectId);
}
""",
    },
    {
        "scenario": "database-password",
        "cwe_id": "CWE-798",
        "explanation": "The database password is a literal in the source of the connection function.",
        "remediation": "Read the password from the process environment or a secret manager.",
        "vulnerable_focus": "ledger-db-example",
        "secure_focus": "getenv",
        "vulnerable_code": """<?php
function connectLedger(): PDO
{
    $password = 'ledger-db-example';
    return new PDO('mysql:host=db.internal;dbname=ledger', 'ledger_app', $password);
}
""",
        "secure_code": """<?php
function connectLedger(): PDO
{
    $password = getenv('LEDGER_DB_PASSWORD');
    if (!is_string($password) || $password === '') {
        throw new RuntimeException('database password is not configured');
    }
    return new PDO('mysql:host=db.internal;dbname=ledger', 'ledger_app', $password);
}
""",
    },
    {
        "scenario": "api-client",
        "cwe_id": "CWE-798",
        "explanation": "The upstream API token is hardcoded in the client constructor.",
        "remediation": "Pass the token in from configuration that is loaded outside the source tree.",
        "vulnerable_focus": "tok_live_example",
        "secure_focus": "getenv",
        "vulnerable_code": """<?php
function billingClient(): BillingClient
{
    $token = 'tok_live_example_4f8a';
    return new BillingClient('https://billing.internal', $token);
}
""",
        "secure_code": """<?php
function billingClient(): BillingClient
{
    $token = getenv('BILLING_API_TOKEN');
    if (!is_string($token) || $token === '') {
        throw new RuntimeException('billing token is not configured');
    }
    return new BillingClient('https://billing.internal', $token);
}
""",
    },
    {
        "scenario": "password-storage",
        "cwe_id": "CWE-327",
        "explanation": "The password is stored as an MD5 hex digest, which is not a password hashing construction.",
        "remediation": "Use password_hash with a password hashing algorithm.",
        "vulnerable_focus": "md5(",
        "secure_focus": "password_hash",
        "vulnerable_code": """<?php
function storePassword(UserRepository $users, string $userId, string $password): void
{
    $digest = md5($password);
    $users->setPasswordDigest($userId, $digest);
}
""",
        "secure_code": """<?php
function storePassword(UserRepository $users, string $userId, string $password): void
{
    $digest = password_hash($password, PASSWORD_DEFAULT);
    if ($digest === false) {
        throw new RuntimeException('password hash failed');
    }
    $users->setPasswordDigest($userId, $digest);
}
""",
    },
    {
        "scenario": "report-encryption",
        "cwe_id": "CWE-327",
        "explanation": "The report is encrypted with AES in ECB mode, which repeats blocks and does not authenticate ciphertext.",
        "remediation": "Use an authenticated mode such as AES-GCM and a fresh nonce.",
        "vulnerable_focus": "AES-128-ECB",
        "secure_focus": "aes-256-gcm",
        "vulnerable_code": """<?php
function encryptReport(string $report, string $key): string
{
    $cipher = openssl_encrypt($report, 'AES-128-ECB', $key, OPENSSL_RAW_DATA);
    if ($cipher === false) {
        throw new RuntimeException('encryption failed');
    }
    return base64_encode($cipher);
}
""",
        "secure_code": """<?php
function encryptReport(string $report, string $key): string
{
    $nonce = random_bytes(12);
    $tag = '';
    $cipher = openssl_encrypt($report, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $nonce, $tag);
    if ($cipher === false) {
        throw new RuntimeException('encryption failed');
    }
    return base64_encode($nonce . $tag . $cipher);
}
""",
    },
]
