"""Authored Java pairs. These are synthetic examples, not incidents."""

from __future__ import annotations

PAIRS = [
    {
        "scenario": "account-lookup",
        "cwe_id": "CWE-89",
        "explanation": "The account id is concatenated into the SQL statement.",
        "remediation": "Use a PreparedStatement and bind the account id and tenant.",
        "vulnerable_focus": "createStatement(",
        "secure_focus": "prepareStatement(",
        "vulnerable_code": """import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.Statement;

public final class AccountLookup {
    public ResultSet loadAccount(Connection connection, String accountId, String tenant) throws Exception {
        String cleaned = tenant == null ? "" : tenant.trim();
        if (cleaned.isEmpty()) {
            return null;
        }
        String sql = "SELECT id, email, status FROM accounts WHERE id = '" + accountId + "' AND tenant = '" + cleaned + "'";
        Statement statement = connection.createStatement();
        return statement.executeQuery(sql);
    }
}
""",
        "secure_code": """import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;

public final class AccountLookup {
    public ResultSet loadAccount(Connection connection, String accountId, String tenant) throws Exception {
        String cleaned = tenant == null ? "" : tenant.trim();
        if (cleaned.isEmpty()) {
            return null;
        }
        String sql = "SELECT id, email, status FROM accounts WHERE id = ? AND tenant = ?";
        PreparedStatement statement = connection.prepareStatement(sql);
        statement.setString(1, accountId);
        statement.setString(2, cleaned);
        return statement.executeQuery();
    }
}
""",
    },
    {
        "scenario": "invoice-report",
        "cwe_id": "CWE-89",
        "explanation": "The status filter is concatenated into the invoice query.",
        "remediation": "Bind the status and limit on a prepared statement.",
        "vulnerable_focus": "createStatement(",
        "secure_focus": "prepareStatement(",
        "vulnerable_code": """import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.Statement;

public final class InvoiceReport {
    public ResultSet listInvoices(Connection connection, String status, int limit) throws Exception {
        int bounded = (limit < 1 || limit > 100) ? 20 : limit;
        String sql = "SELECT id, total_cents FROM invoices WHERE status = '" + status + "' LIMIT " + bounded;
        Statement statement = connection.createStatement();
        return statement.executeQuery(sql);
    }
}
""",
        "secure_code": """import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;

public final class InvoiceReport {
    public ResultSet listInvoices(Connection connection, String status, int limit) throws Exception {
        int bounded = (limit < 1 || limit > 100) ? 20 : limit;
        String sql = "SELECT id, total_cents FROM invoices WHERE status = ? LIMIT ?";
        PreparedStatement statement = connection.prepareStatement(sql);
        statement.setString(1, status);
        statement.setInt(2, bounded);
        return statement.executeQuery();
    }
}
""",
    },
    {
        "scenario": "profile-bio",
        "cwe_id": "CWE-79",
        "explanation": "The biography is written into the HTML response without encoding.",
        "remediation": "Encode the name and biography for HTML before writing them.",
        "vulnerable_focus": "response.getWriter(",
        "secure_focus": "escapeHtml",
        "vulnerable_code": """import javax.servlet.http.HttpServletResponse;
import java.util.Map;

public final class ProfileView {
    public void renderProfile(HttpServletResponse response, Map<String, String> profile) throws Exception {
        String name = profile.getOrDefault("name", "member");
        String bio = profile.getOrDefault("bio", "");
        response.setContentType("text/html");
        response.getWriter().write("<article><h1>" + name + "</h1><section>" + bio + "</section></article>");
    }
}
""",
        "secure_code": """import javax.servlet.http.HttpServletResponse;
import java.util.Map;

public final class ProfileView {
    public void renderProfile(HttpServletResponse response, Map<String, String> profile) throws Exception {
        String name = escapeHtml(profile.getOrDefault("name", "member"));
        String bio = escapeHtml(profile.getOrDefault("bio", ""));
        response.setContentType("text/html");
        response.getWriter().write("<article><h1>" + name + "</h1><section>" + bio + "</section></article>");
    }

    static String escapeHtml(String value) {
        return value.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("\\"", "&quot;");
    }
}
""",
    },
    {
        "scenario": "search-results",
        "cwe_id": "CWE-79",
        "explanation": "The search term is written into the HTML heading without encoding.",
        "remediation": "HTML-encode the search term before writing the heading.",
        "vulnerable_focus": "response.getWriter(",
        "secure_focus": "escapeHtml",
        "vulnerable_code": """import javax.servlet.http.HttpServletResponse;

public final class SearchView {
    public void renderSearchHeading(HttpServletResponse response, String term, int count) throws Exception {
        String cleaned = term == null ? "" : term.trim();
        response.getWriter().write("<p>Results for " + cleaned + " (" + count + ")</p>");
    }
}
""",
        "secure_code": """import javax.servlet.http.HttpServletResponse;

public final class SearchView {
    public void renderSearchHeading(HttpServletResponse response, String term, int count) throws Exception {
        String cleaned = escapeHtml(term == null ? "" : term.trim());
        response.getWriter().write("<p>Results for " + cleaned + " (" + count + ")</p>");
    }

    static String escapeHtml(String value) {
        return value.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;");
    }
}
""",
    },
    {
        "scenario": "image-convert",
        "cwe_id": "CWE-78",
        "explanation": "The upload name is concatenated into a single command string executed by the shell.",
        "remediation": "Start the converter with a separate argument for each path.",
        "vulnerable_focus": "Runtime.getRuntime",
        "secure_focus": "ProcessBuilder",
        "vulnerable_code": """public final class ImageConvert {
    public Process convertUpload(String uploadName, String workDir) throws Exception {
        String command = "convert " + workDir + "/" + uploadName + " " + workDir + "/" + uploadName + ".png";
        return Runtime.getRuntime().exec(command);
    }
}
""",
        "secure_code": """import java.util.List;

public final class ImageConvert {
    public Process convertUpload(String uploadName, String workDir) throws Exception {
        if (uploadName == null || uploadName.isBlank() || uploadName.contains("/") || uploadName.contains("..")) {
            throw new IllegalArgumentException("upload name must be a single path segment");
        }
        List<String> command = List.of("convert", workDir + "/" + uploadName, workDir + "/" + uploadName + ".png");
        return new ProcessBuilder(command).start();
    }
}
""",
    },
    {
        "scenario": "backup-directory",
        "cwe_id": "CWE-78",
        "explanation": "The report directory is concatenated into a shell command.",
        "remediation": "Pass tar and the paths as separate process arguments.",
        "vulnerable_focus": "Runtime.getRuntime",
        "secure_focus": "ProcessBuilder",
        "vulnerable_code": """public final class ReportArchive {
    public Process archiveReport(String reportDir, String archivePath) throws Exception {
        String command = "tar -cf " + archivePath + " " + reportDir;
        return Runtime.getRuntime().exec(command);
    }
}
""",
        "secure_code": """import java.util.List;

public final class ReportArchive {
    public Process archiveReport(String reportDir, String archivePath) throws Exception {
        return new ProcessBuilder(List.of("tar", "-cf", archivePath, reportDir)).start();
    }
}
""",
    },
    {
        "scenario": "invoice-download",
        "cwe_id": "CWE-22",
        "explanation": "The invoice name is resolved under the storage directory without rejecting paths that leave it.",
        "remediation": "Normalize the path and require it to stay inside the storage root.",
        "vulnerable_focus": "Files.readString(path)",
        "secure_focus": "startsWith",
        "vulnerable_code": """import java.nio.file.Files;
import java.nio.file.Path;

public final class InvoiceFiles {
    public String readInvoice(Path storageRoot, String invoiceName) throws Exception {
        Path path = storageRoot.resolve(invoiceName);
        return Files.readString(path);
    }
}
""",
        "secure_code": """import java.nio.file.Files;
import java.nio.file.Path;

public final class InvoiceFiles {
    public String readInvoice(Path storageRoot, String invoiceName) throws Exception {
        Path root = storageRoot.toAbsolutePath().normalize();
        Path path = root.resolve(invoiceName).toAbsolutePath().normalize();
        if (!path.startsWith(root)) {
            throw new IllegalArgumentException("invoice path escapes storage");
        }
        return Files.readString(path);
    }
}
""",
    },
    {
        "scenario": "template-include",
        "cwe_id": "CWE-22",
        "explanation": "The template name is resolved and read without an allowlist.",
        "remediation": "Accept only known template names.",
        "vulnerable_focus": "Files.readString(path)",
        "secure_focus": "Set.of",
        "vulnerable_code": """import java.nio.file.Files;
import java.nio.file.Path;

public final class TemplateFiles {
    public String readTemplate(Path templateRoot, String templateName) throws Exception {
        Path path = templateRoot.resolve(templateName);
        return Files.readString(path);
    }
}
""",
        "secure_code": """import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Set;

public final class TemplateFiles {
    public String readTemplate(Path templateRoot, String templateName) throws Exception {
        Set<String> allowed = Set.of("invoice.html", "receipt.html", "profile.html");
        if (!allowed.contains(templateName)) {
            throw new IllegalArgumentException("unknown template");
        }
        Path path = templateRoot.resolve(templateName);
        return Files.readString(path);
    }
}
""",
    },
    {
        "scenario": "job-import",
        "cwe_id": "CWE-502",
        "explanation": "The request body is deserialized with ObjectInputStream.",
        "remediation": "Read a restricted data format and reject unexpected fields.",
        "vulnerable_focus": "ObjectInputStream",
        "secure_focus": "allowed",
        "vulnerable_code": """import java.io.ByteArrayInputStream;
import java.io.ObjectInputStream;

public final class JobImport {
    public Object loadJob(byte[] payload) throws Exception {
        try (ObjectInputStream input = new ObjectInputStream(new ByteArrayInputStream(payload))) {
            return input.readObject();
        }
    }
}
""",
        "secure_code": """import java.nio.charset.StandardCharsets;
import java.util.Set;

public final class JobImport {
    public String loadJob(byte[] payload) {
        String text = new String(payload, StandardCharsets.UTF_8);
        Set<String> allowed = Set.of("job_id", "report_name");
        if (!text.startsWith("{") || !text.endsWith("}")) {
            throw new IllegalArgumentException("job must be an object");
        }
        for (String token : text.replace("{", "").replace("}", "").split(",")) {
            String field = token.split(":", 2)[0].replace("\\"", "").trim();
            if (!field.isEmpty() && !allowed.contains(field)) {
                throw new IllegalArgumentException("unexpected job field");
            }
        }
        return text;
    }
}
""",
    },
    {
        "scenario": "session-restore",
        "cwe_id": "CWE-502",
        "explanation": "The session cookie is decoded and deserialized as a Java object.",
        "remediation": "Treat the cookie as an identifier and load server-side session state.",
        "vulnerable_focus": "readObject(",
        "secure_focus": "sessions.find",
        "vulnerable_code": """import java.io.ByteArrayInputStream;
import java.io.ObjectInputStream;
import java.util.Base64;

public final class SessionRestore {
    public Object restoreSession(String cookieValue) throws Exception {
        byte[] raw = Base64.getDecoder().decode(cookieValue);
        try (ObjectInputStream input = new ObjectInputStream(new ByteArrayInputStream(raw))) {
            return input.readObject();
        }
    }
}
""",
        "secure_code": """public final class SessionRestore {
    public SessionRecord restoreSession(String cookieValue, SessionRepository sessions) {
        if (cookieValue == null || !cookieValue.matches("[A-Za-z0-9]{32}")) {
            throw new IllegalArgumentException("session id is malformed");
        }
        return sessions.find(cookieValue);
    }
}
""",
    },
    {
        "scenario": "webhook-delivery",
        "cwe_id": "CWE-918",
        "explanation": "The server opens a connection to the caller-supplied URL.",
        "remediation": "Allow only HTTPS hosts on the webhook allowlist.",
        "vulnerable_focus": "URI.create(targetUrl)",
        "secure_focus": "allowed",
        "vulnerable_code": """import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;

public final class WebhookDelivery {
    public String deliverWebhook(String targetUrl, String body) throws Exception {
        HttpRequest request = HttpRequest.newBuilder(URI.create(targetUrl))
            .POST(HttpRequest.BodyPublishers.ofString(body))
            .build();
        return HttpClient.newHttpClient().send(request, HttpResponse.BodyHandlers.ofString()).body();
    }
}
""",
        "secure_code": """import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.Set;

public final class WebhookDelivery {
    public String deliverWebhook(String targetUrl, String body) throws Exception {
        URI uri = URI.create(targetUrl);
        Set<String> allowed = Set.of("hooks.billing.example", "hooks.audit.example");
        if (!"https".equals(uri.getScheme()) || !allowed.contains(uri.getHost())) {
            throw new IllegalArgumentException("webhook destination is not allowed");
        }
        HttpRequest request = HttpRequest.newBuilder(uri)
            .POST(HttpRequest.BodyPublishers.ofString(body))
            .build();
        return HttpClient.newHttpClient().send(request, HttpResponse.BodyHandlers.ofString()).body();
    }
}
""",
    },
    {
        "scenario": "link-preview",
        "cwe_id": "CWE-918",
        "explanation": "The preview feature opens the submitted URL from the server.",
        "remediation": "Check the scheme and host before opening the connection.",
        "vulnerable_focus": "openConnection(",
        "secure_focus": "allowed",
        "vulnerable_code": """import java.io.InputStream;
import java.net.URI;

public final class LinkPreview {
    public byte[] fetchPreview(String pageUrl) throws Exception {
        try (InputStream input = URI.create(pageUrl).toURL().openConnection().getInputStream()) {
            return input.readNBytes(2000);
        }
    }
}
""",
        "secure_code": """import java.io.InputStream;
import java.net.URI;
import java.util.Set;

public final class LinkPreview {
    public byte[] fetchPreview(String pageUrl) throws Exception {
        URI uri = URI.create(pageUrl);
        Set<String> allowed = Set.of("docs.example", "status.example");
        if (!"https".equals(uri.getScheme()) || !allowed.contains(uri.getHost())) {
            throw new IllegalArgumentException("preview destination is not allowed");
        }
        try (InputStream input = uri.toURL().openConnection().getInputStream()) {
            return input.readNBytes(2000);
        }
    }
}
""",
    },
    {
        "scenario": "admin-refund",
        "cwe_id": "CWE-287",
        "explanation": "The refund action does not check for an authenticated session.",
        "remediation": "Stop the action when the request has no authenticated user.",
        "vulnerable_focus": "refunds.create",
        "secure_focus": "getRemoteUser",
        "vulnerable_code": """import javax.servlet.http.HttpServletRequest;

public final class RefundRoute {
    public String createRefund(RefundService refunds, HttpServletRequest request) {
        String invoiceId = request.getParameter("invoice_id");
        int amount = Integer.parseInt(request.getParameter("amount_cents"));
        return refunds.create(invoiceId, amount);
    }
}
""",
        "secure_code": """import javax.servlet.http.HttpServletRequest;

public final class RefundRoute {
    public String createRefund(RefundService refunds, HttpServletRequest request) {
        String user = request.getRemoteUser();
        if (user == null || user.isBlank()) {
            throw new SecurityException("authentication required");
        }
        String invoiceId = request.getParameter("invoice_id");
        int amount = Integer.parseInt(request.getParameter("amount_cents"));
        return refunds.create(invoiceId, amount, user);
    }
}
""",
    },
    {
        "scenario": "api-token",
        "cwe_id": "CWE-287",
        "explanation": "The export servlet does not verify the API token header.",
        "remediation": "Verify the presented token before exporting the ledger.",
        "vulnerable_focus": "ledger.export",
        "secure_focus": "tokens.matches",
        "vulnerable_code": """import javax.servlet.http.HttpServletRequest;

public final class ExportRoute {
    public String exportLedger(Ledger ledger, HttpServletRequest request) {
        String accepted = request.getHeader("Accept");
        return ledger.export(accepted == null ? "text/csv" : accepted);
    }
}
""",
        "secure_code": """import javax.servlet.http.HttpServletRequest;

public final class ExportRoute {
    public String exportLedger(Ledger ledger, TokenStore tokens, HttpServletRequest request) {
        String presented = request.getHeader("X-Api-Token");
        if (presented == null || !tokens.matches(presented)) {
            throw new SecurityException("authentication required");
        }
        String accepted = request.getHeader("Accept");
        return ledger.export(accepted == null ? "text/csv" : accepted);
    }
}
""",
    },
    {
        "scenario": "invoice-update",
        "cwe_id": "CWE-862",
        "explanation": "The user is authenticated, but the invoice update does not check authorization.",
        "remediation": "Require the owner or the billing-admin role before updating.",
        "vulnerable_focus": "invoice.update",
        "secure_focus": "billing-admin",
        "vulnerable_code": """public final class InvoiceAccess {
    public void updateInvoice(InvoiceRepository invoices, User user, String invoiceId, InvoiceChange changes) {
        if (user == null || !user.authenticated()) {
            throw new SecurityException("authentication required");
        }
        Invoice invoice = invoices.get(invoiceId);
        invoice.update(changes);
    }
}
""",
        "secure_code": """public final class InvoiceAccess {
    public void updateInvoice(InvoiceRepository invoices, User user, String invoiceId, InvoiceChange changes) {
        if (user == null || !user.authenticated()) {
            throw new SecurityException("authentication required");
        }
        Invoice invoice = invoices.get(invoiceId);
        boolean admin = user.roles().contains("billing-admin");
        if (!invoice.ownerId().equals(user.id()) && !admin) {
            throw new SecurityException("not allowed to update this invoice");
        }
        invoice.update(changes);
    }
}
""",
    },
    {
        "scenario": "delete-project",
        "cwe_id": "CWE-862",
        "explanation": "Deletion proceeds for any authenticated user because no role is required.",
        "remediation": "Require the project-admin role after authentication.",
        "vulnerable_focus": "projects.delete",
        "secure_focus": "project-admin",
        "vulnerable_code": """public final class ProjectAccess {
    public void deleteProject(ProjectRepository projects, User user, String projectId) {
        if (user == null || !user.authenticated()) {
            throw new SecurityException("authentication required");
        }
        projects.delete(projectId);
    }
}
""",
        "secure_code": """public final class ProjectAccess {
    public void deleteProject(ProjectRepository projects, User user, String projectId) {
        if (user == null || !user.authenticated()) {
            throw new SecurityException("authentication required");
        }
        if (!user.roles().contains("project-admin")) {
            throw new SecurityException("not allowed to delete this project");
        }
        projects.delete(projectId);
    }
}
""",
    },
    {
        "scenario": "database-password",
        "cwe_id": "CWE-798",
        "explanation": "The database password is a string literal in the connection helper.",
        "remediation": "Read the password from the environment.",
        "vulnerable_focus": "ledger-db-example",
        "secure_focus": "System.getenv",
        "vulnerable_code": """public final class LedgerConnection {
    public Connection connectLedger(ConnectionFactory factory) {
        String password = "ledger-db-example";
        return factory.open("db.internal", "ledger_app", password, "ledger");
    }
}
""",
        "secure_code": """public final class LedgerConnection {
    public Connection connectLedger(ConnectionFactory factory) {
        String password = System.getenv("LEDGER_DB_PASSWORD");
        if (password == null || password.isBlank()) {
            throw new IllegalStateException("database password is not configured");
        }
        return factory.open("db.internal", "ledger_app", password, "ledger");
    }
}
""",
    },
    {
        "scenario": "api-client",
        "cwe_id": "CWE-798",
        "explanation": "The billing token is hardcoded in the client constructor.",
        "remediation": "Load the token from the environment.",
        "vulnerable_focus": "tok_live_example",
        "secure_focus": "System.getenv",
        "vulnerable_code": """public final class BillingClientFactory {
    public BillingClient billingClient() {
        String token = "tok_live_example_4f8a";
        return new BillingClient("https://billing.internal", token);
    }
}
""",
        "secure_code": """public final class BillingClientFactory {
    public BillingClient billingClient() {
        String token = System.getenv("BILLING_API_TOKEN");
        if (token == null || token.isBlank()) {
            throw new IllegalStateException("billing token is not configured");
        }
        return new BillingClient("https://billing.internal", token);
    }
}
""",
    },
    {
        "scenario": "password-storage",
        "cwe_id": "CWE-327",
        "explanation": "The password is stored as an MD5 digest.",
        "remediation": "Use PBKDF2 with a random salt.",
        "vulnerable_focus": "MD5",
        "secure_focus": "PBKDF2WithHmacSHA256",
        "vulnerable_code": """import java.security.MessageDigest;

public final class PasswordStore {
    public void storePassword(UserRepository users, String userId, String password) throws Exception {
        MessageDigest digest = MessageDigest.getInstance("MD5");
        byte[] hashed = digest.digest(password.getBytes());
        users.setPasswordDigest(userId, bytesToHex(hashed));
    }

    static String bytesToHex(byte[] value) {
        StringBuilder builder = new StringBuilder();
        for (byte item : value) {
            builder.append(String.format("%02x", item));
        }
        return builder.toString();
    }
}
""",
        "secure_code": """import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import java.security.SecureRandom;

public final class PasswordStore {
    public void storePassword(UserRepository users, String userId, char[] password) throws Exception {
        byte[] salt = new byte[16];
        new SecureRandom().nextBytes(salt);
        PBEKeySpec spec = new PBEKeySpec(password, salt, 200_000, 256);
        byte[] derived = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).getEncoded();
        users.setPasswordDigest(userId, bytesToHex(salt) + ":" + bytesToHex(derived));
    }

    static String bytesToHex(byte[] value) {
        StringBuilder builder = new StringBuilder();
        for (byte item : value) {
            builder.append(String.format("%02x", item));
        }
        return builder.toString();
    }
}
""",
    },
    {
        "scenario": "report-encryption",
        "cwe_id": "CWE-327",
        "explanation": "AES/ECB encrypts blocks independently and does not authenticate the ciphertext.",
        "remediation": "Use AES/GCM with a fresh nonce.",
        "vulnerable_focus": "AES/ECB",
        "secure_focus": "AES/GCM",
        "vulnerable_code": """import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;

public final class ReportCrypto {
    public byte[] encryptReport(byte[] report, byte[] key) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/ECB/PKCS5Padding");
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"));
        return cipher.doFinal(report);
    }
}
""",
        "secure_code": """import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.security.SecureRandom;

public final class ReportCrypto {
    public byte[] encryptReport(byte[] report, byte[] key) throws Exception {
        byte[] nonce = new byte[12];
        new SecureRandom().nextBytes(nonce);
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, nonce));
        byte[] ciphertext = cipher.doFinal(report);
        byte[] output = new byte[nonce.length + ciphertext.length];
        System.arraycopy(nonce, 0, output, 0, nonce.length);
        System.arraycopy(ciphertext, 0, output, nonce.length, ciphertext.length);
        return output;
    }
}
""",
    },
]
