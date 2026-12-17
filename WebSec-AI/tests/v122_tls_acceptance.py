"""Opt-in production TLS acceptance against local Docker images, with no egress."""

from __future__ import annotations

import argparse
import os
import secrets
import shutil
import ssl
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
INGRESS = "https://127.0.0.1:8443"
UPSTREAM = "http://127.0.0.1:8765"
JOBS = "/api/passive/jobs"
COOKIE = "websec_session"
SESSION_TTL = 12 * 60 * 60

NGINX = """\
error_log stderr notice;
pid /tmp/v122-nginx.pid;
events {}
http {
    access_log off;
    server_tokens off;
    server {
        listen 127.0.0.1:8443 ssl;
        server_name 127.0.0.1;
        ssl_certificate /tls/leaf.pem;
        ssl_certificate_key /tls/leaf.key;
        ssl_protocols TLSv1.2 TLSv1.3;
        add_header X-Acceptance-TLS $ssl_protocol always;
        location / {
            proxy_pass http://127.0.0.1:8765;
            proxy_set_header Host $http_host;
            proxy_set_header X-Forwarded-Proto $scheme;
            proxy_set_header X-Forwarded-For $remote_addr;
        }
    }
}
"""


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def issue_certificates(ca_file, proxy_dir):
    from datetime import datetime, timedelta, timezone
    from ipaddress import ip_address

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

    now = datetime.now(timezone.utc)
    ca_key, leaf_key = (rsa.generate_private_key(public_exponent=65537, key_size=2048) for _ in range(2))
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "WebSec-AI acceptance CA")])
    leaf_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])

    def certificate(subject, key):
        return (
            x509.CertificateBuilder().subject_name(subject).issuer_name(ca_name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=5)).not_valid_after(now + timedelta(days=1))
        )

    ca = (
        certificate(ca_name, ca_key)
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
        .sign(ca_key, hashes.SHA256())
    )
    leaf = (
        certificate(leaf_name, leaf_key)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ip_address("127.0.0.1"))]), critical=False)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    ca_file.write_bytes(ca.public_bytes(serialization.Encoding.PEM))
    (proxy_dir / "leaf.pem").write_bytes(leaf.public_bytes(serialization.Encoding.PEM))
    (proxy_dir / "leaf.key").write_bytes(leaf_key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption(),
    ))


def check_ingress():
    import json
    import re
    import socket
    from http.cookies import SimpleCookie

    import httpx

    interfaces = [name for _, name in socket.if_nameindex()]
    require(interfaces == ["lo"], f"Expected only the loopback interface, got {interfaces}")
    untrusted = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    with httpx.Client(verify=untrusted, trust_env=False, timeout=5) as client:
        try:
            client.get(INGRESS + JOBS)
        except httpx.ConnectError as error:
            require("CERTIFICATE_VERIFY_FAILED" in str(error), "Expected a certificate trust failure")
        else:
            raise RuntimeError("Ingress accepted without the test CA")

    trusted = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    trusted.load_verify_locations(cafile=Path(__file__).with_name("ca.pem"))

    def status(response, expected):
        require(response.status_code == expected,
                f"{response.request.method} {response.request.url}: expected {expected}, got {response.status_code}")
        return response

    def app_security_headers(response):
        fixed = {
            "x-content-type-options": "nosniff",
            "x-frame-options": "DENY",
            "referrer-policy": "no-referrer",
            "cache-control": "no-store",
            "permissions-policy": "geolocation=(), microphone=(), camera=()",
        }
        for name, value in fixed.items():
            require(response.headers.get_list(name) == [value],
                    f"Unexpected {name} on HTTP {response.status_code} through Nginx")
        policies = response.headers.get_list("content-security-policy")
        require(len(policies) == 1, "Expected one app Content-Security-Policy through Nginx")
        csp = {directive.strip() for directive in policies[0].split(";")}
        require({"script-src 'self'", "frame-ancestors 'none'", "object-src 'none'"} <= csp,
                "Missing restrictive app CSP directives through Nginx")
        request_ids = response.headers.get_list("x-request-id")
        require(len(request_ids) == 1 and re.fullmatch(r"[a-f0-9]{32}", request_ids[0]),
                "Missing generated app request ID through Nginx")
        return {name: response.headers[name] for name in fixed} | {
            "asserted_csp_directives": ["script-src 'self'", "frame-ancestors 'none'", "object-src 'none'"],
            "generated_request_id": True,
        }

    def session_cookie(response, max_age):
        cookies = SimpleCookie()
        cookies.load(response.headers["set-cookie"])
        cookie = cookies[COOKIE]
        require(cookie["secure"] and cookie["httponly"] and cookie["samesite"].lower() == "strict",
                "Missing Secure, HttpOnly, or SameSite=strict")
        require(cookie["max-age"] == str(max_age) and cookie["path"] == "/" and not cookie["domain"],
                "Unexpected cookie lifetime or scope")
        return cookie.value

    with httpx.Client(verify=trusted, trust_env=False, base_url=INGRESS, timeout=5) as client:
        anonymous = status(client.get(JOBS), 401)
        require(anonymous.json()["detail"]["error"] == "unauthorized", "Unexpected anonymous rejection")
        tls_version = anonymous.headers.get("x-acceptance-tls")
        require(anonymous.headers.get("server") == "nginx" and tls_version in {"TLSv1.2", "TLSv1.3"},
                "Expected the Nginx TLS listener")
        redirect = status(client.get(JOBS + "/"), 307)
        require(redirect.headers.get("location") == INGRESS + JOBS, "Upstream did not preserve the HTTPS origin")

        auth = status(client.get("/api/auth/status"), 200).json()
        require(auth["auth_configured"] and not auth["authenticated"] and not auth["open_access"],
                "Expected configured auth and a closed anonymous session")
        login = status(client.post("/api/auth/session", json={"token": os.environ["WEBSEC_API_TOKEN"]}), 200)
        require(login.json() == {"ok": True, "role": "analyst", "via": "cookie", "expires_in": SESSION_TTL},
                "Unexpected analyst login or default session lifetime")
        sid = session_cookie(login, SESSION_TTL)
        require(sid and client.cookies.get(COOKIE) == sid, "Client did not store the delivered session")
        jobs = status(client.get(JOBS), 200)
        require(jobs.json()["jobs"] == [] and "authorization" not in jobs.request.headers,
                "Expected an empty assessment listing authorized by cookie only")
        header_checks = {response.status_code: app_security_headers(response)
                         for response in (anonymous, redirect, jobs)}

        plaintext = client.build_request("GET", UPSTREAM + JOBS)
        require("cookie" not in plaintext.headers, "Client would send the Secure cookie over plaintext")
        status(client.send(plaintext), 401)

        logout = status(client.post("/api/auth/logout"), 200)
        require(logout.json() == {"ok": True} and session_cookie(logout, 0) == "", "Logout did not clear the cookie")
        require(client.cookies.get(COOKIE) is None, "Logout left the session in the client cookie jar")
        status(client.get(JOBS), 401)
        status(client.get(JOBS, headers={"Cookie": f"{COOKIE}={sid}"}), 401)
        require(not status(client.get("/api/auth/status"), 200).json()["authenticated"],
                "Expected an unauthenticated status after logout")
    print(json.dumps({
        "interfaces": interfaces, "tls": tls_version, "without_ca": "CERTIFICATE_VERIFY_FAILED",
        "anonymous": 401, "https_redirect": 307, "login": 200,
        "cookie": f"Secure; HttpOnly; SameSite=strict; Max-Age={SESSION_TTL}; Path=/; host-only",
        "assessment_cookie_only": 200, "plaintext_without_secure_cookie": 401,
        "logout": 200, "logout_cookie_max_age": 0, "after_logout": 401, "revoked_cookie": 401,
        "app_security_headers": {"statuses": list(header_checks), **header_checks[200]},
    }))


def run(console_image, nginx_image):
    name = f"websec-v122-tls-{uuid.uuid4().hex[:12]}"
    env = {**os.environ, "WEBSEC_API_TOKEN": secrets.token_urlsafe(32)}
    containers = []

    def docker(*args, check=True):
        result = subprocess.run(["docker", *args], env=env, text=True, capture_output=True, timeout=45)
        if check and result.returncode:
            error = result.stderr.replace(env["WEBSEC_API_TOKEN"], "[redacted]").strip()
            raise RuntimeError(f"docker {args[0]} failed: {error}")
        return result

    def start(suffix, network, mount, *args):
        container = docker(
            "create", "--pull", "never", "--name", f"{name}-{suffix}", "--network", network,
            "--no-healthcheck", "--mount", mount, *args,
        ).stdout.strip()
        containers.append(container)
        require(docker("inspect", "-f", "{{.HostConfig.NetworkMode}}", container).stdout.strip() == network,
                "Docker did not apply the requested network mode")
        require(docker("inspect", "-f", "{{len .HostConfig.PortBindings}}", container).stdout.strip() == "0",
                "Unexpected published port binding")
        docker("start", container)
        return container

    def wait_for(container, message):
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            logs = docker("logs", container)
            if message in logs.stderr or message in logs.stdout:
                return
            if docker("inspect", "-f", "{{.State.Running}}", container).stdout.strip() != "true":
                break
            time.sleep(0.25)
        raise RuntimeError(f"Container did not become ready: {message}")

    for image in (console_image, nginx_image):
        print(f"{image}: {docker('image', 'inspect', '-f', '{{.Id}}', image).stdout.strip()}", flush=True)

    with tempfile.TemporaryDirectory(prefix="v122-tls-") as directory:
        stage = Path(directory)
        app_dir, proxy_dir = stage / "app", stage / "proxy"
        proxy_dir.mkdir()
        shutil.copytree(ROOT / "src", app_dir / "src", ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        shutil.copyfile(__file__, app_dir / "client.py")
        issue_certificates(app_dir / "ca.pem", proxy_dir)
        (proxy_dir / "nginx.conf").write_text(NGINX, encoding="utf-8")
        try:
            app = start(
                "app", "none", f"type=bind,source={app_dir},target=/v122-input,readonly",
                "--read-only", "--env", "WEBSEC_ENV=production", "--env", "WEBSEC_API_TOKEN",
                "--env", "WEBSEC_API_ROLE=analyst", "--env", "WEBSEC_COOKIE_SECURE=0",
                "--env", "WEBSEC_HOME=/tmp/work", "--env", "WEBSEC_PASSIVE_DB=/tmp/v122-tls.sqlite3",
                "--tmpfs", "/tmp:rw,noexec,nosuid,nodev,mode=1777", "--entrypoint", "/bin/sh",
                console_image, "-ec", "mkdir /tmp/work; cp -R /v122-input/src /tmp/work/src; cd /tmp/work; "
                "exec python -m uvicorn src.web.app:app --host 127.0.0.1 --port 8765 "
                "--proxy-headers --forwarded-allow-ips 127.0.0.1",
            )
            wait_for(app, "Uvicorn running on")
            proxy = start(
                "nginx", f"container:{app}", f"type=bind,source={proxy_dir},target=/tls,readonly",
                "--entrypoint", "nginx", nginx_image, "-c", "/tls/nginx.conf", "-g", "daemon off;",
            )
            wait_for(proxy, "start worker process ")
            print(docker("exec", proxy, "nginx", "-v").stderr.strip(), flush=True)
            print(docker("exec", app, "python", "/v122-input/client.py", "--_client").stdout.strip(), flush=True)
        except Exception:
            for container in containers:
                logs = docker("logs", container, check=False)
                print((logs.stdout + logs.stderr).replace(env["WEBSEC_API_TOKEN"], "[redacted]"), file=sys.stderr)
            raise
        finally:
            cleanup_errors = [
                container for container in reversed(containers)
                if docker("rm", "--force", "--volumes", container, check=False).returncode
            ]
            require(not cleanup_errors, f"Could not remove disposable containers: {cleanup_errors}")
    print("PASS: TLS reverse proxy acceptance; disposable containers and staging removed.")


if __name__ == "__main__":
    if sys.argv[1:] == ["--_client"]:
        check_ingress()
    else:
        parser = argparse.ArgumentParser(description=__doc__)
        parser.add_argument("--console-image", required=True, help="Local WebSec-AI Docker console image")
        parser.add_argument("--nginx-image", default="nginx:alpine", help="Local image containing Nginx")
        options = parser.parse_args()
        run(options.console_image, options.nginx_image)
