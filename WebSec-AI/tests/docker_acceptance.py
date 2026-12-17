"""Build and smoke-test an isolated Compose stack using only synthetic offline evidence."""

from __future__ import annotations

import argparse
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import time
from http.cookiejar import CookieJar
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.error import HTTPError
from urllib.request import HTTPCookieProcessor, ProxyHandler, Request, build_opener

ROOT = Path(__file__).resolve().parents[1]
WORKER = "passive-worker"
DB_CHECK = """
import json, os, sqlite3
from pathlib import Path
from src.pilot.passive_cli import store
p = Path(os.environ['WEBSEC_PASSIVE_DB'])
assert os.getuid() == p.stat().st_uid == p.parent.stat().st_uid == 10001
assert p.parent.stat().st_mode & 0o777 == 0o700
assert p.stat().st_mode & 0o777 == 0o600
with store()._connect() as db:
    checks = {
        'schema': db.execute('PRAGMA user_version').fetchone()[0],
        'journal': db.execute('PRAGMA journal_mode').fetchone()[0],
        'foreign_keys': db.execute('PRAGMA foreign_keys').fetchone()[0],
        'foreign_key_violations': len(db.execute('PRAGMA foreign_key_check').fetchall()),
        'integrity': db.execute('PRAGMA integrity_check').fetchone()[0],
    }
    assert checks == {'schema': 2, 'journal': 'wal', 'foreign_keys': 1,
                      'foreign_key_violations': 0, 'integrity': 'ok'}, checks
    db.execute('SAVEPOINT fk_probe')
    try:
        db.execute("INSERT INTO audit_events(job_id, event, actor, at, to_status, attempt) "
                   "VALUES ('absent-fixture-job', 'submitted', 'fixture', 0, 'queued', 0)")
    except sqlite3.IntegrityError as exc:
        assert exc.sqlite_errorcode == sqlite3.SQLITE_CONSTRAINT_FOREIGNKEY
    else:
        raise AssertionError('The app connection accepted an orphan audit event')
    finally:
        db.execute('ROLLBACK TO fk_probe')
        db.execute('RELEASE fk_probe')
print(json.dumps({**checks, 'sqlite': sqlite3.sqlite_version, 'uid': os.getuid()}))
"""


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--console", choices=("cpu", "gpu"), default="cpu")
    parser.add_argument("--clean-build", action="store_true", help="Build with --no-cache and --pull.")
    parser.add_argument("--worker-image", help="Retain the built worker under this local regression tag.")
    args = parser.parse_args()
    flavor = args.console
    web = f"websec-{flavor}"
    project = f"websec-accept-{secrets.token_hex(5)}"
    token = secrets.token_urlsafe(32)
    env = {**os.environ, "WEBSEC_API_TOKEN": token, "WEBSEC_API_ROLE": "admin", "WEBSEC_HOST_PORT": "0"}
    # Keep the test project isolated even if the caller uses custom Compose defaults.
    for key in ("COMPOSE_FILE", "COMPOSE_PROFILES", "COMPOSE_ENV_FILES"):
        env.pop(key, None)

    def run(*args: str, capture: bool = True, check: bool = True) -> str:
        done = subprocess.run(
            ["docker", *args], cwd=ROOT, env=env, text=True, encoding="utf-8", errors="replace",
            stdout=subprocess.PIPE if capture else None, check=check,
        )
        return done.stdout.strip() if capture else ""

    with TemporaryDirectory(prefix="websec-v121-") as tmp:
        temp = Path(tmp)
        env_file = temp / "acceptance.env"
        env_file.touch()
        (temp / "data" / "splits").mkdir(parents=True)
        for name in ("models", "reports"):
            (temp / name).mkdir()
        shutil.copytree(ROOT / "config", temp / "config")
        # Compose merges mounts by target. Override every host bind and retain
        # the project-private local named volume from the supported deployment.
        override = temp / "acceptance.json"
        override.write_text(json.dumps({"services": {web: {"volumes": [
            {"type": "bind", "source": (temp / name).as_posix(), "target": f"/app/{name}"}
            for name in ("data", "models", "reports", "config")
        ]}}}), encoding="utf-8")

        def compose(*args: str, **kwargs: bool) -> str:
            return run(
                "compose", "--progress", "plain", "--project-name", project,
                "--env-file", str(env_file), "-f", str(ROOT / "docker-compose.yml"), "-f", str(override),
                "--profile", flavor, "--profile", "passive", *args, **kwargs,
            )

        def endpoint() -> str:
            address = compose("port", web, "8765")
            assert re.fullmatch(r"127\.0\.0\.1:[1-9]\d*", address), address
            return "http://" + address

        no_proxy = build_opener(ProxyHandler({}))
        browser = build_opener(ProxyHandler({}), HTTPCookieProcessor(CookieJar()))
        origin = ""

        def http(path: str, status: int = 200, *, data=None, headers=None, session=False) -> str:
            request = Request(origin + path, headers=headers or {})
            if data is not None:
                request.data = json.dumps(data).encode()
                request.add_header("Content-Type", "application/json")
            opener = browser if session else no_proxy
            try:
                response = opener.open(request, timeout=5)
            except HTTPError as exc:
                response = exc
            with response:
                body = response.read().decode()
                assert response.code == status, (path, status, response.code, body[:1000])
                return body

        print(f"Configuring project {project} ({flavor})", flush=True)
        compose("config", "--quiet")
        print("Building the console and worker", flush=True)
        build_flags = ("--no-cache", "--pull") if args.clean_build else ()
        compose("build", *build_flags, web, WORKER, capture=False)
        try:
            print("Starting the console and worker", flush=True)
            compose("up", "--detach", "--wait", "--wait-timeout", "90", web, WORKER, capture=False)
            origin = endpoint()
            web_id = compose("ps", "--quiet", web)
            worker_id = compose("ps", "--quiet", WORKER)
            volume = f"{project}_passive-state"

            def verify_isolation(console_id: str, offline_worker_id: str) -> None:
                console, worker = json.loads(run("inspect", console_id, offline_worker_id))
                for container in (console, worker):
                    assert container["Config"]["Labels"]["com.docker.compose.project"] == project
                    assert container["Config"]["User"] == "websec"
                    state, = (m for m in container["Mounts"] if m["Destination"] == "/var/lib/websec")
                    assert (state["Type"], state["Name"], state["Driver"], state["RW"]) == (
                        "volume", volume, "local", True,
                    )
                worker_host = worker["HostConfig"]
                assert worker_host["NetworkMode"] == "none"
                assert set(worker["NetworkSettings"]["Networks"]) == {"none"}
                assert not worker_host["PortBindings"] and len(worker["Mounts"]) == 1
                assert worker_host["ReadonlyRootfs"] and worker_host["CapDrop"] == ["ALL"]
                assert "no-new-privileges" in " ".join(worker_host["SecurityOpt"])
                console_binds = {m["Destination"]: m for m in console["Mounts"] if m["Type"] == "bind"}
                assert set(console_binds) == {"/app/data", "/app/models", "/app/reports", "/app/config"}
                for target, mount in console_binds.items():
                    # Docker Desktop can represent Windows bind sources under its Linux VM path.
                    source = mount["Source"].replace("\\", "/").rstrip("/")
                    assert source.endswith(f"/{temp.name}/{target.rsplit('/', 1)[-1]}"), source
                assert set(console["NetworkSettings"]["Networks"]) == {f"{project}_default"}
                assert console["NetworkSettings"]["Ports"] == {
                    "8765/tcp": [{"HostIp": "127.0.0.1", "HostPort": origin.rsplit(":", 1)[-1]}],
                }
                print(f"Isolation verified: worker network=none, sole mount={volume}; console loopback-only,"
                      " project bridge, disposable binds; worker read-only, cap-drop=ALL, no-new-privileges",
                      flush=True)
                print(f"Images: console={console['Image']}; worker={worker['Image']}", flush=True)

            verify_isolation(web_id, worker_id)
            print(f"Checking health, UI and authenticated API at {origin}", flush=True)
            assert json.loads(http("/health/live"))["live"]
            assert json.loads(http("/health/passive")) == {
                "ready": True, "database": "ok", "worker": "online",
            }
            assert json.loads(http("/health/ready"))["ready"]
            assert json.loads(http("/health/storage"))["writable"]
            assert json.loads(http("/health/model"))["status"] == "degraded"  # No model weights mounted.
            index = http("/")
            assert "WebSec-AI Research Console" in index and 'id="view-passive"' in index
            assert 'id="auth-form"' in index and 'id="auth-token" type="password"' in index
            for asset in ("/static/console.js", "/static/console.css", "/static/theme-init.js"):
                assert asset in index and http(asset)
            jobs = "/api/passive/jobs"
            http(jobs, 401)
            assert not json.loads(http("/api/auth/status", session=True))["authenticated"]
            http("/api/auth/session", data={"token": token}, session=True)
            assert json.loads(http("/api/auth/status", session=True))["authenticated"]
            assert "readiness" in json.loads(http("/api/status", session=True))
            assert json.loads(http(jobs, session=True))["worker"]["status"] == "online"

            print("Submitting an offline fixture and waiting for worker output", flush=True)
            secret = "synthetic-container-check-must-not-leak"
            capture = {"records": [{"method": "GET", "status": 200,
                                    "url": f"http://example.invalid/offline?key={secret}"}]}
            job = json.loads(http(f"{jobs}/http", 202, data=capture, session=True,
                                  headers={"X-WebSec-Assessment": "1"}))
            path = f"{jobs}/{job['job_id']}"
            for _ in range(25):
                result = json.loads(http(path, session=True))
                if result["status"] == "succeeded":
                    break
                assert result["status"] in {"queued", "running"}, result
                time.sleep(1)
            else:
                raise AssertionError(f"Worker did not publish {job['job_id']}")
            report_path = f"{path}/report"
            saved = json.loads(http(report_path, session=True))
            assert saved["result"]["traffic"][0]["status"] == 200
            assert saved["result"]["tested_endpoints"] is None
            assert secret not in json.dumps(saved)

            for service in (web, WORKER):
                print(f"{service} SQLite: {compose('exec', '-T', service, 'python', '-c', DB_CHECK)}",
                      flush=True)
            print("Checking online backup and restore on the mounted volume", flush=True)
            snapshot = "/var/lib/websec/passive/acceptance-snapshot.sqlite3"
            restored = "/var/lib/websec/passive/acceptance-restored.sqlite3"
            cli = ("exec", "-T", WORKER, "python", "-m", "src.pilot.passive_cli")
            # The worker's root filesystem is read-only. Test backup/restore
            # through the same persistent local volume used by the deployment.
            compose(*cli, "backup", snapshot)
            compose(*cli, "restore", snapshot, restored)
            restored_status = compose("exec", "-T", "-e", f"WEBSEC_PASSIVE_DB={restored}", WORKER,
                                      "python", "-m", "src.pilot.passive_cli", "health")
            assert json.loads(restored_status)["status"] == "not_seen"
            compose("exec", "-T", WORKER, "python", "-c",
                    "from importlib.util import find_spec; assert find_spec('torch') is None")
            if flavor == "gpu":
                compose("exec", "-T", web, "python", "-c",
                        "import torch; assert torch.cuda.is_available(); "
                        "assert torch.ones(1, device='cuda').item() == 1")
            else:
                compose("exec", "-T", web, "python", "-c",
                        "import torch; assert torch.version.cuda is None; "
                        "assert torch.ones(1, device='cpu').item() == 1")
            http("/api/auth/logout", data={}, session=True)
            http(jobs, 401, session=True)
            print("Checking graceful worker exit and retention across container replacement", flush=True)
            compose("stop", WORKER, capture=False)
            assert run("inspect", "--format", "{{.State.ExitCode}}", worker_id) == "0"
            logs = compose("logs", "--no-color", web, WORKER)
            assert "Application startup complete" in logs
            assert "event=assessment_worker_started" in logs and "event=assessment_worker_stopped" in logs
            assert token not in logs and secret not in logs
            print("Web and worker logs readable; synthetic secret and test token absent", flush=True)
            compose("up", "--detach", "--force-recreate", "--wait", "--wait-timeout", "90", web, WORKER,
                    capture=False)
            new_web_id = compose("ps", "--quiet", web)
            new_worker_id = compose("ps", "--quiet", WORKER)
            assert new_web_id != web_id and new_worker_id != worker_id
            origin = endpoint()
            verify_isolation(new_web_id, new_worker_id)
            auth = {"Authorization": f"Bearer {token}"}
            assert json.loads(http(report_path, headers=auth)) == saved
            assert json.loads(http(jobs, headers=auth))["worker"]["status"] == "online"
            assert json.loads(http("/health/passive"))["ready"]
            if args.worker_image:
                run("image", "tag", f"{project}-{WORKER}", args.worker_image)
                print(f"Retained worker image tag: {args.worker_image}", flush=True)
            print("PASS: live console, offline worker, and persisted SQLite report", flush=True)
        except Exception:
            logs = compose("logs", "--no-color", "--tail", "40", web, WORKER, check=False)
            print(logs.replace(token, "[test-token]"), flush=True)
            raise
        finally:
            # Only the randomly named test project's state is removed.
            compose("down", "--volumes", "--remove-orphans", capture=False, check=sys.exc_info()[0] is None)
            if sys.exc_info()[0] is None:
                label = f"label=com.docker.compose.project={project}"
                for command in (("ps", "-aq"), ("network", "ls", "-q"), ("volume", "ls", "-q")):
                    assert not run(*command, "--filter", label), command
                print(f"Cleanup verified: no containers, networks or volumes for {project}", flush=True)


if __name__ == "__main__":
    main()
