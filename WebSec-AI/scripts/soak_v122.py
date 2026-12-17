"""Exercise an isolated Docker console, two workers, and persistent SQLite."""

import argparse
import json
import os
import platform
import secrets
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path

CONSOLE = """
import json, os, sys
from urllib.request import ProxyHandler, Request, build_opener
client = build_opener(ProxyHandler({}))
def request(path, data=None, key=None):
    headers = {'Authorization': 'Bearer ' + os.environ['WEBSEC_API_TOKEN']}
    if data is not None:
        headers.update({'Content-Type': 'application/json', 'Idempotency-Key': key})
    req = Request('http://127.0.0.1:8765' + path, data=data, headers=headers)
    with client.open(req, timeout=5) as response:
        return json.load(response)
"""

SUBMIT = CONSOLE + """
assert request('/health/live')['live']
assert request('/health/passive')['ready']
wave = int(sys.argv[1])
har = {'log': {'version': '1.2', 'entries': [
    {'request': {'method': 'GET', 'url': f'http://soak.invalid/report/{wave}/{i}',
                 'headers': [{'name': 'Cookie', 'value': 'test-only=must-be-redacted'}]},
     'response': {'status': 200, 'headers': [],
                  'content': {'mimeType': 'text/plain', 'text': 'offline fixture'}}}
    for i in range(100)
]}}
capture = json.dumps(har).encode()
ids = []
for i in range(4):
    key = f'soak-wave-{wave}-{i}'
    job = request('/api/passive/jobs/har', capture, key)
    assert request('/api/passive/jobs/har', capture, key)['job_id'] == job['job_id']
    ids.append(job['job_id'])
assert len(set(ids)) == 4
print(json.dumps(ids))
"""

CHECK = CONSOLE + """
from src.pilot.passive_cli import database_path
states = []
for job_id in json.loads(sys.argv[1]):
    path = '/api/passive/jobs/' + job_id
    job = request(path)
    if job['status'] == 'succeeded':
        report = request(path + '/report')
        assert len(report['result']['traffic']) == 100
        assert report['result']['tested_endpoints'] is None
        assert 'must-be-redacted' not in json.dumps(report)
    states.append(job['status'])
db = database_path()
sizes = {name: p.stat().st_size if p.is_file() else 0
         for name, p in [('database_bytes', db), ('wal_bytes', db.with_name(db.name + '-wal'))]}
print(json.dumps({'states': states, **sizes}))
"""

INTEGRITY = """
import json, sqlite3
from src.pilot.passive_cli import database_path
with sqlite3.connect(database_path()) as db:
    assert db.execute('PRAGMA quick_check').fetchall() == [('ok',)]
    assert db.execute('PRAGMA foreign_key_check').fetchall() == []
    print(json.dumps(dict(db.execute('SELECT status, count(*) FROM jobs GROUP BY status'))))
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", default="websec-v122-soak:local")
    parser.add_argument("--console-image", default="websec-v122-console:local")
    parser.add_argument("--output", type=Path, required=True, help="New directory for JSONL evidence.")
    parser.add_argument("--duration-seconds", type=int, default=86_400)
    parser.add_argument("--interval-seconds", type=int, default=300)
    parser.add_argument("--restart-seconds", type=int, default=3600)
    args = parser.parse_args()
    if args.duration_seconds < 1 or args.interval_seconds < 5 or args.restart_seconds < 5:
        parser.error("Use a positive run time and sampling/restart intervals of at least five seconds.")

    args.output.mkdir(parents=True, exist_ok=False)
    label = "websec-v122-soak-" + secrets.token_hex(5)
    names = [f"{label}-{index}" for index in (1, 2)]
    console = f"{label}-console"
    services = [console, *names]
    volume = f"{label}-state"
    token = secrets.token_urlsafe(32)
    env = {**os.environ, "WEBSEC_API_TOKEN": token}
    started = time.monotonic()
    waves = completed = restarts = 0
    log = args.output / "events.jsonl"

    def event(kind, **fields):
        record = {"event": kind, "utc": datetime.now(timezone.utc).isoformat(),
                  "elapsed_seconds": round(time.monotonic() - started, 3), **fields}
        with log.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(record) + "\n")

    def docker(*argv, check=True):
        result = subprocess.run(["docker", *argv], capture_output=True, text=True, env=env,
                                encoding="utf-8", errors="replace", timeout=45)
        if check and result.returncode:
            stderr = result.stderr.replace(token, "[redacted]").strip()
            raise RuntimeError(f"docker {argv[0]} exited {result.returncode}: {stderr[:500]}")
        return result.stdout.strip()

    def execute(container, program, *argv):
        return json.loads(docker("exec", container, "python", "-c", program, *argv))

    try:
        event("starting", requested_seconds=args.duration_seconds, interval_seconds=args.interval_seconds,
              restart_seconds=args.restart_seconds, image=args.image, console=args.console_image,
              services=services, volume=volume,
              python=platform.python_version(), host=platform.platform())
        image_id = docker("image", "inspect", "--format", "{{.Id}}", args.image)
        console_id = docker("image", "inspect", "--format", "{{.Id}}", args.console_image)
        docker("volume", "create", volume)
        for name in names:
            docker("run", "--pull", "never", "--detach", "--name", name, "--init", "--network", "none",
                   "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
                   "--memory", "256m", "--log-opt", "max-size=5m", "--log-opt", "max-file=2",
                   "--mount", f"type=volume,source={volume},target=/var/lib/websec", args.image)
        docker("run", "--pull", "never", "--detach", "--name", console, "--init", "--network", "none",
               "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--env", "WEBSEC_API_TOKEN",
               "--env", "WEBSEC_API_ROLE=admin", "--memory", "2g", "--log-opt", "max-size=5m",
               "--log-opt", "max-file=2",
               "--mount", f"type=volume,source={volume},target=/var/lib/websec", args.console_image)
        ready = time.monotonic() + 90
        while True:
            program = CONSOLE + "assert request('/health/passive')['ready']"
            if docker("exec", console, "python", "-c", program + "; print('READY')", check=False) == "READY":
                break
            if time.monotonic() >= ready:
                raise RuntimeError("The isolated console and workers did not become ready.")
            time.sleep(0.5)
        started = time.monotonic()
        event("running", image_id=image_id, console_id=console_id,
              docker_engine=docker("version", "--format", "{{.Server.Version}}"))
        next_restart = started + args.restart_seconds
        deadline = started + args.duration_seconds
        last_wave = started
        while True:
            wave_start = time.monotonic()
            if wave_start - last_wave > args.interval_seconds + 60:
                raise RuntimeError("The sampling gap was too long to establish continuous operation.")
            if wave_start >= deadline:
                break
            last_wave = wave_start
            ids = execute(console, SUBMIT, str(waves))
            expires = wave_start + 90
            while True:
                status = execute(console, CHECK, json.dumps(ids))
                if status["states"] == ["succeeded"] * len(ids):
                    break
                if not set(status["states"]) <= {"queued", "running", "succeeded"} or time.monotonic() >= expires:
                    raise RuntimeError(f"Offline wave {waves} failed or timed out: {status['states']}")
                time.sleep(0.5)
            samples = [json.loads(row) for row in docker("stats", "--no-stream", "--format", "{{json .}}", *services).splitlines()]
            if len(samples) != len(services) or {row["Name"] for row in samples} != set(services):
                raise RuntimeError("Docker did not return samples for every service.")
            if any(row["CPUPerc"] == "--" or row["MemUsage"] == "--" for row in samples):
                raise RuntimeError("A worker was not running when sampled.")
            completed += len(ids)
            event("wave", wave=waves, completed=completed, wave_seconds=round(time.monotonic() - wave_start, 3),
                  jobs=ids, database_bytes=status["database_bytes"], wal_bytes=status["wal_bytes"],
                  services=[{key: sample[key] for key in ("Name", "CPUPerc", "MemUsage", "PIDs")}
                            for sample in samples])
            waves += 1
            if time.monotonic() >= next_restart:
                name = names[restarts % len(names)]
                docker("restart", "--timeout", "8", name)
                restarts += 1
                next_restart += args.restart_seconds
                event("worker_restarted", worker=name, restarts=restarts)
            time.sleep(max(0, min(deadline, wave_start + args.interval_seconds) - time.monotonic()))
        counts = execute(names[0], INTEGRITY)
        if counts != {"succeeded": completed} or completed != 4 * waves:
            raise RuntimeError(f"Final database state does not match the submitted workload: {counts}")
        event("passed", waves=waves, jobs=completed, restarts=restarts, counts=counts)
    except (Exception, KeyboardInterrupt) as error:
        event("failed", error_type=type(error).__name__, detail=str(error)[:1000], waves=waves, jobs=completed)
        raise
    finally:
        for name in services:
            docker("rm", "-f", name, check=False)
        docker("volume", "rm", volume, check=False)


if __name__ == "__main__":
    main()
