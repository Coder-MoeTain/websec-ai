"""Opt-in Linux container tests for shutdown and resource-exhaustion recovery."""

import json
import os
import subprocess
import time
import uuid

import pytest


def test_container_worker_drains_inflight_job_on_sigterm():
    image = os.environ.get("WEBSEC_DOCKER_WORKER_IMAGE")
    if not image:
        pytest.skip("Set WEBSEC_DOCKER_WORKER_IMAGE to a built V12.1 passive-worker image.")
    suffix = uuid.uuid4().hex[:12]
    container, volume = f"websec-drain-{suffix}", f"websec-drain-data-{suffix}"

    def docker(*args, check=True):
        return subprocess.run(["docker", *args], text=True, capture_output=True, check=check, timeout=30).stdout.strip()

    def run(*args, detached=False):
        flags = ["--detach", "--name", container] if detached else ["--rm"]
        return docker("run", *flags, "--init", "--network", "none", "--read-only",
                      "--mount", f"type=volume,source={volume},target=/var/lib/websec",
                      image, "python", *args)

    try:
        docker("volume", "create", volume)
        job_id = run("-c", "from src.pilot.passive_cli import store; print(store().submit({}, 'test')['job_id'])")
        # A controlled pure callback keeps a claim in-flight until the real
        # SIGTERM reaches the production run_worker handler.
        program = """
import signal, time
from src.pilot import passive_cli as cli
def process(payload):
    seen = False
    shutdown = signal.getsignal(signal.SIGTERM)
    def observe(*args):
        nonlocal seen
        seen = True
        shutdown(*args)
    signal.signal(signal.SIGTERM, observe)
    print('CALLBACK_ACTIVE', flush=True)
    deadline = time.monotonic() + 20
    while not seen and time.monotonic() < deadline:
        time.sleep(0.05)
    if not seen:
        raise RuntimeError('Test SIGTERM was not delivered')
    return {'drained_inflight_job': True}
cli.correlate = process
cli.main(['worker'])
"""
        run("-c", program, detached=True)
        deadline = time.monotonic() + 15
        while "CALLBACK_ACTIVE" not in docker("logs", container):
            assert time.monotonic() < deadline, "Worker failed to enter callback"
            time.sleep(0.1)
        docker("stop", "--timeout", "8", container)
        assert docker("inspect", "--format", "{{.State.ExitCode}}", container) == "0"
        result = json.loads(run("-c",
            "import json,sys; from src.pilot.passive_cli import store; print(json.dumps(store().get(sys.argv[1])))",
            job_id))
        assert result["status"] == "succeeded"
        assert result["result"] == {"drained_inflight_job": True}
    finally:
        docker("rm", "-f", container, check=False)
        docker("volume", "rm", volume, check=False)


def test_container_worker_recovers_after_cgroup_oom():
    image = os.environ.get("WEBSEC_DOCKER_WORKER_IMAGE")
    if not image:
        pytest.skip("Set WEBSEC_DOCKER_WORKER_IMAGE to a built V12.1 passive-worker image.")
    suffix = uuid.uuid4().hex[:12]
    container, volume = f"websec-oom-{suffix}", f"websec-oom-data-{suffix}"

    def docker(*args, check=True):
        return subprocess.run(["docker", *args], text=True, capture_output=True, check=check, timeout=30).stdout.strip()

    def run(*args, constrained=False):
        flags = (["--detach", "--name", container, "--memory", "48m", "--memory-swap", "48m"]
                 if constrained else ["--rm"])
        return docker("run", *flags, "--init", "--network", "none", "--read-only",
                      "--env", "WEBSEC_PASSIVE_LEASE_SECONDS=5",
                      "--mount", f"type=volume,source={volume},target=/var/lib/websec",
                      image, "python", *args)

    try:
        docker("volume", "create", volume)
        job_id = run("-c", "from src.pilot.passive_cli import store; print(store().submit({}, 'test')['job_id'])")
        # Bound the simulated resource failure to a disposable cgroup, not the
        # host or production worker. The callback has no external side effects.
        program = """
from src.pilot import passive_cli as cli
def exhaust(payload):
    print('CALLBACK_ACTIVE', flush=True)
    block = bytearray(96 * 1024 * 1024)
    for i in range(0, len(block), 4096):
        block[i] = 1
    raise AssertionError('The memory limit was not enforced')
cli.correlate = exhaust
cli.main(['worker'])
"""
        run("-c", program, constrained=True)
        assert docker("wait", container) == "137"
        assert docker("inspect", "--format", "{{.State.OOMKilled}}", container) == "true"
        assert "CALLBACK_ACTIVE" in docker("logs", container)
        program = """
import json, sys, time
from src.pilot.passive_cli import store
queue = store()
job_id = sys.argv[1]
assert queue.get(job_id)['status'] == 'running'
deadline = time.monotonic() + 15
while time.monotonic() < deadline:
    queue.work_once(lambda payload: {'recovered_after_oom': True})
    job = queue.get(job_id)
    if job['status'] == 'succeeded':
        print(json.dumps(job))
        break
    time.sleep(0.1)
else:
    raise AssertionError('Job did not recover')
"""
        result = json.loads(run("-c", program, job_id))
        assert result["result"] == {"recovered_after_oom": True}
    finally:
        docker("rm", "-f", container, check=False)
        docker("volume", "rm", volume, check=False)
