"""Exercise the pinned Dec 10 model offline in fresh Python processes."""

from __future__ import annotations

import argparse
import atexit
import faulthandler
import gc
import json
import math
import os
import platform
import statistics
import subprocess
import sys
import time
from importlib.metadata import version
from pathlib import Path
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
MODULE = "scripts.diagnose_model_runtime"
SHA256 = "88be9ab1defade4c3e5261333a8dc807a8e061c0476c16e1936ababa3e380197"
THREAD_VARS = ("OMP_NUM_THREADS", "MKL_NUM_THREADS", "TOKENIZERS_PARALLELISM", "RAYON_NUM_THREADS")
PROFILES = ("default", "omp1", "tokenizers_serial", "serial", "bounded")
PROBES = ("torch-copy", "tokenizer", "python-threads")
SAMPLES = ["def hello():\n    return 'hello'\n", "def add(a, b):\n    return a + b\n"]
EXIT_MARKER = 'MODEL_DIAGNOSTIC {"event": "atexit"}'
COMPLETE_MARKER = 'MODEL_DIAGNOSTIC {"event": "complete"}'
WINDOWS_AV = 0xC0000005


def emit(event: str, **fields: object) -> None:
    print("MODEL_DIAGNOSTIC " + json.dumps({"event": event, **fields}), flush=True)


def start_worker() -> None:
    faulthandler.enable(all_threads=True)
    atexit.register(emit, "atexit")
    emit("import", pid=os.getpid(), os=platform.platform(), python=sys.version,
         packages={package: version(package) for package in
                   ("torch", "transformers", "tokenizers", "safetensors", "psutil", "pytest")},
         environment={key: os.getenv(key) for key in (*THREAD_VARS, "KMP_AFFINITY",
                      "CUDA_VISIBLE_DEVICES", "CUDA_LAUNCH_BLOCKING")},
         faulthandler=faulthandler.is_enabled())


def child_environment(profile: str) -> dict[str, str]:
    env = os.environ.copy()
    for key in THREAD_VARS:
        env.pop(key, None)
    if profile in {"omp1", "serial"}:
        env.update(OMP_NUM_THREADS="1", MKL_NUM_THREADS="1")
    if profile in {"tokenizers_serial", "serial"}:
        env["TOKENIZERS_PARALLELISM"] = "false"
    if profile == "bounded":
        env.update(OMP_NUM_THREADS="4", MKL_NUM_THREADS="4", RAYON_NUM_THREADS="2")
    env.update(HF_HUB_OFFLINE="1", TRANSFORMERS_OFFLINE="1", PYTHONUNBUFFERED="1")
    return env


def check_predictions(single: list[dict], batch: list[dict], threshold: float) -> list[float]:
    if len(single) != len(SAMPLES) or len(batch) != len(SAMPLES):
        raise AssertionError("Wrong number of scores")
    result = []
    for a, b in zip(single, batch, strict=True):
        for prediction in (a, b):
            secure, vulnerable = prediction["p_secure"], prediction["p_vulnerable"]
            if not (math.isfinite(secure) and math.isfinite(vulnerable)
                    and 0 <= secure <= 1 and 0 <= vulnerable <= 1
                    and math.isclose(secure + vulnerable, 1, abs_tol=1e-6)):
                raise AssertionError("Not a binary probability distribution")
            if prediction["label"] != int(vulnerable >= threshold):
                raise AssertionError("Label differs from the bound threshold")
        if a["label"] != b["label"] or not math.isclose(
            a["p_vulnerable"], b["p_vulnerable"], rel_tol=0, abs_tol=1e-5,
        ):
            raise AssertionError("Single and batch scores differ")
        result.append(b["p_vulnerable"])
    return result


def run_worker(device: str, repeats: int, artifacts: Path) -> None:
    start_worker()
    import psutil
    import torch

    cuda_available = torch.cuda.is_available()
    cuda = device == "cuda"
    emit("runtime", device=device, cuda_available=cuda_available, cuda_build=torch.version.cuda,
         gpu=torch.cuda.get_device_name(0) if cuda and cuda_available else None,
         cudnn=torch.backends.cudnn.version() if cuda and cuda_available else None,
         torch_parallel=torch.__config__.parallel_info())
    if cuda and not cuda_available:
        raise RuntimeError("CUDA requested but unavailable; CPU was not substituted")

    process = psutil.Process()

    def memory() -> dict:
        info = process.memory_info()
        return {"rss_bytes": info.rss, "peak_working_set_bytes": getattr(info, "peak_wset", None),
                "process_threads": process.num_threads(),
                "cuda_allocated_bytes": torch.cuda.memory_allocated() if cuda else None,
                "cuda_reserved_bytes": torch.cuda.memory_reserved() if cuda else None,
                "cuda_peak_allocated_bytes": torch.cuda.max_memory_allocated() if cuda else None,
                "cuda_peak_reserved_bytes": torch.cuda.max_memory_reserved() if cuda else None}

    def sync() -> None:
        if cuda:
            torch.cuda.synchronize()

    from src.pilot.model_predictor import build_predictor, preflight_checkpoint
    from src.training import checkpoint_verify
    from src.training.checkpoint_load import clear_checkpoint_cache, get_cached_payload

    emit("preflight", memory=memory())
    config, checkpoint, digest, threshold = preflight_checkpoint()
    if digest != SHA256 or threshold != 0.45:
        raise RuntimeError("Expected the pinned December 10 checkpoint at its verified 0.45 threshold")
    base = ROOT / config["training"]["base_model_dir"]
    manifest_path = base / "model_manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8")) if manifest_path.is_file() else {}
    emit("load_start")
    started = time.perf_counter()
    # Keep the normal verification code, but put its report with the scenario logs.
    with patch.object(checkpoint_verify, "REPORTS_DIR", artifacts):
        predictor = build_predictor(device=device, expected_sha256=SHA256)
    sync()
    payload = get_cached_payload(digest) or {}
    emit("load_end", duration_ms=(time.perf_counter() - started) * 1000, memory=memory(),
         checkpoint=str(checkpoint.relative_to(ROOT) if checkpoint.is_relative_to(ROOT) else checkpoint.name),
         checkpoint_bytes=checkpoint.stat().st_size,
         checkpoint_format=payload.get("_format"), weights_sha256=payload.get("_weights_sha256", digest),
         model_version=predictor.model_version, threshold=threshold, provenance=predictor.provenance,
         base_manifest_revision=manifest.get("revision"))
    del payload

    scores = []
    durations = []
    for index in range(repeats):
        emit("infer_start", iteration=index + 1)
        started = time.perf_counter()
        individual = [predictor(sample, "python") for sample in SAMPLES]
        sync()
        single_ms = (time.perf_counter() - started) * 1000
        started = time.perf_counter()
        batch = predictor.predict_many(SAMPLES)
        sync()
        batch_ms = (time.perf_counter() - started) * 1000
        probabilities = check_predictions(individual, batch, threshold)
        if scores and any(not math.isclose(a, b, rel_tol=0, abs_tol=1e-5)
                          for a, b in zip(scores[0], probabilities, strict=True)):
            raise AssertionError("Repeated batch scores differ")
        scores.append(probabilities)
        durations.append((single_ms, batch_ms))
        emit("infer_end", iteration=index + 1, single_pair_ms=single_ms, batch_pair_ms=batch_ms,
             batch_p_vulnerable=probabilities, batch_labels=[item["label"] for item in batch],
             memory=memory())

    emit("release_start")
    del predictor
    clear_checkpoint_cache()
    gc.collect()
    sync()
    emit("release_end", memory=memory(),
         median_single_pair_ms=statistics.median(single for single, _ in durations),
         median_batch_pair_ms=statistics.median(batch for _, batch in durations))
    emit("complete")


def run_probe(probe: str, repeats: int) -> None:
    """Negative controls: no checkpoint, model construction, or model forward."""
    start_worker()
    if probe == "torch-copy":
        import numpy as np
        import torch

        emit("probe_setup", probe=probe, torch_parallel=torch.__config__.parallel_info())
        # Set up synthetic embeddings without starting a Torch parallel fill.
        source = torch.from_numpy(np.ones((50265, 768), dtype=np.float32))
        dest = torch.empty_like(source)
        for index in range(repeats):
            emit("probe_start", iteration=index + 1)
            dest.copy_(source)
            if dest[-1, -1].item() != 1.0:
                raise AssertionError("Synthetic copy produced the wrong value")
            emit("probe_end", iteration=index + 1)
    elif probe == "tokenizer":
        from src.config import load_config
        from src.model.tokenizer import CodeTokenizer

        base = ROOT / load_config()["training"]["base_model_dir"]
        emit("probe_setup", probe=probe)
        tokenizer = CodeTokenizer(str(base), local_files_only=True)
        emit("tokenizer", implementation=type(tokenizer.tokenizer).__name__,
             fast=tokenizer.tokenizer.is_fast, torch_imported="torch" in sys.modules)
        first = None
        for index in range(repeats):
            emit("probe_start", iteration=index + 1)
            encoded = [tokenizer.encode(source, pad=True) for source in SAMPLES]
            if first is not None and encoded != first:
                raise AssertionError("Repeated isolated tokenization differed")
            first = encoded
            emit("probe_end", iteration=index + 1, token_counts=[item.token_count_untruncated for item in encoded])
    else:
        from threading import Barrier, Thread

        for index in range(repeats):
            gate = Barrier(33, timeout=30)
            threads = [Thread(target=gate.wait) for _ in range(32)]
            emit("probe_start", iteration=index + 1, workers=len(threads))
            for thread in threads:
                thread.start()
            gate.wait()
            for thread in threads:
                thread.join()
            emit("probe_end", iteration=index + 1)
    emit("complete")


def observations(log: str, returncode: int | None, timed_out: bool) -> dict:
    av_dumps = log.lower().count("windows fatal exception: access violation")
    fatal_signal_dumps = log.count("Fatal Python error:")
    windows_status = returncode & 0xFFFFFFFF if returncode is not None else None
    native_diagnostic = bool(av_dumps or fatal_signal_dumps or windows_status == WINDOWS_AV)
    return {"exit_code": returncode, "exit_hex": f"0x{windows_status:08X}" if windows_status is not None else None,
            "timed_out": timed_out, "access_violation_dumps": av_dumps, "fatal_signal_dumps": fatal_signal_dumps,
            "native_diagnostic": native_diagnostic, "workload_completed": COMPLETE_MARKER in log,
            "atexit_seen": EXIT_MARKER in log}


def run_matrix(args: argparse.Namespace) -> int:
    out = args.output.resolve()
    out.mkdir(parents=True, exist_ok=False)
    results = []
    profiles = args.profile or ("default", "omp1")
    scenarios = [("probe", profile, probe) for probe in (args.probe or ()) for profile in profiles]
    if not scenarios:
        scenarios = [(runner, profile, device)
                     for runner in args.runner or ("isolated", "pytest")
                     for profile in profiles for device in args.device or ("cpu", "cuda")]
    for runner, profile, task in scenarios:
        name = f"{runner}-{profile}-{task}"
        artifacts = out / name
        artifacts.mkdir()
        path = artifacts / "process.log"
        env = child_environment(profile)
        command = [sys.executable, "-u", "-X", "faulthandler", "-m"]
        if runner == "pytest":
            env.update(WEBSEC_RUNTIME_DIAG_DEVICE=task, WEBSEC_RUNTIME_DIAG_REPEATS=str(args.repeats),
                       WEBSEC_RUNTIME_DIAG_ARTIFACTS=str(artifacts))
            command.extend(["pytest", "-s", "tests/test_model_runtime_diagnostic.py::test_real_checkpoint"])
        else:
            action = "--probe-worker" if runner == "probe" else "--worker"
            command.extend([MODULE, action, task, "--repeats", str(args.repeats), "--output", str(artifacts)])
        start = time.perf_counter()
        returncode = None
        timed_out = False
        print(f"{name}: logging to {path}", flush=True)
        with path.open("wb") as stream:
            try:
                result = subprocess.run(command, cwd=ROOT, env=env, stdout=stream, stderr=subprocess.STDOUT,
                                        check=False, timeout=args.timeout)
                returncode = result.returncode
            except subprocess.TimeoutExpired:
                timed_out = True
        summary = {"scenario": name, "log": str(path.relative_to(out)), "wall_seconds": time.perf_counter() - start,
                   **observations(path.read_text(encoding="utf-8", errors="replace"), returncode, timed_out)}
        results.append(summary)
        print(json.dumps(summary), flush=True)
        (out / "summary.json").write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
    if any(row["exit_code"] != 0 or not row["workload_completed"] or not row["atexit_seen"] for row in results):
        return 1
    return 2 if any(row["native_diagnostic"] for row in results) else 0


def positive_int(value: str) -> int:
    parsed = int(value)
    if parsed < 1:
        raise argparse.ArgumentTypeError("must be positive")
    return parsed


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True, help="new directory for logs and summary")
    parser.add_argument("--device", action="append", choices=("cpu", "cuda"))
    parser.add_argument("--runner", action="append", choices=("isolated", "pytest"))
    parser.add_argument("--profile", action="append", choices=PROFILES)
    parser.add_argument("--probe", action="append", choices=PROBES,
                        help="run a checkpoint-free negative control instead of the model")
    parser.add_argument("--repeats", type=positive_int, default=5)
    parser.add_argument("--timeout", type=positive_int, default=180, help="seconds per child")
    parser.add_argument("--worker", choices=("cpu", "cuda"), help=argparse.SUPPRESS)
    parser.add_argument("--probe-worker", choices=PROBES, help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.worker:
        run_worker(args.worker, args.repeats, args.output)
        return 0
    if args.probe_worker:
        run_probe(args.probe_worker, args.repeats)
        return 0
    if args.probe and (args.runner or args.device):
        parser.error("--probe uses standalone processes without --runner or --device")
    for name in ("runner", "profile", "device", "probe"):
        values = getattr(args, name)
        if values and len(set(values)) != len(values):
            parser.error(f"duplicate --{name} selections")
    return run_matrix(args)


if __name__ == "__main__":
    raise SystemExit(main())
