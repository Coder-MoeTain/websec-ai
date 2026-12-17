"""Single-slot background jobs for training and evaluation.

Training never starts on app import. A start request must set confirm=true.
"""

from __future__ import annotations

import json
import subprocess
import sys
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from src.device import select_training_device
from src.paths import REPORTS_DIR, ROOT, ensure_dirs
from src.web.redact import to_public_path
from src.training import progress as train_progress
from src.web.resources import sample_resources

WEB_REPORTS = REPORTS_DIR / "web"
TRAIN_STATE = WEB_REPORTS / "train_job.json"
TRAIN_LOG = WEB_REPORTS / "train_job.log"
EVAL_STATE = WEB_REPORTS / "eval_job.json"
EVAL_LOG = WEB_REPORTS / "eval_job.log"

_lock = threading.RLock()
_train_process: subprocess.Popen[str] | None = None
_eval_thread: threading.Thread | None = None
_eval_cancel = threading.Event()


def _public(path: Path | str | None) -> str | None:
    return to_public_path(path)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _ensure() -> None:
    ensure_dirs()
    WEB_REPORTS.mkdir(parents=True, exist_ok=True)


def _read_state(path: Path) -> dict[str, Any]:
    if not path.is_file():
        return {"status": "idle"}
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return {"status": "idle", "error": "corrupt_state"}


def _write_state(path: Path, payload: dict[str, Any]) -> None:
    """Persist job state with an atomic replace (same helper as train progress)."""
    _ensure()
    train_progress._atomic_write_json(path, payload)


def _append_log(path: Path, text: str) -> None:
    _ensure()
    with path.open("a", encoding="utf-8") as handle:
        handle.write(text)
        if not text.endswith("\n"):
            handle.write("\n")


def _capture_process_identity(pid: int, *, job_id: str, command: list[str]) -> dict[str, Any]:
    """Snapshot identity fields used to prove a later PID still belongs to this job."""
    identity: dict[str, Any] = {
        "pid": int(pid),
        "job_id": job_id,
        "command": list(command),
        "create_time": None,
        "exe": None,
        "cmdline": None,
        "platform": sys.platform,
    }
    try:
        import psutil

        proc = psutil.Process(pid)
        identity["create_time"] = float(proc.create_time())
        try:
            identity["exe"] = proc.exe()
        except (psutil.Error, OSError):
            identity["exe"] = None
        try:
            identity["cmdline"] = list(proc.cmdline())
        except (psutil.Error, OSError):
            identity["cmdline"] = list(command)
    except Exception:
        # Fall back to spawn-time command only; matching will require create_time later.
        identity["cmdline"] = list(command)
    return identity


def _process_matches(identity: dict[str, Any] | None) -> bool:
    """True only when PID still refers to the same training process for this job.

    Matching PID alone is never enough. Creation time, executable, command line,
    and job id are checked when available. Unrelated processes with a recycled
    PID must not be treated as our training job.
    """
    if not identity:
        return False
    pid = identity.get("pid")
    if not pid:
        return False
    try:
        import psutil

        proc = psutil.Process(int(pid))
        if not proc.is_running():
            return False
        status = proc.status()
        if status == psutil.STATUS_ZOMBIE:
            return False

        expected_ct = identity.get("create_time")
        if expected_ct is not None:
            try:
                if abs(float(proc.create_time()) - float(expected_ct)) > 1.0:
                    return False
            except (psutil.Error, OSError, TypeError, ValueError):
                return False
        else:
            # Without create_time we cannot safely claim ownership after a restart.
            return False

        expected_exe = identity.get("exe")
        if expected_exe:
            try:
                current_exe = proc.exe()
                if current_exe and Path(current_exe).resolve() != Path(str(expected_exe)).resolve():
                    return False
            except (psutil.Error, OSError):
                pass

        try:
            cmdline = list(proc.cmdline())
        except (psutil.Error, OSError):
            cmdline = []
        joined = " ".join(cmdline)
        job_id = identity.get("job_id")
        if job_id:
            if "--job-id" in cmdline:
                idx = cmdline.index("--job-id")
                if idx + 1 >= len(cmdline) or cmdline[idx + 1] != job_id:
                    return False
            elif job_id not in joined:
                return False
        if "src.training.train" not in joined and "src.training.train" not in " ".join(identity.get("command") or []):
            # Require training module identity when cmdline is readable.
            if cmdline and "src.training.train" not in joined:
                return False
        return True
    except Exception:
        return False


def _pid_alive(pid: int | None) -> bool:
    """Legacy PID existence check. Prefer _process_matches for job recovery."""
    if not pid:
        return False
    try:
        import psutil

        return psutil.pid_exists(int(pid))
    except Exception:
        try:
            import os

            os.kill(int(pid), 0)
            return True
        except OSError:
            return False
        except Exception:
            return False


def _terminate_matched_process(identity: dict[str, Any] | None) -> int | None:
    """Terminate only when identity still matches. Returns returncode if known."""
    if not _process_matches(identity):
        return None
    pid = int(identity["pid"])
    try:
        import psutil

        proc = psutil.Process(pid)
        proc.terminate()
        try:
            return int(proc.wait(timeout=8))
        except psutil.TimeoutExpired:
            proc.kill()
            return int(proc.wait(timeout=5))
    except Exception:
        return None


def _terminal_status_from_exit(code: int | None, snap: dict[str, Any]) -> str:
    """Map process exit + progress snapshot to a terminal job status.

    Never mark a non-zero exit as completed. Prefer an explicit cancelled
    snapshot when the user stopped the job.
    """
    if snap.get("status") == "cancelled":
        return "cancelled"
    if code == 0:
        return "completed" if snap.get("status") == "completed" else "completed"
    return "failed"


def recover_train_state() -> dict[str, Any]:
    """Reconcile persisted job state after a web-server restart."""
    with _lock:
        state = _read_state(TRAIN_STATE)
        global _train_process
        if _train_process is not None and _train_process.poll() is not None:
            code = _train_process.returncode
            _train_process = None
            snap = train_progress.read_progress()
            status = _terminal_status_from_exit(code, snap)
            if status == "failed" and snap.get("status") not in {"failed", "cancelled"}:
                train_progress.write_progress(
                    {
                        **snap,
                        "status": "failed",
                        "phase": "failed",
                        "message": f"Training process exited with code {code}",
                    }
                )
            state = {**state, "status": status, "ended_at": state.get("ended_at") or _now(), "returncode": code}
            _write_state(TRAIN_STATE, state)
            return dict(state)

        if state.get("status") in {"running", "stopping"}:
            identity = state.get("process_identity") or {
                "pid": state.get("pid"),
                "job_id": state.get("job_id"),
                "command": state.get("command") or [],
                "create_time": state.get("create_time"),
                "exe": state.get("exe"),
                "cmdline": state.get("cmdline"),
            }
            still_ours = _train_process is not None and _train_process.poll() is None
            if _train_process is None:
                still_ours = _process_matches(identity if isinstance(identity, dict) else None)
            if not still_ours:
                snap = train_progress.read_progress()
                if snap.get("status") == "completed":
                    state = {**state, "status": "completed", "ended_at": state.get("ended_at") or _now()}
                elif snap.get("status") == "failed":
                    state = {**state, "status": "failed", "ended_at": state.get("ended_at") or _now()}
                elif snap.get("status") == "cancelled":
                    state = {**state, "status": "cancelled", "ended_at": state.get("ended_at") or _now()}
                else:
                    state = {
                        **state,
                        "status": "abandoned",
                        "ended_at": _now(),
                        "error": "Training process identity no longer matches after a server restart.",
                    }
                    train_progress.write_progress(
                        {
                            **snap,
                            "status": "failed",
                            "phase": "failed",
                            "message": state["error"],
                        }
                    )
                    train_progress.append_event(snap.get("job_id") or state.get("job_id") or "unknown", "training_abandoned")
                # Never leave a stale active marker on disk.
                state.pop("process_identity", None)
                _write_state(TRAIN_STATE, state)
        return dict(state)


def train_status() -> dict[str, Any]:
    state = recover_train_state()
    with _lock:
        global _train_process
        if _train_process is not None and _train_process.poll() is not None:
            code = _train_process.returncode
            _train_process = None
            snap = train_progress.read_progress()
            status = "completed" if code == 0 else "failed"
            if snap.get("status") == "cancelled":
                status = "cancelled"
            state = {
                **_read_state(TRAIN_STATE),
                "status": status,
                "ended_at": _now(),
                "returncode": code,
            }
            _write_state(TRAIN_STATE, state)
        return dict(state)


def train_logs(offset: int = 0, limit: int = 400) -> dict[str, Any]:
    _ensure()
    if not TRAIN_LOG.is_file():
        return {"offset": 0, "next_offset": 0, "lines": [], "total_lines": 0}
    lines = TRAIN_LOG.read_text(encoding="utf-8", errors="replace").splitlines()
    chunk = lines[offset : offset + limit]
    return {"offset": offset, "next_offset": offset + len(chunk), "lines": chunk, "total_lines": len(lines)}


def train_progress_payload(*, include_resources: bool = True) -> dict[str, Any]:
    job = train_status()
    snap = train_progress.read_progress()
    resources = None
    if include_resources:
        resources = sample_resources(snap.get("device") or job.get("device"))
    checkpoints = checkpoint_metadata()
    return {
        "job": job,
        "progress": snap,
        "resources": resources,
        "checkpoints": checkpoints,
    }


def train_history_payload(limit: int | None = 5000) -> dict[str, Any]:
    return {"job_id": train_progress.read_progress().get("job_id"), "history": train_progress.read_history(limit=limit)}


def train_events_payload(offset: int = 0, limit: int = 200) -> dict[str, Any]:
    return train_progress.read_events(offset=offset, limit=limit)


def checkpoint_metadata() -> dict[str, Any]:
    from src.config import load_config

    config = load_config()
    output_dir = ROOT / config["training"]["output_dir"]
    base_dir = ROOT / config["training"]["base_model_dir"]
    best = output_dir / "best.pt"
    last = output_dir / "last.pt"
    head = output_dir / "classification_head" / "head.pt"
    summary = {}
    summary_path = REPORTS_DIR / "training_summary.json"
    if summary_path.is_file():
        try:
            summary = json.loads(summary_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            summary = {}
    return {
        "pretrained_dir": _public(base_dir),
        "pretrained_present": (base_dir / "config.json").is_file(),
        "best": _file_meta(best, summary.get("best_validation_macro_f1"), summary.get("best_epoch")),
        "last": _file_meta(last, summary.get("best_validation_macro_f1"), summary.get("history", [{}])[-1].get("epoch") if summary.get("history") else None),
        "frozen_head": _file_meta(head, None, None),
        "training_summary": {
            "best_validation_macro_f1": summary.get("best_validation_macro_f1"),
            "best_epoch": summary.get("best_epoch"),
            "duration_seconds": summary.get("duration_seconds"),
            "device": summary.get("device"),
            "mode": summary.get("mode"),
            "job_id": summary.get("job_id"),
        }
        if summary
        else None,
    }


def _file_meta(path: Path, score: Any, epoch: Any) -> dict[str, Any]:
    if not path.is_file():
        return {"present": False, "path": _public(path)}
    stat = path.stat()
    meta = None
    sha256 = None
    # Prefer cached identity (mtime/size keyed). Avoid blocking the dashboard
    # poll path on a cold multi-hundred-MB hash; freshness endpoints compute it.
    try:
        from src.training.evaluate import _IDENTITY_CACHE, checkpoint_identity

        cache_key = str(path.resolve())
        cached = _IDENTITY_CACHE.get(cache_key)
        if cached and cached[0] == stat.st_mtime and cached[1] == int(stat.st_size):
            identity = cached[2]
            sha256 = identity.get("sha256")
            meta = identity.get("checkpoint_metadata")
        else:
            try:
                from src.training.checkpoint_load import CheckpointRejected, is_trusted_checkpoint, load_checkpoint_payload

                if not is_trusted_checkpoint(path):
                    meta = {"load_error": "untrusted_path"}
                else:
                    payload = load_checkpoint_payload(path)
                    meta = {
                        "epoch": payload.get("epoch"),
                        "validation_macro_f1": payload.get("validation_macro_f1"),
                        "device": payload.get("device"),
                        "model_config": payload.get("model_config"),
                        "pooling": payload.get("pooling"),
                        "job_id": payload.get("job_id"),
                        "format": payload.get("_format"),
                    }
            except CheckpointRejected:
                meta = {"load_error": "checkpoint_rejected"}
            except Exception:
                meta = None
    except Exception:
        meta = None
    return {
        "present": True,
        "path": _public(path),
        "size_bytes": int(stat.st_size),
        "modified_at": datetime.fromtimestamp(stat.st_mtime, tz=timezone.utc).isoformat(),
        "sha256": sha256,
        "reported_score": score,
        "reported_epoch": epoch,
        "checkpoint_metadata": meta,
    }


DEFAULT_QWEN_SFT_CONFIG = "research/configs/experiments/qwen35_9b_combined_sft_h200.yaml"
ALLOWED_PIPELINES = {"codebert", "qwen_sft"}


def _qwen_sft_command(
    *,
    config: str,
    job_id: str,
    max_steps: int | None,
    device: str,
    epochs: int | None = None,
) -> tuple[list[str], int]:
    """Build Qwen LoRA SFT command. Returns (command, nproc).

    Windows note: this host cannot run torch DDP reliably —
    torchrun requests libuv TCPStore (unsupported), NCCL is unavailable, and
    Gloo fails with ``makeDeviceForHostname(): unsupported gloo device``.
    A single H200 NVL (~141GB) is enough for Qwen3.5-9B LoRA, so we train on
    one GPU here. Multi-GPU remains available on Linux via torchrun.
    """
    import torch

    nproc = 1
    prefer_multi = device.lower() in {"auto", "cuda", "gpu"}
    if prefer_multi and torch.cuda.is_available() and sys.platform != "win32":
        nproc = min(2, int(torch.cuda.device_count()))
    script = str((ROOT / "research" / "scripts" / "train_qwen35_sft.py").resolve())
    launcher = str((ROOT / "research" / "scripts" / "ddp_launch.py").resolve())
    py = sys.executable
    train_args = ["--config", config]
    if max_steps is not None:
        train_args.extend(["--max-steps", str(int(max_steps))])
    if epochs is not None:
        train_args.extend(["--epochs", str(int(epochs))])
    train_args.extend(["--job-id", job_id])

    if nproc > 1:
        scripts_dir = Path(py).resolve().parent / "Scripts"
        torchrun = scripts_dir / "torchrun"
        if torchrun.is_file():
            command = [str(torchrun), f"--nproc_per_node={nproc}", script, *train_args]
        else:
            command = [py, launcher, f"--nproc-per-node={nproc}", script, *train_args]
    else:
        command = [py, script, *train_args]
    return command, nproc


def start_train(
    *,
    confirm: bool,
    freeze_encoder: bool = False,
    max_steps: int | None = None,
    epochs: int | None = None,
    device: str = "auto",
    pipeline: str = "codebert",
    config: str | None = None,
    readiness_blockers: list[str] | None = None,
    owner_role: str | None = None,
    owner_fingerprint: str | None = None,
) -> dict[str, Any]:
    if not confirm:
        return {"ok": False, "error": "confirm_required", "message": "Set confirm=true to start training."}
    pipeline_name = (pipeline or "codebert").strip().lower()
    if pipeline_name not in ALLOWED_PIPELINES:
        return {
            "ok": False,
            "error": "invalid_pipeline",
            "message": f"pipeline must be one of: {', '.join(sorted(ALLOWED_PIPELINES))}",
        }
    if epochs is not None and (type(epochs) is not int or epochs < 1):
        return {"ok": False, "error": "invalid_epochs", "message": "Epochs must be a positive whole number."}
    blockers = list(readiness_blockers or [])
    # CodeBERT full fine-tune respects dataset readiness blockers; Qwen SFT uses research gates.
    if pipeline_name == "codebert" and max_steps is None and blockers:
        return {
            "ok": False,
            "error": "readiness_blocked",
            "message": "Full fine-tuning is blocked until readiness checks pass.",
            "blockers": blockers,
        }
    if device.lower() not in {"auto", "cpu"}:
        try:
            select_training_device(device)
        except ValueError as exc:
            return {"ok": False, "error": "invalid_device", "message": str(exc)}
        except RuntimeError as exc:
            message = str(exc)
            if device.lower() == "cuda":
                message += " For Docker, use the GPU console profile."
            return {"ok": False, "error": "device_unavailable", "message": message}
    sft_config = (config or DEFAULT_QWEN_SFT_CONFIG).replace("\\", "/")
    if pipeline_name == "qwen_sft":
        cfg_path = ROOT / sft_config
        if not cfg_path.is_file():
            return {"ok": False, "error": "missing_config", "message": f"SFT config not found: {sft_config}"}
        if ".." in Path(sft_config).parts:
            return {"ok": False, "error": "invalid_config", "message": "Config path must stay under the repo."}
        if not str(cfg_path.resolve()).startswith(str(ROOT.resolve())):
            return {"ok": False, "error": "invalid_config", "message": "Config path must stay under the repo."}
    with _lock:
        global _train_process
        recover_train_state()
        if _train_process is not None and _train_process.poll() is None:
            return {"ok": False, "error": "busy", "message": "A training job is already running."}
        current = _read_state(TRAIN_STATE)
        current_identity = current.get("process_identity") or {
            "pid": current.get("pid"),
            "job_id": current.get("job_id"),
            "command": current.get("command") or [],
            "create_time": current.get("create_time"),
            "exe": current.get("exe"),
            "cmdline": current.get("cmdline"),
        }
        if current.get("status") == "running" and _process_matches(current_identity if isinstance(current_identity, dict) else None):
            return {"ok": False, "error": "busy", "message": "A training job is already running."}
        _ensure()
        TRAIN_LOG.write_text("", encoding="utf-8")
        job_id = train_progress.new_job_id()
        train_progress.clear_run_artifacts()
        nproc = 1
        if pipeline_name == "qwen_sft":
            mode = "smoke" if max_steps is not None else "qwen_sft_lora"
            command, nproc = _qwen_sft_command(
                config=sft_config,
                job_id=job_id,
                max_steps=max_steps,
                device=device,
                epochs=epochs,
            )
        else:
            mode = "smoke" if max_steps is not None else ("frozen_encoder" if freeze_encoder else "full_finetune")
            command = [
                sys.executable,
                "-m",
                "src.training.train",
                "--device",
                device or "auto",
                "--job-id",
                job_id,
                "--progress-every-steps",
                "1",
            ]
            if freeze_encoder:
                command.append("--freeze-encoder")
            if max_steps is not None:
                command.extend(["--max-steps", str(int(max_steps))])
            if epochs is not None:
                command.extend(["--epochs", str(epochs)])
        train_progress.write_progress(
            train_progress.empty_progress(
                job_id,
                status="preparing",
                phase="preparing",
                mode=mode,
                device=device,
                freeze_encoder=freeze_encoder if pipeline_name == "codebert" else False,
                total_epochs=epochs,
                pipeline=pipeline_name,
                nproc=nproc,
                config=sft_config if pipeline_name == "qwen_sft" else None,
                message="Spawning training process",
            )
        )
        train_progress.append_event(
            job_id,
            "job_created",
            mode=mode,
            device=device,
            pipeline=pipeline_name,
            nproc=nproc,
            owner_role=owner_role,
            owner_fingerprint=owner_fingerprint,
        )
        log_handle = TRAIN_LOG.open("a", encoding="utf-8")
        try:
            import os

            child_env = os.environ.copy()
            child_env["WEBSEC_TRAIN_JOB_ID"] = job_id
            child_env["WEBSEC_TRAIN_PIPELINE"] = pipeline_name
            # Windows PyTorch wheels are built without libuv; force non-libuv TCPStore.
            child_env["USE_LIBUV"] = "0"
            child_env["MASTER_ADDR"] = child_env.get("MASTER_ADDR") or "127.0.0.1"
            if pipeline_name == "qwen_sft":
                child_env["WEBSEC_TRAIN_CONFIG"] = sft_config
                # Ensure `import src` works when launching a script file under research/.
                existing = child_env.get("PYTHONPATH", "")
                root_s = str(ROOT)
                child_env["PYTHONPATH"] = root_s if not existing else f"{root_s}{os.pathsep}{existing}"
                # SFTTrainer rejects nn.DataParallel when multiple GPUs are visible
                # to a single process. Pin one device for single-process LoRA runs.
                if nproc <= 1 and "CUDA_VISIBLE_DEVICES" not in child_env:
                    child_env["CUDA_VISIBLE_DEVICES"] = "0"
            _train_process = subprocess.Popen(
                command,
                cwd=str(ROOT),
                stdout=log_handle,
                stderr=subprocess.STDOUT,
                text=True,
                env=child_env,
            )
        except OSError as exc:
            log_handle.close()
            return {"ok": False, "error": "spawn_failed", "message": str(exc)}
        identity = _capture_process_identity(_train_process.pid, job_id=job_id, command=command)
        state = {
            "status": "running",
            "job_id": job_id,
            "started_at": _now(),
            "ended_at": None,
            "pid": _train_process.pid,
            "command": command,
            "process_identity": identity,
            "create_time": identity.get("create_time"),
            "exe": identity.get("exe"),
            "cmdline": identity.get("cmdline"),
            "freeze_encoder": freeze_encoder if pipeline_name == "codebert" else False,
            "max_steps": max_steps,
            "epochs": epochs,
            "device": device,
            "mode": mode,
            "pipeline": pipeline_name,
            "nproc": nproc,
            "config": sft_config if pipeline_name == "qwen_sft" else None,
        }
        _write_state(TRAIN_STATE, state)
        _append_log(
            TRAIN_LOG,
            f"[web] started job_id={job_id} pid={_train_process.pid} pipeline={pipeline_name} mode={mode} nproc={nproc}",
        )
        proc = _train_process

        def _watch(handle: Any, watched: subprocess.Popen[str], watched_job: str) -> None:
            watched.wait()
            handle.close()
            with _lock:
                global _train_process
                if _train_process is watched:
                    _train_process = None
                code = watched.returncode
                snap = train_progress.read_progress()
                if snap.get("status") == "cancelled":
                    status = "cancelled"
                elif code == 0:
                    status = "completed"
                else:
                    status = "failed"
                    if snap.get("status") not in {"failed", "completed", "cancelled"}:
                        train_progress.write_progress(
                            {
                                **snap,
                                "status": "failed",
                                "phase": "failed",
                                "message": f"Training process exited with code {code}",
                            }
                        )
                        train_progress.append_event(watched_job, "training_failed", returncode=code)
                payload = {
                    **_read_state(TRAIN_STATE),
                    "status": status,
                    "ended_at": _now(),
                    "returncode": code,
                }
                payload.pop("process_identity", None)
                _write_state(TRAIN_STATE, payload)
                _append_log(TRAIN_LOG, f"[web] finished job_id={watched_job} returncode={code} status={status}")

        threading.Thread(target=_watch, args=(log_handle, proc, job_id), daemon=True).start()
        return {"ok": True, "job": state}


def stop_train() -> dict[str, Any]:
    with _lock:
        global _train_process
        state = train_status()
        identity = state.get("process_identity") or {
            "pid": state.get("pid"),
            "job_id": state.get("job_id"),
            "command": state.get("command") or [],
            "create_time": state.get("create_time"),
            "exe": state.get("exe"),
            "cmdline": state.get("cmdline"),
        }
        proc = _train_process
        live_handle = proc is not None and proc.poll() is None
        matched = _process_matches(identity if isinstance(identity, dict) else None)
        if not live_handle and not matched:
            if state.get("status") != "running":
                return {"ok": False, "error": "not_running", "message": "No running training job."}
            return {
                "ok": False,
                "error": "identity_mismatch",
                "message": "Refusing to stop: stored PID does not match this training job identity.",
            }
        snap = train_progress.read_progress()
        train_progress.write_progress({**snap, "status": "stopping", "phase": "stopping", "message": "Stop requested"})
        train_progress.append_event(snap.get("job_id") or "unknown", "stop_requested")
        state = {**_read_state(TRAIN_STATE), "status": "stopping"}
        _write_state(TRAIN_STATE, state)
        returncode = None
        if live_handle and proc is not None:
            proc.terminate()
            try:
                proc.wait(timeout=8)
            except subprocess.TimeoutExpired:
                proc.kill()
            returncode = proc.returncode
        else:
            returncode = _terminate_matched_process(identity if isinstance(identity, dict) else None)
        _train_process = None
        train_progress.write_progress({**train_progress.read_progress(), "status": "cancelled", "phase": "cancelled", "message": "Cancelled by user"})
        train_progress.append_event(snap.get("job_id") or "unknown", "training_cancelled")
        state = {
            **_read_state(TRAIN_STATE),
            "status": "cancelled",
            "ended_at": _now(),
            "returncode": returncode,
        }
        state.pop("process_identity", None)
        _write_state(TRAIN_STATE, state)
        _append_log(TRAIN_LOG, "[web] cancelled by user")
        return {"ok": True, "job": state}


def eval_status() -> dict[str, Any]:
    with _lock:
        return dict(_read_state(EVAL_STATE))


def eval_logs(offset: int = 0, limit: int = 200) -> dict[str, Any]:
    _ensure()
    if not EVAL_LOG.is_file():
        return {"offset": 0, "next_offset": 0, "lines": [], "total_lines": 0}
    lines = EVAL_LOG.read_text(encoding="utf-8", errors="replace").splitlines()
    chunk = lines[offset : offset + limit]
    return {"offset": offset, "next_offset": offset + len(chunk), "lines": chunk, "total_lines": len(lines)}


def start_eval(*, device: str = "auto") -> dict[str, Any]:
    with _lock:
        state = eval_status()
        if state.get("status") == "running":
            return {"ok": False, "error": "busy", "message": "Evaluation is already running."}
        global _eval_thread
        if _eval_thread is not None and _eval_thread.is_alive():
            return {"ok": False, "error": "busy", "message": "Evaluation is already running."}
        _ensure()
        EVAL_LOG.write_text("", encoding="utf-8")
        _eval_cancel.clear()
        payload = {"status": "running", "started_at": _now(), "ended_at": None, "device": device}
        _write_state(EVAL_STATE, payload)
        _append_log(EVAL_LOG, f"[web] evaluation started device={device}")

        def _run() -> None:
            try:
                from src.training.evaluate import evaluate

                if _eval_cancel.is_set():
                    raise RuntimeError("cancelled")
                result = evaluate(device_preference=device)
                # Archive evaluation snapshot for history (preserve prior reports).
                history_dir = WEB_REPORTS / "evaluations"
                history_dir.mkdir(parents=True, exist_ok=True)
                evaluation_id = result.get("evaluation_id") or f"eval-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}"
                archive = history_dir / f"{evaluation_id}.json"
                train_progress._atomic_write_json(archive, result)
                index = history_dir / "index.jsonl"
                with index.open("a", encoding="utf-8") as handle:
                    handle.write(
                        json.dumps(
                            {
                                "id": evaluation_id,
                                "path": _public(archive),
                                "created_at": result.get("evaluated_at") or _now(),
                                "device": device,
                                "checkpoint_sha256": result.get("checkpoint_sha256"),
                                "training_job_id": (result.get("model_identity") or {}).get("training_job_id"),
                                "dataset_manifest_sha256": result.get("dataset_manifest_sha256"),
                                "protocols": sorted((result.get("protocols") or {}).keys()),
                                "artifacts": result.get("artifacts"),
                            }
                        )
                        + "\n"
                    )
                summary = {
                    "evaluation_id": evaluation_id,
                    "checkpoint_sha256": result.get("checkpoint_sha256"),
                    "training_job_id": (result.get("model_identity") or {}).get("training_job_id"),
                    "protocols": sorted((result.get("protocols") or {}).keys()),
                    "note": result.get("note"),
                    "archive": _public(archive),
                    "artifacts": result.get("artifacts"),
                }
                with _lock:
                    _write_state(
                        EVAL_STATE,
                        {
                            "status": "succeeded",
                            "started_at": payload["started_at"],
                            "ended_at": _now(),
                            "device": device,
                            "summary": summary,
                        },
                    )
                _append_log(
                    EVAL_LOG,
                    f"[web] evaluation succeeded id={evaluation_id} checkpoint_sha256={result.get('checkpoint_sha256')}",
                )
            except Exception as exc:  # noqa: BLE001
                with _lock:
                    _write_state(
                        EVAL_STATE,
                        {
                            "status": "failed" if not _eval_cancel.is_set() else "cancelled",
                            "started_at": payload["started_at"],
                            "ended_at": _now(),
                            "device": device,
                            "error": str(exc),
                        },
                    )
                _append_log(EVAL_LOG, f"[web] evaluation error: {exc}")

        _eval_thread = threading.Thread(target=_run, daemon=True)
        _eval_thread.start()
        return {"ok": True, "job": payload}


def stop_eval() -> dict[str, Any]:
    _eval_cancel.set()
    with _lock:
        state = {
            **_read_state(EVAL_STATE),
            "status": "cancelled",
            "ended_at": _now(),
        }
        _write_state(EVAL_STATE, state)
        _append_log(EVAL_LOG, "[web] evaluation cancel requested")
        return {"ok": True, "job": state}


def evaluation_history(limit: int = 20) -> dict[str, Any]:
    index = WEB_REPORTS / "evaluations" / "index.jsonl"
    rows: list[dict[str, Any]] = []
    if index.is_file():
        for line in index.read_text(encoding="utf-8", errors="replace").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                rows.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return {"evaluations": list(reversed(rows[-limit:]))}
