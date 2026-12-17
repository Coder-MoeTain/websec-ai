"""Lightweight host resource sampling for the training dashboard.

Sampling is intended for infrequent UI polls. Missing metrics are reported as
null with an unavailable reason — never fabricated zeros for unsupported GPUs.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from typing import Any


def sample_resources(device_name: str | None = None) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "device": device_name,
        "cpu_percent": None,
        "ram": None,
        "gpu": {"available": False, "utilization_percent": None, "memory": None, "reason": None},
        "gpus": [],
        "gpu_summary": None,
        "mps": {"available": False, "memory": None, "reason": None},
        "sampled_at": None,
    }
    payload["cpu_percent"] = _cpu_percent()
    payload["ram"] = _ram()
    name = (device_name or "").lower()
    want_cuda = name.startswith("cuda") or name in {"", "auto", "gpu"} or name.startswith("h200")
    if want_cuda or name in {"cpu", "mps"}:
        inventory = _cuda_inventory()
        payload["gpus"] = inventory.get("gpus") or []
        payload["gpu_summary"] = inventory.get("summary")
        payload["sampled_at"] = inventory.get("sampled_at")
        if want_cuda:
            primary = inventory.get("primary") or {
                "available": False,
                "utilization_percent": None,
                "memory": None,
                "reason": inventory.get("reason") or "CUDA is not available.",
            }
            payload["gpu"] = primary
            payload["mps"]["reason"] = "Training device prefers CUDA, not MPS."
        elif name == "mps":
            payload["mps"] = _mps_stats()
            payload["gpu"]["reason"] = "Training device is MPS, not CUDA."
        else:
            payload["gpu"]["reason"] = "Training device is CPU; primary GPU metrics still listed under gpus."
            payload["mps"]["reason"] = "Training device is CPU; MPS metrics are not applicable."
    else:
        payload["gpu"]["reason"] = "Training device is CPU; GPU metrics are not applicable."
        payload["mps"]["reason"] = "Training device is CPU; MPS metrics are not applicable."
    return payload


def _cpu_percent() -> float | None:
    try:
        import psutil  # type: ignore

        return float(psutil.cpu_percent(interval=0.0))
    except Exception:
        return None


def _ram() -> dict[str, Any] | None:
    try:
        import psutil  # type: ignore

        mem = psutil.virtual_memory()
        return {
            "total_bytes": int(mem.total),
            "used_bytes": int(mem.used),
            "percent": float(mem.percent),
        }
    except Exception:
        # Fallback without psutil.
        try:
            page = os.sysconf("SC_PAGE_SIZE")
            total = page * os.sysconf("SC_PHYS_PAGES")
            available = page * os.sysconf("SC_AVPHYS_PAGES")
            used = total - available
            return {
                "total_bytes": int(total),
                "used_bytes": int(used),
                "percent": float(100.0 * used / total) if total else None,
            }
        except Exception:
            return None


def _nvidia_smi_stats() -> list[dict[str, Any]] | None:
    """Host-level GPU util/memory/temp/power via nvidia-smi (preferred for dashboards)."""
    binary = shutil.which("nvidia-smi")
    if not binary:
        return None
    query = (
        "index,name,utilization.gpu,utilization.memory,memory.used,memory.total,"
        "temperature.gpu,power.draw,power.limit"
    )
    try:
        completed = subprocess.run(
            [
                binary,
                f"--query-gpu={query}",
                "--format=csv,noheader,nounits",
            ],
            capture_output=True,
            text=True,
            timeout=3,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if completed.returncode != 0 or not completed.stdout.strip():
        return None

    rows: list[dict[str, Any]] = []
    for line in completed.stdout.splitlines():
        parts = [p.strip() for p in line.split(",")]
        if len(parts) < 8:
            continue
        try:
            index = int(parts[0])
        except ValueError:
            continue
        name = parts[1] or f"GPU {index}"
        util = _parse_float(parts[2])
        mem_util = _parse_float(parts[3])
        mem_used_mib = _parse_float(parts[4])
        mem_total_mib = _parse_float(parts[5])
        temp = _parse_float(parts[6])
        power = _parse_float(parts[7])
        power_limit = _parse_float(parts[8]) if len(parts) > 8 else None
        mem_used = int(mem_used_mib * 1024 * 1024) if mem_used_mib is not None else None
        mem_total = int(mem_total_mib * 1024 * 1024) if mem_total_mib is not None else None
        mem_free = (mem_total - mem_used) if mem_total is not None and mem_used is not None else None
        if mem_util is None and mem_used is not None and mem_total:
            mem_util = round(100.0 * mem_used / mem_total, 2)
        rows.append(
            {
                "available": True,
                "index": index,
                "name": name,
                "utilization_percent": util,
                "memory_utilization_percent": mem_util,
                "temperature_c": temp,
                "power_watts": power,
                "power_limit_watts": power_limit,
                "source": "nvidia-smi",
                "memory": {
                    "total_bytes": mem_total,
                    "used_bytes": mem_used,
                    "free_bytes": mem_free,
                    "allocated_bytes": None,
                    "reserved_bytes": None,
                },
                "reason": None if util is not None else "GPU utilization unavailable from nvidia-smi.",
            }
        )
    return rows or None


def _parse_float(value: str | None) -> float | None:
    if value is None:
        return None
    text = str(value).strip()
    if not text or text.upper() in {"N/A", "[N/A]", "NA"}:
        return None
    try:
        return float(text)
    except ValueError:
        return None


def _cuda_device_stats(index: int) -> dict[str, Any]:
    import torch

    props = torch.cuda.get_device_properties(index)
    free, total = torch.cuda.mem_get_info(index)
    used = total - free
    util = None
    try:
        util = float(torch.cuda.utilization(index))
    except Exception:
        util = None
    mem_util = round(100.0 * used / total, 2) if total else None
    return {
        "available": True,
        "index": int(index),
        "name": props.name,
        "utilization_percent": util,
        "memory_utilization_percent": mem_util,
        "temperature_c": None,
        "power_watts": None,
        "power_limit_watts": None,
        "source": "torch",
        "memory": {
            "total_bytes": int(total),
            "used_bytes": int(used),
            "free_bytes": int(free),
            "allocated_bytes": int(torch.cuda.memory_allocated(index)),
            "reserved_bytes": int(torch.cuda.memory_reserved(index)),
        },
        "reason": None if util is not None else "Utilization percentage unavailable on this build.",
    }


def _merge_gpu_row(base: dict[str, Any], overlay: dict[str, Any] | None) -> dict[str, Any]:
    if not overlay:
        return base
    merged = dict(base)
    for key in (
        "utilization_percent",
        "memory_utilization_percent",
        "temperature_c",
        "power_watts",
        "power_limit_watts",
        "source",
        "reason",
        "name",
    ):
        if overlay.get(key) is not None:
            merged[key] = overlay[key]
    base_mem = dict(base.get("memory") or {})
    over_mem = overlay.get("memory") or {}
    for key, value in over_mem.items():
        if value is not None:
            base_mem[key] = value
    # Keep torch process-local allocated/reserved when nvidia-smi provided host memory.
    if base.get("memory"):
        for key in ("allocated_bytes", "reserved_bytes"):
            if base["memory"].get(key) is not None and base_mem.get(key) is None:
                base_mem[key] = base["memory"][key]
    merged["memory"] = base_mem
    if merged.get("memory_utilization_percent") is None:
        total = base_mem.get("total_bytes") or 0
        used = base_mem.get("used_bytes")
        if total and used is not None:
            merged["memory_utilization_percent"] = round(100.0 * used / total, 2)
    return merged


def _cuda_inventory() -> dict[str, Any]:
    from datetime import datetime, timezone

    sampled_at = datetime.now(timezone.utc).isoformat()
    smi_rows = _nvidia_smi_stats()
    try:
        import torch

        torch_ok = bool(torch.cuda.is_available())
    except Exception as exc:
        if smi_rows:
            summary = _gpu_summary(smi_rows)
            return {
                "available": True,
                "count": len(smi_rows),
                "gpus": smi_rows,
                "primary": smi_rows[0],
                "summary": summary,
                "sampled_at": sampled_at,
                "reason": f"torch unavailable ({exc}); using nvidia-smi",
            }
        return {
            "available": False,
            "count": 0,
            "gpus": [],
            "primary": {
                "available": False,
                "utilization_percent": None,
                "memory": None,
                "reason": str(exc),
            },
            "summary": None,
            "sampled_at": sampled_at,
            "reason": str(exc),
        }

    if not torch_ok and not smi_rows:
        return {
            "available": False,
            "count": 0,
            "gpus": [],
            "primary": {
                "available": False,
                "utilization_percent": None,
                "memory": None,
                "reason": "CUDA is not available.",
            },
            "summary": None,
            "sampled_at": sampled_at,
            "reason": "CUDA is not available.",
        }

    smi_by_index = {int(row["index"]): row for row in (smi_rows or []) if "index" in row}
    gpus: list[dict[str, Any]] = []
    if torch_ok:
        count = int(torch.cuda.device_count())
        for i in range(count):
            gpus.append(_merge_gpu_row(_cuda_device_stats(i), smi_by_index.get(i)))
    else:
        gpus = list(smi_rows or [])

    if not gpus and smi_rows:
        gpus = list(smi_rows)

    primary_index = 0
    if torch_ok and gpus:
        try:
            primary_index = int(torch.cuda.current_device())
        except Exception:
            primary_index = 0
    primary = gpus[primary_index] if gpus else {
        "available": False,
        "utilization_percent": None,
        "memory": None,
        "reason": "No CUDA devices.",
    }
    return {
        "available": bool(gpus),
        "count": len(gpus),
        "gpus": gpus,
        "primary": primary,
        "summary": _gpu_summary(gpus),
        "sampled_at": sampled_at,
        "reason": None,
    }


def _gpu_summary(gpus: list[dict[str, Any]]) -> dict[str, Any] | None:
    if not gpus:
        return None
    utils = [g.get("utilization_percent") for g in gpus if g.get("utilization_percent") is not None]
    mem_utils = [
        g.get("memory_utilization_percent") for g in gpus if g.get("memory_utilization_percent") is not None
    ]
    temps = [g.get("temperature_c") for g in gpus if g.get("temperature_c") is not None]
    powers = [g.get("power_watts") for g in gpus if g.get("power_watts") is not None]
    used = sum(int((g.get("memory") or {}).get("used_bytes") or 0) for g in gpus)
    total = sum(int((g.get("memory") or {}).get("total_bytes") or 0) for g in gpus)
    return {
        "count": len(gpus),
        "avg_utilization_percent": round(sum(utils) / len(utils), 2) if utils else None,
        "max_utilization_percent": max(utils) if utils else None,
        "avg_memory_utilization_percent": round(sum(mem_utils) / len(mem_utils), 2) if mem_utils else None,
        "max_temperature_c": max(temps) if temps else None,
        "total_power_watts": round(sum(powers), 2) if powers else None,
        "memory_used_bytes": used or None,
        "memory_total_bytes": total or None,
    }


def _cuda_stats() -> dict[str, Any]:
    inventory = _cuda_inventory()
    return inventory.get("primary") or {
        "available": False,
        "utilization_percent": None,
        "memory": None,
        "reason": inventory.get("reason") or "CUDA is not available.",
    }


def _mps_stats() -> dict[str, Any]:
    try:
        import torch

        if not getattr(torch.backends, "mps", None) or not torch.backends.mps.is_available():
            return {"available": False, "memory": None, "reason": "MPS is not available."}
        # PyTorch does not expose a stable MPS utilization counter.
        return {
            "available": True,
            "memory": None,
            "reason": "MPS is available; memory utilization is not reliably exposed by PyTorch.",
        }
    except Exception as exc:
        return {"available": False, "memory": None, "reason": str(exc)}
