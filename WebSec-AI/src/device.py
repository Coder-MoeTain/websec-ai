"""Select CUDA, Apple MPS, or CPU without requiring a GPU."""

from __future__ import annotations

from typing import Any


def detect_device(preference: str | None = None) -> dict[str, Any]:
    """Return the compute device that will actually be used.

    Preference may be ``cuda``, ``mps``, ``cpu``, or ``auto``.
    An unavailable preference falls back to CPU and the reason is recorded.
    """
    import torch

    requested = (preference or "auto").lower()
    cuda_ok = bool(torch.cuda.is_available())
    mps_backend = getattr(torch.backends, "mps", None)
    mps_ok = bool(mps_backend is not None and mps_backend.is_available())
    build = _torch_build_info(torch)

    if requested == "cuda":
        if cuda_ok:
            return _result("cuda", requested, "CUDA is available.", build)
        reason = (
            "CUDA was requested but this PyTorch build cannot use it. "
            f"{build.get('hint') or 'Install a CUDA-enabled torch wheel.'}"
        )
        return _result("cpu", requested, reason, build)
    if requested == "mps":
        if mps_ok:
            return _result("mps", requested, "MPS is available.", build)
        return _result("cpu", requested, "MPS was requested but it is not available on this machine.", build)
    if requested == "cpu":
        return _result("cpu", requested, "CPU was requested.", build)
    if requested != "auto":
        raise ValueError(f"Unknown device preference: {preference}")

    if cuda_ok:
        return _result("cuda", requested, "CUDA was detected.", build)
    if mps_ok:
        return _result("mps", requested, "Apple MPS was detected.", build)
    hint = build.get("hint")
    reason = "Neither CUDA nor MPS is available."
    if hint:
        reason = f"{reason} {hint}"
    return _result("cpu", requested, reason, build)


def select_training_device(preference: str | None = None) -> dict[str, Any]:
    """Only automatic selection may fall back during training."""
    info = detect_device(preference)
    if info["requested"] != "auto" and info["requested"] != info["device"]:
        reason = info.get("hint") or info["reason"]
        raise RuntimeError(f"Training requires {info['requested'].upper()}, but it is unavailable. {reason}")
    return info


def configure_training_device(device_name: str) -> dict[str, Any]:
    """Apply runtime settings that matter once a training device is chosen."""
    import torch

    extras: dict[str, Any] = {"device": device_name}
    if device_name.startswith("cuda"):
        torch.backends.cudnn.benchmark = True
        extras["cudnn_benchmark"] = True
        extras["gpu_name"] = torch.cuda.get_device_name(0)
        extras["gpu_capability"] = list(torch.cuda.get_device_capability(0))
        extras["cuda_device_count"] = int(torch.cuda.device_count())
    return extras


def _result(name: str, requested: str, reason: str, build: dict[str, Any] | None = None) -> dict[str, Any]:
    import torch

    payload = {
        "device": name,
        "requested": requested,
        "reason": reason,
        "cuda_available": bool(torch.cuda.is_available()),
        "mps_available": _flag("mps"),
        "torch_version": getattr(torch, "__version__", None),
        "torch_cuda_version": getattr(getattr(torch, "version", None), "cuda", None),
    }
    if build:
        payload.update(build)
    if name.startswith("cuda") and torch.cuda.is_available():
        payload["gpu_name"] = torch.cuda.get_device_name(0)
        payload["gpu_capability"] = list(torch.cuda.get_device_capability(0))
        payload["cuda_device_count"] = int(torch.cuda.device_count())
    return payload


def _torch_build_info(torch_mod: Any) -> dict[str, Any]:
    version = str(getattr(torch_mod, "__version__", ""))
    cuda_built = getattr(getattr(torch_mod, "version", None), "cuda", None)
    cpu_only = "+cpu" in version.lower() or not cuda_built
    hint = None
    if cpu_only:
        hint = (
            "Installed PyTorch is CPU-only. For NVIDIA GPUs (including RTX 50-series), install "
            "a CUDA 12.8+ wheel, e.g. "
            "`pip install torch --index-url https://download.pytorch.org/whl/cu128`."
        )
    elif not torch_mod.cuda.is_available():
        hint = (
            "This PyTorch build includes CUDA but no usable GPU was detected. "
            "Check the NVIDIA driver and that nvidia-smi works."
        )
    return {
        "torch_cpu_only_build": cpu_only,
        "hint": hint,
    }


def _flag(kind: str) -> bool:
    import torch

    if kind == "cuda":
        return bool(torch.cuda.is_available())
    backend = getattr(torch.backends, "mps", None)
    return bool(backend is not None and backend.is_available())
