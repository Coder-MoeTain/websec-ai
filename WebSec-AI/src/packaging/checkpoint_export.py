"""Export fine-tuned checkpoints with provenance manifests.

Large weights are not committed to Git by default. Packaging must never claim a
checkpoint is included unless the bytes are actually copied.
"""

from __future__ import annotations

import argparse
import json
import shutil
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from src.config import load_config
from src.io_utils import sha256_file, write_json
from src.paths import DATA_DIR, REPORTS_DIR, ROOT
from src.training.checkpoint_verify import verify_checkpoint


def _rel(path: Path) -> str:
    try:
        return str(path.resolve().relative_to(ROOT)).replace("\\", "/")
    except ValueError:
        return str(path.resolve())


def build_checkpoint_manifest(
    checkpoint: Path | None = None,
    *,
    include_weights: bool = False,
    destination: Path | None = None,
) -> dict[str, Any]:
    config = load_config()
    training = config.get("training") or {}
    model = config.get("model") or {}
    default_ckpt = ROOT / (training.get("output_dir") or "models/finetuned/_retired_codebert_vuln") / "best.pt"
    checkpoint = Path(checkpoint) if checkpoint else default_ckpt
    if not checkpoint.is_absolute():
        checkpoint = ROOT / checkpoint

    verification = verify_checkpoint(checkpoint, config=config)
    from src.training.lineage import checkpoint_training_config, resolve_detection_threshold

    digest = verification.get("sha256")
    binding = None
    if digest and verification.get("ok"):
        from src.training.evaluate import _runtime_config

        config = checkpoint_training_config(_runtime_config(config), checkpoint, digest)
        training = config["training"]
        binding = resolve_detection_threshold(checkpoint_sha256=digest, config=config, checkpoint=checkpoint)
    split_manifest = DATA_DIR / "splits" / "split_manifest.json"
    dataset_manifest_sha = sha256_file(split_manifest) if split_manifest.is_file() else None
    base_dir = ROOT / (training.get("base_model_dir") or model.get("local_dir") or "models/base/_retired_codebert_base")

    dest = Path(destination) if destination else (REPORTS_DIR / "exports" / "checkpoint_package")
    if not dest.is_absolute():
        dest = ROOT / dest
    dest.mkdir(parents=True, exist_ok=True)

    weights_included = False
    copied_to = None
    if include_weights and verification.get("ok"):
        copied_to = dest / "best.pt"
        shutil.copy2(checkpoint, copied_to)
        weights_included = (
            copied_to.is_file()
            and copied_to.stat().st_size > 0
            and copied_to.stat().st_size == checkpoint.stat().st_size
            and sha256_file(copied_to) == sha256_file(checkpoint)
        )
        if not weights_included:
            copied_to.unlink(missing_ok=True)
            copied_to = None
    elif include_weights and not verification.get("ok"):
        raise FileNotFoundError(
            f"Cannot include checkpoint weights: verification status={verification.get('status')} "
            f"errors={verification.get('errors')}"
        )

    training_config_snapshot = {
        "model": model,
        "training": training,
        "base_model_repository": model.get("repository"),
        "base_model_dir": _rel(base_dir),
        "tokenizer_identifiers": {
            "base_model_dir": _rel(base_dir),
            "expected_files": ["config.json", "vocab.json", "merges.txt", "tokenizer_config.json"],
        },
        "max_sequence_length": training.get("max_sequence_length") or model.get("max_sequence_length"),
    }
    write_json(dest / "training_config_snapshot.json", training_config_snapshot)
    if split_manifest.is_file():
        shutil.copy2(split_manifest, dest / "split_manifest.json")

    package = {
        "created_at": datetime.now(timezone.utc).isoformat(),
        "checkpoint_path": _rel(checkpoint) if checkpoint.exists() else str(checkpoint),
        "checkpoint_present_on_disk": checkpoint.is_file(),
        "weights_included_in_package": weights_included,
        "weights_copy_path": _rel(copied_to) if copied_to and copied_to.is_file() else None,
        "sha256": digest or (verification.get("identity") or {}).get("sha256"),
        "model_version": f"retired-binary-{digest}" if digest and verification.get("ok") else None,
        "training_job_id": verification.get("job_id"),
        "checkpoint_epoch": verification.get("epoch"),
        "size_bytes": (verification.get("identity") or {}).get("size_bytes") or (
            checkpoint.stat().st_size if checkpoint.is_file() else None
        ),
        "verification": {
            "ok": verification.get("ok"),
            "status": verification.get("status"),
            "errors": verification.get("errors"),
        },
        "base_model": {
            "repository": model.get("repository"),
            "local_dir": _rel(base_dir),
            "present": (base_dir / "config.json").is_file(),
        },
        "tokenizer": {
            "identifier": model.get("repository") or _rel(base_dir),
            "local_dir": _rel(base_dir),
            "verified_input_sha256": verification.get("base_input_sha256"),
        },
        "dataset_manifest_sha256": dataset_manifest_sha,
        "training_config_sha256": verification.get("training_config_sha256"),
        "classification_threshold": binding if binding and binding["accepted"] else None,
        "training_config_snapshot": "training_config_snapshot.json",
        "claim": (
            "Checkpoint weights ARE included in this package."
            if weights_included
            else "Checkpoint weights are NOT included. Use --include-weights to export them explicitly."
        ),
        "git_policy": "Do not commit large model weights to Git by default.",
    }
    write_json(dest / "CHECKPOINT_MANIFEST.json", package)
    (dest / "README.md").write_text(
        f"""# Checkpoint package

{package['claim']}

- Checkpoint path: `{package['checkpoint_path']}`
- Present on disk: `{package['checkpoint_present_on_disk']}`
- SHA-256: `{package['sha256']}`
- Base model: `{package['base_model']['repository']}`
- Dataset manifest SHA-256: `{package['dataset_manifest_sha256']}`

Export command:

```
python -m src.packaging.checkpoint_export --include-weights
```

Without `--include-weights`, only provenance manifests are written.
""",
        encoding="utf-8",
    )
    # Also mirror a short status into reports for zip packaging honesty.
    write_json(
        REPORTS_DIR / "exports" / "checkpoint_inclusion_status.json",
        {
            "weights_included": weights_included,
            "checkpoint_present_on_disk": package["checkpoint_present_on_disk"],
            "sha256": package["sha256"],
            "claim": package["claim"],
            "manifest": _rel(dest / "CHECKPOINT_MANIFEST.json"),
        },
    )
    return package


def export_safetensors(checkpoint: Path | None = None, destination: Path | None = None) -> dict[str, Any]:
    """Export model_state tensors to safetensors beside the legacy .pt file."""
    from safetensors.torch import save_file

    config = load_config()
    training = config.get("training") or {}
    default_ckpt = ROOT / (training.get("output_dir") or "models/finetuned/_retired_codebert_vuln") / "best.pt"
    checkpoint = Path(checkpoint) if checkpoint else default_ckpt
    if not checkpoint.is_absolute():
        checkpoint = ROOT / checkpoint
    from src.training.checkpoint_load import get_cached_payload

    verification = verify_checkpoint(checkpoint, config=config)
    if not verification.get("ok"):
        raise FileNotFoundError(f"Cannot export safetensors: {verification.get('errors')}")
    payload = get_cached_payload(str(verification.get("sha256")))
    if payload is None:
        raise FileNotFoundError("Verified checkpoint weights were not available to export.")
    state = payload.get("model_state") or {}
    tensors = {str(k): v.detach().cpu().contiguous() for k, v in state.items()}
    dest = Path(destination) if destination else (checkpoint.parent / "model.safetensors")
    if not dest.is_absolute():
        dest = ROOT / dest
    dest.parent.mkdir(parents=True, exist_ok=True)
    save_file(tensors, str(dest))
    meta = {
        "format": "safetensors",
        "source_checkpoint": _rel(checkpoint),
        "source_sha256": verification.get("sha256"),
        "safetensors_path": _rel(dest),
        "safetensors_sha256": sha256_file(dest),
        "tensor_count": len(tensors),
        "label_mapping": {"0": "secure", "1": "vulnerable"},
        "model_config": payload.get("model_config") or {},
        "dataset_manifest_sha256": verification.get("dataset_manifest_sha256"),
        "training_config_sha256": verification.get("training_config_sha256"),
        "trust_note": "Prefer safetensors for distribution; legacy .pt remains for in-project resume.",
    }
    write_json(dest.with_suffix(".safetensors.meta.json"), meta)
    return meta


def import_checkpoint_package(package_dir: Path) -> dict[str, Any]:
    """Load a package only when the manifest's weight claim matches the bytes on disk."""
    package_dir = Path(package_dir)
    manifest_path = package_dir / "CHECKPOINT_MANIFEST.json"
    if not manifest_path.is_file():
        raise FileNotFoundError("CHECKPOINT_MANIFEST.json is missing.")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    weight_path = package_dir / "best.pt"
    safe_path = package_dir / "model.safetensors"
    present_files = [path for path in (weight_path, safe_path) if path.is_file() and path.stat().st_size > 0]
    claimed = bool(manifest.get("weights_included_in_package"))
    if claimed and not present_files:
        raise FileNotFoundError("Manifest claims weights are included, but no weight bytes are present.")
    if present_files and not claimed:
        return {
            "ok": False,
            "loaded": False,
            "weights_included_in_package": False,
            "error": "weights_present_but_not_claimed",
        }
    if not claimed:
        return {"ok": True, "loaded": False, "weights_included_in_package": False, "sha256": manifest.get("sha256")}
    chosen = safe_path if safe_path.is_file() else weight_path
    actual = sha256_file(chosen)
    expected = manifest.get("safetensors_sha256") if chosen.suffix == ".safetensors" else manifest.get("sha256")
    if expected and actual.lower() != str(expected).lower():
        raise FileNotFoundError("Packaged weight digest does not match the manifest.")
    if chosen.suffix == ".safetensors":
        from safetensors.torch import load_file

        tensors = load_file(str(chosen))
        return {
            "ok": True,
            "loaded": True,
            "format": "safetensors",
            "tensor_count": len(tensors),
            "sha256": actual,
            "weights_included_in_package": True,
        }
    return {
        "ok": True,
        "loaded": True,
        "format": "pytorch_checkpoint",
        "sha256": actual,
        "size_bytes": chosen.stat().st_size,
        "weights_included_in_package": True,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Export checkpoint provenance and optional weights.")
    parser.add_argument("--checkpoint", default=None)
    parser.add_argument("--destination", default=None)
    parser.add_argument("--include-weights", action="store_true")
    parser.add_argument("--safetensors", action="store_true", help="Also export model_state as safetensors.")
    args = parser.parse_args()
    package = build_checkpoint_manifest(
        Path(args.checkpoint) if args.checkpoint else None,
        include_weights=args.include_weights,
        destination=Path(args.destination) if args.destination else None,
    )
    extra = {}
    if args.safetensors:
        extra["safetensors"] = export_safetensors(Path(args.checkpoint) if args.checkpoint else None)
    print(
        json.dumps(
            {
                "weights_included": package["weights_included_in_package"],
                "checkpoint_present": package["checkpoint_present_on_disk"],
                "sha256": package["sha256"],
                "claim": package["claim"],
                **extra,
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
