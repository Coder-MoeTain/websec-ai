"""Reproduce the legacy recipe and train versioned, isolated research arms."""

import argparse
import json
from pathlib import Path
import shutil

from src.evaluation.codebert_v2_data import bound_rows, digest
from src.io_utils import sha256_file
from src.paths import REPORTS_DIR, ROOT
from src.training import train

ARMS = {
    "reproduce-256": (256, "inverse_frequency", True, 7),
    "source-256": (256, "inverse_frequency", False, 3),
    "source-512": (512, "inverse_frequency", False, 3),
    "unweighted-256": (256, "unweighted", False, 3),
    "focal-256": (256, "focal", False, 3),
    "sampling-256": (256, "weighted_sampling", False, 3),
}
SCREEN_OVERRIDES = {
    "screen-reference": {},
    "screen-lr": {"learning_rate": 1.5e-5},
    "screen-batch": {"batch_size": 4},
    "screen-decay": {"weight_decay": 0.02},
    "screen-warmup": {"warmup_ratio": 0.12},
    "screen-accum": {"gradient_accumulation_steps": 2},
}


def _stage(origin, run, audit, legacy):
    dest = run / "inputs"
    dest.mkdir()
    parent = (origin / "split_manifest.json").read_bytes()
    ids = None if legacy else audit["prototype_ids"]
    grouped = audit.get("protocol") == "codebert-v2.2-grouped-dev-v1"
    pool = {r["sample_id"]: r for split in ("train", "validation") for r in bound_rows(origin, split)} if grouped else None
    files = {}
    for role, name in (("train", "train"), ("selection", "validation")):
        rows = bound_rows(origin, name)
        if ids is None:
            raw = (origin / f"{name}.jsonl").read_bytes()
        else:
            by_id = pool if pool is not None else {row["sample_id"]: row for row in rows}
            rows = [by_id[i] for i in ids[role]]
            raw = b"".join(json.dumps(row, ensure_ascii=False).encode("utf-8") + b"\n" for row in rows)
        (dest / f"{name}.jsonl").write_bytes(raw)
        files[name] = {"sha256": digest(raw), "records": len(rows)}
    manifest = json.loads(parent)
    if not legacy:
        manifest = {"dataset_version": manifest["dataset_version"], "parent_manifest_sha256": digest(parent),
                    "split_protocol_version": manifest["split_protocol_version"], "files": files}
        parent = (json.dumps(manifest, indent=2) + "\n").encode()
    (dest / "split_manifest.json").write_bytes(parent)
    return dest, files


def run(study, arm, experiment_id, seed=None):
    import torch
    import transformers

    if not experiment_id or any(c not in "abcdefghijklmnopqrstuvwxyz0123456789-" for c in experiment_id):
        raise ValueError("Invalid experiment ID.")
    if not torch.cuda.is_available():
        raise RuntimeError("CUDA is required for the controlled run.")
    if not study.is_absolute() or study.is_relative_to(ROOT):
        raise ValueError("Use a separate absolute experiment mount.")
    audit = json.loads((study / "dataset_audit.json").read_bytes())
    origin = Path("/inputs")
    if digest((origin / "split_manifest.json").read_bytes()) != audit["dataset_manifest_sha256"]:
        raise ValueError("The audit does not match the mounted frozen data.")
    out = study / "experiments" / experiment_id
    out.mkdir(parents=True, exist_ok=False)
    screening = arm in SCREEN_OVERRIDES
    max_length, objective, focused, epochs = (256, "inverse_frequency", False, 1) if screening else ARMS[arm]
    legacy = arm == "reproduce-256"
    inputs, files = _stage(origin, out, audit, legacy)
    # The disposable container's train module hashes this path for lineage;
    # it is never a bind mount into the live console.
    splits = ROOT / "data" / "splits"
    splits.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(inputs / "split_manifest.json", splits / "split_manifest.json")
    config = train._with_epoch_limit(train._runtime_config(), epochs)
    config["training"].update(
        output_dir=str(out / "checkpoints"), split_dir=str(inputs), max_sequence_length=max_length,
        class_imbalance=objective, preserve_vulnerable_region=focused,
    )
    config["training"].update(SCREEN_OVERRIDES.get(arm, {}))
    if seed is not None:
        config["seed"] = seed
        config["training"]["seed"] = seed
    uncontrolled = {
        "deterministic_algorithms": torch.are_deterministic_algorithms_enabled(),
        "note": "The original cuDNN benchmark setting and seed are preserved; bitwise determinism is not assumed.",
    }
    recorded = {
        "experiment_id": experiment_id, "arm": arm, "screening": screening, "config": config, "input_files": files,
        "split_manifest_sha256": sha256_file(inputs / "split_manifest.json"), "test_access": False,
        "source_sha256": {p.name: sha256_file(p) for p in (Path(__file__), Path(train.__file__))},
        "runtime": {"torch": torch.__version__, "cuda": torch.version.cuda, "transformers": transformers.__version__,
                    "gpu": torch.cuda.get_device_name(0), **uncontrolled},
    }
    (out / "experiment.json").write_text(json.dumps(recorded, indent=2) + "\n", encoding="utf-8")
    result = train.train(config, device_preference="cuda", job_id=experiment_id, progress_every_steps=20)
    (out / "training_summary.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    shutil.copyfile(REPORTS_DIR / "truncation_summary.json", out / "truncation_summary.json")
    shutil.copyfile(REPORTS_DIR / "web" / "train_history.jsonl", out / "train_history.jsonl")
    results = {"experiment_id": experiment_id, "status": result["status"], "epoch": result["best_epoch"],
               "validation_macro_f1": result["best_validation_macro_f1"],
               "checkpoint_sha256": sha256_file(Path(result["best_checkpoint"]))}
    (out / "result.json").write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(results), flush=True)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--study", type=Path, default=Path("/study"))
    cli.add_argument("--arm", choices=(*ARMS, *SCREEN_OVERRIDES), required=True)
    cli.add_argument("--id", required=True)
    cli.add_argument("--seed", type=int)
    args = cli.parse_args()
    run(args.study, args.arm, args.id, args.seed)
