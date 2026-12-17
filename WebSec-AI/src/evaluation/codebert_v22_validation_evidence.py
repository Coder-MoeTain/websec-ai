"""Verify frozen V2.2 inputs and summarize existing development observations."""

import argparse
from collections import Counter
from itertools import combinations
from pathlib import Path

from src.evaluation.codebert_v2_data import bound_rows
from src.evaluation.codebert_v2_eval import publish
from src.evaluation.codebert_v22_eval import _packed_digest
from src.evaluation.codebert_v22_inference import load_bound, tokenizer_files, validate_registry
from src.evaluation.holdout_gate import _read
from src.io_utils import sha256_file
from src.paths import CONFIG_DIR, DATA_DIR, MODELS_DIR, REPORTS_DIR
from src.training.metrics import binary_metrics

POLICIES = ("sliding_max", "head", "sliding_mean", "functions", "hybrid")
SEEDS = (42, 43, 44)
ARM = "source-512"
COHORTS = {"train": 1915, "selection": 215, "calibration": 280}


def development(study, inputs):
    audit, audit_sha = _read(study / "dataset_audit.json")
    manifest, manifest_sha = _read(inputs / "split_manifest.json")
    if (audit["dataset_version"] != "1.0.0" or audit["dataset_manifest_sha256"] != manifest_sha
            or audit["protocol"] != "codebert-v2.2-grouped-dev-v1"
            or any(audit["known_project_overlap"].values()) or audit["near_duplicate_pairs_across_new_roles"] != 0):
        raise ValueError("Frozen grouped development audit mismatch.")
    rows = [r for source in ("train", "validation") for r in bound_rows(inputs, source)]
    source_rows = {r["sample_id"]: r for r in rows}
    roles = audit["prototype_ids"]
    assigned = [i for ids in roles.values() for i in ids]
    if (set(roles) != set(COHORTS) or len(source_rows) != len(rows)
            or len(assigned) != len(set(assigned))
            or set(source_rows) - set(assigned) != {i for ids in audit["exclusions"].values() for i in ids}):
        raise ValueError("Development role IDs are missing or overlap.")
    cohorts = {role: [source_rows[i] for i in roles[role]] for role in COHORTS}
    if any(len(cohorts[role]) != n for role, n in COHORTS.items()):
        raise ValueError("Unexpected frozen cohort size.")
    diagnostics, diagnostics_sha = _read(study / "duplicate_diagnostics.json")
    if (diagnostics["audit_sha256"] != audit_sha or diagnostics["historical_test_opened"] is not False
            or any(value for k in ("record_id", "exact_code", "normalized_code")
                   for value in diagnostics["findings"][k]["shared_across_new_roles"].values())):
        raise ValueError("Frozen duplicate evidence is unbound or shows overlap.")
    return cohorts, {
        "dataset_version": audit["dataset_version"], "parent_manifest_sha256": manifest_sha,
        "audit_sha256": audit_sha, "duplicate_diagnostics_sha256": diagnostics_sha,
        "source_splits_sha256": {name: sha256_file(inputs / f"{name}.jsonl") for name in ("train", "validation")},
        "cohorts": {k: {"rows": len(v), "sha256": _packed_digest(v), "labels": audit["cohorts"][k]["labels"],
                        "known_project_groups": audit["cohorts"][k]["known_projects"],
                        "synthetic": audit["cohorts"][k]["synthetic"]} for k, v in cohorts.items()},
        "known_project_overlap": audit["known_project_overlap"],
        "duplicate_checks": diagnostics["findings"],
        "near_duplicate_pairs_across_roles": audit["near_duplicate_pairs_across_new_roles"],
        "historical_test_opened": False, "parent_split_version": manifest.get("dataset_version"),
    }


def integrity(study, inputs, base, *, metadata_device=None):
    registry, checkpoint = validate_registry(study)
    binding = registry["binding"]
    _, registry_sha = _read(study / "model_registry.json")
    data, overlap = development(study, inputs)
    comparison, comparison_sha = _read(study / "selection_comparison.json")
    plan, plan_sha = _read(CONFIG_DIR / "codebert_v22.json")
    if (comparison["plan"] != plan or comparison["plan_sha256"] != plan_sha
            or comparison["dataset_version"] != overlap["dataset_version"]
            or comparison["selection_sha256"] != overlap["cohorts"]["selection"]["sha256"]):
        raise ValueError("Comparison does not match the registered plan or selection records.")
    means = comparison["mean_and_sample_std"]
    rank = [list(pair) for pair in sorted(
        ((arm, policy) for arm, policies in means.items() for policy in policies),
        key=lambda pair: (*(-means[pair[0]][pair[1]][key]["mean"] for key in ("mcc", "macro_f1", "average_precision")), *pair),
    )]
    cal_hash = overlap["cohorts"]["calibration"]["sha256"]
    if (rank != comparison["rank_order"] or rank[0] != [ARM, "sliding_max"]
            or tuple(plan["seeds"]) != SEEDS or plan["registered_seed"] != SEEDS[0]
            or (binding["policy"], binding["size"], binding["overlap"]) != ("sliding_max", 512, 128)
            or binding["dataset_version"] != overlap["dataset_version"]
            or binding["calibration_dataset_version"] != f"1.0.0:grouped-dev-v1:{cal_hash}"):
        raise ValueError("Winning policy, seed, context size, or calibration cohort changed.")
    tokenizer = tokenizer_files(base)
    seeds = {}
    for seed in SEEDS:
        job = f"codebert-v22-{plan['run_tag']}-{ARM}-s{seed}"
        folder = study / "experiments" / job
        spec, spec_sha = _read(folder / "experiment.json")
        result, result_sha = _read(folder / "result.json")
        repro, repro_sha = _read(folder / "checkpoints/reproducibility.json")
        identity = comparison["matrix_checkpoint_identities"][ARM][str(seed)]
        path = folder / "checkpoints/best.pt"
        verified = sha256_file(path)
        expected = {"train": overlap["cohorts"]["train"], "validation": overlap["cohorts"]["selection"]}
        expected = {role: {"sha256": v["sha256"], "records": v["rows"]} for role, v in expected.items()}
        if (result["status"] != "completed" or result["experiment_id"] != job or spec["test_access"] is not False
                or spec["input_files"] != expected or spec["config"]["training"]["max_sequence_length"] != 512
                or spec["config"]["training"]["seed"] != seed or repro["seed"] != seed
                or identity["training_job"] != job or identity["checkpoint_epoch"] != result["epoch"]
                or identity["training_split_sha256"] != repro["split_manifest_sha256"]
                or identity["training_config_sha256"] != repro["training_config_sha256"]
                or identity["tokenizer_files"] != tokenizer or any(repro["base_model_files"].get(k) != h for k, h in tokenizer.items())
                or verified != result["checkpoint_sha256"] or verified != identity["checkpoint_sha256"]
                or verified != repro["epoch_override"]["checkpoint_sha256"]["best.pt"]):
            raise ValueError(f"Checkpoint lineage verification failed for seed {seed}.")
        if seed == SEEDS[0] and (path.resolve() != checkpoint or any(binding[k] != v for k, v in identity.items())):
            raise ValueError("Registry does not hold the preregistered seed.")
        if metadata_device is not None:
            model, _, limit = load_bound(path, base, identity, metadata_device)
            del model
            if limit < 512:
                raise ValueError("Encoder or tokenizer does not support 512 positions.")
        seeds[str(seed)] = identity | {"training_spec_sha256": spec_sha, "result_sha256": result_sha,
                                      "reproducibility_sha256": repro_sha}
    return data, overlap, {"status": "VERIFIED", "binding": binding,
                           "registry_sha256": registry_sha, "comparison_sha256": comparison_sha,
                           "training_plan_sha256": plan_sha, "seed_checkpoints": seeds,
                           "weights_only_metadata_device": metadata_device, "leading_pair": rank[0],
                           "production_changed": False}


def development_ablation(study, data, integrity_record):
    trace, trace_sha = _read(study / "context_trace.json")
    manifest, _ = _read(study / "reproducibility_manifest.json")
    if (manifest["artifact_sha256"]["reports/codebert_v22/context_trace.json"] != trace_sha
            or trace["binding"] != integrity_record["binding"]
            or trace["selection_digest"] != _packed_digest(data["selection"])):
        raise ValueError("Development trace does not match the frozen run.")
    rows = trace["records"]
    expected = {row["sample_id"]: (row["label"], row["language"]) for row in data["selection"]}
    if len(rows) != len(expected) or {r["id"]: (r["recorded_label"], r["language"]) for r in rows} != expected:
        raise ValueError("Selection trace rows do not match frozen labels.")

    def summary(records):
        y = [r["recorded_label"] for r in records]
        decisions = {p: [int(row["scores"][p] > .5) for row in records] for p in POLICIES}
        return {"records": len(records), "labels": dict(Counter(y)),
                "policies": {p: binary_metrics(y, mapping) for p, mapping in decisions.items()} if records else {},
                "disagreements": {f"{a}:{b}": sum(x != y for x, y in zip(decisions[a], decisions[b], strict=True))
                                  for a, b in combinations(POLICIES, 2)}}

    long = lambda row: row["context"]["head"]["omitted_head_tokens"] > 0
    fallback = lambda row: row["context"]["functions"]["function_fallback"]
    return {"scope": "Development selection reused for policy choice; descriptive only.", "trace_sha256": trace_sha,
            "checkpoint_sha256": trace["binding"]["checkpoint_sha256"], "overall": summary(rows),
            "long_head_truncated": summary([r for r in rows if long(r)]),
            "head_untruncated": summary([r for r in rows if not long(r)]),
            "function_fallback": summary([r for r in rows if fallback(r)]),
            "functions_found": summary([r for r in rows if not fallback(r)]),
            "by_language": {lang: summary([r for r in rows if r["language"] == lang])
                            for lang in sorted({r["language"] for r in rows})}}


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--study", type=Path, default=REPORTS_DIR / "codebert_v22")
    cli.add_argument("--inputs", type=Path, default=DATA_DIR / "splits")
    cli.add_argument("--base", type=Path, default=MODELS_DIR / "base/codebert-base")
    cli.add_argument("--metadata-device", choices=("cpu", "cuda"))
    cli.add_argument("--output", type=Path, required=True)
    args = cli.parse_args()
    data, overlap, verified = integrity(args.study, args.inputs, args.base, metadata_device=args.metadata_device)
    ablation = development_ablation(args.study, data, verified)
    publish(args.output, {"candidate_integrity": verified, "dataset_overlap": overlap,
                          "development_ablation": ablation, "external_calibration": "BLOCKED",
                          "independent_evaluation": "BLOCKED"})
    print(f"Verified seeds {SEEDS}; written to {args.output}")


if __name__ == "__main__":
    main()
