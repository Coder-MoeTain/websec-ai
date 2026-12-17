"""Custody-separated calibration and five-policy test for frozen seed-42 V2.2."""

import argparse
from collections import Counter
from datetime import datetime, timezone
from math import isfinite
from pathlib import Path
import platform

from src.evaluation import holdout_gate
from src.evaluation.codebert_v2_eval import publish
from src.evaluation.codebert_v22_eval import benchmark, sweep
from src.evaluation.codebert_v22_holdout import USES, indexed, text_hash, timestamp
from src.evaluation.codebert_v22_independent_metrics import paired_results
from src.evaluation.codebert_v22_inference import HEX, load_bound, validate_registry
from src.evaluation.codebert_v22_validation_evidence import POLICIES, development
from src.io_utils import sha256_file
from src.paths import CONFIG_DIR, DATA_DIR, MODELS_DIR, REPORTS_DIR

PLAN = CONFIG_DIR / "codebert_v22_independent_comparison.json"
_read = holdout_gate._read
EXTERNAL_HASHES = {"calibration_features_sha256", "calibration_gold_sha256", "test_features_sha256", "test_gold_sha256"}


def _probability(value):
    return type(value) in (float, int) and isfinite(value) and 0 <= value <= 1


def _sha(value):
    return isinstance(value, str) and HEX.fullmatch(value) is not None


def _utc():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def metadata(bundle, study, rows):
    """Read blinded manifests only; prepare deterministic custody bindings."""
    plan, plan_sha = _read(PLAN)
    if ((plan["seed"], plan["arm"], plan["size"], plan["overlap"], plan["common_threshold"])
            != (42, "source-512", 512, 128, .5) or tuple(plan["policies"]) != POLICIES
            or plan["calibration_policy"] != "sliding_max" or not _sha(plan["checkpoint_sha256"])):
        raise ValueError("Unexpected comparative protocol.")
    reference = bundle / "reference.json"
    _, gate_hash = _read(holdout_gate.PROTOCOL)
    prior, prior_sha = holdout_gate._manifest(reference, gate_hash, "reference")
    cohorts, audits = {}, {}
    for role in ("calibration", "test"):
        path = bundle / f"{role}_manifest.json"
        audit = holdout_gate.audit(holdout_gate.PROTOCOL, reference, path)
        records, sha = holdout_gate._manifest(path, gate_hash, "candidate")
        if (audit["status"] != "ELIGIBLE_FOR_CUSTODIAN_REVIEW"
                or audit["reference_sha256"] != prior_sha or audit["candidate_sha256"] != sha):
            raise ValueError(f"{role} failed the blinded eligibility gate.")
        cohorts[role], audits[role] = records, audit
    cross = {k: len({r[k] for r in cohorts["calibration"]} & {r[k] for r in cohorts["test"]})
             for k in sorted(holdout_gate.IDENTITIES)}
    if any(cross.values()):
        raise ValueError("Calibration and test share blinded identities.")
    links, link_hash = _read(bundle / "links.json")
    if set(links) != {"records"}:
        raise ValueError("Invalid reference link envelope.")
    links = indexed(links["records"], {"sample_id", "record_id"}, "sample_id")
    if set(links) != {row["sample_id"] for records in rows.values() for row in records}:
        raise ValueError("Links do not cover the exact frozen development records.")
    inventory = {r["record_id"]: r for r in prior}
    for role, records in rows.items():
        for row in records:
            known = inventory.get(links[row["sample_id"]]["record_id"])
            if known is None or USES[role] not in known["uses"] or known["content_sha256"] != text_hash(row["source_code"]):
                raise ValueError("Reference links do not bind the recorded sources and roles.")
    bindings = {"reference_sha256": prior_sha, "links_sha256": link_hash, "eligibility_protocol_sha256": gate_hash,
                "calibration_manifest_sha256": audits["calibration"]["candidate_sha256"],
                "test_manifest_sha256": audits["test"]["candidate_sha256"],
                "registry_sha256": sha256_file(study / "model_registry.json"), "comparison_protocol_sha256": plan_sha,
                "development_audit_sha256": sha256_file(study / "dataset_audit.json")}
    here = Path(__file__)
    for name in ("codebert_v22_independent", "codebert_v22_independent_metrics", "holdout_gate",
                 "codebert_v22_validation_evidence", "codebert_v22_context", "codebert_v22_eval",
                 "codebert_v22_holdout", "codebert_v22_inference", "codebert_v2_holdout_metrics",
                 "codebert_v2_eval", "codebert_v2_data"):
        bindings[f"{name}_sha256"] = sha256_file(here.with_name(f"{name}.py"))
    return plan, cohorts, bindings, {"eligibility_audits": audits, "calibration_test_overlap": cross}


def registration(bundle, bindings):
    receipt, sha = _read(bundle / "registration.json")
    seal = receipt.get("bindings")
    if (not isinstance(seal, dict) or set(seal) != set(bindings) | EXTERNAL_HASHES
            or any(seal.get(k) != h for k, h in bindings.items())
            or any(not _sha(seal[k]) for k in EXTERNAL_HASHES)
            or receipt.get("reference_inventory_complete") is not True
            or receipt.get("licenses_and_label_review_attested") is not True
            or not all(isinstance(receipt.get(k), str) and receipt[k].strip()
                       for k in ("external_registration", "calibration_dataset_version", "test_dataset_version"))
            or receipt["calibration_dataset_version"] == receipt["test_dataset_version"]
            or receipt.get("device") not in {"cpu", "cuda"}):
        raise ValueError("External registration is incomplete or does not bind this study.")
    if timestamp(receipt["registered_at"]) > timestamp(_utc()):
        raise ValueError("Registration cannot be dated in the future.")
    return receipt, sha


def features(bundle, role, records, expected):
    doc, sha = _read(bundle / f"{role}_features.json")
    if sha != expected or set(doc) != {"records"}:
        raise ValueError("Features do not match the label-free registration.")
    sources = indexed(doc["records"], {"record_id", "source_code", "language"})
    if set(sources) != {r["record_id"] for r in records}:
        raise ValueError("Features do not match the registered IDs.")
    for row in records:
        feature = sources[row["record_id"]]
        if (text_hash(feature["source_code"]) != row["content_sha256"]
                or len(feature["source_code"].encode()) > 131072
                or not isinstance(feature["language"], str) or not feature["language"].strip()):
            raise ValueError("Source or language does not match the registered package.")
    return sources


def labels(bundle, role, records, expected):
    doc, sha = _read(bundle / f"{role}_gold.json")
    if sha != expected or set(doc) != {"records"}:
        raise ValueError("Label bytes do not match the custody receipt.")
    truth = indexed(doc["records"], {"record_id", "label_status", "label", "reviewer_ids", "adjudication_reference", "cwe"})
    if set(truth) != {r["record_id"] for r in records}:
        raise ValueError("Label IDs do not match the registered cohort.")
    for row in truth.values():
        if row["label_status"] not in {"verified", "synthetic", "uncertain"}:
            raise ValueError("Unknown evidence quality status.")
        if row["label_status"] != "verified":
            continue
        reviewers = row["reviewer_ids"]
        if (not isinstance(reviewers, list) or not all(isinstance(i, str) and i.strip() for i in reviewers)
                or len({i.strip().casefold() for i in reviewers}) < 2
                or not isinstance(row["adjudication_reference"], str) or not row["adjudication_reference"].strip()
                or type(row["label"]) is not int or row["label"] not in (0, 1)):
            raise ValueError("Verified labels require separate reviewers, adjudication, and a binary decision.")
    return truth


def support(facts, truth, plan):
    families = {label: {r["project_family"] for r in facts
                        if truth[r["record_id"]]["label_status"] == "verified" and truth[r["record_id"]]["label"] == label}
                for label in (0, 1)}
    n = len(families[0] | families[1])
    by_class = {label: len(values) for label, values in families.items()}
    return {"families": n, "families_by_class": by_class,
            "sufficient": n >= plan["min_project_families"] and min(by_class.values()) >= plan["min_families_per_class"]}


def infer(bound, checkpoint, base, sources, names, device):
    import torch
    import transformers

    model, tokenizer, limit = load_bound(checkpoint, base, bound, device)
    if bound["size"] > limit:
        raise ValueError("Frozen context exceeds architecture limit.")
    rows = []
    for start in range(0, len(sources), 16):
        pack = sources[start:start+16]
        by_policy, detail = benchmark(model, tokenizer, pack, bound["size"], bound["overlap"], names, device=device)
        for j, row in enumerate(pack):
            item = {"record_id": row["record_id"], "scores": {name: by_policy[name][j] for name in names}}
            if "head" in names:
                item.update(head_truncated=detail["head"][j]["truncated"],
                            function_fallback=detail["functions"][j]["function_fallback"])
            rows.append(item)
    return rows, {"device": device, "python": platform.python_version(),
                  "torch": torch.__version__, "transformers": transformers.__version__, "cuda": torch.version.cuda}


def calibrate_fresh(bundle, context):
    plan, cohorts, binding, checkpoint, base, receipt, reg_sha, overlaps = context
    if (bundle / "test_gold.json").exists():
        raise ValueError("Test labels must remain outside the calibration bundle.")
    facts = cohorts["calibration"]
    sources = features(bundle, "calibration", facts, receipt["bindings"]["calibration_features_sha256"])
    truth = labels(bundle, "calibration", facts, receipt["bindings"]["calibration_gold_sha256"])
    adequacy = support(facts, truth, plan)
    if not adequacy["sufficient"] or any(row["label_status"] != "verified" for row in truth.values()):
        raise ValueError("Calibration requires a verified-only cohort with sufficient project-family coverage.")
    scores, environment = infer(binding, checkpoint, base, [sources[r["record_id"]] for r in facts],
                                ("sliding_max",), receipt["device"])
    ids = [r["record_id"] for r in facts]
    if [r["record_id"] for r in scores] != ids or not all(_probability(r["scores"]["sliding_max"]) for r in scores):
        raise ValueError("Calibration predictions did not match the cohort.")
    report = sweep([truth[rid]["label"] for rid in ids], [r["scores"]["sliding_max"] for r in scores])
    return {"status": "EXTERNAL_CALIBRATION_RECORDED", "protocol": plan["id"], "registration_sha256": reg_sha,
            "checkpoint_sha256": binding["checkpoint_sha256"], "model_version": binding["model_version"],
            "policy": "sliding_max", "calibrated_at": _utc(),
            "calibration_dataset_version": receipt["calibration_dataset_version"],
            "calibration_manifest_sha256": receipt["bindings"]["calibration_manifest_sha256"],
            "threshold": report["operating_points"]["f1"]["threshold"], "method": binding["method"],
            "metrics": report, "support": adequacy, "rows": len(ids), "environment": environment,
            "overlap": overlaps, "production_threshold_changed": False}


def frozen(bundle, context):
    plan, _, binding, _, _, receipt, reg_sha, _ = context
    cal, cal_sha = _read(bundle / "calibration_result.json")
    freeze, freeze_sha = _read(bundle / "freeze.json")
    if (cal["status"] != "EXTERNAL_CALIBRATION_RECORDED" or cal["registration_sha256"] != reg_sha or cal["protocol"] != plan["id"]
            or cal["checkpoint_sha256"] != binding["checkpoint_sha256"] or cal["model_version"] != binding["model_version"]
            or cal["policy"] != "sliding_max"
            or cal["calibration_dataset_version"] != receipt["calibration_dataset_version"]
            or cal["calibration_manifest_sha256"] != receipt["bindings"]["calibration_manifest_sha256"]
            or cal["method"] != binding["method"] or not _probability(cal["threshold"])
            or cal["threshold"] != cal["metrics"]["operating_points"]["f1"]["threshold"]
            or cal["environment"]["device"] != receipt["device"]
            or freeze.get("registration_sha256") != reg_sha or freeze.get("calibration_result_sha256") != cal_sha
            or not isinstance(freeze.get("external_freeze"), str) or not freeze["external_freeze"].strip()
            or not timestamp(receipt["registered_at"]) <= timestamp(cal["calibrated_at"])
            <= timestamp(freeze["frozen_at"]) <= timestamp(_utc())):
        raise ValueError("Threshold was not externally frozen for this exact checkpoint, cohort and protocol.")
    return cal, freeze, freeze_sha


def predict_test(bundle, context):
    plan, cohorts, binding, checkpoint, base, receipt, reg_sha, _ = context
    if (bundle / "test_gold.json").exists():
        raise ValueError("Test labels must remain outside the prediction bundle.")
    cal, _, freeze_sha = frozen(bundle, context)
    facts = cohorts["test"]
    sources = features(bundle, "test", facts, receipt["bindings"]["test_features_sha256"])
    rows, environment = infer(binding, checkpoint, base, [sources[r["record_id"]] for r in facts], POLICIES, receipt["device"])
    if environment != cal["environment"]:
        raise ValueError("Prediction environment differs from the frozen calibration environment.")
    out = {"protocol": plan["id"], "registration_sha256": reg_sha, "freeze_sha256": freeze_sha,
           "checkpoint_sha256": binding["checkpoint_sha256"], "model_version": binding["model_version"],
           "test_dataset_version": receipt["test_dataset_version"], "test_features_sha256": receipt["bindings"]["test_features_sha256"],
           "created_at": _utc(), "predictions": rows, "environment": environment}
    checked_predictions(out, facts)
    return out


def checked_predictions(payload, facts):
    rows = indexed(payload["predictions"], {"record_id", "scores", "head_truncated", "function_fallback"})
    if set(rows) != {r["record_id"] for r in facts} or any(
        not isinstance(row["scores"], dict) or set(row["scores"]) != set(POLICIES)
        or not all(_probability(p) for p in row["scores"].values())
        or type(row["head_truncated"]) is not bool or type(row["function_fallback"]) is not bool
        for row in rows.values()
    ):
        raise ValueError("Sealed predictions lack exact IDs, policy coverage, probabilities or context diagnostics.")
    return rows


def score_test(bundle, context):
    plan, cohorts, binding, _, _, receipt, reg_sha, overlap = context
    cal, freeze, freeze_sha = frozen(bundle, context)
    scores, scores_sha = _read(bundle / "predictions.json")
    release, release_sha = _read(bundle / "release.json")
    if (scores.get("protocol") != plan["id"] or scores.get("registration_sha256") != reg_sha
            or scores.get("checkpoint_sha256") != binding["checkpoint_sha256"] or scores.get("model_version") != binding["model_version"]
            or scores.get("freeze_sha256") != freeze_sha or scores.get("test_dataset_version") != receipt["test_dataset_version"]
            or scores.get("test_features_sha256") != receipt["bindings"]["test_features_sha256"]
            or scores["environment"] != cal["environment"]
            or release.get("registration_sha256") != reg_sha or release.get("freeze_sha256") != freeze_sha
            or release.get("predictions_sha256") != scores_sha
            or release.get("labels_sha256") != receipt["bindings"]["test_gold_sha256"]
            or not isinstance(release.get("release_reference"), str) or not release["release_reference"].strip()
            or not timestamp(freeze["frozen_at"]) <= timestamp(scores["created_at"])
            <= timestamp(release["predictions_deposited_at"]) < timestamp(release["labels_released_at"]) <= timestamp(_utc())):
        raise ValueError("Test prediction deposit and release are not bound or ordered correctly.")
    facts = cohorts["test"]
    predicted = checked_predictions(scores, facts)
    sources = features(bundle, "test", facts, receipt["bindings"]["test_features_sha256"])
    # Neither a partial prediction file nor a mismatched release may reach gold.
    truth = labels(bundle, "test", facts, release["labels_sha256"])
    adequacy = support(facts, truth, plan)
    counts = dict(Counter(row["label_status"] for row in truth.values()))
    joined = [predicted[r["record_id"]] | {
        "label": truth[r["record_id"]]["label"], "family": r["project_family"],
        "language": sources[r["record_id"]]["language"].strip().casefold(),
    } for r in facts if truth[r["record_id"]]["label_status"] == "verified"]
    thresholds = dict.fromkeys(POLICIES, plan["common_threshold"]) | {"sliding_max@external_calibration": cal["threshold"]}
    results = paired_results(joined, thresholds, plan) if adequacy["sufficient"] else None
    status = ("INSUFFICIENT_EVIDENCE" if results is None else "VERIFIED_SUBSET_ONLY" if len(joined) != len(facts)
              else "INDEPENDENT_EVALUATION_RECORDED")
    return {"status": status, "protocol": plan["id"], "model_version": binding["model_version"],
            "checkpoint_sha256": binding["checkpoint_sha256"],
            "release_sha256": release_sha, "predictions_sha256": scores_sha, "freeze_sha256": freeze_sha,
            "registration_sha256": reg_sha, "test_dataset_version": receipt["test_dataset_version"],
            "calibration_dataset_version": cal["calibration_dataset_version"], "labels_sha256": release["labels_sha256"],
            "label_status_counts": counts, "support": adequacy, "overlap": overlap, "verified_results": results,
            "production_approval": False}


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("phase", choices=("bindings", "calibrate", "predict", "score"))
    cli.add_argument("--bundle", type=Path, required=True)
    cli.add_argument("--study", type=Path, default=REPORTS_DIR / "codebert_v22")
    cli.add_argument("--inputs", type=Path, default=DATA_DIR / "splits")
    cli.add_argument("--base", type=Path, default=MODELS_DIR / "base/codebert-base")
    cli.add_argument("--output", type=Path, required=True)
    args = cli.parse_args()
    if args.output.exists() or args.output.resolve().is_relative_to(args.bundle.resolve()):
        raise ValueError("Outputs must be new paths outside the sealed bundle.")
    registry, checkpoint = validate_registry(args.study)
    binding = registry["binding"]
    if ((binding["dataset_version"], binding["policy"], binding["size"], binding["overlap"]) != ("1.0.0", "sliding_max", 512, 128)
            or not binding["training_job"].endswith("-source-512-s42") or sha256_file(checkpoint) != binding["checkpoint_sha256"]):
        raise ValueError("Only the frozen seed-42 checkpoint may enter this study.")
    data, _ = development(args.study, args.inputs)
    plan, cohorts, bindings, overlaps = metadata(args.bundle, args.study, data)
    if binding["checkpoint_sha256"] != plan["checkpoint_sha256"]:
        raise ValueError("Registry checkpoint differs from the frozen comparison checkpoint.")
    if args.phase == "bindings":
        outcome = {"bindings": bindings, "custodian_must_add": sorted(EXTERNAL_HASHES), "overlap": overlaps}
    else:
        receipt, reg_sha = registration(args.bundle, bindings)
        context = (plan, cohorts, binding, checkpoint, args.base, receipt, reg_sha, overlaps)
        outcome = {"calibrate": calibrate_fresh, "predict": predict_test, "score": score_test}[args.phase](args.bundle, context)
    publish(args.output, outcome)
    print(f"{args.phase}: {args.output}")


if __name__ == "__main__":
    main()
