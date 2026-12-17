"""Verify and seal a research candidate before a custodian supplies a holdout."""

import argparse
import json
import math
from pathlib import Path
import re

from src.evaluation.codebert_v2_eval import BASE, STUDY, POSITIVE, publish, tokenizer_digests
from src.io_utils import sha256_file


def _read(path):
    return json.loads(path.read_bytes())


def freeze(root, key, base, context_file, evaluator_file):
    if not re.fullmatch(r"[a-f0-9]{16}-[a-f0-9]{12}", key):
        raise ValueError("An exact calibration revision key is required.")
    root = root.resolve()
    metadata_file = root / "model_metadata" / f"{key}.json"
    calibration_file = root / "calibration" / f"{key}.json"
    compatibility_file = root / "evaluation" / f"{key}_compatibility.json"
    meta = _read(metadata_file)
    if (meta["status"] != "EVALUATION_PENDING" or meta["eligible_for_production"] is not False
            or meta["independent_test_access"] is not False or meta["registered_test_result"] is not None):
        raise ValueError("Only a calibrated, previously untested research candidate may be frozen.")
    sha, revision = meta["checkpoint_sha256"], meta["calibration_revision_sha256"]
    if (not re.fullmatch(r"[a-f0-9]{64}", sha) or not re.fullmatch(r"[a-f0-9]{64}", revision)
            or key != f"{sha[:16]}-{revision[:12]}"):
        raise ValueError("Candidate revision does not match the supplied key.")
    threshold = meta["threshold"]
    if isinstance(threshold, bool) or not isinstance(threshold, (float, int)) or not 0 <= threshold <= 1:
        raise ValueError("A valid checkpoint-specific threshold is required.")
    if meta["label_mapping"] != POSITIVE or meta["threshold_rule"] != "vulnerable iff score >= threshold":
        raise ValueError("Candidate label or prediction rule mismatch.")
    if meta["probability_calibration_applied"] is not None:
        raise ValueError("This protocol was registered for raw aggregated probabilities only.")
    if meta["input_policy"] not in {"source_only_head", "source_only_sliding_mean"}:
        raise ValueError("A label-blind context policy is required.")
    calibration = _read(calibration_file)
    compatibility = _read(compatibility_file)
    for evidence in (calibration, compatibility):
        for field in ("checkpoint_sha256", "calibration_revision_sha256", "label_mapping",
                      "architecture", "tokenizer_files", "preprocessing_sha256", "evaluator_sha256",
                      "input_policy", "aggregation", "window_overlap_tokens", "max_length"):
            if evidence[field] != meta[field]:
                raise ValueError(f"{field} differs between candidate and its evidence.")
    if calibration["operating_points"]["balanced"]["threshold"] != threshold:
        raise ValueError("Registry threshold differs from its calibrated operating point.")
    if (compatibility["status"] != "VERIFIED" or compatibility["label_agreement"] is not True
            or not math.isfinite(compatibility["max_abs_delta"])
            or not 0 <= compatibility["max_abs_delta"] <= 1e-4):
        raise ValueError("CPU/CUDA compatibility did not pass.")
    checkpoint = (root / meta["checkpoint_relative_to_research_root"]).resolve()
    if not checkpoint.is_relative_to(root / "experiments") or sha256_file(checkpoint) != sha:
        raise ValueError("Checkpoint is outside the experiment root or has a SHA-256 mismatch.")
    if tokenizer_digests(base) != meta["tokenizer_files"]:
        raise ValueError("Tokenizer or architecture files have changed.")
    if (sha256_file(context_file) != meta["preprocessing_sha256"]
            or sha256_file(evaluator_file) != meta["evaluator_sha256"]):
        raise ValueError("Preprocessing or evaluator code changed; calibration evidence is not transferable.")
    return {
        "status": "BLOCKED — independent corpus and custodian review not available",
        "holdout_accessed": False, "holdout_manifest_sha256": None, "release_approval": False,
        "metadata": meta,
        "evidence_sha256": {p.relative_to(root).as_posix(): sha256_file(p)
                             for p in (metadata_file, calibration_file, compatibility_file)},
        "verification_source_sha256": sha256_file(Path(__file__)),
        "formal_evaluation_requires": [
            "Attested reference inventory and jointly reviewed project-disjoint blinded cohort",
            "Frozen one-shot scoring implementation and corpus identity before access to labels",
            "Prespecified release criteria, subgroup support policy and project-bootstrap uncertainty",
        ],
    }


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("revision")
    args = cli.parse_args()
    src = Path(__file__)
    result = freeze(STUDY, args.revision, BASE, src.with_name("codebert_v2_context.py"),
                    src.with_name("codebert_v2_eval.py"))
    path = STUDY / "evaluation" / f"{args.revision}_frozen.json"
    publish(path, result)
    print(path, flush=True)
