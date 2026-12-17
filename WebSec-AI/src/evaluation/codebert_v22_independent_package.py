"""Publish the additive, research-only independent validation evidence manifest."""

import argparse
import json
from xml.etree import ElementTree

from src.evaluation.codebert_v2_eval import publish
from src.evaluation.codebert_v22_inference import validate_registry
from src.io_utils import sha256_file
from src.paths import ROOT


def build(root, image_id):
    study = root / "reports/codebert_v22"
    output = study / "independent_validation"

    def read(path):
        return json.loads(path.read_bytes())

    registry, checkpoint = validate_registry(study)
    binding = registry["binding"]
    prior = read(study / "reproducibility_manifest.json")
    evidence = read(output / "development_evidence.json")
    integrity = evidence["candidate_integrity"]
    smoke = read(output / "runtime_smoke.json")
    cohort = evidence["dataset_overlap"]
    plan = read(root / "config/codebert_v22_independent_comparison.json")
    if (binding != prior["binding"] or binding != integrity["binding"] or binding["checkpoint_sha256"] != plan["checkpoint_sha256"]
            or smoke["checkpoint_sha256"] != binding["checkpoint_sha256"] or smoke["dataset_version"] != binding["dataset_version"]
            or smoke["status"] != "VERIFIED_DEVELOPMENT_SMOKE" or smoke["independent_evidence"] is not False
            or set(smoke["devices"]) != {"cpu", "cuda"} or smoke["max_probability_abs_delta"] > smoke["tolerance"]
            or cohort["historical_test_opened"] is not False):
        raise ValueError("Unbound or invalid development evidence.")

    test_suites = ElementTree.parse(output / "regression_junit.xml").getroot().findall("testsuite")
    test_totals = {key: sum(int(suite.attrib[key]) for suite in test_suites)
                   for key in ("tests", "failures", "errors", "skipped")}
    if not test_totals["tests"] or test_totals["failures"] or test_totals["errors"]:
        raise ValueError("No complete passing regression test receipt.")

    preserved = {}
    vault_path = root / "models/codebert_v22_vault/inventory.json"
    protected = {k: v for k, v in read(vault_path)["protected"].items() if k != "reports/web/train_job.json"}
    for job, spec in prior["runs"].items():
        for name, digest in spec["checkpoints_sha256"].items():
            protected[f"reports/codebert_v22/experiments/{job}/checkpoints/{name}"] = digest
    for rel, expected in protected.items():
        actual = sha256_file(root / rel)
        if actual != expected:
            raise ValueError(f"Existing model or threshold artifact did not match its recorded digest: {rel}")
        preserved[rel] = actual
    if preserved[checkpoint.relative_to(root).as_posix()] != binding["checkpoint_sha256"]:
        raise ValueError("Registered checkpoint does not match the preserved run.")

    prior_drift = {}
    for rel, expected in prior["artifact_sha256"].items():
        actual = sha256_file(root / rel) if (root / rel).is_file() else None
        if actual != expected:
            prior_drift[rel] = {"expected": expected, "current": actual}
    pipeline_pins = (
        "reports/codebert_v22/model_registry.json", "reports/codebert_v22/selection_comparison.json",
        "reports/codebert_v22/calibration.json", "reports/codebert_v22/calibration_replay.json",
        "reports/codebert_v22/dataset_audit.json", "reports/codebert_v22/context_trace.json",
    )
    if any(rel not in prior["artifact_sha256"] or rel in prior_drift for rel in pipeline_pins):
        raise ValueError("A prior evidence input no longer matches the original package.")
    if (integrity["registry_sha256"] != prior["artifact_sha256"][pipeline_pins[0]]
            or integrity["comparison_sha256"] != prior["artifact_sha256"][pipeline_pins[1]]):
        raise ValueError("Integrity verification and original package disagree.")

    paths = [root / name for name in (
        "config/codebert_v22_independent_comparison.json", "config/research/independent_holdout_v1.json",
        "scripts/run_codebert_v22_independent.ps1", "tests/test_codebert_v22_independent.py",
        "src/evaluation/codebert_v22_independent.py", "src/evaluation/codebert_v22_independent_metrics.py",
        "src/evaluation/codebert_v22_independent_smoke.py", "src/evaluation/codebert_v22_independent_package.py",
        "src/evaluation/codebert_v22_validation_evidence.py", "reports/research/holdout_gate.json",
    )]
    paths += [study / "reproducibility_manifest.json", vault_path, *(root / rel for rel in pipeline_pins)]
    paths += [output / file for file in ("development_evidence.json", "runtime_smoke.json", "regression_junit.xml")]
    paths += sorted((root / "docs/codebert_v22/independent_validation").glob("*.md"))
    return {
        "release_status": "RESEARCH_ONLY", "production_eligible": False, "training_performed": False,
        "model_version": binding["model_version"], "checkpoint_sha256": binding["checkpoint_sha256"],
        "dataset_version": binding["dataset_version"], "cohorts": cohort["cohorts"],
        "seed_checkpoints": integrity["seed_checkpoints"], "preserved_model_artifacts_sha256": preserved,
        "prior_package_nonmatching_paths": prior_drift,
        "artifact_sha256": {p.relative_to(root).as_posix(): sha256_file(p) for p in paths},
        "runtime": {"linux_docker_image_id": image_id, "test_totals": test_totals,
                    "development_cpu_cuda_max_probability_abs_delta": smoke["max_probability_abs_delta"],
                    "native_windows": "Not qualified; native regression run hit a Torch access violation."},
        "external_calibration": {"status": "BLOCKED", "dataset_version": None, "rows_scored": 0, "threshold": None},
        "independent_evaluation": {"status": "BLOCKED", "dataset_version": None, "rows_scored": 0,
                                   "historical_test_opened": False, "metrics": None},
        "missing": ["Attested prior-use inventory linked to frozen development data",
                    "Fresh reviewed calibration and test cohorts with disjoint project families",
                    "Custodian registration, threshold freeze, prediction deposit, and label release"],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image-id", required=True, help="Local Docker image ID used for regression and smoke.")
    args = parser.parse_args()
    result = build(ROOT, args.image_id)
    publish(ROOT / "reports/codebert_v22/independent_validation/reproducibility_manifest.json", result)
    print({"status": result["release_status"], "tests": result["runtime"]["test_totals"],
           "prior_package_nonmatching_paths": sorted(result["prior_package_nonmatching_paths"])})


if __name__ == "__main__":
    main()
