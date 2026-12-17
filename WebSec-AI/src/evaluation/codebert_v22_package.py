"""Hash the finished research outputs and record unresolved release gates."""

import json

from src.evaluation.codebert_v2_eval import publish
from src.evaluation.codebert_v22_inference import validate_registry
from src.io_utils import sha256_file
from src.paths import REPORTS_DIR, ROOT


def build(root):
    study = root / "reports/codebert_v22"
    registry, checkpoint = validate_registry(study)
    if sha256_file(checkpoint) != registry["binding"]["checkpoint_sha256"]:
        raise ValueError("Selected checkpoint changed after evaluation.")
    replay = json.loads((study / "calibration_replay.json").read_bytes())
    compatibility = json.loads((study / "compatibility.json").read_bytes())
    interface = json.loads((study / "interface_smoke.json").read_bytes())
    if (replay["binding"] != registry["binding"] or not replay["exact_point_and_cells_match"]
            or compatibility["binding"] != registry["binding"] or not compatibility["passed"]):
        raise ValueError("Calibration replay or compatibility evidence does not match the candidate.")
    if interface["status"] != "VERIFIED" or any(
        score["checkpoint_sha256"] != registry["binding"]["checkpoint_sha256"] for score in interface["scores"].values()
    ):
        raise ValueError("Interface smoke did not verify the registered checkpoint.")
    paths = [
        study / name for name in ("dataset_audit.json", "duplicate_diagnostics.json", "selection_comparison.json", "calibration.json",
                                  "calibration_replay.json", "error_analysis.json", "compatibility.json",
                                  "model_registry.json", "independent_status.json", "interface_smoke.json",
                                  "context_trace.json", "verification.json")
    ]
    paths += [root / "models/codebert_v22_vault/inventory.json", root / "config/codebert_v22.json",
              root / "config/codebert_v22_holdout.json", root / "scripts/run_codebert_v22.ps1",
              root / "tests/test_codebert_v22.py", root / "src/evaluation/codebert_v2_train.py",
              root / "src/web/codebert_v22_api.py", root / "src/web/app.py",
              root / "src/web/static/codebert-v22.js", root / "src/web/templates/codebert-v22.html"]
    paths += sorted((root / "src/evaluation").glob("codebert_v22_*.py"))
    paths += sorted((root / "docs/codebert_v22").glob("*.md"))
    runs = {}
    for result in sorted((study / "experiments").glob("*/result.json")):
        arm = result.parent
        job = json.loads(result.read_bytes())
        weights = {name: sha256_file(arm / "checkpoints" / name) for name in ("best.pt", "last.pt")}
        if weights["best.pt"] != job["checkpoint_sha256"]:
            raise ValueError(f"{arm.name} checkpoint changed.")
        runs[arm.name] = {"checkpoints_sha256": weights, "best_epoch": job["epoch"]}
        paths += [arm / name for name in ("experiment.json", "result.json", "training_summary.json",
                                          "truncation_summary.json", "checkpoints/reproducibility.json")]
    if len(runs) != 6:
        raise ValueError("Not all six registered training runs survived.")
    return {
        "binding": registry["binding"], "artifact_sha256": {p.relative_to(root).as_posix(): sha256_file(p) for p in paths},
        "runs": runs, "release_status": "RESEARCH_ONLY", "production_eligible": False,
        "dataset_integrity": "Known project and clone links checked; external fork and test overlap not established.",
        "independent_evaluation": "BLOCKED — missing complete custodian inventory and fresh reviewed holdout.",
        "native_windows": "NOT_QUALIFIED",
    }


if __name__ == "__main__":
    result = build(ROOT)
    publish(REPORTS_DIR / "codebert_v22/reproducibility_manifest.json", result)
    print({"release_status": result["release_status"], "artifacts": len(result["artifact_sha256"])}, flush=True)
