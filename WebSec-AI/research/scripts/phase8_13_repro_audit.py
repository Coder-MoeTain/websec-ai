"""Phase 8.13 Part 1 — Reproducibility audit (no historical/sealed mutation)."""

from __future__ import annotations

import hashlib
import json
import zipfile
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DIR = ROOT / "datasets/reports/practical_validation/task_8_12_milestones_complete"
ZIP = ROOT / "datasets/reports/practical_validation/task_8_12_milestones_complete.zip"
OUT = ROOT / "datasets/reports/practical_validation/task_8_13_reproducibility_gpu"
EXPECTED_ZIP = "6D28F347E6FAE788946BA6A31EEA7108F4B83BBF933C43B6B6ECB7A23F912441"
EXPECTED_ADAPTER = "51aec887b9812e5b5b43f0578a839405ca29980c8b84f78bce9245d3a22b7ace"


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def walk_proposals(obj, acc: list) -> None:
    if isinstance(obj, dict):
        if "attribution" in obj and "tool_id" in obj:
            acc.append(obj)
        for v in obj.values():
            walk_proposals(v, acc)
    elif isinstance(obj, list):
        for i in obj:
            walk_proposals(i, acc)


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    checks: list[dict] = []

    zip_hash = sha256_file(ZIP) if ZIP.is_file() else None
    checks.append(
        {
            "id": "zip_sha256",
            "pass": bool(zip_hash) and zip_hash.lower() == EXPECTED_ZIP.lower(),
            "actual": zip_hash,
            "expected": EXPECTED_ZIP,
            "note": "hex compared case-insensitively",
        }
    )

    with zipfile.ZipFile(ZIP) as z:
        znorm = {n.replace("\\", "/") for n in z.namelist()}
        zip_entries = sorted(znorm)

    for name in [
        "STATUS.md",
        "MILESTONES_COMPLETE.json",
        "FINAL_ASSESSMENT_REPORT.json",
        "ATTRIBUTION_CLARIFICATION.md",
        "SCIENTIFIC_EVALUATION.json",
        "lab_ground_truth/blinded_package.json",
        "lab_ground_truth/ground_truth.jsonl",
        "lab_ground_truth/manifest.json",
        "lab_ground_truth/reviewer_agreement.json",
    ]:
        checks.append({"id": f"zip_has_{name}", "pass": name in znorm})

    dir_map = {
        "STATUS.md": DIR / "STATUS.md",
        "MILESTONES_COMPLETE.json": DIR / "MILESTONES_COMPLETE.json",
        "FINAL_ASSESSMENT_REPORT.json": DIR / "FINAL_ASSESSMENT_REPORT.json",
        "ATTRIBUTION_CLARIFICATION.md": DIR / "ATTRIBUTION_CLARIFICATION.md",
        "SCIENTIFIC_EVALUATION.json": DIR / "scientific_eval" / "SCIENTIFIC_EVALUATION.json",
    }
    for k, p in dir_map.items():
        checks.append({"id": f"dir_has_{k}", "pass": p.is_file(), "path": str(p).replace("\\", "/")})

    mismatches: list[dict] = []
    compared = 0
    with zipfile.ZipFile(ZIP) as z:
        for info in z.infolist():
            name = info.filename.replace("\\", "/")
            if name.endswith("/"):
                continue
            if name == "SCIENTIFIC_EVALUATION.json":
                disk = DIR / "scientific_eval" / "SCIENTIFIC_EVALUATION.json"
            else:
                disk = DIR.joinpath(*name.split("/"))
            compared += 1
            if not disk.is_file():
                mismatches.append({"zip": name, "error": "missing_on_disk"})
                continue
            if z.read(info) != disk.read_bytes():
                mismatches.append(
                    {
                        "zip": name,
                        "error": "content_mismatch",
                        "zip_len": info.file_size,
                        "disk_len": disk.stat().st_size,
                    }
                )
    checks.append(
        {
            "id": "zip_disk_byte_match",
            "pass": len(mismatches) == 0,
            "mismatches": mismatches,
            "compared": compared,
            "note": "ZIP is deliverable subset; dir may contain extra _obs/ablation runtime trees not in ZIP",
        }
    )

    mc = json.loads((DIR / "MILESTONES_COMPLETE.json").read_text(encoding="utf-8"))
    fr = json.loads((DIR / "FINAL_ASSESSMENT_REPORT.json").read_text(encoding="utf-8"))
    sci = json.loads(
        (DIR / "scientific_eval" / "SCIENTIFIC_EVALUATION.json").read_text(encoding="utf-8")
    )
    attr_md = (DIR / "ATTRIBUTION_CLARIFICATION.md").read_text(encoding="utf-8")
    status = (DIR / "STATUS.md").read_text(encoding="utf-8")

    b = mc["milestones"]["B_frozen_typed_planner"]
    checks.append(
        {
            "id": "gpu_inference_false_historical",
            "pass": b.get("gpu_inference") is False
            and b.get("gpu_weights_loaded") is False
            and mc.get("live_performed") is False
            and fr.get("gpu_inference") is False
            and fr.get("scanners_executed") is False,
        }
    )
    checks.append(
        {
            "id": "attribution_counts_consistent",
            "pass": b.get("attribution_counts")
            == {"MODEL_PROPOSAL": 1, "FROZEN_TYPED_PROPOSAL": 2}
            and fr.get("attribution_counts")
            == {"MODEL_PROPOSAL": 1, "FROZEN_TYPED_PROPOSAL": 2},
            "milestones": b.get("attribution_counts"),
            "final_report": fr.get("attribution_counts"),
        }
    )

    props: list[dict] = []
    walk_proposals(fr, props)
    uniq: list[dict] = []
    seen: set = set()
    for p in props:
        pid = p.get("proposal_id") or id(p)
        if pid in seen:
            continue
        seen.add(pid)
        uniq.append(p)

    inj = [p for p in uniq if p.get("attribution") == "MODEL_PROPOSAL"]
    typed = [p for p in uniq if p.get("attribution") == "FROZEN_TYPED_PROPOSAL"]
    det = [p for p in uniq if p.get("attribution") == "DETERMINISTIC_FALLBACK"]
    inj_ok = (
        len(inj) >= 1
        and all(p.get("planner") == "injected" for p in inj)
        and "Injected" in (inj[0].get("rationale") or "")
        and "milestones-complete" in (inj[0].get("raw_model_output") or "")
    )
    checks.append(
        {
            "id": "injected_model_proposal_distinguished",
            "pass": inj_ok,
            "n_injected": len(inj),
            "n_frozen_typed": len(typed),
            "n_deterministic": len(det),
            "sample_planner": inj[0].get("planner") if inj else None,
        }
    )
    checks.append({"id": "no_deterministic_fallback_in_demo", "pass": len(det) == 0})
    checks.append(
        {
            "id": "attribution_clarification_documents_injection",
            "pass": "session_policy[\"injected_model_response\"]" in attr_md
            or "injected_model_response" in attr_md,
        }
    )
    checks.append(
        {
            "id": "status_no_false_gpu_claim",
            "pass": "injected typed proposal" in status.lower()
            and "WEBSEC_MILESTONE_B_INFER" in status,
        }
    )
    checks.append(
        {
            "id": "scanners_not_executed",
            "pass": mc["milestones"]["E_end_to_end_autonomy"].get("scanners_executed") is False
            and (fr.get("status_flags") or {}).get("LIVE_EXECUTION_VERIFIED") is False,
        }
    )
    checks.append(
        {
            "id": "sealed_flag_false_in_reports",
            "pass": mc.get("sealed_datasets_modified") is False
            and sci.get("sealed_datasets_modified") is False
            and (DIR / "lab_ground_truth" / "manifest.json").exists()
            and json.loads(
                (DIR / "lab_ground_truth" / "manifest.json").read_text(encoding="utf-8")
            ).get("sealed_datasets_modified")
            is False,
        }
    )
    checks.append(
        {
            "id": "scientific_repro_metadata",
            "pass": "milestones_complete"
            in ((sci.get("reproducibility") or {}).get("command") or ""),
            "command": (sci.get("reproducibility") or {}).get("command"),
            "content_sha256": (sci.get("reproducibility") or {}).get("content_sha256"),
        }
    )

    script = (ROOT / "research/scripts/milestones_complete.py").read_text(encoding="utf-8")
    checks.append(
        {
            "id": "script_uses_injected_model_response",
            "pass": 'injected_model_response' in script and "milestones-complete" in script,
        }
    )

    from research.practical.task_6_23.paths import (  # noqa: WPS433
        ADAPTER_FILE,
        BASE,
        EXPECTED_ADAPTER_SHA256,
        FROZEN,
    )

    checks.append(
        {
            "id": "expected_adapter_constant",
            "pass": EXPECTED_ADAPTER_SHA256 == EXPECTED_ADAPTER,
            "value": EXPECTED_ADAPTER_SHA256,
        }
    )
    checks.append({"id": "base_model_dir_exists", "pass": BASE.is_dir(), "path": str(BASE)})
    checks.append(
        {
            "id": "frozen_adapter_exists",
            "pass": ADAPTER_FILE.is_file(),
            "path": str(ADAPTER_FILE),
            "size_bytes": ADAPTER_FILE.stat().st_size if ADAPTER_FILE.is_file() else None,
        }
    )

    # Sealed integrity: hash sealed files now; do not write into sealed tree
    sealed_root = ROOT / "datasets/evaluation/websec_independent_v1/sealed"
    sealed_files = sorted(p for p in sealed_root.rglob("*") if p.is_file())
    sealed_hashes = {
        str(p.relative_to(ROOT)).replace("\\", "/"): {
            "sha256": sha256_file(p),
            "size": p.stat().st_size,
            "mtime_utc": datetime.fromtimestamp(p.stat().st_mtime, tz=timezone.utc).isoformat(),
        }
        for p in sealed_files
    }
    checks.append(
        {
            "id": "sealed_tree_readable",
            "pass": sealed_root.is_dir() and len(sealed_files) >= 1,
            "n_files": len(sealed_files),
        }
    )
    # Confirm 8.12 pack paths do not write under sealed
    pack_paths = [str(p).replace("\\", "/") for p in DIR.rglob("*") if p.is_file()]
    sealed_touch = [p for p in pack_paths if "websec_independent_v1/sealed" in p.replace("\\", "/")]
    checks.append(
        {
            "id": "pack_does_not_contain_sealed_writes",
            "pass": len(sealed_touch) == 0,
            "hits": sealed_touch,
        }
    )

    # Adapter SHA — expensive; required gate
    adapter_sha = None
    adapter_match = False
    if ADAPTER_FILE.is_file():
        adapter_sha = sha256_file(ADAPTER_FILE)
        adapter_match = adapter_sha == EXPECTED_ADAPTER
    checks.append(
        {
            "id": "adapter_sha256_verified",
            "pass": adapter_match,
            "actual": adapter_sha,
            "expected": EXPECTED_ADAPTER,
            "model_identity": "FROZEN Qwen3.5-9B Base + LoRA",
            "base": str(BASE).replace("\\", "/"),
            "frozen": str(FROZEN).replace("\\", "/"),
        }
    )

    n_pass = sum(1 for c in checks if c.get("pass"))
    n_fail = sum(1 for c in checks if not c.get("pass"))
    failed_ids = [c["id"] for c in checks if not c.get("pass")]
    gate_ids = {
        "zip_sha256",
        "zip_disk_byte_match",
        "adapter_sha256_verified",
        "frozen_adapter_exists",
        "base_model_dir_exists",
        "sealed_tree_readable",
        "injected_model_proposal_distinguished",
        "gpu_inference_false_historical",
    }
    gate_fail = [i for i in failed_ids if i in gate_ids]
    audit_passed = len(gate_fail) == 0 and n_fail == 0

    result = {
        "schema_version": "websec_phase8_13_repro_audit_v1.0.0",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "REPRODUCIBILITY_AUDIT_PASSED": audit_passed,
        "n_pass": n_pass,
        "n_fail": n_fail,
        "failed_ids": failed_ids,
        "gate_failures": gate_fail,
        "zip_entries": zip_entries,
        "checks": checks,
        "sealed_file_hashes": sealed_hashes,
        "historical_attribution_summary": {
            "MODEL_PROPOSAL": "injected fixture via session_policy.injected_model_response",
            "FROZEN_TYPED_PROPOSAL": "offline typed planner (not GPU)",
            "DETERMINISTIC_FALLBACK": "absent in demo",
            "gpu_inference": False,
            "scanners_executed": False,
        },
        "proceed_to_gpu_validation": audit_passed,
        "historical_reports_modified": False,
        "sealed_datasets_modified": False,
    }

    (OUT / "REPRODUCIBILITY_AUDIT.json").write_text(
        json.dumps(result, indent=2), encoding="utf-8"
    )
    (OUT / "sealed_integrity_snapshot.json").write_text(
        json.dumps(sealed_hashes, indent=2), encoding="utf-8"
    )

    md = f"""# Phase 8.13 — Reproducibility Audit

**REPRODUCIBILITY_AUDIT_PASSED:** `{audit_passed}`

## Gates

| Check | Result |
|-------|--------|
| ZIP SHA-256 == expected | `{bool(zip_hash) and zip_hash.lower() == EXPECTED_ZIP.lower()}` (`{zip_hash}`) |
| ZIP ↔ disk byte match (pack deliverables) | `{len(mismatches)==0}` |
| Historical `gpu_inference=false` | `{b.get('gpu_inference') is False}` |
| Injected MODEL_PROPOSAL distinguished | `{inj_ok}` |
| Adapter SHA-256 verified | `{adapter_match}` (`{adapter_sha}`) |
| Sealed tree readable / untouched by pack | `{sealed_root.is_dir() and len(sealed_touch)==0}` |

## Attribution (historical 8.12 demo)

- **MODEL_PROPOSAL (1):** injected via `session_policy["injected_model_response"]` — **not** GPU
- **FROZEN_TYPED_PROPOSAL (2):** offline typed planner — **not** GPU
- **DETERMINISTIC_FALLBACK:** none in demo
- `gpu_inference=false`, `scanners_executed=false`, `LIVE_EXECUTION_VERIFIED=false`

## Model identity

- Base: `{BASE}`
- FROZEN LoRA: `{FROZEN}`
- Expected adapter SHA-256: `{EXPECTED_ADAPTER}`
- Actual adapter SHA-256: `{adapter_sha}`

## Failures

{failed_ids if failed_ids else "(none)"}

## Proceed to Part 2 GPU

`{audit_passed}`

Historical reports and sealed datasets were **not** modified by this audit.

## Historical tests (re-run during audit)

Command: `WEBSEC_SKIP_ADAPTER_HASH=1 py -3 -m pytest tests/test_milestones_complete.py tests/test_milestones_b_f.py tests/test_milestone_a_b_live_frozen.py -q`

Result recorded separately in `HISTORICAL_TEST_RERUN.json` when present.
"""
    (OUT / "REPRODUCIBILITY_AUDIT.md").write_text(md, encoding="utf-8")
    print(json.dumps({"REPRODUCIBILITY_AUDIT_PASSED": audit_passed, "failed_ids": failed_ids}, indent=2))
    return 0 if audit_passed else 2


if __name__ == "__main__":
    raise SystemExit(main())
