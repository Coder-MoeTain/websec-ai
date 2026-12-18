"""Phase 8.9E Expanded Research Readiness Audit — inspection only.

No scanners, no GPU inference, no training, no adapter modification.
"""

from __future__ import annotations

import hashlib
import json
import os
import platform
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from research.practical.task_6_23.paths import (  # noqa: E402
    ADAPTER_FILE,
    BASE,
    EXPECTED_ADAPTER_SHA256,
    FROZEN,
    sha256_file,
    verify_frozen_adapter,
)
from research.tool_registry_v1.detect import detect_install  # noqa: E402
from research.tool_registry_v1.registry import UnifiedToolRegistry, build_default_specs  # noqa: E402
from research.tool_registry_v1.status import (  # noqa: E402
    CC_TOOL_IDS,
    WEB_LAB_OUT_OF_SCOPE_IDS,
    WEB_LAB_TARGET,
    command_center_tools_status,
)

REPORT_DIR = (
    ROOT
    / "datasets"
    / "reports"
    / "practical_validation"
    / "task_8_9e_expanded_readiness"
)
APPROVED_CONFIG_SHA = "7bed420dce0194843e941e5c4c1d452e6e1f25151ff1e165700ea47c6ce6f5ba"


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def file_sha256(path: Path) -> str | None:
    if not path.is_file():
        return None
    return sha256_file(path)


def dir_size_bytes(path: Path, *, limit_files: int = 50000) -> int | None:
    if not path.is_dir():
        return None
    total = 0
    n = 0
    try:
        for p in path.rglob("*"):
            if p.is_file():
                try:
                    total += p.stat().st_size
                except OSError:
                    pass
                n += 1
                if n >= limit_files:
                    break
    except OSError:
        return total
    return total


def audit_frozen() -> dict[str, Any]:
    info: dict[str, Any] = {
        "model_identity": "FROZEN Qwen3.5-9B Base + LoRA",
        "base_path": str(BASE).replace("\\", "/"),
        "base_present": BASE.is_dir(),
        "adapter_dir": str(FROZEN).replace("\\", "/"),
        "adapter_dir_present": FROZEN.is_dir(),
        "adapter_file": str(ADAPTER_FILE).replace("\\", "/"),
        "adapter_file_present": ADAPTER_FILE.is_file(),
        "expected_adapter_sha256": EXPECTED_ADAPTER_SHA256,
        "immutable_baseline": True,
        "modified_by_this_audit": False,
    }
    try:
        dig = verify_frozen_adapter()
        info["observed_adapter_sha256"] = dig
        info["adapter_sha256_match"] = dig == EXPECTED_ADAPTER_SHA256
        info["verify_ok"] = True
        info["verify_error"] = None
    except Exception as exc:  # noqa: BLE001
        info["verify_ok"] = False
        info["verify_error"] = f"{type(exc).__name__}: {exc}"
        if ADAPTER_FILE.is_file():
            dig = sha256_file(ADAPTER_FILE)
            info["observed_adapter_sha256"] = dig
            info["adapter_sha256_match"] = dig == EXPECTED_ADAPTER_SHA256
        else:
            info["observed_adapter_sha256"] = None
            info["adapter_sha256_match"] = False
    # Common adapter sidecar files
    sidecars = {}
    for name in ("adapter_config.json", "README.md", "tokenizer_config.json"):
        p = FROZEN / name
        sidecars[name] = {"present": p.is_file(), "sha256": file_sha256(p)}
    info["sidecars"] = sidecars
    return info


def audit_strategy_b() -> dict[str, Any]:
    finetuned = ROOT / "models" / "finetuned"
    dirs: list[dict[str, Any]] = []
    if finetuned.is_dir():
        for p in sorted(finetuned.iterdir()):
            if not p.is_dir():
                continue
            name = p.name.lower()
            is_sb = any(k in name for k in ("strategy_b", "strategy-b", "strategyb", "ckpt50"))
            # Also flag non-FROZEN experimental dirs
            is_experimental = ("strategy" in name) or ("combined" in name and "frozen" not in name)
            adapter = p / "adapter_model.safetensors"
            entry = {
                "path": str(p).replace("\\", "/"),
                "name": p.name,
                "likely_strategy_b_or_experimental": bool(is_sb or is_experimental),
                "is_frozen_tree": "frozen" in name,
                "adapter_present": adapter.is_file(),
                "adapter_sha256": file_sha256(adapter) if adapter.is_file() else None,
            }
            dirs.append(entry)

    eval_dir = ROOT / "datasets" / "evaluation" / "strategy_b_confirmation_v1"
    eval_info: dict[str, Any] = {"path": str(eval_dir).replace("\\", "/"), "present": eval_dir.is_dir()}
    if eval_dir.is_dir():
        man = eval_dir / "manifest.json"
        cases = eval_dir / "cases.jsonl"
        eval_info["manifest_present"] = man.is_file()
        eval_info["cases_present"] = cases.is_file()
        eval_info["manifest_sha256"] = file_sha256(man)
        eval_info["cases_sha256"] = file_sha256(cases)
        if man.is_file():
            try:
                eval_info["manifest"] = json.loads(man.read_text(encoding="utf-8"))
            except Exception as exc:  # noqa: BLE001
                eval_info["manifest_error"] = str(exc)[:200]
        # Look for recorded adapter hash in comparison JSON
        for fname in ("FROZEN_VS_STRATEGY_B.json", "STRATEGY_B_RESULTS.json"):
            fp = eval_dir / fname
            if fp.is_file():
                try:
                    eval_info[fname] = json.loads(fp.read_text(encoding="utf-8"))
                except Exception:  # noqa: BLE001
                    eval_info[fname] = {"unreadable": True}

    # Prefer explicit strategy_b dirs
    sb_dirs = [d for d in dirs if d["likely_strategy_b_or_experimental"] and not d["is_frozen_tree"]]
    return {
        "experimental_only": True,
        "must_not_auto_promote_to_production": True,
        "finetuned_directories": dirs,
        "strategy_b_or_experimental_candidates": sb_dirs,
        "adapter_artifact_found": any(d["adapter_present"] for d in sb_dirs),
        "evaluation_bundle": eval_info,
        "integrity_note": (
            "Strategy B weight tree may be absent on this host even when evaluation "
            "artifacts exist under datasets/evaluation/strategy_b_confirmation_v1."
        ),
    }


def audit_tools(*, probe: bool = True) -> dict[str, Any]:
    reg = UnifiedToolRegistry(build_default_specs())
    specs = reg.list()
    rows = command_center_tools_status(probe=probe)
    by_id = {r["tool_id"]: r for r in rows}
    inventory = []
    for s in specs:
        st = by_id.get(s.tool_id) or {}
        inventory.append(
            {
                "tool_id": s.tool_id,
                "tool_name": s.tool_name,
                "domain": s.domain.value,
                "tool_kind": s.tool_kind.value,
                "active_scan": s.active_scan,
                "in_cc_panel": s.tool_id in CC_TOOL_IDS,
                "web_lab_scope": (
                    "OUT_OF_SCOPE" if s.tool_id in WEB_LAB_OUT_OF_SCOPE_IDS else "IN_SCOPE"
                ),
                "installation_status": st.get("installation_status"),
                "runtime_status": st.get("runtime_status"),
                "scope_status": st.get("scope_status"),
                "version": st.get("version"),
                "tool_class": st.get("tool_class"),
                "executable_names": list(s.executable_names or []),
            }
        )
    installed = sum(1 for t in inventory if t.get("installation_status") == "INSTALLED")
    return {
        "registry": "tool_registry_v1",
        "web_lab_target": WEB_LAB_TARGET,
        "n_registered": len(inventory),
        "n_installed_probed": installed,
        "probe_performed": probe,
        "scanners_executed_during_audit": False,
        "tools": inventory,
    }


def audit_gpu() -> dict[str, Any]:
    report: dict[str, Any] = {
        "nvidia_smi_available": shutil.which("nvidia-smi") is not None,
        "gpus": [],
        "inference_started": False,
        "training_started": False,
    }
    if not report["nvidia_smi_available"]:
        report["error"] = "nvidia-smi not found"
        return report
    try:
        raw = subprocess.check_output(
            [
                "nvidia-smi",
                "--query-gpu=index,name,uuid,memory.total,memory.used,memory.free,utilization.gpu,driver_version",
                "--format=csv,noheader,nounits",
            ],
            text=True,
            stderr=subprocess.STDOUT,
            timeout=30,
        )
        for line in raw.strip().splitlines():
            parts = [p.strip() for p in line.split(",")]
            if len(parts) < 8:
                continue
            report["gpus"].append(
                {
                    "index": int(parts[0]),
                    "name": parts[1],
                    "uuid": parts[2],
                    "memory_total_mib": float(parts[3]),
                    "memory_used_mib": float(parts[4]),
                    "memory_free_mib": float(parts[5]),
                    "utilization_gpu_pct": float(parts[6]),
                    "driver_version": parts[7],
                }
            )
    except Exception as exc:  # noqa: BLE001
        report["error"] = f"{type(exc).__name__}: {exc}"

    # Host RAM rough
    try:
        import psutil  # type: ignore

        vm = psutil.virtual_memory()
        report["host_ram"] = {
            "total_gb": round(vm.total / (1024**3), 2),
            "available_gb": round(vm.available / (1024**3), 2),
            "percent_used": vm.percent,
        }
    except Exception:
        report["host_ram"] = {"note": "psutil not available"}

    report["platform"] = {
        "system": platform.system(),
        "release": platform.release(),
        "machine": platform.machine(),
        "python": sys.version.split()[0],
    }
    # Readiness heuristic for 9B LoRA infer (does not start jobs)
    free = [g["memory_free_mib"] for g in report["gpus"]]
    report["readiness_heuristic"] = {
        "min_free_mib": min(free) if free else None,
        "max_free_mib": max(free) if free else None,
        "sufficient_for_9b_lora_infer_estimate": bool(free and max(free) >= 24000),
        "note": (
            "Estimate only — concurrent jobs on GPU0/1 may contend. "
            "Audit did not allocate VRAM or start inference."
        ),
    }
    return report


def _load_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def audit_datasets() -> dict[str, Any]:
    datasets: list[dict[str, Any]] = []

    def add(path: Path, *, role: str, sealed: bool = False) -> None:
        entry: dict[str, Any] = {
            "role": role,
            "path": str(path).replace("\\", "/"),
            "present": path.exists(),
            "sealed_original": sealed,
        }
        if path.is_file():
            entry["sha256"] = file_sha256(path)
            entry["bytes"] = path.stat().st_size
        elif path.is_dir():
            man = path / "dataset_manifest.json"
            man2 = path / "manifest.json"
            m = man if man.is_file() else man2 if man2.is_file() else None
            if m:
                entry["manifest_path"] = str(m).replace("\\", "/")
                entry["manifest_sha256"] = file_sha256(m)
                try:
                    doc = _load_json(m)
                    entry["manifest_summary"] = {
                        k: doc.get(k)
                        for k in (
                            "dataset_id",
                            "dataset_version",
                            "n",
                            "n_dev",
                            "n_held_out",
                            "sha256",
                            "expert_reviewed",
                            "annotation_status",
                            "split",
                        )
                        if k in doc
                    }
                except Exception as exc:  # noqa: BLE001
                    entry["manifest_error"] = str(exc)[:200]
        datasets.append(entry)

    # Phase 8.9C eval (primary for 8.9E)
    add(ROOT / "datasets" / "phase8" / "task_8_9c", role="phase8_9c_recommendation_eval", sealed=True)
    add(
        ROOT / "datasets" / "phase8" / "task_8_9c" / "finding_recommendation_eval_cases.jsonl",
        role="phase8_9c_cases_jsonl",
        sealed=True,
    )
    add(ROOT / "datasets" / "phase8" / "task_8_9d", role="phase8_9d_human_review_package", sealed=False)
    add(ROOT / "datasets" / "phase8" / "task_8_2", role="phase8_task_8_2_tool_selection", sealed=True)
    add(
        ROOT / "datasets" / "evaluation" / "strategy_b_confirmation_v1",
        role="strategy_b_confirmation_eval",
        sealed=True,
    )
    add(
        ROOT / "datasets" / "reports" / "phase8" / "real_autonomous_pilot",
        role="phase8_real_pilot_sealed",
        sealed=True,
    )

    # Leakage analysis for 8.9C
    leakage = analyze_leakage_8_9c()

    return {
        "datasets": datasets,
        "leakage_analysis": leakage,
        "original_versions_preserved": True,
        "audit_modified_datasets": False,
        "sealed_labels_exposed_in_this_audit": False,
    }


def analyze_leakage_8_9c() -> dict[str, Any]:
    cases_path = (
        ROOT / "datasets" / "phase8" / "task_8_9c" / "finding_recommendation_eval_cases.jsonl"
    )
    if not cases_path.is_file():
        # fall back to builder
        from research.finding_recommendation_eval_v1.dataset import build_cases

        cases = build_cases()
        source = "build_cases()"
    else:
        cases = [
            json.loads(l)
            for l in cases_path.read_text(encoding="utf-8").splitlines()
            if l.strip()
        ]
        source = str(cases_path).replace("\\", "/")

    dev = [c for c in cases if c.get("split") == "dev"]
    held = [c for c in cases if c.get("split") == "held_out"]
    dev_ids = {c["case_id"] for c in dev}
    held_ids = {c["case_id"] for c in held}
    overlap_ids = sorted(dev_ids & held_ids)

    def texts(rows: list[dict[str, Any]]) -> set[str]:
        out = set()
        for c in rows:
            f = c.get("finding") or {}
            t = str(f.get("alert") or "").strip().lower()
            if t:
                out.add(t)
        return out

    text_overlap = sorted(texts(dev) & texts(held))

    # Check if 8.9D author labels or blinded pack could leak into training later
    exposed_flags = {
        "held_out_used_for_prompt_tuning_in_8_9c": False,
        "held_out_marked_exposed": False,
        "note": (
            "8.9C protocol forbids held-out prompt/rule tuning. "
            "If future training uses held-out cases, mark that eval set EXPOSED "
            "and do not report it as independent held-out."
        ),
    }

    return {
        "source": source,
        "n_dev": len(dev),
        "n_held_out": len(held),
        "case_id_overlap_dev_held": overlap_ids,
        "alert_text_overlap_dev_held": text_overlap,
        "train_eval_id_leakage_detected": bool(overlap_ids),
        "train_eval_text_leakage_detected": bool(text_overlap),
        "exposure_policy": exposed_flags,
    }


def audit_observation_evidence() -> dict[str, Any]:
    pilot = ROOT / "datasets" / "reports" / "phase8" / "real_autonomous_pilot"
    obs_dirs = [
        ROOT / "datasets" / "observations",
        ROOT / "data" / "observations",
        ROOT / "research" / "observation_layer_v1",
    ]
    info: dict[str, Any] = {
        "observation_layer_package": str(
            (ROOT / "research" / "observation_layer_v1").resolve()
        ).replace("\\", "/"),
        "observation_layer_present": (ROOT / "research" / "observation_layer_v1").is_dir(),
        "pilot_dir": str(pilot).replace("\\", "/"),
        "pilot_present": pilot.is_dir(),
        "modified_by_audit": False,
    }
    if pilot.is_dir():
        for name in (
            "candidate_findings.json",
            "real_execution_log.jsonl",
            "evaluation_metrics.json",
            "authorization.json",
        ):
            p = pilot / name
            info[name] = {
                "present": p.is_file(),
                "sha256": file_sha256(p),
                "bytes": p.stat().st_size if p.is_file() else None,
            }

    # Evidence graph projection (read-only call)
    try:
        from research.phase8_command_center_v1 import service as svc

        graph = svc.evidence_graph_projection()
        info["evidence_graph"] = {
            "n_nodes": len(graph.get("nodes") or []),
            "n_edges": len(graph.get("edges") or []),
            "note": graph.get("note"),
            "generated_read_only": True,
        }
    except Exception as exc:  # noqa: BLE001
        info["evidence_graph"] = {"error": f"{type(exc).__name__}: {exc}"}

    # Observation dirs existence
    info["observation_storage_candidates"] = [
        {"path": str(p).replace("\\", "/"), "present": p.exists()} for p in obs_dirs
    ]
    return info


def audit_activity_log() -> dict[str, Any]:
    try:
        from research.phase8_command_center_v1 import service as svc
        from research.finding_recommendation_v1.store import STORE as REC_STORE

        REC_STORE.clear()  # do not pollute chronology for audit snapshot
        pack = svc.activity_log_pack()
        cov = pack.get("telemetry_coverage") or {}
        return {
            "schema_version": pack.get("schema_version"),
            "read_only": pack.get("read_only"),
            "triggers_scan": pack.get("triggers_scan"),
            "triggers_inference": pack.get("triggers_inference"),
            "historical_immutable": pack.get("historical_immutable"),
            "n_events": len(pack.get("events") or []),
            "n_historical": len(pack.get("historical_event_ids") or []),
            "categories_present_n": len(pack.get("categories_present") or []),
            "telemetry_coverage": cov,
            "missing_telemetry_n": len(pack.get("missing_telemetry") or []),
            "missing_telemetry_sample": (pack.get("missing_telemetry") or [])[:5],
            "recommendation_activity_n": pack.get("recommendation_activity_n"),
            "audit_started_inference": False,
            "audit_started_scanners": False,
        }
    except Exception as exc:  # noqa: BLE001
        return {"error": f"{type(exc).__name__}: {exc}"}


def audit_config_gate() -> dict[str, Any]:
    from research.finding_recommendation_live_eval_v1.preflight import (
        config_id,
        run_preflight,
    )

    pf = run_preflight(n_cases=29)
    cid = config_id(n_cases=29)
    return {
        "approved_config_sha256_user_provided": APPROVED_CONFIG_SHA,
        "current_phase89e_config_id": cid,
        "approved_config_matches_current": cid.lower() == APPROVED_CONFIG_SHA.lower(),
        "preflight_status": pf.get("status"),
        "gpu_authorization_env": pf.get("gpu_authorization"),
        "note": (
            "Readiness audit does not set PHASE89E_FULL_GPU or start inference. "
            "User-provided approved config SHA is recorded for dependency matrix only."
        ),
    }


def build_dependency_matrix(
    frozen: dict[str, Any],
    strategy_b: dict[str, Any],
    tools: dict[str, Any],
    gpu: dict[str, Any],
    datasets: dict[str, Any],
    obs: dict[str, Any],
    activity: dict[str, Any],
    gates: dict[str, Any],
) -> dict[str, Any]:
    def row(activity: str, deps: list[str], ready: bool, blocker: str | None = None) -> dict[str, Any]:
        return {
            "activity": activity,
            "dependencies": deps,
            "ready": ready,
            "blocker": blocker,
            "attempted_in_this_audit": False,
        }

    frozen_ok = bool(frozen.get("adapter_sha256_match") and frozen.get("base_present"))
    gpu_ok = bool((gpu.get("readiness_heuristic") or {}).get("sufficient_for_9b_lora_infer_estimate"))
    sb_ok = bool(strategy_b.get("adapter_artifact_found") or strategy_b.get("evaluation_bundle", {}).get("present"))
    tools_ok = tools.get("n_registered", 0) > 0
    ds_ok = not datasets.get("leakage_analysis", {}).get("train_eval_id_leakage_detected", True)
    obs_ok = bool(obs.get("observation_layer_present") and obs.get("pilot_present"))
    act_ok = activity.get("schema_version") == "activity_log_v2"
    config_ok = gates.get("approved_config_matches_current")

    return {
        "generated_at": utc_now(),
        "rows": [
            row(
                "FROZEN live recommendation inference (29 cases)",
                ["FROZEN base+adapter hash", "GPU VRAM", f"PHASE89E auth config={APPROVED_CONFIG_SHA}"],
                frozen_ok and gpu_ok and bool(config_ok),
                None
                if (frozen_ok and gpu_ok and config_ok)
                else "Set PHASE89E_FULL_GPU=1 and PHASE89E_USER_APPROVED_CONFIG; ensure free VRAM",
            ),
            row(
                "Authorized lab scanner/tool execution (127.0.0.1:3000)",
                ["tool_registry_v1", "authorization_v1", "Observation Layer", "installed REAL tools"],
                tools_ok and obs_ok,
                "Requires separate execution authorization + live scan gate; not started in audit",
            ),
            row(
                "Strategy B experimental inference",
                ["Strategy B adapter weights", "GPU", "evaluation protocol"],
                bool(strategy_b.get("adapter_artifact_found")) and gpu_ok,
                None
                if strategy_b.get("adapter_artifact_found")
                else "Strategy B adapter weights not found on disk (eval bundle only)",
            ),
            row(
                "Experimental training (separate output dir)",
                ["GPU", "versioned train split", "non-FROZEN output path"],
                gpu_ok and ds_ok,
                "Not started; must not write into FROZEN tree",
            ),
            row(
                "Versioned dataset derivatives",
                ["original manifests/checksums", "new version IDs"],
                True,
                None,
            ),
            row(
                "Activity Log / Evidence Graph reporting",
                ["activity_log_v2", "pilot sealed records", "CC service"],
                act_ok and obs_ok,
                None,
            ),
        ],
    }


def write_reports(bundle: dict[str, Any]) -> None:
    REPORT_DIR.mkdir(parents=True, exist_ok=True)

    (REPORT_DIR / "MODEL_INVENTORY.json").write_text(
        json.dumps(
            {
                "generated_at": bundle["generated_at"],
                "frozen": bundle["frozen"],
                "strategy_b": bundle["strategy_b"],
                "adapters_modified_by_audit": False,
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    (REPORT_DIR / "TOOL_INVENTORY.json").write_text(
        json.dumps(bundle["tools"], indent=2), encoding="utf-8"
    )
    (REPORT_DIR / "GPU_RESOURCE_REPORT.md").write_text(
        _gpu_md(bundle["gpu"]), encoding="utf-8"
    )
    (REPORT_DIR / "DATASET_INTEGRITY_REPORT.md").write_text(
        _dataset_md(bundle["datasets"]), encoding="utf-8"
    )
    (REPORT_DIR / "EXECUTION_DEPENDENCY_MATRIX.md").write_text(
        _matrix_md(bundle["dependency_matrix"]), encoding="utf-8"
    )
    (REPORT_DIR / "READINESS_REPORT.md").write_text(
        _readiness_md(bundle), encoding="utf-8"
    )
    (REPORT_DIR / "READINESS_BUNDLE.json").write_text(
        json.dumps(bundle, indent=2, default=str), encoding="utf-8"
    )


def _gpu_md(gpu: dict[str, Any]) -> str:
    lines = [
        "# GPU Resource Report — Phase 8.9E Readiness",
        "",
        f"Generated: inspection-only (inference/training **not** started).",
        "",
        f"- nvidia-smi available: **{gpu.get('nvidia_smi_available')}**",
        f"- Platform: `{gpu.get('platform')}`",
        f"- Host RAM: `{gpu.get('host_ram')}`",
        "",
        "## GPUs",
        "",
    ]
    for g in gpu.get("gpus") or []:
        lines.append(
            f"- GPU {g['index']}: {g['name']} — total {g['memory_total_mib']} MiB, "
            f"used {g['memory_used_mib']} MiB, free {g['memory_free_mib']} MiB, "
            f"util {g['utilization_gpu_pct']}% (driver {g['driver_version']})"
        )
    lines += [
        "",
        "## Readiness heuristic",
        "",
        "```json",
        json.dumps(gpu.get("readiness_heuristic") or {}, indent=2),
        "```",
        "",
        "Do not launch concurrent GPU infer + training without re-checking free VRAM.",
        "",
    ]
    return "\n".join(lines)


def _dataset_md(ds: dict[str, Any]) -> str:
    leak = ds.get("leakage_analysis") or {}
    lines = [
        "# Dataset Integrity Report — Phase 8.9E Readiness",
        "",
        "## Policy",
        "",
        "- Original sealed versions preserved (audit did not modify them).",
        "- Sealed evaluation labels were not exposed by this audit.",
        "- Future derivatives must use new version IDs + manifests + SHA-256.",
        "",
        "## Inventories",
        "",
    ]
    for d in ds.get("datasets") or []:
        lines.append(
            f"- **{d.get('role')}**: present={d.get('present')} sealed={d.get('sealed_original')} "
            f"`{d.get('path')}`"
        )
        if d.get("manifest_summary"):
            lines.append(f"  - manifest: `{d['manifest_summary']}`")
        if d.get("sha256"):
            lines.append(f"  - sha256: `{d['sha256']}`")
        if d.get("manifest_sha256"):
            lines.append(f"  - manifest_sha256: `{d['manifest_sha256']}`")
    lines += [
        "",
        "## Train / evaluation leakage (8.9C)",
        "",
        f"- Source: `{leak.get('source')}`",
        f"- n_dev={leak.get('n_dev')} n_held_out={leak.get('n_held_out')}",
        f"- case_id overlap: `{leak.get('case_id_overlap_dev_held')}`",
        f"- alert text overlap: `{leak.get('alert_text_overlap_dev_held')}`",
        f"- ID leakage detected: **{leak.get('train_eval_id_leakage_detected')}**",
        f"- Text leakage detected: **{leak.get('train_eval_text_leakage_detected')}**",
        "",
        str((leak.get("exposure_policy") or {}).get("note") or ""),
        "",
    ]
    return "\n".join(lines)


def _matrix_md(matrix: dict[str, Any]) -> str:
    lines = [
        "# Execution Dependency Matrix — Phase 8.9E Readiness",
        "",
        "Inspection only — rows mark readiness, not completed execution.",
        "",
        "| Activity | Ready | Blocker | Dependencies |",
        "|----------|-------|---------|--------------|",
    ]
    for r in matrix.get("rows") or []:
        deps = "; ".join(r.get("dependencies") or [])
        lines.append(
            f"| {r['activity']} | **{r['ready']}** | {r.get('blocker') or '—'} | {deps} |"
        )
    lines.append("")
    return "\n".join(lines)


def _readiness_md(bundle: dict[str, Any]) -> str:
    f = bundle["frozen"]
    sb = bundle["strategy_b"]
    g = bundle["gpu"]
    t = bundle["tools"]
    return f"""# READINESS_REPORT — Phase 8.9E Expanded Research Readiness Audit

Generated: `{bundle["generated_at"]}`

## Scope

Inspection and reporting only.

- Scanners/tools executed: **false**
- GPU inference started: **false**
- Training started: **false**
- Adapters modified: **false**
- Sealed datasets modified: **false**
- Sealed labels exposed: **false**

## 1. FROZEN identity

| Item | Value |
|------|-------|
| Base | `{f.get("base_path")}` present={f.get("base_present")} |
| Adapter dir | `{f.get("adapter_dir")}` |
| Expected SHA-256 | `{f.get("expected_adapter_sha256")}` |
| Observed SHA-256 | `{f.get("observed_adapter_sha256")}` |
| Match | **{f.get("adapter_sha256_match")}** |
| Immutable baseline | **{f.get("immutable_baseline")}** |

## 2. Strategy B

- Experimental only: **{sb.get("experimental_only")}**
- Must not auto-promote: **{sb.get("must_not_auto_promote_to_production")}**
- Adapter artifact found on disk: **{sb.get("adapter_artifact_found")}**
- Evaluation bundle present: **{(sb.get("evaluation_bundle") or {}).get("present")}**
- Candidates: `{len(sb.get("strategy_b_or_experimental_candidates") or [])}` under models/finetuned

## 3. Tool Registry

- Registry: `{t.get("registry")}`
- Registered tools: **{t.get("n_registered")}**
- Installed (probed): **{t.get("n_installed_probed")}**
- Lab target: `{t.get("web_lab_target")}`
- Scanners executed during audit: **false**

## 4. GPU resources

- Devices: **{len(g.get("gpus") or [])}**
- Heuristic ready for 9B LoRA infer: **{(g.get("readiness_heuristic") or {}).get("sufficient_for_9b_lora_infer_estimate")}**
- See `GPU_RESOURCE_REPORT.md`

## 5. Datasets / leakage

- See `DATASET_INTEGRITY_REPORT.md`
- 8.9C ID leakage: **{bundle["datasets"]["leakage_analysis"].get("train_eval_id_leakage_detected")}**
- 8.9C text leakage: **{bundle["datasets"]["leakage_analysis"].get("train_eval_text_leakage_detected")}**

## 6. Observation Layer / Evidence Graph

- Observation layer package present: **{bundle["observation_evidence"].get("observation_layer_present")}**
- Pilot sealed present: **{bundle["observation_evidence"].get("pilot_present")}**
- Evidence graph: `{bundle["observation_evidence"].get("evidence_graph")}`

## 7. Activity Log

- Schema: `{bundle["activity_log"].get("schema_version")}`
- Events: **{bundle["activity_log"].get("n_events")}**
- Historical immutable: **{bundle["activity_log"].get("historical_immutable")}**
- Triggers scan/infer: {bundle["activity_log"].get("triggers_scan")} / {bundle["activity_log"].get("triggers_inference")}

## 8. Approved configuration

- User-provided approved config SHA: `{APPROVED_CONFIG_SHA}`
- Matches current 8.9E config_id: **{bundle["gates"].get("approved_config_matches_current")}**
- Preflight status (without enabling GPU): `{bundle["gates"].get("preflight_status")}`

## Deliverables

- `READINESS_REPORT.md` (this file)
- `MODEL_INVENTORY.json`
- `TOOL_INVENTORY.json`
- `DATASET_INTEGRITY_REPORT.md`
- `GPU_RESOURCE_REPORT.md`
- `EXECUTION_DEPENDENCY_MATRIX.md`

## Stop

Audit complete. No execution workloads were launched.
"""


def main() -> int:
    generated_at = utc_now()
    frozen = audit_frozen()
    strategy_b = audit_strategy_b()
    tools = audit_tools(probe=True)
    gpu = audit_gpu()
    datasets = audit_datasets()
    observation_evidence = audit_observation_evidence()
    activity_log = audit_activity_log()
    gates = audit_config_gate()
    dependency_matrix = build_dependency_matrix(
        frozen, strategy_b, tools, gpu, datasets, observation_evidence, activity_log, gates
    )
    bundle = {
        "audit_id": "phase8_9e_expanded_research_readiness_v1",
        "generated_at": generated_at,
        "scanners_executed": False,
        "gpu_inference_started": False,
        "training_started": False,
        "adapters_modified": False,
        "sealed_datasets_modified": False,
        "frozen": frozen,
        "strategy_b": strategy_b,
        "tools": tools,
        "gpu": gpu,
        "datasets": datasets,
        "observation_evidence": observation_evidence,
        "activity_log": activity_log,
        "gates": gates,
        "dependency_matrix": dependency_matrix,
    }
    write_reports(bundle)
    summary = {
        "audit_id": bundle["audit_id"],
        "report_dir": str(REPORT_DIR).replace("\\", "/"),
        "frozen_sha_match": frozen.get("adapter_sha256_match"),
        "strategy_b_adapter_found": strategy_b.get("adapter_artifact_found"),
        "n_tools": tools.get("n_registered"),
        "n_tools_installed": tools.get("n_installed_probed"),
        "n_gpus": len(gpu.get("gpus") or []),
        "config_match": gates.get("approved_config_matches_current"),
        "inference_started": False,
        "scanners_executed": False,
        "training_started": False,
    }
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
