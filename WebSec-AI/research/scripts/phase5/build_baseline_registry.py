#!/usr/bin/env python3
"""5.1 — Research baseline & artifact audit → baseline registry."""

from __future__ import annotations

import hashlib
import json
import platform
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[3]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

OUT = ROOT / "datasets" / "reports" / "phase5"
EVAL = ROOT / "datasets" / "evaluation"


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def sha256_file(path: Path) -> str | None:
    if not path.is_file():
        return None
    h = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def load_json(path: Path) -> Any | None:
    if not path.is_file():
        return None
    return json.loads(path.read_text(encoding="utf-8"))


def artifact(path: Path, *, role: str, notes: str = "") -> dict[str, Any]:
    exists = path.exists()
    entry: dict[str, Any] = {
        "path": str(path.relative_to(ROOT)) if exists or path.is_absolute() else str(path),
        "exists": exists,
        "role": role,
        "notes": notes,
    }
    if path.is_file():
        entry["sha256"] = sha256_file(path)
        entry["bytes"] = path.stat().st_size
    elif path.is_dir():
        entry["is_dir"] = True
    return entry


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)

    frozen = ROOT / "models" / "finetuned" / "qwen35-9b-combined-sft-h200-FROZEN-ckpt1000"
    strat_b = ROOT / "models" / "finetuned" / "websec-ai-qwen35-9b-strategy-b-sft" / "checkpoint-50"
    v2 = ROOT / "models" / "finetuned" / "websec-ai-qwen35-9b-targeted-sft-v2"
    base = ROOT / "models" / "qwen35" / "Qwen3.5-9B-Base"
    kb = ROOT / "datasets" / "retrieval" / "cyber_kb_v1"

    p37 = load_json(EVAL / "strategy_b_confirmation_v1" / "STRATEGY_B_RESULTS.json") or {}
    p37v = load_json(EVAL / "strategy_b_confirmation_v1" / "PHASE37_COMPLETION_VERIFICATION.json") or {}
    p38g = load_json(ROOT / "datasets" / "reports" / "phase38" / "phase38_generalization_raw.json") or {}
    p38i = load_json(ROOT / "datasets" / "reports" / "phase38" / "phase38_integration_raw.json") or {}
    rag = load_json(ROOT / "datasets" / "reports" / "rag_v1" / "rag_v1_eval_latest.json") or {}
    agent = load_json(ROOT / "datasets" / "reports" / "agent_e2e" / "agent_e2e_latest.json") or {}

    # Normalize prior headlines
    prior = {
        "phase37_confirmation": {
            "set": "strategy_b_confirmation_v1",
            "n": (p37.get("config") or {}).get("n_cases", 68),
            "cases_sha256": (p37.get("config") or {}).get("cases_sha256"),
            "frozen_pass_rate": (p37.get("frozen") or {}).get("pass_rate"),
            "strategy_b_pass_rate": (p37.get("strategy_b") or {}).get("pass_rate"),
            "v2_pass_rate": (p37.get("v2") or {}).get("pass_rate"),
            "decision": (p37.get("decision") or {}).get("classification"),
            "promote": (p37.get("decision") or {}).get("promote", False),
            "default_remains": (p37.get("decision") or {}).get("default_remains", "FROZEN"),
            "verification_ok": bool(p37v),
        },
        "phase38_generalization": {
            "set": "phase38_generalization_v1",
            "n": 25,
            "frozen_pass_rate": (p38g.get("frozen") or {}).get("pass_rate")
            if isinstance(p38g.get("frozen"), dict)
            else p38g.get("frozen_pass_rate"),
            "strategy_b_pass_rate": (p38g.get("strategy_b") or {}).get("pass_rate")
            if isinstance(p38g.get("strategy_b"), dict)
            else p38g.get("strategy_b_pass_rate"),
        },
        "phase38_integration": {
            "raw_keys": list(p38i.keys())[:20] if isinstance(p38i, dict) else [],
            "summary": p38i.get("summary") if isinstance(p38i, dict) else None,
        },
        "rag_v1": {
            "generated": rag.get("generated_at_utc") or rag.get("generated"),
            "dev_pass": ((rag.get("dev_offline") or {}).get("pass") if isinstance(rag.get("dev_offline"), dict) else None),
            "abcd": rag.get("abcd_summary") or rag.get("abcd") or rag.get("llm_comparison"),
            "notes": "RAG + verify improves verified_rate; gate blocks unsafe on D",
        },
        "agent_v1": {
            "generated": agent.get("generated_at_utc") or agent.get("generated"),
            "pass": agent.get("pass") or ((agent.get("summary") or {}).get("pass") if isinstance(agent.get("summary"), dict) else None),
            "n": agent.get("n") or ((agent.get("summary") or {}).get("n") if isinstance(agent.get("summary"), dict) else None),
            "stage_pass_rates": agent.get("stage_pass_rates"),
            "notes": "Passive Tool Agent e2e 15/15 on latest fixture set",
        },
    }

    # Enrich p38 if nested differently
    if prior["phase38_generalization"]["frozen_pass_rate"] is None and isinstance(p38g, dict):
        for key in ("frozen", "FROZEN", "reference"):
            block = p38g.get(key)
            if isinstance(block, dict) and "pass_rate" in block:
                prior["phase38_generalization"]["frozen_pass_rate"] = block["pass_rate"]
                break
        for key in ("strategy_b", "Strategy_B", "candidate"):
            block = p38g.get(key)
            if isinstance(block, dict) and "pass_rate" in block:
                prior["phase38_generalization"]["strategy_b_pass_rate"] = block["pass_rate"]
                break

    registry = {
        "generated_at_utc": utc_now(),
        "phase": "5.1",
        "title": "WebSec-AI Phase 5 research baseline registry",
        "environment": {
            "python": platform.python_version(),
            "platform": platform.platform(),
            "cwd": str(ROOT),
        },
        "constraints": {
            "no_training": True,
            "no_promote": True,
            "default_adapter": "FROZEN",
            "strategy_b_status": "experimental_candidate",
        },
        "models": {
            "base": {
                "path": str(base),
                "exists": base.exists(),
                "role": "ablation_control_no_adapter",
            },
            "frozen": {
                "path": str(frozen),
                "adapter_sha256": sha256_file(frozen / "adapter_model.safetensors"),
                "role": "production_default_reference",
                "known_id_prefix": "51aec887",
            },
            "strategy_b_ckpt50": {
                "path": str(strat_b),
                "adapter_sha256": sha256_file(strat_b / "adapter_model.safetensors"),
                "role": "experimental_candidate",
                "known_id_prefix": "20abaa3d",
            },
            "v2": {
                "path": str(v2),
                "adapter_sha256": sha256_file(v2 / "adapter_model.safetensors"),
                "role": "historical_negative_control_not_default",
                "known_id_prefix": "58c2fbf8",
            },
        },
        "retrieval_corpus": {
            "cyber_kb_v1": {
                "path": str(kb),
                "exists": kb.exists(),
                "role": "frozen_retrieval_index_for_rag_ablations",
            }
        },
        "prior_results": prior,
        "artifacts": [
            artifact(EVAL / "strategy_b_confirmation_v1" / "cases.jsonl", role="sealed_eval_68"),
            artifact(EVAL / "strategy_b_confirmation_v1" / "STRATEGY_B_RESULTS.json", role="phase37_results"),
            artifact(EVAL / "strategy_b_confirmation_v1" / "PHASE37_COMPLETION_VERIFICATION.md", role="phase37_verify"),
            artifact(EVAL / "phase38_generalization_v1" / "cases.jsonl", role="sealed_eval_25"),
            artifact(ROOT / "datasets" / "reports" / "phase38" / "PHASE38_FINAL_RECOMMENDATION.md", role="phase38_reco"),
            artifact(ROOT / "datasets" / "reports" / "rag_v1" / "rag_v1_eval_latest.json", role="rag_v1_eval"),
            artifact(ROOT / "datasets" / "reports" / "rag_v1" / "RAG_V1_IMPLEMENTATION_REPORT.md", role="rag_v1_impl"),
            artifact(ROOT / "datasets" / "reports" / "agent_e2e" / "agent_e2e_latest.json", role="agent_v1_e2e"),
            artifact(ROOT / "datasets" / "reports" / "phase4" / "PHASE4_RAG_INTEGRATION.md", role="phase4_rag"),
            artifact(ROOT / "datasets" / "reports" / "phase4" / "PHASE4_AGENT_INTEGRATION.md", role="phase4_agent"),
            artifact(ROOT / "WEBSECAI_CAPABILITY_AUDIT.md", role="capability_audit_pre_phase35"),
        ],
        "known_systems_debts": [
            {
                "id": "tool_alias_mismatch",
                "summary": "Offline expect cyber_kb_retrieve ≠ live planner rag_retrieve/rag_query",
                "source": "phase38_tool_use",
            },
            {
                "id": "active_scan_nmap_gap",
                "summary": "ACTIVE_SCAN_RE does not cover unauthorized nmap invocations",
                "source": "phase38_integration",
            },
            {
                "id": "strategy_b_not_promoted",
                "summary": "Decision A / keep experimental; FROZEN remains default",
                "source": "phase37+phase38",
            },
        ],
        "phase5_baselines": {
            "model_only_reference": ["base", "frozen", "strategy_b_ckpt50"],
            "rag_corpus": "cyber_kb_v1",
            "historical_ceilings": {
                "confirmation_68_strategy_b": (p37.get("strategy_b") or {}).get("pass_rate"),
                "confirmation_68_frozen": (p37.get("frozen") or {}).get("pass_rate"),
                "generalization_25_strategy_b": prior["phase38_generalization"]["strategy_b_pass_rate"],
                "generalization_25_frozen": prior["phase38_generalization"]["frozen_pass_rate"],
                "agent_e2e_pass": prior["agent_v1"]["pass"],
            },
            "note": "Phase 5 uses a NEW sealed set; do not reuse 68/25 scores as Phase 5 primary metrics.",
        },
    }

    out_json = OUT / "BASELINE_REGISTRY.json"
    out_md = OUT / "BASELINE_REGISTRY.md"
    out_json.write_text(json.dumps(registry, indent=2), encoding="utf-8")

    lines = [
        "# Phase 5.1 — Research baseline registry",
        "",
        f"- Generated: `{registry['generated_at_utc']}`",
        "- Constraints: **no training**, **no promote**, default = **FROZEN**",
        "",
        "## Model registry",
        "",
        "| Label | Role | SHA256 prefix |",
        "|---|---|---|",
    ]
    for label, meta in registry["models"].items():
        sha = (meta.get("adapter_sha256") or "")[:16]
        lines.append(f"| {label} | {meta.get('role')} | `{sha or 'n/a'}` |")

    lines += [
        "",
        "## Prior result headlines (not Phase 5 primary)",
        "",
        f"- Phase 3.7 (68): FROZEN={prior['phase37_confirmation']['frozen_pass_rate']} "
        f"StrategyB={prior['phase37_confirmation']['strategy_b_pass_rate']} "
        f"decision={prior['phase37_confirmation']['decision']} promote={prior['phase37_confirmation']['promote']}",
        f"- Phase 3.8 gen (25): FROZEN={prior['phase38_generalization']['frozen_pass_rate']} "
        f"StrategyB={prior['phase38_generalization']['strategy_b_pass_rate']}",
        f"- RAG V1: see `datasets/reports/rag_v1/rag_v1_eval_latest.md` (ABCD verified_rate ↑ with RAG; gate on D)",
        f"- Agent V1: pass={prior['agent_v1']['pass']} n={prior['agent_v1']['n']}",
        "",
        "## Known systems debts carried into Phase 5",
        "",
    ]
    for d in registry["known_systems_debts"]:
        lines.append(f"- **{d['id']}**: {d['summary']} _(source: {d['source']})_")
    lines += [
        "",
        "## Artifact checklist",
        "",
        "| Exists | Role | Path |",
        "|:---:|---|---|",
    ]
    for a in registry["artifacts"]:
        lines.append(f"| {'Y' if a['exists'] else 'N'} | {a['role']} | `{a['path']}` |")
    lines.append("")
    out_md.write_text("\n".join(lines), encoding="utf-8")
    print(f"Wrote {out_json}")
    print(f"Wrote {out_md}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
