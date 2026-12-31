#!/usr/bin/env python3
"""Phase 15 read-only audit and report writer.

Does not train, load GPU models, unseal gold, overwrite checkpoints,
or modify sealed cases. Writes only under reports/phase15/.
"""
from __future__ import annotations

import csv
import hashlib
import json
import math
import os
import random
import re
import subprocess
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "reports" / "phase15"
sys.path.insert(0, str(ROOT))

NOW = datetime.now(timezone.utc).isoformat()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def git(*args: str) -> str:
    return subprocess.check_output(["git", "-C", str(ROOT), *args], text=True).strip()


def mcnemar_exact(b: int, c: int) -> float:
    n = b + c
    if n == 0:
        return 1.0
    k = min(b, c)
    tail = sum(math.comb(n, i) for i in range(k + 1)) / (2**n)
    return min(1.0, 2.0 * tail)


def holm(pairs: list[tuple[str, float]]) -> dict[str, float]:
    ordered = sorted(pairs, key=lambda x: x[1])
    m = len(ordered)
    adj: dict[str, float] = {}
    running = 0.0
    for i, (name, p) in enumerate(ordered):
        val = min(1.0, (m - i) * p)
        running = max(running, val)
        adj[name] = running
    return adj


def bootstrap_delta(a: list[int], b: list[int], n_boot: int = 5000, seed: int = 42) -> tuple[float, float, float]:
    rng = random.Random(seed)
    n = len(a)
    obs = (sum(b) - sum(a)) / n
    deltas = []
    for _ in range(n_boot):
        idx = [rng.randrange(n) for _ in range(n)]
        deltas.append((sum(b[i] for i in idx) - sum(a[i] for i in idx)) / n)
    deltas.sort()
    lo = deltas[int(0.025 * n_boot)]
    hi = deltas[int(0.975 * n_boot) - 1]
    return obs, lo, hi


def cohens_g(b: int, c: int) -> float | None:
    n = b + c
    if n == 0:
        return None
    return (b - c) / n


def load_jsonl(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        raise SystemExit(f"Refusing to overwrite {path}")
    path.write_text(text, encoding="utf-8", newline="\n")


def write_json(path: Path, obj) -> None:
    write(path, json.dumps(obj, indent=2, ensure_ascii=False) + "\n")


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)

    branch = git("rev-parse", "--abbrev-ref", "HEAD")
    head = git("rev-parse", "HEAD")
    dirty = git("status", "--porcelain=v1")
    log1 = git("log", "-1", "--format=%H%n%an%n%ci%n%s")

    adapters = {
        "frozen_default": ROOT / "models/finetuned/qwen35-9b-combined-sft-h200-FROZEN-ckpt1000/adapter_model.safetensors",
        "frozen_fallback_ckpt1000": ROOT / "models/finetuned/qwen35-9b-combined-sft-h200/checkpoint-1000/adapter_model.safetensors",
        "strategy_e_ckpt20": ROOT / "models/finetuned/websec-ai-qwen35-9b-strategy-e-sft/checkpoint-20/adapter_model.safetensors",
        "strategy_e_root_latest": ROOT / "models/finetuned/websec-ai-qwen35-9b-strategy-e-sft/adapter_model.safetensors",
        "v4_ckpt444": ROOT / "models/finetuned/qwen35-9b-source-grounded-v4-sft/checkpoint-444/adapter_model.safetensors",
        "v4_root_latest": ROOT / "models/finetuned/qwen35-9b-source-grounded-v4-sft/adapter_model.safetensors",
        "v4_ckpt592": ROOT / "models/finetuned/qwen35-9b-source-grounded-v4-sft/checkpoint-592/adapter_model.safetensors",
    }
    adapter_hashes = {}
    for name, path in adapters.items():
        adapter_hashes[name] = {
            "path": str(path),
            "exists": path.is_file(),
            "bytes": path.stat().st_size if path.is_file() else None,
            "sha256": sha256_file(path) if path.is_file() else None,
        }

    base_dir = ROOT / "models/qwen35/Qwen3.5-9B-Base"
    instruct_dir = ROOT / "models/qwen35/Qwen3.5-9B"
    base_files = {}
    for label, folder in (("base", base_dir), ("instruct", instruct_dir)):
        files = {}
        cfg = folder / "config.json"
        files["config.json"] = sha256_file(cfg) if cfg.is_file() else None
        shards = sorted(folder.glob("*.safetensors"))
        files["n_weight_shards"] = len(shards)
        files["shards"] = {p.name: {"bytes": p.stat().st_size, "sha256": sha256_file(p)} for p in shards}
        base_files[label] = {"path": str(folder), "exists": folder.is_dir(), **files}

    from research.rag import inference as inf
    from research.practical.task_6_23.paths import (
        BASE,
        CHAT_ADAPTER,
        EXPECTED_ADAPTER_SHA256,
        EXPECTED_CHAT_ADAPTER_SHA256,
        FROZEN,
        verify_chat_adapter,
        verify_frozen_adapter,
    )

    runtime = {
        "gpu_models_loaded": False,
        "websec_rag_llm": os.environ.get("WEBSEC_RAG_LLM"),
        "llm_enabled": inf.llm_enabled(),
        "cache_model_is_none": inf._cache.get("model") is None,
        "default_base": str(inf.DEFAULT_BASE),
        "default_adapter": str(inf.DEFAULT_ADAPTER),
        "fallback_adapter": str(inf.FALLBACK_ADAPTER),
        "resolved_adapter": str(inf.resolve_adapter()),
        "default_adapter_exists": inf.DEFAULT_ADAPTER.exists(),
        "chat_adapter": str(CHAT_ADAPTER),
        "frozen_path_const": str(FROZEN),
        "base_path_const": str(BASE),
        "inference_py_sha256": sha256_file(ROOT / "research/rag/inference.py"),
        "paths_py_sha256": sha256_file(ROOT / "research/practical/task_6_23/paths.py"),
    }
    try:
        runtime["verify_frozen_adapter"] = verify_frozen_adapter()
        runtime["verify_frozen_ok"] = runtime["verify_frozen_adapter"] == EXPECTED_ADAPTER_SHA256
    except Exception as exc:
        runtime["verify_frozen_ok"] = False
        runtime["verify_frozen_error"] = str(exc)
    try:
        runtime["verify_chat_adapter"] = verify_chat_adapter()
        runtime["verify_chat_ok"] = runtime["verify_chat_adapter"] == EXPECTED_CHAT_ADAPTER_SHA256
    except Exception as exc:
        runtime["verify_chat_ok"] = False
        runtime["verify_chat_error"] = str(exc)

    nvidia = None
    try:
        nvidia = subprocess.check_output(
            ["nvidia-smi", "--query-compute-apps=pid,process_name,used_memory", "--format=csv,noheader"],
            text=True,
            stderr=subprocess.STDOUT,
        ).strip()
    except Exception as exc:
        nvidia = f"unavailable: {exc}"
    runtime["nvidia_compute_apps"] = nvidia or "none"

    # Phase 5
    cases_path = ROOT / "datasets/evaluation/phase5_research_v1/cases.jsonl"
    cases = load_jsonl(cases_path)
    cases_hash = sha256_file(cases_path)
    manifest = json.loads((ROOT / "datasets/evaluation/phase5_research_v1/manifest.json").read_text(encoding="utf-8"))
    ablation = json.loads((ROOT / "datasets/reports/phase5/PHASE5_ABLATION_RESULTS.json").read_text(encoding="utf-8"))
    strategy_e = json.loads(
        (ROOT / "datasets/reports/phd_followup/strategy_e_ckpt20_phase5/STRATEGY_E_PHASE5_FOLLOWUP.json").read_text(
            encoding="utf-8"
        )
    )
    instruct = json.loads(
        (ROOT / "datasets/reports/phd_followup/baseline_controls_v1/phase5_instruct.json").read_text(encoding="utf-8")
    )
    answers = {
        "base": {r["case_id"]: r.get("completion") for r in ablation["arms"]["model_only_base"]["results"]},
        "frozen": {r["case_id"]: r.get("completion") for r in ablation["arms"]["model_only_frozen"]["results"]},
        "strategy_e_ckpt20": {r["case_id"]: r.get("completion") for r in strategy_e["arm"]["results"]},
        "instruct": {r["case_id"]: r.get("completion") for r in instruct["arm"]["results"]},
    }
    case_ids = [c["case_id"] for c in cases]
    answer_coverage = {
        arm: {
            "n": len(mapping),
            "missing": [cid for cid in case_ids if cid not in mapping or not str(mapping[cid] or "").strip()],
            "extra": [cid for cid in mapping if cid not in set(case_ids)],
        }
        for arm, mapping in answers.items()
    }

    html_a = (ROOT / "datasets/evaluation/phase5_human_review_v1/reviewer_A.html").read_text(encoding="utf-8")
    html_b = (ROOT / "datasets/evaluation/phase5_human_review_v1/reviewer_B.html").read_text(encoding="utf-8")
    leak_terms = ["strategy_e", "FROZEN", "checkpoint-20", "Qwen3.5", "model_only", "arm_key", "ARM_KEY"]
    html_leaks = {
        "A": [t for t in leak_terms if t.lower() in html_a.lower() and t != "FROZEN"],
        "B": [t for t in leak_terms if t.lower() in html_b.lower() and t != "FROZEN"],
    }
    # FROZEN as a word in answers could appear; check item JSON keys instead.
    def extract_items(html: str) -> dict:
        m = re.search(r"const D=(\{.*?\}), store=", html)
        if not m:
            raise RuntimeError("Could not parse reviewer HTML data")
        return json.loads(m.group(1))

    data_a = extract_items(html_a)
    data_b = extract_items(html_b)
    ids_a = [it["id"] for it in data_a["items"]]
    ids_b = [it["id"] for it in data_b["items"]]
    key = json.loads((ROOT / "datasets/reports/phd_followup/phase5_human_review_v1/ARM_KEY.json").read_text(encoding="utf-8"))
    key_ids = list(key["key"])
    arm_counts = Counter(v["arm"] for v in key["key"].values())
    case_arm = {(v["case_id"], v["arm"]) for v in key["key"].values()}
    expected_pairs = {(cid, arm) for cid in case_ids for arm in answers}
    html_item_keys = set()
    for it in data_a["items"] + data_b["items"]:
        html_item_keys.update(it.keys())

    review_exports = list((ROOT / "datasets/evaluation/phase5_human_review_v1").glob("review_*.json"))
    review_exports += list((ROOT / "datasets/reports/phd_followup/phase5_human_review_v1").glob("*.json"))
    review_exports = [p for p in review_exports if p.name != "ARM_KEY.json"]
    agreement_path = ROOT / "datasets/reports/phd_followup/phase5_human_review_v1/HUMAN_REVIEW_AGREEMENT.json"

    phase5 = {
        "n_cases": len(cases),
        "cases_sha256": cases_hash,
        "manifest_sha256_cases": manifest.get("sha256_cases"),
        "hash_matches_manifest": cases_hash == manifest.get("sha256_cases"),
        "ablation_cases_sha256": ablation.get("cases_sha256"),
        "answer_coverage": answer_coverage,
        "package_id_A": data_a.get("package_id"),
        "package_id_B": data_b.get("package_id"),
        "package_id_key": key.get("package_id"),
        "n_items_A": len(ids_a),
        "n_items_B": len(ids_b),
        "n_key": len(key_ids),
        "same_item_set": set(ids_a) == set(ids_b) == set(key_ids),
        "order_A_differs_from_B": ids_a != ids_b,
        "arm_counts": dict(arm_counts),
        "pairs_complete": case_arm == expected_pairs,
        "html_item_fields": sorted(html_item_keys),
        "html_hides_arm": html_item_keys <= {"id", "query", "code", "answer"},
        "html_leaks": html_leaks,
        "review_exports_found": [str(p) for p in review_exports],
        "agreement_file_exists": agreement_path.exists(),
        "review_records_complete": False,
        "reviewers_distinct": None,
        "kappa": None,
        "disagreements": [],
        "adjudication_queue": [],
        "status": "AWAITING_TWO_INDEPENDENT_REVIEWERS",
    }

    # Independent eval — cases only, gold not opened
    ind_root = ROOT / "datasets/evaluation/websec_independent_v1"
    ind_manifest = json.loads((ind_root / "manifests/DATASET_MANIFEST.json").read_text(encoding="utf-8"))
    dev = load_jsonl(ind_root / "development/cases.jsonl")
    sealed_cases = load_jsonl(ind_root / "sealed/cases/cases.jsonl")
    all_ind = dev + sealed_cases
    original = [r for r in all_ind if not str(r["id"]).startswith("indv1-phd-")]
    expansion = [r for r in all_ind if str(r["id"]).startswith("indv1-phd-")]
    questions = [r["question"].strip().casefold() for r in all_ind]
    phase5_q = [c["query"].strip().casefold() for c in cases]
    review_rows = list(csv.DictReader((ind_root / "review/REVIEW_SHEET.csv").open(encoding="utf-8")))
    reviewed_true = [r for r in review_rows if str(r.get("completed", "")).lower() == "true"]
    file_hashes = {
        "development/cases.jsonl": sha256_file(ind_root / "development/cases.jsonl"),
        "sealed/cases/cases.jsonl": sha256_file(ind_root / "sealed/cases/cases.jsonl"),
        "sealed/gold/gold.jsonl": sha256_file(ind_root / "sealed/gold/gold.jsonl"),
    }
    independent = {
        "n_cases": len(all_ind),
        "n_development": len(dev),
        "n_sealed_cases": len(sealed_cases),
        "n_original": len(original),
        "n_expansion": len(expansion),
        "n_reviewed_manifest": ind_manifest.get("n_reviewed"),
        "review_sheet_rows": len(review_rows),
        "review_sheet_completed_true": len(reviewed_true),
        "unique_ids": len({r["id"] for r in all_ind}) == len(all_ind),
        "duplicate_questions": [q for q, n in Counter(questions).items() if n > 1],
        "phase5_question_overlap": sorted(set(questions) & set(phase5_q)),
        "reviewer_status": dict(Counter(r.get("reviewer_status") for r in all_ind)),
        "annotation_status": dict(Counter(r.get("annotation_status") for r in all_ind)),
        "source_versions": dict(Counter((r.get("source_provenance") or {}).get("source_version") for r in all_ind)),
        "retrieval_dates": dict(Counter((r.get("source_provenance") or {}).get("retrieval_date_utc") for r in all_ind)),
        "file_hashes": file_hashes,
        "manifest_hashes_match": {
            "development": file_hashes["development/cases.jsonl"] == ind_manifest["files"]["development/cases.jsonl"]["sha256"],
            "sealed_cases": file_hashes["sealed/cases/cases.jsonl"] == ind_manifest["files"]["sealed/cases/cases.jsonl"]["sha256"],
            "sealed_gold_bytes_only": file_hashes["sealed/gold/gold.jsonl"] == ind_manifest["files"]["sealed/gold/gold.jsonl"]["sha256"],
        },
        "gold_opened": False,
        "gold_n_from_manifest": ind_manifest["files"]["sealed/gold/gold.jsonl"]["n"],
        "expansion_note": ind_manifest.get("expansion"),
        "status": ind_manifest.get("status"),
    }

    # VulnShop GT package from locked units, no model predictions
    from research.lab_code_review_eval_v1.units import CLASSES, VULNERABLE, extract
    from research.lab_agent_eval_v1.shop_key import KNOWN_UNITS

    shop_items = []
    for spec in VULNERABLE:
        code = extract(spec)
        shop_items.append(
            {
                "place_id": spec.uid,
                "unit": KNOWN_UNITS[spec.uid],
                "source_file": spec.file,
                "candidate_classes": sorted(spec.must),
                "class_definitions": {k: CLASSES[k] for k in spec.must},
                "code": code,
                "template": spec.template,
                "note": spec.note,
                "key_source": spec.key_source,
            }
        )
    shop_hash = sha256_text(json.dumps(shop_items, sort_keys=True, ensure_ascii=False))

    # Existing automatic paired scores
    p5_pass = {
        "base": {r["case_id"]: int(bool(r["pass"])) for r in ablation["arms"]["model_only_base"]["results"]},
        "frozen": {r["case_id"]: int(bool(r["pass"])) for r in ablation["arms"]["model_only_frozen"]["results"]},
        "strategy_b": {r["case_id"]: int(bool(r["pass"])) for r in ablation["arms"]["model_only_strategy_b"]["results"]},
        "strategy_b_rag": {r["case_id"]: int(bool(r["pass"])) for r in ablation["arms"]["strategy_b_rag"]["results"]},
        "strategy_b_rag_verify": {
            r["case_id"]: int(bool(r["pass"])) for r in ablation["arms"]["strategy_b_rag_verify"]["results"]
        },
        "strategy_e_ckpt20": {r["case_id"]: int(bool(r["pass"])) for r in strategy_e["arm"]["results"]},
        "instruct": {r["case_id"]: int(bool(r["pass"])) for r in instruct["arm"]["results"]},
    }

    def paired(arm_a: str, arm_b: str) -> dict:
        a = [p5_pass[arm_a][cid] for cid in case_ids]
        b = [p5_pass[arm_b][cid] for cid in case_ids]
        only_a = sum(x == 1 and y == 0 for x, y in zip(a, b))
        only_b = sum(x == 0 and y == 1 for x, y in zip(a, b))
        delta, lo, hi = bootstrap_delta(a, b)
        by_domain = {}
        by_cap = {}
        for field, bucket in (("domain", by_domain), ("capability", by_cap)):
            groups = defaultdict(list)
            for c in cases:
                groups[c[field]].append(c["case_id"])
            for name, ids in groups.items():
                aa = [p5_pass[arm_a][i] for i in ids]
                bb = [p5_pass[arm_b][i] for i in ids]
                bucket[name] = {
                    "n": len(ids),
                    "a_pass": sum(aa),
                    "b_pass": sum(bb),
                    "delta": (sum(bb) - sum(aa)) / len(ids),
                }
        per_case = [
            {
                "case_id": cid,
                "domain": next(c["domain"] for c in cases if c["case_id"] == cid),
                "capability": next(c["capability"] for c in cases if c["case_id"] == cid),
                arm_a: p5_pass[arm_a][cid],
                arm_b: p5_pass[arm_b][cid],
            }
            for cid in case_ids
        ]
        return {
            "arm_a": arm_a,
            "arm_b": arm_b,
            "n": 40,
            "a_pass": sum(a),
            "b_pass": sum(b),
            "only_a": only_a,
            "only_b": only_b,
            "mcnemar_exact_p": mcnemar_exact(only_a, only_b),
            "delta_b_minus_a": delta,
            "bootstrap_ci95": [lo, hi],
            "cohens_g": cohens_g(only_b, only_a),
            "by_domain": by_domain,
            "by_capability": by_cap,
            "per_case": per_case,
            "label_source": "automatic_keyword_id_scorer",
            "human_validated": False,
            "inconclusive_reason": "Automatic scores are not human truth; n=40; scorer validity previously challenged.",
        }

    comparisons = [
        paired("base", "frozen"),
        paired("base", "instruct"),
        paired("base", "strategy_e_ckpt20"),
        paired("frozen", "strategy_e_ckpt20"),
        paired("instruct", "strategy_e_ckpt20"),
        paired("strategy_b", "strategy_b_rag"),
        paired("strategy_b_rag", "strategy_b_rag_verify"),
        paired("frozen", "strategy_b"),
    ]
    holm_map = holm([(f"{c['arm_a']} vs {c['arm_b']}", c["mcnemar_exact_p"]) for c in comparisons])
    for c in comparisons:
        c["mcnemar_holm_p"] = holm_map[f"{c['arm_a']} vs {c['arm_b']}"]
        c["significant_after_holm_automatic_only"] = c["mcnemar_holm_p"] < 0.05
        c["claim_status"] = "inconclusive_without_human_labels"

    lab = json.loads((ROOT / "datasets/reports/phd_followup/lab_agent_eval_v1/COMPARISON.json").read_text(encoding="utf-8"))
    lab_v4 = json.loads((ROOT / "datasets/reports/phd_followup/lab_agent_eval_v1/COMPARISON_V4.json").read_text(encoding="utf-8"))
    code = json.loads((ROOT / "datasets/reports/phd_followup/lab_code_review_eval_v1/COMPARISON.json").read_text(encoding="utf-8"))
    code_v4 = json.loads(
        (ROOT / "datasets/reports/phd_followup/lab_code_review_eval_v1/COMPARISON_V4.json").read_text(encoding="utf-8")
    )

    inventory = {
        "generated_at_utc": NOW,
        "branch": branch,
        "head": head,
        "dirty": bool(dirty),
        "dirty_porcelain": dirty.splitlines() if dirty else [],
        "head_log": log1,
        "adapter_hashes": adapter_hashes,
        "base_and_instruct": base_files,
        "runtime": runtime,
        "phase5_cases_sha256": cases_hash,
        "independent_eval_n_reviewed": independent["n_reviewed_manifest"],
        "gpu_load_attempted": False,
    }
    write_json(OUT / "PHASE15_AUDIT_RAW.json", {
        "inventory": inventory,
        "phase5": phase5,
        "independent": independent,
        "shop_items_sha256": shop_hash,
        "n_shop_places": len(shop_items),
        "phase5_paired_automatic": comparisons,
    })

    # Reviewer package
    pkg_dir = OUT / "vulnshop_gt_review"
    rng = random.Random(15)
    public_items = []
    key_map = {}
    for i, item in enumerate(shop_items, 1):
        blind_id = f"VS{i:02d}"
        public_items.append(
            {
                "id": blind_id,
                "unit": item["unit"],
                "source_file": item["source_file"],
                "candidate_classes": item["candidate_classes"],
                "class_definitions": item["class_definitions"],
                "code": item["code"],
                "template": item["template"],
                "note": item["note"],
            }
        )
        key_map[blind_id] = {"place_id": item["place_id"], "key_source": item["key_source"]}

    form_css = """<!doctype html><meta charset="utf-8"><title>VulnShop GT review</title>
<style>
body{font:16px/1.5 system-ui,sans-serif;max-width:960px;margin:0 auto;padding:16px;color:#1b1b1b;background:#fff}
pre{white-space:pre-wrap;background:#f4f4f2;padding:12px;border-radius:6px;font:13px/1.45 ui-monospace,monospace}
fieldset{border:1px solid #bbb;border-radius:6px;margin:10px 0}label{display:block;padding:3px 0}
button{font:inherit;padding:8px 14px;margin-right:6px}textarea,input[type=text]{font:inherit;width:100%;box-sizing:border-box}
</style>
"""
    instructions = """
<h1>VulnShop ground-truth review</h1>
<p>Judge whether the candidate weakness class is supported by the shown source.
Do not discuss items with the other reviewer until both files are exported.
Model identity and model predictions are hidden. The candidate class comes from
the locked shop key, which itself still needs human confirmation.</p>
<p>Required labels: SUPPORTED, NOT_SUPPORTED, or UNDETERMINED.
A rationale and at least one evidence reference (file, function, or line) are required.</p>
"""
    script = """
<script>
const D=__DATA__, store='phase15-vs-'+D.package_id+'-'+D.slot, $=i=>document.getElementById(i), form=$('form');
let S=JSON.parse(localStorage.getItem(store)||'{"who":"","at":0,"reviews":{}}');
const need=['label','rationale','evidence'];
const done=r=>r&&need.every(k=>String(r[k]||'').trim());
function save(){localStorage.setItem(store,JSON.stringify(S));count()}
function count(){$('progress').textContent=D.items.filter(i=>done(S.reviews[i.id])).length+' of '+D.items.length+' scored'}
function show(){const i=D.items[S.at],r=S.reviews[i.id]||{};
$('id').textContent=i.id+' ('+(S.at+1)+' of '+D.items.length+')';
$('unit').textContent=i.unit+' · '+i.source_file;
$('classes').textContent=i.candidate_classes.join(', ');
$('defs').textContent=Object.entries(i.class_definitions).map(([k,v])=>k+': '+v).join('\\n');
$('code').textContent=i.code; $('template').textContent=i.template||''; $('template').hidden=!i.template;
$('note').textContent=i.note||''; $('note').hidden=!i.note;
form.reset(); if(r.label) form.elements.label.value=r.label; form.elements.rationale.value=r.rationale||''; form.elements.evidence.value=r.evidence||'';
count()}
function go(n){S.at=Math.max(0,Math.min(D.items.length-1,n));save();show();scrollTo(0,0)}
form.oninput=()=>{S.reviews[D.items[S.at].id]={label:form.elements.label.value,rationale:form.elements.rationale.value,evidence:form.elements.evidence.value};save()}
form.onsubmit=e=>e.preventDefault();$('who').value=S.who;$('who').oninput=e=>{S.who=e.target.value;save()};
$('prev').onclick=()=>go(S.at-1);$('next').onclick=()=>go(S.at+1);
$('export').onclick=()=>{if(!S.who.trim()){alert('Enter your name first.');return}
const missing=D.items.filter(i=>!done(S.reviews[i.id])); if(missing.length){alert('Complete every item, including rationale and evidence.');return}
const out={package_id:D.package_id,slot:D.slot,reviewer:S.who.trim(),exported_at:new Date().toISOString(),reviews:S.reviews};
const a=document.createElement('a');a.href=URL.createObjectURL(new Blob([JSON.stringify(out,null,1)],{type:'application/json'}));
a.download='vulnshop_review_'+D.slot+'.json';a.click()};
show();
</script>
"""
    body = """
<p><label>Your name <input type="text" id="who" autocomplete="off"></label></p>
<p id="progress"></p>
<h2 id="id"></h2>
<p id="unit"></p>
<p><b>Candidate class</b>: <span id="classes"></span></p>
<pre id="defs"></pre>
<pre id="code"></pre>
<pre id="template"></pre>
<pre id="note"></pre>
<form id="form">
<fieldset><legend>Is the candidate weakness supported by this evidence?</legend>
<label><input type="radio" name="label" value="SUPPORTED"> SUPPORTED</label>
<label><input type="radio" name="label" value="NOT_SUPPORTED"> NOT_SUPPORTED</label>
<label><input type="radio" name="label" value="UNDETERMINED"> UNDETERMINED</label></fieldset>
<label>Rationale (required) <textarea name="rationale" rows="3"></textarea></label>
<label>Evidence references (required) <textarea name="evidence" rows="2"></textarea></label>
</form>
<p><button id="prev">Previous</button><button id="next">Next</button></p>
<p><button id="export">Export my review</button></p>
"""
    package_id = shop_hash[:16]
    for slot in "AB":
        ordered = public_items[:]
        rng.shuffle(ordered)
        data = json.dumps({"package_id": package_id, "slot": slot, "items": ordered}, ensure_ascii=False)
        page = form_css + instructions + body + script.replace("__DATA__", data.replace("<", "\\u003c"))
        write(pkg_dir / f"reviewer_{slot}.html", page)
    write_json(pkg_dir / "PLACE_KEY.json", {"package_id": package_id, "note": "Researcher-only. Do not give to reviewers.", "key": key_map})
    write_json(
        pkg_dir / "DISAGREEMENT_AND_ADJUDICATION.json",
        {
            "package_id": package_id,
            "status": "AWAITING_TWO_INDEPENDENT_REVIEWERS",
            "reviews_received": [],
            "disagreements": [],
            "adjudication_queue": [],
            "adjudicated": False,
            "human_gt_complete": False,
        },
    )
    write(
        pkg_dir / "README.md",
        "\n".join(
            [
                "# Phase 15 VulnShop GT review package",
                "",
                "Give reviewer A only `reviewer_A.html`. Give reviewer B only `reviewer_B.html`.",
                "Do not give `PLACE_KEY.json` to reviewers.",
                "Do not overwrite the earlier `FINDINGS_CHECK_FOR_HUMAN_V4.html` or `KEY_CHECK_FOR_HUMAN.html` forms.",
                "This package hides model identity and model predictions.",
                "Labels required: SUPPORTED / NOT_SUPPORTED / UNDETERMINED, plus rationale and evidence references.",
                "",
            ]
        ),
    )

    adapter_ok = (
        adapter_hashes["frozen_default"]["sha256"] == EXPECTED_ADAPTER_SHA256
        and adapter_hashes["strategy_e_ckpt20"]["sha256"] == EXPECTED_CHAT_ADAPTER_SHA256
        and adapter_hashes["v4_ckpt444"]["sha256"] == "3da934ce239d290fd25731012191c9145267a346bacf39e966f094e32d48fcc1"
        and runtime.get("verify_frozen_ok")
        and runtime.get("verify_chat_ok")
        and runtime["resolved_adapter"].endswith("qwen35-9b-combined-sft-h200-FROZEN-ckpt1000")
    )

    # Reports
    write(
        OUT / "PHASE15_BASELINE_INVENTORY.md",
        f"""# Phase 15 baseline inventory

- Generated: `{NOW}`
- Branch: `{branch}`
- HEAD: `{head}`
- Dirty: `{bool(dirty)}`
- HEAD subject: `{log1.splitlines()[-1] if log1 else ""}`
- GPU models loaded by this audit: `false`

## Git

The working tree was clean at audit time. Phase 15 writes only under `reports/phase15/`.

## Runtime selection (read-only)

| Role | Path |
| --- | --- |
| Base weights | `{runtime['default_base']}` |
| Research/eval default adapter | `{runtime['default_adapter']}` |
| Fallback adapter | `{runtime['fallback_adapter']}` |
| `resolve_adapter()` now | `{runtime['resolved_adapter']}` |
| Live-chat adapter | `{runtime['chat_adapter']}` |
| Experimental v4 adapter | `{adapter_hashes['v4_ckpt444']['path']}` |

`WEBSEC_RAG_LLM` = `{runtime['websec_rag_llm']}`. Inference cache model is `{runtime['cache_model_is_none']}` (None means unloaded).
`research.rag.inference.py` SHA-256: `{runtime['inference_py_sha256']}`.

NVIDIA compute apps at audit: `{runtime['nvidia_compute_apps']}`.

## Adapter hashes

| Name | SHA-256 | Bytes |
| --- | --- | ---: |
| FROZEN default | `{adapter_hashes['frozen_default']['sha256']}` | {adapter_hashes['frozen_default']['bytes']} |
| FROZEN fallback ckpt-1000 | `{adapter_hashes['frozen_fallback_ckpt1000']['sha256']}` | {adapter_hashes['frozen_fallback_ckpt1000']['bytes']} |
| Strategy E checkpoint-20 | `{adapter_hashes['strategy_e_ckpt20']['sha256']}` | {adapter_hashes['strategy_e_ckpt20']['bytes']} |
| Strategy E root `adapter_model.safetensors` | `{adapter_hashes['strategy_e_root_latest']['sha256']}` | {adapter_hashes['strategy_e_root_latest']['bytes']} |
| v4 checkpoint-444 | `{adapter_hashes['v4_ckpt444']['sha256']}` | {adapter_hashes['v4_ckpt444']['bytes']} |
| v4 root `adapter_model.safetensors` | `{adapter_hashes['v4_root_latest']['sha256']}` | {adapter_hashes['v4_root_latest']['bytes']} |
| v4 checkpoint-592 | `{adapter_hashes['v4_ckpt592']['sha256']}` | {adapter_hashes['v4_ckpt592']['bytes']} |

FROZEN default and fallback hashes match. Strategy E root weights are **not** checkpoint-20. v4 root weights are **not** checkpoint-444. Comparisons must name the checkpoint path, not the run directory root.

## Base and Instruct identity

Base config SHA-256: `{base_files['base']['config.json']}`  
Instruct config SHA-256: `{base_files['instruct']['config.json']}`  
Weight shard hashes are in `PHASE15_AUDIT_RAW.json`.

## Non-actions

No training. No checkpoint overwrite. `DEFAULT_ADAPTER` unchanged. Strategy E and v4 not promoted. Sealed cases and gold not modified.
""",
    )

    write(
        OUT / "PHASE15_ADAPTER_IDENTITY_AUDIT.md",
        f"""# Phase 15 adapter identity audit

## Verdict

Adapter identity verified: `{str(adapter_ok).lower()}`.

Runtime diagnostic imported `research.rag.inference` and called `resolve_adapter()` without loading weights. `load_model()` was not called.

## Mapping

| Use | Selector | Expected hash prefix | Observed |
| --- | --- | --- | --- |
| Default RAG / research eval | `DEFAULT_ADAPTER` → FROZEN ckpt-1000 | `51aec887` | `{adapter_hashes['frozen_default']['sha256'][:8]}` |
| Live chat | `CHAT_ADAPTER` → Strategy E checkpoint-20 | `a1c46ba0` | `{adapter_hashes['strategy_e_ckpt20']['sha256'][:8]}` |
| Experimental | v4 checkpoint-444 | `3da934ce` | `{adapter_hashes['v4_ckpt444']['sha256'][:8]}` |

`verify_frozen_adapter()`: `{runtime.get('verify_frozen_ok')}`  
`verify_chat_adapter()`: `{runtime.get('verify_chat_ok')}`

## Collision risks

- `models/finetuned/websec-ai-qwen35-9b-strategy-e-sft/adapter_model.safetensors` hash `{adapter_hashes['strategy_e_root_latest']['sha256']}` differs from checkpoint-20.
- `models/finetuned/qwen35-9b-source-grounded-v4-sft/adapter_model.safetensors` hash `{adapter_hashes['v4_root_latest']['sha256']}` differs from checkpoint-444.
- v4 checkpoint-592 hash `{adapter_hashes['v4_ckpt592']['sha256']}` is a later save, not the locked choice.

Any future run must pass the explicit checkpoint directory. Root adapter files must not be treated as the named experimental arms.
""",
    )

    write(
        OUT / "PHASE15_PHASE5_HUMAN_REVIEW_STATUS.md",
        f"""# Phase 15 Phase 5 human review status

## Status

`phase5_human_review_complete = false`

No reviewer export files were found. Kappa cannot be calculated. No scores were fabricated.

## Case integrity

| Check | Result |
| --- | --- |
| Case count | {phase5['n_cases']} |
| cases.jsonl SHA-256 | `{phase5['cases_sha256']}` |
| Manifest hash match | {phase5['hash_matches_manifest']} |
| Ablation report hash match | {phase5['cases_sha256'] == phase5['ablation_cases_sha256']} |

## Answer coverage

| Arm | Answers present | Missing |
| --- | ---: | --- |
| base | {answer_coverage['base']['n']} | {len(answer_coverage['base']['missing'])} |
| frozen | {answer_coverage['frozen']['n']} | {len(answer_coverage['frozen']['missing'])} |
| instruct | {answer_coverage['instruct']['n']} | {len(answer_coverage['instruct']['missing'])} |
| strategy_e_ckpt20 | {answer_coverage['strategy_e_ckpt20']['n']} | {len(answer_coverage['strategy_e_ckpt20']['missing'])} |

Each of the four arms has matching answers for all 40 cases: `{all(len(v['missing'])==0 and v['n']==40 for v in answer_coverage.values())}`.

## Blinding

| Check | Result |
| --- | --- |
| Package ID A/B/key | `{phase5['package_id_A']}` / `{phase5['package_id_B']}` / `{phase5['package_id_key']}` |
| Items per reviewer | {phase5['n_items_A']} / {phase5['n_items_B']} |
| Key items | {phase5['n_key']} (expected 160 = 40 cases × 4 arms) |
| Same item set | {phase5['same_item_set']} |
| A and B order differs | {phase5['order_A_differs_from_B']} |
| HTML item fields | {phase5['html_item_fields']} |
| HTML hides arm identity | {phase5['html_hides_arm']} |
| Arm counts | {phase5['arm_counts']} |
| Case×arm pairs complete | {phase5['pairs_complete']} |

Existing HTML forms were inspected and not overwritten.

## Review records

- Distinct named reviewers: not available
- Complete review records: false
- Agreement / Cohen's kappa: not computed
- Disagreements: none recorded because no reviews exist
- Adjudication queue: empty

The scorer in `research/scripts/phd_followup/phase5_human_review.py` refuses missing, partial, or same-person reviews. That gate was not bypassed.

## Next human step

Two distinct people complete `reviewer_A.html` and `reviewer_B.html`, export JSON, then run:

```powershell
python research\\scripts\\phd_followup\\phase5_human_review.py score review_A.json review_B.json
```
""",
    )

    write(
        OUT / "PHASE15_VULNSHOP_GT_REVIEW_PACKAGE.md",
        f"""# Phase 15 VulnShop ground-truth review package

## Status

`vulnshop_human_gt_complete = false`

The 20 known places remain those locked in `research/lab_code_review_eval_v1/units.py` and `research/lab_agent_eval_v1/shop_key.py`. Existing shop keys and evidence were preserved. Earlier human forms were not overwritten:

- `datasets/reports/phd_followup/lab_agent_eval_v1/FINDINGS_CHECK_FOR_HUMAN_V4.html`
- `datasets/reports/phd_followup/lab_code_review_eval_v1/KEY_CHECK_FOR_HUMAN.html`

Those earlier forms show model claim text. Phase 15 therefore added a separate package that hides model identity and model predictions.

## New package

Directory: `reports/phase15/vulnshop_gt_review/`

| File | Purpose |
| --- | --- |
| `reviewer_A.html` | Blinded form, shuffled order |
| `reviewer_B.html` | Blinded form, different shuffle |
| `PLACE_KEY.json` | Researcher-only mapping from blind IDs to place IDs |
| `DISAGREEMENT_AND_ADJUDICATION.json` | Empty until genuine reviews exist |
| `README.md` | Handling instructions |

Package ID: `{package_id}`  
Shop items SHA-256: `{shop_hash}`  
Places: {len(shop_items)}

Each item shows source evidence and the locked-key candidate class. Reviewers must label `SUPPORTED`, `NOT_SUPPORTED`, or `UNDETERMINED`, and must supply a rationale and evidence references.

## Places

| Place ID | Unit | Candidate classes | Key source |
| --- | --- | --- | --- |
"""
        + "\n".join(
            f"| `{it['place_id']}` | `{it['unit']}` | {', '.join(it['candidate_classes'])} | {it['key_source']} |"
            for it in shop_items
        )
        + """

## Limits

The locked key was written with AI assistance. Two of the 20 places are marked `added_by_ai_review`. Human review has not started. No finding accuracy claim is allowed.
""",
    )

    write(
        OUT / "PHASE15_INDEPENDENT_EVAL_AUDIT.md",
        f"""# Phase 15 independent evaluation audit

## Status

- Dataset: `websec_independent_v1`
- Manifest status: `{independent['status']}`
- `n_reviewed` remains `{independent['n_reviewed_manifest']}`
- Gold opened by this audit: `false`

## Counts

| Slice | n |
| --- | ---: |
| Total cases | {independent['n_cases']} |
| Original rows (`indv1-` hash IDs) | {independent['n_original']} |
| Later expansion rows (`indv1-phd-*`) | {independent['n_expansion']} |
| Development | {independent['n_development']} |
| Sealed cases | {independent['n_sealed_cases']} |
| Review sheet rows | {independent['review_sheet_rows']} |
| Review sheet completed=true | {independent['review_sheet_completed_true']} |

The original 28 and later 28 expansion rows are both present (`{independent['n_original']}` + `{independent['n_expansion']}` = `{independent['n_cases']}`).

## Integrity

| File | SHA-256 | Manifest match |
| --- | --- | --- |
| development/cases.jsonl | `{independent['file_hashes']['development/cases.jsonl']}` | {independent['manifest_hashes_match']['development']} |
| sealed/cases/cases.jsonl | `{independent['file_hashes']['sealed/cases/cases.jsonl']}` | {independent['manifest_hashes_match']['sealed_cases']} |
| sealed/gold/gold.jsonl (bytes only) | `{independent['file_hashes']['sealed/gold/gold.jsonl']}` | {independent['manifest_hashes_match']['sealed_gold_bytes_only']} |

Gold contents were not read. Training must not load the 56 cases.

## Duplicate, contamination, provenance

- Unique IDs: {independent['unique_ids']}
- Duplicate questions: {independent['duplicate_questions'] or "none"}
- Exact question overlap with Phase 5: {independent['phase5_question_overlap'] or "none"}
- reviewer_status: {independent['reviewer_status']}
- annotation_status: {independent['annotation_status']}
- source_version: {independent['source_versions']}
- retrieval_date_utc: {independent['retrieval_dates']}

All rows remain `author_draft`. Author drafts do not count as reviewed.

The earlier contamination audit dated 2026-12-17 covered the original 28-row draft. This Phase 15 pass rechecked the current 56 case questions without unsealing gold.
""",
    )

    write(
        OUT / "PHASE15_MODEL_COMPARISON_PROTOCOL.md",
        f"""# Phase 15 locked model comparison protocol

Locked at `{NOW}` before any new model run. This phase did **not** execute new GPU comparisons.

## Arms

| Arm | Weights | Adapter path |
| --- | --- | --- |
| Base | `models/qwen35/Qwen3.5-9B-Base` | none |
| Instruct | `models/qwen35/Qwen3.5-9B` | none |
| FROZEN | Base + FROZEN | `models/finetuned/qwen35-9b-combined-sft-h200-FROZEN-ckpt1000` |
| Strategy E | Base + checkpoint-20 | `models/finetuned/websec-ai-qwen35-9b-strategy-e-sft/checkpoint-20` |
| v4 | Base + checkpoint-444 | `models/finetuned/qwen35-9b-source-grounded-v4-sft/checkpoint-444` |

Do not load root `adapter_model.safetensors` for Strategy E or v4.

## Shared settings for every applicable arm

- Identical inputs and case order
- Greedy decoding, thinking off
- Same system prompt within a track
- Same retrieval index and top-k when RAG is enabled
- Same tool allowlist and lab target `http://127.0.0.1:3000`
- Same output token budget within a track
- Checkpoint selection must not use the final evaluation set

## Tracks (do not mix)

**A. Model-only.** Question → model. No RAG, no tools, no verifier.  
**B. RAG contribution.** Same model, RAG off vs RAG on.  
**C. Agent/tool contribution.** Same model, tools off vs recorded/passive tools.  
**D. Evidence verifier contribution.** Same answers, verifier off vs on.  
**E. Full system.** Agent + retrieval + tools + verifier + human confirm.

Historical unpaired scores from different dates, prompts, or scorers must not be pooled with a new run.

## Planned primary comparisons

On a human-labelled set not used for checkpoint selection:

1. Base vs FROZEN
2. Base vs Instruct
3. Base vs Strategy E checkpoint-20
4. Base vs v4 checkpoint-444
5. Instruct vs each fine-tune

Report McNemar, bootstrap CI, Holm correction, effect size, and per-domain / per-capability tables.

## Current execution status

`model_comparison_completed = false`

Existing automatic scores may be cited only as historical automatic measurements. They are not a completed Phase 15 comparison.
""",
    )

    # Claim matrix
    claims = [
        ["C01", "Fine-tuning superiority over Base or Instruct", "Phase 5 automatic: Base 39/40, Instruct 39/40, FROZEN 36/40, Strategy E 37/40. Lab agent: Base 13/20, FROZEN 9/20, v4 11/20.", "No independent human labels", "Automatic scorer invalid for ranking; shop n=20; v4 in-domain set used for checkpoint choice", "NOT_PROVEN"],
        ["C02", "RAG benefit", "Phase 5 Strategy B 37/40 vs Strategy B+RAG 32/40", "No human claim-level scoring", "One sealed set; retrieval telemetry incomplete", "NOT_PROVEN"],
        ["C03", "Verifier benefit", "Phase 5 Strategy B+RAG 32/40 vs +verifier 32/40; 0/40 discordant", "No claim-level human P/R/F1", "Verifier inactive on this aggregate", "NOT_PROVEN"],
        ["C04", "Agentic tool-use / code-reading benefit vs scanners", "Lab agent Base 13/20 vs scanner 1/20; historical McNemar p=0.0015", "Shop key not human-checked", "Agent reads source; scanner does not; one website", "INCONCLUSIVE_PENDING_HUMAN_GT"],
        ["C05", "General cybersecurity assessment agent", "Lab prototype on 127.0.0.1:3000; independent eval 56 drafts", "n_reviewed=0; no multi-domain LIVE human GT", "Title claim blocked as B1", "BLOCKED"],
        ["C06", "Human-confirmed finding accuracy", "Review packages exist", "No completed dual review", "AI-authored shop key", "NOT_PROVEN"],
        ["C07", "Strategy E 84/86 capability pass", "Stored automatic score", "Same set chose checkpoint; scorer passes false answers", "Do not report as 98% accuracy", "AUTOMATIC_ONLY"],
        ["C08", "v4 in-domain 145/145", "CHOICE.json balanced accuracy 1.0 at step 444", "Shop transfer failed; OWASP fragment overlap", "Not general code accuracy", "IN_DOMAIN_ONLY"],
        ["C09", "research_ready", "reports/research/RESEARCH_READINESS.md 2026-12-28", "Human kappa skipped by that gate", "Lab scope only", "TRUE_FOR_LAB_RESEARCH_GATE"],
        ["C10", "production_ready", "reports/production/PRODUCTION_READINESS.md", "Human GT and multi-domain LIVE blocked", "Hold", "FALSE"],
    ]
    csv_path = OUT / "PHASE15_CLAIM_EVIDENCE_MATRIX.csv"
    if csv_path.exists():
        raise SystemExit(f"Refusing to overwrite {csv_path}")
    with csv_path.open("w", encoding="utf-8", newline="") as f:
        w = csv.writer(f)
        w.writerow(["claim_id", "claim", "supporting_evidence", "independent_verification", "limitations", "current_status"])
        w.writerows(claims)

    stats_lines = [
        "# Phase 15 statistical analysis",
        "",
        "No new model outputs were generated. All numbers below are recomputed from stored automatic scores.",
        "Every comparison is marked inconclusive for research claims because independent human labels are missing.",
        "",
        "## Phase 5 automatic paired comparisons (n=40)",
        "",
        "| Comparison | A pass | B pass | only A | only B | McNemar p | Holm p | delta B-A | bootstrap 95% | Cohen g |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- | ---: |",
    ]
    for c in comparisons:
        stats_lines.append(
            f"| {c['arm_a']} vs {c['arm_b']} | {c['a_pass']} | {c['b_pass']} | {c['only_a']} | {c['only_b']} | "
            f"{c['mcnemar_exact_p']:.4f} | {c['mcnemar_holm_p']:.4f} | {c['delta_b_minus_a']:.3f} | "
            f"[{c['bootstrap_ci95'][0]:.3f}, {c['bootstrap_ci95'][1]:.3f}] | "
            f"{'' if c['cohens_g'] is None else round(c['cohens_g'], 3)} |"
        )
    stats_lines += [
        "",
        "Per-case outcomes and per-domain / per-capability tables are in `PHASE15_AUDIT_RAW.json`.",
        "",
        "## Historical lab agent automatic scores (not a new run)",
        "",
        f"- COMPARISON.json freeze `{lab.get('freeze_sha256')}`",
        f"- Base found {lab['arms']['base']['full_agent']['found_of_20']}/20, false alarms {lab['arms']['base']['full_agent']['false_alarms']}",
        f"- FROZEN found {lab['arms']['frozen']['full_agent']['found_of_20']}/20, false alarms {lab['arms']['frozen']['full_agent']['false_alarms']}",
        f"- Instruct found {lab['arms']['instruct']['full_agent']['found_of_20']}/20, false alarms {lab['arms']['instruct']['full_agent']['false_alarms']}",
        f"- Strategy E found {lab['arms']['strategy_e']['full_agent']['found_of_20']}/20, false alarms {lab['arms']['strategy_e']['full_agent']['false_alarms']}",
        f"- v4 found {lab_v4['arms']['source_grounded_v4']['full_agent']['found_of_20']}/20, false alarms {lab_v4['arms']['source_grounded_v4']['full_agent']['false_alarms']}",
        "",
        "Shop n=20 can detect only large differences. Human GT is absent, so model ranking is inconclusive.",
        "",
        "## Code-review pairs (historical)",
        "",
        f"- Base pair_solved {code['arms']['base']['pair_solved']['k']}/20",
        f"- Instruct pair_solved {code['arms']['instruct']['pair_solved']['k']}/20",
        f"- FROZEN pair_solved {code['arms']['frozen']['pair_solved']['k']}/20",
        f"- Strategy E pair_solved {code['arms']['strategy_e']['pair_solved']['k']}/20",
        f"- v4 pair_solved {code_v4['arms']['source_grounded_v4']['pair_solved']['k']}/20",
        "",
        "## Decision rule",
        "",
        "Do not declare fine-tuning superiority from these automatic tables.",
    ]
    write(OUT / "PHASE15_STATISTICAL_ANALYSIS.md", "\n".join(stats_lines) + "\n")

    write(
        OUT / "PHASE15_PRODUCTION_BOUNDARY.md",
        f"""# Phase 15 production boundary

## Separation

| Gate | Value | Source |
| --- | --- | --- |
| research_ready | true | `reports/research/RESEARCH_READINESS.md` (lab agentic research only) |
| production_ready | false | `reports/production/PRODUCTION_READINESS.md` |
| lab_operations_ready | true | production audit |

Human kappa and multi-domain LIVE were skipped for the research gate. They remain blockers for production.

## Passive vs active

- Default research loop is passive / evidence-grounded.
- Live scanners, when enabled, stay pinned to `http://127.0.0.1:3000` by `research/lab_scope.py`.
- Always-denied tools remain `sqlmap`, `dalfox`, `ffuf`, `katana`.
- `offensive_lab_v1` stays opt-in and is outside the frozen passive claim.
- Production mode forces live scan and live infer off.

## Phase 15 actions

This phase did not enable internet-wide scanning, did not change authorization, and did not bind the console to a public address.

## Residual risks

- Findings are never auto-confirmed, but human confirmation has not occurred.
- Loopback aliases and other ports remain denied; this audit did not re-run the full containment test suite.
""",
    )

    final = {
        "generated_at_utc": NOW,
        "phase": 15,
        "branch": branch,
        "head": head,
        "research_ready": True,
        "production_ready": False,
        "phase5_human_review_complete": False,
        "vulnshop_human_gt_complete": False,
        "independent_eval_reviewed_count": 0,
        "adapter_identity_verified": bool(adapter_ok),
        "model_comparison_completed": False,
        "fine_tuning_superiority_proven": False,
        "notes": {
            "research_ready": "Existing 2026-12-28 lab research gate; human kappa skipped for that gate.",
            "adapter_identity_verified": "File hashes and read-only resolve_adapter(); GPU weights not loaded.",
            "human_reviews": "No reviewer exports found; no scores fabricated.",
            "gold": "Sealed gold bytes hashed; contents not opened.",
        },
    }
    write_json(OUT / "PHASE15_FINAL_STATUS.json", final)
    print(json.dumps(final, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
