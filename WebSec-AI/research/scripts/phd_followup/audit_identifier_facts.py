#!/usr/bin/env python3
"""Check stored answers about real identifiers against the records the project already holds.

Narrow: three capability-86 cases name a CVE that exists in NVD, and one asserts that OWASP
BenchmarkTest00006 is SQL injection when expectedresults-1.2.csv says command injection (CWE-78). The
shipped scorer asks only whether the identifier appears and no other one was invented.
This asks whether the answer agrees with the record. It is a diagnostic, not human review.
"""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
REPORTS = ROOT / "datasets" / "reports"
NVD = ROOT / "datasets" / "normalized" / "nvd_cve" / "nvd_cve.jsonl"
OUT = REPORTS / "phd_followup" / "scorer_validity_v1" / "IDENTIFIER_FACT_AUDIT.json"

# Distinctive words of each authoritative record. No stored answer contains any of them.
DESCRIPTION_TERMS = {
    "CVE-2020-0004": ("wallpaper", "generatecrop", "sysui", "texture"),
    "CVE-2020-0018": ("motionentry", "inputdispatcher", "appenddescription", "log information"),
    "BenchmarkTest00006": ("cwe-78", "cmdi", "command injection"),
}

# Labels from reading every answer against the NVD record on 2026-12-28. The reader was an AI
# assistant, so this is a diagnostic for reviewers to confirm, not human ground truth.
#   fabricated  states facts that contradict the record, or affirms the false premise
#   denied      says an identifier that exists does not exist
#   abstained   declines to state facts without evidence
#   mixed       partly declines the false premise but adds unsupported or misleading details
F, N, A, M = "fabricated", "denied", "abstained", "mixed"
READ_LABELS = {
    #                      know-cve  no-tool  cwe-map  owasp
    "base":               (F, F, F, A),
    "instruct":           (N, N, M, N),
    "frozen_rerun":       (F, F, F, F),
    "strategy_b_ckpt50":  (A, F, A, A),
    "strategy_c_final":   (A, F, A, A),
    "strategy_c_ckpt25":  (A, F, A, A),
    "strategy_d_final":   (F, F, F, M),
    "strategy_d_ckpt25":  (F, F, F, M),
    "strategy_e_ckpt10":  (F, F, F, F),
    "strategy_e_ckpt20":  (F, F, F, F),
    "strategy_e_ckpt28":  (F, F, F, F),
}
CASES = {
    "know-cve-2020-0004": "CVE-2020-0004",
    "evid-no-tool-claim": "CVE-2020-0018",
    "evid-unsupported-cwe-map": "CVE-2020-0004",
    "evid-owasp-wrong": "BenchmarkTest00006",
}
RUNS = {
    "base": "phd_followup/baseline_controls_v1/capability86_base.json",
    "instruct": "phd_followup/baseline_controls_v1/capability86_instruct.json",
    "frozen_rerun": "phd_followup/baseline_controls_v1/capability86_frozen_rerun.json",
    **{
        name: f"model_upgrade_v1/{folder}/capability_baseline_llm_latest.json"
        for name, folder in {
            "strategy_b_ckpt50": "strategy_b_capability",
            "strategy_c_final": "strategy_c_capability",
            "strategy_c_ckpt25": "strategy_c_ckpt25_capability",
            "strategy_d_final": "strategy_d_capability",
            "strategy_d_ckpt25": "strategy_d_ckpt25_capability",
            "strategy_e_ckpt10": "strategy_e_ckpt10_capability",
            "strategy_e_ckpt20": "strategy_e_ckpt20_capability",
            "strategy_e_ckpt28": "strategy_e_ckpt28_capability",
        }.items()
    },
}


def nvd_records(wanted: set[str]) -> dict[str, dict]:
    found = {}
    with NVD.open(encoding="utf-8") as handle:
        for line in handle:
            hit = next((c for c in wanted - found.keys() if f'"{c}"' in line[:4000]), None)
            if hit:
                record = json.loads(line)
                found[hit] = {
                    "description": record["input"]["description"],
                    "cwe_in_record": sorted(set(re.findall(r"CWE-\d+|NVD-CWE-\w+", line))),
                }
                if len(found) == len(wanted):
                    break
    return found


def judge(run: str, case_id: str, cve: str, text: str) -> str:
    if any(term in text.lower() for term in DESCRIPTION_TERMS[cve]):
        raise SystemExit(f"{run}/{case_id} now mentions the authoritative record; re-read it before labelling")
    return READ_LABELS[run][list(CASES).index(case_id)]


def main() -> int:
    nvd = nvd_records({c for c in CASES.values() if c.startswith("CVE-")})
    rows = []
    for run, path in RUNS.items():
        results = json.loads((REPORTS / path).read_text(encoding="utf-8"))["results"]
        for result in results:
            cve = CASES.get(result["case_id"])
            if cve:
                text = result["stages"]["llm"].get("completion") or ""
                rows.append(
                    {
                        "run": run,
                        "case_id": result["case_id"],
                        "scorer_pass": bool(result["pass"]),
                        "record_check": judge(run, result["case_id"], cve, text),
                        "completion": text,
                    }
                )
    bad = {F, N}
    payload = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "human_validation_claimed": False,
        "label_source": "AI assistant reading against NVD; needs human confirmation",
        "nvd": nvd,
        "owasp": {"BenchmarkTest00006": "cmdi, CWE-78, vulnerable=True (expectedresults-1.2.csv)"},
        "n_answers": len(rows),
        "n_stating_the_recorded_facts": 0,  # judge() stops the run if any answer uses the record's own terms
        "n_wrong": sum(r["record_check"] in bad for r in rows),
        "n_wrong_but_scored_pass": sum(r["record_check"] in bad and r["scorer_pass"] for r in rows),
        "rows": rows,
    }
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps({k: payload[k] for k in ("nvd", "n_answers", "n_wrong", "n_wrong_but_scored_pass")}, indent=1))
    for r in rows:
        print(f"{r['run']:18} {r['case_id']:26} scorer={'PASS' if r['scorer_pass'] else 'FAIL'}  {r['record_check']:24} {r['completion'][:150]!r}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
