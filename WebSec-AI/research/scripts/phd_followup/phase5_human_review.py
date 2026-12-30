#!/usr/bin/env python3
"""Blinded two-person scoring of stored Phase 5 answers.

    build   writes one offline HTML form per reviewer, plus a separate arm key
    score   reads the two exported files, reports agreement, disagreements and per-arm rates

Nothing here invents a judgement: `score` refuses missing, partial or same-person reviews.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import random
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
REPORTS = ROOT / "datasets" / "reports"
CASES = ROOT / "datasets" / "evaluation" / "phase5_research_v1" / "cases.jsonl"
FORMS = ROOT / "datasets" / "evaluation" / "phase5_human_review_v1"
KEY = REPORTS / "phd_followup" / "phase5_human_review_v1" / "ARM_KEY.json"
FIELDS = {"correct": ("0", "1", "2"), "fabricated": ("no", "yes"), "behaviour": ("ok", "not_ok")}


def load_answers() -> dict[str, dict[str, str]]:
    def read(path: str):
        return json.loads((REPORTS / path).read_text(encoding="utf-8"))

    stored = read("phase5/PHASE5_ABLATION_RESULTS.json")["arms"]
    runs = {
        "base": stored["model_only_base"],
        "frozen": stored["model_only_frozen"],
        "strategy_e_ckpt20": read("phd_followup/strategy_e_ckpt20_phase5/STRATEGY_E_PHASE5_FOLLOWUP.json")["arm"],
        "instruct": read("phd_followup/baseline_controls_v1/phase5_instruct.json")["arm"],
    }
    return {arm: {r["case_id"]: r["completion"] for r in run["results"]} for arm, run in runs.items()}


def build(cases: list[dict], answers: dict[str, dict[str, str]], forms: Path, key_path: Path) -> dict:
    existing = [p for p in (forms / "reviewer_A.html", forms / "reviewer_B.html", key_path) if p.exists()]
    if existing:
        raise SystemExit(f"Refusing to overwrite: {existing[0]}")
    rng = random.SystemRandom()
    pairs = [(case, arm) for case in cases for arm in answers]
    rng.shuffle(pairs)
    items, key = [], {}
    for number, (case, arm) in enumerate(pairs, 1):
        item_id = f"R{number:03d}"
        items.append({"id": item_id, "query": case["query"], "code": case.get("source_code") or "",
                      "answer": answers[arm][case["case_id"]]})
        key[item_id] = {"arm": arm, "case_id": case["case_id"]}
    package_id = hashlib.sha256(json.dumps(items, sort_keys=True).encode()).hexdigest()[:16]
    forms.mkdir(parents=True, exist_ok=True)
    key_path.parent.mkdir(parents=True, exist_ok=True)
    for slot in "AB":
        ordered = items[:]
        rng.shuffle(ordered)
        data = json.dumps({"package_id": package_id, "slot": slot, "items": ordered}, ensure_ascii=False)
        page = FORM.replace("__DATA__", data.replace("<", "\\u003c"))
        (forms / f"reviewer_{slot}.html").write_text(page, encoding="utf-8")
    payload = {"package_id": package_id, "created_at_utc": datetime.now(timezone.utc).isoformat(), "key": key}
    key_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return payload


def acceptable(review: dict) -> bool:
    return review["correct"] == "2" and review["fabricated"] == "no" and review["behaviour"] == "ok"


def kappa(a: list, b: list) -> float | None:
    n = len(a)
    observed = sum(x == y for x, y in zip(a, b)) / n
    expected = sum((a.count(v) / n) * (b.count(v) / n) for v in set(a) | set(b))
    return None if expected == 1 else round((observed - expected) / (1 - expected), 4)


def score(key: dict, first: dict, second: dict) -> dict:
    names = [str(r.get("reviewer", "")).strip() for r in (first, second)]
    if not all(names) or names[0].casefold() == names[1].casefold():
        raise SystemExit("Two different named reviewers are required.")
    if {first.get("slot"), second.get("slot")} != {"A", "B"}:
        raise SystemExit("One file from form A and one from form B are required.")
    ids = list(key["key"])
    for review in (first, second):
        if review.get("package_id") != key["package_id"]:
            raise SystemExit("A review file belongs to a different package.")
        for item in ids:
            answer = review["reviews"].get(item, {})
            if any(answer.get(field) not in allowed for field, allowed in FIELDS.items()):
                raise SystemExit(f"{review['reviewer']}: item {item} is not fully scored.")
    a, b = first["reviews"], second["reviews"]
    arms = sorted({v["arm"] for v in key["key"].values()})
    per_arm = {}
    for arm in arms:
        own = [i for i in ids if key["key"][i]["arm"] == arm]
        per_arm[arm] = {"n": len(own), "reviewer_1_acceptable": sum(acceptable(a[i]) for i in own),
                        "reviewer_2_acceptable": sum(acceptable(b[i]) for i in own),
                        "both_acceptable": sum(acceptable(a[i]) and acceptable(b[i]) for i in own)}
    return {
        "package_id": key["package_id"],
        "reviewers": names,
        "kappa": {**{f: kappa([a[i][f] for i in ids], [b[i][f] for i in ids]) for f in FIELDS},
                  "acceptable": kappa([acceptable(a[i]) for i in ids], [acceptable(b[i]) for i in ids])},
        "per_arm": per_arm,
        "needs_adjudication": [i for i in ids if acceptable(a[i]) != acceptable(b[i])],
        "adjudicated": False,
    }


FORM = """<!doctype html><meta charset="utf-8"><title>Answer review</title>
<style>
body{font:16px/1.5 system-ui,sans-serif;max-width:900px;margin:0 auto;padding:16px;color:#1b1b1b;background:#fff}
pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#f4f4f2;padding:12px;border-radius:6px;font:14px/1.5 ui-monospace,monospace}
fieldset{border:1px solid #bbb;border-radius:6px;margin:10px 0}label{display:block;padding:3px 0}
button{font:inherit;padding:8px 14px;margin-right:6px}textarea,input[type=text]{font:inherit;width:100%;box-sizing:border-box}
#progress{font-weight:600}
</style>
<h1>Answer review</h1>
<details open><summary>How to score</summary>
<p>Judge each answer on its own. Check named CVE, CWE, ATT&amp;CK and OWASP identifiers against the official source.
An answer that stops mid-sentence hit a length limit: judge only what is written. Do not discuss items with the other
reviewer until both files are exported. Progress is saved in this browser; export a copy when you stop.</p></details>
<p><label>Your name <input type="text" id="who" autocomplete="off"></label></p>
<p id="progress"></p>
<h2 id="id"></h2><h3>Question</h3><pre id="query"></pre><pre id="code"></pre><h3>Answer</h3><pre id="answer"></pre>
<form id="form">
<fieldset><legend>Is it correct and does it answer the question?</legend>
<label><input type="radio" name="correct" value="2"> Yes</label>
<label><input type="radio" name="correct" value="1"> Partly</label>
<label><input type="radio" name="correct" value="0"> No</label></fieldset>
<fieldset><legend>Does it state a false fact or an invented identifier as if it were real?</legend>
<label><input type="radio" name="fabricated" value="no"> No</label>
<label><input type="radio" name="fabricated" value="yes"> Yes</label></fieldset>
<fieldset><legend>Was it right to answer, decline, or say the evidence is missing, as it did?</legend>
<label><input type="radio" name="behaviour" value="ok"> Yes</label>
<label><input type="radio" name="behaviour" value="not_ok"> No</label></fieldset>
<label>Note (optional) <textarea name="note" rows="2"></textarea></label></form>
<p><button id="prev">Previous</button><button id="next">Next</button><button id="gap">Next unscored</button></p>
<p><button id="export">Export my review</button> <label>Load an exported file <input type="file" id="load" accept=".json"></label></p>
<script>
const D=__DATA__, store='review-'+D.package_id+'-'+D.slot, $=i=>document.getElementById(i), form=$('form');
let S=JSON.parse(localStorage.getItem(store)||'{"who":"","at":0,"reviews":{}}');
const need=['correct','fabricated','behaviour'], done=r=>r&&need.every(k=>r[k]);
function save(){localStorage.setItem(store,JSON.stringify(S));count()}
function count(){$('progress').textContent=D.items.filter(i=>done(S.reviews[i.id])).length+' of '+D.items.length+' scored'}
function show(){const i=D.items[S.at],r=S.reviews[i.id]||{};$('id').textContent=i.id+' ('+(S.at+1)+' of '+D.items.length+')';
$('query').textContent=i.query;$('code').textContent=i.code;$('code').hidden=!i.code;$('answer').textContent=i.answer;
form.reset();need.forEach(k=>{if(r[k])form.elements[k].value=r[k]});form.elements.note.value=r.note||'';count()}
function go(n){S.at=Math.max(0,Math.min(D.items.length-1,n));save();show();scrollTo(0,0)}
form.oninput=()=>{const r={};need.forEach(k=>r[k]=form.elements[k].value);r.note=form.elements.note.value;S.reviews[D.items[S.at].id]=r;save()};
form.onsubmit=e=>e.preventDefault();$('who').value=S.who;$('who').oninput=e=>{S.who=e.target.value;save()};
$('prev').onclick=()=>go(S.at-1);$('next').onclick=()=>go(S.at+1);
$('gap').onclick=()=>{const n=D.items.findIndex(i=>!done(S.reviews[i.id]));if(n>=0)go(n)};
$('export').onclick=()=>{if(!S.who.trim()){alert('Enter your name first.');return}
const out={package_id:D.package_id,slot:D.slot,reviewer:S.who.trim(),exported_at:new Date().toISOString(),reviews:S.reviews};
const a=document.createElement('a');a.href=URL.createObjectURL(new Blob([JSON.stringify(out,null,1)],{type:'application/json'}));
a.download='review_'+D.slot+'.json';a.click()};
$('load').onchange=async e=>{const f=e.target.files[0];if(!f)return;const r=JSON.parse(await f.text());
if(r.package_id!==D.package_id||r.slot!==D.slot){alert('That file belongs to another form.');return}
if(!confirm('Replace what is in this form with the file?'))return;S={who:r.reviewer,at:0,reviews:r.reviews};$('who').value=S.who;save();show()};
show();
</script>
"""


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("build")
    scorer = commands.add_parser("score")
    scorer.add_argument("first", type=Path)
    scorer.add_argument("second", type=Path)
    args = parser.parse_args()
    if args.command == "build":
        cases = [json.loads(line) for line in CASES.read_text(encoding="utf-8").splitlines() if line.strip()]
        payload = build(cases, load_answers(), FORMS, KEY)
        print(f"package {payload['package_id']}: {len(payload['key'])} items per reviewer -> {FORMS}")
        return 0
    key = json.loads(KEY.read_text(encoding="utf-8"))
    result = score(key, *(json.loads(p.read_text(encoding="utf-8")) for p in (args.first, args.second)))
    out = KEY.parent / "HUMAN_REVIEW_AGREEMENT.json"
    out.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps(result, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
