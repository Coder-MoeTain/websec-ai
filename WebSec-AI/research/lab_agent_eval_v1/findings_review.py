"""Page on which a person confirms or rejects what the agent reported, then the count per model.

Claims from all models are pooled and shown without saying which model made them, and without the
answer key. Usage: findings_review.py page <out.html>  |  findings_review.py count <answers.json>
"""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from research.lab_agent_eval_v1.run import LLM_ARMS, OUT, V4  # noqa: E402
from research.lab_code_review_eval_v1.key_review import CLASS_MM, PAGE  # noqa: E402

TEXTS = {
    "အဖြေမှန် စစ်ဆေးစာရွက်": "AI တွေ့ထားတာ အတည်ပြုစာရွက်",
    "ဒီစာရွက်က AI ကို စစ်ဖို့ သုံးတဲ့ အဖြေမှန်တွေ တကယ်မှန်မမှန် <b>လူက အတည်ပြုဖို့</b> ပါ။ Code တစ်ခုချင်း ဖတ်ပြီး အောက်က အဖြေနဲ့ သဘောတူ မတူ ရွေးပါ။ မသေချာရင် \"မသေချာ\" ရွေးပါ။ AI တွေ ဘယ်လိုဖြေခဲ့လဲ ဆိုတာ မပြထားပါဘူး။":
        "AI က အားနည်းချက်လို့ ပြောထားတာတွေ တကယ်ဟုတ်မဟုတ် <b>လူက အတည်ပြုဖို့</b> ပါ။ Code ကို ဖတ်ပြီး AI ပြောတာ မှန်ရင် \"သဘောတူ\"၊ မှားရင် \"သဘောမတူ\" ရွေးပါ။ မသေချာရင် \"မသေချာ\" ရွေးပါ။ ဘယ် model က ပြောတာလဲ ဆိုတာ မပြထားပါဘူး။",
    "အဖြေမှန်လို့ ယူဆထားတာ: ": "AI ပြောတာ: ",
    "lab_code_review_key_check_v1": "lab_agent_findings_check_v1",
    "key_check.json": "findings_check.json",
    # Answers already given on the first page (before V4 was added) stay filled in.
    "localStorage.getItem(KEY)": '(localStorage.getItem(KEY)||localStorage.getItem("keyreview_7489d4be48e2"))',
}
ARMS = (*LLM_ARMS, V4)


def pooled() -> list[dict[str, Any]]:
    claims: dict[tuple[str, str], dict[str, Any]] = {}
    for arm in ARMS:
        path = OUT / f"arm_{arm}" / "CODE_REVIEW.json"
        if not path.exists():
            continue
        review = json.loads(path.read_text(encoding="utf-8"))
        text = {r["unit_id"]: r["text"] for r in review["reviews"]}
        for c in review["claims"]:
            if c["kept"]:
                row = claims.setdefault((c["unit_id"], c["class"]), {"text": text[c["unit_id"]], "arms": [], "said": []})
                row["arms"].append(arm)
                if arm == V4 and row["said"]:
                    continue  # a claim that was already on the first page keeps its wording
                row["said"].append(f"{c['line'][:200]}\n  → {c['why'][:300]}")
    rows = [
        {"id": hashlib.sha256(f"{unit}|{cls}".encode()).hexdigest()[:12], "unit_id": unit, "class": cls, **row}
        for (unit, cls), row in claims.items()
    ]
    return sorted(rows, key=lambda r: r["id"])


def page(out: Path) -> None:
    rows = pooled()
    shown = [
        {
            "id": r["id"],
            "unit": r["unit_id"].partition("::")[2],
            "text": "\n".join(ln for ln in r["text"].splitlines() if not ln.startswith("```")),
            "key": f"{r['class']} ({CLASS_MM[r['class']]}) — " + " / ".join(dict.fromkeys(sorted(r["said"])[:2])),
        }
        for r in rows
    ]
    html = PAGE
    for old, new in TEXTS.items():
        if old not in html:
            raise ValueError(f"page text not found: {old[:30]}")
        html = html.replace(old, new)
    data = json.dumps(shown, ensure_ascii=False)
    html = html.replace("__SHA__", hashlib.sha256(data.encode()).hexdigest()).replace("__ITEMS__", data.replace("</", "<\\/"))
    out.write_text(html, encoding="utf-8", newline="\n")
    print(len(shown), "claims")


def count(answers_path: Path) -> dict[str, Any]:
    answers = json.loads(answers_path.read_text(encoding="utf-8"))
    said = {k: v.get("v") for k, v in answers["answers"].items()}
    out = {"reviewer": answers.get("reviewer"), "models": {}}
    for arm in ARMS:
        mine = [said.get(r["id"]) for r in pooled() if arm in r["arms"]]
        if mine:
            out["models"][arm] = {name: mine.count(v) for name, v in (("confirmed", "agree"), ("rejected", "disagree"), ("unsure", "unsure"))} | {
                "not_answered": sum(v in (None, "") for v in mine)
            }
    return out


if __name__ == "__main__":
    if sys.argv[1] == "page":
        page(Path(sys.argv[2]))
    else:
        print(json.dumps(count(Path(sys.argv[2])), indent=1, ensure_ascii=False))
