"""Why the held-back Benchmark questions are easy: how much of each one already appears in training."""
import json
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from research.source_grounded_v4_eval.run import OUT, verdict  # noqa: E402

D = ROOT / "datasets/training/websec_source_grounded_v4"
FLOW = {"sqli", "cmdi", "ldapi", "xpathi", "pathtraver", "xss", "trustbound"}


def code_rows(split):
    return [r for r in map(json.loads, (D / f"{split}.jsonl").open(encoding="utf-8")) if "category" in r["metadata"]]


def shape(row):
    """The code without numbers, string contents and spacing."""
    code = " ".join(re.findall(r"```java\n(.*?)\n```", row["messages"][1]["content"], re.S))
    return re.sub(r"\s+", " ", re.sub(r'"[^"\n]*"', "S", re.sub(r"\d+", "N", code)))


def deciding_part(row):
    """What happens to the input before it is used: this decides the label in the data-flow categories."""
    code = re.sub(r"\d+", "N", " ".join(re.findall(r"```java\n(.*?)\n```", row["messages"][1]["content"], re.S)))
    found = re.search(r"String doSomething\(HttpServletRequest[^{]*\{(.*?)return bar;", code, re.S) or re.search(
        r"\n    ((?:String bar\b|String \w+ = param;|StringBuilder \w+ = new).*?bar = [^\n]*;[^\n]*(?:\n    (?:bar = |if |else |\}|  |switch|case|default)[^\n]*)*)", code, re.S)
    return re.sub(r"\s+", " ", found.group(1)).strip() if found else None


train, held = code_rows("train"), code_rows("validation")
cat = lambda r: r["metadata"]["category"]  # noqa: E731
shapes = {(cat(r), shape(r)) for r in train}
new = [r for r in held if (cat(r), shape(r)) not in shapes]
labels = defaultdict(Counter)
for r in train:
    if cat(r) in FLOW:
        labels[deciding_part(r)][r["metadata"]["label"]] += 1
flow = [(deciding_part(r), r["metadata"]["label"]) for r in held if cat(r) in FLOW]
known = [(p, y) for p, y in flow if p is not None and p in labels]
result = {
    "held_back_code_questions": len(held),
    "whole_file_seen_in_training_except_numbers_and_strings": len(held) - len(new),
    "data_flow_questions": len(flow),
    "deciding_part_seen_in_training": len(known),
    "right_by_looking_up_the_deciding_part": sum(labels[p].most_common(1)[0][0] is y for p, y in known),
    "distinct_deciding_parts_in_training": len(labels),
}
ids = {r["example_id"] for r in new}
for model in ("base", "frozen", "step_444"):
    rows = [a for a in json.loads((OUT / f"{model}.json").read_text(encoding="utf-8"))["answers"] if a["example_id"] in ids]
    result[f"{model}_right_on_files_not_seen"] = [sum(verdict(a["answer"]) is a["label"] for a in rows), len(rows)]
(OUT / "SIMILARITY.json").write_text(json.dumps(result, indent=1), encoding="utf-8")
print(json.dumps(result, indent=1))
print("not matched:", sum(p is None for p, _ in flow), "| top counts", sorted((sum(c.values()) for c in labels.values()), reverse=True)[:15])
for p, _ in flow[:4]:
    print("-", (p or "none")[:220])