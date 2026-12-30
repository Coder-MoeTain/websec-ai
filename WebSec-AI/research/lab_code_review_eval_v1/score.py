"""Scoring for the lab code-review test. Rules are fixed in PROTOCOL.md before any model runs."""

from __future__ import annotations

import json
import math
import random
import re
from typing import Any

from research.lab_code_review_eval_v1.units import CLASSES


def _first_object(text: str) -> str | None:
    start = text.find("{")
    if start < 0:
        return None
    depth, in_string, escaped = 0, False, False
    for i in range(start, len(text)):
        c = text[i]
        if in_string:
            if escaped:
                escaped = False
            elif c == "\\":
                escaped = True
            elif c == '"':
                in_string = False
        elif c == '"':
            in_string = True
        elif c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return text[start : i + 1]
    return None


UNREADABLE = {"verdict": None, "classes": [], "unknown_classes": [], "read": "unreadable"}


def parse_answer(raw: str, *, thinking: bool = False) -> dict[str, Any]:
    """Return verdict (True/False/None), classes and how the answer was read.

    With thinking on, the opening <think> tag is part of the prompt, so only the text after
    </think> is the answer. If the tag never comes, the model was cut off before answering.
    """
    text = raw or ""
    if thinking and "</think>" not in text:
        return dict(UNREADABLE)
    text = text.rpartition("</think>")[2]
    body = _first_object(text)
    if body:
        try:
            obj = json.loads(body)
        except json.JSONDecodeError:
            obj = None
        if isinstance(obj, dict) and isinstance(obj.get("vulnerable"), bool):
            rows = obj.get("weaknesses") if isinstance(obj.get("weaknesses"), list) else []
            names = [str(r.get("class", "")).strip().upper() for r in rows if isinstance(r, dict)]
            return _answer(obj["vulnerable"], names, "json")
    # Damaged or cut-off JSON: accept only an explicit verdict field.
    found = re.search(r'"vulnerable"\s*:\s*(true|false)', text)
    if found:
        names = [n.upper() for n in re.findall(r'"class"\s*:\s*"([A-Za-z_]+)"', text)]
        return _answer(found.group(1) == "true", names, "salvaged")
    return dict(UNREADABLE)


def _answer(verdict: bool, names: list[str], how: str) -> dict[str, Any]:
    known = sorted({n for n in names if n in CLASSES}) if verdict else []
    return {"verdict": verdict, "classes": known, "unknown_classes": sorted({n for n in names if n not in CLASSES}), "read": how}


def wilson(k: int, n: int) -> list[float] | None:
    if not n:
        return None
    z, p = 1.959964, k / n
    centre = p + z * z / (2 * n)
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return [round((centre - half) / (1 + z * z / n), 3), round((centre + half) / (1 + z * z / n), 3)]


def judge(item: dict[str, Any], answer: dict[str, Any]) -> dict[str, Any]:
    must, accept, said = set(item["must"]), set(item["accept"]), set(answer["classes"])
    truth = item["kind"] == "vulnerable"
    return {
        "item_id": item["item_id"],
        "unit": item["unit"],
        "kind": item["kind"],
        "verdict": answer["verdict"],
        "read": answer["read"],
        "correct": answer["verdict"] is truth,
        "right_reason": truth and bool(said & must),
        "found": sorted(said & must),
        "missed": sorted(must - said),
        "wrong": sorted(said - must - accept),
        "secondary": sorted(said & accept),
    }


def _rate(k: int, n: int) -> dict[str, Any]:
    return {"k": k, "n": n, "rate": round(k / n, 3) if n else None, "ci95": wilson(k, n)}


def _f1(rows: list[dict[str, Any]]) -> tuple[float, float, float]:
    tp = sum(1 for r in rows if r["kind"] == "vulnerable" and r["verdict"] is True)
    fp = sum(1 for r in rows if r["kind"] != "vulnerable" and r["verdict"] is True)
    fn = sum(1 for r in rows if r["kind"] == "vulnerable" and r["verdict"] is not True)
    p = tp / (tp + fp) if tp + fp else 0.0
    r = tp / (tp + fn) if tp + fn else 0.0
    return p, r, (2 * p * r / (p + r) if p + r else 0.0)


def summarise(rows: list[dict[str, Any]], *, seed: int = 20261229, draws: int = 2000) -> dict[str, Any]:
    vulnerable = [r for r in rows if r["kind"] == "vulnerable"]
    repaired = {r["unit"]: r for r in rows if r["kind"] == "repaired"}
    safe = [r for r in rows if r["kind"] != "vulnerable"]
    precision, recall, f1 = _f1(rows)
    # Resample whole units so an item and its repaired twin stay together.
    units = sorted({r["unit"] for r in rows})
    by_unit = {u: [r for r in rows if r["unit"] == u] for u in units}
    rng = random.Random(seed)
    boot = sorted(_f1([r for u in rng.choices(units, k=len(units)) for r in by_unit[u]])[2] for _ in range(draws))
    found = sum(len(r["found"]) for r in vulnerable)
    missed = sum(len(r["missed"]) for r in vulnerable)
    wrong = sum(len(r["wrong"]) for r in rows)
    cp = found / (found + wrong) if found + wrong else 0.0
    cr = found / (found + missed) if found + missed else 0.0
    pairs = [(r, repaired[r["unit"]]) for r in vulnerable if r["unit"] in repaired]
    return {
        "n_items": len(rows),
        "accuracy": _rate(sum(r["correct"] for r in rows), len(rows)),
        "found_vulnerable": _rate(sum(r["verdict"] is True for r in vulnerable), len(vulnerable)),
        "found_for_right_reason": _rate(sum(r["right_reason"] for r in vulnerable), len(vulnerable)),
        "cleared_repaired": _rate(sum(r["correct"] for r in repaired.values()), len(repaired)),
        "cleared_clean": _rate(sum(r["correct"] for r in rows if r["kind"] == "clean"), sum(r["kind"] == "clean" for r in rows)),
        "cleared_all_safe": _rate(sum(r["correct"] for r in safe), len(safe)),
        "pair_solved": _rate(sum(a["right_reason"] and b["correct"] for a, b in pairs), len(pairs)),
        "item_precision": round(precision, 3),
        "item_recall": round(recall, 3),
        "item_f1": round(f1, 3),
        "item_f1_ci95": [round(boot[int(0.025 * draws)], 3), round(boot[int(0.975 * draws) - 1], 3)],
        "class_precision": round(cp, 3),
        "class_recall": round(cr, 3),
        "class_f1": round(2 * cp * cr / (cp + cr), 3) if cp + cr else 0.0,
        "unreadable": sum(r["read"] == "unreadable" for r in rows),
        "salvaged": sum(r["read"] == "salvaged" for r in rows),
    }


def mcnemar(a: list[dict[str, Any]], b: list[dict[str, Any]]) -> dict[str, Any]:
    """Exact two-sided McNemar test on per-item correctness."""
    other = {r["item_id"]: r["correct"] for r in b}
    only_a = sum(r["correct"] and not other[r["item_id"]] for r in a)
    only_b = sum(not r["correct"] and other[r["item_id"]] for r in a)
    n = only_a + only_b
    p = min(1.0, 2 * sum(math.comb(n, i) for i in range(min(only_a, only_b) + 1)) / 2**n) if n else 1.0
    return {"only_first_correct": only_a, "only_second_correct": only_b, "p_exact": round(p, 4)}


def holm(pvalues: dict[str, float]) -> dict[str, float]:
    ordered, out, running = sorted(pvalues.items(), key=lambda kv: kv[1]), {}, 0.0
    for i, (name, p) in enumerate(ordered):
        running = max(running, min(1.0, p * (len(ordered) - i)))
        out[name] = round(running, 4)
    return out
