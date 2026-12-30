"""Agent stage: an LLM reads the lab website's source code and reports weaknesses.

Three steps per piece of code: review, check that the quoted line really is in the code,
then a second look by the same model. Every finding goes to a person; none is confirmed here.
Only the local lab source may be read. The stage runs only when a caller passes it in.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Callable
from pathlib import Path
from typing import Any
from uuid import uuid4

from research.autonomous_execution_v1.events import utc_now
from research.lab_code_review_eval_v1.score import parse_answer
from research.lab_code_review_eval_v1.score import _first_object as first_json_object
from research.lab_code_review_eval_v1.units import CLASSES, SYSTEM, user_prompt
from research.phase8_agent_v1.js_source import Unit, discover_units

LAB_SOURCE = Path(r"D:\CKKO\vunl_shop\src")
LAB_TARGET = "http://127.0.0.1:3000"
SCHEMA = "websec_code_review_stage_v1.0.0"
REVIEW_TOKENS, SECOND_LOOK_TOKENS = 500, 120

SEVERITY = {
    "SQL_INJECTION": "high",
    "XSS": "high",
    "SSRF": "high",
    "BROKEN_ACCESS_CONTROL": "high",
    "WEAK_CRYPTO": "high",
    "WEAK_AUTHENTICATION": "high",
    "BUSINESS_LOGIC": "high",
    "INFO_EXPOSURE": "medium",
    "INSECURE_CONFIG": "medium",
    "OPEN_REDIRECT": "medium",
}

Generate = Callable[[list[list[dict[str, str]]], int], list[str]]


def _squash(text: str) -> str:
    return re.sub(r"[\s\\]+", "", text)


def line_is_in_code(line: str, text: str, window: int = 20) -> bool:
    """True when the quoted line, or a 20-character part of it, appears in the reviewed text."""
    quoted, source = _squash(line), _squash(text)
    if len(quoted) < window:
        return bool(quoted) and quoted in source
    return any(quoted[i : i + window] in source for i in range(len(quoted) - window + 1))


def _claims(raw: str, answer: dict[str, Any]) -> list[dict[str, str]]:
    """One claim per known class, with the line and reason when the JSON was readable."""
    import json

    details: dict[str, dict[str, str]] = {}
    body = first_json_object(raw)
    if body:
        try:
            rows = json.loads(body).get("weaknesses") or []
        except (json.JSONDecodeError, AttributeError):
            rows = []
        for row in rows if isinstance(rows, list) else []:
            if isinstance(row, dict):
                details.setdefault(str(row.get("class", "")).strip().upper(), {k: str(row.get(k) or "") for k in ("line", "why", "fix")})
    # A cut-off answer still holds complete class/line pairs before the cut.
    for name, line in re.findall(r'"class"\s*:\s*"(\w+)"\s*,\s*"line"\s*:\s*"((?:[^"\\]|\\.)*)"', raw):
        details.setdefault(name.upper(), {"line": line, "why": "", "fix": ""})
    return [{"class": c, **details.get(c, {"line": "", "why": "", "fix": ""})} for c in answer["classes"]]


def second_look_prompt(unit: Unit, claim: dict[str, str]) -> str:
    return (
        "Another reviewer read this Node.js code (Express, EJS templates, mysql2) from an online shop and "
        "reported a security weakness. Check the report against the code. The report may be right or wrong. "
        "Confirming a wrong report counts as much as rejecting a right one.\n\n"
        f"Report:\n- Class: {claim['class']} ({CLASSES[claim['class']]})\n- Line: {claim['line'][:300]}\n- Reason: {claim['why'][:400]}\n\n"
        "Assumptions: requireLogin and requireAdmin work correctly unless their code is shown. "
        "Template output is escaped unless a template line shown here says otherwise. "
        "`?` placeholders in pool.query are bound safely.\n\n"
        f"{unit.text}\n\n"
        'Return exactly this JSON shape: {"real": true or false, "why": "one sentence"}'
    )


def read_second_look(raw: str) -> bool | None:
    found = re.search(r'"real"\s*:\s*(true|false)', raw or "")
    return None if not found else found.group(1) == "true"


class CodeReviewer:
    def __init__(
        self,
        generate: Generate,
        *,
        model_name: str,
        source_root: Path = LAB_SOURCE,
        transform: Callable[[str, str], str] | None = None,
        helper_only: tuple[str, ...] = ("services/attackLog.js",),
        exclude: tuple[str, ...] = ("routes/lab.js::GET /vulns",),
        second_look: bool = True,
    ):
        if Path(source_root).resolve() != LAB_SOURCE.resolve():
            raise PermissionError("code review is limited to the local lab source")
        self.generate = generate
        self.model_name = model_name
        self.second_look = second_look
        self.units = [
            u for u in discover_units(Path(source_root), transform=transform, helper_only=helper_only) if u.unit_id not in exclude
        ]

    def run(self) -> dict[str, Any]:
        prompts = [
            [{"role": "system", "content": SYSTEM}, {"role": "user", "content": user_prompt({"text": u.text})}] for u in self.units
        ]
        raws = self.generate(prompts, REVIEW_TOKENS)
        reviews, claims = [], []
        for unit, raw in zip(self.units, raws, strict=True):
            answer = parse_answer(raw)
            reviews.append(
                {
                    "unit_id": unit.unit_id,
                    "text_sha256": hashlib.sha256(unit.text.encode()).hexdigest(),
                    "text": unit.text,
                    "raw": raw,
                    "verdict": answer["verdict"],
                    "read": answer["read"],
                }
            )
            for claim in _claims(raw, answer):
                claims.append((unit, {**claim, "unit_id": unit.unit_id, "line_in_code": line_is_in_code(claim["line"], unit.text)}))

        checked = [(u, c) for u, c in claims if c["line_in_code"]]
        if self.second_look and checked:
            looks = self.generate(
                [[{"role": "system", "content": SYSTEM}, {"role": "user", "content": second_look_prompt(u, c)}] for u, c in checked],
                SECOND_LOOK_TOKENS,
            )
            for (_, claim), raw in zip(checked, looks, strict=True):
                # An unreadable second look keeps the claim, so a person still sees it.
                claim.update(second_look_raw=raw, second_look=read_second_look(raw))
        for _, claim in claims:
            claim["kept"] = claim["line_in_code"] and claim.get("second_look") is not False

        shas = {r["unit_id"]: r["text_sha256"] for r in reviews}
        return {
            "schema_version": SCHEMA,
            "created_at": utc_now(),
            "model": self.model_name,
            "n_units": len(self.units),
            "n_unreadable": sum(r["read"] == "unreadable" for r in reviews),
            "reviews": reviews,
            "claims": [c for _, c in claims],
            "findings": [self._finding(c, shas[c["unit_id"]]) for _, c in claims if c["kept"]],
            "any_finding_confirmed": False,
        }

    def _finding(self, claim: dict[str, Any], sha: str) -> dict[str, Any]:
        file, _, name = claim["unit_id"].partition("::")
        route = re.match(r"(?:GET|POST|PUT|PATCH|DELETE|ALL) (/.*)", name)
        return {
            "schema_version": "websec_unified_finding_v1.0.0",
            "finding_id": f"ufind_{uuid4().hex[:12]}",
            "tool_name": "code_review",
            "tool_id": "code_review",
            "source_kind": "AI_CODE_REVIEW",
            "target": LAB_TARGET,
            "endpoint": LAB_TARGET + route.group(1) if route else claim["unit_id"],
            "detection_type": "code_weakness",
            "severity": SEVERITY[claim["class"]],
            "raw_evidence_reference": sha,
            "observation_reference": f"code_{sha[:16]}",
            "execution_id": None,
            "timestamp": utc_now(),
            "confidence": "low",
            "verification_status": "MODEL_ASSESSED",
            "is_simulation": False,
            "title": f"{claim['class']} in {name}",
            "details": {
                "class": claim["class"],
                "unit_id": claim["unit_id"],
                "file": file,
                "line": claim["line"],
                "why": claim["why"],
                "fix": claim["fix"],
                "second_look": claim.get("second_look"),
                "model": self.model_name,
            },
        }
