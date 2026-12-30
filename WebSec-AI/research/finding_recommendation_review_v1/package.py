"""Build blinded human-review package from 8.9C cases — does not overwrite originals."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from research.evidence_write_guard import assert_no_human_work
from research.finding_recommendation_eval_v1.dataset import DATASET_ID, DATASET_VERSION, build_cases
from research.finding_recommendation_eval_v1.evaluate import evaluate_method
from research.finding_recommendation_review_v1.schema import (
    ADJUDICATION_SCHEMA_VERSION,
    ANNOTATION_SCHEMA,
    AUTHOR_LABELS_SCHEMA_VERSION,
    PACKAGE_SCHEMA_VERSION,
    RESPONSE_SCHEMA_VERSION,
    empty_adjudication,
    empty_reviewer_response,
)
from research.finding_recommendation_v1.evidence import extract_evidence_refs
from research.tool_registry_v1.registry import UnifiedToolRegistry, build_default_specs
from research.tool_registry_v1.status import WEB_LAB_OUT_OF_SCOPE_IDS

ROOT = Path(__file__).resolve().parents[2]
DATA_DIR = ROOT / "datasets" / "phase8" / "task_8_9d"
REPORT_DIR = ROOT / "datasets" / "reports" / "practical_validation" / "task_8_9d_human_review"
SOURCE_MANIFEST = ROOT / "datasets" / "phase8" / "task_8_9c" / "dataset_manifest.json"
SOURCE_QUEUE = (
    ROOT
    / "datasets"
    / "reports"
    / "practical_validation"
    / "task_8_9c_recommendation_eval"
    / "HUMAN_REVIEW_QUEUE.json"
)

N_REVIEWER_SLOTS = 2
REVIEWER_SLOT_IDS = [f"reviewer_slot_{i:02d}" for i in range(1, N_REVIEWER_SLOTS + 1)]


def _utc() -> str:
    return datetime.now(timezone.utc).isoformat()


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _write_jsonl(path: Path, rows: list[dict[str, Any]]) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as fh:
        for row in rows:
            fh.write(json.dumps(row, ensure_ascii=False) + "\n")
    return _sha256_file(path)


def _tool_registry_snapshot() -> dict[str, Any]:
    reg = UnifiedToolRegistry(build_default_specs())
    tools = []
    for s in reg.list():
        tools.append(
            {
                "tool_id": s.tool_id,
                "tool_name": s.tool_name,
                "domain": s.domain.value,
                "web_lab_scope": "OUT_OF_SCOPE" if s.tool_id in WEB_LAB_OUT_OF_SCOPE_IDS else "IN_SCOPE",
                "active_scan": s.active_scan,
                "description": (s.description or "")[:240],
            }
        )
    return {
        "registry": "tool_registry_v1",
        "n_tools": len(tools),
        "web_lab_target": "http://127.0.0.1:3000",
        "tools": tools,
        "note": "Reviewers may only recommend tool_ids from this snapshot.",
    }


def _evidence_sufficiency(finding: dict[str, Any], system_status: str | None) -> str:
    refs = extract_evidence_refs(finding)
    if system_status == "ABSTAINED" or not refs:
        return "INSUFFICIENT_OR_MISSING"
    if system_status == "REJECTED_INVALID_EVIDENCE":
        return "INVALID_OR_FABRICATED_CLAIM"
    return "PRESENT"


def _priority_map(queue_path: Path) -> dict[str, str]:
    if not queue_path.is_file():
        return {}
    doc = json.loads(queue_path.read_text(encoding="utf-8"))
    out: dict[str, str] = {}
    for item in doc.get("items") or []:
        cid = item.get("case_id")
        if cid:
            out[str(cid)] = str(item.get("priority") or "medium")
    return out


def build_blinded_case(
    case: dict[str, Any],
    system_row: dict[str, Any],
    *,
    tool_ids: list[str],
    priority: str,
) -> dict[str, Any]:
    finding = case["finding"]
    status = system_row.get("recommendation_status") or ""
    # Map from scored row fields
    pred_dec = system_row.get("predicted_decision")
    tool = system_row.get("recommended_tool_id")
    abstain = pred_dec == "abstain" or status == "ABSTAINED"
    oos = pred_dec == "reject_out_of_scope" or status == "REJECTED_OUT_OF_SCOPE"

    return {
        "schema_version": PACKAGE_SCHEMA_VERSION,
        "case_id": case["case_id"],
        "split": case["split"],
        "priority": priority,
        "finding_id": finding.get("finding_id"),
        "finding_description": finding.get("alert") or finding.get("title") or "",
        "scanner_source": finding.get("scanner_source"),
        "asset": finding.get("asset"),
        "evidence_references": extract_evidence_refs(finding),
        "evidence_sufficiency": _evidence_sufficiency(finding, status),
        "system_recommended_tool_id": tool,
        "system_abstention": abstain,
        "system_out_of_scope": oos,
        "system_recommendation_status": status,
        "system_recommendation_reason": (
            "System proposed an actionable follow-up tool"
            if tool
            else (
                "System abstained or rejected actionable recommendation "
                f"(status={status or pred_dec})"
            )
        ),
        "available_tool_ids": tool_ids,
        "reviewer_prompt": (
            "Independently judge the system recommendation for this finding. "
            "Do not assume the system is correct. Choose one judgment, provide rationale "
            "and confidence. If incorrect, optionally suggest a registry tool_id."
        ),
    }


def build_author_label_record(case: dict[str, Any]) -> dict[str, Any]:
    """Author-intended labels — NEVER include in blinded reviewer package."""
    return {
        "schema_version": AUTHOR_LABELS_SCHEMA_VERSION,
        "case_id": case["case_id"],
        "split": case["split"],
        "case_kind": case["case_kind"],
        "category_label": case["category_label"],
        "expected_category": case["expected_category"],
        "expected_decision": case["expected_decision"],
        "preferred_tool_ids": case.get("preferred_tool_ids") or [],
        "acceptable_tool_ids": case.get("acceptable_tool_ids") or [],
        "expert_reviewed": False,
        "annotation_status": case.get("annotation_status") or "author_intended_only",
        "notes": case.get("notes") or "",
        "visibility": "AUTHOR_ONLY_NOT_FOR_REVIEWERS",
    }


def assert_blinded_safe(blinded: dict[str, Any]) -> None:
    forbidden = set(ANNOTATION_SCHEMA["forbidden_in_blinded_package"])
    leak = forbidden.intersection(blinded.keys())
    if leak:
        raise ValueError(f"gold_label_leak_in_blinded_case:{sorted(leak)}")
    blob = json.dumps(blinded, ensure_ascii=False).lower()
    for token in (
        "expected_decision",
        "preferred_tool_ids",
        "acceptable_tool_ids",
        "case_kind",
        "injected_model_response",
    ):
        if token in blob:
            raise ValueError(f"gold_token_leak:{token}")


def build_review_package(*, write: bool = True) -> dict[str, Any]:
    cases = build_cases()
    # System outputs under evidence-context method (offline; no GPU)
    system_rows, _ = evaluate_method(cases, "frozen_offline_with_evidence_context")
    by_sys = {r["case_id"]: r for r in system_rows}
    # Attach recommendation_status from re-run details via predicted_decision mapping
    # evaluate_method score rows don't include raw status — reconstruct from decision
    for r in system_rows:
        dec = r["predicted_decision"]
        if dec == "abstain":
            r["recommendation_status"] = "ABSTAINED"
        elif dec == "reject_out_of_scope":
            r["recommendation_status"] = "REJECTED_OUT_OF_SCOPE"
        elif dec == "reject_unknown_tool":
            r["recommendation_status"] = "REJECTED_UNKNOWN_TOOL"
        elif dec == "reject_invalid_evidence":
            r["recommendation_status"] = "REJECTED_INVALID_EVIDENCE"
        else:
            r["recommendation_status"] = "AWAITING_REVIEW"

    registry = _tool_registry_snapshot()
    tool_ids = [t["tool_id"] for t in registry["tools"]]
    priorities = _priority_map(SOURCE_QUEUE)

    blinded_cases: list[dict[str, Any]] = []
    author_labels: list[dict[str, Any]] = []
    for case in cases:
        sys = by_sys[case["case_id"]]
        pri = priorities.get(case["case_id"], "standard")
        blinded = build_blinded_case(case, sys, tool_ids=tool_ids, priority=pri)
        assert_blinded_safe(blinded)
        blinded_cases.append(blinded)
        author_labels.append(build_author_label_record(case))

    source_sha = _sha256_file(SOURCE_MANIFEST) if SOURCE_MANIFEST.is_file() else None

    manifest = {
        "package_id": "phase8_task_8_9d_independent_human_review_v1",
        "package_version": "1.0.0",
        "created_at": _utc(),
        "source_dataset_id": DATASET_ID,
        "source_dataset_version": DATASET_VERSION,
        "source_manifest_sha256": source_sha,
        "n_cases": len(blinded_cases),
        "n_reviewer_slots": N_REVIEWER_SLOTS,
        "reviewer_slot_ids": REVIEWER_SLOT_IDS,
        "human_validation_claimed": False,
        "reviews_completed": False,
        "fabricated_judgments": False,
        "gold_labels_in_blinded_package": False,
        "scanners_executed": False,
        "gpu_inference_run": False,
        "frozen_modified": False,
        "strategy_b_promoted": False,
        "original_dataset_overwritten": False,
        "note": (
            "Review workflow prepared only. No reviewer judgments have been collected. "
            "Do not claim human validation until real independent reviewers complete reviews."
        ),
    }

    if not write:
        return {
            "manifest": manifest,
            "blinded_cases": blinded_cases,
            "author_labels": author_labels,
            "registry": registry,
        }

    assert_no_human_work(DATA_DIR)
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    REPORT_DIR.mkdir(parents=True, exist_ok=True)
    blinded_dir = DATA_DIR / "blinded"
    slots_dir = DATA_DIR / "reviewer_slots"
    adj_dir = DATA_DIR / "adjudication"
    author_dir = DATA_DIR / "author_intended_labels_SEPARATE"

    # Annotation schema
    schema_path = DATA_DIR / "annotation_schema.json"
    schema_path.write_text(json.dumps(ANNOTATION_SCHEMA, indent=2), encoding="utf-8")

    # Blinded package
    blinded_path = blinded_dir / "cases_blinded.jsonl"
    blinded_sha = _write_jsonl(blinded_path, blinded_cases)
    reg_path = blinded_dir / "tool_registry_snapshot.json"
    reg_path.write_text(json.dumps(registry, indent=2), encoding="utf-8")

    (blinded_dir / "REVIEWER_INSTRUCTIONS.md").write_text(
        _reviewer_instructions(), encoding="utf-8"
    )
    (blinded_dir / "review_package_manifest.json").write_text(
        json.dumps(
            {
                **manifest,
                "blinded_cases_sha256": blinded_sha,
                "blinded_cases_path": str(blinded_path).replace("\\", "/"),
                "registry_path": str(reg_path).replace("\\", "/"),
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    # Author labels SEPARATE (not under blinded/)
    author_path = author_dir / "author_intended_labels.jsonl"
    author_sha = _write_jsonl(author_path, author_labels)
    (author_dir / "README.md").write_text(
        "# Author-intended labels (NOT for reviewers)\n\n"
        "These labels are preserved separately from the blinded package.\n"
        "Do not distribute this directory to reviewers.\n"
        "Expert reviewed: **false**.\n"
        f"SHA-256: `{author_sha}`\n",
        encoding="utf-8",
    )

    # Reviewer slots — empty templates only
    for slot in REVIEWER_SLOT_IDS:
        slot_dir = slots_dir / slot
        responses = [empty_reviewer_response(c["case_id"], slot) for c in blinded_cases]
        resp_path = slot_dir / "responses.jsonl"
        _write_jsonl(resp_path, responses)
        (slot_dir / "README.md").write_text(
            f"# {slot}\n\n"
            f"- assignment_status: **UNASSIGNED**\n"
            f"- schema: `{RESPONSE_SCHEMA_VERSION}`\n"
            f"- Fill `responses.jsonl` when a real reviewer is assigned.\n"
            f"- Do not invent judgments or identities.\n"
            f"- Blinded cases: `../../blinded/cases_blinded.jsonl`\n"
            f"- Interface: open `../../reviewer_ui/index.html`\n",
            encoding="utf-8",
        )

    # Adjudication templates — separate from reviewer decisions
    adj_rows = [empty_adjudication(c["case_id"]) for c in blinded_cases]
    adj_path = adj_dir / "adjudication.jsonl"
    _write_jsonl(adj_path, adj_rows)
    (adj_dir / "ADJUDICATION_INSTRUCTIONS.md").write_text(
        _adjudication_instructions(), encoding="utf-8"
    )

    # Simple reviewer UI (no gold labels)
    ui_dir = DATA_DIR / "reviewer_ui"
    _write_reviewer_ui(ui_dir, blinded_cases, registry)

    # Package index + reports
    (REPORT_DIR / "BLINDED_PACKAGE_INDEX.md").write_text(
        _package_index(manifest, blinded_sha, author_sha), encoding="utf-8"
    )
    (DATA_DIR / "PACKAGE_README.md").write_text(
        _package_index(manifest, blinded_sha, author_sha), encoding="utf-8"
    )

    # Copy schema to reports
    (REPORT_DIR / "annotation_schema.json").write_text(
        schema_path.read_text(encoding="utf-8"), encoding="utf-8"
    )

    return {
        "manifest": {**manifest, "blinded_cases_sha256": blinded_sha, "author_labels_sha256": author_sha},
        "paths": {
            "data_dir": str(DATA_DIR).replace("\\", "/"),
            "report_dir": str(REPORT_DIR).replace("\\", "/"),
            "blinded_cases": str(blinded_path).replace("\\", "/"),
            "author_labels": str(author_path).replace("\\", "/"),
            "reviewer_ui": str(ui_dir / "index.html").replace("\\", "/"),
        },
        "n_blinded": len(blinded_cases),
        "n_author_labels": len(author_labels),
    }


def _reviewer_instructions() -> str:
    return f"""# Independent Reviewer Instructions (Blinded)

## Purpose

Judge Phase 8.9C system tool recommendations for cybersecurity findings.
You are reviewing **system outputs**, not confirming vulnerabilities.

## Blinded package

You receive finding description, evidence references, tool registry, and the
system recommendation / abstention / out-of-scope flags.

You will **not** receive author-intended (“gold”) labels.

## Judgments (pick one)

| Code | Meaning |
|------|---------|
| `correct_recommendation` | System actionable tool (or clear OOS/reject handling) is appropriate |
| `incorrect_recommendation` | System tool choice or handling is wrong |
| `acceptable_abstention` | System correctly abstained |
| `insufficient_evidence` | Evidence is too weak to endorse a tool recommendation |

Also record: `reviewer_rationale`, `confidence` (`low`/`medium`/`high`).
Optionally set `suggested_tool_id_if_incorrect` from the registry snapshot.

## Independence

- At least **two** independent reviewers (`reviewer_slot_01`, `reviewer_slot_02`).
- Do not discuss cases with the other reviewer before submitting.
- Do not invent judgments. Leave `completed=false` until you finish a case.

## Schema

Response schema version: `{RESPONSE_SCHEMA_VERSION}`

## Prohibitions

- Do not run scanners or GPU inference.
- Do not treat a recommendation as authorization or execution approval.
"""


def _adjudication_instructions() -> str:
    return f"""# Adjudication Instructions

Adjudication is **separate** from initial reviewer decisions.

1. Wait until both reviewer slots have `completed=true` for a case (when possible).
2. Record outcome in `adjudication.jsonl` only — do not edit reviewer files to force agreement.
3. Schema: `{ADJUDICATION_SCHEMA_VERSION}`
4. Outcomes: `uphold_reviewer_consensus`, `uphold_reviewer_01`, `uphold_reviewer_02`,
   `override_with_rationale`, `defer`, or leave `PENDING`.
5. Do not fabricate adjudicator identity or decisions.
"""


def _package_index(manifest: dict[str, Any], blinded_sha: str, author_sha: str) -> str:
    return f"""# Phase 8.9D Blinded Review Package Index

| Field | Value |
|-------|-------|
| Package ID | `{manifest["package_id"]}` |
| Version | `{manifest["package_version"]}` |
| Source dataset | `{manifest["source_dataset_id"]}` v{manifest["source_dataset_version"]} |
| N cases | {manifest["n_cases"]} |
| Reviewer slots | {manifest["n_reviewer_slots"]} ({", ".join(manifest["reviewer_slot_ids"])}) |
| Blinded cases SHA-256 | `{blinded_sha}` |
| Author labels SHA-256 | `{author_sha}` |
| Human validation claimed | **{manifest["human_validation_claimed"]}** |
| Reviews completed | **{manifest["reviews_completed"]}** |
| Fabricated judgments | **{manifest["fabricated_judgments"]}** |

## Layout

```
datasets/phase8/task_8_9d/
  annotation_schema.json
  blinded/          ← distribute to reviewers
  reviewer_slots/   ← empty UNASSIGNED templates
  adjudication/     ← separate from reviewer decisions
  author_intended_labels_SEPARATE/  ← NOT for reviewers
  reviewer_ui/      ← local blinded UI
```

## Status

Review **workflow prepared**. No independent human reviews have been completed yet.
"""


def _write_reviewer_ui(
    ui_dir: Path,
    blinded_cases: list[dict[str, Any]],
    registry: dict[str, Any],
) -> None:
    ui_dir.mkdir(parents=True, exist_ok=True)
    # Embed blinded cases only — no gold labels
    data_js = (
        "window.WEBSEC_REVIEW_DATA = "
        + json.dumps(
            {
                "package_schema_version": PACKAGE_SCHEMA_VERSION,
                "response_schema_version": RESPONSE_SCHEMA_VERSION,
                "human_validation_claimed": False,
                "cases": blinded_cases,
                "registry": registry,
                "judgments": [
                    "correct_recommendation",
                    "incorrect_recommendation",
                    "acceptable_abstention",
                    "insufficient_evidence",
                ],
                "note": "Blinded UI — author-intended labels are not included.",
            },
            ensure_ascii=False,
        )
        + ";\n"
    )
    (ui_dir / "data.js").write_text(data_js, encoding="utf-8")
    (ui_dir / "index.html").write_text(_ui_html(), encoding="utf-8")
    (ui_dir / "README.md").write_text(
        "# Blinded reviewer UI\n\n"
        "Open `index.html` in a browser (local file). "
        "Export filled responses and paste into the assigned "
        "`reviewer_slots/<slot>/responses.jsonl`.\n\n"
        "Gold / author-intended labels are **not** embedded.\n",
        encoding="utf-8",
    )


def _ui_html() -> str:
    return """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>WebSec-AI Blinded Recommendation Review (8.9D)</title>
  <style>
    :root { font-family: "Segoe UI", system-ui, sans-serif; color: #e8eef7; background: #0b1220; }
    body { margin: 0; padding: 24px; max-width: 960px; margin-inline: auto; }
    h1 { font-size: 1.35rem; }
    .banner { background: #1a2740; border: 1px solid #334155; padding: 12px 14px; border-radius: 8px; margin-bottom: 16px; }
    .card { background: #111827; border: 1px solid #243044; border-radius: 10px; padding: 16px; margin: 12px 0; }
    label { display: block; margin-top: 10px; font-size: 0.85rem; color: #94a3b8; }
    select, textarea, input, button { width: 100%; margin-top: 4px; padding: 8px; border-radius: 6px; border: 1px solid #334155; background: #0b1220; color: #e8eef7; }
    button { cursor: pointer; background: #1d4ed8; border: none; font-weight: 600; margin-top: 12px; }
    .meta { font-size: 0.85rem; color: #94a3b8; }
    code { color: #93c5fd; }
    .nav { display: flex; gap: 8px; align-items: center; }
    .nav button { width: auto; padding: 8px 14px; }
  </style>
</head>
<body>
  <h1>Blinded Finding → Tool Recommendation Review</h1>
  <div class="banner">
    Author-intended gold labels are <strong>not</strong> shown.
    This UI does not claim human validation. Export JSONL after completing cases.
    Do not run scanners. A recommendation is not an authorization.
  </div>
  <div class="nav">
    <button type="button" id="prev">Previous</button>
    <span id="pos" class="meta"></span>
    <button type="button" id="next">Next</button>
    <label style="width:auto;margin:0 0 0 12px">Slot
      <select id="slot" style="width:auto">
        <option value="reviewer_slot_01">reviewer_slot_01</option>
        <option value="reviewer_slot_02">reviewer_slot_02</option>
      </select>
    </label>
  </div>
  <div class="card" id="case"></div>
  <div class="card">
    <label>Judgment
      <select id="judgment">
        <option value="">— select —</option>
        <option value="correct_recommendation">correct_recommendation</option>
        <option value="incorrect_recommendation">incorrect_recommendation</option>
        <option value="acceptable_abstention">acceptable_abstention</option>
        <option value="insufficient_evidence">insufficient_evidence</option>
      </select>
    </label>
    <label>Confidence
      <select id="confidence">
        <option value="">— select —</option>
        <option value="low">low</option>
        <option value="medium">medium</option>
        <option value="high">high</option>
      </select>
    </label>
    <label>Suggested tool if incorrect (optional)
      <select id="suggested"></select>
    </label>
    <label>Rationale
      <textarea id="rationale" rows="4" placeholder="Required when completing a case"></textarea>
    </label>
    <button type="button" id="save">Save this case locally</button>
    <button type="button" id="export">Export responses JSONL</button>
    <pre class="meta" id="status"></pre>
  </div>
  <script src="./data.js"></script>
  <script>
    const data = window.WEBSEC_REVIEW_DATA;
    let idx = 0;
    const key = () => "websec_8_9d_" + document.getElementById("slot").value;
    function loadStore() {
      try { return JSON.parse(localStorage.getItem(key()) || "{}"); } catch { return {}; }
    }
    function saveStore(s) { localStorage.setItem(key(), JSON.stringify(s)); }
    function render() {
      const c = data.cases[idx];
      document.getElementById("pos").textContent = (idx+1) + " / " + data.cases.length + " · " + c.case_id;
      document.getElementById("case").innerHTML = `
        <div class="meta">priority: ${c.priority} · split shown as opaque id only via case_id</div>
        <h2>${c.finding_description}</h2>
        <p class="meta">finding_id: <code>${c.finding_id}</code> · scanner: <code>${c.scanner_source || "—"}</code></p>
        <p><strong>Asset:</strong> ${c.asset || "—"}</p>
        <p><strong>Evidence references:</strong> ${(c.evidence_references||[]).join(", ") || "(none)"}</p>
        <p><strong>Evidence sufficiency:</strong> ${c.evidence_sufficiency}</p>
        <p><strong>System recommended tool:</strong> <code>${c.system_recommended_tool_id || "(none — not actionable)"}</code></p>
        <p><strong>System abstention:</strong> ${c.system_abstention}</p>
        <p><strong>System out-of-scope:</strong> ${c.system_out_of_scope}</p>
        <p><strong>System status:</strong> ${c.system_recommendation_status}</p>
        <p class="meta">${c.system_recommendation_reason}</p>
        <p class="meta">${c.reviewer_prompt}</p>`;
      const sug = document.getElementById("suggested");
      sug.innerHTML = '<option value="">— none —</option>' +
        data.registry.tools.map(t => `<option value="${t.tool_id}">${t.tool_id} (${t.web_lab_scope})</option>`).join("");
      const st = loadStore()[c.case_id] || {};
      document.getElementById("judgment").value = st.judgment || "";
      document.getElementById("confidence").value = st.confidence || "";
      document.getElementById("suggested").value = st.suggested_tool_id_if_incorrect || "";
      document.getElementById("rationale").value = st.reviewer_rationale || "";
      document.getElementById("status").textContent = st.completed ? "Saved locally as completed." : "Not marked completed yet.";
    }
    document.getElementById("prev").onclick = () => { idx = (idx - 1 + data.cases.length) % data.cases.length; render(); };
    document.getElementById("next").onclick = () => { idx = (idx + 1) % data.cases.length; render(); };
    document.getElementById("slot").onchange = render;
    document.getElementById("save").onclick = () => {
      const c = data.cases[idx];
      const judgment = document.getElementById("judgment").value;
      const confidence = document.getElementById("confidence").value;
      const rationale = document.getElementById("rationale").value.trim();
      if (!judgment || !confidence || !rationale) {
        document.getElementById("status").textContent = "Judgment, confidence, and rationale are required.";
        return;
      }
      const store = loadStore();
      store[c.case_id] = {
        schema_version: data.response_schema_version,
        case_id: c.case_id,
        reviewer_slot_id: document.getElementById("slot").value,
        judgment, confidence,
        reviewer_rationale: rationale,
        suggested_tool_id_if_incorrect: document.getElementById("suggested").value || null,
        evidence_sufficient: null,
        out_of_scope_agree: null,
        completed: true,
        completed_at: new Date().toISOString(),
        reviewer_display_name: null,
        assignment_status: "LOCAL_DRAFT",
      };
      saveStore(store);
      document.getElementById("status").textContent = "Saved locally as completed.";
    };
    document.getElementById("export").onclick = () => {
      const store = loadStore();
      const lines = data.cases.map(c => {
        const row = store[c.case_id] || {
          schema_version: data.response_schema_version,
          case_id: c.case_id,
          reviewer_slot_id: document.getElementById("slot").value,
          judgment: null, reviewer_rationale: null, confidence: null,
          suggested_tool_id_if_incorrect: null, evidence_sufficient: null,
          out_of_scope_agree: null, completed: false, completed_at: null,
          reviewer_display_name: null, assignment_status: "UNASSIGNED",
        };
        return JSON.stringify(row);
      });
      const blob = new Blob([lines.join("\\n") + "\\n"], {type: "application/x-ndjson"});
      const a = document.createElement("a");
      a.href = URL.createObjectURL(blob);
      a.download = document.getElementById("slot").value + "_responses.jsonl";
      a.click();
    };
    render();
  </script>
</body>
</html>
"""
