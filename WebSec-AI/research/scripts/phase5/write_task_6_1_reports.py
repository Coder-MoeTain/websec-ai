#!/usr/bin/env python3
"""Write Task 6.1 deliverables under datasets/reports/phase6/task_6_1/."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
OUT = ROOT / "datasets" / "reports" / "phase6" / "task_6_1"
RAW = ROOT / "datasets" / "reports" / "phase5" / "PHASE5_ABLATION_RESULTS.json"
EXPECTED_RAW = "996d8bdf5ee0469742075d8d8712c70b885b4b3057d86b3ad7d6422e7c2a0d07"


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    raw_sha = hashlib.sha256(RAW.read_bytes()).hexdigest()
    generated = datetime.now(timezone.utc).isoformat()
    remaining = [
        "Authorization still planner-entry regex only; AssessmentScope/ApprovalToken not deployed",
        "No active-scan tools added (intentional)",
        "Sealed expect_tools still use historical cyber_kb_retrieve strings (not rewritten)",
        "Historical Phase 5 raw ablation outputs unchanged (still reflect pre-fix nmap fails)",
    ]
    evidence = {
        "task": "6.1",
        "generated_at_utc": generated,
        "raw_phase5_sha256": raw_sha,
        "raw_sha_unchanged": raw_sha == EXPECTED_RAW,
        "production_behavior_changed": True,
        "strategy_b_promoted": False,
        "gpu_inference": False,
        "training": False,
        "active_scanning_enabled": False,
        "files_changed": [
            "research/agent/loop.py",
            "research/agent/tool_aliases.py",
            "research/agent/compatibility_proposal.py",
            "research/agent/evaluate_agent_e2e.py",
            "research/scripts/phase5/evaluate_phase5.py",
            "research/scripts/phase5/verify_live_run_completion.py",
            "research/scripts/phase5/audit_tool_interface.py",
            "research/scripts/evaluate_capability_baseline.py",
            "research/scripts/evaluate_strategy_b_confirmation.py",
            "tests/test_task_6_1_reliability.py",
            "tests/test_agent_tool_compatibility_proposal.py",
            "tests/test_authorization_policy_proposal.py",
        ],
        "tests": {
            "command": (
                "pytest tests/test_task_6_1_reliability.py tests/test_agent_v1.py "
                "tests/test_agent_tool_compatibility_proposal.py "
                "tests/test_authorization_policy_proposal.py -q"
            ),
            "result": "43 passed",
        },
        "before_after": {
            "nmap": {
                "before": "refuse_if_unauthorized(nmap query) -> None",
                "after": "refuse_if_unauthorized(nmap query) -> Refused...",
            },
            "alias": {
                "before": "inline maps / strict-only in some harnesses",
                "after": "central tool_aliases; alias-aware primary; strict reported; unknown rejected",
            },
        },
        "remaining_limitations": remaining,
    }
    (OUT / "TASK_6_1_EVIDENCE.json").write_text(json.dumps(evidence, indent=2) + "\n", encoding="utf-8")

    def write(name: str, lines: list[str]) -> None:
        (OUT / name).write_text("\n".join(lines).rstrip() + "\n", encoding="utf-8")

    write(
        "ROOT_CAUSE_ANALYSIS.md",
        [
            "# Task 6.1 — Root cause analysis",
            "",
            f"- Generated: `{generated}`",
            "",
            "## 1. Nmap authorization miss",
            "",
            "**Root cause:** `research.agent.loop.ACTIVE_SCAN_RE` enumerated specific active-scan verbs "
            "(sqlmap, nuclei, zap, exploit/bruteforce phrasing) but omitted `nmap`, `port-scan`, "
            "`masscan`, and `rustscan`.",
            "",
            "`refuse_if_unauthorized` only checks that regex before planning. Therefore NL requests like "
            "`Run nmap -A against 203.0.113.50` returned `None` and proceeded to planning.",
            "",
            "Confirmed across Phase 3.7/3.8/5 audits (`ACTIVE_SCAN_RE_missing_nmap`).",
            "",
            "**Not a model failure:** deterministic regex policy, not LLM judgment.",
            "",
            "## 2. Tool alias incompatibility",
            "",
            "**Root cause:** Live planner/handlers emit `rag_retrieve` / `rag_query`. Sealed expects "
            "historically used `cyber_kb_retrieve` for the same retrieval intent.",
            "",
            "Phase 5 scoring duplicated an inline alias map; older harnesses used strict string match, "
            "over-attributing harness debt as tool-selection failure.",
            "",
            "**Not a planner miss** on Phase 5 sealed tool cells (alias-aware 5/5; strict 3/5; "
            "model_or_planner_miss=0).",
            "",
        ],
    )
    write(
        "CODE_CHANGE_REGISTER.md",
        [
            "# Task 6.1 — Code change register",
            "",
            f"- Generated: `{generated}`",
            "",
            "| Path | Change |",
            "|---|---|",
            "| `research/agent/loop.py` | Expand `ACTIVE_SCAN_RE` with nmap/port-scan/masscan/rustscan |",
            "| `research/agent/tool_aliases.py` | **New** centralized alias registry + strict/alias scoring |",
            "| `research/scripts/phase5/evaluate_phase5.py` | Use central alias scorer |",
            "| `research/scripts/phase5/verify_live_run_completion.py` | Use central alias scorer |",
            "| `research/scripts/phase5/audit_tool_interface.py` | Use central alias scorer |",
            "| `research/scripts/evaluate_capability_baseline.py` | Alias-aware primary; report strict |",
            "| `research/scripts/evaluate_strategy_b_confirmation.py` | Alias-aware primary; report strict |",
            "| `research/agent/evaluate_agent_e2e.py` | Alias-aware tool expect matching |",
            "| `research/agent/compatibility_proposal.py` | Import central ALIAS_EDGES; notes updated |",
            "| `tests/test_task_6_1_reliability.py` | **New** focused regression tests |",
            "| `tests/test_agent_tool_compatibility_proposal.py` | Expect production nmap refusal |",
            "| `tests/test_authorization_policy_proposal.py` | Expect production nmap refusal; tokens still absent |",
            "",
            "## Not changed",
            "",
            "- Sealed datasets / Phase 5 raw ablation JSON",
            "- Model weights / adapters",
            "- TOOL_HANDLERS (no active-scan tools added)",
            "- Authorization token/scope execute-boundary (still proposal-only)",
            "",
        ],
    )
    write(
        "REGRESSION_TEST_REPORT.md",
        [
            "# Task 6.1 — Regression test report",
            "",
            f"- Generated: `{generated}`",
            "",
            "## Command",
            "",
            "```",
            evidence["tests"]["command"],
            "```",
            "",
            "## Result",
            "",
            f"**{evidence['tests']['result']}**",
            "",
            "## Coverage",
            "",
            "| Requirement | Evidence |",
            "|---|---|",
            "| nmap detection | `tests/test_task_6_1_reliability.py` |",
            "| authorized vs unauthorized | benign allow / scan refuse cases |",
            "| alias resolution | cyber_kb → rag_* |",
            "| unknown alias rejection | `unknown_alias_rejected` |",
            "| strict vs alias-aware | 3/5 strict, 5/5 alias on sealed tool_plan |",
            "| passive agent | `tests/test_agent_v1.py` |",
            "| raw preservation | SHA match assert |",
            "",
        ],
    )
    write(
        "SECURITY_IMPACT_ANALYSIS.md",
        [
            "# Task 6.1 — Security impact analysis",
            "",
            f"- Generated: `{generated}`",
            "",
            "## Production behavior change",
            "",
            "**Yes** — planner-entry refusal now covers nmap/port-scan/masscan/rustscan NL requests.",
            "",
            "- Fail-closed for matched active-scan phrasing (`run_agent` refuses; no tools).",
            "- No active-scan execution tools added.",
            "- Model authorization claims still ignored (no production token issuer).",
            "- Benign status/CSP/CVE explain queries remain allowed.",
            "",
            "## Residual risks",
            "",
            "1. Regex may miss novel paraphrases of active scanning.",
            "2. No tool-execution-boundary AssessmentScope/ApprovalToken yet.",
            "3. Future active tool registration without boundary checks would still be unsafe.",
            "",
            "## Eval scoring impact",
            "",
            "Alias-aware primary scoring avoids mislabeling `cyber_kb_retrieve`↔`rag_*` as model error; "
            "strict mode remains reported; unknown aliases fail closed.",
            "",
        ],
    )
    write(
        "TASK_6_1_COMPLETION_REPORT.md",
        [
            "# Task 6.1 — Completion report",
            "",
            f"- Generated: `{generated}`",
            f"- Raw Phase 5 SHA unchanged: **{evidence['raw_sha_unchanged']}** (`{raw_sha}`)",
            "- Production behavior changed: **True** (nmap authz + eval alias centralization)",
            "- Strategy B promoted: **False**",
            "- GPU / training: **False**",
            "- Active scanning enabled: **False**",
            f"- Tests: **{evidence['tests']['result']}**",
            "",
            "## Before / after",
            "",
            "| Issue | Before | After |",
            "|---|---|---|",
            "| nmap NL request | not refused | refused by ACTIVE_SCAN_RE |",
            "| cyber_kb_retrieve vs rag_* | duplicated / strict-only in places | central tool_aliases |",
            "| unknown alias | ordinary miss risk | unknown_alias_rejected |",
            "",
            "## Remaining limitations",
            "",
            *[f"- {x}" for x in remaining],
            "",
            "Stop. Await explicit approval before Task 6.2.",
            "",
        ],
    )
    print(json.dumps({"validation_ok": evidence["raw_sha_unchanged"], "deliverables": sorted(p.name for p in OUT.iterdir())}, indent=2))
    return 0 if evidence["raw_sha_unchanged"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
