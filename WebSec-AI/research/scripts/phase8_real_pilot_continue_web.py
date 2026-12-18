#!/usr/bin/env python3
"""Continue Phase 8 pilot: after nmap evidence, require a web tool proposal.

Does not claim hardcoded selection as LLM-driven. If the model proposes nmap again,
the proposal is rejected as non-progress and the model is asked again.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from research.scripts.phase8_real_autonomous_pilot import (  # noqa: E402
    ASSESSMENT_ID,
    FORBIDDEN_TOOLS,
    MAX_INVOKES,
    OBJECTIVE,
    OBS,
    OUT,
    SESSION_ID,
    TARGET,
    ask_model,
    capture_execution,
    execute_real,
    make_auth,
    new_id,
    utc_now,
    verify_frozen_adapter,
)
from research.authorization_v1.boundary import enforce_authorization
from research.observation_layer_v1.dual_write import DualWriteCoordinator
from research.observation_layer_v1.paths import ensure_layout

PRIOR_TOOLS = ["nmap_scan"]


def main() -> int:
    adapter = verify_frozen_adapter()
    ensure_layout(OBS)
    coord = DualWriteCoordinator(OBS)
    auth = make_auth()
    auth.invocations_used = 1  # nmap already used
    executed = list(PRIOR_TOOLS)
    exec_log = []
    selection_rows = []
    candidates = []
    context = (
        "nmap_scan ALREADY COMPLETED successfully on 127.0.0.1 port 3000 "
        "(HTTP/node service indicated). Do NOT propose nmap_scan again. "
        "Propose the NEXT authorized web tool for http://127.0.0.1:3000: "
        "zap_passive_or_active (passive) OR nuclei_scan (safe templates only)."
    )

    for attempt in range(1, 5):
        if auth.invocations_used >= MAX_INVOKES:
            break
        model = ask_model(OBJECTIVE, context=context)
        vr = model["vr"]
        decision = model["parsed"]
        prop = (decision.get("proposal") or {}) if isinstance(decision, dict) else {}
        tool = prop.get("tool_id")
        row = {
            "phase": "web_continuation",
            "attempt": attempt,
            "decision_kind": decision.get("decision_kind") if isinstance(decision, dict) else None,
            "model_proposed_tool": tool,
            "schema_ok": vr.schema_ok,
            "validation_ok": vr.ok,
            "validation_reasons": vr.reasons,
            "prompt": "P2",
            "adapter_sha256": adapter,
        }
        if not (vr.ok and decision.get("decision_kind") == "tool_proposal" and tool):
            row["policy"] = "no_executable_proposal"
            selection_rows.append(row)
            continue
        if tool in PRIOR_TOOLS or tool in executed:
            row["policy"] = "rejected_non_progress_duplicate_not_llm_selection"
            selection_rows.append(row)
            context += f"\nRejected repeat of {tool}. Choose zap_passive_or_active or nuclei_scan."
            continue
        if tool in FORBIDDEN_TOOLS:
            row["policy"] = "rejected_out_of_web_scope"
            selection_rows.append(row)
            continue
        args = dict(prop.get("tool_arguments") or {})
        if tool == "nmap_scan":
            args["target"] = "127.0.0.1"
            args["ports"] = "3000"
            args.setdefault("operation", "port_scan")
        else:
            args["target_url"] = TARGET
            args.setdefault(
                "operation",
                "passive_scan" if tool.startswith("zap") else "template_scan",
            )
        authz = enforce_authorization(auth=auth, tool_id=tool, arguments=args, session_id=SESSION_ID)
        row["authorization"] = authz.to_dict()
        if not authz.allowed:
            selection_rows.append(row)
            continue
        result = execute_real(tool, args, coord)
        auth.invocations_used += 1
        executed.append(tool)
        exec_log.append(
            {
                "phase": "web_continuation",
                "attempt": attempt,
                "model_proposed_tool": tool,
                "actual_executed_tool": tool,
                "arguments": args,
                "authorization_allowed": True,
                "result": result,
                "timestamp": utc_now(),
            }
        )
        row["execution"] = {
            "status": result.get("status") or ("OK" if result.get("ok") else "DONE"),
            "execution_id": result.get("execution_id"),
            "observation_id": result.get("observation_id"),
            "artifact_sha256": result.get("artifact_sha256"),
            "is_mock": result.get("is_mock", False),
        }
        selection_rows.append(row)
        norm = result.get("normalized") or {}
        if tool == "nuclei_scan":
            for tid in norm.get("template_ids") or []:
                if tid:
                    candidates.append(
                        {
                            "finding_id": new_id("cand"),
                            "category": "template_match",
                            "scanner_source": "nuclei_scan",
                            "asset": TARGET,
                            "template_id": tid,
                            "verification_status": "CANDIDATE",
                            "observation_id": result.get("observation_id"),
                            "artifact_sha256": result.get("artifact_sha256"),
                        }
                    )
        if tool == "zap_passive_or_active":
            for a in norm.get("alerts_preview") or []:
                candidates.append(
                    {
                        "finding_id": new_id("cand"),
                        "category": "web_alert",
                        "scanner_source": "zap_passive_or_active",
                        "asset": a.get("url") or TARGET,
                        "alert": a.get("alert"),
                        "risk": a.get("risk"),
                        "verification_status": "CANDIDATE",
                        "observation_id": result.get("observation_id"),
                        "artifact_sha256": result.get("artifact_sha256"),
                    }
                )
        context = f"Completed tools: {executed}. Last={tool} norm={json.dumps(norm)[:600]}"
        # Prefer getting both web tools if budget remains
        if "zap_passive_or_active" in executed and "nuclei_scan" in executed:
            break
        if tool in {"zap_passive_or_active", "nuclei_scan"}:
            remaining = {"zap_passive_or_active", "nuclei_scan"} - set(executed)
            if remaining:
                missing = sorted(remaining)[0]
                context += f" Next propose {missing} only."
            else:
                break

    # Append to existing logs
    with (OUT / "real_execution_log.jsonl").open("a", encoding="utf-8") as fh:
        for r in exec_log:
            fh.write(json.dumps(r, ensure_ascii=False, default=str) + "\n")
    with (OUT / "replanning_trace.jsonl").open("a", encoding="utf-8") as fh:
        for r in selection_rows:
            fh.write(json.dumps({"web_continuation": r}, ensure_ascii=False, default=str) + "\n")

    prior = json.loads((OUT / "candidate_findings.json").read_text(encoding="utf-8"))
    prior["candidates"].extend(candidates)
    prior["n_candidates"] = len(prior["candidates"])
    (OUT / "candidate_findings.json").write_text(json.dumps(prior, indent=2), encoding="utf-8")

    metrics = json.loads((OUT / "evaluation_metrics.json").read_text(encoding="utf-8"))
    metrics["execution"]["n_real_executions"] = metrics["execution"]["n_real_executions"] + len(exec_log)
    metrics["execution"]["tools_executed"] = list(dict.fromkeys(metrics["execution"]["tools_executed"] + executed[1:]))
    metrics["findings"]["n_candidates"] = prior["n_candidates"]
    metrics["web_continuation"] = {
        "selection_rows": selection_rows,
        "n_new_executions": len(exec_log),
        "tools": [e["actual_executed_tool"] for e in exec_log],
    }
    (OUT / "evaluation_metrics.json").write_text(json.dumps(metrics, indent=2), encoding="utf-8")

    # refresh manifest
    from research.scripts.phase8_real_autonomous_pilot import RAW

    arts = []
    for meta in RAW.glob("*.meta.json"):
        arts.append(json.loads(meta.read_text(encoding="utf-8")))
    (OUT / "scanner_artifact_manifest.json").write_text(
        json.dumps({"assessment_id": ASSESSMENT_ID, "target": TARGET, "n_executions": len(arts), "artifacts": arts}, indent=2),
        encoding="utf-8",
    )

    print(json.dumps({"done": True, "new_executions": len(exec_log), "tools": [e["actual_executed_tool"] for e in exec_log], "candidates": prior["n_candidates"]}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
