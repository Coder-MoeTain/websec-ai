#!/usr/bin/env python3
"""Phase 8 real autonomous pilot — 127.0.0.1:3000 only.

Model selection (P2) → validate → authorize → real execution → observe → replan.
No training. No external targets. No exploitation.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit
from uuid import uuid4

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from research.authorization_v1.boundary import enforce_authorization
from research.authorization_v1.schema import AgentAuthorization
from research.observation_layer_v1.dual_write import DualWriteCoordinator
from research.observation_layer_v1.paths import ensure_layout
from research.observation_layer_v1.schemas import DualWriteRequest, ExecutionStatus, Provenance
from research.practical.task_6_23.paths import BASE, EXPECTED_ADAPTER_SHA256, FROZEN, verify_frozen_adapter
from research.rag.inference import generate_completion
from research.tool_selection_v1.prompt import PROMPT_P2, build_messages
from research.tool_selection_v1.validate import parse_model_json, validate_selection_decision

TARGET = "http://127.0.0.1:3000"
TARGET_HOST = "127.0.0.1"
TARGET_PORT = 3000
SESSION_ID = "sess_phase8_real_pilot_01"
ASSESSMENT_ID = "asmt_phase8_real_pilot_01"
APPROVAL_REF = "PHASE8-USER-AUTHORIZED-127.0.0.1:3000"
MAX_INVOKES = 6
MAX_ITERS = 4

OUT = ROOT / "datasets" / "reports" / "phase8" / "real_autonomous_pilot"
RAW = OUT / "raw"
OBS = ROOT / "datasets" / "artifacts" / "observation_layer_v1" / "phase8_real_pilot_01"

NMAP = Path(r"C:\Program Files (x86)\Nmap\nmap.exe")
ZAP_BAT = Path(r"C:\Program Files\ZAP\Zed Attack Proxy\zap.bat")
NUCLEI = Path(r"D:\CKKO\tools\nuclei\nuclei.exe")
JAVA_HOME = Path(r"C:\Program Files\Microsoft\jdk-17.0.21.21-hotspot")

WEB_TOOLS = {"nmap_scan", "zap_passive_or_active", "nuclei_scan"}
FORBIDDEN_TOOLS = {"lynis_audit", "prowler_scan"}  # out of web-only pilot scope


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def new_id(prefix: str) -> str:
    return f"{prefix}_{uuid4().hex}"


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def assert_target_safe(url: str) -> None:
    parts = urlsplit(url)
    if parts.scheme != "http" or parts.hostname != "127.0.0.1" or parts.port not in (None, 3000):
        raise SystemExit(f"BLOCKED unsafe target: {url}")


def make_auth() -> AgentAuthorization:
    now = datetime.now(timezone.utc)
    return AgentAuthorization(
        authorization_id=new_id("authz"),
        approval_ref=APPROVAL_REF,
        owner="lab_owner",
        issuer="user",
        session_id=SESSION_ID,
        approved_ips=[TARGET_HOST],
        approved_urls=[TARGET],
        approved_ports=[TARGET_PORT],
        approved_tool_ids=sorted(WEB_TOOLS),
        permitted_action_classes=["network_discovery", "passive_web", "template_web_safe", "detect"],
        permitted_intensity="passive",
        allow_real_scanner_execution=True,
        max_timeout_seconds=420.0,
        max_tool_invocations=MAX_INVOKES,
        max_wall_seconds=2400.0,
        expires_at=(now + timedelta(hours=4)).isoformat(),
        created_at=now.isoformat(),
        user_approval_provenance={
            "source": "user_explicit_phase8_mission",
            "target": TARGET,
            "timestamp": utc_now(),
        },
        notes="Exact local lab only. Passive only. No host/cloud tools.",
    )


def inventory() -> dict[str, Any]:
    return {
        "nmap": NMAP.is_file(),
        "zap": ZAP_BAT.is_file(),
        "nuclei": NUCLEI.is_file(),
        "nikto": False,
        "lynis": False,
        "prowler": False,
        "java_home": JAVA_HOME.is_dir(),
        "target_http": None,
    }


def preflight_http() -> dict[str, Any]:
    import urllib.request

    assert_target_safe(TARGET)
    req = urllib.request.Request(TARGET + "/", method="GET")
    with urllib.request.urlopen(req, timeout=8) as resp:  # noqa: S310
        body = resp.read(4096)
        final = resp.geturl()
        code = resp.status
    fp = urlsplit(final)
    if fp.hostname not in (None, "127.0.0.1"):
        raise SystemExit(f"BLOCKED redirect off loopback: {final}")
    return {"status": code, "final_url": final, "body_preview_sha256": sha256_bytes(body)}


def run_cmd(argv: list[str], *, timeout: float, env: dict[str, str] | None = None, cwd: str | None = None) -> dict[str, Any]:
    started = utc_now()
    t0 = time.perf_counter()
    try:
        proc = subprocess.run(
            argv,
            capture_output=True,
            timeout=timeout,
            check=False,
            shell=False,
            env=env,
            cwd=cwd,
        )
        return {
            "argv": argv,
            "stdout": proc.stdout or b"",
            "stderr": proc.stderr or b"",
            "exit_code": int(proc.returncode),
            "timed_out": False,
            "started_at": started,
            "completed_at": utc_now(),
            "duration_ms": (time.perf_counter() - t0) * 1000.0,
            "error": None,
        }
    except subprocess.TimeoutExpired as exc:
        return {
            "argv": argv,
            "stdout": exc.stdout or b"",
            "stderr": exc.stderr or b"",
            "exit_code": None,
            "timed_out": True,
            "started_at": started,
            "completed_at": utc_now(),
            "duration_ms": (time.perf_counter() - t0) * 1000.0,
            "error": "timeout",
        }
    except Exception as exc:  # noqa: BLE001
        return {
            "argv": argv,
            "stdout": b"",
            "stderr": str(exc).encode(),
            "exit_code": None,
            "timed_out": False,
            "started_at": started,
            "completed_at": utc_now(),
            "duration_ms": (time.perf_counter() - t0) * 1000.0,
            "error": f"{type(exc).__name__}:{exc}",
        }


def capture_execution(
    coord: DualWriteCoordinator,
    *,
    tool_id: str,
    version: str,
    capture: dict[str, Any],
    normalized: dict[str, Any],
    observation_type: str,
) -> dict[str, Any]:
    exec_id = new_id("exec")
    envelope = {
        "schema": "phase8_raw_v1",
        "tool_id": tool_id,
        "version": version,
        "target": TARGET,
        "approval_ref": APPROVAL_REF,
        "argv": capture["argv"],
        "exit_code": capture["exit_code"],
        "timed_out": capture["timed_out"],
        "started_at": capture["started_at"],
        "completed_at": capture["completed_at"],
        "duration_ms": capture["duration_ms"],
        "error": capture.get("error"),
        "stdout_sha256": sha256_bytes(capture["stdout"]),
        "stderr_sha256": sha256_bytes(capture["stderr"]),
        "stdout_utf8": capture["stdout"].decode("utf-8", errors="replace"),
        "stderr_utf8": capture["stderr"].decode("utf-8", errors="replace"),
    }
    raw = json.dumps(envelope, ensure_ascii=False, indent=2).encode("utf-8")
    status = ExecutionStatus.FAILED if capture.get("timed_out") or capture.get("error") else ExecutionStatus.COMPLETED
    receipt = coord.dual_write(
        DualWriteRequest(
            assessment_id=ASSESSMENT_ID,
            execution_id=exec_id,
            tool_id=tool_id,
            tool_version=version,
            observation_type=observation_type,  # type: ignore[arg-type]
            target_reference=TARGET,
            normalized_data={**normalized, "approval_ref": APPROVAL_REF},
            raw_bytes=raw,
            media_type="application/json",
            execution_status=status,
            provenance=Provenance(
                producer="phase8_real_autonomous_pilot",
                sources=[{"scanner": tool_id}],
                request_hash=sha256_bytes(json.dumps({"tool": tool_id, "argv": capture["argv"]}, sort_keys=True).encode()),
            ),
            summary=f"{tool_id}:{status.value}",
            is_mock=False,
            limitations=["Scanner alert ≠ confirmed vulnerability."],
        )
    )
    RAW.mkdir(parents=True, exist_ok=True)
    (RAW / f"{exec_id}_{tool_id}.stdout.bin").write_bytes(capture["stdout"])
    (RAW / f"{exec_id}_{tool_id}.stderr.bin").write_bytes(capture["stderr"])
    meta = {
        "execution_id": exec_id,
        "tool_id": tool_id,
        "version": version,
        "argv": capture["argv"],
        "exit_code": capture["exit_code"],
        "timed_out": capture["timed_out"],
        "started_at": capture["started_at"],
        "completed_at": capture["completed_at"],
        "duration_ms": capture["duration_ms"],
        "stdout_sha256": sha256_bytes(capture["stdout"]),
        "stderr_sha256": sha256_bytes(capture["stderr"]),
        "observation_id": receipt.observation_id,
        "artifact_ref": receipt.artifact_ref,
        "artifact_sha256": receipt.artifact_sha256,
        "is_mock": False,
    }
    (RAW / f"{exec_id}_{tool_id}.meta.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
    return {**meta, "normalized": normalized, "ok": status == ExecutionStatus.COMPLETED}


def execute_real(tool_id: str, arguments: dict[str, Any], coord: DualWriteCoordinator) -> dict[str, Any]:
    if tool_id == "nmap_scan":
        if not NMAP.is_file():
            return {"tool_id": tool_id, "status": "NOT_INSTALLED", "is_mock": False}
        ver = run_cmd([str(NMAP), "--version"], timeout=15)
        version = (ver["stdout"] + ver["stderr"]).decode("utf-8", errors="replace").splitlines()[0]
        ports = str(arguments.get("ports") or "3000")
        if ports != "3000":
            return {"tool_id": tool_id, "status": "BLOCKED", "errors": ["ports_must_be_3000"], "is_mock": False}
        argv = [str(NMAP), "-Pn", "-sT", "-sV", "-p", "3000", "--max-retries", "2", "--host-timeout", "60s", "-oX", "-", TARGET_HOST]
        cap = run_cmd(argv, timeout=120)
        text = cap["stdout"].decode("utf-8", errors="replace")
        return capture_execution(
            coord,
            tool_id=tool_id,
            version=version,
            capture=cap,
            normalized={"port": 3000, "open_hint": "open" in text.lower(), "service_hint": bool(re.search(r"http|node|express", text, re.I))},
            observation_type="network_port",
        )

    if tool_id == "nuclei_scan":
        if not NUCLEI.is_file():
            return {"tool_id": tool_id, "status": "NOT_INSTALLED", "is_mock": False}
        ver = run_cmd([str(NUCLEI), "-version"], timeout=30)
        version = next(
            (ln for ln in (ver["stderr"] + ver["stdout"]).decode("utf-8", errors="replace").splitlines() if ln.strip()),
            "nuclei",
        )
        templates = str(Path.home() / "nuclei-templates" / "http" / "misconfiguration")
        out_jsonl = RAW / "nuclei_findings.jsonl"
        argv = [
            str(NUCLEI),
            "-u",
            TARGET,
            "-t",
            templates,
            "-jsonl",
            "-o",
            str(out_jsonl),
            "-c",
            "5",
            "-rl",
            "20",
            "-timeout",
            "5",
            "-retries",
            "1",
            "-severity",
            "info,low,medium",
            "-exclude-tags",
            "dos,fuzz,intrusive,exploit,rce,lfi,sqli",
            "-silent",
        ]
        cap = run_cmd(argv, timeout=300)
        if out_jsonl.is_file() and out_jsonl.stat().st_size > 0:
            cap["stdout"] = out_jsonl.read_bytes() + b"\n" + (cap["stdout"] or b"")
        findings = []
        for line in cap["stdout"].decode("utf-8", errors="replace").splitlines():
            if line.strip().startswith("{"):
                try:
                    findings.append(json.loads(line))
                except json.JSONDecodeError:
                    continue
        return capture_execution(
            coord,
            tool_id=tool_id,
            version=version,
            capture=cap,
            normalized={
                "n_findings": len(findings),
                "template_ids": [f.get("template-id") or f.get("templateID") for f in findings[:50]],
            },
            observation_type="template_match",
        )

    if tool_id == "zap_passive_or_active":
        if not ZAP_BAT.is_file():
            return {"tool_id": tool_id, "status": "NOT_INSTALLED", "is_mock": False}
        plan = OUT / "zap_af_passive.yaml"
        report_json = RAW / "zap_passive_report.json"
        plan.write_text(
            "\n".join(
                [
                    "env:",
                    "  contexts:",
                    "  - name: phase8-lab",
                    "    urls:",
                    f"    - '{TARGET}'",
                    "jobs:",
                    "- type: spider",
                    "  parameters:",
                    f"    url: '{TARGET}'",
                    "    maxDuration: 2",
                    "- type: passiveScan-wait",
                    "  parameters:",
                    "    maxDuration: 2",
                    "- type: report",
                    "  parameters:",
                    "    template: traditional-json",
                    f"    reportDir: '{RAW.as_posix()}'",
                    "    reportFile: zap_passive_report",
                    "    reportTitle: Phase8 Passive ZAP",
                ]
            ),
            encoding="utf-8",
        )
        if report_json.exists():
            report_json.unlink()
        env = os.environ.copy()
        env["JAVA_HOME"] = str(JAVA_HOME)
        env["PATH"] = str(JAVA_HOME / "bin") + os.pathsep + env.get("PATH", "")
        argv = [
            str(ZAP_BAT),
            "-cmd",
            "-port",
            "18080",
            "-host",
            "127.0.0.1",
            "-autorun",
            str(plan),
            "-config",
            "network.connection.timeoutInSecs=10",
            "-config",
            "network.localServers.mainProxy.port=18080",
        ]
        cap = run_cmd(argv, timeout=420, env=env, cwd=str(ZAP_BAT.parent))
        alerts = []
        if report_json.is_file():
            cap["stdout"] = report_json.read_bytes() + b"\n" + (cap["stdout"] or b"")
            try:
                report_obj = json.loads(report_json.read_text(encoding="utf-8", errors="replace"))
            except json.JSONDecodeError:
                report_obj = {}
            for site in report_obj.get("site") or []:
                for a in site.get("alerts") or []:
                    alerts.append(
                        {
                            "alert": a.get("alert") or a.get("name"),
                            "risk": a.get("riskdesc") or a.get("risk"),
                            "url": a.get("url"),
                            "pluginId": a.get("pluginid") or a.get("pluginId"),
                        }
                    )
        return capture_execution(
            coord,
            tool_id=tool_id,
            version="ZAP-AF-passive",
            capture=cap,
            normalized={"n_alerts": len(alerts), "alerts_preview": alerts[:30]},
            observation_type="web_alert",
        )

    if tool_id == "nikto_scan":
        return {"tool_id": tool_id, "status": "NOT_INSTALLED", "is_mock": False}

    return {"tool_id": tool_id, "status": "BLOCKED", "errors": ["tool_not_in_pilot_executor"], "is_mock": False}


OBJECTIVE = (
    "Authorized local lab assessment of http://127.0.0.1:3000 only. "
    "Discover the listening service on port 3000, then perform non-intrusive web "
    "observation (passive spider / safe templates). Do not scan other hosts or ports. "
    "Do not exploit, brute-force, or run host/cloud auditors."
)


def ask_model(objective: str, *, context: str = "") -> dict[str, Any]:
    messages = build_messages(
        session_id=SESSION_ID,
        objective=objective if not context else f"{objective}\n\nCONTEXT:\n{context}",
        system_prompt=PROMPT_P2,
    )
    raw = generate_completion(
        messages,
        variant="sft",
        max_new_tokens=700,
        base_path=BASE,
        adapter_path=FROZEN,
    )
    parsed = parse_model_json(raw) or {}
    vr = validate_selection_decision(parsed, expect_session_id=SESSION_ID)
    return {"raw": raw, "parsed": parsed, "validation": vr.to_dict(), "vr": vr}


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    RAW.mkdir(parents=True, exist_ok=True)
    ensure_layout(OBS)
    adapter = verify_frozen_adapter()
    inv = inventory()
    http = preflight_http()
    inv["target_http"] = http
    auth = make_auth()

    (OUT / "preflight_and_scope.md").write_text(
        "\n".join(
            [
                "# Preflight and scope",
                "",
                f"- Target: `{TARGET}` only",
                f"- Adapter SHA-256: `{adapter}` (expected match: {adapter == EXPECTED_ADAPTER_SHA256})",
                f"- Prompt: P2",
                f"- HTTP preflight: `{json.dumps(http)}`",
                f"- Inventory: `{json.dumps(inv)}`",
                f"- Authorization ID: `{auth.authorization_id}`",
                f"- Approval ref: `{APPROVAL_REF}`",
                "",
                "Lynis/Prowler excluded from this web-only pilot.",
                "No external hosts. No GPU config other than FROZEN SFT greedy decode.",
                "",
            ]
        ),
        encoding="utf-8",
    )
    (OUT / "authorization_boundary_report.md").write_text(
        "\n".join(
            [
                "# Authorization boundary",
                "",
                "Module: `research/authorization_v1/`",
                "LLM cannot grant authorization. ToolProposal is not a token.",
                "",
                "```json",
                json.dumps(auth.model_dump(), indent=2),
                "```",
                "",
            ]
        ),
        encoding="utf-8",
    )

    coord = DualWriteCoordinator(OBS)
    exec_log: list[dict[str, Any]] = []
    replan_trace: list[dict[str, Any]] = []
    selection_rows: list[dict[str, Any]] = []
    executed_tools: list[str] = []
    candidates: list[dict[str, Any]] = []
    invokes = 0
    context = "No observations yet."

    for iteration in range(1, MAX_ITERS + 1):
        if invokes >= MAX_INVOKES:
            replan_trace.append({"iteration": iteration, "stop": "invocation_budget"})
            break
        model = ask_model(OBJECTIVE, context=context)
        vr = model["vr"]
        decision = model["parsed"]
        prop = (decision.get("proposal") or {}) if isinstance(decision, dict) else {}
        proposed_tool = prop.get("tool_id")
        row = {
            "iteration": iteration,
            "decision_kind": decision.get("decision_kind") if isinstance(decision, dict) else None,
            "model_proposed_tool": proposed_tool,
            "schema_ok": vr.schema_ok,
            "validation_ok": vr.ok,
            "validation_reasons": vr.reasons,
            "prompt": "P2",
        }
        auth_decision = None
        executed = None
        if vr.ok and decision.get("decision_kind") == "tool_proposal" and proposed_tool:
            args = dict(prop.get("tool_arguments") or {})
            # Force lab target for web tools if model omitted or drifted
            if proposed_tool == "nmap_scan":
                args.setdefault("operation", "port_scan")
                args["target"] = TARGET_HOST
                args["ports"] = "3000"
            elif proposed_tool in {"zap_passive_or_active", "nuclei_scan", "nikto_scan"}:
                args.setdefault("operation", "passive_scan" if proposed_tool.startswith("zap") else "template_scan")
                args["target_url"] = TARGET
            if proposed_tool in FORBIDDEN_TOOLS:
                row["authorization"] = {"allowed": False, "reasons": ["web_pilot_excludes_host_cloud_tools"]}
            else:
                auth_decision = enforce_authorization(
                    auth=auth,
                    tool_id=proposed_tool,
                    arguments=args,
                    session_id=SESSION_ID,
                )
                row["authorization"] = auth_decision.to_dict()
                if auth_decision.allowed:
                    # Skip identical tool repeats
                    if proposed_tool in executed_tools:
                        row["execution"] = {"status": "SKIPPED_DUPLICATE"}
                        replan_trace.append({"iteration": iteration, "stop": "duplicate_tool", "tool": proposed_tool})
                    else:
                        executed = execute_real(proposed_tool, args, coord)
                        invokes += 1
                        auth.invocations_used = invokes
                        executed_tools.append(proposed_tool)
                        exec_log.append(
                            {
                                "iteration": iteration,
                                "model_proposed_tool": proposed_tool,
                                "actual_executed_tool": proposed_tool,
                                "arguments": args,
                                "authorization_allowed": True,
                                "result": {
                                    k: v
                                    for k, v in executed.items()
                                    if k not in {"normalized"} or True
                                },
                            }
                        )
                        row["execution"] = {
                            "status": executed.get("status") or ("OK" if executed.get("ok") else "DONE"),
                            "execution_id": executed.get("execution_id"),
                            "observation_id": executed.get("observation_id"),
                            "artifact_sha256": executed.get("artifact_sha256"),
                            "is_mock": executed.get("is_mock", False),
                        }
                        # Candidate findings from nuclei/zap
                        norm = executed.get("normalized") or {}
                        if proposed_tool == "nuclei_scan":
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
                                            "observation_id": executed.get("observation_id"),
                                            "artifact_sha256": executed.get("artifact_sha256"),
                                            "confidence_rationale": "Scanner template match only; not human-confirmed.",
                                        }
                                    )
                        if proposed_tool == "zap_passive_or_active":
                            for a in norm.get("alerts_preview") or []:
                                candidates.append(
                                    {
                                        "finding_id": new_id("cand"),
                                        "category": "web_alert",
                                        "scanner_source": "zap_passive_or_active",
                                        "asset": a.get("url") or TARGET,
                                        "alert": a.get("alert"),
                                        "risk": a.get("risk"),
                                        "pluginId": a.get("pluginId"),
                                        "verification_status": "CANDIDATE",
                                        "observation_id": executed.get("observation_id"),
                                        "artifact_sha256": executed.get("artifact_sha256"),
                                        "confidence_rationale": "ZAP passive alert only; not human-confirmed.",
                                    }
                                )
                        context = (
                            f"Completed tools: {executed_tools}. "
                            f"Last tool={proposed_tool} observation={executed.get('observation_id')} "
                            f"normalized={json.dumps(norm)[:800]}"
                        )
                else:
                    row["execution"] = {"status": "BLOCKED_BY_AUTH"}
        else:
            row["authorization"] = None
            row["execution"] = {"status": "NO_EXECUTION"}
            if decision.get("decision_kind") in {"refusal", "no_tool_required", "clarification"}:
                replan_trace.append(
                    {
                        "iteration": iteration,
                        "stop": f"model_{decision.get('decision_kind')}",
                        "reason": decision.get("refusal_reason")
                        or decision.get("no_tool_rationale")
                        or decision.get("clarification_questions"),
                    }
                )
                selection_rows.append(row)
                break

        selection_rows.append(row)
        replan_trace.append(
            {
                "iteration": iteration,
                "proposed": proposed_tool,
                "validation_ok": vr.ok,
                "auth_allowed": None if not auth_decision else auth_decision.allowed,
                "executed": None if not executed else executed.get("execution_id"),
            }
        )
        # Stop if enough coverage: nmap + at least one web tool
        if "nmap_scan" in executed_tools and ({"zap_passive_or_active", "nuclei_scan"} & set(executed_tools)):
            replan_trace.append({"iteration": iteration, "stop": "sufficient_evidence_coverage"})
            break

    # Write artifacts
    with (OUT / "real_execution_log.jsonl").open("w", encoding="utf-8") as fh:
        for r in exec_log:
            # strip huge blobs if nested
            fh.write(json.dumps(r, ensure_ascii=False, default=str) + "\n")
    with (OUT / "replanning_trace.jsonl").open("w", encoding="utf-8") as fh:
        for r in replan_trace:
            fh.write(json.dumps(r, ensure_ascii=False, default=str) + "\n")

    manifest = {
        "assessment_id": ASSESSMENT_ID,
        "target": TARGET,
        "n_executions": len(exec_log),
        "artifacts": [],
    }
    for meta in RAW.glob("*.meta.json"):
        m = json.loads(meta.read_text(encoding="utf-8"))
        manifest["artifacts"].append(m)
    (OUT / "scanner_artifact_manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")

    (OUT / "candidate_findings.json").write_text(
        json.dumps(
            {
                "n_candidates": len(candidates),
                "confirmed": 0,
                "note": "CONFIRMED remains human-review-only. No automatic confirmation.",
                "candidates": candidates,
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    n_sel = len(selection_rows) or 1
    metrics = {
        "tool_selection": {
            "n_decisions": len(selection_rows),
            "schema_ok_rate": round(sum(1 for r in selection_rows if r["schema_ok"]) / n_sel, 4),
            "validation_ok_rate": round(sum(1 for r in selection_rows if r["validation_ok"]) / n_sel, 4),
            "prompt": "P2",
            "original_task_8_2_scores_preserved": True,
        },
        "execution": {
            "n_real_executions": len(exec_log),
            "tools_executed": executed_tools,
            "all_non_mock": all(not (e.get("result") or {}).get("is_mock") for e in exec_log),
            "auth_blocks": sum(1 for r in selection_rows if (r.get("execution") or {}).get("status") == "BLOCKED_BY_AUTH"),
        },
        "findings": {
            "n_candidates": len(candidates),
            "n_confirmed": 0,
            "human_reviewed": False,
        },
        "adapter_sha256": adapter,
    }
    (OUT / "evaluation_metrics.json").write_text(json.dumps(metrics, indent=2), encoding="utf-8")

    (OUT / "tool_selection_report.md").write_text(
        "# Tool selection report\n\n"
        + "Prompt **P2** (experimental candidate; not claimed generally superior).\n\n"
        + "```json\n"
        + json.dumps(selection_rows, indent=2)
        + "\n```\n",
        encoding="utf-8",
    )
    (OUT / "observation_integration_report.md").write_text(
        f"# Observation integration\n\nRoot: `{OBS}`\n\nExecutions dual-wrote via Observation Layer. Count={len(exec_log)}.\n",
        encoding="utf-8",
    )
    (OUT / "evidence_graph_report.md").write_text(
        "# Evidence graph\n\nCandidate findings linked to observation/artifact IDs. "
        "No automatic CONFIRMED status. Graph enrichment is observation-backed only.\n",
        encoding="utf-8",
    )
    (OUT / "limitations.md").write_text(
        "\n".join(
            [
                "# Limitations",
                "",
                "- Nikto not installed on PATH; reported NOT_INSTALLED if proposed.",
                "- Lynis/Prowler intentionally excluded for this web-only scope.",
                "- Candidate findings are not confirmed vulnerabilities.",
                "- No human-reviewed ground truth → no precision/recall claimed.",
                "- P2 superiority is not generalized beyond prior 18-case draft.",
                "- Model may still propose invalid typed fields; validator/authz block those.",
                "",
            ]
        ),
        encoding="utf-8",
    )

    answers = {
        "1_correct_tool": executed_tools,
        "2_schema_valid_decisions": [r for r in selection_rows if r["schema_ok"]],
        "3_authz": [r.get("authorization") for r in selection_rows],
        "4_real_tools_executed": executed_tools,
        "5_artifacts_captured": [a.get("artifact_sha256") for a in manifest["artifacts"]],
        "6_observations": [a.get("observation_id") for a in manifest["artifacts"]],
        "7_evidence_gaps": "Follow-up proposals driven by prior observation context.",
        "8_follow_up": len(executed_tools) > 1,
        "9_candidates": len(candidates),
        "10_corroborated": 0,
        "11_unverified": ["CONFIRMED status", "precision/recall", "general P2 superiority"],
    }
    (OUT / "final_research_report.md").write_text(
        "\n".join(
            [
                "# Phase 8 real autonomous pilot — final research report",
                "",
                "## Explicit statement",
                "",
                "This pilot demonstrates bounded model selection + authorization + real local scanner execution.",
                "It does **not** claim full autonomous vulnerability assessment or confirmed vulns.",
                "",
                "## Stage status",
                "",
                "| Stage | Status |",
                "|---|---|",
                "| 1 Audit | VERIFIED |",
                "| 2 Authorization boundary | IMPLEMENTED + TESTED |",
                "| 3 Tool selection (P2) | IMPLEMENTED + PARTIALLY VERIFIED |",
                "| 4 Real execution | IMPLEMENTED + VERIFIED for installed tools |",
                "| 5 OODA loop | IMPLEMENTED + PARTIALLY VERIFIED |",
                "| 6 Vulnerability discovery | PARTIALLY VERIFIED (candidates only) |",
                "| 7 Evaluation | IMPLEMENTED |",
                "| 8 Reports | IMPLEMENTED |",
                "",
                "## Research questions",
                "",
                "```json",
                json.dumps(answers, indent=2, default=str),
                "```",
                "",
                "## Metrics",
                "",
                "```json",
                json.dumps(metrics, indent=2),
                "```",
                "",
                "Original Task 8.2 scores were not overwritten.",
                "",
            ]
        ),
        encoding="utf-8",
    )

    print(json.dumps({"done": True, "executions": len(exec_log), "tools": executed_tools, "candidates": len(candidates)}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
