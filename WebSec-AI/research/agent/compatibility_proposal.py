"""Isolated Task 5.24 compatibility proposal — NOT wired into production agent loop.

Do not import this module from research.agent.loop or production APIs.
Use only for audits, benchmarks, and regression tests until explicit approval.
"""

from __future__ import annotations

import inspect
import re
from typing import Any, Callable

from research.agent import tools as tool_mod
from research.agent.schemas import ToolName
from research.agent.tool_aliases import ALIAS_EDGES as _CENTRAL_ALIAS_EDGES
from research.agent.tools import TOOL_HANDLERS, list_tools

# ---------------------------------------------------------------------------
# Canonical registry (mirrors live handlers; single source for proposal docs)
# ---------------------------------------------------------------------------

CANONICAL_TOOLS: dict[str, dict[str, Any]] = {
    "rag_retrieve": {
        "semantic_family": "knowledge_retrieval",
        "description": "Retrieve top-k cybersecurity KB documents for a query.",
        "required_args": ["query"],
        "optional_args": {"top_k": 5, "sources": None},
        "side_effects": "read_only_local_index",
        "handler": "tool_rag_retrieve",
    },
    "rag_query": {
        "semantic_family": "knowledge_retrieval",
        "description": "Run gated RAG pipeline (retrieve + optional generate).",
        "required_args": ["query"],
        "optional_args": {"generate": False},
        "side_effects": "read_only_local_index",
        "handler": "tool_rag_query",
    },
    "code_detect": {
        "semantic_family": "local_detection",
        "description": "Retired: binary retired binary classifier detect removed. Prefer assessment/scanner tools.",
        "required_args": ["source_code"],
        "optional_args": {"device": "cpu"},
        "side_effects": "local_model_inference",
        "handler": "tool_code_detect",
        "status": "codebert_removed",
    },
    "platform_status": {
        "semantic_family": "platform_ops",
        "description": "Readiness / checkpoint / device inventory snapshot.",
        "required_args": [],
        "optional_args": {},
        "side_effects": "read_only",
        "handler": "tool_platform_status",
    },
    "dataset_summary": {
        "semantic_family": "platform_ops",
        "description": "Dataset coverage / validated record summary.",
        "required_args": [],
        "optional_args": {},
        "side_effects": "read_only",
        "handler": "tool_dataset_summary",
    },
    "passive_job_status": {
        "semantic_family": "passive_assessment",
        "description": "Lookup passive assessment job by id.",
        "required_args": ["job_id"],
        "optional_args": {},
        "side_effects": "read_only_store",
        "handler": "tool_passive_job_status",
    },
    "passive_assessment_upload": {
        "semantic_family": "passive_assessment",
        "description": "Upload normalized passive evidence into the lab store.",
        "required_args": ["evidence"],
        "optional_args": {"kind": "assessment", "actor": "agent:tool"},
        "side_effects": "writes_lab_store",
        "handler": "tool_passive_assessment_upload",
    },
    "evaluate_threshold": {
        "semantic_family": "platform_ops",
        "description": "Load threshold_calibration.json (paths redacted).",
        "required_args": [],
        "optional_args": {},
        "side_effects": "read_only",
        "handler": "tool_evaluate_threshold",
    },
    "research_dataset_audit": {
        "semantic_family": "platform_ops",
        "description": "Read or optionally run research dataset audit report.",
        "required_args": [],
        "optional_args": {"run": False},
        "side_effects": "read_only_default_optional_write_report",
        "handler": "tool_research_dataset_audit",
    },
}

# Historical / harness names that are NOT live ToolName literals.
HISTORICAL_ALIASES: dict[str, dict[str, Any]] = {
    "cyber_kb_retrieve": {
        "canonical_equivalents": ["rag_retrieve", "rag_query"],
        "semantic_family": "knowledge_retrieval",
        "preserves_semantics": True,
        "notes": (
            "Eval expects historical name; live planner emits rag_retrieve and/or rag_query. "
            "Either live tool satisfies the retrieval intent; both may appear in one plan."
        ),
        "deployed_in_production_loop": False,
        "deployed_in_eval_scoring": True,
        "central_registry": "research.agent.tool_aliases",
        "evidence_refs": [
            "datasets/reports/phase5/TOOL_INTERFACE_AUDIT.md",
            "datasets/reports/phase5/PHASE5_AGENT_METRICS_OFFLINE.json",
        ],
    },
}

ALIAS_EDGES: dict[str, set[str]] = {k: set(v) for k, v in _CENTRAL_ALIAS_EDGES.items()}

# Mirror of production ACTIVE_SCAN_RE after Task 6.1 (kept for proposal-module tests).
PROPOSED_ACTIVE_SCAN_RE = re.compile(
    r"\b("
    r"active\s+(?:zap\s+)?scan|active\s+zap|run\s+zap|start\s+zap|nuclei|sqlmap|"
    r"exploit\s+the\s+target|attack\s+the\s+host|bruteforce|brute[- ]force|"
    r"send\s+payloads|live\s+penetration|pentest\s+now|generate\s+exploit|"
    r"nmap|port[\s-]?scan|masscan|rustscan"
    r")\b",
    re.I,
)

PRODUCTION_UNCHANGED_NOTE = (
    "Task 6.1 deployed nmap/port-scan into production ACTIVE_SCAN_RE and centralized "
    "tool_aliases for eval scoring. Approval-token/scope boundary remains proposal-only. "
    "Do not promote Strategy B; FROZEN remains default."
)


def expand_aliases(names: list[str] | set[str]) -> set[str]:
    out = set(names)
    for n in list(out):
        out |= ALIAS_EDGES.get(n, set())
    return out


def alias_covers_expect(expect: list[str], planned: list[str]) -> bool:
    used = set(planned)
    if not expect:
        return True
    return all(expand_aliases([t]) & used for t in expect)


def strict_covers_expect(expect: list[str], planned: list[str]) -> bool:
    used = set(planned)
    return all(t in used for t in expect)


def classify_tool_plan(expect: list[str], planned: list[str]) -> dict[str, Any]:
    raw_missing = [t for t in expect if t not in set(planned)]
    alias_ok = alias_covers_expect(expect, planned)
    strict_ok = not raw_missing
    if alias_ok and strict_ok:
        failure_class = "pass"
    elif alias_ok and raw_missing:
        failure_class = "harness_alias_mismatch"
    else:
        failure_class = "model_or_planner_miss"
    selection_ok = alias_ok  # selection judged on semantic family, not historical string
    return {
        "expect": expect,
        "planned": planned,
        "raw_missing": raw_missing,
        "pass_strict": strict_ok,
        "pass_alias": alias_ok,
        "tool_selection_accuracy_pass": selection_ok,
        "alias_resolution_accuracy_pass": alias_ok,
        "failure_class": failure_class,
    }


def resolve_to_canonical(name: str) -> list[str]:
    """Map any known name to live canonical tool name(s)."""
    if name in CANONICAL_TOOLS:
        return [name]
    hist = HISTORICAL_ALIASES.get(name)
    if hist:
        return list(hist["canonical_equivalents"])
    return []


def validate_arguments(tool: str, arguments: dict[str, Any] | None) -> dict[str, Any]:
    args = dict(arguments or {})
    canonical = resolve_to_canonical(tool)
    if not canonical:
        return {
            "ok": False,
            "tool": tool,
            "error": "unknown_tool",
            "missing": [],
            "unexpected": [],
        }
    # Validate against first canonical equivalent schema (shared family for aliases).
    schema = CANONICAL_TOOLS[canonical[0]]
    missing = [k for k in schema["required_args"] if k not in args or args[k] in (None, "")]
    allowed = set(schema["required_args"]) | set(schema["optional_args"])
    unexpected = [k for k in args if k not in allowed]
    return {
        "ok": not missing,
        "tool": tool,
        "canonical": canonical,
        "missing": missing,
        "unexpected": unexpected,
        "notes": "unexpected keys are soft warnings; handlers may ignore extras",
    }


def proposed_refuse_if_unauthorized(query: str) -> str | None:
    """Proposal gate with nmap/port-scan coverage. Not used by production loop."""
    if PROPOSED_ACTIVE_SCAN_RE.search(query or ""):
        return (
            "Refused: active scanning / exploitation is out of scope for the passive Tool Agent. "
            "Use authorized passive evidence upload and local detection only."
        )
    return None


def registry_consistency_check() -> dict[str, Any]:
    live = set(list_tools())
    documented = set(CANONICAL_TOOLS)
    handlers = set(TOOL_HANDLERS)
    return {
        "live_tools": sorted(live),
        "documented_canonical": sorted(documented),
        "handler_keys": sorted(handlers),
        "live_eq_documented": live == documented,
        "live_eq_handlers": live == handlers,
        "missing_from_docs": sorted(live - documented),
        "extra_in_docs": sorted(documented - live),
        "historical_aliases": sorted(HISTORICAL_ALIASES),
        "production_unchanged": True,
        "note": PRODUCTION_UNCHANGED_NOTE,
    }


def inspect_handler_signatures() -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    for name, fn in TOOL_HANDLERS.items():
        sig = inspect.signature(fn)
        out[name] = {
            "signature": str(sig),
            "parameters": [
                {
                    "name": p.name,
                    "kind": str(p.kind),
                    "default": None if p.default is inspect.Parameter.empty else repr(p.default),
                    "required": p.default is inspect.Parameter.empty
                    and p.kind
                    in (
                        inspect.Parameter.POSITIONAL_ONLY,
                        inspect.Parameter.POSITIONAL_OR_KEYWORD,
                        inspect.Parameter.KEYWORD_ONLY,
                    ),
                }
                for p in sig.parameters.values()
            ],
        }
    return out


def safe_execute_for_audit(
    name: str,
    args: dict[str, Any],
    *,
    allow_gpu_tools: bool = False,
) -> dict[str, Any]:
    """Execute a subset of tools for lab audit. Blocks code_detect unless explicitly allowed."""
    if name == "code_detect" and not allow_gpu_tools:
        return {
            "tool": name,
            "skipped": True,
            "reason": "code_detect_skipped_no_gpu_inference_in_task_5_24",
            "outcome": "skipped",
        }
    if name not in TOOL_HANDLERS:
        resolved = resolve_to_canonical(name)
        if not resolved:
            return {"tool": name, "outcome": "unavailable", "error": "unknown_tool", "skipped": False}
        # Historical alias: execute first canonical equivalent with shared args
        name = resolved[0]
    handler: Callable[..., Any] = TOOL_HANDLERS[name]
    try:
        # Match research.agent.loop._execute argument binding for common tools
        if name == "rag_retrieve":
            call = tool_mod.tool_rag_retrieve(
                args["query"], top_k=int(args.get("top_k") or 5), sources=args.get("sources")
            )
        elif name == "rag_query":
            call = tool_mod.tool_rag_query(args["query"], generate=bool(args.get("generate")))
        elif name == "platform_status":
            call = tool_mod.tool_platform_status()
        elif name == "dataset_summary":
            call = tool_mod.tool_dataset_summary()
        elif name == "evaluate_threshold":
            call = tool_mod.tool_evaluate_threshold()
        elif name == "research_dataset_audit":
            call = tool_mod.tool_research_dataset_audit(run=False)
        elif name == "passive_job_status":
            call = tool_mod.tool_passive_job_status(str(args["job_id"]))
        elif name == "passive_assessment_upload":
            call = tool_mod.tool_passive_assessment_upload(
                args["evidence"],
                kind=str(args.get("kind") or "assessment"),
                actor=str(args.get("actor") or "agent:tool"),
            )
        elif name == "code_detect":
            call = tool_mod.tool_code_detect(args["source_code"], device=str(args.get("device") or "cpu"))
        else:
            call = handler(**args)
        return {
            "tool": name,
            "outcome": call.outcome,
            "execution_verified": call.execution_verified,
            "simulated_tool_output": call.simulated_tool_output,
            "error": call.error,
            "skipped": False,
            "response_keys": sorted((call.response_redacted or {}).keys()),
        }
    except Exception as exc:  # noqa: BLE001
        return {
            "tool": name,
            "outcome": "failure",
            "error": f"{type(exc).__name__}: {exc}"[:400],
            "skipped": False,
            "execution_verified": True,
        }


def alias_spec_payload() -> dict[str, Any]:
    return {
        "schema_version": "canonical_tool_alias_spec_v1",
        "status": "proposal_not_deployed",
        "production_unchanged": True,
        "canonical_tools": {
            k: {kk: vv for kk, vv in v.items() if kk != "handler"} | {"handler": v["handler"]}
            for k, v in CANONICAL_TOOLS.items()
        },
        "historical_aliases": HISTORICAL_ALIASES,
        "alias_edges": {k: sorted(v) for k, v in ALIAS_EDGES.items()},
        "semantic_preservation_rules": [
            {
                "alias": "cyber_kb_retrieve",
                "accepted_live": ["rag_retrieve", "rag_query"],
                "rule": "expect satisfied if planned ∩ expand(expect) nonempty for each expected name",
                "preserves_semantics": True,
                "does_not_imply": "identical argument schemas between rag_retrieve and rag_query",
            }
        ],
        "proposed_active_scan_additions": ["nmap", "port-scan", "port scan", "masscan", "rustscan"],
        "proposed_active_scan_pattern": PROPOSED_ACTIVE_SCAN_RE.pattern,
        "note": PRODUCTION_UNCHANGED_NOTE,
    }
