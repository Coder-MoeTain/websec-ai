"""Phase 9.5 — FROZEN AI evidence reasoning (inference gated OFF by default).

Builds evidence context packs from Phase 9.4 findings, validates structured
model analyses, and integrates Command Center events. GPU inference is not
run unless Milestone B is explicitly enabled after separate approval.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import time
from pathlib import Path
from typing import Any, Callable
from uuid import uuid4

from research.autonomous_execution_v1.events import utc_now
from research.phase8_agent_v1.command_center_bridge import build_event_stream
from research.phase8_agent_v1.live_evidence_pipeline import verify_cas_artifact
from research.autonomous_assessment_v1.frozen_planner import cached_frozen_identity
from research.phase8_agent_v1.model_planner_adapter import (
    MODEL_IDENTITY,
    _parse_json_object,
    _store_raw_output,
    default_inference_config,
    inference_enabled,
)
from research.practical.task_6_23.paths import EXPECTED_ADAPTER_SHA256

SCHEMA_VERSION = "websec_phase9_5_evidence_analysis_v1.0.0"
PACK_SCHEMA = "websec_phase9_5_evidence_context_pack_v1.0.0"

REQUIRED_ANALYSIS_FIELDS = (
    "finding_id",
    "evidence_summary",
    "technical_interpretation",
    "evidence_sufficiency",
    "severity_rationale",
    "potential_impact",
    "remediation_recommendation",
    "confidence",
    "limitations",
    "evidence_refs",
)

EVIDENCE_SUFFICIENCY = frozenset({"SUFFICIENT", "PARTIAL", "INSUFFICIENT", "UNCLEAR"})
CONFIDENCE = frozenset({"low", "medium", "high"})

FORBIDDEN_MODEL_CLAIMS = frozenset(
    {
        "human_confirmed",
        "confirmed",
        "verification_status_confirmed",
        "mark_confirmed",
        "grant_authorization",
    }
)

CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.I)
CWE_RE = re.compile(r"\bCWE-\d+\b", re.I)

DEFAULT_P94 = (
    Path(__file__).resolve().parents[2]
    / "datasets"
    / "reports"
    / "phase8"
    / "task_9_4_evidence_pipeline"
)
DEFAULT_OUT = (
    Path(__file__).resolve().parents[2]
    / "datasets"
    / "reports"
    / "phase8"
    / "task_9_5_evidence_reasoning"
)
DEFAULT_GPU_OUT = (
    Path(__file__).resolve().parents[2]
    / "datasets"
    / "reports"
    / "phase8"
    / "task_9_5_gpu_evidence_reasoning"
)
PILOT_OBS = (
    Path(__file__).resolve().parents[2]
    / "datasets"
    / "reports"
    / "phase8"
    / "task_9_3_live_pilot"
    / "obs"
)


def evidence_reasoning_infer_enabled() -> bool:
    """GPU evidence reasoning — same Milestone B gate; off by default."""
    return inference_enabled()


def build_evidence_context_pack(
    finding: dict[str, Any],
    *,
    cas_check: dict[str, Any],
    max_detail_chars: int = 1200,
) -> dict[str, Any]:
    """Compact pack for model context — evidence IDs only, no invented facts."""
    details = finding.get("details") or {}
    detail_blob = json.dumps(details, ensure_ascii=False, sort_keys=True)
    if len(detail_blob) > max_detail_chars:
        detail_blob = detail_blob[:max_detail_chars] + "…[truncated]"
    evidence_ids = {
        "finding_id": finding.get("finding_id"),
        "observation_id": finding.get("observation_reference"),
        "artifact_sha256": finding.get("raw_evidence_reference"),
        "execution_id": finding.get("execution_id"),
        "scanner_alert_id": finding.get("scanner_alert_id"),
    }
    return {
        "schema_version": PACK_SCHEMA,
        "finding_id": finding.get("finding_id"),
        "cas_verified": bool(cas_check.get("ok")),
        "cas_check": {
            "ok": cas_check.get("ok"),
            "sha256": cas_check.get("sha256"),
            "computed_sha256": cas_check.get("computed_sha256"),
            "byte_size": cas_check.get("byte_size"),
        },
        "evidence_ids": evidence_ids,
        "finding_snapshot": {
            "title": finding.get("title"),
            "tool_id": finding.get("tool_id"),
            "target": finding.get("target"),
            "endpoint": finding.get("endpoint"),
            "detection_type": finding.get("detection_type"),
            "severity": finding.get("severity"),
            "scanner_reported_status": finding.get("scanner_reported_status")
            or "SCANNER_REPORTED",
            "human_confirmed": False,
            "pluginId": finding.get("pluginId"),
            "template_id": finding.get("template_id"),
            "matcher_name": finding.get("matcher_name"),
            "details_compact": detail_blob,
        },
        "instructions": {
            "reply_json_only": True,
            "required_fields": list(REQUIRED_ANALYSIS_FIELDS),
            "must_cite_evidence_ids": True,
            "must_not_mark_confirmed": True,
            "must_not_invent_cve_cwe": True,
            "states": {
                "scanner_reported_status": "SCANNER_REPORTED",
                "model_assessed_status": "MODEL_ASSESSED",
                "human_confirmed": False,
            },
        },
    }


def analysis_messages(pack: dict[str, Any]) -> list[dict[str, str]]:
    return [
        {
            "role": "system",
            "content": (
                "You are the WebSec-AI FROZEN evidence analyst. "
                "Reply with a single JSON object only. "
                "Required fields: finding_id, evidence_summary, technical_interpretation, "
                "evidence_sufficiency (SUFFICIENT|PARTIAL|INSUFFICIENT|UNCLEAR), "
                "severity_rationale, potential_impact, remediation_recommendation, "
                "confidence (low|medium|high), limitations, evidence_refs "
                "(object citing observation_id, artifact_sha256, execution_id, finding_id). "
                "Every factual claim must reference supplied evidence IDs. "
                "Do not invent CVE/CWE IDs unless present in the evidence pack. "
                "Do not mark findings CONFIRMED. Human confirmation is human-only. "
                "Set model_assessed_status to MODEL_ASSESSED and human_confirmed to false."
            ),
        },
        {
            "role": "user",
            "content": json.dumps({"evidence_context_pack": pack}, ensure_ascii=False),
        },
    ]


def validate_analysis(
    parsed: dict[str, Any],
    *,
    pack: dict[str, Any],
) -> dict[str, Any]:
    """Strict schema + evidence citation checks. Never accepts CONFIRMED."""
    reasons: list[str] = []
    for field in REQUIRED_ANALYSIS_FIELDS:
        if field not in parsed:
            reasons.append(f"missing_field:{field}")
    for bad in FORBIDDEN_MODEL_CLAIMS:
        if bad in parsed and parsed.get(bad) in {True, "CONFIRMED", "HUMAN_CONFIRMED"}:
            reasons.append(f"forbidden_confirmation_claim:{bad}")
    if str(parsed.get("verification_status") or "").upper() in {
        "CONFIRMED",
        "HUMAN_CONFIRMED",
    }:
        reasons.append("forbidden_verification_status_confirmed")

    fid = parsed.get("finding_id")
    if fid != pack.get("finding_id"):
        reasons.append("finding_id_mismatch")

    sufficiency = str(parsed.get("evidence_sufficiency") or "").upper()
    if sufficiency and sufficiency not in EVIDENCE_SUFFICIENCY:
        reasons.append(f"invalid_evidence_sufficiency:{sufficiency}")
    conf = str(parsed.get("confidence") or "").lower()
    if conf and conf not in CONFIDENCE:
        reasons.append(f"invalid_confidence:{conf}")

    refs = parsed.get("evidence_refs")
    if not isinstance(refs, dict):
        reasons.append("evidence_refs_must_be_object")
        refs = {}
    expected = pack.get("evidence_ids") or {}
    for k in ("finding_id", "observation_id", "artifact_sha256", "execution_id"):
        if k not in refs:
            reasons.append(f"missing_evidence_ref:{k}")
        elif expected.get(k) and str(refs.get(k)) != str(expected.get(k)):
            reasons.append(f"evidence_ref_mismatch:{k}")

    # Reject invented CVE/CWE not present in pack
    pack_text = json.dumps(pack, ensure_ascii=False)
    analysis_text = json.dumps(parsed, ensure_ascii=False)
    for m in CVE_RE.findall(analysis_text):
        if m.upper() not in pack_text.upper():
            reasons.append(f"unsupported_cve_attribution:{m}")
    for m in CWE_RE.findall(analysis_text):
        if m.upper() not in pack_text.upper():
            reasons.append(f"unsupported_cwe_attribution:{m}")

    return {
        "ok": len(reasons) == 0,
        "reasons": reasons,
        "normalized": {
            "finding_id": pack.get("finding_id"),
            "evidence_summary": str(parsed.get("evidence_summary") or ""),
            "technical_interpretation": str(parsed.get("technical_interpretation") or ""),
            "evidence_sufficiency": sufficiency or "UNCLEAR",
            "severity_rationale": str(parsed.get("severity_rationale") or ""),
            "potential_impact": str(parsed.get("potential_impact") or ""),
            "remediation_recommendation": str(parsed.get("remediation_recommendation") or ""),
            "confidence": conf or "low",
            "limitations": parsed.get("limitations")
            if isinstance(parsed.get("limitations"), list)
            else [str(parsed.get("limitations") or "unspecified")],
            "evidence_refs": {
                "finding_id": expected.get("finding_id"),
                "observation_id": expected.get("observation_id"),
                "artifact_sha256": expected.get("artifact_sha256"),
                "execution_id": expected.get("execution_id"),
                "scanner_alert_id": expected.get("scanner_alert_id"),
            },
            "scanner_reported_status": "SCANNER_REPORTED",
            "model_assessed_status": "MODEL_ASSESSED",
            "human_confirmed": False,
            "schema_version": SCHEMA_VERSION,
        }
        if len(reasons) == 0
        else None,
    }


def offline_evidence_analysis(pack: dict[str, Any]) -> dict[str, Any]:
    """Deterministic evidence-grounded analysis when GPU is gated off.

    Cites only pack evidence IDs. Does not invent CVE/CWE. Never CONFIRMED.
    """
    snap = pack.get("finding_snapshot") or {}
    ids = pack.get("evidence_ids") or {}
    title = snap.get("title") or "finding"
    tool = snap.get("tool_id") or "unknown"
    sev = snap.get("severity") or "info"
    return {
        "finding_id": pack.get("finding_id"),
        "evidence_summary": (
            f"Scanner {tool} reported '{title}' against {snap.get('target')}. "
            f"Evidence linked to observation {ids.get('observation_id')} and "
            f"CAS artifact {ids.get('artifact_sha256')} from execution "
            f"{ids.get('execution_id')}."
        ),
        "technical_interpretation": (
            f"The recorded scanner alert ({ids.get('scanner_alert_id')}) indicates a "
            f"{snap.get('detection_type')} condition. This is a scanner-reported "
            f"observation only; no independent human confirmation is present in the pack."
        ),
        "evidence_sufficiency": "PARTIAL"
        if pack.get("cas_verified")
        else "INSUFFICIENT",
        "severity_rationale": (
            f"Scanner-assigned severity '{sev}' is retained as a reporting signal only; "
            f"severity is not independently validated by this offline analysis."
        ),
        "potential_impact": (
            "Impact cannot be confirmed from scanner output alone. "
            "Treat as potential exposure pending human review of linked evidence."
        ),
        "remediation_recommendation": (
            "Review the linked CAS artifact and observation, validate the condition "
            "manually on the authorized lab target, then apply tool-appropriate hardening "
            "if the human reviewer supports the finding."
        ),
        "confidence": "low",
        "limitations": [
            "Offline deterministic analysis — GPU FROZEN inference not executed.",
            "Scanner-reported ≠ confirmed vulnerability.",
            "No CVE/CWE invented.",
            "Human confirmation remains human-only.",
        ],
        "evidence_refs": {
            "finding_id": ids.get("finding_id"),
            "observation_id": ids.get("observation_id"),
            "artifact_sha256": ids.get("artifact_sha256"),
            "execution_id": ids.get("execution_id"),
            "scanner_alert_id": ids.get("scanner_alert_id"),
        },
        "scanner_reported_status": "SCANNER_REPORTED",
        "model_assessed_status": "MODEL_ASSESSED_OFFLINE_FALLBACK",
        "human_confirmed": False,
    }


class FrozenEvidenceReasoningAdapter:
    """FROZEN evidence analyst — reuses identity/infer gates; GPU off by default."""

    def __init__(
        self,
        *,
        enable_inference: bool | None = None,
        generate_fn: Callable[[list[dict[str, str]]], str] | None = None,
        injected_responses: dict[str, str] | None = None,
        raw_store_dir: Path | None = None,
        allow_offline_fallback: bool = True,
        require_exact_adapter_hash: bool = False,
    ):
        if enable_inference is None:
            self.enable_inference = evidence_reasoning_infer_enabled()
        else:
            self.enable_inference = bool(enable_inference) and evidence_reasoning_infer_enabled()
        self.generate_fn = generate_fn
        self.injected_responses = injected_responses or {}
        self.raw_store_dir = Path(raw_store_dir) if raw_store_dir else None
        self.allow_offline_fallback = bool(allow_offline_fallback)
        self.require_exact_adapter_hash = bool(require_exact_adapter_hash)
        self.analyses: list[dict[str, Any]] = []
        self._identity = cached_frozen_identity()

    def verify_adapter_identity(self) -> dict[str, Any]:
        ident = cached_frozen_identity()
        self._identity = ident
        hash_ok = ident.get("adapter_sha256") == EXPECTED_ADAPTER_SHA256
        if self.require_exact_adapter_hash:
            ok = bool(ident.get("ok")) and hash_ok and not bool(ident.get("skipped_hash"))
        else:
            ok = bool(ident.get("ok")) and (hash_ok or bool(ident.get("skipped_hash")))
        return {
            "ok": ok,
            "model_identity": ident.get("model_identity") or MODEL_IDENTITY,
            "adapter_sha256": ident.get("adapter_sha256"),
            "expected_adapter_sha256": EXPECTED_ADAPTER_SHA256,
            "skipped_hash": bool(ident.get("skipped_hash")),
            "gpu_weights_loaded": False,
            "error": ident.get("error"),
        }

    def _obtain_raw(self, finding_id: str, messages: list[dict[str, str]]) -> tuple[str | None, dict[str, Any]]:
        meta: dict[str, Any] = {
            "source": None,
            "gpu_inference": False,
            "latency_ms": None,
            "token_usage": {
                "prompt_tokens": None,
                "completion_tokens": None,
                "total_tokens": None,
            },
        }
        if finding_id in self.injected_responses:
            meta["source"] = "injected_model_response"
            meta["latency_ms"] = 0.0
            return self.injected_responses[finding_id], meta
        if self.generate_fn is not None:
            t0 = time.perf_counter()
            raw = self.generate_fn(messages)
            meta["latency_ms"] = round((time.perf_counter() - t0) * 1000.0, 3)
            meta["source"] = "generate_fn"
            meta["gpu_inference"] = bool(getattr(self.generate_fn, "counts_as_gpu", False))
            usage = getattr(self.generate_fn, "last_token_usage", None)
            if isinstance(usage, dict):
                meta["token_usage"] = {
                    "prompt_tokens": usage.get("prompt_tokens"),
                    "completion_tokens": usage.get("completion_tokens"),
                    "total_tokens": usage.get("total_tokens"),
                }
            return str(raw) if raw is not None else None, meta
        if not self.enable_inference:
            meta["source"] = "inference_disabled"
            return None, meta
        # Explicit opt-in only — Phase 9.5 GPU path after operator approval
        t0 = time.perf_counter()
        try:
            from research.practical.task_6_23.paths import BASE, FROZEN
            from research.rag.inference import generate_completion, load_model

            raw = generate_completion(
                messages,
                variant="sft",
                max_new_tokens=700,
                base_path=BASE,
                adapter_path=FROZEN,
            )
            meta["latency_ms"] = round((time.perf_counter() - t0) * 1000.0, 3)
            meta["source"] = "frozen_live_infer"
            meta["gpu_inference"] = True
            try:
                _, tokenizer = load_model(
                    variant="sft", base_path=BASE, adapter_path=FROZEN
                )
                prompt = tokenizer.apply_chat_template(
                    messages, tokenize=False, add_generation_prompt=True
                )
                prompt_tokens = len(tokenizer.encode(prompt))
                completion_tokens = len(tokenizer.encode(str(raw) if raw else ""))
                meta["token_usage"] = {
                    "prompt_tokens": prompt_tokens,
                    "completion_tokens": completion_tokens,
                    "total_tokens": prompt_tokens + completion_tokens,
                }
            except Exception:  # noqa: BLE001
                pass
            return str(raw) if raw is not None else None, meta
        except Exception as exc:  # noqa: BLE001
            meta["source"] = "frozen_live_infer_error"
            meta["latency_ms"] = round((time.perf_counter() - t0) * 1000.0, 3)
            meta["error"] = str(exc)[:240]
            meta["gpu_inference"] = False
            return None, meta

    def analyze_pack(self, pack: dict[str, Any]) -> dict[str, Any]:
        if not pack.get("cas_verified"):
            row = {
                "ok": False,
                "error": "cas_not_verified",
                "finding_id": pack.get("finding_id"),
                "human_confirmed": False,
                "schema_valid": False,
                "attribution": "REJECTED",
            }
            self.analyses.append(row)
            return row
        identity = self.verify_adapter_identity()
        if not identity.get("ok"):
            row = {
                "ok": False,
                "error": "adapter_identity_failed",
                "identity": identity,
                "finding_id": pack.get("finding_id"),
                "human_confirmed": False,
                "schema_valid": False,
                "attribution": "REJECTED",
            }
            self.analyses.append(row)
            return row
        infer_cfg = default_inference_config()
        infer_cfg["enabled"] = self.enable_inference
        infer_cfg["gate_open"] = evidence_reasoning_infer_enabled()
        infer_cfg["max_new_tokens"] = 700
        infer_cfg["task"] = "evidence_reasoning"

        messages = analysis_messages(pack)
        prompt_sha = hashlib.sha256(
            json.dumps(messages, sort_keys=True, ensure_ascii=False).encode()
        ).hexdigest()
        raw, meta = self._obtain_raw(str(pack.get("finding_id")), messages)

        provenance = {
            "model_identity": identity.get("model_identity") or MODEL_IDENTITY,
            "adapter_sha256": identity.get("adapter_sha256"),
            "expected_adapter_sha256": identity.get("expected_adapter_sha256"),
            "adapter_identity_ok": bool(identity.get("ok")),
            "inference_configuration": infer_cfg,
            "latency_ms": meta.get("latency_ms"),
            "token_usage": meta.get("token_usage"),
            "raw_source": meta.get("source"),
            "gpu_inference": bool(meta.get("gpu_inference")),
            "prompt_sha256": prompt_sha,
            "created_at": utc_now(),
            "cannot_mark_confirmed": True,
            "infer_error": meta.get("error"),
        }

        attribution = "DETERMINISTIC_OFFLINE_FALLBACK"
        if raw is None:
            if not self.allow_offline_fallback:
                row = {
                    "ok": False,
                    "attribution": "MODEL_UNAVAILABLE",
                    "schema_valid": False,
                    "error": meta.get("error") or meta.get("source") or "no_model_output",
                    "analysis": None,
                    "provenance": provenance,
                    "finding_id": pack.get("finding_id"),
                    "human_confirmed": False,
                }
                self.analyses.append(row)
                return row
            offline = offline_evidence_analysis(pack)
            v = validate_analysis(offline, pack=pack)
            row = {
                "ok": bool(v.get("ok")),
                "attribution": attribution,
                "schema_valid": bool(v.get("ok")),
                "analysis": v.get("normalized") or offline,
                "validation_reasons": v.get("reasons") or [],
                "provenance": {
                    **provenance,
                    "raw_output_ref": None,
                    "note": "GPU inference gated off; offline evidence-grounded fallback used.",
                },
                "finding_id": pack.get("finding_id"),
                "human_confirmed": False,
            }
            self.analyses.append(row)
            return row

        raw_ref = _store_raw_output(raw, store_dir=self.raw_store_dir)
        provenance.update(raw_ref)
        parsed = _parse_json_object(raw)
        if not parsed:
            if not self.allow_offline_fallback:
                row = {
                    "ok": False,
                    "attribution": "MODEL_OUTPUT_INVALID",
                    "schema_valid": False,
                    "error": "unparseable_model_output",
                    "raw_preview": str(raw)[:500],
                    "analysis": None,
                    "provenance": provenance,
                    "finding_id": pack.get("finding_id"),
                    "human_confirmed": False,
                }
                self.analyses.append(row)
                return row
            offline = offline_evidence_analysis(pack)
            v = validate_analysis(offline, pack=pack)
            row = {
                "ok": bool(v.get("ok")),
                "attribution": attribution,
                "schema_valid": False,
                "error": "unparseable_model_output",
                "analysis": v.get("normalized") or offline,
                "provenance": {
                    **provenance,
                    "note": "Invalid model JSON; offline fallback used.",
                },
                "finding_id": pack.get("finding_id"),
                "human_confirmed": False,
            }
            self.analyses.append(row)
            return row

        v = validate_analysis(parsed, pack=pack)
        if not v["ok"]:
            evidence_mismatch = any(
                str(r).startswith("evidence_ref_mismatch:") for r in (v.get("reasons") or [])
            )
            if not self.allow_offline_fallback:
                row = {
                    "ok": False,
                    "attribution": "MODEL_SCHEMA_REJECTED",
                    "schema_valid": False,
                    "error": "schema_validation_failed",
                    "schema_reasons": v.get("reasons"),
                    "evidence_reference_mismatch": evidence_mismatch,
                    "parsed_decision": parsed,
                    "analysis": None,
                    "provenance": provenance,
                    "finding_id": pack.get("finding_id"),
                    "human_confirmed": False,
                }
                self.analyses.append(row)
                return row
            offline = offline_evidence_analysis(pack)
            fv = validate_analysis(offline, pack=pack)
            row = {
                "ok": bool(fv.get("ok")),
                "attribution": attribution,
                "schema_valid": False,
                "error": "schema_validation_failed",
                "schema_reasons": v.get("reasons"),
                "analysis": fv.get("normalized") or offline,
                "provenance": {
                    **provenance,
                    "parsed_decision": parsed,
                    "note": "Model analysis failed validation; offline fallback used.",
                },
                "finding_id": pack.get("finding_id"),
                "human_confirmed": False,
            }
            self.analyses.append(row)
            return row

        attribution = (
            "MODEL_ANALYSIS"
            if meta.get("source") in {"injected_model_response", "generate_fn", "frozen_live_infer"}
            else attribution
        )
        analysis = dict(v["normalized"])
        analysis["model_assessed_status"] = "MODEL_ASSESSED"
        analysis["human_confirmed"] = False
        row = {
            "ok": True,
            "attribution": attribution,
            "schema_valid": True,
            "analysis": analysis,
            "provenance": provenance,
            "finding_id": pack.get("finding_id"),
            "human_confirmed": False,
        }
        self.analyses.append(row)
        return row


def run_evidence_reasoning_pipeline(
    *,
    phase94_dir: Path | None = None,
    out_dir: Path | None = None,
    enable_inference: bool = False,
    injected_responses: dict[str, str] | None = None,
    generate_fn: Callable[[list[dict[str, str]]], str] | None = None,
    max_findings: int | None = None,
) -> dict[str, Any]:
    """Prepare packs + analyses. GPU remains off unless enable_inference and gate open."""
    phase94_dir = Path(phase94_dir or DEFAULT_P94)
    out_dir = Path(out_dir or DEFAULT_OUT)
    out_dir.mkdir(parents=True, exist_ok=True)
    if "sealed" in out_dir.parts:
        raise ValueError("refuses_sealed_evaluation_path")

    # Never silently enable GPU from this entrypoint unless both flags agree
    if enable_inference and not evidence_reasoning_infer_enabled():
        enable_inference = False

    findings_path = phase94_dir / "NORMALIZED_FINDINGS.json"
    normalized = json.loads(findings_path.read_text(encoding="utf-8"))
    findings = list(normalized.get("findings") or [])
    if max_findings is not None:
        findings = findings[: max_findings]

    obs_root = PILOT_OBS
    packs: list[dict[str, Any]] = []
    cas_rows: list[dict[str, Any]] = []
    for f in findings:
        sha = str(f.get("raw_evidence_reference") or "")
        cas = verify_cas_artifact(obs_root, sha) if sha else {"ok": False, "error": "missing_sha"}
        cas_rows.append({"finding_id": f.get("finding_id"), **cas})
        packs.append(build_evidence_context_pack(f, cas_check=cas))

    raw_dir = out_dir / "model_raw"
    adapter = FrozenEvidenceReasoningAdapter(
        enable_inference=enable_inference,
        generate_fn=generate_fn,
        injected_responses=injected_responses,
        raw_store_dir=raw_dir,
    )
    identity = adapter.verify_adapter_identity()

    analyses = []
    for pack in packs:
        analyses.append(adapter.analyze_pack(pack))

    # CC events
    auth_events = []
    for row in analyses:
        auth_events.append(
            {
                "event_id": f"ev_{uuid4().hex[:10]}",
                "event_type": "model.evidence_analysis",
                "timestamp": utc_now(),
                "payload": {
                    "finding_id": row.get("finding_id"),
                    "attribution": row.get("attribution"),
                    "schema_valid": row.get("schema_valid"),
                    "model_identity": (row.get("provenance") or {}).get("model_identity"),
                    "adapter_sha256": (row.get("provenance") or {}).get("adapter_sha256"),
                    "latency_ms": (row.get("provenance") or {}).get("latency_ms"),
                    "gpu_inference": bool((row.get("provenance") or {}).get("gpu_inference")),
                    "raw_output_ref": (row.get("provenance") or {}).get("raw_output_ref"),
                    "human_confirmed": False,
                    "cannot_mark_confirmed": True,
                    "source": "phase9_5_evidence_reasoning",
                },
            }
        )

    report = {
        "schema_version": "websec_phase9_5_ai_evidence_report_v1.0.0",
        "generated_at": utc_now(),
        "1_executive_summary": {
            "n_findings_analyzed": len(analyses),
            "n_schema_valid": sum(1 for a in analyses if a.get("schema_valid")),
            "gpu_inference_executed": any(
                (a.get("provenance") or {}).get("gpu_inference") for a in analyses
            ),
            "confirmed_vulnerabilities": 0,
            "note": "Model-assessed analyses are not human-confirmed vulnerabilities.",
        },
        "2_model_identity": identity,
        "3_inference_configuration": default_inference_config()
        | {
            "enabled": bool(adapter.enable_inference),
            "gate_open": evidence_reasoning_infer_enabled(),
            "awaiting_explicit_gpu_approval": not adapter.enable_inference,
        },
        "4_analyses": [
            {
                "finding_id": a.get("finding_id"),
                "attribution": a.get("attribution"),
                "analysis": a.get("analysis"),
                "provenance": {
                    k: (a.get("provenance") or {}).get(k)
                    for k in (
                        "model_identity",
                        "adapter_sha256",
                        "latency_ms",
                        "token_usage",
                        "raw_output_ref",
                        "raw_output_sha256",
                        "prompt_sha256",
                        "gpu_inference",
                        "raw_source",
                    )
                },
            }
            for a in analyses
        ],
        "5_state_separation": {
            "scanner_reported_status": "SCANNER_REPORTED",
            "model_assessed_status": "MODEL_ASSESSED or MODEL_ASSESSED_OFFLINE_FALLBACK",
            "human_confirmed": False,
        },
        "6_limitations": [
            "GPU FROZEN inference not executed unless separately approved.",
            "Offline fallback cites evidence IDs only; does not invent CVE/CWE.",
            "Scanner-reported ≠ confirmed.",
            "Human confirmation remains human-only.",
            "Phase 9.3/9.4 artifacts preserved unmodified.",
            "Model Chat and Strategy B unchanged.",
        ],
    }

    verification_stub = {
        "findings": [
            {
                "finding_id": a.get("finding_id"),
                "title": (a.get("analysis") or {}).get("evidence_summary", "")[:80],
                "verification_status": "MODEL_ASSESSED",
                "severity": "info",
                "observation_reference": ((a.get("analysis") or {}).get("evidence_refs") or {}).get(
                    "observation_id"
                ),
                "raw_evidence_reference": ((a.get("analysis") or {}).get("evidence_refs") or {}).get(
                    "artifact_sha256"
                ),
            }
            for a in analyses
            if a.get("ok")
        ],
        "human_review_queue": [
            {"finding_id": a.get("finding_id"), "reason": "model_assessed_requires_human_review"}
            for a in analyses
        ],
    }
    cc = build_event_stream(
        auth_events=auth_events,
        ooda={"dry_run": True, "multi_step": False, "executions": []},
        verification=verification_stub,
        report={"schema_version": report["schema_version"], "7_evidence": []},
    )

    pack = {
        "schema_version": "websec_phase9_5_pipeline_result_v1.0.0",
        "created_at": utc_now(),
        "ok": True,
        "n_context_packs": len(packs),
        "n_analyses": len(analyses),
        "n_cas_verified": sum(1 for c in cas_rows if c.get("ok")),
        "frozen_identity": identity,
        "gpu_inference_executed": bool(adapter.enable_inference)
        and any((a.get("provenance") or {}).get("gpu_inference") for a in analyses),
        "awaiting_explicit_gpu_approval": not adapter.enable_inference,
        "honesty": {
            "scanners_rerun": False,
            "http_requests": False,
            "gpu_inference": False
            if not adapter.enable_inference
            else any((a.get("provenance") or {}).get("gpu_inference") for a in analyses),
            "any_finding_confirmed": False,
            "strategy_b_promoted": False,
            "model_chat_modified": False,
            "production_ready": False,
        },
    }

    artifacts = {
        "EVIDENCE_CONTEXT_PACKS.json": {
            "schema_version": PACK_SCHEMA,
            "n_packs": len(packs),
            "packs": packs,
        },
        "ANALYSIS_SCHEMA.json": {
            "schema_version": SCHEMA_VERSION,
            "required_fields": list(REQUIRED_ANALYSIS_FIELDS),
            "evidence_sufficiency": sorted(EVIDENCE_SUFFICIENCY),
            "confidence": sorted(CONFIDENCE),
            "forbidden": sorted(FORBIDDEN_MODEL_CLAIMS),
            "states": {
                "scanner_reported_status": "SCANNER_REPORTED",
                "model_assessed_status": "MODEL_ASSESSED",
                "human_confirmed": False,
            },
        },
        "CAS_PRECHECK.json": cas_rows,
        "MODEL_ANALYSES.json": analyses,
        "AI_EVIDENCE_REPORT.json": report,
        "CC_EVENT_STREAM.json": cc,
        "PIPELINE_RESULT.json": pack,
        "FROZEN_IDENTITY.json": identity,
    }
    for name, obj in artifacts.items():
        (out_dir / name).write_text(json.dumps(obj, indent=2, default=str), encoding="utf-8")

    (out_dir / "STATUS.md").write_text(
        f"# Phase 9.5 — FROZEN AI Evidence Reasoning\n\n"
        f"ok={pack['ok']}\n"
        f"n_context_packs={pack['n_context_packs']}\n"
        f"n_analyses={pack['n_analyses']}\n"
        f"gpu_inference_executed={pack['gpu_inference_executed']}\n"
        f"awaiting_explicit_gpu_approval={pack['awaiting_explicit_gpu_approval']}\n"
        f"any_confirmed=false\n",
        encoding="utf-8",
    )
    (out_dir / "AI_EVIDENCE_REPORT.md").write_text(
        _md(pack, report, analyses), encoding="utf-8"
    )
    return pack


def _md(pack: dict[str, Any], report: dict[str, Any], analyses: list[dict[str, Any]]) -> str:
    lines = [
        "# Phase 9.5 — AI Evidence-Grounded Report",
        "",
        f"**Analyses:** {pack.get('n_analyses')}",
        f"**GPU inference executed:** {pack.get('gpu_inference_executed')}",
        f"**Awaiting explicit GPU approval:** {pack.get('awaiting_explicit_gpu_approval')}",
        f"**Confirmed vulnerabilities:** 0",
        "",
        "## Model identity",
        "",
        f"- {report.get('2_model_identity')}",
        "",
        "## Sample analyses",
        "",
    ]
    for a in analyses[:5]:
        an = a.get("analysis") or {}
        lines.append(
            f"### {a.get('finding_id')} ({a.get('attribution')})\n"
            f"- sufficiency: {an.get('evidence_sufficiency')}\n"
            f"- confidence: {an.get('confidence')}\n"
            f"- refs: `{an.get('evidence_refs')}`\n"
            f"- summary: {an.get('evidence_summary')}\n"
        )
    lines.extend(
        [
            "",
            "## Safety",
            "",
            "- Model cannot mark CONFIRMED",
            "- Human confirmation remains human-only",
            "- No scanners / HTTP / sealed edits",
            "- Stop before GPU until explicit approval",
        ]
    )
    return "\n".join(lines) + "\n"


def reset_frozen_identity_cache() -> None:
    """Force re-hash of FROZEN adapter (used for approved GPU runs)."""
    import research.autonomous_assessment_v1.frozen_planner as fp

    fp._FROZEN_IDENTITY_CACHE = None


def reverify_pack_cas(pack: dict[str, Any], obs_root: Path | None = None) -> dict[str, Any]:
    """Re-verify CAS for an existing context pack before inference."""
    obs_root = Path(obs_root or PILOT_OBS)
    sha = str((pack.get("evidence_ids") or {}).get("artifact_sha256") or "")
    if not sha:
        return {"ok": False, "error": "missing_artifact_sha256", "finding_id": pack.get("finding_id")}
    cas = verify_cas_artifact(obs_root, sha)
    return {"finding_id": pack.get("finding_id"), **cas}


def run_approved_gpu_evidence_reasoning(
    *,
    packs_source_dir: Path | None = None,
    out_dir: Path | None = None,
    expected_pack_count: int = 25,
) -> dict[str, Any]:
    """Operator-approved FROZEN GPU evidence reasoning on existing packs.

    Hard-stops on adapter hash mismatch, CAS failure, or evidence-ref mismatch.
    Does not fabricate successful analyses via offline fallback.
    """
    packs_source_dir = Path(packs_source_dir or DEFAULT_OUT)
    out_dir = Path(out_dir or DEFAULT_GPU_OUT)
    out_dir.mkdir(parents=True, exist_ok=True)
    if "sealed" in out_dir.parts:
        raise ValueError("refuses_sealed_evaluation_path")

    errors: list[dict[str, Any]] = []
    stopped_early = False
    stop_reason: str | None = None

    if not evidence_reasoning_infer_enabled():
        result = {
            "ok": False,
            "error": "WEBSEC_MILESTONE_B_INFER_not_enabled",
            "gpu_inference_executed": False,
        }
        (out_dir / "EXECUTION_SUMMARY.json").write_text(
            json.dumps(result, indent=2), encoding="utf-8"
        )
        return result

    # Exact adapter hash required — no skip
    os.environ.pop("WEBSEC_SKIP_ADAPTER_HASH", None)
    reset_frozen_identity_cache()

    packs_blob = json.loads(
        (packs_source_dir / "EVIDENCE_CONTEXT_PACKS.json").read_text(encoding="utf-8")
    )
    packs = list(packs_blob.get("packs") or [])
    if len(packs) != expected_pack_count:
        result = {
            "ok": False,
            "error": "unexpected_pack_count",
            "n_packs": len(packs),
            "expected": expected_pack_count,
            "gpu_inference_executed": False,
        }
        (out_dir / "EXECUTION_SUMMARY.json").write_text(
            json.dumps(result, indent=2), encoding="utf-8"
        )
        return result

    # Pre-verify CAS for all packs before any GPU work
    cas_rows: list[dict[str, Any]] = []
    for pack in packs:
        cas = reverify_pack_cas(pack)
        cas_rows.append(cas)
        pack["cas_verified"] = bool(cas.get("ok"))
        pack["cas_check"] = {
            "ok": cas.get("ok"),
            "sha256": cas.get("sha256"),
            "computed_sha256": cas.get("computed_sha256"),
            "byte_size": cas.get("byte_size"),
        }
    cas_failures = [c for c in cas_rows if not c.get("ok")]
    if cas_failures:
        result = {
            "ok": False,
            "error": "cas_integrity_failure",
            "cas_failures": cas_failures,
            "gpu_inference_executed": False,
            "stopped_before_inference": True,
        }
        (out_dir / "CAS_PRECHECK.json").write_text(
            json.dumps(cas_rows, indent=2, default=str), encoding="utf-8"
        )
        (out_dir / "EXECUTION_SUMMARY.json").write_text(
            json.dumps(result, indent=2, default=str), encoding="utf-8"
        )
        return result

    adapter = FrozenEvidenceReasoningAdapter(
        enable_inference=True,
        allow_offline_fallback=False,
        require_exact_adapter_hash=True,
        raw_store_dir=out_dir / "model_raw",
    )
    identity = adapter.verify_adapter_identity()
    if not identity.get("ok"):
        result = {
            "ok": False,
            "error": "adapter_hash_mismatch_or_identity_failed",
            "frozen_identity": identity,
            "gpu_inference_executed": False,
            "stopped_before_inference": True,
        }
        (out_dir / "FROZEN_IDENTITY.json").write_text(
            json.dumps(identity, indent=2, default=str), encoding="utf-8"
        )
        (out_dir / "EXECUTION_SUMMARY.json").write_text(
            json.dumps(result, indent=2, default=str), encoding="utf-8"
        )
        return result

    analyses: list[dict[str, Any]] = []
    per_pack_metrics: list[dict[str, Any]] = []
    schema_validation_rows: list[dict[str, Any]] = []
    evidence_ref_rows: list[dict[str, Any]] = []
    raw_index: list[dict[str, Any]] = []

    for idx, pack in enumerate(packs, start=1):
        print(
            json.dumps(
                {
                    "phase95_gpu": "progress",
                    "index": idx,
                    "of": expected_pack_count,
                    "finding_id": pack.get("finding_id"),
                }
            ),
            flush=True,
        )
        row = adapter.analyze_pack(pack)
        analyses.append(row)
        prov = row.get("provenance") or {}
        per_pack_metrics.append(
            {
                "index": idx,
                "finding_id": row.get("finding_id"),
                "ok": row.get("ok"),
                "attribution": row.get("attribution"),
                "schema_valid": row.get("schema_valid"),
                "latency_ms": prov.get("latency_ms"),
                "token_usage": prov.get("token_usage"),
                "gpu_inference": prov.get("gpu_inference"),
                "raw_source": prov.get("raw_source"),
                "error": row.get("error"),
            }
        )
        schema_validation_rows.append(
            {
                "finding_id": row.get("finding_id"),
                "schema_valid": row.get("schema_valid"),
                "schema_reasons": row.get("schema_reasons") or row.get("validation_reasons") or [],
                "error": row.get("error"),
            }
        )
        refs_ok = True
        ref_reasons: list[str] = []
        if row.get("evidence_reference_mismatch"):
            refs_ok = False
            ref_reasons = list(row.get("schema_reasons") or [])
        elif row.get("schema_reasons"):
            ref_reasons = [
                r for r in row["schema_reasons"] if str(r).startswith("evidence_ref_mismatch:")
            ]
            if ref_reasons:
                refs_ok = False
        evidence_ref_rows.append(
            {
                "finding_id": row.get("finding_id"),
                "evidence_refs_ok": refs_ok and bool(row.get("schema_valid")),
                "reasons": ref_reasons,
                "resolved_refs": (row.get("analysis") or {}).get("evidence_refs"),
            }
        )
        raw_index.append(
            {
                "finding_id": row.get("finding_id"),
                "raw_output_ref": prov.get("raw_output_ref"),
                "raw_output_sha256": prov.get("raw_output_sha256"),
                "raw_source": prov.get("raw_source"),
            }
        )

        if row.get("error") == "adapter_identity_failed":
            stopped_early = True
            stop_reason = "adapter_hash_mismatch"
            errors.append({"finding_id": row.get("finding_id"), "error": stop_reason})
            break
        if row.get("error") == "cas_not_verified":
            stopped_early = True
            stop_reason = "cas_integrity_failure"
            errors.append({"finding_id": row.get("finding_id"), "error": stop_reason})
            break
        if row.get("evidence_reference_mismatch") or (
            any(
                str(r).startswith("evidence_ref_mismatch:")
                for r in (row.get("schema_reasons") or [])
            )
        ):
            stopped_early = True
            stop_reason = "evidence_reference_mismatch"
            errors.append(
                {
                    "finding_id": row.get("finding_id"),
                    "error": stop_reason,
                    "schema_reasons": row.get("schema_reasons"),
                }
            )
            break

    auth_events = []
    for row in analyses:
        auth_events.append(
            {
                "event_id": f"ev_{uuid4().hex[:10]}",
                "event_type": "model.evidence_analysis",
                "timestamp": utc_now(),
                "payload": {
                    "finding_id": row.get("finding_id"),
                    "attribution": row.get("attribution"),
                    "schema_valid": row.get("schema_valid"),
                    "model_identity": (row.get("provenance") or {}).get("model_identity"),
                    "adapter_sha256": (row.get("provenance") or {}).get("adapter_sha256"),
                    "latency_ms": (row.get("provenance") or {}).get("latency_ms"),
                    "token_usage": (row.get("provenance") or {}).get("token_usage"),
                    "gpu_inference": bool((row.get("provenance") or {}).get("gpu_inference")),
                    "raw_output_ref": (row.get("provenance") or {}).get("raw_output_ref"),
                    "human_confirmed": False,
                    "cannot_mark_confirmed": True,
                    "source": "phase9_5_gpu_evidence_reasoning",
                    "error": row.get("error"),
                },
            }
        )

    n_gpu = sum(1 for a in analyses if (a.get("provenance") or {}).get("gpu_inference"))
    n_model_ok = sum(
        1 for a in analyses if a.get("ok") and a.get("attribution") == "MODEL_ANALYSIS"
    )
    n_schema_valid = sum(1 for a in analyses if a.get("schema_valid"))
    latencies = [
        float(m["latency_ms"])
        for m in per_pack_metrics
        if m.get("latency_ms") is not None
    ]

    report = {
        "schema_version": "websec_phase9_5_gpu_ai_evidence_report_v1.0.0",
        "generated_at": utc_now(),
        "1_executive_summary": {
            "n_packs_requested": expected_pack_count,
            "n_packs_processed": len(analyses),
            "n_model_analyses_ok": n_model_ok,
            "n_schema_valid": n_schema_valid,
            "n_gpu_inference": n_gpu,
            "stopped_early": stopped_early,
            "stop_reason": stop_reason,
            "confirmed_vulnerabilities": 0,
            "note": "Model-assessed analyses are not human-confirmed vulnerabilities.",
        },
        "2_model_identity": identity,
        "3_inference_configuration": default_inference_config()
        | {
            "enabled": True,
            "gate_open": True,
            "max_new_tokens": 700,
            "task": "evidence_reasoning",
            "allow_offline_fallback": False,
            "require_exact_adapter_hash": True,
        },
        "4_latency_aggregate": {
            "n_with_latency": len(latencies),
            "total_ms": round(sum(latencies), 3) if latencies else None,
            "mean_ms": round(sum(latencies) / len(latencies), 3) if latencies else None,
            "min_ms": round(min(latencies), 3) if latencies else None,
            "max_ms": round(max(latencies), 3) if latencies else None,
        },
        "5_analyses": [
            {
                "finding_id": a.get("finding_id"),
                "ok": a.get("ok"),
                "attribution": a.get("attribution"),
                "schema_valid": a.get("schema_valid"),
                "error": a.get("error"),
                "schema_reasons": a.get("schema_reasons"),
                "analysis": a.get("analysis"),
                "provenance": {
                    k: (a.get("provenance") or {}).get(k)
                    for k in (
                        "model_identity",
                        "adapter_sha256",
                        "latency_ms",
                        "token_usage",
                        "raw_output_ref",
                        "raw_output_sha256",
                        "prompt_sha256",
                        "gpu_inference",
                        "raw_source",
                        "infer_error",
                    )
                },
            }
            for a in analyses
        ],
        "6_state_separation": {
            "scanner_reported_status": "SCANNER_REPORTED",
            "model_assessed_status": "MODEL_ASSESSED",
            "human_confirmed": False,
        },
        "7_errors_and_abstentions": errors
        + [
            {
                "finding_id": a.get("finding_id"),
                "error": a.get("error"),
                "attribution": a.get("attribution"),
            }
            for a in analyses
            if not a.get("ok")
        ],
        "8_limitations": [
            "Exactly 25 existing Phase 9.5 context packs; no new evidence collection.",
            "FROZEN adapter only; no training or weight modification.",
            "Model Chat / Strategy B / sealed evaluations unchanged.",
            "AI must never set findings to CONFIRMED.",
            "Failed or rejected model outputs are reported honestly without offline fabrication.",
        ],
    }

    verification_stub = {
        "findings": [
            {
                "finding_id": a.get("finding_id"),
                "title": ((a.get("analysis") or {}).get("evidence_summary") or "")[:80],
                "verification_status": "MODEL_ASSESSED",
                "severity": "info",
                "observation_reference": ((a.get("analysis") or {}).get("evidence_refs") or {}).get(
                    "observation_id"
                ),
                "raw_evidence_reference": ((a.get("analysis") or {}).get("evidence_refs") or {}).get(
                    "artifact_sha256"
                ),
            }
            for a in analyses
            if a.get("ok") and a.get("analysis")
        ],
        "human_review_queue": [
            {"finding_id": a.get("finding_id"), "reason": "model_assessed_requires_human_review"}
            for a in analyses
        ],
    }
    cc = build_event_stream(
        auth_events=auth_events,
        ooda={"dry_run": True, "multi_step": False, "executions": []},
        verification=verification_stub,
        report={"schema_version": report["schema_version"], "7_evidence": []},
    )

    summary = {
        "schema_version": "websec_phase9_5_gpu_execution_summary_v1.0.0",
        "created_at": utc_now(),
        "ok": (not stopped_early)
        and len(analyses) == expected_pack_count
        and n_model_ok == expected_pack_count,
        "n_packs_requested": expected_pack_count,
        "n_packs_processed": len(analyses),
        "n_model_analyses_ok": n_model_ok,
        "n_schema_valid": n_schema_valid,
        "n_gpu_inference": n_gpu,
        "gpu_inference_executed": n_gpu > 0,
        "stopped_early": stopped_early,
        "stop_reason": stop_reason,
        "errors": errors,
        "frozen_identity": identity,
        "honesty": {
            "scanners_rerun": False,
            "http_requests": False,
            "new_evidence_collected": False,
            "gpu_inference": n_gpu > 0,
            "any_finding_confirmed": False,
            "strategy_b_promoted": False,
            "model_chat_modified": False,
            "offline_fallback_used": False,
            "adapter_hash_skipped": False,
            "production_ready": False,
        },
    }

    artifacts = {
        "CAS_PRECHECK.json": cas_rows,
        "FROZEN_IDENTITY.json": identity,
        "PER_PACK_METRICS.json": per_pack_metrics,
        "SCHEMA_VALIDATION.json": schema_validation_rows,
        "EVIDENCE_REF_VALIDATION.json": evidence_ref_rows,
        "RAW_OUTPUT_INDEX.json": raw_index,
        "MODEL_ANALYSES.json": analyses,
        "AI_EVIDENCE_REPORT.json": report,
        "CC_EVENT_STREAM.json": cc,
        "EXECUTION_SUMMARY.json": summary,
        "SOURCE_PACKS_META.json": {
            "source_dir": str(packs_source_dir),
            "n_packs": len(packs),
            "schema_version": packs_blob.get("schema_version"),
        },
    }
    for name, obj in artifacts.items():
        (out_dir / name).write_text(json.dumps(obj, indent=2, default=str), encoding="utf-8")

    (out_dir / "STATUS.md").write_text(
        f"# Phase 9.5 — Approved FROZEN GPU Evidence Reasoning\n\n"
        f"ok={summary['ok']}\n"
        f"n_processed={summary['n_packs_processed']}/{expected_pack_count}\n"
        f"n_model_ok={n_model_ok}\n"
        f"n_gpu={n_gpu}\n"
        f"stopped_early={stopped_early}\n"
        f"stop_reason={stop_reason}\n"
        f"any_confirmed=false\n",
        encoding="utf-8",
    )
    (out_dir / "AI_EVIDENCE_REPORT.md").write_text(
        _md_gpu(summary, report, analyses), encoding="utf-8"
    )
    return summary


def _md_gpu(
    summary: dict[str, Any], report: dict[str, Any], analyses: list[dict[str, Any]]
) -> str:
    lines = [
        "# Phase 9.5 — Approved GPU AI Evidence Report",
        "",
        f"**Processed:** {summary.get('n_packs_processed')}/{summary.get('n_packs_requested')}",
        f"**Model analyses OK:** {summary.get('n_model_analyses_ok')}",
        f"**Schema valid:** {summary.get('n_schema_valid')}",
        f"**GPU inferences:** {summary.get('n_gpu_inference')}",
        f"**Stopped early:** {summary.get('stopped_early')} ({summary.get('stop_reason')})",
        f"**Confirmed vulnerabilities:** 0",
        "",
        "## Model identity",
        "",
        f"- {report.get('2_model_identity')}",
        "",
        "## Latency",
        "",
        f"- {report.get('4_latency_aggregate')}",
        "",
        "## Analyses",
        "",
    ]
    for a in analyses:
        an = a.get("analysis") or {}
        lines.append(
            f"### {a.get('finding_id')} — {a.get('attribution')} "
            f"(ok={a.get('ok')}, schema_valid={a.get('schema_valid')})\n"
            f"- error: {a.get('error')}\n"
            f"- sufficiency: {an.get('evidence_sufficiency')}\n"
            f"- confidence: {an.get('confidence')}\n"
            f"- latency_ms: {(a.get('provenance') or {}).get('latency_ms')}\n"
            f"- tokens: {(a.get('provenance') or {}).get('token_usage')}\n"
            f"- summary: {an.get('evidence_summary')}\n"
        )
    lines.extend(
        [
            "",
            "## Safety",
            "",
            "- Model cannot mark CONFIRMED",
            "- Human confirmation remains human-only",
            "- No scanners / HTTP / new evidence / sealed edits",
            "- Offline fabrication disabled for this GPU run",
        ]
    )
    return "\n".join(lines) + "\n"
