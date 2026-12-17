"""Reconcile offline evidence without generating traffic or asserting test coverage."""

from __future__ import annotations

import hashlib
import re
from collections import defaultdict
from pathlib import PurePosixPath
from typing import Any
from urllib.parse import urlsplit


def _origin(url: str | None) -> tuple[str, str, int] | None:
    if not url:
        return None
    parts = urlsplit(url)
    if parts.scheme in {"http", "https"} and parts.hostname and parts.username is None:
        return parts.scheme, parts.hostname, parts.port or (443 if parts.scheme == "https" else 80)
    return None


def _segments(path: str) -> list[str]:
    # Keep trailing slashes distinct and do not decode potentially ambiguous separators.
    return path.removeprefix("/").split("/")


def _route_matches(pattern: str, path: str) -> bool:
    if not pattern.startswith("/") or not path.startswith("/"):
        return False
    expected, actual = _segments(pattern), _segments(path)
    if len(expected) != len(actual):
        return False
    for template, value in zip(expected, actual):
        match = re.fullmatch(r"\{(\w+)(?::(\w+))?\}|<(?:(\w+):)?(\w+)>|:(\w+)", template)
        if match:
            converter = match.group(2) or match.group(3)
            if not value or converter not in {None, "str", "string", "int", "slug", "uuid"}:
                return False
            if converter == "int" and not re.fullmatch(r"[0-9]+", value):
                return False
            if converter == "slug" and not re.fullmatch(r"[-a-zA-Z0-9_]+", value):
                return False
            if converter == "uuid" and not re.fullmatch(
                r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", value, re.I,
            ):
                return False
        elif template != value:
            return False
    return True


def _location(item: dict[str, Any]) -> tuple | None:
    repo, commit, path = (item.get(k) for k in ("repository", "commit", "path"))
    lo, hi = item.get("start_line"), item.get("end_line")
    if all(isinstance(value, str) and value for value in (repo, commit, path)) and (
        type(lo) is int and type(hi) is int and 0 < lo <= hi
    ):
        return repo, commit, path, lo, hi
    return None


def _risk(severity: Any, source: str) -> dict[str, Any]:
    ratings = {"info": 0, "informational": 0, "low": 2, "warning": 4,
               "medium": 4, "error": 7, "high": 7, "critical": 9}
    label = str(severity or "unknown").lower()
    score = ratings.get(label) if source != "model" else None
    return {"score": score, "scale": "0–10 triage priority", "policy": "v12-tool-severity-v1",
            "rationale": f"{source} severity {label!r} maps to {score}; unvalidated observation, not confirmed risk."
            if score is not None else "Insufficient severity evidence; model scores do not set severity."}


def _unique(items: list[dict], key: str) -> list[dict]:
    retained = {}
    for item in items:
        if not isinstance(item, dict) or not item.get(key):
            raise ValueError(f"Evidence record is missing {key}.")
        identity = item[key]
        if identity in retained and retained[identity] != item:
            raise ValueError("Conflicting records share an evidence identifier.")
        retained[identity] = item
    return [retained[k] for k in sorted(retained)]


def prepare_capture(raw: bytes, kind: str) -> dict[str, Any]:
    from src.pilot.traffic_evidence import ingest

    evidence = ingest(raw, kind)
    if evidence["warnings"] and not (evidence["traffic"] or evidence["alerts"]):
        raise ValueError(f"No valid evidence: {evidence['warnings'][0]}.")
    digest = evidence["input_sha256"]
    for collection in ("traffic", "alerts"):
        for item in evidence[collection]:
            item["source"] = {**item["source"], "input_sha256": digest}
    return {**evidence, "inputs": [{"kind": kind, "sha256": digest}]}


def _merge_observations(items: list[dict]) -> list[dict]:
    refs = defaultdict(dict)
    observations = []
    for item in items:
        content = dict(item)
        provenance = content.pop("source", None)
        if provenance:
            refs[item["id"]][tuple(sorted(provenance.items()))] = provenance
        observations.append(content)
    return [
        {**item, "evidence_refs": [refs[item["id"]][key] for key in sorted(refs[item["id"]])]}
        for item in _unique(observations, "id")
    ]


def correlate(payload: dict[str, Any]) -> dict[str, Any]:
    """Produce deterministic evidence links and triage priorities within one assessment."""
    routes = _unique(payload.get("routes", []), "id")
    traffic = _merge_observations(payload.get("traffic", []))
    alerts = _merge_observations(payload.get("alerts", []))
    static = _unique(payload.get("static", []), "id")
    predictions = _unique(payload.get("predictions", []), "snippet_id")
    bindings = payload.get("source_binding") or {}
    origin = _origin(bindings.get("origin", ""))
    route_index = defaultdict(list)
    file_index = defaultdict(list)
    for route in routes:
        if route.get("resolved") is True:
            path = route["path"]
            if path.startswith("/") and len(path) <= 1024:
                for method in route["methods"]:
                    route_index[method, len(_segments(path))].append(route)
        file_index[route["file"]].append(route)

    def route_ref(item):
        if origin is None or _origin(item["url"]) != origin:
            return None
        path = urlsplit(item["url"]).path or "/"
        # Encoded separators can be interpreted differently at proxies and in routers.
        if re.search(r"%2f|%5c", path, re.I):
            return None
        candidates = [route["id"] for route in route_index[item["method"], len(_segments(path))]
                      if _route_matches(route["path"], path)]
        return candidates[0] if len(candidates) == 1 else None

    observed = defaultdict(list)

    def endpoint(item):
        return _origin(item["url"]), item["method"], urlsplit(item["url"]).path or "/"

    for item in traffic:
        if item.get("method"):
            observed[endpoint(item)].append(item["id"])
        item["route_id"] = route_ref(item)
    findings = []
    for item in alerts:
        tool = "zap" if any(ref.get("kind") == "zap" for ref in item["evidence_refs"]) else "imported_alert"
        captures = observed.get(endpoint(item), []) if item.get("method") else []
        findings.append({
            "id": f"{tool}:{item['id']}", "source": tool, "observation_id": item["id"],
            "classification": item.get("classification", "unknown"),
            "title": item["title"], "status": "needs_validation", "confirmed": False,
            "route_id": route_ref(item), "traffic_ids": captures[:25], "matching_traffic_count": len(captures),
            "rationale": "Same origin, exact URL path and method where linked. This does not identify the same HTTP transaction.",
            "risk": _risk(item.get("severity"), tool),
        })
    scored = defaultdict(list)
    for item in predictions:
        identity = _location(item)
        if item.get("status") == "scored" and identity:
            scored[identity].append(item["snippet_id"])
    for item in static:
        identity = _location(item)
        path = item.get("path", "")
        route_ids = []
        if identity and identity[:2] == (bindings.get("repository"), bindings.get("commit")):
            route_ids = [r["id"] for r in file_index.get(path, []) if identity[-2] <= r["line"] <= identity[-1]]
        findings.append({
            "id": f"static:{item['id']}", "source": item["tool"], "observation_id": item["id"],
            "title": item.get("title") or item["rule_id"], "status": "needs_validation", "confirmed": False,
            "route_ids": route_ids, "prediction_ids": scored.get(identity, []),
            "rationale": "Predictions require identical repository, revision, path and line range. "
                         "Route links require a declaration line inside the finding's source range at the bound revision.",
            "risk": _risk(item.get("severity"), item["tool"]),
        })
    return {
        "schema_version": 1, "analysis": "passive_static", "source_binding": bindings,
        "routes": routes, "traffic": traffic, "alerts": alerts, "static": static, "predictions": predictions,
        "findings": findings, "inputs": payload.get("inputs", []), "warnings": payload.get("warnings", []),
        "tools": payload.get("tools", []), "model": payload.get("model"),
        "tested_endpoints": None,
        "limitations": [
            "Discovered routes and observed transactions do not establish security test coverage.",
            "Links are contextual; they never confirm vulnerabilities. Predictions are separate binary model outputs.",
            "Static route extraction cannot resolve runtime registration; ambiguous routes stay unlinked.",
        ],
    }


def static_records(data: dict[str, Any]) -> list[dict]:
    """Project complete local analyzer artifacts; omit source snippets and raw traces."""
    if data.get("status") not in {"recorded", "accepted"} or not isinstance(data.get("findings"), list):
        raise ValueError("Expected a complete local static-analysis artifact.")
    tool = str(data.get("tool") or "").lower()
    if tool not in {"semgrep", "codeql"}:
        raise ValueError("Unsupported static-analysis tool.")
    output = []
    for item in data["findings"]:
        if not isinstance(item, dict):
            raise ValueError("Static observation must be an object.")
        loc = _location(item)
        if not loc or not item.get("rule_id") or not item.get("finding_id"):
            raise ValueError("Static observation lacks rule or source provenance.")
        path = PurePosixPath(loc[2])
        if path.is_absolute() or ".." in path.parts or "\\" in loc[2] or ":" in loc[2]:
            raise ValueError("Static observation path must be relative to the source root.")
        identity = hashlib.sha256(repr((tool, item["rule_id"], *loc)).encode()).hexdigest()
        projected = {key: item[key] for key in ("rule_id", "title", "repository", "commit", "path",
                     "start_line", "end_line", "severity", "confidence", "cwe", "evidence_ref") if key in item}
        output.append({**projected, "id": identity, "tool": tool,
                       "tool_version": data.get("tool_version") or data.get("version")})
    return output
