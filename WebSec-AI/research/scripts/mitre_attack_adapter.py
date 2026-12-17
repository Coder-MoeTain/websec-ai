#!/usr/bin/env python3
"""
WebSec-AI MITRE ATT&CK STIX adapter
- Reads the canonical Enterprise, ICS, and Mobile ATT&CK STIX bundles.
- Writes one normalized JSONL record per STIX object.
- Preserves the complete original STIX object in `input`.
- Does not modify source files.
Python standard library only.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

DEFAULT_ROOT = Path(r"E:\Projects\WebSec-AI")
SCHEMA_VERSION = "1.0.0"

SOURCES = {
    "enterprise": Path("datasets/raw/mitre_attack/enterprise-attack/enterprise-attack.json"),
    "ics": Path("datasets/raw/mitre_attack/ics-attack/ics-attack.json"),
    "mobile": Path("datasets/raw/mitre_attack/mobile-attack/mobile-attack.json"),
}

DOMAIN_MAP = {
    "enterprise": ["threat_intelligence", "general"],
    "ics": ["threat_intelligence", "host_os", "network", "general"],
    "mobile": ["threat_intelligence", "host_os", "general"],
}

TASK_TYPE_MAP = {
    "attack-pattern": "attack_technique_lookup",
    "x-mitre-tactic": "attack_tactic_lookup",
    "course-of-action": "mitigation_lookup",
    "tool": "security_tool_intelligence",
    "malware": "malware_intelligence",
    "intrusion-set": "threat_group_intelligence",
    "campaign": "campaign_intelligence",
    "relationship": "relationship_mapping",
    "identity": "identity_intelligence",
    "marking-definition": "data_marking",
    "x-mitre-data-component": "detection_data_component",
    "x-mitre-data-source": "detection_data_source",
    "x-mitre-matrix": "attack_matrix_metadata",
    "x-mitre-collection": "collection_metadata",
    "x-mitre-asset": "asset_intelligence",
    "x-mitre-analytic": "detection_analytic",
    "x-mitre-detection-strategy": "detection_strategy",
}

def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()

def safe_text(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, str):
        return value
    return json.dumps(value, ensure_ascii=False, sort_keys=True)

def load_bundle(path: Path) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    with path.open("r", encoding="utf-8-sig") as handle:
        bundle = json.load(handle)
    if not isinstance(bundle, dict):
        raise ValueError(f"Top-level JSON must be an object: {path}")
    objects = bundle.get("objects")
    if not isinstance(objects, list):
        raise ValueError(f"Expected STIX bundle with an 'objects' array: {path}")
    valid = [obj for obj in objects if isinstance(obj, dict)]
    return bundle, valid

def make_record(obj: dict[str, Any], collection: str, raw_path: str,
                content_hash: str, bundle_id: str | None) -> dict[str, Any]:
    stix_id = obj.get("id")
    stix_type = obj.get("type", "unknown")
    modified = obj.get("modified") or obj.get("created")
    stable_id = stix_id or hashlib.sha256(
        json.dumps(obj, sort_keys=True, ensure_ascii=False).encode("utf-8")
    ).hexdigest()

    evidence = []
    if stix_type == "relationship":
        evidence.append({
            "evidence_type": "stix_relationship",
            "relationship_type": obj.get("relationship_type"),
            "source_ref": obj.get("source_ref"),
            "target_ref": obj.get("target_ref"),
        })

    external_refs = obj.get("external_references", [])
    for ref in external_refs if isinstance(external_refs, list) else []:
        if isinstance(ref, dict):
            evidence.append({
                "evidence_type": "external_reference",
                "source_name": ref.get("source_name"),
                "external_id": ref.get("external_id"),
                "url": ref.get("url"),
            })

    labels = {
        "stix_type": stix_type,
        "collection": collection,
        "spec_version": obj.get("spec_version"),
        "created": obj.get("created"),
        "modified": obj.get("modified"),
        "revoked": bool(obj.get("revoked", False)),
        "x_mitre_deprecated": bool(obj.get("x_mitre_deprecated", False)),
        "x_mitre_version": obj.get("x_mitre_version"),
        "kill_chain_phases": obj.get("kill_chain_phases", []),
        "aliases": obj.get("aliases", []),
    }

    return {
        "record_id": f"mitre-{collection}-{stable_id.replace('--', '-')}",
        "schema_version": SCHEMA_VERSION,
        "source": {
            "dataset": "mitre_attack",
            "source_record_id": stix_id,
            "source_version": bundle_id,
            "collection": collection,
            "source_object_type": stix_type,
        },
        "domain": DOMAIN_MAP[collection],
        "task_type": TASK_TYPE_MAP.get(stix_type, "stix_object_lookup"),
        "input": {
            "name": obj.get("name"),
            "description": obj.get("description"),
            "summary": obj.get("summary"),
            "object": obj,
        },
        "evidence": evidence,
        "finding": {
            "stix_type": stix_type,
            "name": obj.get("name"),
            "description": obj.get("description"),
            "external_ids": [
                ref.get("external_id")
                for ref in external_refs
                if isinstance(ref, dict) and ref.get("external_id")
            ] if isinstance(external_refs, list) else [],
        },
        "recommendation": [],
        "labels": labels,
        "provenance": {
            "raw_path": raw_path,
            "content_hash": content_hash,
            "hash_algorithm": "sha256",
            "collection_date": datetime.now(timezone.utc).date().isoformat(),
        },
        "split": "unassigned",
        "safety": {"authorized_lab_only": True, "execution_performed": False},
    }

def write_jsonl(path: Path, records: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="\n") as handle:
        for record in records:
            handle.write(json.dumps(record, ensure_ascii=False, separators=(",", ":")) + "\n")

def main() -> int:
    parser = argparse.ArgumentParser(description="Normalize MITRE ATT&CK STIX bundles for WebSec-AI.")
    parser.add_argument("--project-root", type=Path, default=DEFAULT_ROOT)
    parser.add_argument("--output-dir", type=Path, default=None,
                        help="Defaults to PROJECT_ROOT/datasets/normalized/mitre_attack")
    args = parser.parse_args()

    project_root = args.project_root.resolve()
    output_dir = (args.output_dir or project_root / "datasets/normalized/mitre_attack").resolve()
    if not (project_root / "datasets/raw/mitre_attack").is_dir():
        raise SystemExit(f"MITRE raw directory not found under: {project_root}")

    combined: list[dict[str, Any]] = []
    summary: dict[str, Any] = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "schema_version": SCHEMA_VERSION,
        "sources": {},
        "total_records": 0,
    }

    for collection, relative_path in SOURCES.items():
        source_path = project_root / relative_path
        if not source_path.is_file():
            raise SystemExit(f"Canonical source missing: {source_path}")

        bundle, objects = load_bundle(source_path)
        content_hash = sha256_file(source_path)
        raw_relative = source_path.relative_to(project_root).as_posix()
        bundle_id = bundle.get("id")
        records = [
            make_record(obj, collection, raw_relative, content_hash, bundle_id)
            for obj in objects
        ]

        output_file = output_dir / f"{collection}.jsonl"
        write_jsonl(output_file, records)
        combined.extend(records)

        counts = Counter(record["labels"]["stix_type"] for record in records)
        summary["sources"][collection] = {
            "raw_path": raw_relative,
            "sha256": content_hash,
            "bundle_id": bundle_id,
            "bundle_spec_version": bundle.get("spec_version"),
            "object_count": len(objects),
            "output": output_file.name,
            "object_types": dict(sorted(counts.items())),
        }
        print(f"{collection}: {len(records):,} objects -> {output_file}")

    combined_path = output_dir / "mitre_attack_all.jsonl"
    write_jsonl(combined_path, combined)
    summary["total_records"] = len(combined)
    summary["combined_output"] = combined_path.name

    summary_path = output_dir / "normalization_summary.json"
    summary_path.write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")

    print(f"\nTotal records: {len(combined):,}")
    print(f"Combined JSONL: {combined_path}")
    print(f"Summary: {summary_path}")
    print("Raw source files were read only; no raw files were modified.")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
