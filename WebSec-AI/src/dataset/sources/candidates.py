"""Inspection and bounded parsing for additional public datasets.

These adapters do not download multi-gigabyte archives. A missing file is an
explicit blocked result. A file with the wrong shape raises.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from src.constants import CWE_NAMES, LANGUAGES
from src.dataset.sources.base import CollectionResult, UnsupportedSourceFormat, require_local_file

CANDIDATES: dict[str, dict[str, str]] = {
    "diversevul": {
        "repository": "https://github.com/wagner-group/diversevul",
        "license": None,
        "documentation_claim": "Published descriptions identify DiverseVul as a C/C++ function dataset. This checkout has not inspected those records.",
    },
    "bigvul": {
        "repository": "https://github.com/ZeoVan/MSR_20_Code_vulnerability_CSV_Dataset",
        "license": None,
        "documentation_claim": "Big-Vul is described in the literature as a C/C++ CVE dataset. This checkout has not inspected those records.",
    },
    "devign": {
        "repository": "https://github.com/epicosy/devign",
        "license": None,
        "documentation_claim": "Devign's paper uses Linux, QEMU, Wireshark, and FFmpeg. This checkout has not inspected those records.",
    },
    "cvefixes": {
        "repository": "https://github.com/secureIT-project/CVEfixes",
        "license": "Code MIT; dataset CC-BY-4.0 as stated by the project README. Not re-verified from a local database.",
        "documentation_claim": "CVEfixes describes a multi-language CVE corpus. No local database was downloaded, so language and CWE coverage are not established here.",
        "revision": "v1.0.8 documentation, CVEs through 23 July 2024, DOI 10.5281/zenodo.4476563",
    },
    "primevul": {
        "repository": "https://github.com/DLVulDet/PrimeVul",
        "license": "MIT stated on the GitHub repository page. Not re-verified from dataset records.",
        "documentation_claim": "PrimeVul's repository describes C/C++ functions. This checkout has not inspected those records.",
    },
}


def inspect_candidate(name: str, local_path: str | None = None) -> CollectionResult:
    if name not in CANDIDATES:
        raise KeyError(name)
    meta = CANDIDATES[name]
    provenance = {
        "repository": meta["repository"],
        "license": meta["license"],
        "documentation_claim": meta["documentation_claim"],
        "revision": meta.get("revision"),
        "record_inspection": "not_performed",
        "retrieval_date": None,
        "imported_records": 0,
    }
    if not local_path:
        return CollectionResult(
            name=name,
            status="blocked",
            error="No local file was configured, and the full dataset was not downloaded.",
            provenance=provenance,
        )
    path = Path(local_path)
    try:
        records = parse_candidate_file(path, limit=50)
    except (FileNotFoundError, UnsupportedSourceFormat, json.JSONDecodeError, OSError) as exc:
        return CollectionResult(name=name, status="failed", error=str(exc), provenance=provenance)
    provenance["record_inspection"] = "sample_only"
    provenance["imported_records"] = 0
    kept = [record for record in records if record["language"] in LANGUAGES and record["cwe_id"] in CWE_NAMES]
    provenance["sampled_records"] = len(records)
    provenance["sampled_target_language_records"] = len(kept)
    return CollectionResult(
        name=name,
        status="inspected_not_imported",
        records=[],
        error=None,
        provenance=provenance,
    )


def parse_candidate_file(path: Path, limit: int = 50) -> list[dict[str, Any]]:
    """Parse a small JSONL sample. Any other suffix fails explicitly."""
    require_local_file(path, path.name)
    if path.suffix.lower() != ".jsonl":
        raise UnsupportedSourceFormat(f"{path.name} is {path.suffix or 'an unknown type'}; only a bounded .jsonl sample is accepted")
    rows: list[dict[str, Any]] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        payload = json.loads(line)
        if not isinstance(payload, dict) or "code" not in payload or "language" not in payload:
            raise UnsupportedSourceFormat(f"{path.name} is missing code and language fields")
        rows.append(
            {
                "language": str(payload.get("language")),
                "cwe_id": payload.get("cwe") or payload.get("cwe_id"),
                "label": payload.get("label"),
                "source_code": payload.get("code"),
                "original_id": payload.get("id"),
            }
        )
        if len(rows) >= limit:
            break
    if not rows:
        raise UnsupportedSourceFormat(f"{path.name} contains no records")
    return rows
