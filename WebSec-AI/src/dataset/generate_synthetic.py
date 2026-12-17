"""Write authored vulnerable and secure pairs."""

from __future__ import annotations

import argparse
from collections import Counter

from src.constants import CWE_NAMES, LANGUAGES
from src.dataset.catalog_extra import EXTRA_PAIRS
from src.dataset.catalog_java import PAIRS as JAVA_PAIRS
from src.dataset.catalog_javascript import PAIRS as JAVASCRIPT_PAIRS
from src.dataset.catalog_php import PAIRS as PHP_PAIRS
from src.dataset.catalog_python import PAIRS as PYTHON_PAIRS
from src.dataset.records import focus_location, make_record
from src.io_utils import write_jsonl
from src.logging_utils import get_logger
from src.paths import RAW_DIR, ensure_dirs

LOGGER = get_logger("websec.synthetic")

CATALOGS = {
    "php": PHP_PAIRS,
    "python": PYTHON_PAIRS,
    "javascript": JAVASCRIPT_PAIRS,
    "java": JAVA_PAIRS,
}


def build_records() -> list[dict]:
    records: list[dict] = []
    for language in LANGUAGES:
        for pair in CATALOGS[language] + EXTRA_PAIRS[language]:
            cwe_id = pair["cwe_id"]
            scenario = pair["scenario"]
            pair_id = f"synthetic:{language}:{cwe_id}:{scenario}"
            for label, code_key, focus_key in (
                (1, "vulnerable_code", "vulnerable_focus"),
                (0, "secure_code", "secure_focus"),
            ):
                code = pair[code_key]
                if pair[focus_key] not in code:
                    raise ValueError(f"Focus text is missing from {language} {cwe_id} {scenario} label {label}")
                kind = "vulnerable" if label == 1 else "secure"
                records.append(
                    make_record(
                        sample_id=f"synthetic-{language}-{cwe_id}-{scenario}-{kind}",
                        language=language,
                        cwe_id=cwe_id,
                        label=label,
                        source_code=code,
                        code_location=focus_location(code, pair[focus_key]),
                        explanation=(
                            "Synthetic example authored for WebSec-Dataset. It is not a real-world vulnerability. "
                            + pair["explanation"]
                        ),
                        remediation=pair["remediation"],
                        provenance_source="synthetic",
                        source_reference=None,
                        validation_status="synthetic_controlled",
                        validation_method="authored_pair",
                        project_id=pair_id,
                        group_id=pair_id,
                        supervision_eligible=True,
                        pair_id=pair_id,
                        synthetic=True,
                        extra_provenance={
                            "scenario": scenario,
                            "family_id": pair_id,
                            "license": "MIT",
                            "real_world": False,
                        },
                    )
                )
    return records


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate synthetic WebSec-Dataset pairs.")
    parser.parse_args()
    ensure_dirs()
    records = build_records()
    destination = RAW_DIR / "synthetic" / "samples.jsonl"
    write_jsonl(destination, records)
    counts = Counter((record["language"], record["cwe_id"], record["label"]) for record in records)
    LOGGER.info("Wrote %s synthetic records to %s", len(records), destination)
    missing = []
    for language in LANGUAGES:
        for cwe_id in CWE_NAMES:
            if (language, cwe_id, 0) not in counts or (language, cwe_id, 1) not in counts:
                missing.append(f"{language} {cwe_id}")
    if missing:
        raise SystemExit("Synthetic catalog is missing pairs for: " + ", ".join(missing))
    print(f"Synthetic records: {len(records)}")
    print(f"Wrote {destination}")


if __name__ == "__main__":
    main()
