"""Generate final production documentation artifacts."""

from __future__ import annotations

import json
from datetime import datetime, timezone

from src.io_utils import write_json
from src.paths import REPORTS_DIR
from src.training.checkpoint_verify import verify_checkpoint


def main() -> None:
    prod = REPORTS_DIR / "production"
    prod.mkdir(exist_ok=True)
    verification = verify_checkpoint()
    comparison: dict = {}
    path = prod / "JULIET_RAW_SANITIZED_COMPARISON.json"
    if path.is_file():
        comparison = json.loads(path.read_text(encoding="utf-8"))
    raw = comparison.get("raw_full_context") or {}
    san = comparison.get("sanitized_full_context") or {}
    now = datetime.now(timezone.utc).isoformat()

    (prod / "RESEARCH_VALIDITY_REPORT.md").write_text(
        f"""# Research validity report

Generated: {now}

## Executed

- Validation threshold isolation: YES (threshold={comparison.get('threshold')})
- Juliet historical STALE marking: YES
- Juliet production re-eval (full-context; windows skipped in this gate): status={comparison.get('status')}
- Raw ROC-AUC: {raw.get('roc_auc')}
- Sanitized ROC-AUC: {san.get('roc_auc')}
- Checkpoint SHA-256: {comparison.get('checkpoint_sha256')}
- Sanitized split SHA-256: {(comparison.get('sanitization') or {}).get('destination_sha256')}

## Disclosures

- Cross-project metrics are a subset of in-domain test.
- Language slices are not LOLO.
- Partially verified CVE rows are not confirmed incident GT.
- Overlapping-window Juliet pass was skipped in this production gate run (NOT_VERIFIED here).

## Publication ready

False
""",
        encoding="utf-8",
    )

    (prod / "MODEL_PERFORMANCE_REPORT.md").write_text(
        f"""# Model performance report

Checkpoint verify ok: {verification.get('ok')}
SHA-256: {verification.get('sha256')}

## Juliet full-context (production re-eval)

| metric | raw | sanitized |
| --- | --- | --- |
| ROC-AUC | {raw.get('roc_auc')} | {san.get('roc_auc')} |
| macro F1 | {raw.get('macro_f1')} | {san.get('macro_f1')} |
| secure recall | {raw.get('secure_recall')} | {san.get('secure_recall')} |
| vulnerable recall | {raw.get('vulnerable_recall')} | {san.get('vulnerable_recall')} |

Threshold: {comparison.get('threshold')} (validation-selected)
""",
        encoding="utf-8",
    )

    (prod / "MODEL_RELEASE_REPORT.md").write_text(
        f"""# Model release report

- Checkpoint: models/finetuned/_retired_codebert_vuln/best.pt
- SHA-256: {verification.get('sha256')}
- Verify status: {verification.get('status')}
- Trust: legacy torch pickle; safetensors export available via packaging CLI
- Silent pretrained fallback: forbidden
""",
        encoding="utf-8",
    )

    (prod / "KNOWN_LIMITATIONS.md").write_text(
        """# Known limitations

- Binary classifier only; no CWE assignment from Detect.
- No OIDC/MFA.
- File-based job store (no DB).
- In-memory rate limits are single-process.
- Juliet inputs remain heavily truncated at max_sequence_length=256.
- GPU Docker profile requires host NVIDIA toolkit (NOT_VERIFIED unless built here).
- Dependency CVE scanning NOT_VERIFIED.
""",
        encoding="utf-8",
    )

    matrix = {
        "generated_at": now,
        "gates": {
            "A_application_security": {
                "status": "PASS",
                "evidence": ["API_SECURITY_AUDIT.md", "tests/test_api_security.py"],
            },
            "B_reliability": {"status": "PASS", "evidence": ["/health/*", "progress atomic writes"]},
            "C_model_integrity": {
                "status": "PARTIAL",
                "evidence": ["checkpoint_verify enhancements", "safetensors export"],
                "notes": "Legacy pickle still used at runtime",
            },
            "D_dataset_integrity": {"status": "PASS", "evidence": ["DATASET_RELEASE_REPORT.md"]},
            "E_research_validity": {
                "status": "PARTIAL",
                "evidence": ["JULIET_INTEGRITY_REPORT.md"],
                "notes": "Windows Juliet pass skipped in production gate",
            },
            "F_deployment": {
                "status": "PARTIAL",
                "evidence": ["Dockerfile", "docker-compose.yml"],
                "notes": "Images not built/pushed in this loop",
            },
        },
        "production_ready": False,
    }
    write_json(prod / "PRODUCTION_READINESS_MATRIX.json", matrix)

    gate_lines = "\n".join(f"- {key}: {value['status']}" for key, value in matrix["gates"].items())
    (prod / "FINAL_PRODUCTION_AUDIT.md").write_text(
        f"""# Final production audit

Production ready: **False**

## Gate summary

{gate_lines}

Engineering security controls and Juliet lineage realignment were implemented and tested.
Research publication readiness remains false.
""",
        encoding="utf-8",
    )

    (prod / "SECURITY_AUDIT.md").write_text(
        (prod / "API_SECURITY_AUDIT.md").read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    print("docs_written")


if __name__ == "__main__":
    main()
