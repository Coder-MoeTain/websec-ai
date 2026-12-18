# WebSec-AI Initial Audit — Research Quality & Evaluation

**Date:** 2026-11-30  
**Scope:** Repository inspection before Phase 2–10 changes. No code was modified for this document.

## 1. Existing functionality (confirmed)

| Area | Status | Notes |
|------|--------|-------|
| Dataset pipeline | Present | Collect → normalize → validate → dedupe → split under `src/dataset/` |
| Official splits | Present | `data/splits/{train,validation,test}.jsonl` plus cross-project, Juliet, language slices |
| retired binary classifier train | Present | `src/training/train.py`; job `train-20261129T144822Z-eef4a7f4` completed |
| Fine-tuned checkpoint | **Present on disk** | `models/finetuned/_retired_codebert_vuln/best.pt` (~498.7 MB, 2026-11-29) |
| Research console | Present | FastAPI `src/web` — Train / Evaluate / Experiments / Detect |
| Persistent train logs | Present | Log panel outside `updateTrainLive()` rebuild (prior fix) |
| Process identity | Present | PID + create_time + exe + cmdline + job_id in `jobs.py` |
| Atomic job JSON | Present | Uses `progress._atomic_write_json` |
| Step / window loss | Present | Accumulation-window mean in `train.py` |
| Eval metadata hooks | Partial | `checkpoint_identity`, freshness in `services.py`; latest report still stale |

## 2. Checkpoint evidence (not assumed)

- **Path:** `E:/Projects/WebSec-AI/models/finetuned/_retired_codebert_vuln/best.pt`
- **Exists:** yes
- **Size:** 498,659,456 bytes
- **Training summary job_id:** `train-20261129T144822Z-eef4a7f4`
- **Best validation macro F1:** 0.5986793
- **Validation recall (progress):** ~0.3256
- **Reproducibility:** `models/finetuned/_retired_codebert_vuln/reproducibility.json` present (seed 42, retired binary classifier base, max_length 256)
- **Archive JSON** under `reports/web/experiments/` does **not** embed the `.pt` weights (expected)

## 3. Confirmed defects

1. **Stale evaluation report:** `reports/evaluation_results.json` still marks `codebert_finetuned` as `not_run` (“No fine-tuned checkpoint was found”) even though `best.pt` exists.
2. **Cross-language mislabeling risk:** Current `cross_language/*` slices score the existing model (or majority) on language-filtered test rows. This is **not** leave-one-language-out training.
3. **No validation threshold calibration workflow** wired into evaluate/dashboard (temperature scaling exists in `src/model/calibration.py` but is unused for operating-point selection).
4. **Low vulnerability recall / high FN** on validation (~32.6% recall, ~145 FN) without documented threshold alternatives.
5. **Truncation:** Training reported 2,119 truncated / 2,116 region-exceeds-window records (`reports/truncation_summary.json`) without a research-facing markdown audit under `reports/data_quality/`.
6. **README drift:** Still states “retired binary classifier has not been fine-tuned” in places despite a completed fine-tune.
7. **Dashboard:** Language/CWE tables and freshness banners exist in partial form; need explicit statuses (EVALUATED / INSUFFICIENT_DATA / NOT_EVALUATED / FAILED) and threshold identity.

## 4. Missing artifacts

- Fresh evaluation tied to current `best.pt` SHA-256
- Threshold calibration report (validation-only)
- True LOLO experiment checkpoints (none present; must not invent results)
- `reports/quality_assurance/*` and refreshed `reports/data_quality/*` deliverables
- `reports/experiments/reproducibility_guide.md`

## 5. Data-quality limitations

- Validated records ~5,740; supervised candidates lower after conflict filter (~3,134)
- Partially verified Zenodo/CVE-related rows (~2,230) must **not** be treated as confirmed supervised GT
- Synthetic rows present in train/val/test (must remain separated in reporting)
- Label conflicts / near-duplicates documented in existing quality JSON
- Java dominates language counts; JavaScript slices are small (e.g. cross_language/javascript n=14)

## 6. Evaluation limitations

- Windowed localization scoring is expensive; full protocol runs take significant GPU/CPU time
- Juliet is Java-only external; label mapping/license must stay documented separately
- Cross-project hold-out is small (n=98)
- No automatic LOLO training in this phase (explicit approval required for expensive retrain)

## 7. Proposed implementation plan

1. Checkpoint verification module + CLI flags on `python -m src.training.evaluate`
2. Re-run evaluation against verified `best.pt`; retain historical reports
3. Relabel language-slice protocol; add LOLO protocol scaffold (`INSUFFICIENT_DATA` / `NOT_EVALUATED` without fabricated scores)
4. Validation-only threshold sweep; compare default / max-F1 / recall-constrained
5. Truncation & dataset quality reports under `reports/data_quality/`
6. Dashboard upgrades for threshold, freshness, language/CWE statuses, experiment export
7. Tests + reproducibility documentation + final audit

## 8. Non-regression commitments

Preserve: persistent logs, process identity, atomic job state, accumulation-window loss, checkpoint hashing/freshness hooks, existing train/detect APIs.
