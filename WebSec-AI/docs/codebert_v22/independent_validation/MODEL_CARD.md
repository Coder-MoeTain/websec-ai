# CodeBERT V2.2 research model card

**Status: research only; not eligible for production.**
CodeBERT-base binary source classifier, frozen seed 42, checkpoint
`5c0b6b86fb66c801926e613a6ee137ee11ec6d6fa54ea6b43c90498caa4f0f22`.
512 positions, 128-token overlap, maximum vulnerable-class window score.
See [checkpoint and training lineage](MODEL_INTEGRITY.md).

**Intended use:** offline study and analyst review of advisory source-code
findings. A score is not a calibrated probability of a confirmed defect
on a new repository, a CWE classification, or proof of exploitability.
The model does not execute source code, probe targets, or replace human
adjudication.

**Evidence:** dataset `1.0.0` grouped development fit/selection/calibration
sizes were 1,915/215/280. On selection, three-seed MCC was `.5828 ± .1715`
and macro-F1 `.7688 ± .1068`; the 512-token head policy tied on
classification. The archived [development calibration](CALIBRATION.md)
shows high recall and a 50.88% false-positive rate at its chosen cutoff.
External calibration and [independent repository testing](INDEPENDENT_EVALUATION.md)
have not occurred; no per-language generalization claim is supported.

**Limitations:** mixed label provenance, sparse and uneven language
support, parser fallback, fixed per-window context, no interprocedural
analysis, and dependence on an uncertain population base rate.
Maximum pooling is sensitive to isolated high window scores. Do not
transfer thresholds to other checkpoints, context strategies, or
populations. The prospective validation compares all policies at the same
cutoff and keeps any separately calibrated result distinct.
