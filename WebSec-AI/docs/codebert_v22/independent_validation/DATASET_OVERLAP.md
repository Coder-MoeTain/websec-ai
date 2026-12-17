# V2.2 dataset overlap report

Scope: seed-42 checkpoint in [Model Integrity](MODEL_INTEGRITY.md),
dataset `1.0.0`, partition `codebert-v2.2-grouped-dev-v1`. Hashes of
the parent manifest and both input files, packed cohort hashes, and
diagnostic bindings are in the [verification record](../../../reports/codebert_v22/independent_validation/development_evidence.json).

- Fit: 1,915 records, 973 positive and 942 negative; 48 synthetic.
- Selection: 215 records, 138 positive and 77 negative; 76 synthetic.
- Development calibration: 280 records, 166 positive and 114 negative; 78 synthetic.

All three pairs had zero shared known project identifiers, record IDs,
exact or normalized content keys, and detected near-duplicate pairs.
Coarse structural signatures still crossed roles (9 fit/selection,
9 fit/calibration, and 11 selection/calibration). These signatures can
conflate similar syntax or boilerplate; neither they nor the absence of a
detected clone verify external project independence. The original audit
recorded 74 near pairs before grouping and 11 rows removed for conflicts.
Only eight JavaScript records were in fitting. Source provenance,
label confidence, and support differ by language and source collection.
The [original audit](../DATASET_AUDIT.md) documents those gaps.

**External overlap is not established.** No complete reference
inventory, separate calibration cohort, or fresh reviewed test cohort
was supplied. The [existing eligibility audit](../../../reports/research/holdout_gate.json)
also reports missing reference and candidate manifests. The new protocol
requires custodian-assigned repository and project-family identifiers and
clone, content, and record identities, checked both against prior use and
between calibration and test. It checks declared identities and dates;
only the custodian can attest completeness, fork normalization, licenses,
and label review. The historical test file was not opened in this work
and is not eligible as a new independent test.
