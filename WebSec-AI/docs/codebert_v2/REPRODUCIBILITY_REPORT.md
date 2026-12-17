# CodeBERT V2 reproducibility

The original job, training report, truncation summary, checkpoint and
configuration lineage were preserved before retraining. The development
corpus was frozen by the `a08f916c…` split-manifest hash. The default live
training and Detect paths are not used by the experiment runner.

The research runner uses an existing local CUDA-capable Docker image.
The image ID measured during these runs was
`sha256:7c224c300b0ad4cb7824ed35b9b9c5ed1bda092601342bc5d159bc66d0527aa0`.
Containers have `--network none`, with only `train.jsonl`, `validation.jsonl`,
their manifest, tokenizer/base files and source/configuration supplied as
read-only inputs. Test rows and the live weights/results directories are
not mounted. The separate `/study` mount holds experiment outputs. The
vault mount is read-only. Each training directory is created exclusively.
Run a single GPU study at a time, with no competing live training.

```powershell
python -m src.evaluation.codebert_v2_data --output reports/codebert_v2/dataset_audit.json
.\scripts\run_codebert_v2.ps1 -Phase reproduce-256
.\scripts\run_codebert_v2.ps1 -Phase context
.\scripts\run_codebert_v2.ps1 -Phase matrix
.\scripts\run_codebert_v2.ps1 -Phase compare
.\scripts\run_codebert_v2.ps1 -Phase candidate
.\scripts\run_codebert_v2.ps1 -Phase freeze -Revision <exact-calibration-revision-key>
.\scripts\run_codebert_v2.ps1 -Phase screen
```

For replication use a new `-Study` directory with a newly written audit,
and choose a distinct `-RunTag`. Each run records the effective config, split
hashes, source digests, GPU/software, validation history, and checkpoint hash.
The source-only matrix fixes seed 42, AdamW, learning rate `2e-5`, batch size
8, accumulation 1, weight decay `0.01`, linear warmup ratio `0.06`, patience
2 on validation macro-F1, and a three-epoch budget. The sequence-length and
objective arms change separate factors. The reproduction uses seven epochs
and permission to use annotated focus offsets for comparability only.
cuDNN benchmarking mirrors the original. Bitwise determinism is not assumed.

**VERIFIED:** the seven-epoch CUDA reproduction matched the original
validation macro-F1 trajectory at all seven epochs. Its own `best.pt` is
`46727e899bd76a60419373f39529dd8bf7cacfe3daf2e788591667e92f32ac3b`.
The original hash differs; the reproduction uses its own job metadata and
output path. This is metric reproducibility on the same fixtures, not a
test of generalization or proof that all weight tensors are identical.

Run `candidate` with `-MinRecall` and/or `-MinPrecision` only when operating
requirements have been defined. These options create separate threshold
revisions. `freeze` uses the full evidence and exact revision key; it does
not access test labels or approve a release.

**VERIFIED:** 56 isolated Linux tests passed across the research workflow,
device and epoch settings, checkpoint integrity, progress, threshold
logic, and confirmation fixtures. One live-artifact acceptance test was
run separately: it **FAILED** against the real workspace artifacts due
to checkpoint and config hash mismatches. Neither digest was changed.
An earlier 33-test run finished
with exit 0 on native Windows, but Windows emitted unsuppressed access
violation diagnostics in the PyTorch loss fixture. The raw local log is
`reports/codebert_v2/windows_native_focused_pytest.log` (SHA-256
`895df99a00419b714218cc29027f4cba786bda5872c25b190e45885100781726`).
That host remains unqualified for production model scoring.
