# CodeBERT V2 research lineage

- **BLOCKED — December 10 production rollback.** The expected SHA-256 is
  `88be9ab1defade4c3e5261333a8dc807a8e061c0476c16e1936ababa3e380197`.
  The original `best.pt` was epoch 2. Its legacy metadata corroborates but
  does not embed job `train-20261210T030349Z-15bd682c`. The historical
  `0.45` calibration and evaluation remain available; the weights were not
  found in the repository's model directories, checkpoint exports, or
  project ZIPs. The historical manifest does not contain the weight bytes.
- **VERIFIED — December 11 epoch-3 research weights.** `best.pt` SHA-256
  `4c46df6fac8bb8e91d7175b73cf398066292befb774af5f00fd214df590f3b4d`
  was recovered from the previously verified project ZIP. Training job ID
  was not attested in the legacy metadata. No verified matching threshold.
- **VERIFIED — December 11 epoch-7 research weights.** `best.pt` SHA-256
  `73fd67056994bd7979513e45fb33c73c8b0432ab2428bcac007d81ad821a4b0a`;
  `last.pt` SHA-256
  `c472e8d348a3bdd02449c613d0d97157642cced73a53266af90364b4ecff69ce`.
  The trusted checkpoint loader matched `best.pt` to embedded job
  `train-20261211T085026Z-bd793ec0`, epoch 7 and the frozen split manifest.
  The live `0.45` threshold is not accepted for either December 11 checkpoint.

The original binary architecture is Microsoft CodeBERT/RoBERTa, hidden
size 768, two logits, `pooler_output`, full fine-tuning, 256-token input.
The local tokenizer has 50,265 vocabulary entries; its declared limit is 512.
The 514 position embeddings leave 512 usable positions after padding-index
accounting. The tokenizer and base configuration file SHA-256 values are in
the preserved December 11 reproducibility record.

The local inventory is `models/codebert_v2_vault/inventory.json`. Available
checkpoints, including legacy auxiliary files, were copied with exclusive
creation, hash verification and a read-only attribute. This protects
against accidental overwrites; it is not write-once storage. No live
checkpoint, inference configuration or threshold was overwritten. The
missing December 10 bytes cannot be reconstructed or replaced by another
checkpoint. Restore only from a separately trusted copy matching the digest.

The existing live checkpoint path already points to the December 11 epoch-7
hash. `reports/selected_threshold.json` still binds `0.45` to the December
10 hash; its own SHA-256 is
`e83b3fd963f4f1c3e6f3b3e2003c2141a2d92f6283ca4fe3507390970aecf73b`.
This is a pre-existing incompatibility, not a promotion or repair. The
Detect endpoint verifies the checkpoint and rejects a mismatched threshold
with HTTP 409. The threshold resolver was run against the actual artifacts
and returned `accepted: false` with `checkpoint_hash_mismatch` and
`config_hash_mismatch`. The endpoint does not consult the V2 research registry.

The new source-512 epoch-3 checkpoint is
`reports/codebert_v2/experiments/codebert-v2-20261211-source-512/checkpoints/best.pt`,
SHA-256 `9ea59b52a48c3ab8e7521b9b2333eb6e218254b493b07b2ab5c03bd905bd86eb`.
Its job ID is `codebert-v2-20261211-source-512` (December 11, 2026).
It uses the same CodeBERT tokenizer and full fine-tuned `pooler_output`
architecture with a 512-token head. Calibration revision `536a99827cf0`
binds its own threshold to its exact digest. It is an offline research
candidate pending independent evaluation.
