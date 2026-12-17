# CodeBERT V2.2 model integrity

The study targets dataset version `1.0.0` and the candidate identified by
the [V2.2 registry](../../reports/codebert_v22/model_registry.json).
No V2.2 action overwrites an earlier checkpoint or threshold.

The active December 11 job `train-20261211T094341Z-cfb181de` was backed up
before implementation. Original `best.pt` (epoch 6) SHA-256:
`b56e7d1ff5ae16aceb803fdbfafa7ac2319ff8ba5bc15394e67df3d6b2cabe68`.
Original `last.pt` (epoch 9) SHA-256:
`0b4bccd8d0521a8b42731affe39c58c78d23af7b5510e071cd94b9026f8b8ab0`.
Both bytes and the training/threshold records were verified in
`models/codebert_v22_vault/active/`. The
[vault inventory](../../models/codebert_v22_vault/inventory.json) contains
38 local weight-file hashes, including prior verified copies. The vault is
locally read-only, not immutable storage.

The December 10 production-approved checkpoint is still unavailable.
Its expected SHA-256 is
`88be9ab1defade4c3e5261333a8dc807a8e061c0476c16e1936ababa3e380197`.
The historical `0.45` threshold is bound to that digest, not epoch 6, epoch 9,
or V2.2. The existing Detect endpoint keeps rejecting the mismatch. No V2.2
change rebinds production calibration or claims rollback availability.

The V2.2 loader verifies the exact checkpoint bytes before weights-only
loading, rejects alternate/sibling weights, then checks embedded job, epoch,
label order, pooling, configuration, training-split digest and model shape.
Tokenizer and base architecture files hash against training provenance.
The research registry binds the threshold to the exact calibration report
and preprocessing/inference versions. A missing or mismatched package fails
closed.

[Linux CPU/CUDA compatibility](../../reports/codebert_v22/compatibility.json)
and the [authenticated route smoke tests](../../reports/codebert_v22/interface_smoke.json)
used this exact binding. On four fixtures, including one with 19,819
content tokens, single and repeated batched scoring agreed on classes and
the maximum CPU/CUDA probability delta was `8.94e-8` (`1e-4` tolerance).
The environment was Python 3.11.13, Torch 2.7.1+cu128, Transformers
4.46.3, CUDA 12.8 and NVIDIA driver 610.88. These are compatibility
checks; native Windows and model accuracy are outside their scope.

[All new checkpoint and evidence SHA-256 values](../../reports/codebert_v22/reproducibility_manifest.json)
