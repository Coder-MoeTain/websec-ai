# CodeBERT V2 inference compatibility

The research runner is a Linux Docker container with PyTorch
`2.7.1+cu128` and CUDA 12.8 on an NVIDIA GeForce RTX 5080. It is
separate from native Windows. The scoring check uses the same file
hashes, tokenizer, full sequence policy, probability conversion, and
decision threshold on CPU and CUDA. It includes the shortest and longest
calibration records, single-window batches, larger batches of windows
and repeated inference. The numerical criterion is a maximum absolute
probability change of `1e-4` and identical decisions on the fixtures.
This tests compatibility, not classification accuracy.

The loader rejects a missing or changed tokenizer/base configuration,
checkpoint hash mismatch, training job or split mismatch, and strict
architecture/state-dict mismatch. The candidate must use the tokenizer's
actual position limit or less. Releasing the model and emptying the
CUDA cache is checked inside the disposable process.

**VERIFIED in Linux Docker:** Python 3.11.13, Transformers 4.46.3 and
NVIDIA driver 610.88. The two inputs had 45 and 10,919 content tokens;
the registered head policy capped model input at
512. Batch sizes 1 and 2, including a repeated batch-2 inference, returned
the same predictions (both vulnerable). The maximum measured probability
delta was `1.1921e-7`, below `1e-4`. The container exited zero.
After releasing model weights and emptying the cache, `8,519,680` CUDA
bytes were still allocated within the process. This fixture does not
certify long-running memory behavior or near-threshold label stability.

[Checkpoint, tokenizer digests, environment and CPU/CUDA scores](../../reports/codebert_v2/evaluation/9ea59b52a48c3ab8-536a99827cf0_compatibility.json)

**FAILED — native Windows qualification:** the loss fixture run finished
with exit zero but emitted native PyTorch access-violation diagnostics.
Those messages are preserved in
`reports/codebert_v2/windows_native_focused_pytest.log`. Passing assertions
or Docker execution on a Windows host do not certify native Windows
production inference.
