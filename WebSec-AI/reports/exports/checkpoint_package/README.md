# Checkpoint package

Checkpoint weights are NOT included. Use --include-weights to export them explicitly.

- Checkpoint path: `models/finetuned/_retired_codebert_vuln/best.pt`
- Present on disk: `True`
- SHA-256: `dbdb28ee31e2c2619ca74f4c72b65cfc5d8a774690aad1e5d58d365e6aa19481`
- Base model: `RETIRED_CODEBERT_BASE`
- Dataset manifest SHA-256: `a08f916c4c730b031afb12496d4654f0d72fddeb07a3e8c4cad79d1a1f2f5b0b`

Export command:

```
python -m src.packaging.checkpoint_export --include-weights
```

Without `--include-weights`, only provenance manifests are written.
