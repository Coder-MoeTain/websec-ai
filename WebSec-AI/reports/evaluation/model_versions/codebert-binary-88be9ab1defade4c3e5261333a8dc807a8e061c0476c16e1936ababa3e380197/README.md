# Checkpoint package

Checkpoint weights are NOT included. Use --include-weights to export them explicitly.

- Checkpoint path: `models/finetuned/codebert-vuln/best.pt`
- Present on disk: `True`
- SHA-256: `88be9ab1defade4c3e5261333a8dc807a8e061c0476c16e1936ababa3e380197`
- Base model: `microsoft/codebert-base`
- Dataset manifest SHA-256: `a08f916c4c730b031afb12496d4654f0d72fddeb07a3e8c4cad79d1a1f2f5b0b`

Export command:

```
python -m src.packaging.checkpoint_export --include-weights
```

Without `--include-weights`, only provenance manifests are written.
