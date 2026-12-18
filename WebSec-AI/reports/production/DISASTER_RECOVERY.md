# Disaster recovery

## Backups

Dated backup created at audit start:

`E:\Projects\WebSec-AI-backups\20261130T1547Z`

Contains `reports/`, `data/splits/`, `config/`, `configs/`.

## Restore checklist

1. Stop the console / training jobs.
2. Restore `data/splits/` and `reports/` from backup.
3. Verify checkpoint: `python -c "from src.training.checkpoint_verify import verify_checkpoint; print(verify_checkpoint()['ok'])"`
4. Confirm `WEBSEC_API_TOKEN(S)` still configured.
5. Restart `python -m src.web`.
6. Re-run dataset gate: `python -m src.production.dataset_release_gate`

## Checkpoint rollback

Keep previous `best.pt` copies under `models/finetuned/_retired_codebert_vuln/history/` when rotating. Prefer safetensors export for distribution.
