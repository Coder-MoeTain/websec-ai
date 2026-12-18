# Validation threshold calibration

Thresholds were selected using the validation split only. The test split was not used.

- Checkpoint: `models/finetuned/_retired_codebert_vuln/best.pt`
- SHA-256: `88be9ab1defade4c3e5261333a8dc807a8e061c0476c16e1936ababa3e380197`
- Validation samples: 443

## Selections

- **default_0_5**: threshold=0.5 precision=0.562874251497006 recall=0.8744186046511628 f1=0.6848816029143898 FNR=0.12558139534883722 FPR=0.6403508771929824
- **max_validation_f1**: threshold=0.45 precision=0.5637982195845698 recall=0.8837209302325582 f1=0.6884057971014492 FNR=0.11627906976744186 FPR=0.6447368421052632
- **recall_constrained**: threshold=0.45 precision=0.5637982195845698 recall=0.8837209302325582 f1=0.6884057971014492 FNR=0.11627906976744186 FPR=0.6447368421052632

## Caution

High recall alone is not good detection; inspect precision and FPR.
