# Juliet external evaluation diagnostics

Integrity investigation only. Labels were not remapped. Threshold was not tuned on Juliet.

## Findings

- Juliet labels are NOT reversed relative to POTENTIAL FLAW / FIX conventions.
- Mean p_vulnerable is higher for secure records than vulnerable records — ranking is inverted relative to labels (explains ROC-AUC < 0.5). This is treated as distribution-shift failure, not a label remap.
- Independent ROC-AUC=0.2797 is below 0.5. Diagnostic inverted-probability AUC=0.7203379953379954 (shown only for diagnosis; labels were not flipped).
- True negatives are zero at threshold=0.35: all secure samples were predicted vulnerable.
- Threshold was selected on validation (in-domain), not tuned on Juliet. No external-set threshold selection was performed.
- Tokenizer/preprocessing for evaluation uses the same CodeTokenizer + max_sequence_length and softmax[:,1] as training/inference.

## Label and prediction distributions

- Label distribution: `{'secure_0': 39, 'vulnerable_1': 220, 'raw': {1: 220, 0: 39}}`
- Predicted distribution: `{'secure_0': 18, 'vulnerable_1': 241, 'raw': {1: 241, 0: 18}}`
- Label convention: Labels match Juliet POTENTIAL FLAW / FIX conventions.

## Probability by true class

- Secure (y=0): `{'n': 39, 'mean': 0.7994184310619648, 'stdev': 0.08051394276189457, 'min': 0.565374493598938, 'p25': 0.7551885843276978, 'p50': 0.8115715384483337, 'p75': 0.8602823317050934, 'max': 0.9193922877311707}`
- Vulnerable (y=1): `{'n': 220, 'mean': 0.6804473118348555, 'stdev': 0.17636181491799552, 'min': 0.16778884828090668, 'p25': 0.5898749828338623, 'p50': 0.7361736595630646, 'p75': 0.8107125759124756, 'max': 0.9074235558509827}`
- Ranking inverted means: `True`

## Confusion (applied threshold=0.35)

- TN/FP/FN/TP: `{'true_negative': 0, 'false_positive': 39, 'false_negative': 18, 'true_positive': 202}`
- Operating metrics: `{'accuracy': 0.7799227799227799, 'precision': 0.8381742738589212, 'vulnerable_recall': 0.9181818181818182, 'secure_recall': 0.0, 'macro_f1': 0.43817787418655096, 'false_positive_rate': 1.0, 'false_negative_rate': 0.08181818181818182}`

## Independent ROC / PR

- Reported ROC-AUC: `0.27966200466200464`
- Independent sklearn ROC-AUC: `0.27966200466200464`
- Mann-Whitney AUC: `0.27966200466200464`
- PR-AUC: `0.7636209113548091`
- Diagnostic inverted-probability ROC-AUC: `0.7203379953379954` (not official)
- Abs delta reported vs independent: `0.0`

## Threshold comparison (diagnostic only; selection remains validation-only)

| threshold | applied | macro_f1 | vuln_recall | secure_recall | FP | FN |
| --- | --- | --- | --- | --- | --- | --- |
| 0.3 |  | 0.44420600858369097 | 0.9409090909090909 | 0.0 | 39 | 13 |
| 0.35 | yes | 0.43817787418655096 | 0.9181818181818182 | 0.0 | 39 | 18 |
| 0.4 |  | 0.4357298474945534 | 0.9090909090909091 | 0.0 | 39 | 20 |
| 0.5 |  | 0.42058165548098436 | 0.8545454545454545 | 0.0 | 39 | 32 |
| 0.6 |  | 0.4068368650707553 | 0.7363636363636363 | 0.05128205128205128 | 37 | 58 |
| 0.7 |  | 0.35951483749411206 | 0.5909090909090909 | 0.07692307692307693 | 36 | 90 |

## Example errors

False positives:
- `WSA-000700` p=0.8115715384483337
- `WSA-000701` p=0.8115715384483337
- `WSA-000703` p=0.7661085724830627
- `WSA-000704` p=0.7661085724830627
- `WSA-000706` p=0.7288345098495483
- `WSA-000708` p=0.7545823454856873
- `WSA-000709` p=0.7557948231697083
- `WSA-000710` p=0.7283651828765869
- `WSA-000711` p=0.7928318381309509
- `WSA-000712` p=0.8802446126937866

False negatives:
- `WSA-000841` p=0.27896034717559814
- `WSA-000842` p=0.20180143415927887
- `WSA-000843` p=0.16778884828090668
- `WSA-000844` p=0.2700349986553192
- `WSA-000845` p=0.18506671488285065
- `WSA-000846` p=0.18572066724300385
- `WSA-000847` p=0.24009969830513
- `WSA-000848` p=0.20838160812854767
- `WSA-000849` p=0.2423170953989029
- `WSA-000850` p=0.24015268683433533

## Alignment

`{
  "split_records": 259,
  "array_length": 259,
  "lengths_match": true,
  "sample_ids_present": false,
  "aligned_by": "split_order",
  "split_vs_array_label_mismatches": 0,
  "split_vs_array_label_examples": []
}`
