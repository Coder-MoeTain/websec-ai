# CodeBERT V2 context experiments

**VERIFIED on reused validation data, not independent evidence.** The original
epoch-7 checkpoint was fixed across input strategies below. The tokenizer
and encoder support 512 positions. The original trainer used two logits,
unweighted `argmax` for the decision (ties go to class 0), and positive class
index 1. Its per-epoch metrics were not calibrated to `0.45`. For non-ties,
`argmax` corresponds to `p(vulnerable) > 0.5`; an explicit probability
threshold uses `>=`. Training loss used inverse-frequency weights.

The original 2,119 overlength inputs and 2,116 oversize focused spans are
counts across train and validation. The dataset labels the entire file in
1,828/1,978 train and 391/443 validation records. Those are not precise
vulnerable-operation annotations. The archive's oracle-assisted crop is
reported separately and produced the same validation confusion matrix as
the 256-token source head. That observation does not validate oracle
locations at deployment time.

| Input / aggregation | Macro-F1 | Precision | Recall | False positives | AP |
|---|---:|---:|---:|---:|---:|
| 256 head | .620 | .872 | .349 | 11 | .720 |
| 512 head | .619 | .901 | .340 | 8 | .775 |
| 256 sliding / maximum | .557 | .553 | .963 | 167 | .714 |
| 256 sliding / mean | .705 | .723 | .642 | 53 | .802 |
| 256 sliding / top 3 | .624 | .587 | .847 | 128 | .763 |
| 256 overlap 64 / mean | .704 | .774 | .572 | 36 | .799 |
| 512 overlap 128 / mean | .645 | .930 | .372 | 6 | .794 |
| 256 function / mean | .566 | .555 | .921 | 159 | .779 |

These are fixed `0.5` operating points on the same 443 validation rows.
Increasing head size reduced truncation from 374 to 313 records but did
not improve macro-F1 or recall. The nonoverlapping 256-token sweep covered
all input tokens in 2,213 windows (~9.1 s versus 2.0 s for a single
256 head, both CUDA); the 512 overlap used 1,432 windows (~14.1 s).
The function parser fell back to sliding windows on 58 of 443 records.
Functions, file-level gaps and unrecognized long lines remain represented.
Class declarations and surrounding text remain in file-level chunks;
the prototype does not reattach an entire enclosing class to each method.

Windows use CodeBERT's tokenizer and special-token budget. File-local
character offsets and one-based line spans are carried per window. Scores
are aggregated once per source record; windows do not become findings.
Function parsing is label-blind; the coarse file-level labels cannot
establish that a particular function or line is vulnerable.

Peak CUDA tensor allocations were 552.9 MiB for the 256-token
measurements and 624.9 MiB for the 512-token measurements. They are
process metrics, not total system GPU usage. The tokenizer emitted an
overlength warning during the uncapped length measurement; every
encoder batch used bounded inputs, and all arms completed.

[Full metrics, GPU memory, window counts and times](../../reports/codebert_v2/evaluation/context_validation.json)
