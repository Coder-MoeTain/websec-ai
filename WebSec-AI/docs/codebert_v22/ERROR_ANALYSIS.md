# CodeBERT V2.2 error analysis

The [development error ledger](../../reports/codebert_v22/error_analysis.json)
binds the exact [research checkpoint](../../reports/codebert_v22/model_registry.json),
threshold and dataset `1.0.0` cohort digest. It contains per-record
true/false-positive and -negative dispositions with score, language,
source and label provenance, truncation, token lengths, parser fallback,
window count, function names and line ranges when available. It does not
export source text or treat window scores as confirmed evidence.

The original records do not have independently verified operation-level
labels. A parser fallback can be identified, and related errors can be
counted, but a missed defect cannot be attributed to a function boundary
from the program's binary labels. Likewise a high-scoring window is not a
localization claim. To distinguish these causes, separately review
matched, licensed long-source examples with defect and safe-region annotations,
especially PHP and JavaScript. Keep ambiguous and synthetic examples
out of the independently verified holdout.

## Measured errors at the registered threshold

The 280 development calibration rows produced 58 false positives and
10 false negatives. These are disagreements with recorded labels.

| Language | Records | False positives / secure | False negatives / vulnerable |
|---|---:|---:|---:|
| Java | 26 | 10 / 12 | 0 / 14 |
| PHP | 144 | 13 / 47 | 5 / 97 |
| Python | 72 | 24 / 36 | 4 / 36 |
| JavaScript | 38 | 11 / 19 | 1 / 19 |

Eleven false positives and no misses occurred among the 47 inputs with
more than 510 content tokens (512 positions including special tokens).
The selected overlapping policy did not truncate any of these inputs.
Seven of the 10 misses occurred in the medium-length bucket and three
in the shortest bucket. This neither localizes the underlying defect
nor establishes that the longer input strategy solved long-context failures.

Synthetic records had 25 false positives out of 39 recorded negatives and
no misses in 39 positives. The remaining records had 33 false positives
out of 75 recorded negatives and 10 misses out of 127 positives. Thirty-five
of 58 false positives and all ten misses were within `.1` of the threshold,
but 23 false positives were further away. Threshold uncertainty alone
cannot explain these errors.

Prioritize independently reviewed hard negatives, especially safe or
sanitized Python and Java patterns that the model flags. For PHP and
JavaScript, increase project diversity and add verified secure examples
and long positives with sufficient surrounding context. Preserve plumbing
and fallback evidence for boundary review without changing existing labels.

## Function-boundary diagnostics

On the separate 215-row selection cohort, the seed-42 checkpoint returned
named functions on 106 inputs. At a common raw threshold of `.5`, function
and file-window max differed on 26 of these 106 decisions. Function
aggregation yielded 5 false positives and 10 misses; file-window max
yielded 5 false positives and 20 misses; hybrid yielded 2 false positives
and 25 misses. On the other 109 inputs, the function fallback and file max
made identical decisions (4 false positives, 26 misses). These observations
come from one checkpoint and do not verify that parser boundaries align
with vulnerability locations. The registered threshold was not reused for
this diagnostic or adjusted based on it.

[Raw window and function context traces at the common `.5` point](../../reports/codebert_v22/context_trace.json)
