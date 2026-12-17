# CodeBERT V2 error analysis

**VERIFIED, descriptive only.** At the December 11 epoch-7 source-head
operating point, the following errors were measured relative to recorded
validation labels, not independently confirmed findings:

- The model missed 139/180 positives among 374 truncated records, versus
  1/35 positives among 69 untruncated records. Over 512 tokens, it missed
  135/145 positives. This is an association; project, language, and suite
  composition also vary with record length.
- It missed 122/130 Java positives and 18/29 Python positives. It missed
  none of 49 PHP positives or 7 JavaScript positives. JavaScript has only
  14 records total. The PHP number does not demonstrate project transfer.
- The 11 false positives comprise 5 Java, 4 PHP, 1 Python and 1 JavaScript.
  Nine have nonsynthetic provenance; being nonsynthetic does not verify
  their label. There were 2 false positives and 1 false negative among
  52 synthetic records.
- Epoch-7 sliding mean recovered additional positives in aggregate, but
  added 42 false positives versus the single head. Maximum-score
  aggregation added 156 false positives. A record scored positive is an
  advisory classification, not a vulnerability location.

The pipeline records aggregate slices by dataset source, language, recorded
CWE, token bucket, truncation, window count, annotation position and
distance to the decision threshold. Most location annotations cover the
entire file; the start of such an annotation is not evidence that the defect
appears first. Recorded CWE is not a verified multiclass prediction.

**NOT IMPLEMENTED:** no blinded human review of individual errors.
Indirect data flow, misunderstood sanitizers, safe query patterns and
authorization context are follow-up hypotheses, not established causes.
Review matched secure/vulnerable examples with auditable provenance.
No labels were changed in response to model output.

[Archived epoch-7 slice counts](../../reports/codebert_v2/error_analysis/epoch7_source_only.json)

## V2 source-512 development calibration errors

The balanced threshold missed 12 of 41 recorded positives and flagged 12
of 56 recorded negatives. The context was a 512-token head, not sliding.
Seven misses and eight false positives occurred among 45 inputs over
512 tokens; the remaining five misses and four false positives occurred
among 52 shorter inputs. Truncation does not explain every miss.

| Language | Support | TN | FP | FN | TP |
|---|---:|---:|---:|---:|---:|
| Java | 12 | 3 | 6 | 0 | 3 |
| JavaScript | 10 | 3 | 2 | 0 | 5 |
| PHP | 22 | 5 | 2 | 0 | 15 |
| Python | 53 | 33 | 2 | 12 | 6 |

Java, JavaScript and PHP each have fewer than 10 records of at least one
class. The 12 Python misses are on this small, differently composed
development cohort and are not an independent estimate of language
performance. The 26 synthetic rows account for 1 miss and 4 false
positives; the 71 remaining rows account for 11 misses and 8 false
positives. Segment or CWE claims require independent label review.

[Candidate slices and grouped uncertainty](../../reports/codebert_v2/error_analysis/9ea59b52a48c3ab8-536a99827cf0.json)
