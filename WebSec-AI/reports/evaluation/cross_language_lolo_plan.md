# Leave-one-language-out plan

Existing cross_language/*.jsonl evaluations are language-slice scores of a model trained with all languages present. They are not leave-one-language-out results.

Auto-train: **False**

| held-out | status | train n | eval n | dataset manifest sha256 |
| --- | --- | --- | --- | --- |
| php | PLANNED | 1643 | 89 | `90b26788c4a95b42eb11742a7f12f741f500fdf53c546416073222088595752b` |
| python | PLANNED | 1651 | 77 | `46b33bc5f464ec2eba2c2777aac31de5747edbc4babedefdbdc1c0a3e2ce15f4` |
| javascript | INSUFFICIENT_DATA | 1926 | 14 | `ef3123aef36dbd73f54e1a34e1f1983ccb41e4415250704acf28acb683320da9` |
| java | PLANNED | 714 | 274 | `07d6748918bfad6c7c71fef94c2a4f2a2984b833e90cbfb2edbae0e54fd4b2dc` |

Historical prepared manifests are preserved under `reports/experiments/lolo`.
