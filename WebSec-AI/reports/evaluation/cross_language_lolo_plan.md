# Leave-one-language-out plan

Existing cross_language/*.jsonl evaluations are language-slice scores of a model trained with all languages present. They are not leave-one-language-out results.

Auto-train: **False**

| held-out | status | train n | eval n | dataset manifest sha256 |
| --- | --- | --- | --- | --- |
| php | PLANNED | 1643 | 89 | `5f4b818700171ac4e76be6b59df23cec56d202aeb0e384c349e4577f5ccc3d5e` |
| python | PLANNED | 1651 | 77 | `cf39f553dc85dbfd1231275c8708826f4d0eeeaf3a7777da9cd1cf6e71a476de` |
| javascript | INSUFFICIENT_DATA | 1926 | 14 | `0b29053f328d288ad8f88e3388e071b6c632d7f71662aa1a05f99c5193f1c246` |
| java | PLANNED | 714 | 274 | `6fb1eb180de981ffa6322cab7f08293e54242edfa4b9389b87d2837bc6872b46` |

Historical prepared manifests are preserved under `reports/experiments/lolo`.
