# Leave-one-language-out plan

Existing cross_language/*.jsonl evaluations are language-slice scores of a model trained with all languages present. They are not leave-one-language-out results.

Auto-train: **False**

| held-out | status | train n | eval n | dataset manifest sha256 |
| --- | --- | --- | --- | --- |
| php | PLANNED | 1643 | 89 | `58a3473f13a9287f84f6f0a1546865c346adca6cd5f56bda697426c0ee9ee0c8` |
| python | PLANNED | 1651 | 77 | `fd9ee2569a48da4a07486a1661f911e023e5b6bd6abb130a516a322f511ff050` |
| javascript | INSUFFICIENT_DATA | 1926 | 14 | `6ed4c4667169378be4d2cffaba83b5b3bd3aa1a97f9df4324483b8caf26755f7` |
| java | PLANNED | 714 | 274 | `6bc886dde087f66ad724dbf03f7bae9e6238645c145ebd935aa1cefa7301b833` |

Historical prepared manifests are preserved under `reports/experiments/lolo`.
