# Dataset release report

Created: `2026-12-10T10:08:18.749684+00:00`  
Gate OK: **True**

## Splits

| split | records | sha256 |
| --- | ---: | --- |
| train | 1978 | `07a6230cb48fc65fd8fb695a691bae476b675ff4e9d748a2ef35c28be364e242` |
| validation | 443 | `d001041cf3e02894be208b04b93d51ce46973f36c6cce76edbb6d21e840be2aa` |
| test | 454 | `e5ce5be37cfff6e87f2e423e4e83b6f698f41a53ce5a791737872565b2c31c0f` |
| external_juliet | 259 | `93a3b885966b6bbca617818614d706929263399fe17b4075eb99c0bcb897d59f` |
| external_juliet_sanitized | 259 | `5157add82568d960c6de75367d283531d8f00ae3406aa86150f454be171246a7` |
| cross_project_test | 98 | `f40a65289dd81943d096ea980e4d11c0125c82ef8d49ebe6a0ecff57713cebff` |

## Leakage

Cross-project holdout remains a **subset of in-domain test** (n=98).  
This is disclosed and must not be marketed as an independent external dataset.

Original split files were not rewritten by this gate.
