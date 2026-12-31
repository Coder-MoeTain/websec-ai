# Phase 16 research integrity report

## Checks

| Check | Result |
| --- | --- |
| Model training | Did not occur |
| GPU model weights loaded | Did not occur |
| Checkpoint files changed | No checkpoint writes in this phase |
| DEFAULT_ADAPTER | Unchanged: `models/finetuned/qwen35-9b-combined-sft-h200-FROZEN-ckpt1000` |
| `research/rag/inference.py` SHA-256 | `eecc53cf0353f98480dca585e5083a6f5594c65316bed83a1ac0ad3bac998339` before and after |
| Sealed gold opened | No. Bytes hash only: `0d0195433aa83eb98b02de462e145bb8ed6986b73e961bbeff094f3c77589965` |
| Human labels fabricated | No. Live completed reviews remain 0 |
| Historical evaluation results modified | Phase 5 HTML/ARM_KEY hashes unchanged |
| Phase 15 baseline | `PHASE15_FINAL_STATUS.json` SHA-256 `3ab1d2d80db24e4de61dc51433a2b36e5fe17110d522f1aec8dcd0ff06358fea` unchanged |
| Branch / HEAD | `artex-integration-v1` / `efd5ab6dcfd0fd84c45d18c860a4ce690a088166` |

## Source hashes after implementation

| Artifact | SHA-256 |
| --- | --- |
| Phase 5 reviewer_A.html | `51b84e1e0dbf5104167698a9a4294446af7a87408b7c51e9d63f10a086f64460` |
| Phase 5 reviewer_B.html | `72e9d1f128c55a7838237f8fa02f4b50af9c85c3cacee3216bcfd9fe0967d48a` |
| Phase 5 ARM_KEY.json | `a0caee058cae6f4325945d541ee9ce8e4ad95863272272236609d65307e2d21c` |
| Phase 5 cases.jsonl | `05a50c22a3e69d2a9c1b523b3a0bd72fcce0d2ccfe9daabcfc2c1a80781b5f5d` |
| VulnShop reviewer_A.html | `7d5c8d15f1c4e6225dbd95c67bc80ac2e63438a693e55ea5431f475da49dfa35` |
| VulnShop PLACE_KEY.json | `48830cd2faebee3cf47d9583c8b4d8fffa1ffae4debb353f44389b04d34c5850` |
| Independent development cases | `c76c7dc2c761e944d848b5f7b60a153a672e813c328f9359bf5e79937e7ba57a` |
| Independent sealed cases | `addf0277ff5eec183640303eb45ed767baad6edd89231e35e5b56441b49ee52f` |
| Independent sealed gold | `0d0195433aa83eb98b02de462e145bb8ed6986b73e961bbeff094f3c77589965` |

## Git

Start status: `?? WebSec-AI/reports/phase15/`

The regression suite dirtied unrelated report files. Those files were restored. Remaining changes are Phase 16 implementation files plus the pre-existing untracked Phase 15 reports.

No commit was created.

## HOLD decision

Integrity hashes for Phase 15, review packages, gold bytes, and DEFAULT_ADAPTER passed. Phase 16 is not marked HOLD for integrity. Full regression failure is recorded separately and keeps production readiness false.
