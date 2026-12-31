# Phase 16 baseline inventory

Recorded before Human Validation Center implementation.

## Git

- Toplevel: `D:\CKKO\WebSec-AI`
- Branch: `artex-integration-v1`
- HEAD: `efd5ab6dcfd0fd84c45d18c860a4ce690a088166`
- Uncommitted at start: `?? WebSec-AI/reports/phase15/`

## Phase 15 freeze

- `research_ready`: true
- `production_ready`: false
- `phase5_human_review_complete`: false
- `vulnshop_human_gt_complete`: false
- `independent_eval_reviewed_count`: 0
- `PHASE15_FINAL_STATUS.json` SHA-256: `3ab1d2d80db24e4de61dc51433a2b36e5fe17110d522f1aec8dcd0ff06358fea`

## Architecture observed

- FastAPI console: `src/web/app.py`, routers mounted from `src/web/api.py` under `/api`
- Auth: bearer/session roles `viewer < analyst < researcher < admin` in `src/web/auth.py`
- Persistence convention: SQLite with in-module migrations (`src/pilot/passive_jobs.py`); no Alembic tree
- Command Center: React SPA, view state in `CommandCenterContext`, nav in `AppSidebar`
- Rate limit and request IDs: `src/web/middleware.py`
- Logging: JSON logger `websec` without source dumps

## Review packages (read-only sources)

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
| Independent sealed gold (bytes only) | `0d0195433aa83eb98b02de462e145bb8ed6986b73e961bbeff094f3c77589965` |

Phase 5 blinded protocol uses 160 answer items covering 40 cases. VulnShop package has 20 blinded places. Independent evaluation has 56 draft cases and 0 human reviews.

## DEFAULT_ADAPTER

`models/finetuned/qwen35-9b-combined-sft-h200-FROZEN-ckpt1000`

`research/rag/inference.py` SHA-256: `eecc53cf0353f98480dca585e5083a6f5594c65316bed83a1ac0ad3bac998339`

## Implementation plan

1. Add SQLite Human Validation store under `datasets/human_validation_v1/` with the required entities.
2. Import Phase 5, VulnShop, and independent-eval packages read-only after hash checks. Never open sealed gold contents.
3. Mount `/api/human-validation/*` on the existing FastAPI app using existing auth.
4. Add Command Center view `Human Validation` with dashboard, project, reviewer, assignment, disagreement, and adjudication workflows.
5. Add backend and frontend tests, then write Phase 16 reports from actual results.
