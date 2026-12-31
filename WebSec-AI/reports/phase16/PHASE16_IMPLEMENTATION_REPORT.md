# Phase 16 implementation report

## Mission

Human Validation Center for blinded, auditable review of:

1. Phase 5 human review (40 source cases, 160 blinded answer items).
2. VulnShop ground truth (20 blinded places).
3. Independent evaluation draft (56 cases).

This phase did not train models, load GPU weights, or collect fabricated human labels.

## Implemented features

- SQLite store with the required Human Validation entities and automatic schema migration.
- Read-only import of existing Phase 5, VulnShop, and independent-eval packages after hash checks.
- FastAPI routes under `/api/human-validation/*` using existing bearer/session auth and roles.
- Reviewer isolation, immutable locked reviews, disagreement metrics, adjudication stored separately.
- CSV/JSON exports that separate raw decisions, agreed/adjudicated labels, unreviewed cases, and undetermined cases.
- Command Center navigation item **Human Validation** with dashboard, project detail, reviewer workspace, assignment, disagreement, and adjudication views.

## Import results

Live dashboard after first API start:

- Projects: 3
- Cases: 236 (160 + 20 + 56)
- Completed reviews: 0
- Independent evaluation status remains `draft_incomplete`

No human decisions were written during implementation.

## Database

Path: `datasets/human_validation_v1/human_validation.sqlite3`

Override with `WEBSEC_HV_DB`. Exports go to `datasets/human_validation_v1/exports/` or `WEBSEC_HV_EXPORT_DIR`.

Migration runs automatically on first store access. There is no separate Alembic tree in this repository.

## How to run

```powershell
cd D:\CKKO\WebSec-AI\WebSec-AI
$env:PYTHONPATH = "D:\CKKO\WebSec-AI\WebSec-AI;D:\CKKO\WebSec-AI\WebSec-AI\.venv\Lib\site-packages"
& "C:\Program Files\Python312\python.exe" -m src.web --host 127.0.0.1 --port 8765
```

Open `http://127.0.0.1:8765/command-center/human-validation/`.

Dual review requires distinct tokens, for example:

```powershell
$env:WEBSEC_REQUIRE_AUTH = "1"
$env:WEBSEC_OPEN_ACCESS = "0"
$env:WEBSEC_API_TOKENS = '{"reviewer-a-token":"analyst","reviewer-b-token":"analyst","researcher-token":"researcher","admin-token":"admin"}'
```

Assign Reviewer A/B using each token fingerprint from `GET /api/human-validation/me`.

## Known limitations

- Existing console auth identifies users by token fingerprint, not named accounts.
- Open-access local mode can manage projects as `open`, but review submission is blocked until a distinct reviewer token is used.
- Phase 5 original HTML forms remain the historical protocol; the center uses the Phase 16 labels SUPPORTED / NOT_SUPPORTED / UNDETERMINED with Phase 5-specific instructions.
- Independent evaluation cases stay `author_draft`; review does not promote them to human-reviewed gold.
- Full repository regression was not clean on this host; see the test report.
