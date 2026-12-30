# Evidence integrity incident

- Found: 2026-12-28
- Status: cause fixed; one result set is lost and needs an approved GPU re-run

## What happened

Several tests called report and review builders with writing enabled on the real data folders. Each full test run could therefore replace research evidence.

| Item | Effect |
|---|---|
| Phase 8.9E live FROZEN results, 29 cases | Replaced with blocked, empty rows. The last overwrite was 2026-12-22 14:14, during a full test run made by the AI assistant. Earlier overwrites cannot be ruled out. No other copy was found. |
| Phase 8.9D and 8.9H reviewer forms | Rewritten blank on each run. No human answers existed yet, so none were lost. |
| Phase 8.9H blinded cases | Six cases changed because commit `9b175f37` (2026-12-19) removed `gitleaks_scan` and `semgrep_scan` from the out-of-scope list. The committed package and the working copy now differ. |
| Phase 8.9C, 8.9F, 8.9G and 8.10 reports | Regenerated on 2026-12-22 from current code. |

The Phase 5, `capability_baseline_v1` and model-upgrade results behind claims A2–A6 are dated 2026-12-16 to 2026-12-20 and were not affected.

## What was fixed

- `research/evidence_write_guard.py` stops a builder from replacing human answers or stored model answers.
- `tests/conftest.py` sends test output to a temporary folder and fails the run if any existing evidence file changes.
- After the fix, all 1,180 tests were run. 565 evidence files were compared with the backup and none had changed.
- 28 of those tests fail. The suite had 29 failures before this work, and the 8.9C, 8.9F and 8.9G failures among them come from the scope change above.

## Still open

1. **Phase 8.9E re-run.** Do not cite 8.9E live results until this is done. It needs the author's approval, and the new run must be reported as a re-run.
2. **Phase 8.9H version.** Choose one package version and freeze it before any reviewer starts.
3. **Phase 8.9G regression.** Held-out out-of-scope rejection is now 0.333; the test expects 1.0. Decide whether the scope change was intended.
4. **Storage.** `datasets/reports/` is not in git. A backup is at `D:\CKKO\backups\WebSec-AI_evidence_20261228`, on the same machine. Keep a second copy elsewhere.

`EVIDENCE_MANIFEST_20261228.sha256` lists the hash of every evidence file, so later changes can be detected.
