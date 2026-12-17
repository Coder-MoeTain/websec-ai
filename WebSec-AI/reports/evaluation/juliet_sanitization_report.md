# Juliet sanitization report

Sanitized evaluation inputs remove benchmark labeling artifacts while preserving executable statements.
Original `external_juliet.jsonl` is left unchanged for reproducibility.

- Records: 259
- Sanitization failures (residual markers or dropped security ops): 0
- Destination: `E:/Projects/WebSec-AI/data/splits/external_juliet_sanitized.jsonl`
- Destination SHA-256: `5157add82568d960c6de75367d283531d8f00ae3406aa86150f454be171246a7`
- Source SHA-256: `93a3b885966b6bbca617818614d706929263399fe17b4075eb99c0bcb897d59f`

## Removed artifact classes

- TEMPLATE / Label Definition / Template File metadata comments
- POTENTIAL FLAW / FIX / INCIDENTAL label comments
- BadSource / GoodSource / BadSink / GoodSink documentation
- CWE identifiers in package and class names
- good*/bad* method and field name cues
- AbstractTestCase extends clause (removed; no undefined SupportBase stub)
- testcasesupport harness imports
- Missing closing braces from historical extract truncation (balanced only)

## Integrity policy

- Ground-truth labels remain on JSONL records, outside `source_code`
- Original and sanitized rows share stable `sample_id`
- Historical raw Juliet evaluation artifacts are not overwritten
