# Synthetic RAG fixture index

Small deterministic corpus for unit/integration tests.

**Labels here are synthetic** and may intentionally differ from production NVD/OWASP/ATT&CK/UNSW records. Production evaluation must use `datasets/retrieval/cyber_kb_v1` and must not treat fixture labels as ground truth.

Rebuild:

```powershell
python tests/fixtures/rag_cyber_kb_v1/build_fixture.py
```
