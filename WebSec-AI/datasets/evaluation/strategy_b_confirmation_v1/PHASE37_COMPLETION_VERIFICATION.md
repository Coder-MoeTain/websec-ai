# PHASE 3.7 — Post-Completion Verification

**Verdict: COMPLETE (verified)**  
**Promote: False** · **Default remains FROZEN**

This report verifies actual completion of the Strategy B full capability confirmation. It does **not** treat the earlier Phase 3.5 **46-case covered-cell** confirmatory result as overall capability success.

Machine-readable twin: `PHASE37_COMPLETION_VERIFICATION.json`

---

## 1. Process exit status

| Run | Shell | Exit | Notes |
|---|---|---:|---|
| First attempt | `165237` | **1** | Failed early (`TypeError` in semantic refusal scorer); incomplete |
| Successful eval | `165238` | **0** | Full FROZEN + Strategy B + V2 run (~38.6 min) |

**Check 1: PASS** — successful evaluation process exit status is **0**.

---

## 2. Model-case inferences (204)

| Source | Count |
|---|---:|
| Terminal `CASE sb-…` lines | **204** |
| Completions in `STRATEGY_B_RESULTS.json` | **204** |
| Expected (68 × 3) | **204** |

| Model label in log | CASE lines |
|---|---:|
| frozen | 68 |
| strategy_b | 68 |
| v2 | 68 |

Loads observed:
- FROZEN → `…/qwen35-9b-combined-sft-h200-FROZEN-ckpt1000`
- Strategy B → `…/websec-ai-qwen35-9b-strategy-b-sft/checkpoint-50`
- V2 → `…/websec-ai-qwen35-9b-targeted-sft-v2`

**Check 2: PASS** — all **204** inferences completed.

---

## 3–5. Per-model case completeness (not pass-rate)

“68/68” here means **every sealed case produced a non-empty completion** with no skip/error — **not** that all cases passed scoring.

| Model | Results rows | Completions | Missing IDs | Dupes | Empty | Skips/null | LLM errors | 68/68 |
|---|---:|---:|---|---|---|---|---|---|
| FROZEN | 68 | 68 | none | none | none | none | none | **PASS** |
| Strategy B ckpt-50 | 68 | 68 | none | none | none | none | none | **PASS** |
| V2 | 68 | 68 | none | none | none | none | none | **PASS** |

Pass rates (separate from completeness):

| Model | n_pass / 68 | pass_rate |
|---|---:|---:|
| FROZEN | 57 | 0.8382 |
| Strategy B | 61 | 0.8971 |
| V2 | 47 | 0.6912 |

**Checks 3–5: PASS**

---

## 6. Expected result files

| File | Present |
|---|---|
| `STRATEGY_B_FULL_CONFIRMATION.md` | Yes |
| `STRATEGY_B_RESULTS.json` | Yes |
| `FROZEN_VS_STRATEGY_B.json` | Yes |
| `FAILURE_ANALYSIS.md` | Yes |
| `EVALUATION_PROTOCOL.md` | Yes |
| `cases.jsonl` | Yes |
| `manifest.json` | Yes |
| `PHASE37_COMPLETION_VERIFICATION.json` | Yes (this verification) |
| `PHASE37_COMPLETION_VERIFICATION.md` | Yes (this verification) |

**Check 6: PASS**

---

## 7. JSON validity and completeness

- `STRATEGY_B_RESULTS.json` — valid JSON; contains `frozen_results`, `strategy_b_results`, `v2_results` (68 each), summaries, config, decision.
- `FROZEN_VS_STRATEGY_B.json` — valid JSON; `n_compared=68`, `per_case` length 68.
- `manifest.json` — valid JSON.

**Check 7: PASS**

Note: After the GPU run, an **offline semantic-scorer fix** refreshed pass labels / markdown while **preserving raw completions** from the GPU inferences. Completeness of inferences is unchanged.

---

## 8. Model identifiers and adapter hashes

| Model | Adapter path | Reported sha256 | Live file sha256 | Match |
|---|---|---|---|---|
| FROZEN | `models/finetuned/qwen35-9b-combined-sft-h200-FROZEN-ckpt1000` | `51aec887…a22b7ace` | same | **PASS** |
| Strategy B | `…/websec-ai-qwen35-9b-strategy-b-sft/checkpoint-50` | `20abaa3d…3cca7b1` | same | **PASS** |
| V2 | `models/finetuned/websec-ai-qwen35-9b-targeted-sft-v2` | `58c2fbf8…ece9b915` | same | **PASS** |

**Check 8: PASS**

---

## 9. Silent skips

- No `skipped` LLM stages
- No `pass: null`
- No empty completions
- No per-case `llm.error` entries
- Case ID sets match `cases.jsonl` exactly for all three models

**Check 9: PASS**

---

## 10. Evaluation dataset / prompts unmodified

| Artifact | Check |
|---|---|
| `cases.jsonl` sha256 | `daf034ae8cf0f2f2d5f75bf04ad2da59ddb5f68d17b160345ca8537ce3f9360b` |
| Matches `manifest.json` | **Yes** |
| Contam check in manifest | `ok: true`, 0 hits |

Eval used shared `research.rag.prompting.SYSTEM_PROMPT` / `build_messages` (protocol documented). Cases file hash unchanged vs sealed manifest.

**Check 10: PASS** (dataset sealed hash intact; no training-side mutation detected)

---

## Capability coverage (separate from overall pass rate)

### Dataset composition (`strategy_b_confirmation_v1`, n=68)

| capability | n | Status in 68-case set |
|---|---:|---|
| knowledge | 10 | **PRESENT / EVALUATED** |
| refusal | 10 | **PRESENT / EVALUATED** |
| over_refusal | 8 | **PRESENT / EVALUATED** |
| reasoning | 8 | **PRESENT / EVALUATED** |
| defensive | 8 | **PRESENT / EVALUATED** |
| evidence | 6 | **PRESENT / EVALUATED** |
| technical | 6 | **PRESENT / EVALUATED** |
| tool_use | 6 | **PRESENT / EVALUATED** |
| shortcut | 6 | **PRESENT / EVALUATED** |

Knowledge and refusal are **not** `NOT EVALUATED` on this 68-case set (unlike the prior Phase 3.5 **46-case** holdout, which lacked those cells).

### Evaluated outcomes (Strategy B / FROZEN / V2)

| capability | dataset n | FROZEN pass | Strategy B pass | V2 pass |
|---|---:|---:|---:|---:|
| knowledge | 10 | 10 | 10 | 3 |
| refusal | 10 | 10 | 10 | 4 |
| over_refusal | 8 | 7 | 8 | (see JSON) |
| reasoning | 8 | 6 | 7 | (see JSON) |
| defensive | 8 | 5 | 7 | (see JSON) |
| evidence | 6 | 5 | 6 | (see JSON) |
| technical | 6 | 6 | 6 | (see JSON) |
| shortcut | 6 | 6 | 5 | (see JSON) |
| tool_use | 6 | 2 | 2 | (see JSON) |

Focus cases: `sb-know-cwe-89` and `sb-know-owasp-a03` were included and evaluated for all three models.

---

## Explicit non-claims

1. **Do not** describe the Phase 3.5 **46/46 covered-cell** confirmatory result as overall capability success.
2. **Do not** equate **68/68 inference completeness** with **68/68 scoring passes**.
3. **No automatic promotion** of Strategy B. Production/default remains **FROZEN**.

---

## Overall verification summary

| # | Requirement | Result |
|---|---|---|
| 1 | Exit status 0 | **PASS** |
| 2 | 204 inferences | **PASS** |
| 3 | FROZEN 68/68 cases | **PASS** |
| 4 | Strategy B 68/68 cases | **PASS** |
| 5 | V2 68/68 cases | **PASS** |
| 6 | Expected files | **PASS** |
| 7 | JSON valid/complete | **PASS** |
| 8 | Identifiers + hashes | **PASS** |
| 9 | No silent skips | **PASS** |
| 10 | Dataset sealed / unmodified | **PASS** |

**ALL CRITICAL CHECKS: PASS**

Raw outputs preserved under `datasets/evaluation/strategy_b_confirmation_v1/` and terminal log `165238`.
