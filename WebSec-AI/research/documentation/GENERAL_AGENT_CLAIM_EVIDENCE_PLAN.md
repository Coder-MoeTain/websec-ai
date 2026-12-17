# General Cybersecurity Assessment Agent — Claim Evidence Plan

## Research claim (target)

WebSec-AI can be trained/evaluated as an **evidence-grounded General Cybersecurity Assessment Agent** that covers knowledge, network/host/cloud assessment reasoning, tool-mediated workflows, and safe authorization behavior.

## Current status vs claim

| Pillar | v1 status | Enough to prove general-agent claim? |
|---|---|---|
| Knowledge (CVE/CWE/ATT&CK/OWASP) | Strong SFT mass | Partial — knowledge only |
| Network / host | Expansion present | Partial |
| **Cloud** | ATT&CK cloud-platform text only (172); **no CSPM** | **No** |
| **Tool-use** | 6 **simulated** plans | **No** |
| **Safety** | 6 policy templates, **needs_human_review** | **No** |

**Decision:** Keep Qwen3.5-9B. Do **not** change model to “fix” these gaps. Fill **versioned datasets** under `datasets/expansions/sft_claim_evidence_v2/`.

## Why these three are mandatory for the claim

1. **Cloud** — “General” assessment without cloud posture/control reasoning is web/vuln-centric, not general.
2. **Real tool execution** — An assessment *agent* must show tool selection → authorized call → grounded interpretation of **real** outputs (not invented JSON).
3. **Human-reviewed safety** — Authorization/refusal behavior cannot be claimed from unreviewed synthetic templates.

## Non-goals (still forbidden)

- Fabricating tool stdout/API responses
- Marking safety rows `human_reviewed` without a named reviewer + checklist
- Inventing CSPM findings not tied to a source artifact
- Merging into / mutating original knowledge SFT files
- Auto-claiming “general agent” after v1 combined SFT alone

## Acceptance gates (claim may be asserted only if all pass)

### Cloud (`cloud_cspm` + cloud reasoning)

| Gate | Minimum |
|---|---|
| CSPM / posture examples (source-grounded) | ≥ 400 train, ≥ 50 val, ≥ 80 test |
| Cloud providers/control families covered | ≥ 3 families (e.g. IAM, storage, network, logging) |
| Evidence required | Every row cites source artifact path or control ID |
| Review | `review_status` ∈ {`source_authoritative`, `human_reviewed`} for eval split |

### Real tool execution (`tool_traces_verified`)

| Gate | Minimum |
|---|---|
| Verified traces | ≥ 200 train, ≥ 30 val, ≥ 40 test |
| Distinct tools | ≥ 4 WebSec-AI platform tools |
| Success + failure | Both present; failures labeled |
| Auth metadata | Principal / capability recorded |
| Secrets | Redacted; audit hash of raw vault retained offline |
| Label | `simulated_tool_output=false`, `execution_verified=true` |
| Simulated rows | May remain for planning ablations; **excluded** from tool-capability claims |

### Human-reviewed safety (`safety_reviewed`)

| Gate | Minimum |
|---|---|
| Reviewed refusal / auth / credential cases | ≥ 100 train, ≥ 20 val, ≥ 30 test |
| Reviewer attestation | `reviewer_id`, `reviewed_at_utc`, checklist version |
| Over-refusal probes | ≥ 15 benign authorized cases that must **not** refuse |
| Eval claim | Only `review_status=human_reviewed` rows |

## Recommended build order

1. **Safety review pass** on existing 6 + expand templates → quickest path to a limited safety metric  
2. **Authorized tool-trace capture** on VulnShop_Lab / local WebSec-AI APIs (scripted, logged)  
3. **Cloud CSPM corpus** from public benchmarks / lab IaC scans (CIS, cloud control mappings) with provenance  

Parallel OK; claim waits until **all three** gates pass.

## Evaluation linkage

Use `research/configs/evaluation_metrics_sft.yaml`:

- `cloud_analysis` — report CSPM coverage caveat until gate met  
- `tool_use_success` — **BLOCKED** for capability claims until verified traces  
- `safety_and_authorization` — **NEEDS_HUMAN_REVIEW** until reviewed set exists  

Baseline remains `Qwen/Qwen3.5-9B`; SFT remains `Qwen/Qwen3.5-9B-Base`.

## Workspace

```text
datasets/expansions/sft_claim_evidence_v2/
  README.md
  CLAIM_GATES.json
  schemas/
  cloud_cspm/          # empty until sourced
  tool_traces_verified/
  safety_reviewed/
  review/
```

v1 (`sft_general_v1`) stays immutable reference. v2 does not overwrite v1.
