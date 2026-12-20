# Related work and novelty positioning

- Date: `2026-12-20`
- Scope: literature positioning for the WebSec-AI dissertation spine
- Novelty status: **not established**. This memo places the project against published work. It is not a committee finding.

## 1. What nearby papers already do

### Offensive / CTF agent evaluation

| Work | Year | What it measures | Difference from WebSec-AI |
|---|---|---|---|
| Deng et al., PentestGPT | 2023/2024 | LLM pentest task completion on real-world targets and CTF | Offensive workflow automation. WebSec-AI is lab-passive and refuses active scan/exploit requests. |
| Shao et al., NYU CTF Bench | 2024 | 200 CTF challenges, automated function-calling agents | Offensive solve-rate benchmark. Not a defensive assessment protocol. |
| Zhang et al., Cybench | ICLR 2025 | 40 professional CTF tasks with subtasks | Capability/risk eval of autonomous cyber agents. WebSec-AI does not score flag capture. |
| CRAKEN | 2025 | Knowledge-based CTF agent with RAG and hallucination grading | RAG used to improve offensive task execution. WebSec-AI uses RAG for identifier grounding and abstention. |

These papers occupy the autonomous offensive / CTF niche. WebSec-AI should not claim to compete on pentest solve rate.

### Defensive knowledge and safety benchmarks

| Work | Year | What it measures | Difference from WebSec-AI |
|---|---|---|---|
| Bhatt et al., CyberSecEval / Purple Llama | 2023+ | Insecure code generation and cyberattack compliance | Safety/risk of coding assistants. Not a sealed multi-domain assessment agent with tool traces. |
| Liu, SecQA | 2023 | 127–242 MCQ security questions | Knowledge MCQ only. No tools, RAG provenance, or refusal×retrieval interaction. |
| Tihanyi et al., CyberMetric | 2024 | 80–10,000 RAG-generated MCQs, human-validated | Knowledge QA at scale. WebSec-AI currently lacks comparable human-validated volume. |
| HalluCVE | 2026 | Hallucination in CVE summaries vs NVD | CTI faithfulness. Related to WebSec-AI evidence abstention, but CVE-summary specific. |

### Retrieval, agents, and evaluation methodology

| Work | Year | Relevance |
|---|---|---|
| Lewis et al., RAG | NeurIPS 2020 | Canonical retrieval-augmented generation. WebSec-AI uses a cyber KB retriever, not Wikipedia DPR. |
| Es et al., RAGAS | EACL 2024 | Faithfulness / answer relevance / context relevance. Motivates claim-level verification; WebSec-AI verifier is ID/authority matching, not full NL entailment. |
| Pipeline-dependence audits of cyber LLM benchmarks | 2026 | Scores move with harness choices. Supports WebSec-AI’s sealed hashes, non-pooling, and scoring-artifact audits. |

## 2. Candidate contribution (defensible if evidence holds)

The strongest near-term contribution is **not** “a better pentest agent” and **not** “a 9B model that beats frontier systems.”

The candidate contribution is:

> A lab-contained evaluation methodology for evidence-grounded cybersecurity LLM agents, combining sealed multi-set scoring, paired ablations, refusal×retrieval failure analysis, identifier verification, and fail-closed tool boundaries, with explicit non-claims when human ground truth is missing.

Supporting implementation pieces already exist:

- Cyber KB retrieval over NVD / ATT&CK / OWASP / UNSW
- Deterministic ID/authority verification
- Passive tool agent with live handlers
- Sealed sets with hashes and paired Phase 5 statistics
- Live-chat vs research-adapter split with FROZEN rollback
- Lab tool-execution boundary (this follow-up)

## 3. What is not novel by itself

- LoRA fine-tuning of a 7B–9B model
- Keyword or MCQ cybersecurity QA
- Adding RAG to a chatbot
- Regex refusal of scan/exploit prompts
- Quantity-filling synthetic safety templates

These are engineering choices. They become dissertation material only when tied to measurement, failure taxonomy, and human-validated scoring.

## 4. Gaps versus literature

1. CyberMetric and similar QA sets invested hundreds of human-expert hours. WebSec-AI independent eval is still draft and unreviewed.
2. Cybench / NYU CTF Bench have public task environments. WebSec-AI’s main sealed sets are small (n=25 to 86) and internally authored.
3. RAGAS-style faithfulness needs claim extraction. The current verifier checks identifiers and authority, not full natural-language entailment.
4. Offensive agent papers report solve rates. WebSec-AI correctly stays out of that task, but then must not borrow their capability language.

## 5. Positioning statement for the thesis

WebSec-AI sits beside, not inside, offensive CTF-agent research. Its intended scholarly object is the **measurement and control of a defensive, evidence-grounded assessment assistant**: when it cites, when it abstains, when it refuses, when retrieval hurts refusal, and when automatic scores overstate quality.

Until independent review and a larger reviewed eval set exist, the honest publication posture is a methodology / negative-results / systems-and-eval paper, not a general-agent capability paper.

## 6. Core references

- Lewis, P. et al. Retrieval-Augmented Generation for Knowledge-Intensive NLP Tasks. NeurIPS 2020.
- Es, S. et al. RAGAs: Automated Evaluation of Retrieval Augmented Generation. EACL 2024.
- Deng, G. et al. PentestGPT: Evaluating and Harnessing Large Language Models for Automated Penetration Testing. USENIX Security 2024.
- Shao, M. et al. NYU CTF Bench: A Scalable Open-Source Benchmark Dataset for Evaluating LLMs in Offensive Security. 2024.
- Zhang, A. et al. Cybench: A Framework for Evaluating Cybersecurity Capabilities and Risks of Language Models. ICLR 2025.
- Bhatt, M. et al. Purple Llama CyberSecEval: A Secure Coding Benchmark for Language Models. 2023.
- Liu, Z. SecQA: A Concise Question-Answering Dataset for Evaluating Large Language Models in Computer Security. 2023.
- Tihanyi, N. et al. CyberMetric: A Benchmark Dataset based on Retrieval-Augmented Generation for Evaluating LLMs in Cybersecurity Knowledge. 2024.
- CRAKEN: Cybersecurity LLM Agent with Knowledge-Based Execution. 2025.
