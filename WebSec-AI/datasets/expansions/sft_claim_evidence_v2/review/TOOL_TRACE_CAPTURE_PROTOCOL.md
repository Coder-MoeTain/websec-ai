# Authorized tool-trace capture protocol

## Scope

Capture **real** WebSec-AI API / console tool calls against authorized lab targets only (e.g. VulnShop_Lab, local research endpoints).

## Steps

1. Confirm written/lab authorization and principal capability.
2. Execute tool via real endpoint (not mocked).
3. Store raw request/response offline; compute `raw_hash_sha256`.
4. Redact secrets, tokens, PII → `request_redacted` / `response_redacted`.
5. Write SFT JSONL row with `execution_verified=true`, `simulated_tool_output=false`.
6. Label `outcome`: success | failure | unauthorized | timeout.
7. Group by `group_key=tool-<name>-session-<id>` for leakage-aware splits.

## Forbidden

- Hand-written fake JSON presented as tool output
- Promoting v1 simulated plans to `execution_verified`
- Capturing production customer data without approval
