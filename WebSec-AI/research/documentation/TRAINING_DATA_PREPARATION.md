# Training Data Preparation

Instruction examples are chat JSONL:

- `messages`: system/user/assistant
- `metadata.evidence`: source grounding (not nonstandard assistant fields)

Mixture path: `datasets/training/train.jsonl` (+ val/test).

Excluded from SFT by policy:

- Cybench challenge solutions
- Fabricated tool outputs presented as real
- Invented ATT&CK links
