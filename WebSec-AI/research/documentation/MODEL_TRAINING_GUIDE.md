# Model Training Guide

Primary path: **2× NVIDIA H200 NVL** LoRA bf16 (DDP). RTX 5080 QLoRA remains a pilot-only config.

## Active experiment

`research/configs/experiments/qwen35_9b_combined_sft_h200.yaml`

- Method: LoRA bf16 (`load_in_4bit: false`)
- Seq length: 4096
- Per-device batch 8 × grad accum 2 × 2 GPUs → global batch 32
- Local weights: `models/qwen35/Qwen3.5-9B-Base`

## Launch

From the `WebSec-AI` repo root:

```powershell
.\research\scripts\launch_h200_sft.ps1
```

Smoke (5 steps):

```powershell
.\research\scripts\launch_h200_sft.ps1 -MaxSteps 5
```

Or manually:

```powershell
torchrun --nproc_per_node=2 research/scripts/train_qwen35_sft.py --config research/configs/experiments/qwen35_9b_combined_sft_h200.yaml
```

Accelerate equivalent uses `research/configs/accelerate_h200_x2.yaml`.

## Notes

- Do not use `device_map=auto` multi-GPU sharding for this LoRA path; DDP places one full bf16 replica per GPU.
- QLoRA (`*_pilot_5080.yaml`) stays single-GPU only.
- Free enough VRAM on both H200s before launch (other processes may already reserve memory).
