"""Multi-task training loop.

The command writes the experiment manifest and returns. It loads the encoder
only when ``--execute`` and ``--max-steps`` are both set. A full run also
requires ``--full-training``. Test records are never opened.
"""

from __future__ import annotations

import argparse
from pathlib import Path
from typing import Any

from src.training.experiments import write_experiment_manifest
from src.training.objectives import multitask_loss
from src.training.optim import finalize_accumulated_window, optimizer_step_count


def run_optimizer_steps(
    model: Any,
    batches: list[dict[str, Any]],
    *,
    accumulation: int = 1,
    max_grad_norm: float = 1.0,
    learning_rate: float = 1e-3,
    max_steps: int | None = None,
) -> dict[str, Any]:
    import torch

    model.train()
    optimizer = torch.optim.AdamW(model.parameters(), lr=learning_rate)
    scheduler = torch.optim.lr_scheduler.LambdaLR(optimizer, lambda step: 1.0)
    expected = optimizer_step_count(len(batches), accumulation)
    window = 0
    taken = 0
    for batch in batches:
        if max_steps is not None and taken >= max_steps:
            break
        loss = multitask_loss(
            model(batch["input_ids"], batch["attention_mask"]),
            batch,
            {"binary": 1.0, "cwe": 1.0, "localization": 0.5, "confidence": 0.0},
        )["loss"]
        loss.backward()
        window += 1
        if window == accumulation:
            finalize_accumulated_window(model, optimizer, scheduler, window, max_grad_norm)
            window = 0
            taken += 1
    if window and (max_steps is None or taken < max_steps):
        finalize_accumulated_window(model, optimizer, scheduler, window, max_grad_norm)
        taken += 1
    return {"optimizer_steps": taken, "expected_steps": expected, "microbatches": len(batches)}


def main() -> None:
    parser = argparse.ArgumentParser(description="Configure multi-task retired binary classifier training.")
    parser.add_argument("--training-config", default="configs/training_multitask.yaml")
    parser.add_argument("--model-config", default="configs/model_multitask.yaml")
    parser.add_argument("--execute", action="store_true")
    parser.add_argument("--max-steps", type=int, default=None)
    parser.add_argument("--full-training", action="store_true")
    args = parser.parse_args()
    manifest = write_experiment_manifest(Path(args.training_config), Path(args.model_config))
    if not args.execute:
        print(f"Training was not started. Manifest: {manifest['path']}")
        return
    if args.full_training and args.max_steps is None:
        raise SystemExit("Refusing a full training run. Pass --max-steps for a bounded run, and do not use this flag during setup.")
    if args.max_steps is None:
        raise SystemExit("Pass --max-steps to run a bounded smoke test. Full training is not started automatically.")
    _smoke(args.max_steps)


def _smoke(max_steps: int) -> None:
    """A tiny random encoder, used only to prove the loop. This is not a result."""
    import torch
    from transformers import RobertaConfig, RobertaModel

    from src.model.multitask import build_multitask

    config = RobertaConfig(
        hidden_size=32,
        num_hidden_layers=1,
        num_attention_heads=4,
        intermediate_size=64,
        vocab_size=100,
        max_position_embeddings=64,
    )
    model = build_multitask(RobertaModel(config), cwe_count=10)
    batch = {
        "input_ids": torch.ones((2, 8), dtype=torch.long),
        "attention_mask": torch.ones((2, 8), dtype=torch.long),
        "binary_labels": torch.tensor([1, 0]),
        "binary_mask": torch.tensor([1.0, 1.0]),
        "cwe_targets": torch.zeros((2, 10)),
        "cwe_mask": torch.zeros((2, 10)),
        "start_positions": torch.zeros(2, dtype=torch.long),
        "end_positions": torch.ones(2, dtype=torch.long),
        "localization_mask": torch.zeros(2),
    }
    result = run_optimizer_steps(model, [batch, batch, batch], accumulation=2, max_steps=max_steps)
    print(result)


if __name__ == "__main__":
    main()
