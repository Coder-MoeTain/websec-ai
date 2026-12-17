"""Download and verify microsoft/codebert-base.

This stores the pretrained baseline. It does not fine-tune a vulnerability
detector, and it does not substitute a different model when CodeBERT fails.
"""

from __future__ import annotations

import argparse
import json
from datetime import datetime, timezone
from pathlib import Path

from src.constants import CODEBERT_HUB_URL, CODEBERT_REPOSITORY
from src.device import detect_device
from src.io_utils import sha256_file, write_json
from src.logging_utils import get_logger
from src.model.tokenizer import CodeTokenizer
from src.paths import REPORTS_DIR, ROOT, ensure_dirs

LOGGER = get_logger("websec.model")

EXAMPLES = {
    "php": "<?php\nfunction load($db, $id) {\n    return $db->query('SELECT 1');\n}\n",
    "python": "def load(db, account_id):\n    return db.execute('SELECT 1', (account_id,))\n",
    "javascript": "function load(db, accountId) {\n  return db.query('SELECT 1', [accountId]);\n}\n",
    "java": "class Account {\n  String load() {\n    return \"ok\";\n  }\n}\n",
}


def download_codebert(local_dir: Path | None = None) -> dict:
    ensure_dirs()
    destination = local_dir or (ROOT / "models" / "base" / "codebert-base")
    destination.mkdir(parents=True, exist_ok=True)
    try:
        from huggingface_hub import model_info, snapshot_download
        from transformers import AutoModel, AutoTokenizer
    except ImportError as exc:
        raise SystemExit("transformers and huggingface-hub must be installed before downloading CodeBERT.") from exc

    LOGGER.info("Downloading %s into %s", CODEBERT_REPOSITORY, destination)
    try:
        info = model_info(CODEBERT_REPOSITORY)
        snapshot_download(repo_id=CODEBERT_REPOSITORY, local_dir=str(destination))
    except Exception as exc:
        LOGGER.exception("CodeBERT download failed")
        raise SystemExit(
            f"Failed to download {CODEBERT_REPOSITORY}. No alternative model was downloaded. {exc}"
        ) from exc

    card = getattr(info, "card_data", None)
    license_name = None
    if card is not None:
        license_name = card.get("license") if isinstance(card, dict) else getattr(card, "license", None)
    license_note = None
    if not license_name:
        readme = destination / "README.md"
        readme_text = readme.read_text(encoding="utf-8", errors="replace") if readme.is_file() else ""
        if "license" not in readme_text.lower():
            license_note = (
                "The Hugging Face model card did not provide a license field, and the downloaded README "
                "does not contain a license section. The manifest does not invent one."
            )
    verification = verify_local_model(destination)
    manifest = {
        "repository": CODEBERT_REPOSITORY,
        "hub_url": CODEBERT_HUB_URL,
        "revision": info.sha,
        "download_date": datetime.now(timezone.utc).isoformat(),
        "license": license_name,
        "license_note": license_note,
        "local_dir": str(destination),
        "files": _file_inventory(destination),
        "configuration": {
            "model_type": verification["model_type"],
            "hidden_size": verification["hidden_size"],
            "vocab_size": verification["vocab_size"],
            "max_position_embeddings": verification["max_position_embeddings"],
        },
        "verification": verification,
        "note": (
            "This directory is the pretrained microsoft/codebert-base checkpoint. "
            "Downloading it does not create a vulnerability-detection model."
        ),
    }
    manifest_path = destination / "model_manifest.json"
    write_json(manifest_path, manifest)
    write_json(REPORTS_DIR / "model_manifest.json", manifest)
    LOGGER.info("Verified CodeBERT revision %s", info.sha)
    return manifest


def verify_local_model(local_dir: Path) -> dict:
    import torch
    from transformers import AutoModel, AutoTokenizer

    tokenizer = AutoTokenizer.from_pretrained(local_dir, local_files_only=True)
    model = AutoModel.from_pretrained(local_dir, local_files_only=True)
    device_info = detect_device("auto")
    device = torch.device(device_info["device"])
    model.to(device)
    model.eval()
    languages = {}
    for language, source in EXAMPLES.items():
        encoded = tokenizer(source, return_tensors="pt", truncation=True, max_length=64)
        encoded = {key: value.to(device) for key, value in encoded.items()}
        with torch.no_grad():
            outputs = model(**encoded)
        shape = list(outputs.last_hidden_state.shape)
        if shape[0] != 1 or shape[-1] != int(model.config.hidden_size):
            raise RuntimeError(f"Unexpected hidden state shape for {language}: {shape}")
        languages[language] = {"tokens": int(encoded["input_ids"].shape[1]), "hidden_shape": shape}
    # A second load must work from the local directory alone.
    AutoTokenizer.from_pretrained(local_dir, local_files_only=True)
    AutoModel.from_pretrained(local_dir, local_files_only=True)
    wrapper = CodeTokenizer(str(local_dir), max_length=64, local_files_only=True)
    wrapper.encode(EXAMPLES["python"])
    return {
        "loaded_tokenizer": True,
        "loaded_automodel": True,
        "offline_reload": True,
        "device": device_info,
        "model_type": model.config.model_type,
        "hidden_size": int(model.config.hidden_size),
        "vocab_size": int(model.config.vocab_size),
        "max_position_embeddings": int(getattr(model.config, "max_position_embeddings", 0)),
        "languages": languages,
        "pooler_output": outputs.pooler_output is not None,
    }


def _file_inventory(local_dir: Path) -> list[dict]:
    rows = []
    for path in sorted(local_dir.rglob("*")):
        if path.is_file() and path.name != "model_manifest.json":
            rows.append({"path": str(path.relative_to(local_dir)), "bytes": path.stat().st_size, "sha256": sha256_file(path)})
    return rows


def main() -> None:
    parser = argparse.ArgumentParser(description="Download microsoft/codebert-base and verify that it loads.")
    parser.add_argument("--local-dir", default=None)
    args = parser.parse_args()
    manifest = download_codebert(Path(args.local_dir) if args.local_dir else None)
    print(json.dumps({"revision": manifest["revision"], "license": manifest["license"], "device": manifest["verification"]["device"]["device"]}, indent=2))


if __name__ == "__main__":
    main()
