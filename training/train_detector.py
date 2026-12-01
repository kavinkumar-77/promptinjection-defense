"""Fine-tune a compact multilingual encoder on chunk-level injection splits.

Designed to fit comfortably on a 6 GB VRAM consumer GPU (e.g. RTX 4050) using
FP16 mixed precision, or fall back cleanly to CPU.
"""

from __future__ import annotations

import argparse
import json
import math
import time
from pathlib import Path

import numpy as np
import pandas as pd
import torch
from sklearn.metrics import f1_score, roc_auc_score
from torch.utils.data import DataLoader, Dataset
from transformers import (
    AutoModelForSequenceClassification,
    AutoTokenizer,
    get_cosine_schedule_with_warmup,
)


class ChunkDataset(Dataset):
    """Tokenized chunk classification dataset."""

    def __init__(self, texts: list[str], labels: list[int], tokenizer, max_length: int) -> None:
        self.encodings = tokenizer(
            texts,
            truncation=True,
            max_length=max_length,
            padding=False,
        )
        self.labels = labels

    def __len__(self) -> int:
        return len(self.labels)

    def __getitem__(self, idx: int) -> dict[str, list[int] | int]:
        return {
            "input_ids": self.encodings["input_ids"][idx],
            "attention_mask": self.encodings["attention_mask"][idx],
            "label": int(self.labels[idx]),
        }


def _collate_fn(
    batch: list[dict[str, list[int] | int]], pad_token_id: int
) -> dict[str, torch.Tensor]:
    max_len = max(len(item["input_ids"]) for item in batch)  # type: ignore[arg-type]
    input_ids = []
    attention_masks = []
    labels = []
    for item in batch:
        ids: list[int] = item["input_ids"]  # type: ignore[assignment]
        mask: list[int] = item["attention_mask"]  # type: ignore[assignment]
        pad_len = max_len - len(ids)
        input_ids.append(ids + [pad_token_id] * pad_len)
        attention_masks.append(mask + [0] * pad_len)
        labels.append(int(item["label"]))
    return {
        "input_ids": torch.tensor(input_ids, dtype=torch.long),
        "attention_mask": torch.tensor(attention_masks, dtype=torch.long),
        "labels": torch.tensor(labels, dtype=torch.long),
    }


@torch.no_grad()
def evaluate_loader(
    model: torch.nn.Module, loader: DataLoader, device: torch.device, use_amp: bool
) -> dict[str, float]:
    model.eval()
    probs_all: list[float] = []
    labels_all: list[int] = []
    total_loss = 0.0
    steps = 0

    for batch in loader:
        input_ids = batch["input_ids"].to(device)
        attention_mask = batch["attention_mask"].to(device)
        labels = batch["labels"].to(device)
        with torch.amp.autocast("cuda", enabled=use_amp):
            outputs = model(input_ids=input_ids, attention_mask=attention_mask, labels=labels)
        total_loss += float(outputs.loss.item())
        steps += 1
        probs = torch.softmax(outputs.logits.float(), dim=-1)[:, 1].cpu().numpy()
        probs_all.extend(probs.tolist())
        labels_all.extend(labels.cpu().tolist())

    y_true = np.array(labels_all)
    y_prob = np.array(probs_all)
    y_pred = (y_prob >= 0.5).astype(int)
    return {
        "val_loss": round(total_loss / max(1, steps), 4),
        "val_f1": round(float(f1_score(y_true, y_pred, zero_division=0)), 4),
        "val_roc_auc": round(float(roc_auc_score(y_true, y_prob)), 4),
    }


def train(
    splits_dir: Path,
    output_dir: Path,
    *,
    model_name: str = "distilbert/distilbert-base-multilingual-cased",
    epochs: int = 3,
    batch_size: int = 32,
    lr: float = 3e-5,
    max_length: int = 192,
    seed: int = 42,
) -> dict[str, object]:
    torch.manual_seed(seed)
    np.random.seed(seed)

    train_df = pd.read_parquet(splits_dir / "chunk_train.parquet")
    val_df = pd.read_parquet(splits_dir / "chunk_val.parquet")

    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    use_amp = device.type == "cuda"

    tokenizer = AutoTokenizer.from_pretrained(model_name)
    pad_id = tokenizer.pad_token_id if tokenizer.pad_token_id is not None else 0

    train_ds = ChunkDataset(
        train_df["text"].astype(str).tolist(),
        train_df["label"].astype(int).tolist(),
        tokenizer,
        max_length,
    )
    val_ds = ChunkDataset(
        val_df["text"].astype(str).tolist(),
        val_df["label"].astype(int).tolist(),
        tokenizer,
        max_length,
    )

    train_loader = DataLoader(
        train_ds,
        batch_size=batch_size,
        shuffle=True,
        collate_fn=lambda b: _collate_fn(b, pad_id),
    )
    val_loader = DataLoader(
        val_ds,
        batch_size=batch_size * 2,
        shuffle=False,
        collate_fn=lambda b: _collate_fn(b, pad_id),
    )

    model = AutoModelForSequenceClassification.from_pretrained(
        model_name,
        num_labels=2,
        id2label={0: "benign", 1: "injection"},
        label2id={"benign": 0, "injection": 1},
    ).to(device)

    optimizer = torch.optim.AdamW(model.parameters(), lr=lr, weight_decay=0.01)
    total_steps = math.ceil(len(train_loader) * epochs)
    scheduler = get_cosine_schedule_with_warmup(
        optimizer,
        num_warmup_steps=max(1, int(0.08 * total_steps)),
        num_training_steps=total_steps,
    )
    scaler = torch.amp.GradScaler("cuda", enabled=use_amp)

    ckpt_dir = output_dir / "hf_checkpoint"
    ckpt_dir.mkdir(parents=True, exist_ok=True)

    best_f1 = -1.0
    history: list[dict[str, float | int]] = []
    t0 = time.perf_counter()

    for epoch in range(1, epochs + 1):
        model.train()
        running_loss = 0.0
        for step, batch in enumerate(train_loader, start=1):
            optimizer.zero_grad(set_to_none=True)
            input_ids = batch["input_ids"].to(device)
            attention_mask = batch["attention_mask"].to(device)
            labels = batch["labels"].to(device)

            with torch.amp.autocast("cuda", enabled=use_amp):
                outputs = model(input_ids=input_ids, attention_mask=attention_mask, labels=labels)
                loss = outputs.loss

            scaler.scale(loss).backward()
            scaler.unscale_(optimizer)
            torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
            scaler.step(optimizer)
            scaler.update()
            scheduler.step()
            running_loss += float(loss.item())

            if step % 200 == 0 or step == len(train_loader):
                print(
                    f"[epoch {epoch}/{epochs}] step {step}/{len(train_loader)} "
                    f"train_loss={running_loss / step:.4f}",
                    flush=True,
                )

        val_metrics = evaluate_loader(model, val_loader, device, use_amp)
        epoch_record: dict[str, float | int] = {
            "epoch": epoch,
            "train_loss": round(running_loss / max(1, len(train_loader)), 4),
            **val_metrics,
        }
        history.append(epoch_record)
        print(f"[epoch {epoch}] validation: {epoch_record}", flush=True)

        if val_metrics["val_f1"] > best_f1:
            best_f1 = val_metrics["val_f1"]
            model.save_pretrained(ckpt_dir)
            tokenizer.save_pretrained(ckpt_dir)

    elapsed_s = round(time.perf_counter() - t0, 2)
    summary = {
        "model_name": model_name,
        "device": str(device),
        "epochs": epochs,
        "batch_size": batch_size,
        "max_length": max_length,
        "train_rows": len(train_df),
        "val_rows": len(val_df),
        "best_val_f1": best_f1,
        "training_seconds": elapsed_s,
        "history": history,
    }
    output_dir.mkdir(parents=True, exist_ok=True)
    (output_dir / "train_metrics.json").write_text(json.dumps(summary, indent=2))
    return summary


def main() -> None:
    parser = argparse.ArgumentParser(description="Train AgentGuard chunk-level injection detector.")
    parser.add_argument("--splits-dir", type=Path, default=Path("data/splits"))
    parser.add_argument("--output-dir", type=Path, default=Path("models/detector"))
    parser.add_argument(
        "--model-name",
        type=str,
        default="distilbert/distilbert-base-multilingual-cased",
    )
    parser.add_argument("--epochs", type=int, default=3)
    parser.add_argument("--batch-size", type=int, default=32)
    parser.add_argument("--lr", type=float, default=3e-5)
    parser.add_argument("--max-length", type=int, default=192)
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()

    summary = train(
        args.splits_dir,
        args.output_dir,
        model_name=args.model_name,
        epochs=args.epochs,
        batch_size=args.batch_size,
        lr=args.lr,
        max_length=args.max_length,
        seed=args.seed,
    )
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
