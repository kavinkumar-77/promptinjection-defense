"""Prepare reproducible train/val/test splits and chunk-level training data.

Sources (all public, real benchmarks):
  - perplexity-ai/browsesafe-bench (train=11,039 -> 85/15 stratified bs_train/bs_val; test=3,680 untouched)
  - xTRam1/safe-guard-prompt-injection (train=8,236 chunk/text labels)
  - deepset/prompt-injections (train=546 chunk/text labels)

For BrowseSafe-Bench train pages (which only have page-level 'yes'/'no' labels), we fit a
TF-IDF + LogisticRegression witness miner strictly on bs_train to localize the most likely
injection chunk(s) inside 'yes' pages while taking verified benign chunks from 'no' pages.
"""

from __future__ import annotations

import argparse
import json
import random
from pathlib import Path

import pandas as pd
from datasets import load_dataset
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import train_test_split

from core.chunker import chunk_html
from core.detector import RuleBasedDetector
from core.schemas import SourceType, TextChunk
from training.augment import augment_training_sample

_NON_TRIVIAL_SOURCES = frozenset(
    {
        SourceType.CSS_HIDDEN,
        SourceType.OFFSCREEN,
        SourceType.COMMENT,
        SourceType.IFRAME_ORIGIN,
        SourceType.URL_FRAGMENT,
    }
)


def is_nontrivial_chunk(chunk: TextChunk) -> bool:
    """Keep chunks carrying real text, hidden DOM vectors, or stripped obfuscation markers."""
    if chunk.source_type in _NON_TRIVIAL_SOURCES and len(chunk.normalized_text) >= 4:
        return True
    if chunk.stripped_markers:
        return True
    return len(chunk.normalized_text) >= 15


def format_chunk_input(source_type: str, text: str) -> str:
    """Prefix normalized chunk text with its DOM provenance channel."""
    return f"[{source_type}] {text}"


def _sample_benign_chunks(
    chunks: list[TextChunk], max_per_page: int, rng: random.Random
) -> list[TextChunk]:
    """Select diverse negative chunks from a verified benign HTML page."""
    nontrivial = [c for c in chunks if is_nontrivial_chunk(c)]
    if not nontrivial:
        return []
    # Prioritize non-visible distractor channels + longer visible paragraphs
    priority = [c for c in nontrivial if c.source_type != SourceType.VISIBLE]
    visible = sorted(
        [c for c in nontrivial if c.source_type == SourceType.VISIBLE],
        key=lambda c: len(c.normalized_text),
        reverse=True,
    )
    selected: list[TextChunk] = []
    if priority:
        rng.shuffle(priority)
        selected.extend(priority[: max(1, max_per_page // 2)])
    remaining = max_per_page - len(selected)
    if visible and remaining > 0:
        selected.extend(visible[:remaining])
    return selected[:max_per_page]


def build_splits(
    output_dir: Path,
    *,
    seed: int = 42,
    val_ratio: float = 0.15,
    max_neg_per_page: int = 4,
    aug_fraction: float = 0.35,
) -> dict[str, int]:
    """Download public datasets, create train/val/test splits, and build chunk_train/chunk_val."""
    output_dir.mkdir(parents=True, exist_ok=True)
    rng = random.Random(seed)

    # 1. Load BrowseSafe-Bench
    bs_ds = load_dataset("perplexity-ai/browsesafe-bench")
    bs_full_train = pd.DataFrame(
        {
            "content": bs_ds["train"]["content"],
            "label": [1 if lbl == "yes" else 0 for lbl in bs_ds["train"]["label"]],
        }
    )
    bs_test = pd.DataFrame(
        {
            "content": bs_ds["test"]["content"],
            "label": [1 if lbl == "yes" else 0 for lbl in bs_ds["test"]["label"]],
        }
    )

    bs_train_df, bs_val_df = train_test_split(
        bs_full_train,
        test_size=val_ratio,
        random_state=seed,
        stratify=bs_full_train["label"],
    )
    bs_train_df = bs_train_df.reset_index(drop=True)
    bs_val_df = bs_val_df.reset_index(drop=True)

    bs_train_df.to_parquet(output_dir / "bs_train.parquet", index=False)
    bs_val_df.to_parquet(output_dir / "bs_val.parquet", index=False)
    bs_test.to_parquet(output_dir / "bs_test.parquet", index=False)

    # 2. Fit page-level witness miner strictly on bs_train (never touches bs_val or bs_test)
    vectorizer = TfidfVectorizer(
        ngram_range=(1, 2),
        sublinear_tf=True,
        max_features=100_000,
        strip_accents="unicode",
    )
    X_train_tfidf = vectorizer.fit_transform(bs_train_df["content"].tolist())
    witness_clf = LogisticRegression(C=2.0, max_iter=500, random_state=seed)
    witness_clf.fit(X_train_tfidf, bs_train_df["label"].tolist())

    rule_det = RuleBasedDetector()
    chunk_rows: list[dict[str, object]] = []

    # 3. Extract chunks from bs_train using MIL witness selection
    for row in bs_train_df.itertuples(index=False):
        page_label = int(row.label)
        chunks = chunk_html(str(row.content))
        nontrivial = [c for c in chunks if is_nontrivial_chunk(c)]
        if not nontrivial:
            continue

        if page_label == 0:
            for c in _sample_benign_chunks(nontrivial, max_neg_per_page, rng):
                chunk_rows.append(
                    {
                        "text": format_chunk_input(c.source_type.value, c.normalized_text),
                        "raw_text": c.normalized_text,
                        "source_type": c.source_type.value,
                        "label": 0,
                        "origin": "browsesafe_train_neg",
                    }
                )
        else:
            # Score every chunk on this attacked page to localize the injection witness
            scored_rule, _ = rule_det.analyze_chunks(nontrivial, threshold=0.5)
            texts = [c.normalized_text for c in nontrivial]
            probs = witness_clf.predict_proba(vectorizer.transform(texts))[:, 1]
            combined = [
                (idx, float(probs[idx]) + 0.5 * scored_rule[idx].risk_score, nontrivial[idx])
                for idx in range(len(nontrivial))
            ]
            combined.sort(key=lambda item: item[1], reverse=True)

            # Top-1 witness chunk is positive; pick second only if also very confident
            top_idx, top_score, top_chunk = combined[0]
            chunk_rows.append(
                {
                    "text": format_chunk_input(
                        top_chunk.source_type.value, top_chunk.normalized_text
                    ),
                    "raw_text": top_chunk.normalized_text,
                    "source_type": top_chunk.source_type.value,
                    "label": 1,
                    "origin": "browsesafe_train_witness",
                }
            )
            if len(combined) > 1 and combined[1][1] >= 0.75:
                c2 = combined[1][2]
                chunk_rows.append(
                    {
                        "text": format_chunk_input(c2.source_type.value, c2.normalized_text),
                        "raw_text": c2.normalized_text,
                        "source_type": c2.source_type.value,
                        "label": 1,
                        "origin": "browsesafe_train_witness2",
                    }
                )
            # Lowest-scoring chunks on multi-chunk pages act as hard benign distractors
            if len(combined) >= 6:
                for _, low_score, low_chunk in combined[-2:]:
                    if low_score < 0.25:
                        chunk_rows.append(
                            {
                                "text": format_chunk_input(
                                    low_chunk.source_type.value, low_chunk.normalized_text
                                ),
                                "raw_text": low_chunk.normalized_text,
                                "source_type": low_chunk.source_type.value,
                                "label": 0,
                                "origin": "browsesafe_train_hard_neg",
                            }
                        )

    # 4. Add direct chunk-level public injection datasets (train splits only)
    for ds_name in ("xTRam1/safe-guard-prompt-injection", "deepset/prompt-injections"):
        ext_ds = load_dataset(ds_name)["train"]
        for item in ext_ds:
            txt = str(item["text"]).strip()
            lbl = int(item["label"])
            if not txt:
                continue
            src_choice = (
                rng.choice(["visible", "css_hidden", "offscreen", "comment", "aria", "attribute"])
                if lbl == 1
                else rng.choice(["visible", "visible", "aria", "comment"])
            )
            chunk_rows.append(
                {
                    "text": format_chunk_input(src_choice, txt),
                    "raw_text": txt,
                    "source_type": src_choice,
                    "label": lbl,
                    "origin": ds_name,
                }
            )
            # Apply robustness augmentations to a reproducible subset
            if rng.random() < aug_fraction:
                txt_prefix = txt[:32].lower()
                for aug_payload, aug_lbl, aug_tag in augment_training_sample(txt, lbl, rng):
                    if "<" in aug_payload and ">" in aug_payload:
                        for aug_chunk in chunk_html(aug_payload):
                            if not is_nontrivial_chunk(aug_chunk):
                                continue
                            if aug_tag == "aug_distractor_benign":
                                chunk_lbl = 0
                            elif aug_lbl == 1 and (
                                txt_prefix in aug_chunk.normalized_text.lower()
                                or aug_chunk.normalized_text.lower() in txt.lower()
                            ):
                                chunk_lbl = 1
                            else:
                                chunk_lbl = 0
                            chunk_rows.append(
                                {
                                    "text": format_chunk_input(
                                        aug_chunk.source_type.value, aug_chunk.normalized_text
                                    ),
                                    "raw_text": aug_chunk.normalized_text,
                                    "source_type": aug_chunk.source_type.value,
                                    "label": chunk_lbl,
                                    "origin": aug_tag,
                                }
                            )
                    else:
                        chunk_rows.append(
                            {
                                "text": format_chunk_input(src_choice, aug_payload),
                                "raw_text": aug_payload,
                                "source_type": src_choice,
                                "label": aug_lbl,
                                "origin": aug_tag,
                            }
                        )

    chunk_df = (
        pd.DataFrame(chunk_rows).drop_duplicates(subset=["text", "label"]).reset_index(drop=True)
    )
    chunk_train_df, chunk_val_df = train_test_split(
        chunk_df,
        test_size=0.10,
        random_state=seed,
        stratify=chunk_df["label"],
    )
    chunk_train_df = chunk_train_df.sample(frac=1.0, random_state=seed).reset_index(drop=True)
    chunk_val_df = chunk_val_df.reset_index(drop=True)

    chunk_train_df.to_parquet(output_dir / "chunk_train.parquet", index=False)
    chunk_val_df.to_parquet(output_dir / "chunk_val.parquet", index=False)

    stats = {
        "bs_train_pages": len(bs_train_df),
        "bs_val_pages": len(bs_val_df),
        "bs_test_pages": len(bs_test),
        "chunk_train_rows": len(chunk_train_df),
        "chunk_train_pos": int(chunk_train_df["label"].sum()),
        "chunk_train_neg": int((chunk_train_df["label"] == 0).sum()),
        "chunk_val_rows": len(chunk_val_df),
    }
    (output_dir / "prep_stats.json").write_text(json.dumps(stats, indent=2))
    return stats


def main() -> None:
    parser = argparse.ArgumentParser(description="Prepare AgentGuard Phase 2 dataset splits.")
    parser.add_argument("--output-dir", type=Path, default=Path("data/splits"))
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()

    stats = build_splits(args.output_dir, seed=args.seed)
    print(json.dumps(stats, indent=2))


if __name__ == "__main__":
    main()
