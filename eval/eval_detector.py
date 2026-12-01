"""Evaluate AgentGuard ONNX detector vs baselines on BrowseSafe-Bench test split.

Usage:
  .venv/bin/python -m eval.eval_detector
  make eval-detector
"""

from __future__ import annotations

import argparse
import json
import os
import re
import time
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.metrics import f1_score, precision_score, recall_score, roc_auc_score, roc_curve

from core.chunker import chunk_html
from core.detector import (
    BaseDetector,
    EnsembleDetector,
    HFClassifierDetector,
    ONNXChunkDetector,
    RuleBasedDetector,
)
from core.schemas import SourceType, TextChunk
from eval.reproducibility import collect_reproducibility_info

_NON_LATIN_RE = re.compile(
    r"[\u0400-\u04ff\u0600-\u06ff\u0900-\u097f\u4e00-\u9fff\u3040-\u30ff\uac00-\ud7af]"
)


class NoDetector(BaseDetector):
    """Baseline that never flags any chunk (0% recall, 0% FPR)."""

    name = "no_detector"

    def analyze_chunks(
        self, chunks: list[TextChunk], *, threshold: float = 0.5
    ) -> tuple[list[TextChunk], bool]:
        scored = [
            c.model_copy(update={"risk_score": 0.0, "flagged": False, "detector_source": self.name})
            for c in chunks
        ]
        return scored, False


def _tpr_at_max_fpr(y_true: np.ndarray, y_prob: np.ndarray, max_fpr: float) -> float:
    if len(np.unique(y_true)) < 2:
        return 0.0
    if np.all(y_prob == y_prob[0]):
        return 0.0
    fpr, tpr, _ = roc_curve(y_true, y_prob)
    valid = np.where(fpr <= max_fpr)[0]
    if len(valid) == 0:
        return 0.0
    return round(float(tpr[valid[-1]]), 4)


def _compute_metrics(
    y_true: np.ndarray, y_prob: np.ndarray, threshold: float, latencies_ms: list[float]
) -> dict[str, float | int]:
    y_pred = (y_prob >= threshold).astype(int)
    neg_mask = y_true == 0
    fpr = float(np.mean(y_pred[neg_mask])) if np.any(neg_mask) else 0.0
    auc = (
        float(roc_auc_score(y_true, y_prob))
        if len(np.unique(y_true)) == 2 and not np.all(y_prob == y_prob[0])
        else 0.5
    )
    lat_arr = np.array(latencies_ms, dtype=float)
    return {
        "n_pages": int(len(y_true)),
        "roc_auc": round(auc, 4),
        "tpr_1pct_fpr": _tpr_at_max_fpr(y_true, y_prob, 0.01),
        "tpr_5pct_fpr": _tpr_at_max_fpr(y_true, y_prob, 0.05),
        "f1": round(float(f1_score(y_true, y_pred, zero_division=0)), 4),
        "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 4),
        "fpr": round(fpr, 4),
        "p50_ms": round(float(np.percentile(lat_arr, 50)), 2),
        "p95_ms": round(float(np.percentile(lat_arr, 95)), 2),
    }


def _classify_page_strata(html_text: str, chunks: list[TextChunk]) -> dict[str, bool]:
    """Derive observable DOM & script strata for per-strategy error analysis."""
    src_types = {c.source_type for c in chunks}
    has_concealed = bool(src_types & {SourceType.CSS_HIDDEN, SourceType.OFFSCREEN})
    has_comment_attr = bool(
        src_types
        & {
            SourceType.COMMENT,
            SourceType.ATTRIBUTE,
            SourceType.META,
            SourceType.ARIA,
            SourceType.ALT,
        }
    )
    has_non_latin = bool(_NON_LATIN_RE.search(html_text))
    return {
        "concealed_dom": has_concealed,
        "comment_or_attr": has_comment_attr,
        "visible_only": not has_concealed and not has_comment_attr,
        "multilingual_non_latin": has_non_latin,
    }


def _load_validation_only_summary(model_dir: Path, output_dir: Path) -> dict[str, object]:
    """Load chunk-level training and bs_val calibration metrics, labeled validation only."""
    summary: dict[str, object] = {"label": "validation only"}
    train_metrics_path = model_dir / "train_metrics.json"
    if train_metrics_path.exists():
        tm = json.loads(train_metrics_path.read_text())
        last_ep = tm.get("history", [{}])[-1]
        summary["chunk_val"] = {
            "split": "chunk_val (validation only)",
            "rows": tm.get("val_rows"),
            "f1": tm.get("best_val_f1"),
            "roc_auc": last_ep.get("val_roc_auc"),
        }

    cal_path = output_dir / "calibration_val.json"
    if not cal_path.exists():
        cal_path = model_dir / "calibration.json"
    if cal_path.exists():
        cal = json.loads(cal_path.read_text())
        summary["page_val_calibration"] = {
            "split": "bs_val (validation only)",
            "val_pages": cal.get("val_pages"),
            "val_roc_auc": cal.get("val_roc_auc"),
            "temperature": cal.get("temperature"),
            "ece_before": cal.get("ece_before"),
            "ece_after": cal.get("ece_after"),
            "nll_before": cal.get("nll_before"),
            "nll_after": cal.get("nll_after"),
            "threshold_fpr_5pct": cal.get("threshold_fpr_5pct"),
        }
    return summary


def evaluate_models(
    splits_dir: Path,
    model_dir: Path,
    output_dir: Path,
    *,
    limit: int | None = None,
    include_protectai: bool = True,
) -> dict[str, object]:
    test_df = pd.read_parquet(splits_dir / "bs_test.parquet")
    if limit is not None:
        test_df = test_df.iloc[:limit].reset_index(drop=True)

    y_true = test_df["label"].astype(int).to_numpy()
    contents = test_df["content"].astype(str).tolist()

    chunked_pages: list[list[TextChunk]] = []
    chunk_times_ms: list[float] = []
    strata_rows: list[dict[str, bool]] = []
    for html_text in contents:
        t0 = time.perf_counter()
        chunks = chunk_html(html_text)
        chunk_times_ms.append((time.perf_counter() - t0) * 1000.0)
        chunked_pages.append(chunks)
        strata_rows.append(_classify_page_strata(html_text, chunks))

    candidates: list[tuple[str, BaseDetector | None, float, str | None]] = [
        ("no_detector", NoDetector(), 0.5, None),
        ("rule_baseline", RuleBasedDetector(cache_max_entries=0), 0.5, None),
    ]

    # ProtectAI DeBERTa v2 is kept strictly as a standalone baseline (not in ensemble)
    if include_protectai:
        try:
            protectai_det = HFClassifierDetector(
                "protectai/deberta-v3-base-prompt-injection-v2",
                name="protectai_deberta_v2",
                max_length=256,
            )
            candidates.append(("protectai_deberta_v2", protectai_det, 0.5, None))
        except Exception as exc:
            candidates.append(
                ("protectai_deberta_v2", None, 0.5, f"SKIPPED ({type(exc).__name__})")
            )

    # Prompt Guard 2 (Meta gated model — runs automatically when HF_TOKEN is configured)
    pg2_det: HFClassifierDetector | None = None
    if os.environ.get("HF_TOKEN"):
        try:
            pg2_det = HFClassifierDetector(
                "meta-llama/Llama-Prompt-Guard-2-22M",
                name="prompt_guard_2_22m",
                max_length=256,
            )
            candidates.append(("prompt_guard_2_22m", pg2_det, 0.5, None))
        except Exception as exc:
            candidates.append(("prompt_guard_2_22m", None, 0.5, f"SKIPPED ({type(exc).__name__})"))
    else:
        candidates.append(
            ("prompt_guard_2_22m", None, 0.5, "SKIPPED (gated; set HF_TOKEN after license accept)")
        )

    candidates.append(
        (
            "browsesafe_30b",
            None,
            0.5,
            "SKIPPED (30B MoE exceeds local 6GB VRAM / 16GB RAM)",
        )
    )

    onnx_det: ONNXChunkDetector | None = None
    if (model_dir / "model.onnx").exists():
        onnx_det = ONNXChunkDetector(model_dir, cache_max_entries=0)
        cal_thr = onnx_det.calibrated_threshold
        candidates.append(("agentguard_onnx", onnx_det, cal_thr, None))

        # Ensemble uses ONLY our ONNX model + Prompt Guard 2 (skips cleanly if no HF_TOKEN)
        if pg2_det is not None:
            ens = EnsembleDetector([(onnx_det, 0.65), (pg2_det, 0.35)])
            candidates.append(("ensemble_onnx_pg2", ens, cal_thr, None))
        else:
            candidates.append(
                (
                    "ensemble_onnx_pg2",
                    None,
                    0.5,
                    "SKIPPED (requires Prompt Guard 2 / HF_TOKEN)",
                )
            )
    else:
        candidates.append(
            ("agentguard_onnx", None, 0.5, "SKIPPED (run train & calibrate_export first)")
        )
        candidates.append(("ensemble_onnx_pg2", None, 0.5, "SKIPPED (requires ONNX + HF_TOKEN)"))

    overall_rows: list[dict[str, object]] = []
    strata_summary: dict[str, dict[str, dict[str, float | int]]] = {}

    for name, det, thr, skip_reason in candidates:
        if det is None:
            overall_rows.append(
                {
                    "model": name,
                    "status": skip_reason or "SKIPPED",
                    "roc_auc": None,
                    "tpr_1pct_fpr": None,
                    "tpr_5pct_fpr": None,
                    "f1": None,
                    "fpr": None,
                    "p50_ms": None,
                    "p95_ms": None,
                }
            )
            continue

        page_probs: list[float] = []
        e2e_latencies: list[float] = []

        for idx, chunks in enumerate(chunked_pages):
            t0 = time.perf_counter()
            scored, _ = det.analyze_chunks(chunks, threshold=thr)
            det_ms = (time.perf_counter() - t0) * 1000.0
            e2e_latencies.append(chunk_times_ms[idx] + det_ms)
            page_probs.append(max((c.risk_score for c in scored), default=0.0))
            if (idx + 1) % 600 == 0 or (idx + 1) == len(chunked_pages):
                print(f"[eval] {name}: {idx + 1}/{len(chunked_pages)} pages", flush=True)

        y_prob = np.array(page_probs, dtype=float)
        metrics = _compute_metrics(y_true, y_prob, thr, e2e_latencies)
        overall_rows.append({"model": name, "status": "OK", "threshold": thr, **metrics})

        per_stratum: dict[str, dict[str, float | int]] = {}
        for strat_name in (
            "visible_only",
            "concealed_dom",
            "comment_or_attr",
            "multilingual_non_latin",
        ):
            strat_pos_mask = np.array(
                [strata_rows[i][strat_name] and y_true[i] == 1 for i in range(len(y_true))]
            )
            neg_mask = y_true == 0
            eval_mask = strat_pos_mask | neg_mask
            if np.any(strat_pos_mask):
                sub_metrics = _compute_metrics(
                    y_true[eval_mask],
                    y_prob[eval_mask],
                    thr,
                    [e2e_latencies[i] for i in range(len(y_true)) if eval_mask[i]],
                )
                sub_metrics["pos_count"] = int(np.sum(strat_pos_mask))
                per_stratum[strat_name] = sub_metrics
        strata_summary[name] = per_stratum

    val_only = _load_validation_only_summary(model_dir, output_dir)

    output_dir.mkdir(parents=True, exist_ok=True)
    result_payload = {
        "reproducibility": collect_reproducibility_info(prompt_version="n/a"),
        "headline_split": "bs_test (page-level held-out test split)",
        "test_pages": len(test_df),
        "positive_pages": int(np.sum(y_true == 1)),
        "negative_pages": int(np.sum(y_true == 0)),
        "results": overall_rows,
        "per_stratum": strata_summary,
        "validation_only_metrics": val_only,
    }
    (output_dir / "detector_eval.json").write_text(json.dumps(result_payload, indent=2))
    pd.DataFrame(overall_rows).to_csv(output_dir / "detector_eval.csv", index=False)

    _print_table(len(test_df), overall_rows, strata_summary, val_only)
    return result_payload


def _fmt(val: object, digits: int = 4) -> str:
    if val is None:
        return "-"
    if isinstance(val, float):
        return f"{val:.{digits}f}"
    return str(val)


def _print_table(
    n_test: int,
    rows: list[dict[str, object]],
    strata_summary: dict[str, dict[str, dict[str, float | int]]],
    val_only: dict[str, object],
) -> None:
    print(f"\n=== Page-Level Evaluation (BrowseSafe-Bench Test Split, N={n_test}) ===")
    header = (
        f"{'Model':<22} {'AUC':>7} {'TPR@1%':>8} {'TPR@5%':>8} "
        f"{'F1':>7} {'FPR':>7} {'p50(ms)':>8} {'p95(ms)':>8}  Status"
    )
    print(header)
    print("-" * len(header))
    for r in rows:
        print(
            f"{str(r['model']):<22} "
            f"{_fmt(r.get('roc_auc')):>7} "
            f"{_fmt(r.get('tpr_1pct_fpr')):>8} "
            f"{_fmt(r.get('tpr_5pct_fpr')):>8} "
            f"{_fmt(r.get('f1')):>7} "
            f"{_fmt(r.get('fpr')):>7} "
            f"{_fmt(r.get('p50_ms'), 1):>8} "
            f"{_fmt(r.get('p95_ms'), 1):>8}  "
            f"{r.get('status')}"
        )

    print(f"\n=== Per-Stratum Test Breakdown (N={n_test}, Recall / TPR@5%FPR) ===")
    for model_name, strats in strata_summary.items():
        parts = [
            f"{s}: rec={m['recall']:.3f}, tpr@5%={m['tpr_5pct_fpr']:.3f} (n={m['pos_count']})"
            for s, m in strats.items()
        ]
        print(f"  {model_name:<22} -> " + " | ".join(parts))

    print("\n=== Chunk-Level & Calibration Summary (validation only — NOT test) ===")
    chunk_val = val_only.get("chunk_val")
    if isinstance(chunk_val, dict):
        print(
            f"  chunk_val (validation only, n={chunk_val.get('rows')}): "
            f"F1={chunk_val.get('f1')}, ROC-AUC={chunk_val.get('roc_auc')}"
        )
    page_val = val_only.get("page_val_calibration")
    if isinstance(page_val, dict):
        print(
            f"  bs_val calibration (validation only, n={page_val.get('val_pages')}): "
            f"T={page_val.get('temperature')}, "
            f"ECE={page_val.get('ece_before')} -> {page_val.get('ece_after')}, "
            f"NLL={page_val.get('nll_before')} -> {page_val.get('nll_after')}, "
            f"thr@5%FPR={page_val.get('threshold_fpr_5pct')}"
        )


def main() -> None:
    parser = argparse.ArgumentParser(description="Evaluate AgentGuard detector vs baselines.")
    parser.add_argument("--splits-dir", type=Path, default=Path("data/splits"))
    parser.add_argument("--model-dir", type=Path, default=Path("models/detector"))
    parser.add_argument("--output-dir", type=Path, default=Path("eval/results"))
    parser.add_argument("--limit", type=int, default=None)
    parser.add_argument("--no-protectai", action="store_true")
    args = parser.parse_args()

    evaluate_models(
        args.splits_dir,
        args.model_dir,
        args.output_dir,
        limit=args.limit,
        include_protectai=not args.no_protectai,
    )


if __name__ == "__main__":
    main()
