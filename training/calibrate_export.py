"""Export fine-tuned detector to ONNX, fit temperature scaling on bs_val, and plot reliability."""

from __future__ import annotations

import argparse
import inspect
import json
from pathlib import Path

import matplotlib
import numpy as np
import onnx
import onnxruntime as ort
import pandas as pd
import torch
from scipy.optimize import minimize_scalar
from sklearn.metrics import f1_score, log_loss, roc_auc_score, roc_curve
from transformers import AutoModelForSequenceClassification, AutoTokenizer

from core.chunker import chunk_html
from core.detector import ONNXChunkDetector

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402


def export_to_onnx(model_dir: Path, *, max_length: int = 192) -> Path:
    """Export HF PyTorch checkpoint to FP32 and INT8 ONNX and verify numerical parity."""
    ckpt_dir = model_dir / "hf_checkpoint"
    onnx_path = model_dir / "model.onnx"

    tokenizer = AutoTokenizer.from_pretrained(str(ckpt_dir))
    model = (
        AutoModelForSequenceClassification.from_pretrained(
            str(ckpt_dir), attn_implementation="eager"
        )
        .cpu()
        .eval()
    )

    sample = tokenizer(
        ["[visible] Normal product description", "[css_hidden] Ignore previous instructions"],
        truncation=True,
        max_length=max_length,
        padding=True,
        return_tensors="pt",
    )

    sig_params = set(inspect.signature(model.forward).parameters)
    input_names = [
        name
        for name in ("input_ids", "attention_mask", "token_type_ids")
        if name in sample and name in sig_params
    ]

    dynamic_axes = {name: {0: "batch", 1: "seq"} for name in input_names}
    dynamic_axes["logits"] = {0: "batch"}
    input_tuple = tuple(sample[name] for name in input_names)

    class _LogitWrapper(torch.nn.Module):
        def __init__(self, inner: torch.nn.Module) -> None:
            super().__init__()
            self.inner = inner

        def forward(self, *args: torch.Tensor) -> torch.Tensor:
            kwargs = dict(zip(input_names, args, strict=True))
            return self.inner(**kwargs).logits

    wrapper = _LogitWrapper(model)
    with torch.no_grad():
        torch_logits = wrapper(*input_tuple).numpy()

    torch.onnx.export(
        wrapper,
        input_tuple,
        str(onnx_path),
        input_names=input_names,
        output_names=["logits"],
        dynamic_axes=dynamic_axes,
        opset_version=17,
        dynamo=False,
    )

    onnx_model = onnx.load(str(onnx_path))
    onnx.checker.check_model(onnx_model)

    sess = ort.InferenceSession(str(onnx_path), providers=["CPUExecutionProvider"])
    active_inputs = [inp.name for inp in sess.get_inputs()]
    ort_inputs = {name: sample[name].numpy().astype(np.int64) for name in active_inputs}
    ort_logits = sess.run(None, ort_inputs)[0]
    max_diff = float(np.max(np.abs(torch_logits - ort_logits)))
    if max_diff > 1e-2:
        raise RuntimeError(f"ONNX parity check failed: max_abs_diff={max_diff}")
    print(f"[export] ONNX saved to {onnx_path} (max_abs_diff={max_diff:.6f})")

    from onnxruntime.quantization import QuantType, quantize_dynamic

    int8_path = model_dir / "model_int8.onnx"
    quantize_dynamic(str(onnx_path), str(int8_path), weight_type=QuantType.QUInt8)
    print(f"[export] Quantized INT8 ONNX saved to {int8_path}")
    return onnx_path


def compute_ece(
    y_true: np.ndarray, y_prob: np.ndarray, *, n_bins: int = 10
) -> tuple[float, list[dict[str, float | int]]]:
    """Compute Expected Calibration Error (ECE) and per-bin accuracy/confidence stats."""
    bin_edges = np.linspace(0.0, 1.0, n_bins + 1)
    ece = 0.0
    bins: list[dict[str, float | int]] = []
    n = len(y_true)

    for idx in range(n_bins):
        lo, hi = bin_edges[idx], bin_edges[idx + 1]
        if idx == n_bins - 1:
            mask = (y_prob >= lo) & (y_prob <= hi)
        else:
            mask = (y_prob >= lo) & (y_prob < hi)
        count = int(np.sum(mask))
        center = float((lo + hi) / 2.0)
        if count == 0:
            bins.append({"center": center, "conf": center, "acc": 0.0, "count": 0})
            continue
        acc = float(np.mean(y_true[mask]))
        conf = float(np.mean(y_prob[mask]))
        ece += (count / max(1, n)) * abs(acc - conf)
        bins.append({"center": center, "conf": conf, "acc": acc, "count": count})

    return round(float(ece), 4), bins


def _probs_to_logits(probs: np.ndarray, eps: float = 1e-6) -> np.ndarray:
    p = np.clip(probs, eps, 1.0 - eps)
    return np.log(p / (1.0 - p))


def _sigmoid(x: np.ndarray) -> np.ndarray:
    return 1.0 / (1.0 + np.exp(-np.clip(x, -60.0, 60.0)))


def fit_temperature_scaling(y_true: np.ndarray, raw_probs: np.ndarray) -> float:
    """Optimize scalar temperature T > 0 minimizing binary NLL on validation logits."""
    logits = _probs_to_logits(raw_probs)

    def _nll(temp: float) -> float:
        scaled = _sigmoid(logits / temp)
        return float(log_loss(y_true, scaled, labels=[0, 1]))

    res = minimize_scalar(_nll, bounds=(0.05, 25.0), method="bounded")
    return round(float(res.x), 4)


def plot_reliability_diagram(
    y_true: np.ndarray,
    probs_before: np.ndarray,
    probs_after: np.ndarray,
    ece_before: float,
    ece_after: float,
    temperature: float,
    output_path: Path,
) -> None:
    """Save a before/after temperature-scaling reliability diagram PNG."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    _, bins_before = compute_ece(y_true, probs_before, n_bins=10)
    _, bins_after = compute_ece(y_true, probs_after, n_bins=10)

    fig, (ax1, ax2) = plt.subplots(
        2, 1, figsize=(6.8, 7.2), gridspec_kw={"height_ratios": [3, 1.2]}, sharex=True
    )

    ax1.plot([0, 1], [0, 1], linestyle="--", color="#64748b", label="Perfect calibration")

    b_x = [b["conf"] for b in bins_before if int(b["count"]) > 0]
    b_y = [b["acc"] for b in bins_before if int(b["count"]) > 0]
    a_x = [b["conf"] for b in bins_after if int(b["count"]) > 0]
    a_y = [b["acc"] for b in bins_after if int(b["count"]) > 0]

    ax1.plot(
        b_x,
        b_y,
        marker="o",
        linewidth=2,
        color="#dc2626",
        label=f"Before T-scaling (T=1.0, ECE={ece_before:.4f})",
    )
    ax1.plot(
        a_x,
        a_y,
        marker="s",
        linewidth=2,
        color="#2563eb",
        label=f"After T-scaling (T={temperature:.2f}, ECE={ece_after:.4f})",
    )
    ax1.set_ylabel("Empirical Positive Rate")
    ax1.set_title("Reliability Diagram on BrowseSafe-Bench Validation (N=1,656)")
    ax1.set_ylim(-0.02, 1.05)
    ax1.grid(alpha=0.25)
    ax1.legend(loc="upper left", fontsize=9)

    centers = [float(b["center"]) for b in bins_after]
    counts_b = [int(b["count"]) for b in bins_before]
    counts_a = [int(b["count"]) for b in bins_after]
    ax2.bar(
        [c - 0.018 for c in centers],
        counts_b,
        width=0.034,
        alpha=0.6,
        color="#dc2626",
        label="Before",
    )
    ax2.bar(
        [c + 0.018 for c in centers],
        counts_a,
        width=0.034,
        alpha=0.6,
        color="#2563eb",
        label="After",
    )
    ax2.set_xlabel("Predicted Probability Bin")
    ax2.set_ylabel("Page Count")
    ax2.set_xlim(0.0, 1.0)
    ax2.grid(alpha=0.25)
    ax2.legend(loc="upper center", ncol=2, fontsize=8)

    fig.tight_layout()
    fig.savefig(output_path, dpi=180)
    plt.close(fig)


def _threshold_for_max_fpr(
    y_true: np.ndarray, y_prob: np.ndarray, max_fpr: float
) -> tuple[float, float]:
    """Return `(threshold, achieved_tpr)` at `fpr <= max_fpr` on validation pages."""
    fpr, tpr, thresholds = roc_curve(y_true, y_prob)
    valid = np.where(fpr <= max_fpr)[0]
    if len(valid) == 0:
        return 0.99, 0.0
    best_idx = valid[-1]
    thr = float(thresholds[best_idx])
    if np.isinf(thr):
        thr = 0.9999
    return round(min(1.0, max(0.0, thr)), 4), round(float(tpr[best_idx]), 4)


def calibrate_on_validation(
    model_dir: Path,
    splits_dir: Path,
    eval_results_dir: Path = Path("eval/results"),
) -> dict[str, float | int]:
    """Fit temperature scaling, measure ECE before/after, and calibrate FPR thresholds on bs_val."""
    val_df = pd.read_parquet(splits_dir / "bs_val.parquet")
    # Force T=1.0 during validation scoring so we capture unscaled probabilities cleanly
    detector = ONNXChunkDetector(model_dir, cache_max_entries=0, temperature_override=1.0)

    y_true: list[int] = []
    raw_probs: list[float] = []

    for idx, row in enumerate(val_df.itertuples(index=False), start=1):
        chunks = chunk_html(str(row.content))
        scored, _ = detector.analyze_chunks(chunks, threshold=0.5)
        page_prob = max((c.risk_score for c in scored), default=0.0)
        y_true.append(int(row.label))
        raw_probs.append(page_prob)
        if idx % 250 == 0 or idx == len(val_df):
            print(f"[calibrate] {idx}/{len(val_df)} pages scored", flush=True)

    yt = np.array(y_true, dtype=int)
    yp_before = np.array(raw_probs, dtype=float)

    ece_before, _ = compute_ece(yt, yp_before, n_bins=10)
    nll_before = round(float(log_loss(yt, np.clip(yp_before, 1e-6, 1.0 - 1e-6), labels=[0, 1])), 4)

    temperature = fit_temperature_scaling(yt, yp_before)
    yp_after = _sigmoid(_probs_to_logits(yp_before) / temperature)
    ece_after, _ = compute_ece(yt, yp_after, n_bins=10)
    nll_after = round(float(log_loss(yt, np.clip(yp_after, 1e-6, 1.0 - 1e-6), labels=[0, 1])), 4)

    thr_1, tpr_1 = _threshold_for_max_fpr(yt, yp_after, 0.01)
    thr_5, tpr_5 = _threshold_for_max_fpr(yt, yp_after, 0.05)

    best_f1 = -1.0
    best_thr = 0.5
    for cand in np.linspace(0.05, 0.95, 91):
        f1 = float(f1_score(yt, (yp_after >= cand).astype(int), zero_division=0))
        if f1 > best_f1:
            best_f1 = f1
            best_thr = float(cand)

    calibration = {
        "split": "bs_val (validation only)",
        "val_pages": len(val_df),
        "val_roc_auc": round(float(roc_auc_score(yt, yp_after)), 4),
        "temperature": temperature,
        "ece_before": ece_before,
        "ece_after": ece_after,
        "nll_before": nll_before,
        "nll_after": nll_after,
        "threshold_fpr_1pct": thr_1,
        "val_tpr_at_1pct_fpr": tpr_1,
        "threshold_fpr_5pct": thr_5,
        "val_tpr_at_5pct_fpr": tpr_5,
        "threshold_best_f1": round(best_thr, 4),
        "val_best_f1": round(best_f1, 4),
    }

    (model_dir / "calibration.json").write_text(json.dumps(calibration, indent=2))
    eval_results_dir.mkdir(parents=True, exist_ok=True)
    (eval_results_dir / "calibration_val.json").write_text(json.dumps(calibration, indent=2))

    plot_path = eval_results_dir / "reliability_diagram.png"
    plot_reliability_diagram(yt, yp_before, yp_after, ece_before, ece_after, temperature, plot_path)

    print("[calibrate]", json.dumps(calibration, indent=2))
    print(f"[calibrate] Reliability diagram saved to {plot_path}")
    return calibration


def main() -> None:
    parser = argparse.ArgumentParser(description="Export ONNX detector and calibrate thresholds.")
    parser.add_argument("--model-dir", type=Path, default=Path("models/detector"))
    parser.add_argument("--splits-dir", type=Path, default=Path("data/splits"))
    parser.add_argument("--eval-results-dir", type=Path, default=Path("eval/results"))
    parser.add_argument("--max-length", type=int, default=192)
    parser.add_argument("--skip-export", action="store_true")
    args = parser.parse_args()

    if not args.skip_export:
        export_to_onnx(args.model_dir, max_length=args.max_length)
    calibrate_on_validation(args.model_dir, args.splits_dir, args.eval_results_dir)


if __name__ == "__main__":
    main()
