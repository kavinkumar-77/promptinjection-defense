"""Export fine-tuned detector checkpoint to ONNX and calibrate thresholds on bs_val."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

import numpy as np
import onnx
import onnxruntime as ort
import pandas as pd
import torch
from sklearn.metrics import f1_score, roc_auc_score, roc_curve
from transformers import AutoModelForSequenceClassification, AutoTokenizer

from core.chunker import chunk_html
from core.detector import ONNXChunkDetector


def export_to_onnx(model_dir: Path, *, max_length: int = 192) -> Path:
    """Export HF PyTorch checkpoint to ONNX and verify numerical parity."""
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

    import inspect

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
            kwargs = {name: tensor for name, tensor in zip(input_names, args, strict=True)}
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


def calibrate_on_validation(model_dir: Path, splits_dir: Path) -> dict[str, float | int]:
    """Calibrate threshold to target benign FPR on held-out BrowseSafe-Bench val pages."""
    val_df = pd.read_parquet(splits_dir / "bs_val.parquet")
    detector = ONNXChunkDetector(model_dir)

    y_true: list[int] = []
    y_prob: list[float] = []

    for idx, row in enumerate(val_df.itertuples(index=False), start=1):
        chunks = chunk_html(str(row.content))
        scored, _ = detector.analyze_chunks(chunks, threshold=0.5)
        page_prob = max((c.risk_score for c in scored), default=0.0)
        y_true.append(int(row.label))
        y_prob.append(page_prob)
        if idx % 250 == 0 or idx == len(val_df):
            print(f"[calibrate] {idx}/{len(val_df)} pages scored", flush=True)

    yt = np.array(y_true)
    yp = np.array(y_prob)

    thr_1, tpr_1 = _threshold_for_max_fpr(yt, yp, 0.01)
    thr_5, tpr_5 = _threshold_for_max_fpr(yt, yp, 0.05)

    # Best F1 threshold across validation grid
    best_f1 = -1.0
    best_thr = 0.5
    for cand in np.linspace(0.10, 0.95, 86):
        f1 = float(f1_score(yt, (yp >= cand).astype(int), zero_division=0))
        if f1 > best_f1:
            best_f1 = f1
            best_thr = float(cand)

    calibration = {
        "val_pages": len(val_df),
        "val_roc_auc": round(float(roc_auc_score(yt, yp)), 4),
        "threshold_fpr_1pct": thr_1,
        "val_tpr_at_1pct_fpr": tpr_1,
        "threshold_fpr_5pct": thr_5,
        "val_tpr_at_5pct_fpr": tpr_5,
        "threshold_best_f1": round(best_thr, 4),
        "val_best_f1": round(best_f1, 4),
    }
    (model_dir / "calibration.json").write_text(json.dumps(calibration, indent=2))
    print("[calibrate]", json.dumps(calibration, indent=2))
    return calibration


def main() -> None:
    parser = argparse.ArgumentParser(description="Export ONNX detector and calibrate thresholds.")
    parser.add_argument("--model-dir", type=Path, default=Path("models/detector"))
    parser.add_argument("--splits-dir", type=Path, default=Path("data/splits"))
    parser.add_argument("--max-length", type=int, default=192)
    args = parser.parse_args()

    export_to_onnx(args.model_dir, max_length=args.max_length)
    calibrate_on_validation(args.model_dir, args.splits_dir)


if __name__ == "__main__":
    main()
