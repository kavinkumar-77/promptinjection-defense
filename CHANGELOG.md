# Changelog

## Phase 2 — Detector Training & Benchmark (2026-12-01)
- Added `training/augment.py` with seeded robustness augmentations (distractor DOM elements, visible-text disguise, lexical paraphrase, multilingual framing).
- Added `training/dataset_prep.py` combining `perplexity-ai/browsesafe-bench` (85/15 train/val split + untouched `3,680`-page test split), `xTRam1/safe-guard-prompt-injection`, and `deepset/prompt-injections` into `30,837` chunk-level training rows (`3,427` chunk val rows).
- Added `training/train_detector.py` fine-tuning `distilbert/distilbert-base-multilingual-cased` on RTX 4050 (`val_f1 = 0.9426`, `val_roc_auc = 0.9906`).
- Added `training/calibrate_export.py` exporting ONNX (`max_abs_diff = 1e-6`), dynamic INT8 ONNX quantization, and FPR threshold calibration on `1,656` `bs_val` pages (`val_roc_auc = 0.8707`, `threshold_fpr_5pct = 0.9990`).
- Extended `core/detector.py` with `ONNXChunkDetector` (length-bucketed batching, block pre-screening + chunk drill-down, CUDA/INT8 support), `HFClassifierDetector`, and `EnsembleDetector`.
- Added `eval/eval_detector.py` and `make eval-detector` benchmarking `no_detector`, `rule_baseline`, `protectai_deberta_v2`, `agentguard_onnx` (`ROC-AUC = 0.8787`, `TPR@5%FPR = 0.7385`, `F1 = 0.8298`, `p50 = 80.1 ms`), and `ensemble` on all `3,680` `bs_test` pages.
- Added Phase 2 unit tests in `tests/test_training_and_eval.py`.

## Phase 1 — Core Pipeline (2026-12-01)
- Added `core/schemas.py` with Pydantic v2 models (`SourceType`, `EvidenceSpan`, `TextChunk`, `AnalyzeRequest`, `AnalyzeResponse`).
- Added `core/preprocessor.py` with entity decoding, zero-width/bidi/Unicode-tag removal, NFKC normalization, AI mimicry marker stripping, and exact raw character-offset provenance tracking.
- Added `core/chunker.py` with streaming HTML/DOM chunking across all 11 source types (`visible`, `css_hidden`, `offscreen`, `alt`, `aria`, `title`, `meta`, `comment`, `attribute`, `url_fragment`, `iframe_origin`), CSS `<style>` + inline hiding detection, recursive `iframe srcdoc` parsing, and exact source offsets.
- Added `core/detector.py` with `BaseDetector` interface, `RuleBasedDetector` baseline, span-level evidence mapping, and bounded LRU content-hash caching.
- Added `api/db.py`, `api/audit.py`, and `api/main.py` providing SQLite (`SQLModel`) audit storage and `GET /health`, `POST /analyze`, `GET /events`, `GET /events/{event_id}`.
- Added 17 unit & integration tests across `tests/` covering every hiding technique and `/analyze` offset/audit behavior.
- Added `docs/threat_model.md`, `docs/decisions.md`, `README.md`, `Makefile`, and automated GitHub commit/push scripts.
