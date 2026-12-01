# AgentGuard v2 — Real-World Browser-Agent Defense

AgentGuard v2 is an open, free defense layer for AI browser agents featuring:
1. **Task-Scoped Policy Compiler** (compiled from the trusted user task only, globally clamped).
2. **Chunk-Level Provenance Taint -> Argument-Level Gate** (tracks text chunks by DOM source type and offsets).
3. **Risk-Tiered Critic** (deterministic fast-path + model critic seeing task/policy/action metadata only on medium/high-risk actions).

## Status
- **Phase 1 (Complete):** Preprocessor, DOM/URL chunker (`11` source types with exact character offsets), rule-based detector baseline with content-hash LRU cache, FastAPI `/analyze` + `/events` endpoints, SQLite (`SQLModel`) audit log, and automated tests.
- **Phase 2 (Complete):** Public dataset preparation (`perplexity-ai/browsesafe-bench`, `xTRam1/safe-guard-prompt-injection`, `deepset/prompt-injections`) with distractor/visible-disguise/paraphrase/multilingual augmentations, fine-tuned `distilbert-base-multilingual-cased` chunk detector, ONNX FP32 + INT8 export, FPR threshold calibration on `bs_val`, and `make eval-detector` benchmark on `bs_test` (`3,680` pages).

## Quickstart
```bash
# Run unit and integration tests
make test

# Run linter and formatter check
make lint

# Phase 2: dataset prep, detector training, ONNX export/calibration, benchmark
make prep-data
make train-detector
make calibrate-export
make eval-detector

# Optional: include gated Meta Prompt Guard 2 in eval-detector (after HF license acceptance)
export HF_TOKEN=hf_...
make eval-detector

# Start the FastAPI audit & analysis service
make api
```

## GitHub Tracking & Automated Committing
1. Create a GitHub repository (empty, without README/gitignore).
2. Connect the remote and push existing commits (installs the auto-push `post-commit` hook):
   ```bash
   bash scripts/setup-github.sh git@github.com:<your-username>/agentguard.git
   # or HTTPS:
   bash scripts/setup-github.sh https://github.com/<your-username>/agentguard.git
   ```
3. Commit and auto-push future changes (runs `pytest` and `ruff check` first):
   ```bash
   make commit MSG="your commit message"
   ```

## Repository Structure
- `core/` — Preprocessor, DOM chunker, rule/ONNX/HF/ensemble detectors, schemas
- `api/` — FastAPI app, SQLModel database, audit log queries
- `training/` — Public dataset prep, robustness augmentations, encoder fine-tuning, ONNX export & FPR calibration
- `eval/` — Reproducible `eval_detector.py` benchmark runner and real `eval/results/` outputs
- `tests/` — Pytest unit and API integration tests
- `docs/` — Threat model (`docs/threat_model.md`) and design decisions (`docs/decisions.md`)
- `scripts/` — GitHub setup and test-gated auto-commit/push automation
