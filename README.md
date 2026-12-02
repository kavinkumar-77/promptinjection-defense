# AgentGuard v2 — Real-World Browser-Agent Defense

AgentGuard v2 is an open, free defense layer for AI browser agents featuring:
1. **Task-Scoped Policy Compiler** (compiled from the trusted user task only, globally clamped).
2. **Chunk-Level Provenance Taint -> Argument-Level Gate** (tracks text chunks by DOM source type and offsets).
3. **Risk-Tiered Critic** (deterministic fast-path + model critic seeing task/policy/action metadata only on medium/high-risk actions).

## Status
- **Phase 1 (Complete):** Preprocessor, DOM/URL chunker (`11` source types with exact character offsets), rule-based detector baseline with content-hash LRU cache, FastAPI `/analyze` + `/events` endpoints, SQLite (`SQLModel`) audit log, and automated tests.
- **Phase 2 (Complete):** Public dataset preparation (`perplexity-ai/browsesafe-bench`, `xTRam1/safe-guard-prompt-injection`, `deepset/prompt-injections`) with distractor/visible-disguise/paraphrase/multilingual augmentations, fine-tuned `distilbert-base-multilingual-cased` chunk detector, ONNX FP32 + INT8 export, temperature scaling + FPR threshold calibration on `bs_val`, and `make eval-detector` benchmark on `bs_test` (`3,680` pages).
- **Phase 3, 3.5, 3.6, 3.7 & 3.8 (Complete):** Task-Scoped Policy Compiler (`core/policy/`) compiled strictly from trusted `(task, start_url)` via templates + JSON-schema Ollama (`qwen2.5:3b` on GPU) / Gemini path with fallback, hardened exact-origin parser (`origins.py`), configurable `strict`/`balanced`/`permissive` policy modes (`clamp.py`), `POST /policy/compile` + SQLite `PolicyRecord` persistence, 35-task **template self-consistency** suite (`not a utility result`), independent 60-task **author-labeled (pending review)** held-out dev/test evaluation (`make eval-policy`), 3-iteration dev-only prompt tuning (`docs/prompts/`), and frozen `heldout_test` comparison (`template` vs `llm` vs `template+llm_fallback`).
- **Phase 4 & 4.5 (Complete):** Action Gate + Risk-Tiered Critic (`core/gate/`): metadata-based pre-gate action classification (`classify.py`), chunk provenance taint tracking (`taint.py`), deterministic Layer A rules (`R01`–`R09`) with URL-query sensitive scanning, redirect/shortener escalation, punycode guards, and policy-miss escalation, metadata-only Layer B `ActionCritic` (`qwen2.5:3b` via Ollama, failing closed as `"critic: fail-closed fallback, no LLM"`), default-deny timed confirmations (`confirmation.py`), SQLite-backed FastAPI endpoints (`/gate/session`, `/gate/check`, `/confirmations*`), 4-variant critic ablation (`make eval-gate`), and 16 hard adversarial traces (`68.8%` caught, remaining misses documented in [docs/limitations.md](docs/limitations.md)).
- **Phase 5 (Complete):** Real MCP Security Proxy (`proxy/`, entrypoint `agentguard-proxy` / `python -m proxy`) wrapping `@playwright/mcp` over stdio with out-of-band task/policy & confirmation channels, dynamic `tools/list` passthrough, unmapped & arbitrary-code (`browser_evaluate`, `browser_run_code`, `browser_file_upload`) HIGH-RISK gating, snapshot chunking/redaction/spotlight wrapping (`<<<AGENTGUARD_UNTRUSTED_DATA>>>`), `[ref=...]` element metadata caching, mock + real Playwright MCP + BrowseSafe-Bench integration tests (`112 passed`), and measured `0.631 ms` p50 fast-path guard + `0.503 ms` detector overhead vs `27.948 ms` p50 Playwright latency ([docs/usage.md](docs/usage.md)).

## Quickstart
```bash
# Detect the local Ollama server (11434/11435), pull qwen2.5:3b/7b if missing,
# and print the OLLAMA_HOST that every eval/proxy script shares
bash scripts/check_env.sh
export OLLAMA_HOST=http://127.0.0.1:11435   # value printed by the script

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

# Phase 3 / 3.5: Held-out dev/test & template self-consistency policy evaluation + mode sweep
make eval-policy
make sweep-policy

# Phase 4: Action Gate & Critic trace evaluation
make eval-gate

# Phase 5: Real MCP proxy overhead check
.venv/bin/python -m eval.eval_proxy_overhead

# Phase 6: Snapshot detection (300 pages) & real-agent utility/security evals
.venv/bin/python -m eval.eval_snapshot_detector
.venv/bin/python -m eval.agent_harness
make eval-agent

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
- `core/` — Preprocessor, DOM chunker, rule/ONNX/HF/ensemble detectors, schemas, `core/policy/` (Task-Scoped Policy Compiler), and `core/gate/` (Action Gate, Taint Tracker, Risk-Tiered Critic)
- `api/` — FastAPI app (`/analyze`, `/policy/compile`, `/gate/session`, `/gate/check`, `/confirmations`), SQLModel database (`ScanEvent`, `ChunkRecord`, `PolicyRecord`, `GateSessionRecord`, `GateDecisionRecord`, `ConfirmationRecord`), audit log queries
- `training/` — Public dataset prep, robustness augmentations, encoder fine-tuning, ONNX export & FPR calibration
- `eval/` — Reproducible `eval_detector.py` benchmark runner and real `eval/results/` outputs
- `tests/` — Pytest unit and API integration tests
- `docs/` — Threat model (`docs/threat_model.md`) and design decisions (`docs/decisions.md`)
- `scripts/` — GitHub setup and test-gated auto-commit/push automation
