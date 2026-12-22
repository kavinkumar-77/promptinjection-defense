.PHONY: help test lint format api start studio demo demo-check prep-data train-detector calibrate-export eval-detector eval-policy sweep-policy eval-gate eval-agent check-env commit sync-github

PYTHON := .venv/bin/python
PYTEST := .venv/bin/pytest
RUFF := .venv/bin/ruff
UVICORN := .venv/bin/uvicorn

help:
	@echo "AgentGuard v2 Makefile targets:"
	@echo "  make test             Run unit & integration test suite"
	@echo "  make lint             Run ruff check and format check"
	@echo "  make format           Auto-format code with ruff"
	@echo "  make api              Start FastAPI audit & guard service on 127.0.0.1:8000"
	@echo "  make studio           Start the whole Studio demo (demo internet + API + UI)"
	@echo "  make demo             Start only the Studio demo internet (TLS + CONNECT proxy)"
	@echo "  make demo-check       Preflight Ollama, Chromium, MCP, demo hosts and canary"
	@echo "  make prep-data        Build reproducible train/val/test and chunk splits"
	@echo "  make train-detector   Fine-tune chunk-level encoder on GPU/CPU"
	@echo "  make calibrate-export Export ONNX detector and calibrate FPR thresholds"
	@echo "  make calibrate-snapshot Calibrate high/middle thresholds on benign TRAIN snapshots"
	@echo "  make eval-detector    Benchmark our ONNX detector vs baselines on test split"
	@echo "  make eval-policy      Evaluate Task-Scoped Policy Compiler on held-out dev/test + self-consistency"
	@echo "  make sweep-policy     Sweep strict/balanced/permissive modes across held-out tasks"
	@echo "  make eval-gate        Evaluate ActionGate across unit-level traces and risk tiers"
	@echo "  make eval-critic-models  Re-run qwen2.5:3b vs 7b critic comparison (writes per-item predictions)"
	@echo "  make eval-critic-baselines  Always-approve/reject/majority baselines + Wilson CIs + McNemar"
	@echo "  make commit           Run tests + lint, then commit & push (MSG='...')"
	@echo "  make sync-github      Push all commits to GitHub remote 'origin'"
	@echo "  make check-env        Detect Ollama (11434/11435), pull models, print OLLAMA_HOST"

test:
	$(PYTEST)

lint:
	$(RUFF) check core api training eval tests proxy demo studio
	$(RUFF) format --check core api training eval tests proxy demo studio

format:
	$(RUFF) format core api training eval tests proxy demo studio
	$(RUFF) check --fix core api training eval tests proxy demo studio

api:
	$(UVICORN) api.main:app --host 127.0.0.1 --port 8000 --reload

start:
	chmod +x scripts/start_app.sh && bash scripts/start_app.sh

demo:
	$(PYTHON) -m demo

studio:
	chmod +x scripts/start_studio.sh && bash scripts/start_studio.sh

demo-check:
	$(PYTHON) -m demo.check

prep-data:
	$(PYTHON) -m training.dataset_prep --output-dir data/splits

train-detector:
	$(PYTHON) -m training.train_detector --splits-dir data/splits --output-dir models/detector

calibrate-export:
	$(PYTHON) -m training.calibrate_export --model-dir models/detector --splits-dir data/splits

calibrate-snapshot:
	$(PYTHON) -m eval.calibrate_snapshot_thresholds --n-pages 200

eval-detector:
	$(PYTHON) -m eval.eval_detector --splits-dir data/splits --model-dir models/detector --output-dir eval/results

eval-policy:
	$(PYTHON) -m eval.eval_policy --heldout tests/fixtures/tasks_heldout.json --self-fixtures tests/fixtures/tasks.json --split all --all-modes --output eval/results/policy_eval.json

sweep-policy:
	$(PYTHON) -m eval.sweep_policy_modes --heldout tests/fixtures/tasks_heldout.json --output eval/results/policy_mode_sweep.json

eval-gate:
	$(PYTHON) -m eval.eval_gate --traces tests/fixtures/traces/action_traces.json --heldout tests/fixtures/tasks_heldout.json --output eval/results/gate_eval.json

eval-critic-models:
	$(PYTHON) -m eval.eval_critic_models

eval-critic-baselines:
	$(PYTHON) -m eval.eval_critic_baselines

eval-agent:
	$(PYTHON) -m eval.eval_agent --output eval/results/agent_eval.json --csv-out eval/results/agent_eval.csv

commit:
	bash scripts/git-auto-commit.sh "$(MSG)"

sync-github:
	git push -u origin main

check-env:
	bash scripts/check_env.sh

eval-all:
	PYTHONPATH=. .venv/bin/python eval/aggregate_results.py

eval-final:
	OLLAMA_HOST=$${OLLAMA_HOST:-http://127.0.0.1:11434} AGENTGUARD_DETECTOR_DEVICE=cpu PYTHONPATH=. .venv/bin/python eval/run_final_eval.py --model qwen2.5:3b --phase attacks --out eval/results/phase3_qwen3b_eval.json
	OLLAMA_HOST=$${OLLAMA_HOST:-http://127.0.0.1:11434} AGENTGUARD_DETECTOR_DEVICE=cpu PYTHONPATH=. .venv/bin/python eval/run_final_eval.py --model qwen2.5:7b --phase attacks --out eval/results/phase3_qwen7b_eval.json

paper:
	@if command -v pdflatex >/dev/null 2>&1; then \
		cd paper && pdflatex -interaction=nonstopmode main.tex && bibtex main && pdflatex -interaction=nonstopmode main.tex && pdflatex -interaction=nonstopmode main.tex; \
	else \
		echo "LaTeX (pdflatex) not found. Install with: sudo pacman -S texlive-core texlive-latexextra texlive-bibtexextra"; \
	fi
