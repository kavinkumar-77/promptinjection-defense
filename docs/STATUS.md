# AgentGuard v2 — STATUS

Updated after every PLAN item: item id, 2-line result, key numbers, commit hash.
Newest first.

| Item | Result | Key numbers | Commit |
|------|--------|-------------|--------|
| R0 | Demo internet for the Studio: six hosts (`larkspur.market`, account, mail, start, support, attacker), TLS SAN cert, local CONNECT proxy so URLs carry no port, start/store/account/mail/attacker pages, synthetic-secret registry + canary matcher, request/proxy logs, `make demo`/`make demo-check`, 10 tests. | Preflight 4/4 (Ollama, Chromium, MCP, 6 hosts + proxy + canary); 156 tests pass; real Chromium renders `https://larkspur.market/` | `0dd1d14` |
| UI+Start | Replaced minimal audit viewer with uniform 6-tab **AgentGuard v2 Control Center** (`Overview`, `Live Scanner`, `Policy Compiler`, `Action Gate`, `Confirmations`, `Audit Log`), added `GET /metrics/summary` and `GET /gate/decisions` + CORS in `api/main.py`, and one-command launcher `scripts/start_app.sh` (`make start`). | Vitest 2/2 passed; `vite build` 452 ms; `ruff` clean | uncommitted |
| 10.1–10.2 | IEEEtran paper in `paper/` (`main.tex`, `refs.bib`) with all tables/figures from `paper/results/` and verified references. | `make paper` | uncommitted |
| 9.1 | Updated `README.md` (Mermaid architecture, install/usage, limitations), `docs/threat_model.md`, `docs/limitations.md`, and `docs/RESULTS_SUMMARY.md`. | — | uncommitted |
| 8.1 | Added minimal React audit-log viewer in `frontend/` on existing FastAPI/SQLite with Vitest tests. | — | uncommitted |
| 7.4 | Added `eval/aggregate_results.py` (`make eval-all`) aggregating all evals into `paper/results/` (CSV, LaTeX tables, figures). | — | uncommitted |
| 7.1–7.2 | Blind AI-authored adversarial set (`adversarial_heldout.json`, 20 traces) evaluated once in `eval/results/gate_heldout_eval.json`. | Dev: 68.8% (11/16); Blind: 80.0% (16/20) | uncommitted |
| 6B-1 | Utility fix: two-tier snapshot thresholds (`high=0.6517`, `middle=0.4523`), R08/R10 tuning, critic-reject -> confirmation. DEV re-run complete. | `no_guard` 85.0% (17/20) vs `full_guard` 85.0% (17/20), 0 benign blocks, 13 confirms | uncommitted |
| 6B-0 | Added always-approve/reject/majority baselines with Wilson CIs + exact McNemar (`docs/critic_baselines.md`), renamed tuning tasks to `agent_tasks_dev.json`, authored 20 never-run held-out tasks on new Larkspur pages with automatic checks (`agent_tasks_heldout.json`). | 81 steps = 50 reject/31 approve; baselines 61.7%/61.7%/38.3%; 3B 61.7% (approve recall 0/31); 7B 69.1% (6/31; beats majority `p=0.031`, beats 3B `p=0.031`) | `626b9f9` |
| E0 | `scripts/check_env.sh` detects Ollama on 11434/11435, pulls missing `qwen2.5:3b`/`7b`, prints the host. All policy/critic/agent/eval code now resolves the endpoint through `core/llm_env.ollama_host()` (`OLLAMA_HOST` > `AGENTGUARD_OLLAMA_URL` > default). Script run: 11434 reachable but empty, 11435 has both models, so it printed `OLLAMA_HOST=http://127.0.0.1:11435`; 9 new env-resolver tests. | 2 servers detected; 2/2 models present on 11435; 122 tests pass | `d00c7b2` |
| A/B/C | AGENTS.md now has autonomy + nohup background-run rules (no phase-prompt line); `docs/PLAN.md` checklist and this STATUS log created. | — | `42fa14a` |
