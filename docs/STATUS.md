# AgentGuard v2 — STATUS

Updated after every PLAN item: item id, 2-line result, key numbers, commit hash.
Newest first.

| Item | Result | Key numbers | Commit |
|------|--------|-------------|--------|
| E0 | `scripts/check_env.sh` detects Ollama on 11434/11435, pulls missing `qwen2.5:3b`/`7b`, prints the host. All policy/critic/agent/eval code now resolves the endpoint through `core/llm_env.ollama_host()` (`OLLAMA_HOST` > `AGENTGUARD_OLLAMA_URL` > default). Script run: 11434 reachable but empty, 11435 has both models, so it printed `OLLAMA_HOST=http://127.0.0.1:11435`; 9 new env-resolver tests. | 2 servers detected; 2/2 models present on 11435; 122 tests pass | _this commit_ |
| A/B/C | AGENTS.md now has autonomy + nohup background-run rules (no phase-prompt line); `docs/PLAN.md` checklist and this STATUS log created. | — | `42fa14a` |
