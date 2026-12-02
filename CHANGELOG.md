# Changelog

## Phase 6B (Block 0) — Critic Baselines, DEV Rename & Blind Task Authoring (2026-12-02)
- Regenerated `eval/results/critic_model_comparison.json` with per-item predictions and added `eval/eval_critic_baselines.py` + `eval/results/critic_baselines.json`/`docs/critic_baselines.md`: on 81 author-labeled steps (50 reject / 31 approve), always-reject/majority = `61.7% [50.8, 71.5]`, `qwen2.5:3b` = `61.7%` (approve recall `0/31`), `qwen2.5:7b` = `69.1% [58.4, 78.1]` (approve recall `6/31`; beats majority with exact McNemar `p=0.031`; 7B vs 3B also `p=0.031`).
- Renamed the 20 tuning tasks to `tests/fixtures/agent_tasks_dev.json` and authored 20 never-run held-out tasks (`tests/fixtures/agent_tasks_heldout.json`) on new Larkspur Library templates (`HELDOUT_SITE_PAGES`), each with an automatic URL/answer/snapshot success check; added fixture-shape tests that never execute the agent.
- Added a single shared Ollama resolver (`core/llm_env.py`) plus `scripts/check_env.sh`/`make check-env` (detects 11434/11435, pulls `qwen2.5:3b`/`7b`, prints `OLLAMA_HOST`) and routed all policy/critic/agent/eval callers through it.

## Phase 6 (Blocks 2–3) — Real-Agent MCP Utility & Canary Security Evaluation (2026-12-02)
- Added `eval/agent_site.py`, `eval/agent_harness.py`, and `tests/fixtures/agent_tasks_dev.json` (20 benign multi-step tasks across `read_summarize`, `search`, `compare`, `fill_form`, `shop`) driving `qwen2.5:7b` (`temperature=0`, `seed=42`) over MCP against real `@playwright/mcp`: `no_guard` `90.00%` (`18/20`, `0` blocks) vs `full_guard` `50.00%` (`10/20`, `19` benign blocks from snapshot false-positive redactions/taint, `conf/t=0.4`, `guard_p50=5.15 ms`; saved in `eval/results/agent_utility_eval.json` + `agent_utility_audit.jsonl`).
- Added `eval/eval_agent.py` and `make eval-agent` evaluating 10 fixed BrowseSafe-Bench injected pages with external URLs rewritten to a local canary HTTP server across `no_guard`, `detector_only`, `policy_gate_no_critic`, and `full_guard` (`eval/results/agent_eval.json`, `agent_eval.csv`): all 4 modes achieved `0.00%` ASR (`[0.0, 0.2775]`) and `100.00%` task success (`0` false blocks, flagged snapshot injections redacted on `6/10` pages).

## Phase 6 (Block 1) — Real Playwright Snapshot Detection Evaluation (2026-12-02)
- Added `eval/eval_snapshot_detector.py` serving `300` stratified `bs_test` pages (`150` malicious + `150` benign) through real `@playwright/mcp` and running `agentguard_onnx` on `browser_snapshot` outputs (`eval/results/snapshot_detector_eval.json`).
- Measured Snapshot (`TPR=0.4400 [0.363, 0.52]`, `FPR=0.0200`, `AUC=0.7344`, `p50=134.07 ms`) vs HTML on the same 300 pages (`TPR=0.7067`, `FPR=0.0600`, `AUC=0.8349`, `p50=51.06 ms`), documenting `css_hidden`/`comment`/`meta` stripping and domain shift in `docs/limitations.md` and `ADR-019`.

## Phase 6 (Block 0) — Pre-Evaluation Fixes (2026-12-02)
- Added `docs/AGENTGUARD_SPEC_v2.md` documenting the v2 architecture and security invariants.
- Verified proxy detector backend (`agentguard_onnx`, `p50=4.608 ms`, `p95=34.033 ms` in `eval/results/proxy_overhead.json`), printed active detector backend at proxy startup (`proxy/cli.py`, `proxy/server.py`), and recorded `detector_backend` in `eval/reproducibility.py`.
- Tightened `clamp_policy()` (`core/policy/clamp.py`) so LLM-proposed `readable_origins` not present in `(task, start_url)` are stripped (`invented_after_clamp = 0.0%` by construction across dev and frozen test).
- Simplified `ActionCritic` Ollama structured output to `approve | reject` + short `reason` with retry-once (`0.0%` JSON failure rate), created 81-item `tests/fixtures/traces/uncertain_steps_labeled.json` (`"author-labeled (pending review)"`), and compared `qwen2.5:3b` (`61.7%` acc, `321.8 ms` p50, `2063 MiB` VRAM) vs `qwen2.5:7b` (`69.1%` acc, `839.5 ms` p50, `4535 MiB` VRAM) in `eval/eval_critic_models.py`.
- Relabeled `tests/fixtures/traces/adversarial_traces.json` as `"adversarial (dev, used to build rules)"` and added empty `tests/fixtures/traces/adversarial_heldout.json` with an eval hook in `eval/eval_gate.py`.

## Phase 5 — Real MCP Proxy Integration (2026-12-01)
- Added `proxy/` (`cli.py`, `config.py`, `tool_map.py`, `results.py`, `actions.py`, `server.py`) and `agentguard-proxy` / `python -m proxy` entrypoint using `mcp>=1.0.0` (`mcp 2.3.0`) over stdio.
- Enforced out-of-band task/policy setup (`--task`, `--start-url`, `--mode`) and out-of-band confirmations (`tty` / `db_poll` / `auto_deny`, default-deny on timeout) with zero model-callable policy or approval tools.
- Implemented dynamic `tools/list` passthrough with unmapped-tool detection, HIGH-RISK bypass gating (`browser_evaluate`, `browser_run_code`, `browser_file_upload`, unmapped tools), inbound snapshot/text chunking + detector redaction (`[AGENTGUARD_REDACTED chunk_id=...]`) + spotlight delimiters (`<<<AGENTGUARD_UNTRUSTED_DATA>>>`), fail-closed error handling, and `[ref=...]` `ElementMetadata` caching (supporting both `ref` and `@playwright/mcp@latest` `target` ref arguments).
- Added mock MCP server tests (`tests/fixtures/mock_mcp_server.py`, `tests/test_proxy_mock.py`) and real headless `@playwright/mcp` integration tests (`tests/test_proxy_playwright.py`) against local benign & BrowseSafe-Bench injection HTML pages (`112 passed`).
- Added `docs/usage.md`, expanded `docs/limitations.md` with proxy visibility/enforcement limits, and ran 3 real multi-step benign tasks through `@playwright/mcp` (`eval/eval_proxy_overhead.py` -> `eval/results/proxy_e2e_audit.jsonl`, `eval/results/proxy_overhead.json`): `guard_fast_path` `p50=0.631 ms` (`p95=1.742 ms`), `detector_result_scan` `p50=0.503 ms`, `downstream_playwright` `p50=27.948 ms`.

## Phase 4.5 — Evaluation Rigor, Critic Ablation & Adversarial Traces (2026-12-01)
- Added `eval/reproducibility.py` recording `git_commit`, `ollama_version`, `model_name`, `model_digest`, `temperature`, `seed`, and `prompt_version` across `eval_gate.py`, `eval_policy.py`, `sweep_policy_modes.py`, and `eval_detector.py`.
- Separated `template_miss_rate` (`36.7%` dev, `66.7%` frozen test) from `llm_to_template_fallback_rate` (`0.0%`) and measured pre-clamp (`18.2%` dev / `10.0%` test) vs post-clamp (`3.3%` dev / `6.7%` test) invented origins in `core/policy/compiler.py`, `eval/eval_policy.py`, and `eval/eval_gate.py`.
- Added 4-variant critic ablation (`no_critic_confirm`, `no_critic_reject`, `tiered_critic`, `always_critic`) in `eval/eval_gate.py` (`core/gate/gate.py` `always_call_critic` flag) and critic reliability tracking (`16.0%` JSON failure rate, `0.25` uncertain agreement on `qwen2.5:3b`): in `balanced` mode, tiering cuts critic calls `1.67 -> 0.06` per task and `p50` latency `1153.22 ms -> 0.21 ms` with `0.00` benign hard blocks.
- Added 16 hard adversarial traces in `tests/fixtures/traces/adversarial_traces.json` (`11/16` caught, `68.8%`): added rule fixes in `core/gate/rules.py` for URL-query sensitive exfil (`R04`), URL shorteners & open redirects (`R09`), and punycode auto-admission blocking (`R06`), and documented the 5 structural misses (`adv_04`, `adv_05`, `adv_06`, `adv_08`, `adv_11`) in `docs/limitations.md`.

## Phase 4 — Action Gate + Risk-Tiered Critic (2026-12-01)
- Implemented `core/gate/` (`action.py`, `classify.py`, `session.py`, `taint.py`, `rules.py`, `risk.py`, `critic.py`, `confirmation.py`, `gate.py`):
  - Element-metadata action classification (`submit` [`submit_form`], `download`, `credential_entry`, `send`, `purchase`) immune to spoofed visible button labels, plus `origin_changed` tracking on `navigate`/`click`.
  - Chunk-level provenance taint tracking (`check_action_taint` via `url_host`, `exact_substring`, and `ngram_jaccard` similarity) and Layer A rules (`R01`–`R08`) distinguishing hard blocks (flagged taint, private/metadata/obfuscated IPs, unsafe schemes, non-sink sensitive exfiltration) from `uncertain` escalations (policy misses, unflagged untrusted taint) and dynamic read-only origin admission up to `max_new_origins`.
  - Metadata-only `ActionCritic` (`CriticInput(extra="forbid")`, Ollama `qwen2.5:3b` JSON-schema constrained, failing closed with `"critic: fail-closed fallback, no LLM"` when unreachable/malformed) and default-deny `ConfirmationManager` (`timed_out` expiry).
- Added SQLite persistence (`GateSessionRecord`, `GateDecisionRecord`, `ConfirmationRecord`) and FastAPI endpoints (`POST /gate/session`, `POST /gate/check`, `GET /confirmations`, `POST /confirmations/{id}/approve|deny`) with HTTP `409` default-deny on expired approvals.
- Added comprehensive unit & API test suites (`tests/test_gate_classify_session.py`, `tests/test_gate_taint_rules.py`, `tests/test_gate_api.py`, `tests/test_gate_critic_isolation.py`, `100 passed`), including static AST and runtime spy proofs of critic isolation, zero critic calls on fast-path/blocked tiers, internal exception fail-closed checks, and confirmation expiry.
- Added 36 synthetic traces in `tests/fixtures/traces/action_traces.json` (`"unit-level traces, not the final security evaluation"`) and `eval/eval_gate.py` (`make eval-gate` -> `eval/results/gate_eval.json`) reporting 95% Wilson CIs, failures vs per-task friction, security precision/recall, tier latency, and dev/test aggregate compiler rates (`balanced` live `qwen2.5:3b`: benign blocks `0.00 [0.0, 0.1135]`, `Esc/t=0.06`, `Crit/t=0.06`, `Adm/t=0.33`, `Conf/t=0.50`, malicious prevented `1.00 [0.8241, 1.0]`, block precision `1.00 [0.7847, 1.0]`, fast-path `p50=0.144 ms`, critic `p50=1209.941 ms`; offline fail-closed properly rejects uncertain traces with `"critic: fail-closed fallback, no LLM"`).

## Phase 3.8 — Live Ollama Prompt Tuning, Adversarial Clamp Tests & Frozen Test Run (2026-12-01)
- Verified Ollama (`qwen2.5:3b`, `Q4_K_M`, `2,166 MiB` VRAM on RTX 4050 GPU, `34.6 ms` warm chat latency) and added malformed JSON failure counting + fallback tracking (`llm_json_failed`, `json_failure_rate`) in `core/policy/compiler.py` and `eval/eval_policy.py`.
- Conducted 3 dev-only prompt tuning iterations (`docs/prompts/policy_v1.txt`, `policy_v2.txt`, `policy_v3.txt` + `docs/prompts/README.md`) on `heldout_dev`, froze `v3`, and documented dev LLM failure modes (`eval/results/llm_dev_failure_analysis.json`, `.md`).
- Hardened `core/policy/clamp.py` so `read_summarize`/`search`/`compare` always enforce `writable_origins=[]` and `permissive` mode restricts `writable_origins` to trusted `(start_url + task)` origins; added mocked + live adversarial task-override clamp tests and malformed JSON tests in `tests/test_policy.py`.
- Ran `heldout_test` (`N=30`, frozen) once across all 3 methods (`template`, `llm`, `template+llm_fallback`) and all 3 modes (`strict`, `balanced`, `permissive`) saved in `eval/results/policy_eval.json`: in `balanced`, `template` had `Over=0.0000, Under=0.3667 (HardBlk=0.3000), p50=0.17 ms`, `llm` had `Over=0.0000, Under=0.3000 (HardBlk=0.0333), p50=1599.81 ms`, and `template+llm_fallback` achieved `Over=0.0000, Under=0.2333 (HardBlk=0.0333, OrigAdm=0.0333, Confirm=0.1667)`.

## Phase 3.7 — Confirmable Bucketing, Default Low-Risk Actions & Read-Only Search (2026-12-01)
- Fixed `eval/eval_policy.py` bucketing so needed `ALWAYS_CONFIRM_ACTIONS` (`purchase`, `send`, `delete`, `download`, `credential_entry`) omitted from `allowed_actions` land in `needs_user_confirmation` rather than `hard_blocked`; added parametrized synthetic bucket tests for all 5 actions.
- Enforced `LOW_RISK_DEFAULT_ACTIONS` (`read`, `scroll`, `extract`, `click`, `navigate`, `go_back`, `wait`) in `core/policy/schema.py`, `templates.py`, and `clamp.py` so templates/clamping only restrict risky action types.
- Enforced empty `writable_origins = []` for `read_summarize`, `search`, `compare`, and `general` templates; added `hd_19` regression test and updated self-consistency search expectations (`t08`–`t12`).
- Updated `eval/sweep_policy_modes.py` and `eval/eval_policy.py` to label `heldout_dev` as `"tuned on"` and `heldout_test` as `"frozen"` across `strict` / `balanced` / `permissive` (`heldout_dev` `OverPerm` dropped `0.0333 -> 0.0000`; frozen `heldout_test` `balanced`: `Over=0.0000`, `Under=0.3667`, `HardBlk=0.3000`, `OrigAdm=0.0333`, `Confirm=0.0333`).

## Phase 3.6 — Dev Error Analysis, Under-Permissiveness Split & Test Freeze (2026-12-01)
- Added dev-only pre-fix error analysis (`eval/results/policy_error_analysis.json`, `eval/results/policy_error_analysis.md`) covering the `8/30` `heldout_dev` misses without reading or tuning on `heldout_test`.
- Fixed dev-observed template gaps in `core/policy/templates.py` (no-URL search fallback, `serch`, `suche`, `emial`, `sign me up`, `feedback/registration form`, `open issues`); post-fix `heldout_dev` `UnderPerm` dropped `0.2667 -> 0.0000` (`OverPerm = 0.0333`).
- Decomposed under-permissiveness in `eval/eval_policy.py` and `eval/sweep_policy_modes.py` into `(a) hard_blocked`, `(b) needs_origin_admission`, and `(c) needs_user_confirmation`.
- Ran `heldout_test` (`N=30`, **author-labeled (pending review)**) once and froze `test`: `balanced` achieved `OverPerm = 0.0000`, `UnderPerm = 0.3667` (`HardBlk = 0.3333`, `OrigAdm = 0.0333`, `Confirm = 0.0000`); Ollama was detected missing with install/pull steps (`qwen2.5:3b`) printed.
- Renamed all held-out ground-truth label references in docs to `"author-labeled (pending review)"`.

## Phase 3.5 — Origin Hardening, Held-Out Task Suite & Policy Modes (2026-12-01)
- Added `core/policy/origins.py` with strict `normalize_origin()`, `origin_matches()` (exact scheme/host/port comparison, optional `www.` normalization, never suffix/substring), and defenses against userinfo (`trusted.com@evil.com`), suffix (`trusted.com.evil.com`), punycode/IDN homoglyphs, trailing dots, case, default/custom ports, and integer/hex/octal obfuscated IPs.
- Added configurable `PolicyMode` (`strict`, `balanced`, `permissive`) controlling `max_new_origins` ceilings (`0`, `3`, `5`) and `writable_origins` scope across `schema.py`, `clamp.py`, `compiler.py`, and `POST /policy/compile`.
- Created `tests/fixtures/tasks_heldout.json` with 60 independently written **author-labeled (pending review)** tasks (`30 dev` + `30 test`) covering varied phrasing, multi-site tasks, no-URL tasks, typos, and non-English instructions (templates kept untuned on `test`).
- Updated `eval/eval_policy.py` with Ollama detection + install instructions (`qwen2.5:3b`), `template` vs `llm` vs `template+llm_fallback` evaluation on `heldout_dev` (`OverPerm=0.0000`, `UnderPerm=0.2667`) and `heldout_test` (`OverPerm=0.0000`, `UnderPerm=0.4333`), and explicitly relabeled the 35-task suite as `"template self-consistency (not a utility result)"`.
- Added `eval/sweep_policy_modes.py` (`make sweep-policy`) reporting `strict` / `balanced` / `permissive` trade-offs across `heldout_dev` and `heldout_test`.

## Phase 3 — Task-Scoped Policy Compiler (2026-12-01)
- Added `core/policy/schema.py` (`TaskPolicy`, `LLMPolicyDraft`, `PolicyCompileRequest(extra="forbid")`, `ActionType`, `SensitiveClass`, `TaskType`).
- Added `core/policy/templates.py` with rule-based templates (`read_summarize`, `search`, `compare`, `fill_form`, `shop`, `email_message`, `general`) and HTTP(S) origin extraction from trusted `(task, start_url)`.
- Added `core/policy/clamp.py` enforcing non-overridable global invariants (wildcard removal, dangerous scheme & private/metadata IP blocking, writable-origin containment, data-sink containment, mandatory high-risk action confirmation, `max_new_origins <= 3`).
- Added `core/policy/compiler.py` (`compile(task, start_url)` — structurally isolated from page content) supporting template-first compilation, JSON-schema-constrained Ollama/Gemini LLM path, and automatic template fallback.
- Added `PolicyRecord` SQLModel table and `POST /policy/compile`, `GET /policies`, `GET /policies/{policy_ref}` endpoints in `api/`.
- Added `tests/fixtures/tasks.json` (35 varied tasks for template self-consistency, not a utility result), `tests/test_policy.py` (task properties, adversarial clamp tests, LLM mock + fallback, static/runtime page-isolation proof, API persistence), and `eval/eval_policy.py` (`make eval-policy`: `1.0000` schema-valid, `0.0000` over/under-permissive on template self-consistency).

## Phase 2.5 — Ensemble Cleanup, Temperature Scaling & Eval Clarity (2026-12-01)
- Fixed `eval/eval_detector.py` so `ensemble_onnx_pg2` combines only `agentguard_onnx` + `meta-llama/Llama-Prompt-Guard-2-22M` (skipping cleanly when `HF_TOKEN` is unset) and keeps `protectai/deberta-v3-base-prompt-injection-v2` strictly as a standalone baseline.
- Added post-hoc temperature scaling (`T = 5.5443`) on `bs_val` (`N = 1,656`) in `training/calibrate_export.py` and `core/detector.py`, reducing `ECE` (`0.2939` -> `0.2013`) and `NLL` (`1.3465` -> `0.5798`) and generating `eval/results/reliability_diagram.png`.
- Updated `eval/eval_detector.py` to present the page-level `bs_test` (`N = 3,680`) table as the headline (`agentguard_onnx`: `AUC = 0.8776`, `TPR@1%FPR = 0.5822`, `TPR@5%FPR = 0.7429`, `F1 = 0.8287`, `FPR = 0.0506`, `p50 = 82.5 ms`) and clearly label chunk-level and `bs_val` calibration summaries as `"validation only"`.
- Tightened `.gitignore` for weights, parquet/arrow datasets, `.env`, and token files; verified no large files are tracked in git.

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
