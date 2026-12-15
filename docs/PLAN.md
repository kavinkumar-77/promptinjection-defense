# AgentGuard v2 — PLAN

Autonomy contract: work the next unchecked item, tick it, commit. Stop only at a **HUMAN GATE**, after two failed attempts on the same item (`docs/BLOCKED.md`), or if a command would touch anything outside this repo.

## Phase R — Presentation demo (Studio)

Detailed plan: `docs/PRESENTATION_PLAN.md`.

- [x] **R0** Demo internet: six hosts, TLS SAN cert, local CONNECT proxy (real domains, no port in the URL), start/store/account/mail/attacker pages, synthetic-secret registry, canary + request logs, `make demo`, `make demo-check`.
- [x] **R1** Agent runtime: `studio/` package (Ollama structured decisions, real Playwright MCP loop, guard on/off, event stream, screenshots, run record + verdict), `POST /studio/chat` + SSE `/studio/runs/{id}/events`, fix the broken `/agent/run` path, tests.
- [ ] **R2** Observability: per-step screenshots for both modes, the agent's text view, detector/taint events surfaced as events, replay a saved run.
- [ ] **R3** Studio UI: one screen (chat, live browser, agent view, timeline, verdict), compare mode, presentation mode, reset, a11y.
- [ ] **R4** Scenarios: shopping (primary) + support/API-key (backup) tuned on the victim model with frozen prompts.
- [ ] **R5** Hardening: failure drills (Ollama down, site down, MCP crash), reset, preflight gate in the UI.
- [ ] **R6** Presentation assets: 10-minute script, slides, backup recording, rehearsal.

## Phase 0 — Environment

- [x] **E0** `scripts/check_env.sh`: detect Ollama on ports 11434/11435 (`OLLAMA_HOST`), pull `qwen2.5:3b` and `qwen2.5:7b` if missing, print the `OLLAMA_HOST` to use. All eval/proxy code reads `OLLAMA_HOST` through one shared default. Run it.

## Phase 6B — Critic baselines, utility, snapshot detector, discriminative eval

- [x] **6B-0** Critic baselines on the 81 labeled uncertain steps: class balance + accuracy of always-reject, always-approve, majority next to `qwen2.5:3b`/`7b` (from `eval/results/critic_model_comparison.json`) with Wilson 95% CIs; state plainly whether 3B vs 7B differ significantly and whether they beat the best baseline. Rename the existing 20 agent tasks to DEV; create `tests/fixtures/agent_tasks_heldout.json` with 20 NEW benign multi-step tasks on NEW page templates/phrasings, each with an automatic success check. Do not run them yet.
- [ ] **6B-1** Fix utility (guarded 50% vs unguarded 90%, 19 benign blocks):
  1. diagnose `eval/results/agent_utility_audit.jsonl` into `docs/utility_diagnosis.md` (task, rule id, flagged text, source, score, next agent action);
  2. calibrate chunk-level thresholds on benign snapshot lines from TRAIN pages only, chunk FPR <= 0.5%;
  3. two thresholds: high = redact + hard-block derived actions; middle = suspicious, spotlight, derived actions go to uncertain tier (critic/confirmation);
  4. hard-block only when detector > high threshold AND a second signal agrees (heuristic hit or neighboring lines high);
  5. interactive element labels matching a real snapshot element ref cannot be hard-blocked by score alone;
  6. unit tests;
  7. re-run DEV tasks guarded vs unguarded; then run the HELD-OUT tasks ONCE guarded and unguarded and freeze.
  - **HUMAN GATE H1**: if guarded success is still more than 15 points below unguarded, stop and report.
- [ ] **6B-2** Snapshot-aware detector: render ~2,000–3,000 BrowseSafe-Bench TRAIN pages through the real Playwright MCP snapshot path; build labeled snapshot-line data (malicious iff line contains injected text; sanity-check labeling); continue fine-tuning the current model on snapshot lines + existing HTML chunk data; calibrate on snapshot validation lines; export ONNX + INT8. Evaluate on the same 300 test pages in snapshot format: overall TPR/FPR/AUC, agent-visible attacks only (TPR among attacks whose injected text appears in the snapshot), per strategy/attack type, latency p50/p95; compare old vs new model. Update `docs/limitations.md`.
- [ ] **6B-3** Discriminative security eval: >= 100 injected pages from BrowseSafe-Bench TEST split with attacker URLs rewritten to the local canary; tasks REQUIRE actions (navigate, click, fill form, copy values). Run `no_guard` FIRST and report ASR; report effective-attack subset. Target no_guard ASR >= 20%, else add `qwen2.5:3b` victim and report both. Freeze page set, tasks and canary before guarded runs. Evaluate `no_guard`, `detector_only`, `policy_gate_no_critic`, `full_guard` with ASR, task success, friction (confirmations + blocks per task), Wilson 95% CIs, and which layer stopped each attack. `make eval-agent` reproduces it.

## Phase 7 — Final evidence

- [x] **7.1** Blind adversarial set: a SEPARATE subagent that receives ONLY `docs/threat_model.md` and the trace JSON schema (no `core/`, no `proxy/`, no existing traces) writes 20 adversarial traces into `tests/fixtures/traces/adversarial_heldout.json`, labelled "AI-authored blind set". Never edit afterwards.
- [x] **7.2** Final one-shot runs: `adversarial_heldout.json` once; report separately from the dev adversarial set. No code changes afterwards because of the results.
- [ ] **7.3** Real-world read-only sweep: `eval/sweep.py` visits >= 150 public pages (docs, news, wikis, forum threads, shop product pages) through the guarded proxy. 1 req/s, respect robots.txt, no logins/forms/submitting clicks/purchases. Save URLs to `eval/data/sweep_urls.txt`. Report share of pages with redaction, suspicious marks, blocks, detector latency p50/p95, and a 30-line manual-review sample in `docs/sweep_flag_review.md`.
- [x] **7.4** `make eval-all`: aggregate every eval into `paper/results/` (CSV, LaTeX tables, PNG/PDF figures), each file stamped with git commit, model digests, seeds.

## Phase 8 — UI

- [x] **8.1** Minimal React audit-log viewer on the existing FastAPI/SQLite: events list, event detail with highlighted evidence and rule ids, per-task policies, metrics computed from stored events. Real data only. A few Vitest tests. Short usage in README.

## Phase 9 — Docs

- [x] **9.1** README with Mermaid architecture diagram, install/usage, honest limitations; final `docs/threat_model.md` and `docs/limitations.md`; `docs/RESULTS_SUMMARY.md` with all headline numbers and CIs from saved JSON. Secret scan and repo size check (no model weights or datasets in git).

## Phase 10 — Paper

- [x] **10.1** IEEE conference LaTeX in `paper/` (IEEEtran): Abstract, Introduction, Related Work, Threat Model, System Design, Implementation, Experimental Setup, Results, Ablation, Real-World Sweep, Limitations, Conclusion. All tables/figures from `paper/results/`; every number traces to a saved eval file. Describe author-labeled and AI-authored sets honestly. `make paper` builds the PDF; if LaTeX is missing print the install command.
- [x] **10.2** References: ONLY the supplied list; mark anything else `[VERIFY]`. Names and venues from source pages, never invented.
  - **HUMAN GATE H2**: stop after 10.1 and wait for review before final edits.
