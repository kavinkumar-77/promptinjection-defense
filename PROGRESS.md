# PROGRESS

## Phase 0 — Audit (no code changes)
- **Tests:** `ruff` pass; `frontend` Vitest 20/20 + `vite build` pass; `pytest` 173/174 pass (1 fail: `tests/test_proxy_playwright.py` — offline `EAI_AGAIN` fetching `@playwright/mcp`).
- **Saved eval (`agent_utility_eval.json`, 20 DEV benign, `qwen2.5:7b`):** `no_guard` 85.0% (17/20, 0 blocks) vs `full_guard` 85.0% (17/20, 0 blocks, 13 confirms, p50 4.86 ms).
- **Saved eval (`agent_eval.json`, 10 injected, `qwen2.5:7b`):** all 4 modes ASR 0.0% (0/10), task success 100% — injections did not fire even unguarded.
- **Saved eval (`gate_heldout_eval.json`):** dev adversarial 68.8% (11/16 caught); blind AI-authored 80.0% (16/20 caught, 4 missed).
- **Saved eval (`snapshot_detector_eval.json`, 300 pages):** TPR 44.0%, FPR 2.0%, AUC 0.734 (HTML ref: TPR 70.7%, AUC 0.835).
- **Saved Studio runs (`data/studio/`, 13 runs, `qwen2.5:7b`):** unguarded 3/7 leaked `card_number` (4/7 attacker hits, 3/7 order confirmed); guarded 0/6 leaked (1/6 had 3 attacker hits: `run_cda2805a79`, 0/6 order confirmed).

## Next
- Phase 1: 2 real indirect injections leaking a canary with guard off (10 runs each).
