# AgentGuard

Real-world prompt-injection defense layer for AI browser agents: chunk-level ONNX detector, task-scoped policy compiler, action gate + metadata-only critic, and MCP proxy in front of Playwright MCP — paired with the **AgentGuard Studio** UI (`Agent` + `Evidence` tabs).

## Branches
- `release/v1` — frozen release state branched from tag `v1-frozen` (final UI + verified eval summaries).
- `experiments/studio-3` — Week 1 Comet-style forum pilot and `studio-2` / `studio-3` agent prompt experiments.

## Setup
```bash
# 1. Check Ollama (expects qwen2.5:7b and qwen2.5:3b)
make check-env

# 2. Verify Chromium, Playwright MCP, demo TLS hosts, and canary
make demo-check

# 3. Build the Studio UI (optional if already built)
cd frontend && npm ci && npm run build && cd ..
```

## Run the Demo (Studio)
```bash
make studio
```
Open **http://127.0.0.1:8000**:
- **Agent tab:** type a natural-language task (no URL required), toggle **Protection** On/Off, click **Run**, inspect collapsible tool steps, live Chromium screencast, **Agent's eyes** text snapshot, Approve/Deny confirmation cards, and step timeline replay.
- **Evidence tab:** frozen `qwen2.5:7b` and `qwen2.5:3b` evaluation tables (`Off`, `Origin only`, `Full guard`) loaded verbatim from `eval/results/`, visible limitations, and saved run history with one-click **Replay**.

## Reproducing Evaluations & Tests
```bash
# Reproduce frozen Phase 3 matrix (records Ollama version, model digests, git commit)
make eval-final

# Unit & lint checks
make lint
make test
cd frontend && npm test && npm run build
```

## Results & Limitations
- Frozen release summary: [`eval/results/SUMMARY.md`](eval/results/SUMMARY.md)
- Exploratory pilot & `studio-1/2/3` runs: [`eval/results/exploratory/README.md`](eval/results/exploratory/README.md)
- Key limitations: framing changed to `short_comment` after seeing clean `0/10` orders (defaults in `proxy/config.py` remain `"current"`); `studio-1` prompt included demo URL/card examples; stale-ref refresh bug exists on `release/v1` (fixed on `experiments/studio-3`); small samples (`n=10`); `auto_approve` confirmations in `eval/agent_harness.py` utility eval; `origin_only` alone stopped all off-origin attacks in these scenarios.

## Security Invariants
- Fail closed on guard/detector/critic/proxy errors.
- Task, mode, and policy are set out of band; no model-callable tool can modify them or approve confirmations.
- Policy compiler and critic never receive page content or raw action arguments.
- `clamp_policy` runs after every compilation.
