# AgentGuard v2: agent rules

Real-world defense layer for AI browser agents (chunk-level detector, task-scoped policy compiler, action gate + critic, MCP proxy in front of Playwright MCP). Python 3.11, FastAPI, pytest, ruff. Full spec: `docs/AGENTGUARD_SPEC_v2.md` (read it only when asked or when a task needs it).

## Commands
- `make test`, `make lint`, `make format`
- `make commit MSG="..."` runs tests + ruff, commits, pushes
- Evals: `make eval-detector`, `make eval-policy`, `make eval-gate`, `make eval-agent`

## How to work
- Work one checklist item of `docs/PLAN.md` at a time and tick the box when it is done.
- Commit after each item that passes `make test` and `make lint`; update `docs/STATUS.md` with item id, 2-line result, key numbers and commit hash.
- Keep diffs small. Do not add heavy new dependencies without asking.
- Long commands (evals, model training, Ollama runs, Playwright suites) run **in the background with `nohup`**, output redirected to `logs/<name>.log` (`logs/` stays in `.gitignore`). Record the exact command and PID in `logs/RUNNING.md`. Check progress with `tail` at most once every ~5 minutes, and do other independent work meanwhile — never loop-wait or poll. Report results from the saved JSON files, never from the logs.
- Do not re-read large files in full. Read the specific function or lines you need.

## Autonomy
- Continue automatically to the next unchecked item in `docs/PLAN.md`.
- Stop only at a **HUMAN GATE**, after two failed attempts at the same item (write what you tried to `docs/BLOCKED.md`), or if a command would touch anything outside this repo.
- Never force-push and never delete data.

## Held-out data rules (important for the paper)
- NEVER read, open, print, or summarize: `tests/fixtures/traces/adversarial_heldout.json`, the `test` split of `tests/fixtures/tasks_heldout.json`, or `tests/fixtures/agent_tasks_heldout.json`.
- Tune prompts, templates and thresholds on DEV data only. After a frozen test run, change nothing because of its results.
- Labels written by you are "author-labeled (pending review)".

## Security invariants (never weaken)
- Fail closed: any error in the guard, detector, critic or proxy means block (unless explicitly configured otherwise).
- The task and policy are set out of band (CLI/config). No tool callable by the model may change the task, policy, mode, or approve a confirmation.
- The policy compiler and the critic never receive page content or raw action arguments. Critic input is metadata only.
- `clamp_policy` runs after every compilation; LLM-proposed origins are not trusted.
- Arbitrary-code tools (JS evaluate/run-code), file upload and unmapped tools are high-risk by default.

## Evaluation honesty
- Never hardcode results. Every number in docs or the paper must come from a saved eval JSON.
- Report Wilson 95% CIs for rates. Record model name/digest, temperature, seed, prompt version and git commit in eval outputs.
- Report failures and negative results. Update `docs/limitations.md`, `docs/decisions.md` and `CHANGELOG.md` with each block.
