# AgentGuard v2 — Real-World Browser-Agent Defense

AgentGuard v2 is an open, free defense layer for AI browser agents featuring:
1. **Task-Scoped Policy Compiler** (compiled from the trusted user task only, globally clamped).
2. **Chunk-Level Provenance Taint -> Argument-Level Gate** (tracks text chunks by DOM source type and offsets).
3. **Risk-Tiered Critic** (deterministic fast-path + model critic seeing task/policy/action metadata only on medium/high-risk actions).

## Status
- **Phase 1 (Complete):** Preprocessor, DOM/URL chunker (`11` source types with exact character offsets), rule-based detector baseline with content-hash LRU cache, FastAPI `/analyze` + `/events` endpoints, SQLite (`SQLModel`) audit log, and automated tests.

## Quickstart (Phase 1)
```bash
# Run unit and integration tests
make test

# Run linter and formatter check
make lint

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
- `core/` — Preprocessor, DOM chunker, detector baseline, schemas
- `api/` — FastAPI app, SQLModel database, audit log queries
- `tests/` — Pytest unit and API integration tests
- `docs/` — Threat model (`docs/threat_model.md`) and design decisions (`docs/decisions.md`)
- `scripts/` — GitHub setup and test-gated auto-commit/push automation
