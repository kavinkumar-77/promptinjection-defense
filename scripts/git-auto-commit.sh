#!/usr/bin/env bash
# Automated test-gated Git commit + GitHub push helper for AgentGuard v2.
# Usage:
#   bash scripts/git-auto-commit.sh "phase 1: core pipeline"
#   AUTO_PUSH=0 bash scripts/git-auto-commit.sh "wip: ..."
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

MSG="${1:-}"
if [[ -z "$MSG" ]]; then
    echo "Usage: $0 \"<commit message>\"" >&2
    exit 1
fi

AUTO_PUSH="${AUTO_PUSH:-1}"

# Ensure we never commit with failing tests or lint errors.
if [[ -x ".venv/bin/pytest" ]]; then
    echo "[agentguard] Running pytest before commit..."
    .venv/bin/pytest
fi

if [[ -x ".venv/bin/ruff" ]]; then
    echo "[agentguard] Running ruff check before commit..."
    .venv/bin/ruff check .
fi

git add -A

if git diff --cached --quiet; then
    echo "[agentguard] Nothing to commit; working tree clean."
    exit 0
fi

git commit -m "$MSG"

if [[ "$AUTO_PUSH" == "1" ]] && git remote get-url origin >/dev/null 2>&1; then
    CURRENT_BRANCH="$(git rev-parse --abbrev-ref HEAD)"
    echo "[agentguard] Pushing branch '$CURRENT_BRANCH' to origin..."
    GIT_TERMINAL_PROMPT=0 git push -u origin "$CURRENT_BRANCH" || echo "[agentguard] Warning: push failed (check GitHub credentials)." >&2
else
    echo "[agentguard] Local commit created. Connect 'origin' remote to auto-push to GitHub."
fi
