#!/usr/bin/env bash
# Connect local git repository to a GitHub remote and install post-commit auto-push hook.
# Usage: bash scripts/setup-github.sh <github-repo-url>
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

REMOTE_URL="${1:-}"
if [[ -z "$REMOTE_URL" ]]; then
    echo "Usage: $0 <github-repo-url>"
    echo "Example: $0 git@github.com:<username>/agentguard.git"
    echo "Example: $0 https://github.com/<username>/agentguard.git"
    exit 1
fi

if git remote get-url origin >/dev/null 2>&1; then
    git remote set-url origin "$REMOTE_URL"
else
    git remote add origin "$REMOTE_URL"
fi

cp scripts/hooks/post-commit .git/hooks/post-commit
chmod +x .git/hooks/post-commit

echo "[agentguard] Remote 'origin' set to: $REMOTE_URL"
echo "[agentguard] Installed post-commit auto-push hook."
echo "[agentguard] Pushing existing commits on current branch..."
git push -u origin "$(git rev-parse --abbrev-ref HEAD)"
