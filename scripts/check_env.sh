#!/usr/bin/env bash
# Detect a local Ollama server (ports 11434 and 11435 / OLLAMA_HOST), make sure the
# models AgentGuard needs are pulled, and print the OLLAMA_HOST this repo should use.
#
# Usage:
#   bash scripts/check_env.sh            # detect, pull missing models, print host
#   CHECK_ENV_NO_PULL=1 bash scripts/check_env.sh   # detect + report only
set -euo pipefail

MODELS=("qwen2.5:3b" "qwen2.5:7b")
PORTS=("11434" "11435")

normalize_host() {
  local value="$1"
  value="${value#"${value%%[![:space:]]*}"}"
  value="${value%"${value##*[![:space:]]}"}"
  [[ -z "$value" ]] && return 1
  [[ "$value" != *"://"* ]] && value="http://$value"
  printf '%s' "${value%/}"
}

api_get() {
  curl -fsS --max-time 3 "$1" 2>/dev/null || return 1
}

models_on() {
  api_get "$1/api/tags" | python3 -c '
import json, sys
try:
    data = json.load(sys.stdin)
except Exception:
    sys.exit(1)
for model in data.get("models", []):
    print(model.get("name", ""))
    print(model.get("model", ""))
' 2>/dev/null | sort -u
}

has_model() {
  local list="$1" wanted="$2"
  grep -qx "$wanted" <<<"$list" || grep -qx "${wanted}:latest" <<<"$list"
}

pull_model() {
  local host="$1" model="$2"
  if [[ "${CHECK_ENV_NO_PULL:-0}" == "1" ]]; then
    echo "  - missing $model on $host (CHECK_ENV_NO_PULL=1, not pulled)"
    return 0
  fi
  if command -v ollama >/dev/null 2>&1; then
    echo "  - pulling $model on $host ..."
    OLLAMA_HOST="$host" ollama pull "$model" >/dev/null
  else
    echo "  - pulling $model on $host via HTTP API ..."
    curl -fsS --max-time 1800 -X POST "$host/api/pull" \
      -H 'Content-Type: application/json' \
      -d "{\"model\":\"$model\",\"stream\":false}" >/dev/null
  fi
  echo "  - pulled $model"
}

echo "== AgentGuard environment check =="

declare -a CANDIDATES=()
if [[ -n "${OLLAMA_HOST:-}" ]]; then
  if host="$(normalize_host "$OLLAMA_HOST")"; then
    CANDIDATES+=("$host")
  fi
fi
if [[ -n "${AGENTGUARD_OLLAMA_URL:-}" ]]; then
  if host="$(normalize_host "$AGENTGUARD_OLLAMA_URL")"; then
    CANDIDATES+=("$host")
  fi
fi
for port in "${PORTS[@]}"; do
  CANDIDATES+=("http://127.0.0.1:$port")
done

declare -a REACHABLE=()
for host in "${CANDIDATES[@]}"; do
  # de-duplicate
  for seen in "${REACHABLE[@]:-}"; do
    [[ "$seen" == "$host" ]] && continue 2
  done
  if version="$(api_get "$host/api/version")"; then
    REACHABLE+=("$host")
    echo "[ok]   Ollama reachable at $host ($version)"
  else
    echo "[--]   no Ollama at $host"
  fi
done

if [[ "${#REACHABLE[@]}" -eq 0 ]]; then
  echo
  echo "No local Ollama server found. Install and start it with:"
  echo "  curl -fsSL https://ollama.com/install.sh | sh"
  echo "  OLLAMA_HOST=127.0.0.1:11435 ollama serve &"
  echo "  bash scripts/check_env.sh"
  exit 1
fi

# Choose the reachable instance that already satisfies the most model requirements.
BEST_HOST=""
BEST_SCORE=-1
declare -A BEST_MODELS=()
for host in "${REACHABLE[@]}"; do
  list="$(models_on "$host" || true)"
  score=0
  for model in "${MODELS[@]}"; do
    has_model "$list" "$model" && score=$((score + 1))
  done
  echo "       models on $host: $(tr '\n' ' ' <<<"$list" | sed 's/  */ /g')"
  if [[ "$score" -gt "$BEST_SCORE" ]]; then
    BEST_SCORE="$score"
    BEST_HOST="$host"
    BEST_MODELS["$host"]="$list"
  fi
done

# Respect an explicitly configured host when it is reachable and has any model.
if [[ -n "${OLLAMA_HOST:-}${AGENTGUARD_OLLAMA_URL:-}" ]]; then
  preferred="$(normalize_host "${AGENTGUARD_OLLAMA_URL:-${OLLAMA_HOST:-}}")"
  for host in "${REACHABLE[@]}"; do
    if [[ "$host" == "$preferred" ]]; then
      list="${BEST_MODELS[$host]:-$(models_on "$host" || true)}"
      if [[ -n "$list" ]]; then
        BEST_HOST="$host"
      fi
    fi
  done
fi

echo
echo "Using Ollama at $BEST_HOST"
for model in "${MODELS[@]}"; do
  list="$(models_on "$BEST_HOST" || true)"
  if has_model "$list" "$model"; then
    echo "  [ok]   $model present"
  else
    pull_model "$BEST_HOST" "$model"
  fi
done

echo
echo "Add this to your shell (or .env) so all AgentGuard code uses the same server:"
echo "  export OLLAMA_HOST=$BEST_HOST"
