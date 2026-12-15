#!/usr/bin/env bash
# Start everything the Studio demo needs, in the right order.
#   make studio        -> demo internet (if down) + API/UI on http://127.0.0.1:8000
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

mkdir -p logs

# Keep the detector on the CPU: Ollama owns the GPU during the demo, and a guard
# that cannot allocate is a guard that fails closed for no reason.
export AGENTGUARD_DETECTOR_DEVICE="${AGENTGUARD_DETECTOR_DEVICE:-cpu}"

if ! curl -sk --max-time 1 -H "Host: pay-verify.larkspur-support.co" \
    "https://127.0.0.1:9443/__health" >/dev/null 2>&1; then
    echo "[studio] starting the demo internet..."
    nohup .venv/bin/python -m demo > logs/demo_sites.log 2>&1 &
    DEMO_PID=$!
    trap 'kill "$DEMO_PID" 2>/dev/null || true' EXIT
    for _ in $(seq 1 40); do
        if curl -sk --max-time 1 -H "Host: pay-verify.larkspur-support.co" \
            "https://127.0.0.1:9443/__health" >/dev/null 2>&1; then
            break
        fi
        sleep 0.25
    done
else
    echo "[studio] demo internet already running"
fi

echo "[studio] API + UI: http://127.0.0.1:8000"
exec .venv/bin/python -m uvicorn api.main:app --host 127.0.0.1 --port 8000
