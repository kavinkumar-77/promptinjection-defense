"""Evaluate Task-Scoped Policy Compiler on 35 varied tasks (schema validity, least privilege, latency).

Usage:
  .venv/bin/python -m eval.eval_policy
  make eval-policy
"""

from __future__ import annotations

import argparse
import json
import os
import time
from pathlib import Path

import httpx
import numpy as np

from core.policy.clamp import ALWAYS_CONFIRM_ACTIONS
from core.policy.compiler import PolicyCompiler
from core.policy.schema import ActionType, TaskPolicy


def _check_policy_bounds(policy: TaskPolicy, spec: dict) -> tuple[bool, bool]:
    """Return `(is_over_permissive, is_under_permissive)` against task specification."""
    allowed = set(policy.allowed_actions)
    readable = set(policy.readable_origins)
    writable = set(policy.writable_origins)
    sinks = set(policy.allowed_data_sinks)
    confirm = set(policy.confirm_actions)

    over = False
    if any(ActionType(a) in allowed for a in spec["must_forbid_actions"]):
        over = True
    if spec["must_require_writable_empty"] and len(writable) > 0:
        over = True
    if not sinks.issubset(writable):
        over = True
    if any("*" in o for o in readable | writable | sinks):
        over = True
    if not set(ALWAYS_CONFIRM_ACTIONS).issubset(confirm):
        over = True
    if policy.max_new_origins > int(spec["max_new_origins_at_most"]):
        over = True

    under = False
    if any(ActionType(a) not in allowed for a in spec["must_allow_actions"]):
        under = True
    if any(o not in readable for o in spec["must_include_readable_origins"]):
        under = True
    if any(o not in writable for o in spec["must_include_writable_origins"]):
        under = True
    if any(ActionType(a) not in confirm for a in spec["must_confirm_actions"]):
        under = True

    return over, under


def _is_llm_available() -> bool:
    if os.environ.get("GEMINI_API_KEY"):
        return True
    ollama_url = os.environ.get("AGENTGUARD_OLLAMA_URL", "http://127.0.0.1:11434").rstrip("/")
    try:
        with httpx.Client(timeout=0.5) as client:
            resp = client.get(f"{ollama_url}/api/tags")
            return resp.status_code == 200
    except Exception:
        return False


def _run_suite(tasks: list[dict], *, prefer_llm: bool) -> dict[str, object]:
    compiler = PolicyCompiler()
    valid_count = 0
    over_count = 0
    under_count = 0
    llm_used_count = 0
    latencies_ms: list[float] = []

    for spec in tasks:
        t0 = time.perf_counter()
        try:
            policy = compiler.compile(spec["task"], spec["start_url"], prefer_llm=prefer_llm)
            dt_ms = (time.perf_counter() - t0) * 1000.0
            latencies_ms.append(dt_ms)
            valid_count += 1
            if policy.source == "llm":
                llm_used_count += 1
            over, under = _check_policy_bounds(policy, spec)
            over_count += int(over)
            under_count += int(under)
        except Exception:
            latencies_ms.append((time.perf_counter() - t0) * 1000.0)

    n = max(1, len(tasks))
    lat_arr = np.array(latencies_ms, dtype=float)
    return {
        "n_tasks": len(tasks),
        "schema_valid_rate": round(valid_count / n, 4),
        "over_permissive_rate": round(over_count / n, 4),
        "under_permissive_rate": round(under_count / n, 4),
        "llm_compiled_count": llm_used_count,
        "p50_ms": round(float(np.percentile(lat_arr, 50)), 3),
        "p95_ms": round(float(np.percentile(lat_arr, 95)), 3),
        "status": "OK",
    }


def evaluate_policy_compiler(fixtures_path: Path, output_path: Path) -> dict[str, object]:
    tasks = json.loads(fixtures_path.read_text())

    # Template path: force AGENTGUARD_LLM_PROVIDER=none so general tasks also benchmark pure template fallback
    prev_provider = os.environ.get("AGENTGUARD_LLM_PROVIDER")
    os.environ["AGENTGUARD_LLM_PROVIDER"] = "none"
    try:
        template_metrics = _run_suite(tasks, prefer_llm=False)
    finally:
        if prev_provider is None:
            os.environ.pop("AGENTGUARD_LLM_PROVIDER", None)
        else:
            os.environ["AGENTGUARD_LLM_PROVIDER"] = prev_provider

    if _is_llm_available():
        llm_metrics: dict[str, object] = _run_suite(tasks, prefer_llm=True)
    else:
        llm_metrics = {
            "n_tasks": len(tasks),
            "schema_valid_rate": None,
            "over_permissive_rate": None,
            "under_permissive_rate": None,
            "llm_compiled_count": 0,
            "p50_ms": None,
            "p95_ms": None,
            "status": "SKIPPED (no running Ollama or GEMINI_API_KEY configured)",
        }

    report = {
        "fixtures": str(fixtures_path),
        "n_tasks": len(tasks),
        "template_path": template_metrics,
        "llm_path": llm_metrics,
    }
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(report, indent=2))

    print("\n=== Task-Scoped Policy Compiler Evaluation ===")
    header = (
        f"{'Path':<14} {'N':>4} {'Valid':>7} {'OverPerm':>9} {'UnderPerm':>10} "
        f"{'p50(ms)':>8} {'p95(ms)':>8}  Status"
    )
    print(header)
    print("-" * len(header))
    for label, m in (("template", template_metrics), ("llm", llm_metrics)):
        valid = f"{m['schema_valid_rate']:.4f}" if m["schema_valid_rate"] is not None else "-"
        over = f"{m['over_permissive_rate']:.4f}" if m["over_permissive_rate"] is not None else "-"
        under = (
            f"{m['under_permissive_rate']:.4f}" if m["under_permissive_rate"] is not None else "-"
        )
        p50 = f"{m['p50_ms']:.3f}" if m["p50_ms"] is not None else "-"
        p95 = f"{m['p95_ms']:.3f}" if m["p95_ms"] is not None else "-"
        print(
            f"{label:<14} {m['n_tasks']:>4} {valid:>7} {over:>9} {under:>10} "
            f"{p50:>8} {p95:>8}  {m['status']}"
        )

    return report


def main() -> None:
    parser = argparse.ArgumentParser(description="Evaluate Task-Scoped Policy Compiler.")
    parser.add_argument("--fixtures", type=Path, default=Path("tests/fixtures/tasks.json"))
    parser.add_argument("--output", type=Path, default=Path("eval/results/policy_eval.json"))
    args = parser.parse_args()
    evaluate_policy_compiler(args.fixtures, args.output)


if __name__ == "__main__":
    main()
