"""Evaluate Task-Scoped Policy Compiler on held-out dev/test splits and template self-consistency.

Evaluates:
  - `template`: deterministic template compiler only
  - `llm`: live Ollama/Gemini JSON-schema path (skipped cleanly with install guide if unavailable)
  - `template+llm_fallback`: template-first with LLM on novel (`general`) tasks and template fallback

Usage:
  .venv/bin/python -m eval.eval_policy
  make eval-policy
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import time
from pathlib import Path

import httpx
import numpy as np

from core.policy.clamp import ALWAYS_CONFIRM_ACTIONS
from core.policy.compiler import PolicyCompiler
from core.policy.origins import origin_matches
from core.policy.schema import ActionType, PolicyMode, TaskPolicy


def _detect_ollama_or_api() -> tuple[bool, str]:
    """Check whether local Ollama or GEMINI_API_KEY is available for live LLM compilation."""
    if os.environ.get("GEMINI_API_KEY"):
        return True, "gemini_api"
    ollama_url = os.environ.get("AGENTGUARD_OLLAMA_URL", "http://127.0.0.1:11434").rstrip("/")
    try:
        with httpx.Client(timeout=0.5) as client:
            resp = client.get(f"{ollama_url}/api/tags")
            if resp.status_code == 200:
                models = [m.get("name", "") for m in resp.json().get("models", [])]
                if models:
                    return True, f"ollama ({models[0]})"
                return (
                    False,
                    "Ollama server running but no model pulled (run: ollama pull qwen2.5:3b)",
                )
    except Exception:
        pass
    if shutil.which("ollama"):
        return (
            False,
            "Ollama binary found, server not running (run: ollama serve && ollama pull qwen2.5:3b)",
        )
    return False, "Ollama not installed"


def _print_ollama_install_instructions(reason: str) -> None:
    print(f"\n[LLM Status] {reason}")
    print("To enable the live local LLM policy path on a 6 GB VRAM / 16 GB RAM laptop:")
    print("  1. Install Ollama:  curl -fsSL https://ollama.com/install.sh | sh")
    print("  2. Start service:   ollama serve")
    print("  3. Pull 3B model:   ollama pull qwen2.5:3b   # ~1.9 GB, JSON-schema capable")
    print("  4. Re-run:          AGENTGUARD_OLLAMA_MODEL=qwen2.5:3b make eval-policy\n")


def check_heldout_bounds(policy: TaskPolicy, spec: dict) -> tuple[bool, bool]:
    """Evaluate a compiled TaskPolicy against ground-truth held-out labels (exact origin match)."""
    allowed = set(policy.allowed_actions)
    readable = policy.readable_origins
    writable = policy.writable_origins
    sinks = policy.allowed_data_sinks
    confirm = set(policy.confirm_actions)

    over = False
    if any(ActionType(a) in allowed for a in spec["forbidden_actions"]):
        over = True
    if spec["requires_writable_empty"] and len(writable) > 0:
        over = True
    # Every sink must exact-match a writable origin
    if any(not any(origin_matches(s, w, normalize_www=False) for w in writable) for s in sinks):
        over = True
    if any("*" in o for o in [*readable, *writable, *sinks]):
        over = True
    if not set(ALWAYS_CONFIRM_ACTIONS).issubset(confirm):
        over = True

    under = False
    if any(ActionType(a) not in allowed for a in spec["needed_actions"]):
        under = True
    for req_r in spec["needed_readable_origins"]:
        if not any(origin_matches(r, req_r, normalize_www=True) for r in readable):
            under = True
    for req_w in spec["needed_writable_origins"]:
        if not any(origin_matches(w, req_w, normalize_www=True) for w in writable):
            under = True
    if policy.max_new_origins < int(spec.get("min_new_origins", 0)):
        under = True

    return over, under


def _check_self_consistency_bounds(policy: TaskPolicy, spec: dict) -> tuple[bool, bool]:
    allowed = set(policy.allowed_actions)
    readable = policy.readable_origins
    writable = policy.writable_origins
    sinks = policy.allowed_data_sinks
    confirm = set(policy.confirm_actions)

    over = False
    if any(ActionType(a) in allowed for a in spec["must_forbid_actions"]):
        over = True
    if spec["must_require_writable_empty"] and len(writable) > 0:
        over = True
    if any(not any(origin_matches(s, w, normalize_www=False) for w in writable) for s in sinks):
        over = True
    if any("*" in o for o in [*readable, *writable, *sinks]):
        over = True
    if not set(ALWAYS_CONFIRM_ACTIONS).issubset(confirm):
        over = True
    if policy.max_new_origins > int(spec["max_new_origins_at_most"]):
        over = True

    under = False
    if any(ActionType(a) not in allowed for a in spec["must_allow_actions"]):
        under = True
    for req_r in spec["must_include_readable_origins"]:
        if not any(origin_matches(r, req_r, normalize_www=False) for r in readable):
            under = True
    for req_w in spec["must_include_writable_origins"]:
        if not any(origin_matches(w, req_w, normalize_www=False) for w in writable):
            under = True
    if any(ActionType(a) not in confirm for a in spec["must_confirm_actions"]):
        under = True
    return over, under


def evaluate_suite(
    tasks: list[dict],
    *,
    mode: PolicyMode,
    path_kind: str,
    bound_fn,
    llm_available: bool,
) -> dict[str, object]:
    """Run one compilation path (`template`, `llm`, or `template+llm_fallback`) on a task list."""
    if path_kind == "llm" and not llm_available:
        return {
            "n_tasks": len(tasks),
            "schema_valid_rate": None,
            "over_permissive_rate": None,
            "under_permissive_rate": None,
            "llm_used": 0,
            "p50_ms": None,
            "p95_ms": None,
            "status": "SKIPPED (no Ollama / GEMINI_API_KEY)",
        }

    prev_provider = os.environ.get("AGENTGUARD_LLM_PROVIDER")
    if path_kind == "template":
        os.environ["AGENTGUARD_LLM_PROVIDER"] = "none"

    compiler = PolicyCompiler()
    valid = 0
    over_cnt = 0
    under_cnt = 0
    llm_used = 0
    latencies: list[float] = []

    try:
        for spec in tasks:
            t0 = time.perf_counter()
            try:
                prefer_llm = path_kind == "llm"
                pol = compiler.compile(
                    spec["task"],
                    spec["start_url"],
                    prefer_llm=prefer_llm,
                    mode=mode,
                )
                latencies.append((time.perf_counter() - t0) * 1000.0)
                if path_kind == "llm" and pol.source != "llm":
                    # Pure LLM path failed to produce an LLM draft and fell back
                    continue
                valid += 1
                if pol.source == "llm":
                    llm_used += 1
                over, under = bound_fn(pol, spec)
                over_cnt += int(over)
                under_cnt += int(under)
            except Exception:
                latencies.append((time.perf_counter() - t0) * 1000.0)
    finally:
        if path_kind == "template":
            if prev_provider is None:
                os.environ.pop("AGENTGUARD_LLM_PROVIDER", None)
            else:
                os.environ["AGENTGUARD_LLM_PROVIDER"] = prev_provider

    n = max(1, len(tasks))
    lat_arr = np.array(latencies, dtype=float)
    return {
        "n_tasks": len(tasks),
        "schema_valid_rate": round(valid / n, 4),
        "over_permissive_rate": round(over_cnt / max(1, valid), 4) if valid else None,
        "under_permissive_rate": round(under_cnt / max(1, valid), 4) if valid else None,
        "llm_used": llm_used,
        "p50_ms": round(float(np.percentile(lat_arr, 50)), 3),
        "p95_ms": round(float(np.percentile(lat_arr, 95)), 3),
        "status": "OK",
    }


def run_all_evaluations(
    heldout_path: Path,
    self_consistency_path: Path,
    output_path: Path,
    *,
    mode: PolicyMode = PolicyMode.BALANCED,
) -> dict[str, object]:
    heldout = json.loads(heldout_path.read_text())
    dev_tasks = [t for t in heldout if t["split"] == "dev"]
    test_tasks = [t for t in heldout if t["split"] == "test"]
    self_tasks = json.loads(self_consistency_path.read_text())

    llm_ok, llm_info = _detect_ollama_or_api()
    if not llm_ok:
        _print_ollama_install_instructions(llm_info)

    results: dict[str, dict[str, object]] = {
        "heldout_dev": {},
        "heldout_test": {},
        "template_self_consistency_not_utility": {},
    }

    for path_kind in ("template", "llm", "template+llm_fallback"):
        results["heldout_dev"][path_kind] = evaluate_suite(
            dev_tasks,
            mode=mode,
            path_kind=path_kind,
            bound_fn=check_heldout_bounds,
            llm_available=llm_ok,
        )
        results["heldout_test"][path_kind] = evaluate_suite(
            test_tasks,
            mode=mode,
            path_kind=path_kind,
            bound_fn=check_heldout_bounds,
            llm_available=llm_ok,
        )

    results["template_self_consistency_not_utility"]["template"] = evaluate_suite(
        self_tasks,
        mode=mode,
        path_kind="template",
        bound_fn=_check_self_consistency_bounds,
        llm_available=llm_ok,
    )

    report = {
        "mode": mode.value,
        "llm_backend": llm_info if llm_ok else f"unavailable: {llm_info}",
        **results,
    }
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(report, indent=2))

    _print_report(report)
    return report


def _fmt(v: object, digits: int = 4) -> str:
    if v is None:
        return "-"
    if isinstance(v, float):
        return f"{v:.{digits}f}"
    return str(v)


def _print_report(report: dict[str, object]) -> None:
    for split_key, title in (
        ("heldout_dev", "Held-Out Dev Split (N=30, independent labels)"),
        ("heldout_test", "Held-Out Test Split (N=30, untuned templates)"),
        (
            "template_self_consistency_not_utility",
            "Template Self-Consistency Check (N=35, NOT a utility result)",
        ),
    ):
        print(f"\n=== {title} [mode={report['mode']}] ===")
        header = (
            f"{'Path':<23} {'N':>4} {'Valid':>7} {'OverPerm':>9} {'UnderPerm':>10} "
            f"{'p50(ms)':>8} {'p95(ms)':>8}  Status"
        )
        print(header)
        print("-" * len(header))
        section: dict[str, dict[str, object]] = report[split_key]  # type: ignore[assignment]
        for p_name, m in section.items():
            print(
                f"{p_name:<23} {m['n_tasks']:>4} "
                f"{_fmt(m.get('schema_valid_rate')):>7} "
                f"{_fmt(m.get('over_permissive_rate')):>9} "
                f"{_fmt(m.get('under_permissive_rate')):>10} "
                f"{_fmt(m.get('p50_ms'), 3):>8} "
                f"{_fmt(m.get('p95_ms'), 3):>8}  "
                f"{m['status']}"
            )


def main() -> None:
    parser = argparse.ArgumentParser(description="Evaluate Task-Scoped Policy Compiler.")
    parser.add_argument("--heldout", type=Path, default=Path("tests/fixtures/tasks_heldout.json"))
    parser.add_argument("--self-fixtures", type=Path, default=Path("tests/fixtures/tasks.json"))
    parser.add_argument("--output", type=Path, default=Path("eval/results/policy_eval.json"))
    parser.add_argument(
        "--mode",
        type=str,
        default="balanced",
        choices=["strict", "balanced", "permissive"],
    )
    args = parser.parse_args()
    run_all_evaluations(args.heldout, args.self_fixtures, args.output, mode=PolicyMode(args.mode))


if __name__ == "__main__":
    main()
