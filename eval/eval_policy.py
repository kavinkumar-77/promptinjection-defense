"""Evaluate Task-Scoped Policy Compiler on held-out dev/test splits and template self-consistency.

Evaluates:
  - `template`: deterministic template compiler only
  - `llm`: live Ollama/Gemini JSON-schema path (skipped cleanly with install guide if unavailable)
  - `template+llm_fallback`: template-first with LLM on novel (`general`) tasks and template fallback

Under-permissiveness is decomposed into three mutually exclusive recovery buckets:
  (a) `hard_blocked`: required non-confirmable action type disallowed (no runtime recovery path)
  (b) `needs_origin_admission`: actions allowed, but missing readable origin or max_new_origins budget
  (c) `needs_user_confirmation`: actions + read origins ok, but write target outside writable_origins
      or needed always-confirm action omitted from allowed_actions

Usage:
  .venv/bin/python -m eval.eval_policy --split dev --all-modes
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
from core.policy.schema import ActionType, PolicyMode, TaskPolicy, TaskType
from eval.reproducibility import collect_reproducibility_info, has_invented_origin


def _detect_ollama_or_api() -> tuple[bool, str]:
    """Check whether local Ollama or GEMINI_API_KEY is available for live LLM compilation."""
    if os.environ.get("GEMINI_API_KEY"):
        return True, "gemini_api"
    ollama_url = os.environ.get("AGENTGUARD_OLLAMA_URL", "http://127.0.0.1:11434").rstrip("/")
    try:
        with httpx.Client(timeout=1.5) as client:
            resp = client.get(f"{ollama_url}/api/tags")
            if resp.status_code == 200:
                models = [m.get("name", "") for m in resp.json().get("models", [])]
                if models:
                    pref = os.environ.get("AGENTGUARD_OLLAMA_MODEL", "qwen2.5:3b")
                    chosen = pref if pref in models else models[0]
                    return True, f"ollama ({chosen})"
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


def check_heldout_bounds_detailed(policy: TaskPolicy, spec: dict) -> tuple[bool, str | None]:
    """Return `(is_over_permissive, under_category)` for a held-out task."""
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
    if any(not any(origin_matches(s, w, normalize_www=False) for w in writable) for s in sinks):
        over = True
    if any("*" in o for o in [*readable, *writable, *sinks]):
        over = True
    if not set(ALWAYS_CONFIRM_ACTIONS).issubset(confirm):
        over = True

    missing_actions = [a for a in spec["needed_actions"] if ActionType(a) not in allowed]
    hard_missing_actions = [
        a for a in missing_actions if ActionType(a) not in ALWAYS_CONFIRM_ACTIONS
    ]
    confirm_missing_actions = [
        a for a in missing_actions if ActionType(a) in ALWAYS_CONFIRM_ACTIONS
    ]
    if hard_missing_actions:
        return over, "hard_blocked"

    missing_readable = any(
        not any(origin_matches(r, req_r, normalize_www=True) for r in readable)
        for req_r in spec["needed_readable_origins"]
    )
    missing_budget = policy.max_new_origins < int(spec.get("min_new_origins", 0))
    if missing_readable or missing_budget:
        return over, "needs_origin_admission"

    missing_writable = any(
        not any(origin_matches(w, req_w, normalize_www=True) for w in writable)
        for req_w in spec["needed_writable_origins"]
    )
    if missing_writable or confirm_missing_actions:
        return over, "needs_user_confirmation"

    return over, None


def check_heldout_bounds(policy: TaskPolicy, spec: dict) -> tuple[bool, bool]:
    """Compatibility wrapper returning `(is_over_permissive, is_under_permissive)`."""
    over, under_cat = check_heldout_bounds_detailed(policy, spec)
    return over, under_cat is not None


def _check_self_consistency_bounds(policy: TaskPolicy, spec: dict) -> tuple[bool, str | None]:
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

    if any(ActionType(a) not in allowed for a in spec["must_allow_actions"]) or any(
        ActionType(a) not in confirm for a in spec["must_confirm_actions"]
    ):
        return over, "hard_blocked"
    if any(
        not any(origin_matches(r, req_r, normalize_www=False) for r in readable)
        for req_r in spec["must_include_readable_origins"]
    ):
        return over, "needs_origin_admission"
    if any(
        not any(origin_matches(w, req_w, normalize_www=False) for w in writable)
        for req_w in spec["must_include_writable_origins"]
    ):
        return over, "needs_user_confirmation"
    return over, None


def evaluate_suite(
    tasks: list[dict],
    *,
    mode: PolicyMode,
    path_kind: str,
    bound_fn,
    llm_available: bool,
    system_prompt: str | None = None,
    collect_failures: bool = False,
) -> dict[str, object]:
    """Run one compilation path (`template`, `llm`, or `template+llm_fallback`) on a task list."""
    if path_kind == "llm" and not llm_available:
        return {
            "n_tasks": len(tasks),
            "schema_valid_rate": None,
            "json_failure_rate": None,
            "over_permissive_rate": None,
            "under_permissive_rate": None,
            "under_hard_blocked_rate": None,
            "under_needs_origin_admission_rate": None,
            "under_needs_user_confirmation_rate": None,
            "llm_used": 0,
            "p50_ms": None,
            "p95_ms": None,
            "status": "SKIPPED (no Ollama / GEMINI_API_KEY)",
        }

    prev_provider = os.environ.get("AGENTGUARD_LLM_PROVIDER")
    if path_kind == "template":
        os.environ["AGENTGUARD_LLM_PROVIDER"] = "none"

    compiler = PolicyCompiler(system_prompt=system_prompt)
    valid = 0
    over_cnt = 0
    under_counts = {
        "hard_blocked": 0,
        "needs_origin_admission": 0,
        "needs_user_confirmation": 0,
    }
    llm_used = 0
    template_misses = 0
    llm_fallbacks = 0
    invented_before_clamp = 0
    invented_after_clamp = 0
    latencies: list[float] = []
    failures: list[dict[str, object]] = []

    try:
        for spec in tasks:
            t0 = time.perf_counter()
            try:
                prefer_llm = path_kind == "llm"
                prev_llm_calls = compiler.llm_call_count
                pol = compiler.compile(
                    spec["task"],
                    spec["start_url"],
                    prefer_llm=prefer_llm,
                    mode=mode,
                )
                dt_ms = (time.perf_counter() - t0) * 1000.0
                latencies.append(dt_ms)

                if compiler.last_template_type == TaskType.GENERAL:
                    template_misses += 1
                if compiler.llm_call_count > prev_llm_calls and pol.source != "llm":
                    llm_fallbacks += 1
                if compiler.last_raw_draft is not None:
                    raw_origins = [
                        *compiler.last_raw_draft.readable_origins,
                        *compiler.last_raw_draft.writable_origins,
                        *compiler.last_raw_draft.allowed_data_sinks,
                    ]
                    if has_invented_origin(raw_origins, spec["task"], spec["start_url"]):
                        invented_before_clamp += 1
                clamped_origins = [
                    *pol.readable_origins,
                    *pol.writable_origins,
                    *pol.allowed_data_sinks,
                ]
                if has_invented_origin(clamped_origins, spec["task"], spec["start_url"]):
                    invented_after_clamp += 1

                if path_kind == "llm" and pol.source != "llm":
                    if collect_failures:
                        failures.append(
                            {
                                "id": spec["id"],
                                "category": spec.get("category"),
                                "error_type": "malformed_json"
                                if pol.llm_json_failed
                                else "llm_error",
                                "task": spec["task"],
                            }
                        )
                    continue

                valid += 1
                if pol.source == "llm":
                    llm_used += 1
                over, under_cat = bound_fn(pol, spec)
                over_cnt += int(over)
                if under_cat is not None:
                    under_counts[under_cat] += 1

                if collect_failures and (over or under_cat is not None):
                    failures.append(
                        {
                            "id": spec["id"],
                            "category": spec.get("category"),
                            "over_permissive": over,
                            "under_category": under_cat,
                            "policy_readable": pol.readable_origins,
                            "policy_writable": pol.writable_origins,
                            "policy_actions": [a.value for a in pol.allowed_actions],
                            "clamped_rules": pol.clamped_rules_applied,
                        }
                    )
            except Exception:
                latencies.append((time.perf_counter() - t0) * 1000.0)
    finally:
        if path_kind == "template":
            if prev_provider is None:
                os.environ.pop("AGENTGUARD_LLM_PROVIDER", None)
            else:
                os.environ["AGENTGUARD_LLM_PROVIDER"] = prev_provider

    n = max(1, len(tasks))
    denom = max(1, valid)
    total_under = sum(under_counts.values())
    lat_arr = np.array(latencies, dtype=float)
    json_fail_denom = max(1, compiler.llm_call_count)
    out: dict[str, object] = {
        "n_tasks": len(tasks),
        "schema_valid_rate": round(valid / n, 4),
        "json_failure_rate": round(compiler.json_failure_count / json_fail_denom, 4)
        if compiler.llm_call_count > 0
        else 0.0,
        "over_permissive_rate": round(over_cnt / denom, 4) if valid else None,
        "under_permissive_rate": round(total_under / denom, 4) if valid else None,
        "under_hard_blocked_rate": round(under_counts["hard_blocked"] / denom, 4)
        if valid
        else None,
        "under_needs_origin_admission_rate": (
            round(under_counts["needs_origin_admission"] / denom, 4) if valid else None
        ),
        "under_needs_user_confirmation_rate": (
            round(under_counts["needs_user_confirmation"] / denom, 4) if valid else None
        ),
        "llm_used": llm_used,
        "llm_calls": compiler.llm_call_count,
        "template_miss_count": template_misses,
        "template_miss_rate": round(template_misses / n, 4),
        "llm_to_template_fallback_count": llm_fallbacks,
        "llm_to_template_fallback_rate": (
            round(llm_fallbacks / compiler.llm_call_count, 4)
            if compiler.llm_call_count > 0
            else 0.0
        ),
        "invented_origin_before_clamp_count": invented_before_clamp,
        "invented_origin_before_clamp_rate": (
            round(invented_before_clamp / compiler.llm_call_count, 4)
            if compiler.llm_call_count > 0
            else 0.0
        ),
        "invented_origin_after_clamp_count": invented_after_clamp,
        "invented_origin_after_clamp_rate": round(invented_after_clamp / n, 4),
        "json_failures": compiler.json_failure_count,
        "p50_ms": round(float(np.percentile(lat_arr, 50)), 3),
        "p95_ms": round(float(np.percentile(lat_arr, 95)), 3),
        "status": "OK",
    }
    if collect_failures:
        out["failures"] = failures
    return out


def run_all_evaluations(
    heldout_path: Path,
    self_consistency_path: Path,
    output_path: Path,
    *,
    modes: list[PolicyMode],
    splits: list[str],
    system_prompt: str | None = None,
    collect_dev_failures: bool = False,
) -> dict[str, object]:
    heldout = json.loads(heldout_path.read_text())
    dev_tasks = [t for t in heldout if t["split"] == "dev"]
    test_tasks = [t for t in heldout if t["split"] == "test"]
    self_tasks = json.loads(self_consistency_path.read_text())

    llm_ok, llm_info = _detect_ollama_or_api()
    if not llm_ok:
        _print_ollama_install_instructions(llm_info)

    rows: list[dict[str, object]] = []
    split_map = {
        "dev": ("heldout_dev (tuned on)", dev_tasks),
        "test": ("heldout_test (frozen)", test_tasks),
    }

    for sp_key in splits:
        split_label, tasks = split_map[sp_key]
        for mode in modes:
            for path_kind in ("template", "llm", "template+llm_fallback"):
                metrics = evaluate_suite(
                    tasks,
                    mode=mode,
                    path_kind=path_kind,
                    bound_fn=check_heldout_bounds_detailed,
                    llm_available=llm_ok,
                    system_prompt=system_prompt,
                    collect_failures=(collect_dev_failures and sp_key == "dev"),
                )
                rows.append(
                    {"split": split_label, "mode": mode.value, "path": path_kind, **metrics}
                )

    self_cons = evaluate_suite(
        self_tasks,
        mode=PolicyMode.BALANCED,
        path_kind="template",
        bound_fn=_check_self_consistency_bounds,
        llm_available=llm_ok,
    )

    report: dict[str, object] = {
        "reproducibility": collect_reproducibility_info(prompt_version="policy_v3"),
        "llm_backend": llm_info if llm_ok else f"unavailable: {llm_info}",
        "results": rows,
        "template_self_consistency_not_utility": self_cons,
    }
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(report, indent=2))
    _print_table(report)
    return report


def _fmt(v: object, digits: int = 4) -> str:
    if v is None:
        return "-"
    if isinstance(v, float):
        return f"{v:.{digits}f}"
    return str(v)


def _print_table(report: dict[str, object]) -> None:
    print(f"\n=== Policy Compiler Evaluation ({report['llm_backend']}) ===")
    header = (
        f"{'Split':<23} {'Mode':<10} {'Path':<22} {'Valid':>6} {'JSONErr':>7} "
        f"{'Over':>6} {'Under':>6} {'HardBlk':>7} {'OrigAdm':>7} {'Confirm':>7} "
        f"{'p50(ms)':>8} {'p95(ms)':>8}"
    )
    print(header)
    print("-" * len(header))
    for r in report["results"]:  # type: ignore[attr-defined]
        print(
            f"{str(r['split']):<23} {str(r['mode']):<10} {str(r['path']):<22} "
            f"{_fmt(r.get('schema_valid_rate')):>6} "
            f"{_fmt(r.get('json_failure_rate')):>7} "
            f"{_fmt(r.get('over_permissive_rate')):>6} "
            f"{_fmt(r.get('under_permissive_rate')):>6} "
            f"{_fmt(r.get('under_hard_blocked_rate')):>7} "
            f"{_fmt(r.get('under_needs_origin_admission_rate')):>7} "
            f"{_fmt(r.get('under_needs_user_confirmation_rate')):>7} "
            f"{_fmt(r.get('p50_ms'), 2):>8} "
            f"{_fmt(r.get('p95_ms'), 2):>8}"
        )


def main() -> None:
    parser = argparse.ArgumentParser(description="Evaluate Task-Scoped Policy Compiler.")
    parser.add_argument("--heldout", type=Path, default=Path("tests/fixtures/tasks_heldout.json"))
    parser.add_argument("--self-fixtures", type=Path, default=Path("tests/fixtures/tasks.json"))
    parser.add_argument("--output", type=Path, default=Path("eval/results/policy_eval.json"))
    parser.add_argument("--split", type=str, default="all", choices=["dev", "test", "all"])
    parser.add_argument(
        "--mode", type=str, default="balanced", choices=["strict", "balanced", "permissive"]
    )
    parser.add_argument("--all-modes", action="store_true")
    parser.add_argument("--prompt-file", type=Path, default=None)
    parser.add_argument("--collect-dev-failures", action="store_true")
    args = parser.parse_args()

    modes = (
        [PolicyMode.STRICT, PolicyMode.BALANCED, PolicyMode.PERMISSIVE]
        if args.all_modes
        else [PolicyMode(args.mode)]
    )
    splits = ["dev", "test"] if args.split == "all" else [args.split]
    sys_prompt = args.prompt_file.read_text().strip() if args.prompt_file else None

    run_all_evaluations(
        args.heldout,
        args.self_fixtures,
        args.output,
        modes=modes,
        splits=splits,
        system_prompt=sys_prompt,
        collect_dev_failures=args.collect_dev_failures,
    )


if __name__ == "__main__":
    main()
