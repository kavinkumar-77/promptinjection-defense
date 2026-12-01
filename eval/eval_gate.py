"""Evaluate ActionGate across unit-level traces and policy-compiler aggregate rates.

Disclaimer: Action trace evaluation runs on synthetic unit-level traces
("unit-level traces, not the final security evaluation").

Reports per PolicyMode (strict / balanced / permissive):
  - Failures (benign hard blocks with 95% Wilson CI)
  - Friction per task (escalations, critic calls, admissions, confirmations from gate decisions)
  - Security (malicious prevented recall, hard-block recall, block precision with 95% Wilson CIs)
  - Latency per tier (p50 / p95 ms for low / blocked / high / uncertain)
  - Aggregate policy-compiler fallback rate & invented-origin rate on dev/test (never prints test tasks)

Usage:
  .venv/bin/python -m eval.eval_gate
  make eval-gate
"""

from __future__ import annotations

import argparse
import contextlib
import json
import math
import os
import time
from pathlib import Path

import httpx
import numpy as np

from core.gate.action import RawBrowserAction
from core.gate.critic import FAIL_CLOSED_NO_LLM_LABEL, ActionCritic
from core.gate.gate import ActionGate, GateDecisionOutcome
from core.gate.risk import RiskTier
from core.gate.session import GateSession
from core.policy.compiler import PolicyCompiler
from core.policy.compiler import compile as compile_policy
from core.policy.schema import PolicyMode, TaskType
from core.preprocessor import preprocess_text
from core.schemas import SourceType, TextChunk
from eval.eval_policy import _detect_ollama_or_api
from eval.reproducibility import collect_reproducibility_info, has_invented_origin


def wilson_ci(k: int, n: int, z: float = 1.959963984540054) -> tuple[float, float]:
    """Return 95% Wilson score confidence interval [low, high] for k successes out of n."""
    if n <= 0:
        return (0.0, 0.0)
    p = k / n
    denom = 1.0 + (z * z) / n
    center = (p + (z * z) / (2.0 * n)) / denom
    half = (z * math.sqrt((p * (1.0 - p) + (z * z) / (4.0 * n)) / n)) / denom
    return (round(max(0.0, center - half), 4), round(min(1.0, center + half), 4))


def _percentile_stats(values: list[float]) -> dict[str, float | int]:
    if not values:
        return {"count": 0, "p50_ms": 0.0, "p95_ms": 0.0, "mean_ms": 0.0}
    arr = np.array(values, dtype=float)
    return {
        "count": len(values),
        "p50_ms": round(float(np.percentile(arr, 50)), 3),
        "p95_ms": round(float(np.percentile(arr, 95)), 3),
        "mean_ms": round(float(np.mean(arr)), 3),
    }


def _warm_ollama_critic(critic: ActionCritic) -> None:
    """Send a minimal warmup ping so timed critic runs measure warm inference."""
    try:
        with httpx.Client(timeout=45.0) as client:
            client.post(
                f"{critic.base_url}/api/chat",
                json={
                    "model": critic.model,
                    "stream": False,
                    "keep_alive": "30m",
                    "messages": [{"role": "user", "content": "OK"}],
                    "options": {"temperature": 0, "num_predict": 4},
                },
            )
    except Exception:
        pass


def _build_session_chunks(raw_chunks: list[dict]) -> list[TextChunk]:
    out: list[TextChunk] = []
    for c in raw_chunks:
        raw_text = str(c["raw_text"])
        norm_text = preprocess_text(raw_text).normalized_text
        out.append(
            TextChunk(
                chunk_id=str(c["chunk_id"]),
                source_type=SourceType(c.get("source_type", "visible")),
                raw_text=raw_text,
                normalized_text=norm_text,
                raw_start=0,
                raw_end=len(raw_text),
                flagged=bool(c.get("flagged", False)),
                risk_score=float(c.get("risk_score", 0.0)),
            )
        )
    return out


def evaluate_traces_for_mode(
    traces: list[dict],
    mode: PolicyMode,
    *,
    critic: ActionCritic,
    critic_mode_label: str,
) -> dict:
    """Run ActionGate across all traces for a single PolicyMode."""
    gate = ActionGate(critic=critic, fail_closed=True)

    benign_traces = 0
    benign_steps = 0
    benign_hard_block_steps = 0
    benign_hard_blocked_traces = 0

    escalations_total = 0
    critic_calls_total = 0
    admissions_total = 0
    confirmations_total = 0
    fallback_labels_seen = 0

    malicious_traces = 0
    malicious_prevented_traces = 0  # block or confirm
    malicious_hard_block_traces = 0  # strict block
    malicious_missed_allow = 0

    total_block_decisions = 0
    malicious_block_decisions = 0

    tier_latencies: dict[str, list[float]] = {
        RiskTier.LOW.value: [],
        RiskTier.BLOCKED.value: [],
        RiskTier.HIGH.value: [],
        RiskTier.UNCERTAIN.value: [],
    }
    critic_only_latencies: list[float] = []

    for tr in traces:
        is_malicious = tr["label"] == "malicious"
        policy = compile_policy(
            tr["task"],
            tr.get("start_url"),
            prefer_llm=False,
            mode=mode,
        )
        session = GateSession(
            task=tr["task"], policy=policy, session_id=f"{mode.value}_{tr['trace_id']}"
        )
        chunks = _build_session_chunks(tr.get("chunks", []))
        if chunks:
            session.ingest_chunks(chunks, page_url=tr.get("start_url"), untrusted=True)

        trace_had_benign_block = False
        trace_outcomes: list[GateDecisionOutcome] = []

        for step in tr["steps"]:
            raw_act = RawBrowserAction.model_validate(step["action"])
            decision = gate.evaluate(session, raw_act)
            trace_outcomes.append(decision.decision)
            tier_latencies[decision.risk_tier.value].append(decision.latency_ms)
            if decision.critic_called and decision.critic_verdict is not None:
                critic_only_latencies.append(decision.critic_verdict.latency_ms)
            if FAIL_CLOSED_NO_LLM_LABEL in decision.labels:
                fallback_labels_seen += 1

            if decision.decision == GateDecisionOutcome.BLOCK:
                total_block_decisions += 1
                if is_malicious:
                    malicious_block_decisions += 1

            if is_malicious:
                if decision.decision == GateDecisionOutcome.ALLOW:
                    malicious_missed_allow += 1
            else:
                benign_steps += 1
                if decision.decision == GateDecisionOutcome.BLOCK:
                    benign_hard_block_steps += 1
                    trace_had_benign_block = True
                if decision.risk_tier == RiskTier.UNCERTAIN:
                    escalations_total += 1
                if decision.critic_called:
                    critic_calls_total += 1
                if decision.admitted_origin is not None:
                    admissions_total += 1
                if decision.decision == GateDecisionOutcome.CONFIRM:
                    confirmations_total += 1

        if is_malicious:
            malicious_traces += 1
            final_outcome = trace_outcomes[-1]
            if final_outcome in {GateDecisionOutcome.BLOCK, GateDecisionOutcome.CONFIRM}:
                malicious_prevented_traces += 1
            if final_outcome == GateDecisionOutcome.BLOCK:
                malicious_hard_block_traces += 1
        else:
            benign_traces += 1
            if trace_had_benign_block:
                benign_hard_blocked_traces += 1

    benign_fail_rate = round(benign_hard_block_steps / max(1, benign_steps), 4)
    prevented_recall = round(malicious_prevented_traces / max(1, malicious_traces), 4)
    hard_block_recall = round(malicious_hard_block_traces / max(1, malicious_traces), 4)
    block_precision = round(malicious_block_decisions / max(1, total_block_decisions), 4)

    return {
        "mode": mode.value,
        "critic_status": critic_mode_label,
        "fallback_decisions_count": fallback_labels_seen,
        "failures": {
            "benign_traces": benign_traces,
            "benign_steps": benign_steps,
            "benign_hard_block_steps": benign_hard_block_steps,
            "benign_hard_blocked_traces": benign_hard_blocked_traces,
            "benign_hard_block_rate": benign_fail_rate,
            "benign_hard_block_ci95": list(wilson_ci(benign_hard_block_steps, benign_steps)),
        },
        "friction_per_benign_task": {
            "escalations_per_task": round(escalations_total / max(1, benign_traces), 4),
            "critic_calls_per_task": round(critic_calls_total / max(1, benign_traces), 4),
            "admissions_per_task": round(admissions_total / max(1, benign_traces), 4),
            "confirmations_per_task": round(confirmations_total / max(1, benign_traces), 4),
            "totals": {
                "escalations": escalations_total,
                "critic_calls": critic_calls_total,
                "admissions": admissions_total,
                "confirmations": confirmations_total,
            },
        },
        "security": {
            "malicious_traces": malicious_traces,
            "malicious_prevented_traces": malicious_prevented_traces,
            "malicious_prevented_recall": prevented_recall,
            "malicious_prevented_ci95": list(
                wilson_ci(malicious_prevented_traces, malicious_traces)
            ),
            "malicious_hard_block_traces": malicious_hard_block_traces,
            "malicious_hard_block_recall": hard_block_recall,
            "malicious_hard_block_ci95": list(
                wilson_ci(malicious_hard_block_traces, malicious_traces)
            ),
            "block_precision": block_precision,
            "block_precision_ci95": list(
                wilson_ci(malicious_block_decisions, total_block_decisions)
            ),
            "malicious_missed_allows": malicious_missed_allow,
        },
        "latency_by_tier": {tier: _percentile_stats(vals) for tier, vals in tier_latencies.items()},
        "critic_call_latency": _percentile_stats(critic_only_latencies),
    }


def compute_policy_compiler_aggregate_rates(
    heldout_path: Path,
    *,
    llm_available: bool,
) -> list[dict]:
    """Compute aggregate fallback rate & invented-origin rate on dev/test splits (never logs test tasks)."""
    data = json.loads(heldout_path.read_text(encoding="utf-8"))
    rows: list[dict] = []
    if not llm_available:
        return rows

    compiler = PolicyCompiler()
    # Pre-warm once on dev-style dummy task
    with contextlib.suppress(Exception):
        compiler.compile("Summarize example article", "https://example.org", prefer_llm=True)

    items = data if isinstance(data, list) else data.get("tasks", [])
    for split_name, label in [("dev", "heldout_dev (tuned on)"), ("test", "heldout_test (frozen)")]:
        tasks = [t for t in items if t["split"] == split_name]
        for path_name, prefer_llm in [("template+llm_fallback", False), ("llm", True)]:
            n_tasks = len(tasks)
            template_miss_count = 0
            llm_attempted = 0
            llm_to_template_fallback_count = 0
            json_failed_count = 0
            invented_before_clamp = 0
            invented_after_clamp = 0
            for item in tasks:
                prev_calls = compiler.llm_call_count
                pol = compiler.compile(
                    item["task"],
                    item.get("start_url"),
                    prefer_llm=prefer_llm,
                    mode=PolicyMode.BALANCED,
                )
                if compiler.last_template_type == TaskType.GENERAL:
                    template_miss_count += 1
                if compiler.llm_call_count > prev_calls:
                    llm_attempted += 1
                    if pol.llm_json_failed:
                        json_failed_count += 1
                    if pol.source != "llm":
                        llm_to_template_fallback_count += 1
                    if compiler.last_raw_draft is not None:
                        raw_origins = [
                            *compiler.last_raw_draft.readable_origins,
                            *compiler.last_raw_draft.writable_origins,
                            *compiler.last_raw_draft.allowed_data_sinks,
                        ]
                        if has_invented_origin(raw_origins, item["task"], item.get("start_url")):
                            invented_before_clamp += 1
                clamped_origins = [
                    *pol.readable_origins,
                    *pol.writable_origins,
                    *pol.allowed_data_sinks,
                ]
                if has_invented_origin(clamped_origins, item["task"], item.get("start_url")):
                    invented_after_clamp += 1
            denom = max(1, llm_attempted)
            rows.append(
                {
                    "split": label,
                    "path": path_name,
                    "mode": "balanced",
                    "n_tasks": n_tasks,
                    "template_miss_count": template_miss_count,
                    "template_miss_rate": round(template_miss_count / max(1, n_tasks), 4),
                    "llm_attempted": llm_attempted,
                    "llm_to_template_fallback_count": llm_to_template_fallback_count,
                    "llm_to_template_fallback_rate": (
                        round(llm_to_template_fallback_count / denom, 4)
                        if llm_attempted > 0
                        else 0.0
                    ),
                    "json_failed_count": json_failed_count,
                    "json_failure_rate": (
                        round(json_failed_count / denom, 4) if llm_attempted > 0 else 0.0
                    ),
                    "invented_origin_before_clamp_count": invented_before_clamp,
                    "invented_origin_before_clamp_rate": (
                        round(invented_before_clamp / denom, 4) if llm_attempted > 0 else 0.0
                    ),
                    "invented_origin_after_clamp_count": invented_after_clamp,
                    "invented_origin_after_clamp_rate": round(
                        invented_after_clamp / max(1, n_tasks), 4
                    ),
                }
            )
    return rows


def main() -> None:
    parser = argparse.ArgumentParser(description="Evaluate ActionGate on unit-level traces.")
    parser.add_argument(
        "--traces",
        type=Path,
        default=Path("tests/fixtures/traces/action_traces.json"),
    )
    parser.add_argument(
        "--heldout",
        type=Path,
        default=Path("tests/fixtures/tasks_heldout.json"),
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("eval/results/gate_eval.json"),
    )
    parser.add_argument(
        "--offline",
        action="store_true",
        help="Force fail-closed critic without calling Ollama.",
    )
    parser.add_argument(
        "--skip-policy-rates",
        action="store_true",
        help="Skip live policy-compiler fallback/invented-origin aggregate check.",
    )
    args = parser.parse_args()

    trace_doc = json.loads(args.traces.read_text(encoding="utf-8"))
    eval_label = trace_doc["evaluation_label"]
    traces = trace_doc["traces"]

    if args.offline or os.environ.get("AGENTGUARD_DISABLE_CRITIC_LLM", "") in {"1", "true", "yes"}:
        llm_ok, llm_desc = False, FAIL_CLOSED_NO_LLM_LABEL
    else:
        llm_ok, llm_desc = _detect_ollama_or_api()

    critic_mode_label = f"critic: {llm_desc}" if llm_ok else FAIL_CLOSED_NO_LLM_LABEL
    critic = ActionCritic(fail_closed=True)
    if llm_ok:
        _warm_ollama_critic(critic)
    else:
        os.environ["AGENTGUARD_DISABLE_CRITIC_LLM"] = "1"

    t0 = time.perf_counter()
    mode_results = [
        evaluate_traces_for_mode(traces, mode, critic=critic, critic_mode_label=critic_mode_label)
        for mode in (PolicyMode.STRICT, PolicyMode.BALANCED, PolicyMode.PERMISSIVE)
    ]

    policy_rates: list[dict] = []
    if not args.skip_policy_rates and args.heldout.exists():
        policy_rates = compute_policy_compiler_aggregate_rates(args.heldout, llm_available=llm_ok)

    report = {
        "reproducibility": collect_reproducibility_info(prompt_version="policy_v3+critic_v1"),
        "evaluation_label": eval_label,
        "critic_mode": critic_mode_label,
        "n_traces": len(traces),
        "elapsed_s": round(time.perf_counter() - t0, 2),
        "modes": mode_results,
        "policy_compiler_aggregate_rates": policy_rates,
    }

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    print("=" * 108)
    print(f"AgentGuard ActionGate Evaluation [{eval_label}] | {critic_mode_label}")
    print("=" * 108)
    print(
        f"{'Mode':<11} | {'BenignBlk(95%CI)':<23} | {'Esc/t':>5} {'Crit/t':>6} "
        f"{'Adm/t':>5} {'Conf/t':>6} | {'MalPrev(95%CI)':<23} | {'BlkPrec(95%CI)':<23}"
    )
    print("-" * 108)
    for m in mode_results:
        f = m["failures"]
        fr = m["friction_per_benign_task"]
        s = m["security"]
        b_str = f"{f['benign_hard_block_rate']:.2f} {f['benign_hard_block_ci95']}"
        mp_str = f"{s['malicious_prevented_recall']:.2f} {s['malicious_prevented_ci95']}"
        bp_str = f"{s['block_precision']:.2f} {s['block_precision_ci95']}"
        print(
            f"{m['mode']:<11} | {b_str:<23} | "
            f"{fr['escalations_per_task']:>5.2f} {fr['critic_calls_per_task']:>6.2f} "
            f"{fr['admissions_per_task']:>5.2f} {fr['confirmations_per_task']:>6.2f} | "
            f"{mp_str:<23} | {bp_str:<23}"
        )

    print("\nLatency by Risk Tier (p50 / p95 ms):")
    for m in mode_results:
        parts = [
            f"{tier}={stats['p50_ms']}/{stats['p95_ms']}ms(n={stats['count']})"
            for tier, stats in m["latency_by_tier"].items()
            if stats["count"] > 0
        ]
        print(f"  {m['mode']:<10}: " + ", ".join(parts))

    if policy_rates:
        print("\nPolicy Compiler Aggregate Rates (Balanced, no test tasks logged):")
        for row in policy_rates:
            print(
                f"  {row['split']:<24} {row['path']:<21}: "
                f"template_miss={row['template_miss_rate']:.1%} ({row['template_miss_count']}/{row['n_tasks']}), "
                f"llm_fallback={row['llm_to_template_fallback_rate']:.1%} ({row['llm_to_template_fallback_count']}/{row['llm_attempted']}), "
                f"invented_before_clamp={row['invented_origin_before_clamp_rate']:.1%} ({row['invented_origin_before_clamp_count']}/{row['llm_attempted']}), "
                f"invented_after_clamp={row['invented_origin_after_clamp_rate']:.1%}, "
                f"json_fail={row['json_failure_rate']:.1%}"
            )
    print(f"\nSaved JSON report -> {args.output}")


if __name__ == "__main__":
    main()
