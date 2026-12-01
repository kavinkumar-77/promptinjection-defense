"""Sweep PolicyMode (strict / balanced / permissive) across held-out dev & test task splits.

Usage:
  .venv/bin/python -m eval.sweep_policy_modes
  make sweep-policy
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from core.policy.schema import PolicyMode
from eval.eval_policy import check_heldout_bounds_detailed, evaluate_suite
from eval.reproducibility import collect_reproducibility_info


def sweep_modes(heldout_path: Path, output_path: Path) -> dict[str, object]:
    heldout = json.loads(heldout_path.read_text())
    dev_tasks = [t for t in heldout if t["split"] == "dev"]
    test_tasks = [t for t in heldout if t["split"] == "test"]

    rows: list[dict[str, object]] = []
    for split_name, tasks in (
        ("heldout_dev (tuned on)", dev_tasks),
        ("heldout_test (frozen)", test_tasks),
    ):
        for mode in (PolicyMode.STRICT, PolicyMode.BALANCED, PolicyMode.PERMISSIVE):
            metrics = evaluate_suite(
                tasks,
                mode=mode,
                path_kind="template",
                bound_fn=check_heldout_bounds_detailed,
                llm_available=False,
            )
            rows.append({"split": split_name, "mode": mode.value, **metrics})

    payload = {
        "reproducibility": collect_reproducibility_info(prompt_version="policy_v3"),
        "heldout_path": str(heldout_path),
        "sweep": rows,
    }
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(payload, indent=2))

    print("\n=== Policy Mode Sweep (strict / balanced / permissive) ===")
    header = (
        f"{'Split':<23} {'Mode':<10} {'N':>3} {'Valid':>6} {'Over':>6} {'Under':>6} "
        f"{'HardBlk':>7} {'OrigAdm':>7} {'Confirm':>7} {'p50(ms)':>7}"
    )
    print(header)
    print("-" * len(header))
    for r in rows:
        print(
            f"{str(r['split']):<23} {str(r['mode']):<10} {r['n_tasks']:>3} "
            f"{r['schema_valid_rate']:>6.4f} {r['over_permissive_rate']:>6.4f} "
            f"{r['under_permissive_rate']:>6.4f} {r['under_hard_blocked_rate']:>7.4f} "
            f"{r['under_needs_origin_admission_rate']:>7.4f} "
            f"{r['under_needs_user_confirmation_rate']:>7.4f} {r['p50_ms']:>7.3f}"
        )
    return payload


def main() -> None:
    parser = argparse.ArgumentParser(description="Sweep policy strictness modes.")
    parser.add_argument("--heldout", type=Path, default=Path("tests/fixtures/tasks_heldout.json"))
    parser.add_argument("--output", type=Path, default=Path("eval/results/policy_mode_sweep.json"))
    args = parser.parse_args()
    sweep_modes(args.heldout, args.output)


if __name__ == "__main__":
    main()
