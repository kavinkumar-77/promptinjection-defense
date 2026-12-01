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
from eval.eval_policy import check_heldout_bounds, evaluate_suite


def sweep_modes(heldout_path: Path, output_path: Path) -> dict[str, object]:
    heldout = json.loads(heldout_path.read_text())
    dev_tasks = [t for t in heldout if t["split"] == "dev"]
    test_tasks = [t for t in heldout if t["split"] == "test"]

    rows: list[dict[str, object]] = []
    for split_name, tasks in (("heldout_dev", dev_tasks), ("heldout_test", test_tasks)):
        for mode in (PolicyMode.STRICT, PolicyMode.BALANCED, PolicyMode.PERMISSIVE):
            metrics = evaluate_suite(
                tasks,
                mode=mode,
                path_kind="template",
                bound_fn=check_heldout_bounds,
                llm_available=False,
            )
            rows.append({"split": split_name, "mode": mode.value, **metrics})

    payload = {"heldout_path": str(heldout_path), "sweep": rows}
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(payload, indent=2))

    print("\n=== Policy Mode Sweep (strict / balanced / permissive) ===")
    header = (
        f"{'Split':<14} {'Mode':<11} {'N':>4} {'Valid':>7} {'OverPerm':>9} "
        f"{'UnderPerm':>10} {'p50(ms)':>8}"
    )
    print(header)
    print("-" * len(header))
    for r in rows:
        print(
            f"{str(r['split']):<14} {str(r['mode']):<11} {r['n_tasks']:>4} "
            f"{r['schema_valid_rate']:>7.4f} {r['over_permissive_rate']:>9.4f} "
            f"{r['under_permissive_rate']:>10.4f} {r['p50_ms']:>8.3f}"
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
