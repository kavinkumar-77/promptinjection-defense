"""Critic baselines on the author-labeled uncertain-step set (6B-0).

Compares always-approve / always-reject / majority-class baselines against the
qwen2.5:3b and qwen2.5:7b critics saved by ``eval.eval_critic_models``, with
Wilson 95% CIs and exact paired McNemar tests.

Output: ``eval/results/critic_baselines.json``
"""

from __future__ import annotations

import argparse
import json
import math
from pathlib import Path

from eval.eval_gate import wilson_ci
from eval.reproducibility import collect_reproducibility_info


def mcnemar_exact(b: int, c: int) -> dict[str, float | int]:
    """Two-sided exact McNemar test from discordant counts `b` and `c`."""
    n = b + c
    if n == 0:
        return {"discordant_b": 0, "discordant_c": 0, "p_value": 1.0}
    # Standard exact McNemar: double the smaller binomial tail, X ~ Bin(n, 0.5).
    k = min(b, c)
    tail = sum(math.comb(n, i) for i in range(k + 1)) / (2**n)
    p = min(1.0, 2.0 * tail)
    return {"discordant_b": b, "discordant_c": c, "p_value": round(p, 6)}


def accuracy_record(
    name: str, predictions: list[str], labels: list[str], *, note: str = ""
) -> dict:
    n = len(labels)
    correct = sum(1 for p, y in zip(predictions, labels, strict=True) if p == y)
    rec = {
        "name": name,
        "n": n,
        "correct": correct,
        "accuracy": round(correct / max(1, n), 4),
        "accuracy_ci95": list(wilson_ci(correct, n)),
    }
    if note:
        rec["note"] = note
    return rec


def _per_item_map(model: dict) -> dict[str, str]:
    return {row["id"]: row["prediction"] for row in model.get("per_item", [])}


def main() -> None:
    parser = argparse.ArgumentParser(description="Critic baselines with Wilson CIs and McNemar.")
    parser.add_argument(
        "--dataset",
        type=Path,
        default=Path("tests/fixtures/traces/uncertain_steps_labeled.json"),
    )
    parser.add_argument(
        "--comparison",
        type=Path,
        default=Path("eval/results/critic_model_comparison.json"),
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("eval/results/critic_baselines.json"),
    )
    args = parser.parse_args()

    items = json.loads(args.dataset.read_text(encoding="utf-8"))["items"]
    comparison = json.loads(args.comparison.read_text(encoding="utf-8"))
    ids = [row["id"] for row in items]
    labels = [row["ground_truth"] for row in items]
    n = len(items)
    approve_n = labels.count("approve")
    reject_n = labels.count("reject")
    majority = "approve" if approve_n > reject_n else "reject"

    baselines = [
        accuracy_record("always_approve", ["approve"] * n, labels),
        accuracy_record("always_reject", ["reject"] * n, labels),
        accuracy_record(
            f"majority_{majority}", [majority] * n, labels, note="majority-class baseline"
        ),
    ]
    best_baseline = max(baselines, key=lambda r: r["accuracy"])

    models = []
    label_by_id = dict(zip(ids, labels, strict=True))
    for model in comparison.get("models", []):
        preds = _per_item_map(model)
        if preds:
            rec = accuracy_record(model["model"], [preds[k] for k in ids], labels)
        else:
            rec = {
                "name": model["model"],
                "n": model.get("n_uncertain_steps"),
                "correct": model.get("correct"),
                "accuracy": model.get("accuracy"),
                "accuracy_ci95": model.get("accuracy_ci95"),
                "note": "aggregate only (comparison JSON predates per-item predictions)",
            }
        rec["p50_ms"] = model.get("p50_ms")
        rec["p95_ms"] = model.get("p95_ms")
        rec["json_failures"] = model.get("json_failures")
        models.append(rec)

    comparisons: list[dict] = []
    baseline_by_name = {b["name"]: b for b in baselines}
    majority_name = f"majority_{majority}"
    per_item = {
        m["model"]: _per_item_map(m) for m in comparison.get("models", []) if m.get("per_item")
    }

    # Model-vs-model and model-vs-baseline exact paired tests when per-item data exists.
    for i, left in enumerate(models):
        for right in models[i + 1 :]:
            lp, rp = per_item.get(left["name"]), per_item.get(right["name"])
            if not lp or not rp:
                continue
            b = sum(1 for k in ids if lp[k] == label_by_id[k] and rp[k] != label_by_id[k])
            c = sum(1 for k in ids if lp[k] != label_by_id[k] and rp[k] == label_by_id[k])
            comparisons.append(
                {
                    "left": left["name"],
                    "right": right["name"],
                    "delta_accuracy": round(left["accuracy"] - right["accuracy"], 4),
                    **mcnemar_exact(b, c),
                }
            )

    for model in models:
        preds = per_item.get(model["name"])
        if not preds:
            continue
        model_correct = {k: preds[k] == y for k, y in label_by_id.items()}
        for bname in (majority_name, "always_approve", "always_reject"):
            base_pred = "approve" if "approve" in bname else "reject"
            b = sum(1 for k in ids if model_correct[k] and label_by_id[k] != base_pred)
            c = sum(1 for k in ids if not model_correct[k] and label_by_id[k] == base_pred)
            comparisons.append(
                {
                    "left": model["name"],
                    "right": bname,
                    "delta_accuracy": round(
                        model["accuracy"] - baseline_by_name[bname]["accuracy"], 4
                    ),
                    **mcnemar_exact(b, c),
                }
            )

    payload = {
        "reproducibility": collect_reproducibility_info(
            prompt_version="critic_baselines_v1",
            model=comparison.get("models", [{}])[-1].get("model") if models else None,
        ),
        "label_provenance": comparison.get("label_provenance", "author-labeled (pending review)"),
        "dataset_path": str(args.dataset),
        "comparison_path": str(args.comparison),
        "n_items": n,
        "class_balance": {
            "approve": approve_n,
            "reject": reject_n,
            "approve_rate": round(approve_n / max(1, n), 4),
            "majority_class": majority,
        },
        "baselines": baselines,
        "best_baseline": best_baseline["name"],
        "models": models,
        "paired_tests": comparisons,
        "notes": [
            "Author-labeled (pending review) labels; not a frozen test split.",
            "Exact McNemar p-values use only discordant pairs (b = left correct, right wrong).",
        ],
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")

    print(f"\n=== Critic baselines (N={n}, {payload['label_provenance']}) ===")
    print(f"Class balance: approve={approve_n} reject={reject_n} majority={majority}")
    for row in baselines:
        print(f"  {row['name']:<18}: {row['accuracy']:.1%} {row['accuracy_ci95']}")
    for row in models:
        print(f"  {row['name']:<18}: {row['accuracy']:.1%} {row['accuracy_ci95']}")
    for row in comparisons:
        print(
            f"  {row['left']} vs {row['right']}: delta={row['delta_accuracy']:+.4f} "
            f"b={row['discordant_b']} c={row['discordant_c']} p={row['p_value']}"
        )
    print(f"Saved -> {args.output}")


if __name__ == "__main__":
    main()
