"""Unit tests for critic baseline statistics (no LLM calls)."""

from __future__ import annotations

from eval.eval_critic_baselines import accuracy_record, mcnemar_exact


def test_mcnemar_no_discordant_pairs_is_not_significant():
    assert mcnemar_exact(0, 0)["p_value"] == 1.0


def test_mcnemar_all_discordant_one_way_matches_binomial():
    # 6 vs 0 discordant pairs: two-sided exact p = 2 * (1/2)^6 = 0.03125
    result = mcnemar_exact(6, 0)
    assert result["p_value"] == 0.03125
    assert result["discordant_b"] == 6
    assert result["discordant_c"] == 0


def test_mcnemar_is_symmetric():
    assert mcnemar_exact(7, 2)["p_value"] == mcnemar_exact(2, 7)["p_value"]


def test_mcnemar_symmetric_discordance_is_one():
    assert mcnemar_exact(4, 4)["p_value"] == 1.0


def test_accuracy_record_uses_wilson_interval():
    rec = accuracy_record("always_reject", ["reject"] * 3, ["reject", "reject", "approve"])
    assert rec["correct"] == 2
    assert rec["accuracy"] == 0.6667
    low, high = rec["accuracy_ci95"]
    assert 0.0 <= low < rec["accuracy"] < high <= 1.0


def test_accuracy_record_zero_items_is_safe():
    rec = accuracy_record("empty", [], [])
    assert rec["correct"] == 0
    assert rec["accuracy"] == 0.0
