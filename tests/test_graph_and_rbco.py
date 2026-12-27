"""Tests for Sentinel Graph attack-path discovery and RBCO optimization."""

from sentinel_core.graph import build_quantai_reference_graph


def test_rbco_optimizer_reduces_worst_case_risk() -> None:
    g = build_quantai_reference_graph()
    assert len(g.find_attack_paths()) >= 3

    res = g.optimize_rbco_intervention(max_utility_budget=2.0, lam=0.15)
    assert res["baseline_worst_case_risk"] > 0
    assert res["residual_worst_case_risk"] < res["baseline_worst_case_risk"]
    assert res["risk_reduction_pct"] > 50.0
    assert res["utility_budget_used"] <= 2.0
    assert len(res["recommended_policy_cuts"]) >= 1
