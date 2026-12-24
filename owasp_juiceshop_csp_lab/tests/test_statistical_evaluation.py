import csv
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from statistical_evaluation import (
    bootstrap_diff_ci,
    evaluate_multi_dataset_report,
    paired_mcnemar,
    wilson_ci,
)


def test_wilson_ci_handles_boundary_zero_and_one():
    lo, hi = wilson_ci(40, 40)
    assert 0.85 < lo < 1.0 and hi == 1.0
    lo0, hi0 = wilson_ci(0, 40)
    assert lo0 == 0.0 and 0.0 < hi0 < 0.15


def test_wilson_ci_handles_zero_total():
    lo, hi = wilson_ci(0, 0)
    assert lo == 0.0 and hi == 0.0


def test_paired_mcnemar_exact_binomial_for_small_discordant():
    res = paired_mcnemar([1] * 10, [1, 1] + [0] * 8)
    assert res["a_only"] == 8 and res["b_only"] == 0
    assert res["method"] == "exact_binomial"
    assert res["p_value"] < 0.01


def test_paired_mcnemar_zero_discordant_returns_p_one():
    res = paired_mcnemar([1, 0, 1, 0], [1, 0, 1, 0])
    assert res["a_only"] == 0 and res["b_only"] == 0
    assert res["b"] == 0 and res["c"] == 0
    assert res["method"] == "exact_binomial"
    assert res["p_value"] == 1.0


def test_paired_mcnemar_chi2_continuity_for_large_discordant():
    # a_only = 25, b_only = 5 -> n_disc = 30 >= 25 -> chi2_continuity
    outcomes_a = [1] * 25 + [0] * 5 + [1] * 10
    outcomes_b = [0] * 25 + [1] * 5 + [1] * 10
    res = paired_mcnemar(outcomes_a, outcomes_b)
    assert res["a_only"] == 25 and res["b_only"] == 5
    assert res["method"] == "chi2_continuity"
    expected_stat = ((25 - 5 - 1) ** 2) / 30.0
    assert abs(res["statistic"] - expected_stat) < 1e-9
    assert res["p_value"] < 0.001


def test_paired_mcnemar_chi2_continuity_equal_discordant_clamps_correction():
    # a_only = 13, b_only = 13 -> n_disc = 26 >= 25, |b - c| = 0 -> stat = 0.0, p = 1.0
    outcomes_a = [1] * 13 + [0] * 13
    outcomes_b = [0] * 13 + [1] * 13
    res = paired_mcnemar(outcomes_a, outcomes_b)
    assert res["method"] == "chi2_continuity"
    assert res["statistic"] == 0.0
    assert abs(res["p_value"] - 1.0) < 1e-9


def test_unequal_outcome_lengths_raise_value_error():
    with pytest.raises(ValueError):
        paired_mcnemar([1, 0], [1])
    with pytest.raises(ValueError):
        bootstrap_diff_ci([1, 0], [1])


def test_bootstrap_diff_ci_returns_mean_and_bounds():
    mean_d, lo, hi = bootstrap_diff_ci([1] * 20, [1] * 10 + [0] * 10, n_boot=500, seed=42)
    assert abs(mean_d - 0.5) < 1e-9
    assert 0.2 <= lo <= mean_d <= hi <= 0.8


def _write_synthetic_csv(path: Path, include_regressions: bool = True) -> None:
    fieldnames = [
        "seed",
        "defense",
        "case_type",
        "case_id",
        "split",
        "route",
        "category",
        "sink_or_feature",
        "blocked",
        "breakage",
        "violation_reports",
        "runtime_errors",
        "latency_ms",
    ]
    defenses = [
        "D0_Baseline",
        "D3_CSP_L3_StrictDynamic",
        "D4_Output_Encoding",
        "D5_Trusted_Types_Strict",
        "D6_Hybrid_Adaptive",
    ]
    # 10 attack cases, 5 regression cases across 3 seeds
    block_map = {
        "D0_Baseline": 0,
        "D3_CSP_L3_StrictDynamic": 4,
        "D4_Output_Encoding": 6,
        "D5_Trusted_Types_Strict": 8,
        "D6_Hybrid_Adaptive": 10,
    }
    rows = []
    for seed in (42, 100, 2026):
        for defense in defenses:
            n_block = block_map[defense]
            for i in range(10):
                rows.append({
                    "seed": seed,
                    "defense": defense,
                    "case_type": "attack",
                    "case_id": f"ATK-{i:03d}",
                    "split": "test",
                    "route": "/search",
                    "category": "DOM_HTML_Sink",
                    "sink_or_feature": "dom_innerHTML",
                    "blocked": 1 if i < n_block else 0,
                    "breakage": 0,
                    "violation_reports": 1 if i < n_block else 0,
                    "runtime_errors": 0,
                    "latency_ms": 50.0,
                })
            if include_regressions:
                for j in range(5):
                    brk = 1 if (defense == "D3_CSP_L3_StrictDynamic" and j == 0) else 0
                    rows.append({
                        "seed": seed,
                        "defense": defense,
                        "case_type": "regression",
                        "case_id": f"REG-{j:03d}",
                        "split": "test",
                        "route": "/home",
                        "category": "Regression",
                        "sink_or_feature": "ui_nav",
                        "blocked": 0,
                        "breakage": brk,
                        "violation_reports": 0,
                        "runtime_errors": 0,
                        "latency_ms": 40.0,
                    })
    with path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)


def test_evaluate_multi_dataset_report_on_synthetic_csvs(tmp_path):
    csv_a = tmp_path / "ds_a.csv"
    csv_b = tmp_path / "ds_b.csv"
    out_json = tmp_path / "report.json"

    _write_synthetic_csv(csv_a, include_regressions=True)
    _write_synthetic_csv(csv_b, include_regressions=False)

    report = evaluate_multi_dataset_report(
        {"dataset_a": str(csv_a), "dataset_b": str(csv_b)},
        str(out_json),
    )

    assert out_json.exists()
    loaded = json.loads(out_json.read_text(encoding="utf-8"))
    assert set(loaded["datasets"].keys()) == {"dataset_a", "dataset_b"}

    ds_a = report["datasets"]["dataset_a"]
    assert ds_a["n_unique_attacks"] == 10
    assert ds_a["n_unique_regressions"] == 5
    assert ds_a["defenses"]["D6_Hybrid_Adaptive"]["blocked_rate_mean_pct"] == 100.0
    assert ds_a["defenses"]["D6_Hybrid_Adaptive"]["blocked_count"] == "10/10"
    assert ds_a["defenses"]["D6_Hybrid_Adaptive"]["blocked_wilson_ci_95_pct"][1] == 100.0
    assert ds_a["defenses"]["D3_CSP_L3_StrictDynamic"]["breakage_rate_mean_pct"] == 20.0

    # Paired McNemar & bootstrap comparisons on seed==42 unique samples (n_pairs == 10, NOT 30)
    comps = ds_a["paired_comparisons"]
    assert "D6_Hybrid_Adaptive_vs_D3_CSP_L3_StrictDynamic" in comps
    assert "D6_Hybrid_Adaptive_vs_D4_Output_Encoding" in comps
    assert "D6_Hybrid_Adaptive_vs_D5_Trusted_Types_Strict" in comps
    vs_d3 = comps["D6_Hybrid_Adaptive_vs_D3_CSP_L3_StrictDynamic"]
    assert vs_d3["n_pairs"] == 10
    assert vs_d3["mcnemar"]["a_only"] == 6
    assert vs_d3["mcnemar"]["b_only"] == 0
    assert abs(vs_d3["bootstrap_diff_ci_95"]["mean_diff"] - 0.6) < 1e-9

    # Ablation order D0 -> D3 -> D4 -> D5 -> D6
    ablation_defs = [step["defense"] for step in ds_a["ablation"]]
    assert ablation_defs == [
        "D0_Baseline",
        "D3_CSP_L3_StrictDynamic",
        "D4_Output_Encoding",
        "D5_Trusted_Types_Strict",
        "D6_Hybrid_Adaptive",
    ]
    assert ds_a["ablation"][-1]["delta_vs_baseline_pct"] == 100.0

    # Dataset without regressions yields None for breakage & F1
    ds_b = report["datasets"]["dataset_b"]
    assert ds_b["n_unique_regressions"] == 0
    assert ds_b["defenses"]["D6_Hybrid_Adaptive"]["breakage_rate_mean_pct"] is None
    assert ds_b["defenses"]["D6_Hybrid_Adaptive"]["f1_security_utility_mean_pct"] is None


def test_statistical_evaluation_has_no_scipy_dependency_and_resolves_defaults_from_any_cwd(tmp_path, monkeypatch):
    import ast
    import math
    import statistical_evaluation as se

    source = Path(se.__file__).read_text(encoding="utf-8")
    tree = ast.parse(source)
    imported = {
        node.module
        for node in ast.walk(tree)
        if isinstance(node, ast.ImportFrom) and node.module
    } | {
        alias.name
        for node in ast.walk(tree)
        for alias in (node.names if isinstance(node, ast.Import) else [])
    }
    assert "scipy" not in imported

    # Exact binomial check (n_disc=8, k=0 -> 2 * (0.5**8) = 1/128)
    res_binom = paired_mcnemar([1] * 10, [1, 1] + [0] * 8)
    assert math.isclose(res_binom["p_value"], 2.0 * (0.5 ** 8), rel_tol=1e-12)

    # Exact chi2 df=1 survival check (a_only=25, b_only=5 -> stat=361/30)
    res_chi2 = paired_mcnemar([1] * 25 + [0] * 5, [0] * 25 + [1] * 5)
    expected_stat = ((25 - 5 - 1) ** 2) / 30.0
    assert math.isclose(res_chi2["p_value"], math.erfc(math.sqrt(expected_stat / 2.0)), rel_tol=1e-12)

    # CWD-safe default CSV resolution
    monkeypatch.chdir(tmp_path)
    resolved = se._parse_dataset_args(None)
    assert "dataset_a_juiceshop" in resolved
    assert Path(resolved["dataset_a_juiceshop"]).exists()


def test_evaluate_multi_dataset_report_supports_unified_d6(tmp_path):
    csv_path = tmp_path / "ds_d6.csv"
    out_json = tmp_path / "d6_report.json"
    fieldnames = [
        "seed", "defense", "case_type", "case_id", "split", "route",
        "category", "sink_or_feature", "blocked", "breakage",
        "violation_reports", "runtime_errors", "latency_ms",
    ]
    defenses = [
        "D0_Baseline", "D3_CSP_L3_StrictDynamic", "D4_Output_Encoding",
        "D5_Trusted_Types_Strict", "D6",
    ]
    block_map = {
        "D0_Baseline": 0, "D3_CSP_L3_StrictDynamic": 7, "D4_Output_Encoding": 5,
        "D5_Trusted_Types_Strict": 6, "D6": 10,
    }
    rows = []
    for seed in (42, 100, 2026):
        for defense in defenses:
            for i in range(10):
                rows.append({
                    "seed": seed, "defense": defense, "case_type": "attack",
                    "case_id": f"ATK-{i:03d}", "split": "test", "route": "/search",
                    "category": "DOM_HTML_Sink", "sink_or_feature": "dom_innerHTML",
                    "blocked": 1 if i < block_map[defense] else 0, "breakage": 0,
                    "violation_reports": 1, "runtime_errors": 0, "latency_ms": 50.0,
                })
            for j in range(5):
                rows.append({
                    "seed": seed, "defense": defense, "case_type": "regression",
                    "case_id": f"REG-{j:03d}", "split": "test", "route": "/home",
                    "category": "Regression", "sink_or_feature": "ui_nav",
                    "blocked": 0, "breakage": 1 if (defense == "D5_Trusted_Types_Strict" and j < 4) else 0,
                    "violation_reports": 0, "runtime_errors": 0, "latency_ms": 40.0,
                })
    with csv_path.open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=fieldnames)
        w.writeheader()
        w.writerows(rows)

    rep = evaluate_multi_dataset_report({"ds_d6": str(csv_path)}, str(out_json))["datasets"]["ds_d6"]
    assert "D6" in rep["defenses"]
    assert rep["defenses"]["D6"]["blocked_rate_mean_pct"] == 100.0
    comps = rep["paired_comparisons"]
    assert "D6_vs_D3_CSP_L3_StrictDynamic" in comps
    assert "D6_vs_D4_Output_Encoding" in comps
    assert "D6_vs_D5_Trusted_Types_Strict" in comps
    assert [s["defense"] for s in rep["ablation"]] == defenses
