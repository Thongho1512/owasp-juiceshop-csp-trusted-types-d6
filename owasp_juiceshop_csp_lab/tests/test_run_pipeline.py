import csv
import json
import shutil
import sys
from pathlib import Path

import pytest

LAB_DIR = Path(__file__).resolve().parents[1]
if str(LAB_DIR) not in sys.path:
    sys.path.insert(0, str(LAB_DIR))

from run_csp_benchmark import SYNTHESIS_CANDIDATE_PROFILES


def test_diagnose_baseline_gaps_identifies_server_dom_and_breakage():
    import run_pipeline as rp

    summary_a = {
        "D0_Baseline": {"blocked_rate_mean_pct": 0.0, "breakage_rate_mean_pct": 15.0, "f1_security_utility_pct": 0.0},
        "D1_CSP_L1_Allowlist": {"blocked_rate_mean_pct": 7.5, "breakage_rate_mean_pct": 20.0, "f1_security_utility_pct": 12.8},
        "D2_CSP_L2_Nonce": {"blocked_rate_mean_pct": 82.5, "breakage_rate_mean_pct": 25.0, "f1_security_utility_pct": 84.6},
        "D3_CSP_L3_StrictDynamic": {"blocked_rate_mean_pct": 92.5, "breakage_rate_mean_pct": 25.0, "f1_security_utility_pct": 90.2},
        "D4_Output_Encoding": {"blocked_rate_mean_pct": 52.5, "breakage_rate_mean_pct": 0.0, "f1_security_utility_pct": 68.9},
        "D5_Trusted_Types_Strict": {"blocked_rate_mean_pct": 57.5, "breakage_rate_mean_pct": 85.0, "f1_security_utility_pct": 57.5},
    }
    gaps = rp.diagnose_baseline_gaps(summary_a)
    assert gaps["D0_Baseline"]["gap_type"] == "no_defense_and_html_collision"
    assert gaps["D3_CSP_L3_StrictDynamic"]["residual_attack_leak_pct"] == 7.5
    assert gaps["D4_Output_Encoding"]["residual_attack_leak_pct"] == 47.5
    assert gaps["D5_Trusted_Types_Strict"]["ui_breakage_crisis"] is True


def test_select_optimal_d6_enforces_security_gate_and_pareto_dominance():
    import run_pipeline as rp

    candidate_metrics = {
        "Cand_Compat_Hash": {
            "blocked_rate_mean_pct": 97.5,
            "breakage_rate_mean_pct": 5.0,
            "f1_security_utility_pct": 97.5,
            "latency_mean_ms": 111.3,
        },
        "Cand_Strict_Base": {
            "blocked_rate_mean_pct": 100.0,
            "breakage_rate_mean_pct": 25.0,
            "f1_security_utility_pct": 94.1,
            "latency_mean_ms": 92.63,
        },
        "D6": {
            "blocked_rate_mean_pct": 100.0,
            "breakage_rate_mean_pct": 15.0,
            "f1_security_utility_pct": 96.4,
            "latency_mean_ms": 102.56,
        },
    }
    decision = rp.select_optimal_d6(candidate_metrics, SYNTHESIS_CANDIDATE_PROFILES)
    assert decision["selected_key"] == "D6"
    assert "Cand_Compat_Hash" in decision["rejected"]
    assert "unsafe-hashes" in decision["rejected"]["Cand_Compat_Hash"]["reason"]
    assert "Cand_Strict_Base" in decision["rejected"]
    assert "Pareto" in decision["rejected"]["Cand_Strict_Base"]["reason"]

    # When no candidate reaches 100% safely, raise ValueError cleanly
    failing = {
        "Cand_Compat_Hash": candidate_metrics["Cand_Compat_Hash"],
    }
    with pytest.raises(ValueError, match="Security Gate"):
        rp.select_optimal_d6(failing, {"Cand_Compat_Hash": SYNTHESIS_CANDIDATE_PROFILES["Cand_Compat_Hash"]})


def test_select_optimal_d6_multi_dataset_and_lodo_cross_validation():
    import run_pipeline as rp

    candidates_by_dataset = {
        "dataset_a": {
            "Cand_Compat_Hash": {"blocked_rate_mean_pct": 97.5, "breakage_rate_mean_pct": 5.0, "f1_security_utility_pct": 97.5, "latency_mean_ms": 58.0},
            "Cand_Strict_Base": {"blocked_rate_mean_pct": 100.0, "breakage_rate_mean_pct": 25.0, "f1_security_utility_pct": 94.1, "latency_mean_ms": 56.0},
            "D6": {"blocked_rate_mean_pct": 100.0, "breakage_rate_mean_pct": 15.0, "f1_security_utility_pct": 96.4, "latency_mean_ms": 57.4},
        },
        "dataset_b": {
            "Cand_Compat_Hash": {"blocked_rate_mean_pct": 100.0, "breakage_rate_mean_pct": 16.7, "f1_security_utility_pct": 97.7, "latency_mean_ms": 75.0},
            "Cand_Strict_Base": {"blocked_rate_mean_pct": 100.0, "breakage_rate_mean_pct": 25.0, "f1_security_utility_pct": 96.6, "latency_mean_ms": 76.0},
            "D6": {"blocked_rate_mean_pct": 100.0, "breakage_rate_mean_pct": 8.3, "f1_security_utility_pct": 98.8, "latency_mean_ms": 78.5},
        },
        "dataset_c": {
            "Cand_Compat_Hash": {"blocked_rate_mean_pct": 100.0, "breakage_rate_mean_pct": 25.0, "f1_security_utility_pct": 96.6, "latency_mean_ms": 55.0},
            "Cand_Strict_Base": {"blocked_rate_mean_pct": 100.0, "breakage_rate_mean_pct": 25.0, "f1_security_utility_pct": 96.6, "latency_mean_ms": 56.0},
            "D6": {"blocked_rate_mean_pct": 100.0, "breakage_rate_mean_pct": 25.0, "f1_security_utility_pct": 96.6, "latency_mean_ms": 57.1},
        },
    }

    res = rp.select_optimal_d6_multi_dataset(candidates_by_dataset, SYNTHESIS_CANDIDATE_PROFILES)
    assert res["selected_key"] == "D6"
    assert "Cand_Compat_Hash" in res["rejected"]
    assert "unsafe-hashes" in res["rejected"]["Cand_Compat_Hash"]["reason"]
    assert "Cand_Strict_Base" in res["rejected"]
    assert "Pareto" in res["rejected"]["Cand_Strict_Base"]["reason"]
    assert res["multi_dataset_summary"]["D6"]["mean_breakage_rate_pct"] == pytest.approx(16.1, abs=0.1)

    lodo = rp.run_lodo_selection(candidates_by_dataset, SYNTHESIS_CANDIDATE_PROFILES)
    assert lodo["unanimous_winner"] is True
    assert set(lodo["folds"].keys()) == {"holdout_dataset_a", "holdout_dataset_b", "holdout_dataset_c"}
    for fold in lodo["folds"].values():
        assert fold["selected_key"] == "D6"
        assert fold["holdout_metrics"]["blocked_rate_mean_pct"] == 100.0

    with pytest.raises(ValueError):
        rp.select_optimal_d6_multi_dataset({}, SYNTHESIS_CANDIDATE_PROFILES)


def test_multi_dataset_and_lodo_edge_case_guards(tmp_path, monkeypatch):
    import run_pipeline as rp

    # 1. Empty inner dataset must raise explicit ValueError (never silently skip)
    with pytest.raises(ValueError, match="empty"):
        rp.select_optimal_d6_multi_dataset({"dataset_a": {"D6": {}}, "dataset_b": {}}, SYNTHESIS_CANDIDATE_PROFILES)

    # 2. Candidate missing from one dataset must raise ValueError instead of silent skip
    incomplete = {
        "dataset_a": {
            "Cand_Strict_Base": {"blocked_rate_mean_pct": 100.0, "breakage_rate_mean_pct": 25.0, "f1_security_utility_pct": 94.1, "latency_mean_ms": 60.0},
            "D6": {"blocked_rate_mean_pct": 100.0, "breakage_rate_mean_pct": 15.0, "f1_security_utility_pct": 96.4, "latency_mean_ms": 64.0},
        },
        "dataset_b": {
            "D6": {"blocked_rate_mean_pct": 100.0, "breakage_rate_mean_pct": 8.3, "f1_security_utility_pct": 98.8, "latency_mean_ms": 61.5},
        },
    }
    with pytest.raises(ValueError, match="missing"):
        rp.select_optimal_d6_multi_dataset(incomplete, SYNTHESIS_CANDIDATE_PROFILES)

    # 3. Security Gate must reject 'unsafe-eval' and 'unsafe-hashes' even at 100% block across all 3 datasets
    eval_profiles = {
        **SYNTHESIS_CANDIDATE_PROFILES,
        "Cand_Unsafe_Eval": {"csp_template": "script-src 'nonce-{NONCE}' 'unsafe-eval'"},
    }
    perfect_block_but_unsafe = {
        ds: {
            "Cand_Compat_Hash": {"blocked_rate_mean_pct": 100.0, "breakage_rate_mean_pct": 2.0, "f1_security_utility_pct": 99.0, "latency_mean_ms": 50.0},
            "Cand_Unsafe_Eval": {"blocked_rate_mean_pct": 100.0, "breakage_rate_mean_pct": 1.0, "f1_security_utility_pct": 99.5, "latency_mean_ms": 50.0},
            "D6": {"blocked_rate_mean_pct": 100.0, "breakage_rate_mean_pct": 15.0, "f1_security_utility_pct": 96.4, "latency_mean_ms": 60.0},
        }
        for ds in ("dataset_a", "dataset_b", "dataset_c")
    }
    gate_res = rp.select_optimal_d6_multi_dataset(perfect_block_but_unsafe, eval_profiles)
    assert gate_res["selected_key"] == "D6"
    assert "unsafe-eval" in gate_res["rejected"]["Cand_Unsafe_Eval"]["reason"]
    assert "unsafe-hashes" in gate_res["rejected"]["Cand_Compat_Hash"]["reason"]

    # 4. run_lodo_selection requires >= 2 datasets and detects disagreeing fold winners
    with pytest.raises(ValueError):
        rp.run_lodo_selection({"dataset_a": perfect_block_but_unsafe["dataset_a"]}, eval_profiles)

    disagree_profiles = {
        "Cand_A": {"csp_template": "script-src 'nonce-{NONCE}'"},
        "Cand_B": {"csp_template": "script-src 'nonce-{NONCE}'"},
    }
    disagree_data = {
        "dataset_a": {
            "Cand_A": {"blocked_rate_mean_pct": 100.0, "breakage_rate_mean_pct": 0.0, "f1_security_utility_pct": 100.0, "latency_mean_ms": 50.0},
            "Cand_B": {"blocked_rate_mean_pct": 100.0, "breakage_rate_mean_pct": 20.0, "f1_security_utility_pct": 95.0, "latency_mean_ms": 50.0},
        },
        "dataset_b": {
            "Cand_A": {"blocked_rate_mean_pct": 100.0, "breakage_rate_mean_pct": 5.0, "f1_security_utility_pct": 97.0, "latency_mean_ms": 50.0},
            "Cand_B": {"blocked_rate_mean_pct": 100.0, "breakage_rate_mean_pct": 30.0, "f1_security_utility_pct": 90.0, "latency_mean_ms": 50.0},
        },
        "dataset_c": {
            "Cand_A": {"blocked_rate_mean_pct": 100.0, "breakage_rate_mean_pct": 60.0, "f1_security_utility_pct": 70.0, "latency_mean_ms": 50.0},
            "Cand_B": {"blocked_rate_mean_pct": 100.0, "breakage_rate_mean_pct": 0.0, "f1_security_utility_pct": 100.0, "latency_mean_ms": 50.0},
        },
    }
    lodo_disagree = rp.run_lodo_selection(disagree_data, disagree_profiles)
    assert lodo_disagree["unanimous_winner"] is False

    # 5. Legacy flat cache fallback produces 0 folds and unanimous_winner=False
    lab_legacy = tmp_path / "lab_legacy"
    (lab_legacy / "datasets" / "external").mkdir(parents=True)
    shutil.copy2(LAB_DIR / "juiceshop_raw_dataset.json", lab_legacy / "juiceshop_raw_dataset.json")
    for ext in ("dataset_b_owasp_evasion_raw.json", "dataset_c_portswigger_csp_raw.json"):
        shutil.copy2(LAB_DIR / "datasets" / "external" / ext, lab_legacy / "datasets" / "external" / ext)
    def_keys = [
        "D0_Baseline", "D1_CSP_L1_Allowlist", "D2_CSP_L2_Nonce",
        "D3_CSP_L3_StrictDynamic", "D4_Output_Encoding", "D5_Trusted_Types_Strict", "D6",
    ]
    _write_min_csv(lab_legacy / "juiceshop_csp_experimental_results.csv", def_keys)
    _write_min_csv(lab_legacy / "dataset_b_experimental_results.csv", def_keys)
    _write_min_csv(lab_legacy / "dataset_c_experimental_results.csv", def_keys)
    (lab_legacy / "summary_metrics.json").write_text(json.dumps({
        "defenses": {dk: {"blocked_rate_mean_pct": 100.0 if dk == "D6" else 50.0, "breakage_rate_mean_pct": 15.0, "f1_security_utility_pct": 95.0, "latency_mean_ms": 60.0, "latency_std_ms": 1.0} for dk in def_keys}
    }), encoding="utf-8")
    (lab_legacy / "d6_candidates_metrics.json").write_text(json.dumps({
        "D6": {"blocked_rate_mean_pct": 100.0, "breakage_rate_mean_pct": 15.0, "f1_security_utility_pct": 96.4, "latency_mean_ms": 64.0},
    }), encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    rp.run_unified_pipeline(lab_dir=lab_legacy, skip_benchmarks=True, sync_docs=False)
    legacy_trace = json.loads((lab_legacy / "d6_selection_trace.json").read_text(encoding="utf-8"))
    assert legacy_trace["lodo_validation"]["folds"] == {}
    assert legacy_trace["lodo_validation"]["unanimous_winner"] is False


def _write_min_csv(path: Path, def_keys: list[str]) -> None:
    fieldnames = [
        "seed", "defense", "case_type", "case_id", "split", "route",
        "category", "sink_or_feature", "blocked", "breakage",
        "violation_reports", "runtime_errors", "latency_ms",
    ]
    rows = []
    for seed in (42, 100, 2026):
        for dk in def_keys:
            for idx, (cat, sink) in enumerate([
                ("Reflected_XSS", "server_template_html"),
                ("Stored_XSS", "server_stored_html"),
                ("DOM_HTML_Sink", "dom_innerHTML"),
                ("DOM_JS_Sink", "dom_eval_sink"),
                ("CSP_Gadget_Bypass", "dom_script_src"),
            ]):
                rows.append({
                    "seed": seed, "defense": dk, "case_type": "attack",
                    "case_id": f"ATK-{idx:03d}", "split": "test", "route": "/search",
                    "category": cat, "sink_or_feature": sink,
                    "blocked": 1 if dk in ("D6", "D3_CSP_L3_StrictDynamic") else 0,
                    "breakage": 0, "violation_reports": 0, "runtime_errors": 0, "latency_ms": 45.0,
                })
            rows.append({
                "seed": seed, "defense": dk, "case_type": "regression",
                "case_id": "REG-001", "split": "test", "route": "/home",
                "category": "UI_DOM_Render", "sink_or_feature": "product_card_innerHTML",
                "blocked": 0, "breakage": 1 if dk == "D5_Trusted_Types_Strict" else 0,
                "violation_reports": 0, "runtime_errors": 0, "latency_ms": 42.0,
            })
    with path.open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=fieldnames)
        w.writeheader()
        w.writerows(rows)


def test_run_unified_pipeline_skip_benchmarks_works_from_any_cwd(tmp_path, monkeypatch):
    import run_pipeline as rp

    lab_copy = tmp_path / "lab"
    (lab_copy / "datasets" / "external").mkdir(parents=True)
    for fname in ("juiceshop_raw_dataset.json",):
        shutil.copy2(LAB_DIR / fname, lab_copy / fname)
    for ext in ("dataset_b_owasp_evasion_raw.json", "dataset_c_portswigger_csp_raw.json"):
        shutil.copy2(LAB_DIR / "datasets" / "external" / ext, lab_copy / "datasets" / "external" / ext)

    def_keys = [
        "D0_Baseline", "D1_CSP_L1_Allowlist", "D2_CSP_L2_Nonce",
        "D3_CSP_L3_StrictDynamic", "D4_Output_Encoding", "D5_Trusted_Types_Strict", "D6",
    ]
    _write_min_csv(lab_copy / "juiceshop_csp_experimental_results.csv", def_keys)
    _write_min_csv(lab_copy / "dataset_b_experimental_results.csv", def_keys)
    _write_min_csv(lab_copy / "dataset_c_experimental_results.csv", def_keys)

    summary_a = {
        "defenses": {
            dk: {
                "blocked_rate_mean_pct": 100.0 if dk == "D6" else 50.0,
                "breakage_rate_mean_pct": 10.0 if dk == "D6" else (85.0 if dk == "D5_Trusted_Types_Strict" else 15.0),
                "f1_security_utility_pct": 95.0 if dk == "D6" else 55.0,
                "latency_mean_ms": 80.0,
                "latency_std_ms": 2.0,
            }
            for dk in def_keys
        }
    }
    (lab_copy / "summary_metrics.json").write_text(json.dumps(summary_a), encoding="utf-8")
    (lab_copy / "d6_candidates_metrics.json").write_text(json.dumps({
        "dataset_a": {
            "Cand_Compat_Hash": {"blocked_rate_mean_pct": 97.5, "breakage_rate_mean_pct": 5.0, "f1_security_utility_pct": 97.5, "latency_mean_ms": 110.0},
            "Cand_Strict_Base": {"blocked_rate_mean_pct": 100.0, "breakage_rate_mean_pct": 25.0, "f1_security_utility_pct": 94.1, "latency_mean_ms": 92.0},
            "D6": {"blocked_rate_mean_pct": 100.0, "breakage_rate_mean_pct": 10.0, "f1_security_utility_pct": 95.0, "latency_mean_ms": 80.0},
        },
        "dataset_b": {
            "Cand_Compat_Hash": {"blocked_rate_mean_pct": 100.0, "breakage_rate_mean_pct": 16.7, "f1_security_utility_pct": 97.7, "latency_mean_ms": 80.0},
            "Cand_Strict_Base": {"blocked_rate_mean_pct": 100.0, "breakage_rate_mean_pct": 25.0, "f1_security_utility_pct": 96.6, "latency_mean_ms": 82.0},
            "D6": {"blocked_rate_mean_pct": 100.0, "breakage_rate_mean_pct": 8.3, "f1_security_utility_pct": 98.8, "latency_mean_ms": 78.0},
        },
        "dataset_c": {
            "Cand_Compat_Hash": {"blocked_rate_mean_pct": 100.0, "breakage_rate_mean_pct": 25.0, "f1_security_utility_pct": 96.6, "latency_mean_ms": 58.0},
            "Cand_Strict_Base": {"blocked_rate_mean_pct": 100.0, "breakage_rate_mean_pct": 25.0, "f1_security_utility_pct": 96.6, "latency_mean_ms": 58.0},
            "D6": {"blocked_rate_mean_pct": 100.0, "breakage_rate_mean_pct": 25.0, "f1_security_utility_pct": 96.6, "latency_mean_ms": 57.0},
        },
    }), encoding="utf-8")

    monkeypatch.chdir(tmp_path)
    out = rp.run_unified_pipeline(lab_dir=lab_copy, skip_benchmarks=True, sync_docs=False)

    assert out["stages_completed"] == [1, 2, 3, 4, 5]
    assert out["selected_d6"] == "D6"
    assert (lab_copy / "d6_selection_trace.json").exists()
    trace = json.loads((lab_copy / "d6_selection_trace.json").read_text(encoding="utf-8"))
    assert trace["lodo_validation"]["unanimous_winner"] is True
    assert set(trace["candidates_by_dataset"].keys()) == {"dataset_a", "dataset_b", "dataset_c"}
    assert (lab_copy / "multi_dataset_statistical_report.json").exists()
    for chart in (
        "mo_hinh_1_phan_phoi_dataset.png",
        "mo_hinh_2_hieu_nang_d0_d5.png",
        "fig4_pareto_clean.png",
        "mo_hinh_3_ma_tran_xss_heatmap.png",
        "mo_hinh_5_latency_rail.png",
        "mo_hinh_6_da_tap_du_lieu.png",
    ):
        assert (lab_copy / "charts" / chart).exists()
