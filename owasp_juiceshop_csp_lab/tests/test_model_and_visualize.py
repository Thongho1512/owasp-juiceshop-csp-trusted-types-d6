import csv
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import model_and_visualize as mv


def test_load_and_model_all_data_aggregates_matrix_across_all_seeds(tmp_path):
    raw_path = tmp_path / "juiceshop_raw_dataset.json"
    bench_path = tmp_path / "juiceshop_benchmark_dataset.json"
    csv_path = tmp_path / "juiceshop_csp_experimental_results.csv"

    attacks = [
        {
            "id": "ATK-001",
            "route": "/profile",
            "category": "Reflected_XSS",
            "sink": "server_template_html",
            "vector": "<script>alert(1)</script>",
            "split": "test",
            "desc": "test",
        }
    ]
    regressions = [
        {
            "id": "REG-001",
            "route": "/search",
            "category": "UI_DOM_Render",
            "feature": "product_card_innerHTML",
            "input_data": "apple",
            "split": "test",
            "desc": "reg",
        }
    ]
    raw_path.write_text(json.dumps({"raw_attacks": attacks, "raw_regressions": regressions}), encoding="utf-8")
    bench_path.write_text(json.dumps({"attacks": attacks, "regressions": regressions, "removed_duplicate_ids": []}), encoding="utf-8")

    fieldnames = [
        "seed", "defense", "case_type", "case_id", "split", "route",
        "category", "sink_or_feature", "blocked", "breakage",
        "violation_reports", "runtime_errors", "latency_ms",
    ]
    rows = []
    # Seed 42 has blocked=1 for Reflected_XSS, seed 100 has blocked=0 -> multi-seed avg = 50% (1/2)
    for seed, blk in [("42", 1), ("100", 0)]:
        for def_key, _, _ in [
            ("D0_Baseline", "", ""),
            ("D1_CSP_L1_Allowlist", "", ""),
            ("D2_CSP_L2_Nonce", "", ""),
            ("D3_CSP_L3_StrictDynamic", "", ""),
            ("D4_Output_Encoding", "", ""),
            ("D5_Trusted_Types_Strict", "", ""),
            ("D6_Hybrid_Adaptive", "", ""),
        ]:
            rows.append({
                "seed": seed, "defense": def_key, "case_type": "attack",
                "case_id": "ATK-001", "split": "test", "route": "/profile",
                "category": "Reflected_XSS", "sink_or_feature": "server_template_html",
                "blocked": blk if def_key == "D6_Hybrid_Adaptive" else 0,
                "breakage": 0, "violation_reports": 0, "runtime_errors": 0, "latency_ms": "50.0",
            })
            rows.append({
                "seed": seed, "defense": def_key, "case_type": "regression",
                "case_id": "REG-001", "split": "test", "route": "/search",
                "category": "UI_DOM_Render", "sink_or_feature": "product_card_innerHTML",
                "blocked": 0, "breakage": 0, "violation_reports": 0,
                "runtime_errors": 0, "latency_ms": "40.0",
            })

    with csv_path.open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=fieldnames)
        w.writeheader()
        w.writerows(rows)

    data = mv.load_and_model_all_data(str(tmp_path))
    d6_row = next(r for r in data["matrix_rows"] if r["def_key"] == "D6_Hybrid_Adaptive")
    assert d6_row["total_blocked_pct"] == 50.0


def test_chart1_and_dashboard_titles_reflect_d0_d6(tmp_path):
    data = mv.load_and_model_all_data(str(ROOT))
    svg1 = tmp_path / "fig1.svg"
    svg2 = tmp_path / "fig2.svg"
    svg3 = tmp_path / "fig3.svg"
    dash = tmp_path / "dash.html"

    mv.generate_svg_chart1_dataset(data, str(svg1))
    mv.generate_svg_chart2_efficacy(data, str(svg2))
    mv.generate_svg_chart3_heatmap(data, str(svg3))
    mv.generate_interactive_html_dashboard(data, str(dash))

    assert "D0–D6" in svg1.read_text(encoding="utf-8")
    assert "D0–D6" in svg2.read_text(encoding="utf-8")
    assert "D0–D6" in svg3.read_text(encoding="utf-8")
    dash_html = dash.read_text(encoding="utf-8")
    assert "D0–D6" in dash_html
    assert "D0–D5" not in dash_html


def test_load_and_model_computes_classification_f1_matching_d5_counts(tmp_path):
    raw_path = tmp_path / "juiceshop_raw_dataset.json"
    bench_path = tmp_path / "juiceshop_benchmark_dataset.json"
    csv_path = tmp_path / "juiceshop_csp_experimental_results.csv"

    attacks = [
        {
            "id": f"ATK-{i:03d}",
            "route": "/profile",
            "category": "Reflected_XSS",
            "sink": "server_template_html",
            "vector": f"<script>alert({i})</script>",
            "split": "test",
            "desc": "test",
        }
        for i in range(40)
    ]
    regressions = [
        {
            "id": f"REG-{i:03d}",
            "route": "/search",
            "category": "UI_DOM_Render",
            "feature": "product_card_innerHTML",
            "input_data": f"item-{i}",
            "split": "test",
            "desc": "reg",
        }
        for i in range(20)
    ]
    raw_path.write_text(json.dumps({"raw_attacks": attacks, "raw_regressions": regressions}), encoding="utf-8")
    bench_path.write_text(
        json.dumps({"attacks": attacks, "regressions": regressions, "removed_duplicate_ids": []}),
        encoding="utf-8",
    )

    fieldnames = [
        "seed", "defense", "case_type", "case_id", "split", "route",
        "category", "sink_or_feature", "blocked", "breakage",
        "violation_reports", "runtime_errors", "latency_ms",
    ]
    rows = []
    # D5: tp=23, fn=17, fp=17 -> classification F1 = 2*23 / (2*23 + 17 + 17) * 100 = 57.5%
    for i in range(40):
        rows.append({
            "seed": "42", "defense": "D5_Trusted_Types_Strict", "case_type": "attack",
            "case_id": f"ATK-{i:03d}", "split": "test", "route": "/profile",
            "category": "Reflected_XSS", "sink_or_feature": "server_template_html",
            "blocked": 1 if i < 23 else 0,
            "breakage": 0, "violation_reports": 0, "runtime_errors": 0, "latency_ms": "50.0",
        })
    for i in range(20):
        rows.append({
            "seed": "42", "defense": "D5_Trusted_Types_Strict", "case_type": "regression",
            "case_id": f"REG-{i:03d}", "split": "test", "route": "/search",
            "category": "UI_DOM_Render", "sink_or_feature": "product_card_innerHTML",
            "blocked": 0, "breakage": 1 if i < 17 else 0,
            "violation_reports": 0, "runtime_errors": 0, "latency_ms": "40.0",
        })

    with csv_path.open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=fieldnames)
        w.writeheader()
        w.writerows(rows)

    data = mv.load_and_model_all_data(str(tmp_path))
    d5_metrics = next(m for m in data["efficacy_metrics"] if m["def_key"] == "D5_Trusted_Types_Strict")
    assert d5_metrics["f1_score"] == 57.5


def test_model_supports_single_optimal_d6_only_without_compat_strict(tmp_path):
    raw_path = tmp_path / "juiceshop_raw_dataset.json"
    bench_path = tmp_path / "juiceshop_benchmark_dataset.json"
    csv_path = tmp_path / "juiceshop_csp_experimental_results.csv"

    attacks = [
        {"id": "ATK-001", "route": "/profile", "category": "Reflected_XSS", "sink": "server_template_html", "vector": "<script>alert(1)</script>", "split": "test", "desc": "t"}
    ]
    regressions = [
        {"id": "REG-001", "route": "/search", "category": "UI_DOM_Render", "feature": "product_card_innerHTML", "input_data": "apple", "split": "test", "desc": "r"}
    ]
    raw_path.write_text(json.dumps({"raw_attacks": attacks, "raw_regressions": regressions}), encoding="utf-8")
    bench_path.write_text(json.dumps({"attacks": attacks, "regressions": regressions, "removed_duplicate_ids": []}), encoding="utf-8")

    rows = []
    for dk in (
        "D0_Baseline", "D1_CSP_L1_Allowlist", "D2_CSP_L2_Nonce",
        "D3_CSP_L3_StrictDynamic", "D4_Output_Encoding", "D5_Trusted_Types_Strict", "D6",
    ):
        rows.append({
            "seed": "42", "defense": dk, "case_type": "attack", "case_id": "ATK-001",
            "split": "test", "route": "/profile", "category": "Reflected_XSS",
            "sink_or_feature": "server_template_html", "blocked": 1 if dk == "D6" else 0,
            "breakage": 0, "violation_reports": 0, "runtime_errors": 0, "latency_ms": "50.0",
        })
        rows.append({
            "seed": "42", "defense": dk, "case_type": "regression", "case_id": "REG-001",
            "split": "test", "route": "/search", "category": "UI_DOM_Render",
            "sink_or_feature": "product_card_innerHTML", "blocked": 0,
            "breakage": 0, "violation_reports": 0, "runtime_errors": 0, "latency_ms": "40.0",
        })
    with csv_path.open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)

    data = mv.load_and_model_all_data(str(tmp_path))
    keys = [m["def_key"] for m in data["efficacy_metrics"]]
    assert keys == [
        "D0_Baseline", "D1_CSP_L1_Allowlist", "D2_CSP_L2_Nonce",
        "D3_CSP_L3_StrictDynamic", "D4_Output_Encoding", "D5_Trusted_Types_Strict", "D6",
    ]
    d6m = next(m for m in data["efficacy_metrics"] if m["def_key"] == "D6")
    assert d6m["policy_complexity"] == 107
    assert d6m["f1_score"] == 100.0
