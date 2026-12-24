#!/usr/bin/env python3
"""
Unified Multi-Dataset D6 Defense Evaluation & LODO Selection Harness.

Automates:
1. Preparing & validating Dataset A, Dataset B, and Dataset C (zero dedup/cross leakage).
2. Running baselines D0-D5 and synthesis candidates across ALL 3 datasets on Chrome 158.
3. Enforcing Multi-Dataset Security Gate + Pareto Gate (`select_optimal_d6_multi_dataset`) & 3-fold LODO CV.
4. Computing Wilson 95% CI, paired McNemar, Bootstrap Diff CI across all 7 canonical configs (D0-D5 + D6).
5. Rendering all 6 pure-Python Matplotlib figures (and optionally synchronizing Word/PPTX deliverables).
"""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

LAB_DIR = Path(__file__).resolve().parent
if str(LAB_DIR) not in sys.path:
    sys.path.insert(0, str(LAB_DIR))

from external_dataset_adapter import process_external_dataset
from process_dataset import process_dataset
from python_charts import generate_all_charts, generate_ppt_pipeline_assets
from run_csp_benchmark import (
    DEFENSE_PROFILES,
    SYNTHESIS_CANDIDATE_PROFILES,
    run_experiments,
)
from statistical_evaluation import evaluate_multi_dataset_report


def diagnose_baseline_gaps(defenses_summary: dict[str, dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """Quantify why each baseline D0-D5 is insufficient on its own."""
    gaps: dict[str, dict[str, Any]] = {}
    gap_labels = {
        "D0_Baseline": "no_defense_and_html_collision",
        "D1_CSP_L1_Allowlist": "unsafe_inline_and_allowlist_bypass",
        "D2_CSP_L2_Nonce": "self_gadget_and_dom_sink_leak",
        "D3_CSP_L3_StrictDynamic": "residual_dom_js_sink_and_ui_breakage",
        "D4_Output_Encoding": "client_dom_xss_blindspot",
        "D5_Trusted_Types_Strict": "missing_default_policy_ui_breakage",
    }
    for key, label in gap_labels.items():
        info = defenses_summary.get(key)
        if not info:
            continue
        blk = float(info.get("blocked_rate_mean_pct") or 0.0)
        brk = float(info.get("breakage_rate_mean_pct") or 0.0)
        gaps[key] = {
            "gap_type": label,
            "blocked_rate_pct": round(blk, 2),
            "residual_attack_leak_pct": round(max(0.0, 100.0 - blk), 2),
            "breakage_rate_pct": round(brk, 2),
            "f1_security_utility_pct": info.get("f1_security_utility_pct"),
            "ui_breakage_crisis": brk >= 50.0,
        }
    return gaps


def select_optimal_d6(
    candidate_summaries: dict[str, dict[str, Any]],
    candidate_profiles: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    """Enforce Security Gate (100% block, zero unsafe-eval/unsafe-hashes) + Pareto optimality to select ONE D6."""
    passed: list[tuple[str, dict[str, Any]]] = []
    rejected: dict[str, dict[str, Any]] = {}

    for key, metrics in candidate_summaries.items():
        prof = candidate_profiles.get(key, {})
        csp = prof.get("csp_template") or ""
        blocked = float(metrics.get("blocked_rate_mean_pct") or 0.0)
        breakage = float(metrics.get("breakage_rate_mean_pct") or 0.0)
        f1 = float(metrics.get("f1_security_utility_pct") or 0.0)
        latency = float(metrics.get("latency_mean_ms") or 0.0)

        reasons: list[str] = []
        if "'unsafe-eval'" in csp:
            reasons.append("Violates Security Gate: contains 'unsafe-eval'")
        if "'unsafe-hashes'" in csp:
            reasons.append("Violates Security Gate: relies on 'unsafe-hashes'")
        if blocked < 100.0:
            reasons.append(f"Violates Security Gate: blocked rate {blocked:.1f}% < 100.0%")

        if reasons:
            rejected[key] = {
                "blocked_rate_mean_pct": blocked,
                "breakage_rate_mean_pct": breakage,
                "f1_security_utility_pct": f1,
                "reason": "; ".join(reasons),
            }
        else:
            passed.append((key, {
                "blocked_rate_mean_pct": blocked,
                "breakage_rate_mean_pct": breakage,
                "f1_security_utility_pct": f1,
                "latency_mean_ms": latency,
            }))

    if not passed:
        raise ValueError("No defense candidate satisfied the Security Gate (100% block, zero 'unsafe-eval'/'unsafe-hashes').")

    passed.sort(
        key=lambda item: (
            item[1]["breakage_rate_mean_pct"],
            -item[1]["f1_security_utility_pct"],
            item[1]["latency_mean_ms"],
        )
    )
    winner_key, winner_metrics = passed[0]

    for other_key, other_metrics in passed[1:]:
        rejected[other_key] = {
            **other_metrics,
            "reason": (
                f"Pareto-dominated by {winner_key}: higher UI breakage "
                f"({other_metrics['breakage_rate_mean_pct']:.1f}% > {winner_metrics['breakage_rate_mean_pct']:.1f}%) "
                f"and lower F1 ({other_metrics['f1_security_utility_pct']:.1f}% < {winner_metrics['f1_security_utility_pct']:.1f}%)"
            ),
        }

    return {
        "selected_key": winner_key,
        "selected_metrics": winner_metrics,
        "rejected": rejected,
    }


def _check_security_gate(csp: str, per_ds_blocked: list[float]) -> list[str]:
    reasons: list[str] = []
    if "'unsafe-eval'" in csp:
        reasons.append("Violates Security Gate: contains 'unsafe-eval'")
    if "'unsafe-hashes'" in csp:
        reasons.append("Violates Security Gate: relies on 'unsafe-hashes'")
    if any(b < 100.0 for b in per_ds_blocked):
        min_b = min(per_ds_blocked)
        reasons.append(f"Violates Security Gate: min blocked rate {min_b:.1f}% < 100.0%")
    return reasons


def _validate_multi_dataset_inputs(
    candidates_by_dataset: dict[str, dict[str, dict[str, Any]]],
    candidate_profiles: dict[str, dict[str, Any]],
) -> tuple[list[str], list[str]]:
    if not candidates_by_dataset:
        raise ValueError("candidates_by_dataset must not be empty.")

    ds_names = list(candidates_by_dataset.keys())
    for ds in ds_names:
        if not isinstance(candidates_by_dataset[ds], dict) or not candidates_by_dataset[ds]:
            raise ValueError(f"Dataset '{ds}' in candidates_by_dataset is empty.")

    present_keys = sorted({k for ds_map in candidates_by_dataset.values() for k in ds_map})
    ordered_keys = [k for k in candidate_profiles if k in present_keys] + [k for k in present_keys if k not in candidate_profiles]
    for key in ordered_keys:
        if key not in candidate_profiles:
            raise ValueError(f"Candidate '{key}' is missing from candidate_profiles.")
        for ds in ds_names:
            if key not in candidates_by_dataset[ds]:
                raise ValueError(f"Candidate '{key}' is missing from dataset '{ds}'.")
    return ds_names, ordered_keys


def select_optimal_d6_multi_dataset(
    candidates_by_dataset: dict[str, dict[str, dict[str, Any]]],
    candidate_profiles: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    """Select ONE optimal D6 jointly across ALL datasets (zero single-dataset bias)."""
    ds_names, all_keys = _validate_multi_dataset_inputs(candidates_by_dataset, candidate_profiles)

    passed: list[tuple[str, dict[str, Any]]] = []
    rejected: dict[str, dict[str, Any]] = {}
    multi_summary: dict[str, dict[str, Any]] = {}

    for key in all_keys:
        prof = candidate_profiles[key]
        csp = prof.get("csp_template") or ""
        rows = [candidates_by_dataset[ds][key] for ds in ds_names]
        blk_vals = [float(r.get("blocked_rate_mean_pct") or 0.0) for r in rows]
        brk_vals = [float(r.get("breakage_rate_mean_pct") or 0.0) for r in rows]
        f1_vals = [float(r.get("f1_security_utility_pct") or 0.0) for r in rows]
        lat_vals = [float(r.get("latency_mean_ms") or 0.0) for r in rows]

        agg = {
            "mean_blocked_rate_pct": round(sum(blk_vals) / len(blk_vals), 2),
            "min_blocked_rate_pct": round(min(blk_vals), 2),
            "mean_breakage_rate_pct": round(sum(brk_vals) / len(brk_vals), 2),
            "max_breakage_rate_pct": round(max(brk_vals), 2),
            "mean_f1_security_utility_pct": round(sum(f1_vals) / len(f1_vals), 2),
            "mean_latency_ms": round(sum(lat_vals) / len(lat_vals), 2),
        }
        multi_summary[key] = agg

        reasons = _check_security_gate(csp, blk_vals)
        if reasons:
            rejected[key] = {**agg, "reason": "; ".join(reasons)}
        else:
            passed.append((key, agg))

    if not passed:
        raise ValueError("No defense candidate satisfied the multi-dataset Security Gate (100% block across all datasets, zero 'unsafe-eval'/'unsafe-hashes').")

    passed.sort(
        key=lambda item: (
            item[1]["mean_breakage_rate_pct"],
            item[1]["max_breakage_rate_pct"],
            -item[1]["mean_f1_security_utility_pct"],
            item[1]["mean_latency_ms"],
        )
    )
    winner_key, winner_metrics = passed[0]

    for other_key, other_metrics in passed[1:]:
        if other_metrics["mean_breakage_rate_pct"] > winner_metrics["mean_breakage_rate_pct"]:
            detail = (
                f"higher mean UI breakage ({other_metrics['mean_breakage_rate_pct']:.1f}% > {winner_metrics['mean_breakage_rate_pct']:.1f}%) "
                f"and lower mean F1 ({other_metrics['mean_f1_security_utility_pct']:.1f}% < {winner_metrics['mean_f1_security_utility_pct']:.1f}%)"
            )
        elif other_metrics["max_breakage_rate_pct"] > winner_metrics["max_breakage_rate_pct"]:
            detail = f"higher worst-case UI breakage ({other_metrics['max_breakage_rate_pct']:.1f}% > {winner_metrics['max_breakage_rate_pct']:.1f}%)"
        else:
            detail = f"higher mean latency ({other_metrics['mean_latency_ms']:.2f} ms >= {winner_metrics['mean_latency_ms']:.2f} ms)"
        rejected[other_key] = {
            **other_metrics,
            "reason": f"Pareto-dominated across datasets by {winner_key}: {detail}",
        }

    return {
        "selected_key": winner_key,
        "selected_metrics": winner_metrics,
        "rejected": rejected,
        "multi_dataset_summary": multi_summary,
    }


def run_lodo_selection(
    candidates_by_dataset: dict[str, dict[str, dict[str, Any]]],
    candidate_profiles: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    """Leave-One-Dataset-Out CV: select on N-1 datasets, evaluate selected model on held-out dataset."""
    if len(candidates_by_dataset) < 2:
        raise ValueError("LODO cross-validation requires at least 2 datasets.")
    ds_keys, _ = _validate_multi_dataset_inputs(candidates_by_dataset, candidate_profiles)

    folds: dict[str, dict[str, Any]] = {}
    for holdout_ds in ds_keys:
        train_subset = {k: v for k, v in candidates_by_dataset.items() if k != holdout_ds}
        res = select_optimal_d6_multi_dataset(train_subset, candidate_profiles)
        winner = res["selected_key"]
        if winner not in candidates_by_dataset[holdout_ds]:
            raise ValueError(f"Selected winner '{winner}' is missing from holdout dataset '{holdout_ds}'.")
        folds[f"holdout_{holdout_ds}"] = {
            "train_datasets": list(train_subset.keys()),
            "selected_key": winner,
            "train_metrics": res["selected_metrics"],
            "holdout_metrics": candidates_by_dataset[holdout_ds][winner],
        }

    winners = {f["selected_key"] for f in folds.values()}
    return {
        "folds": folds,
        "unanimous_winner": len(winners) == 1,
        "selected_keys": sorted(winners),
    }


def _stage1_prepare_datasets(lab_path: Path) -> dict[str, Any]:
    raw_a = lab_path / "juiceshop_raw_dataset.json"
    raw_csv_a = lab_path / "juiceshop_raw_dataset.csv"
    bench_a = lab_path / "juiceshop_benchmark_dataset.json"
    proc_json_a = lab_path / "juiceshop_processed_dataset.json"
    proc_csv_a = lab_path / "juiceshop_processed_dataset.csv"
    qual_a = lab_path / "dataset_quality_report.json"

    res_a = process_dataset(
        raw_json_path=str(raw_a),
        raw_csv_path=str(raw_csv_a),
        benchmark_json_path=str(bench_a),
        processed_json_path=str(proc_json_a),
        processed_csv_path=str(proc_csv_a),
        quality_report_path=str(qual_a),
    )

    ext_dir = lab_path / "datasets" / "external"
    out_b = ext_dir / "dataset_b_processed.json"
    out_c = ext_dir / "dataset_c_processed.json"
    res_b = process_external_dataset(
        str(ext_dir / "dataset_b_owasp_evasion_raw.json"),
        str(out_b),
        reference_bench_path=str(bench_a),
    )
    res_c = process_external_dataset(
        str(ext_dir / "dataset_c_portswigger_csp_raw.json"),
        str(out_c),
        reference_bench_path=str(bench_a),
    )

    sha_b = json.loads(out_b.read_text(encoding="utf-8")).get("sha256_checksum", "")
    sha_c = json.loads(out_c.read_text(encoding="utf-8")).get("sha256_checksum", "")

    return {
        "dataset_a": {"attacks": len(res_a["attacks"]), "regressions": len(res_a["regressions"]), "sha256": res_a["sha256_checksum"]},
        "dataset_b": {"attacks": res_b["clean_attack_count"], "regressions": res_b["clean_regression_count"], "cross_overlap_removed": res_b["cross_overlap_removed"], "sha256": sha_b},
        "dataset_c": {"attacks": res_c["clean_attack_count"], "regressions": res_c["clean_regression_count"], "cross_overlap_removed": res_c["cross_overlap_removed"], "sha256": sha_c},
    }


def _sync_word_and_pptx(project_root: Path, root_python: str | None = None) -> None:
    py_exe = root_python or shutil.which("python") or sys.executable
    for script_rel in (
        "scripts/generate_30slides_presentation.py",
    ):
        script_path = project_root / script_rel
        if script_path.exists():
            subprocess.run([py_exe, str(script_path)], cwd=str(project_root), check=True)


def run_unified_pipeline(
    lab_dir: Path | str | None = None,
    skip_benchmarks: bool = False,
    sync_docs: bool = False,
    root_python: str | None = None,
) -> dict[str, Any]:
    """Run all 5 stages end-to-end and write d6_selection_trace.json + reports + charts."""
    lab_path = Path(lab_dir).resolve() if lab_dir else LAB_DIR
    project_root = lab_path.parent

    print("=== [STAGE 1/5] Preparing & verifying Datasets A, B, C ===", flush=True)
    dataset_manifest = _stage1_prepare_datasets(lab_path)

    ext_dir = lab_path / "datasets" / "external"
    extra_candidates = [k for k in SYNTHESIS_CANDIDATE_PROFILES if k != "D6"]
    ds_paths = {
        "dataset_a": (lab_path / "juiceshop_benchmark_dataset.json", ""),
        "dataset_b": (ext_dir / "dataset_b_processed.json", "dataset_b_"),
        "dataset_c": (ext_dir / "dataset_c_processed.json", "dataset_c_"),
    }

    if not skip_benchmarks:
        print("=== [STAGE 2-4/5] Running canonical 7 configs + extra candidates across ALL 3 datasets (A, B, C) ===", flush=True)
        canonical_summaries: dict[str, dict[str, Any]] = {}
        candidates_by_dataset: dict[str, dict[str, Any]] = {}

        for ds_name, (ds_path, prefix) in ds_paths.items():
            bench_out = run_experiments(
                dataset_path=str(ds_path),
                output_prefix=prefix,
                defense_keys=list(DEFENSE_PROFILES.keys()),
                write_outputs=True,
            )
            canonical_summaries[ds_name] = bench_out["defenses"]

            cand_out = run_experiments(
                dataset_path=str(ds_path),
                output_prefix=f"cand_{ds_name}_",
                defense_keys=extra_candidates,
                write_outputs=False,
            )
            candidates_by_dataset[ds_name] = {
                **cand_out["defenses"],
                "D6": bench_out["defenses"]["D6"],
            }

        summary_a_defenses = canonical_summaries["dataset_a"]
        (lab_path / "d6_candidates_metrics.json").write_text(
            json.dumps(candidates_by_dataset, indent=2, ensure_ascii=False), encoding="utf-8"
        )
    else:
        print("=== [STAGE 2-3/5] Reusing cached Datasets A, B, C & candidate summaries ===", flush=True)
        summary_a_defenses = json.loads(
            (lab_path / "summary_metrics.json").read_text(encoding="utf-8")
        )["defenses"]
        cand_cache = lab_path / "d6_candidates_metrics.json"
        if cand_cache.exists():
            raw_cache = json.loads(cand_cache.read_text(encoding="utf-8"))
            if not isinstance(raw_cache, dict) or not raw_cache:
                raise ValueError("Cached d6_candidates_metrics.json is empty.")
            is_multi = any(
                isinstance(v, dict) and "blocked_rate_mean_pct" not in v
                for v in raw_cache.values()
            )
            candidates_by_dataset = raw_cache if is_multi else {"dataset_a": raw_cache}
        else:
            candidates_by_dataset = {"dataset_a": {"D6": summary_a_defenses["D6"]}}

    gaps = diagnose_baseline_gaps(summary_a_defenses)
    selection = select_optimal_d6_multi_dataset(candidates_by_dataset, SYNTHESIS_CANDIDATE_PROFILES)
    lodo_res = (
        run_lodo_selection(candidates_by_dataset, SYNTHESIS_CANDIDATE_PROFILES)
        if len(candidates_by_dataset) >= 2
        else {"folds": {}, "unanimous_winner": False, "selected_keys": [selection["selected_key"]]}
    )
    trace = {
        "pipeline_version": "unified-multi-dataset-d6-v2",
        "canonical_configs": list(DEFENSE_PROFILES.keys()),
        "datasets": dataset_manifest,
        "baseline_gaps": gaps,
        "candidates_by_dataset": candidates_by_dataset,
        "lodo_validation": lodo_res,
        **selection,
    }
    (lab_path / "d6_selection_trace.json").write_text(
        json.dumps(trace, indent=2, ensure_ascii=False), encoding="utf-8"
    )

    print("=== [STAGE 4/5] Computing multi-dataset statistics (Wilson CI, McNemar, Ablation) ===", flush=True)
    csv_map = {
        "dataset_a_juiceshop": str(lab_path / "juiceshop_csp_experimental_results.csv"),
        "dataset_b_owasp_evasion": str(lab_path / "dataset_b_experimental_results.csv"),
        "dataset_c_portswigger_csp": str(lab_path / "dataset_c_experimental_results.csv"),
    }
    evaluate_multi_dataset_report(csv_map, str(lab_path / "multi_dataset_statistical_report.json"))

    print("=== [STAGE 5/5] Rendering 6 pure-Python Matplotlib charts ===", flush=True)
    charts = generate_all_charts(out_dir=str(lab_path / "charts"), lab_dir=str(lab_path))

    if sync_docs:
        print("=== [STAGE 5+/5] Synchronizing DOCX report & 20-slide PPTX ===", flush=True)
        generate_ppt_pipeline_assets()
        _sync_word_and_pptx(project_root, root_python=root_python)

    return {
        "stages_completed": [1, 2, 3, 4, 5],
        "selected_d6": selection["selected_key"],
        "trace_path": str(lab_path / "d6_selection_trace.json"),
        "charts": charts,
    }


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="Run single unified 5-stage D6 discovery & verification pipeline.")
    parser.add_argument("--skip-benchmarks", action="store_true", help="Reuse cached benchmark CSVs instead of launching Chrome.")
    parser.add_argument("--sync-docs", action="store_true", help="Also regenerate DOCX report and PPTX presentation via root Python.")
    parser.add_argument("--root-python", default=None, help="Optional Python executable containing python-docx and python-pptx.")
    args = parser.parse_args(argv)
    res = run_unified_pipeline(
        skip_benchmarks=args.skip_benchmarks,
        sync_docs=args.sync_docs,
        root_python=args.root_python,
    )
    print(f"[+] Pipeline complete. Selected optimal configuration: {res['selected_d6']}", flush=True)


if __name__ == "__main__":
    main()
