import argparse
import csv
import json
import math
import statistics
from pathlib import Path

import numpy as np

ABLATION_ORDER = [
    "D0_Baseline",
    "D3_CSP_L3_StrictDynamic",
    "D4_Output_Encoding",
    "D5_Trusted_Types_Strict",
    "D6",
    "D6_Hybrid_Adaptive",
]
TARGET_DEFENSES = ["D6", "D6_Hybrid_Adaptive"]
MCNEMAR_COMPARATORS = [
    "D3_CSP_L3_StrictDynamic",
    "D4_Output_Encoding",
    "D5_Trusted_Types_Strict",
]
DEFAULT_DATASET_CANDIDATES = {
    "dataset_a_juiceshop": "juiceshop_csp_experimental_results.csv",
    "dataset_b_owasp_evasion": "dataset_b_experimental_results.csv",
    "dataset_c_portswigger_csp": "dataset_c_experimental_results.csv",
}


def wilson_ci(successes: int, total: int, z: float = 1.96) -> tuple[float, float]:
    """Compute the Wilson score confidence interval for a binomial proportion."""
    if total < 0 or successes < 0 or successes > total:
        raise ValueError(f"Invalid counts: successes={successes}, total={total}")
    if total == 0:
        return (0.0, 0.0)

    p = successes / total
    z2 = z * z
    denom = 1.0 + z2 / total
    center = (p + z2 / (2.0 * total)) / denom
    margin = (z * math.sqrt((p * (1.0 - p) + z2 / (4.0 * total)) / total)) / denom

    lo = 0.0 if successes == 0 else max(0.0, center - margin)
    hi = 1.0 if successes == total else min(1.0, center + margin)
    return (lo, hi)


def paired_mcnemar(outcomes_a: list[int], outcomes_b: list[int]) -> dict:
    """Run McNemar's test on paired binary outcomes (exact binomial if discordant < 25, else chi2)."""
    if len(outcomes_a) != len(outcomes_b):
        raise ValueError(
            f"outcomes_a and outcomes_b must have equal length ({len(outcomes_a)} != {len(outcomes_b)})"
        )

    a_only = sum(1 for a, b in zip(outcomes_a, outcomes_b) if bool(a) and not bool(b))
    b_only = sum(1 for a, b in zip(outcomes_a, outcomes_b) if not bool(a) and bool(b))
    n_disc = a_only + b_only

    if n_disc == 0:
        method = "exact_binomial"
        statistic = 0.0
        p_value = 1.0
    elif n_disc < 25:
        method = "exact_binomial"
        k = min(a_only, b_only)
        statistic = float(k)
        p_value = min(1.0, 2.0 * sum(math.comb(n_disc, i) for i in range(k + 1)) * (0.5 ** n_disc))
    else:
        method = "chi2_continuity"
        num = max(0, abs(a_only - b_only) - 1)
        statistic = float((num ** 2) / n_disc)
        p_value = math.erfc(math.sqrt(statistic / 2.0))

    return {
        "b": a_only,
        "c": b_only,
        "a_only": a_only,
        "b_only": b_only,
        "n_discordant": n_disc,
        "method": method,
        "statistic": statistic,
        "p_value": p_value,
    }


def bootstrap_diff_ci(
    outcomes_a: list[int],
    outcomes_b: list[int],
    n_boot: int = 2000,
    seed: int = 42,
) -> tuple[float, float, float]:
    """Compute paired bootstrap mean difference and 95% percentile CI (A - B)."""
    if len(outcomes_a) != len(outcomes_b):
        raise ValueError(
            f"outcomes_a and outcomes_b must have equal length ({len(outcomes_a)} != {len(outcomes_b)})"
        )
    if n_boot <= 0:
        raise ValueError(f"n_boot must be positive, got {n_boot}")
    if not outcomes_a:
        return (0.0, 0.0, 0.0)

    diff = np.asarray(outcomes_a, dtype=float) - np.asarray(outcomes_b, dtype=float)
    mean_diff = float(np.mean(diff))
    rng = np.random.default_rng(seed)
    idx = rng.integers(0, len(diff), size=(n_boot, len(diff)))
    boot_means = diff[idx].mean(axis=1)
    lo, hi = np.percentile(boot_means, [2.5, 97.5])
    return (mean_diff, float(lo), float(hi))


def _load_csv_rows(csv_path: str) -> list[dict]:
    with open(csv_path, newline="", encoding="utf-8") as fh:
        rows = []
        for row in csv.DictReader(fh):
            rows.append({
                "seed": int(row["seed"]),
                "defense": row["defense"],
                "case_type": row["case_type"],
                "case_id": row["case_id"],
                "blocked": int(row["blocked"]),
                "breakage": int(row["breakage"]),
            })
        return rows


def _compute_f1_pct(tp: int, fn: int, fp: int) -> float:
    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    if precision + recall == 0.0:
        return 0.0
    return (2.0 * precision * recall / (precision + recall)) * 100.0


def _summarize_defense(def_rows: list[dict], seeds: list[int], ref_seed: int) -> dict:
    blocked_rates = []
    breakage_rates = []
    f1_scores = []

    for s in seeds:
        s_atk = [r for r in def_rows if r["seed"] == s and r["case_type"] == "attack"]
        s_reg = [r for r in def_rows if r["seed"] == s and r["case_type"] == "regression"]
        tp = sum(r["blocked"] for r in s_atk)
        blocked_rates.append((tp / len(s_atk) * 100.0) if s_atk else 0.0)
        if s_reg:
            fp = sum(r["breakage"] for r in s_reg)
            breakage_rates.append(fp / len(s_reg) * 100.0)
            if s_atk:
                f1_scores.append(_compute_f1_pct(tp, len(s_atk) - tp, fp))

    ref_atk = [r for r in def_rows if r["seed"] == ref_seed and r["case_type"] == "attack"]
    ref_reg = [r for r in def_rows if r["seed"] == ref_seed and r["case_type"] == "regression"]

    atk_tp = sum(r["blocked"] for r in ref_atk)
    atk_lo, atk_hi = wilson_ci(atk_tp, len(ref_atk))

    if ref_reg:
        reg_fp = sum(r["breakage"] for r in ref_reg)
        reg_lo, reg_hi = wilson_ci(reg_fp, len(ref_reg))
        reg_ci_pct = [round(reg_lo * 100.0, 4), round(reg_hi * 100.0, 4)]
        reg_count = f"{reg_fp}/{len(ref_reg)}"
    else:
        reg_ci_pct = None
        reg_count = "0/0"

    return {
        "blocked_count": f"{atk_tp}/{len(ref_atk)}",
        "blocked_rate_mean_pct": round(statistics.mean(blocked_rates), 4) if blocked_rates else 0.0,
        "blocked_rate_std_pct": round(
            statistics.stdev(blocked_rates) if len(blocked_rates) > 1 else 0.0, 4
        ),
        "blocked_wilson_ci_95_pct": [round(atk_lo * 100.0, 4), round(atk_hi * 100.0, 4)],
        "breakage_count": reg_count,
        "breakage_rate_mean_pct": round(statistics.mean(breakage_rates), 4) if breakage_rates else None,
        "breakage_rate_std_pct": (
            round(statistics.stdev(breakage_rates) if len(breakage_rates) > 1 else 0.0, 4)
            if breakage_rates
            else None
        ),
        "breakage_wilson_ci_95_pct": reg_ci_pct,
        "f1_security_utility_mean_pct": round(statistics.mean(f1_scores), 4) if f1_scores else None,
        "f1_security_utility_std_pct": (
            round(statistics.stdev(f1_scores) if len(f1_scores) > 1 else 0.0, 4)
            if f1_scores
            else None
        ),
    }


def _compute_paired_comparisons(ref_attack_rows: list[dict]) -> dict:
    by_def_case: dict[str, dict[str, int]] = {}
    for row in ref_attack_rows:
        by_def_case.setdefault(row["defense"], {})[row["case_id"]] = row["blocked"]

    comparisons = {}
    for target_def in TARGET_DEFENSES:
        if target_def not in by_def_case:
            continue
        target_cases = by_def_case[target_def]
        comparators = list(MCNEMAR_COMPARATORS)
        if target_def in ("D6_Strict", "D6_SOTA") and "D6_Compat" in by_def_case:
            comparators.append("D6_Compat")
        if target_def == "D6_SOTA" and "D6_Strict" in by_def_case:
            comparators.append("D6_Strict")
        for comp in comparators:
            if comp not in by_def_case:
                continue
            common_ids = sorted(set(target_cases) & set(by_def_case[comp]))
            outcomes_a = [target_cases[cid] for cid in common_ids]
            outcomes_b = [by_def_case[comp][cid] for cid in common_ids]
            mean_d, boot_lo, boot_hi = bootstrap_diff_ci(outcomes_a, outcomes_b)
            comparisons[f"{target_def}_vs_{comp}"] = {
                "n_pairs": len(common_ids),
                "mcnemar": paired_mcnemar(outcomes_a, outcomes_b),
                "bootstrap_diff_ci_95": {
                    "mean_diff": round(mean_d, 6),
                    "ci_low": round(boot_lo, 6),
                    "ci_high": round(boot_hi, 6),
                    "mean_diff_pct": round(mean_d * 100.0, 4),
                    "ci_low_pct": round(boot_lo * 100.0, 4),
                    "ci_high_pct": round(boot_hi * 100.0, 4),
                },
            }
    return comparisons


def _build_ablation(defenses_summary: dict) -> list[dict]:
    baseline_blocked = defenses_summary.get("D0_Baseline", {}).get("blocked_rate_mean_pct", 0.0)
    steps = []
    prev_blocked = None
    for defense in ABLATION_ORDER:
        if defense not in defenses_summary:
            continue
        info = defenses_summary[defense]
        blocked = info["blocked_rate_mean_pct"]
        steps.append({
            "defense": defense,
            "blocked_rate_pct": blocked,
            "delta_vs_baseline_pct": round(blocked - baseline_blocked, 4),
            "delta_vs_prev_pct": round(blocked - prev_blocked, 4) if prev_blocked is not None else 0.0,
            "breakage_rate_pct": info["breakage_rate_mean_pct"],
            "f1_security_utility_pct": info["f1_security_utility_mean_pct"],
        })
        prev_blocked = blocked
    return steps


def evaluate_multi_dataset_report(dataset_csvs: dict[str, str], out_json_path: str) -> dict:
    """Evaluate multi-seed metrics, Wilson/Bootstrap CIs, McNemar tests, and ablation across datasets."""
    report: dict = {"datasets": {}}

    for dataset_name, csv_path in dataset_csvs.items():
        rows = _load_csv_rows(csv_path)
        seeds = sorted({r["seed"] for r in rows})
        ref_seed = 42 if 42 in seeds else (seeds[0] if seeds else 42)

        defenses_present = list(dict.fromkeys(r["defense"] for r in rows))
        ordered_defenses = [d for d in ABLATION_ORDER if d in defenses_present] + [
            d for d in defenses_present if d not in ABLATION_ORDER
        ]

        defenses_summary = {
            d: _summarize_defense([r for r in rows if r["defense"] == d], seeds, ref_seed)
            for d in ordered_defenses
        }

        ref_rows = [r for r in rows if r["seed"] == ref_seed]
        ref_atk_rows = [r for r in ref_rows if r["case_type"] == "attack"]
        ref_reg_rows = [r for r in ref_rows if r["case_type"] == "regression"]

        report["datasets"][dataset_name] = {
            "csv_path": str(csv_path),
            "seeds": seeds,
            "reference_seed": ref_seed,
            "n_unique_attacks": len({r["case_id"] for r in ref_atk_rows}),
            "n_unique_regressions": len({r["case_id"] for r in ref_reg_rows}),
            "defenses": defenses_summary,
            "paired_comparisons": _compute_paired_comparisons(ref_atk_rows),
            "ablation": _build_ablation(defenses_summary),
        }

    out_path = Path(out_json_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    return report


def _parse_dataset_args(entries: list[str] | None) -> dict[str, str]:
    if not entries:
        resolved: dict[str, str] = {}
        base_dir = Path(__file__).resolve().parent
        for name, rel_path in DEFAULT_DATASET_CANDIDATES.items():
            cwd_candidate = Path(rel_path)
            if cwd_candidate.exists():
                resolved[name] = str(cwd_candidate)
            else:
                pkg_candidate = base_dir / rel_path
                if pkg_candidate.exists():
                    resolved[name] = str(pkg_candidate)
        return resolved
    parsed = {}
    for item in entries:
        if "=" in item:
            name, path = item.split("=", 1)
            parsed[name] = path
        else:
            parsed[Path(item).stem] = item
    return parsed


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Compute Wilson/Bootstrap CIs, paired McNemar tests, and ablation across experimental CSVs."
    )
    parser.add_argument(
        "--out",
        default="multi_dataset_statistical_report.json",
        help="Output JSON report path (default: multi_dataset_statistical_report.json)",
    )
    parser.add_argument(
        "--datasets",
        nargs="*",
        default=None,
        help="Optional name=path pairs (defaults to existing juiceshop/dataset_b/dataset_c CSVs).",
    )
    args = parser.parse_args()

    dataset_csvs = _parse_dataset_args(args.datasets)
    if not dataset_csvs:
        raise FileNotFoundError("No experimental CSV files found.")

    report = evaluate_multi_dataset_report(dataset_csvs, args.out)
    print(f"Generated statistical report for {len(report['datasets'])} dataset(s) -> {args.out}")


if __name__ == "__main__":
    main()
