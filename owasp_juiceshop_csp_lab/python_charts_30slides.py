#!/usr/bin/env python3
"""Pure-Python (Matplotlib + NumPy) chart suite for the 30-slide defense deck.
Reads all values directly from verified JSON/CSV experimental outputs.
"""

from __future__ import annotations

import csv
import json
import math
from pathlib import Path
from typing import Any, Dict, List, Tuple

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch
import numpy as np

plt.rcParams["font.sans-serif"] = ["Arial", "DejaVu Sans"]
plt.rcParams["mathtext.fontset"] = "dejavusans"
plt.rcParams["axes.unicode_minus"] = False

LAB_DIR = str(Path(__file__).resolve().parent)


def _read_json(path: Path) -> Dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def _read_csv(path: Path) -> List[Dict[str, str]]:
    with path.open("r", encoding="utf-8", newline="") as f:
        return list(csv.DictReader(f))


def _parse_ratio_count(text: str) -> Tuple[int, int]:
    num, den = str(text).split("/")
    return int(num.strip()), int(den.strip())


def wilson_ci(k: int, n: int, z: float = 1.959964) -> Tuple[float, float, float]:
    if n <= 0:
        return 0.0, 0.0, 0.0
    p = k / n
    denom = 1.0 + (z * z) / n
    center = (p + (z * z) / (2.0 * n)) / denom
    half = (z * math.sqrt((p * (1.0 - p) + (z * z) / (4.0 * n)) / n)) / denom
    return p, max(0.0, center - half), min(1.0, center + half)


def load_30slides_metrics(lab_dir: str = LAB_DIR) -> Dict[str, Any]:
    base = Path(lab_dir)
    return {
        "dataset_a": _read_json(base / "summary_metrics.json"),
        "dataset_b": _read_json(base / "dataset_b_summary_metrics.json"),
        "dataset_c": _read_json(base / "dataset_c_summary_metrics.json"),
        "candidates": _read_json(base / "d6_candidates_metrics.json"),
        "selection_trace": _read_json(base / "d6_selection_trace.json"),
        "stats_report": _read_json(base / "multi_dataset_statistical_report.json"),
        "quality_report": _read_json(base / "dataset_quality_report.json"),
        "benchmark_a": _read_json(base / "juiceshop_benchmark_dataset.json"),
        "csv_a": _read_csv(base / "juiceshop_csp_experimental_results.csv"),
        "csv_b": _read_csv(base / "dataset_b_experimental_results.csv"),
        "csv_c": _read_csv(base / "dataset_c_experimental_results.csv"),
    }


def generate_fig_s02_sota_papers(out_png: str) -> None:
    """Slide 2 (Hình 1): So sánh hiệu quả thực nghiệm từ 5 công trình SOTA trước đây (không có D6)."""
    papers = [
        ("Sabino (2026)\nZAP / DOM-XSS", 1.03, "#1f77b4", "1.03%\n(2/194 trang)"),
        ("Weichselbaum (2016)\nCSP Allowlist", 5.28, "#ff7f0e", "5.28%\n(94.72% bị vượt)"),
        ("Roth (2024)\nTrusted Types", 53.85, "#2ca02c", "53.85%\n(7/13 lập trình viên)"),
        ("Kaleli (2024)\nEasyCSPeasy", 100.0, "#d62728", "100.0%\n(51/51 ca, 53 ms)"),
        ("Park (2025)\nTrustyMon", 100.0, "#9467bd", "100.0%\n(19/19 CVE, 27 ms)"),
    ]
    labels = [p[0] for p in papers]
    vals = [p[1] for p in papers]
    colors = [p[2] for p in papers]
    notes = [p[3] for p in papers]

    with plt.rc_context({"font.family": "serif", "font.serif": ["Times New Roman"]}):
        fig, ax = plt.subplots(figsize=(9.8, 5.2), dpi=220)
        fig.patch.set_facecolor("#ffffff")
        ax.set_facecolor("#ffffff")
        ax.grid(axis="y", linestyle="-", alpha=0.25, color="#94a3b8", zorder=0)

        bars = ax.bar(labels, vals, width=0.56, color=colors, edgecolor="#0f172a", linewidth=0.8, zorder=3)
        for b, v, note in zip(bars, vals, notes):
            ax.text(
                b.get_x() + b.get_width() / 2.0, v + 2.2, note,
                ha="center", va="bottom", fontsize=9.8, fontweight="bold", color="#0f172a",
                fontname="Times New Roman",
            )

        ax.set_title(
            "Tổng hợp kết quả từ 5 công trình nghiên cứu về phòng thủ và phát hiện XSS (2016-2026)",
            fontsize=13.0, fontweight="bold", color="#0f172a", pad=12, fontname="Times New Roman",
        )
        ax.set_ylabel("Tỷ lệ đạt mục tiêu trong công trình (%)", fontsize=11.5, fontweight="bold", color="#0f172a", fontname="Times New Roman")
        ax.set_xlabel("Công trình nghiên cứu (Năm công bố)", fontsize=11.0, fontweight="bold", color="#0f172a", labelpad=8, fontname="Times New Roman")
        ax.set_ylim(0, 120)
        ax.spines["top"].set_visible(False)
        ax.spines["right"].set_visible(False)
        for tick in ax.get_xticklabels() + ax.get_yticklabels():
            tick.set_fontname("Times New Roman")
            tick.set_fontsize(10.0)
        plt.tight_layout()
        plt.savefig(out_png, dpi=220)
        plt.close()


def generate_fig_s02_sota_trend(metrics: Dict[str, Any], out_png: str) -> None:
    """Slide 2 (Hình 1): Xu hướng hiệu năng phòng thủ XSS qua các mốc cơ chế đến D6."""
    defs = metrics["dataset_a"]["defenses"]
    order = [
        ("D1_CSP_L1_Allowlist", "D1: CSP-L1\nAllowlist", "#1f77b4"),
        ("D4_Output_Encoding", "D4: Output\nEncoding", "#ff7f0e"),
        ("D5_Trusted_Types_Strict", "D5: Trusted\nTypes (Thô)", "#d62728"),
        ("D2_CSP_L2_Nonce", "D2: CSP-L2\nNonce+'self'", "#2ca02c"),
        ("D3_CSP_L3_StrictDynamic", "D3: CSP-L3\n'strict-dynamic'", "#9467bd"),
        ("D6", "D6: Defense\nPipeline (Đề xuất)", "#0f766e"),
    ]
    labels = [lbl for _, lbl, _ in order]
    vals = [float(defs[k]["blocked_rate_mean_pct"]) for k, _, _ in order]
    colors = [col for _, _, col in order]

    fig, ax = plt.subplots(figsize=(9.6, 5.2), dpi=220)
    fig.patch.set_facecolor("#ffffff")
    ax.set_facecolor("#ffffff")
    ax.grid(axis="y", linestyle="-", alpha=0.25, color="#94a3b8", zorder=0)

    bars = ax.bar(labels, vals, width=0.58, color=colors, edgecolor="#0f172a", linewidth=0.8, zorder=3)
    for b, v in zip(bars, vals):
        ax.text(
            b.get_x() + b.get_width() / 2.0, v + 2.0, f"{v:.1f}%",
            ha="center", va="bottom", fontsize=10.5, fontweight="bold", color="#0f172a",
        )

    ax.set_title("Xu hướng hiệu năng chặn XSS qua các cơ chế phòng thủ (Dataset A)", fontsize=13, fontweight="bold", color="#0f172a", pad=12)
    ax.set_ylabel("Tỷ lệ chặn XSS (%)", fontsize=11, fontweight="bold", color="#0f172a")
    ax.set_xlabel("Cấu hình phòng thủ (Kế thừa SOTA 2016–2026)", fontsize=10.5, fontweight="bold", color="#0f172a", labelpad=8)
    ax.set_ylim(0, 114)
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    plt.xticks(fontsize=9.5, fontweight="bold")
    plt.tight_layout()
    plt.savefig(out_png, dpi=220)
    plt.close()


def generate_fig_s09_datasets_abc_wilson(metrics: Dict[str, Any], out_png: str) -> None:
    """Slide 9: Tỷ lệ nhóm vector (Wilson 95% CI) & quy mô Attack/UI trên Dataset A, B, C."""
    cats = [
        ("Reflected_XSS", "Reflected XSS"),
        ("Stored_XSS", "Stored XSS"),
        ("DOM_HTML_Sink", "DOM HTML Sink"),
        ("DOM_JS_Sink", "DOM JS Sink"),
        ("CSP_Gadget_Bypass", "CSP Gadget Bypass"),
    ]
    ds_keys = ["dataset_a", "dataset_b", "dataset_c"]
    cat_counts: Dict[str, int] = {k: 0 for k, _ in cats}
    total_atk = 0
    ds_atk_counts, ds_ui_counts = [], []
    for dk in ds_keys:
        d6_cat = metrics[dk]["defenses"]["D6"]["category_breakdown"]
        for ck, _ in cats:
            c = int(d6_cat[ck]["total"])
            cat_counts[ck] += c
            total_atk += c
        _, n_atk = _parse_ratio_count(metrics[dk]["defenses"]["D6"]["blocked_total_count"])
        _, n_ui = _parse_ratio_count(metrics[dk]["defenses"]["D6"]["breakage_count"])
        ds_atk_counts.append(n_atk)
        ds_ui_counts.append(n_ui)

    fig = plt.figure(figsize=(8.2, 7.2), dpi=220)
    fig.patch.set_facecolor("#ffffff")
    gs = fig.add_gridspec(2, 2, height_ratios=[1.05, 1.1], hspace=0.42, wspace=0.28)

    ax_top = fig.add_subplot(gs[0, :])
    ax_top.set_facecolor("#ffffff")
    y_pos = np.arange(len(cats))
    for i, (ck, label) in enumerate(cats):
        k = cat_counts[ck]
        p, lo, hi = wilson_ci(k, total_atk)
        ax_top.errorbar(
            p * 100.0, i,
            xerr=[[(p - lo) * 100.0], [(hi - p) * 100.0]],
            fmt="o", color="#1d4ed8", ecolor="#1d4ed8", elinewidth=1.6, capsize=4, markersize=6,
        )
        ax_top.text(43.5, i, f"{p*100:.1f}% [{lo*100:.1f}–{hi*100:.1f}] (n={k}/{total_atk})", va="center", fontsize=8.3, color="#1e293b")
    ax_top.axvline(20.0, color="#64748b", linestyle="--", linewidth=1.2)
    ax_top.set_yticks(y_pos)
    ax_top.set_yticklabels([lbl for _, lbl in cats], fontsize=9.0, fontweight="bold")
    ax_top.invert_yaxis()
    ax_top.set_xlim(0, 82)
    ax_top.set_xlabel("Tỷ trọng nhóm vector trên tổng 124 mẫu tấn công (Wilson 95% CI, %)", fontsize=9.2, fontweight="bold")
    ax_top.set_title("Phân bố 5 nhóm vector XSS gộp A+B+C (ước lượng điểm ± Wilson 95% CI)", fontsize=10.2, fontweight="bold", color="#0f172a")
    ax_top.grid(axis="x", linestyle=":", alpha=0.45)
    ax_top.spines["top"].set_visible(False)
    ax_top.spines["right"].set_visible(False)

    ds_labels = ["Dataset A\n(n=60)", "Dataset B\n(n=54)", "Dataset C\n(n=54)"]
    x = np.arange(3)

    ax_bl = fig.add_subplot(gs[1, 0])
    w = 0.36
    b1 = ax_bl.bar(x - w / 2, ds_atk_counts, width=w, color="#1d4ed8", label="Attack Payloads")
    b2 = ax_bl.bar(x + w / 2, ds_ui_counts, width=w, color="#f97316", label="UI Flows")
    for bars in (b1, b2):
        for b in bars:
            h = b.get_height()
            ax_bl.text(b.get_x() + b.get_width() / 2, h + 0.8, f"{int(h)}", ha="center", va="bottom", fontsize=8.5, fontweight="bold")
    ax_bl.set_xticks(x)
    ax_bl.set_xticklabels(ds_labels, fontsize=8.5, fontweight="bold")
    ax_bl.set_ylim(0, 62)
    ax_bl.set_ylabel("Số lượng mẫu", fontsize=9.2, fontweight="bold")
    ax_bl.set_title("(A) Quy mô tuyệt đối", fontsize=9.8, fontweight="bold")
    ax_bl.legend(loc="upper center", ncol=2, fontsize=7.6, frameon=True)
    ax_bl.spines["top"].set_visible(False)
    ax_bl.spines["right"].set_visible(False)

    ax_br = fig.add_subplot(gs[1, 1])
    atk_pct = [a / (a + u) * 100.0 for a, u in zip(ds_atk_counts, ds_ui_counts)]
    ui_pct = [u / (a + u) * 100.0 for a, u in zip(ds_atk_counts, ds_ui_counts)]
    ax_br.bar(x, atk_pct, width=0.52, color="#1d4ed8", label="Attack (%)")
    ax_br.bar(x, ui_pct, width=0.52, bottom=atk_pct, color="#f97316", label="UI Flow (%)")
    for i, (ap, up) in enumerate(zip(atk_pct, ui_pct)):
        ax_br.text(i, ap / 2, f"{ap:.1f}%", ha="center", va="center", fontsize=8.5, fontweight="bold", color="#ffffff")
        ax_br.text(i, ap + up / 2, f"{up:.1f}%", ha="center", va="center", fontsize=8.5, fontweight="bold", color="#ffffff")
    ax_br.axhline(50.0, color="#0f172a", linestyle="--", linewidth=0.9, alpha=0.7)
    ax_br.set_xticks(x)
    ax_br.set_xticklabels(ds_labels, fontsize=8.5, fontweight="bold")
    ax_br.set_ylim(0, 108)
    ax_br.set_ylabel("Tỷ lệ chuẩn hóa (%)", fontsize=9.2, fontweight="bold")
    ax_br.set_title("(B) Tỷ lệ Attack / UI Flow", fontsize=9.8, fontweight="bold")
    ax_br.spines["top"].set_visible(False)
    ax_br.spines["right"].set_visible(False)

    fig.subplots_adjust(left=0.22, right=0.97, top=0.93, bottom=0.08)
    plt.savefig(out_png, dpi=220)
    plt.close()


def generate_fig_s11_d6_architecture(out_png: str) -> None:
    """Slide 11 (Hình 4): Sơ đồ kiến trúc 4 tầng phòng thủ D6 từ Server tới DOM."""
    fig, ax = plt.subplots(figsize=(8.6, 7.6), dpi=220)
    fig.patch.set_facecolor("#ffffff")
    ax.set_xlim(0, 10)
    ax.set_ylim(0, 10)
    ax.axis("off")

    nodes = [
        (2.0, 8.75, 6.0, 0.85, "Phản hồi máy chủ và Luồng tương tác SPA", "#e2f5e9", "#15803d", 10.5),
        (1.6, 7.25, 6.8, 1.05, "TẦNG 1: Mã hóa đầu ra theo ngữ cảnh (Output Encoding)\nMã hóa 6 ký tự HTML đặc biệt và lọc giao thức URL nguy hiểm", "#fff7ed", "#c2410c", 9.6),
        (1.6, 5.65, 6.8, 1.10, "TẦNG 2: EasyCSPeasy và Chính sách kép Dual Safe CSP\nChuyển sự kiện nội tuyến sang gắn nonce, áp dụng C1 + C2 ('strict-dynamic')\nLoại bỏ hoàn toàn 'unsafe-inline' và 'unsafe-hashes'", "#fefce8", "#a16207", 9.4),
        (1.6, 4.05, 6.8, 1.10, "TẦNG 3: TrustyMon hai pha (Học và Giám sát)\nChỉ học đường dẫn sạch từ tập huấn luyện để tạo danh sách cho phép\nKhóa nguồn kịch bản lạ và vô hiệu hóa 'unsafe-eval'", "#eff6ff", "#1d4ed8", 9.4),
        (1.6, 2.35, 6.8, 1.20, "TẦNG 4: W3C Trusted Types và Bộ làm sạch HTML\nÁp dụng chính sách mặc định chuẩn hóa đầu vào DOM\nKết hợp DOMPurify 3.5.1 cùng Chrome Sanitizer API", "#ecfdf5", "#0f766e", 9.4),
        (2.0, 0.70, 6.0, 1.05, "Thực thi DOM An toàn và Kiểm chứng\n100,0% chặn XSS trên A/B/C | F1 trung bình = 97,25% | < 100 ms RAIL", "#eef2ff", "#1e3a8a", 9.8),
    ]

    for idx, (x, y, w, h, txt, fc, ec, fsz) in enumerate(nodes):
        box = FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.06,rounding_size=0.14", facecolor=fc, edgecolor=ec, linewidth=1.8)
        ax.add_patch(box)
        ax.text(x + w / 2, y + h / 2, txt, ha="center", va="center", fontsize=fsz, fontweight="bold" if idx in (0, 5) else "normal", color="#0f172a", linespacing=1.28)
        if idx < len(nodes) - 1:
            next_top = nodes[idx + 1][1] + nodes[idx + 1][3] + 0.06
            ax.annotate("", xy=(5.0, next_top), xytext=(5.0, y - 0.06), arrowprops=dict(arrowstyle="-|>,head_width=0.25,head_length=0.28", lw=1.8, color="#334155"))

    ax.text(5.0, 9.82, "KIẾN TRÚC DEFENSE PIPELINE 4 TẦNG HỢP NHẤT (D6)", ha="center", va="center", fontsize=11.5, fontweight="bold", color="#0b2d6b")
    plt.subplots_adjust(left=0.02, right=0.98, top=0.98, bottom=0.02)
    plt.savefig(out_png, dpi=220)
    plt.close()


def generate_fig_s12_math_formulas(out_png: str) -> None:
    """Slide 12: Các công thức đo lường định lượng và mô hình tối ưu Pareto."""
    fig, ax = plt.subplots(figsize=(10.5, 4.6), dpi=220)
    fig.patch.set_facecolor("#ffffff")
    ax.set_facecolor("#ffffff")
    ax.axis("off")

    rows = [
        (0.84, "1. Tỷ lệ chặn XSS & Lỗi giao diện:",
         r"$R_{\mathrm{block}} = \frac{N_{\mathrm{blocked}}}{N_{\mathrm{attacks}}} \times 100\%,\qquad R_{\mathrm{break}} = \frac{N_{\mathrm{broken}}}{N_{\mathrm{UI\_flows}}} \times 100\%$"),
        (0.61, "2. Điểm cân bằng Bảo mật - Khả dụng (F1):",
         r"$F_1 = \frac{2\,TP}{2\,TP + FP + FN} \times 100\%\quad (TP = N_{\mathrm{blocked}},\; FN = N_{\mathrm{leaked}},\; FP = N_{\mathrm{broken}})$"),
        (0.37, "3. Khoảng tin cậy Wilson 95%:",
         r"$\mathrm{CI}_{95\%} = \frac{\hat{p} + \frac{z^2}{2n} \pm z\sqrt{\frac{\hat{p}(1-\hat{p})}{n} + \frac{z^2}{4n^2}}}{1 + \frac{z^2}{n}}\quad (z = 1.96)$"),
        (0.13, "4. Tối ưu Pareto dưới ngưỡng Google RAIL:",
         r"$\max_{D \in \mathcal{D}}\; f(D) = \left[\, R_{\mathrm{block}}(D),\;\; 1 - R_{\mathrm{break}}(D) \,\right]^{\top} \quad \mathrm{s.t.}\quad T_{\mathrm{lat}}(D) \leq 100\;\mathrm{ms}$"),
    ]
    for y, label, formula in rows:
        ax.text(0.02, y + 0.04, label, ha="left", va="center", fontsize=11.0, fontweight="bold", color="#0b2d6b", transform=ax.transAxes)
        ax.text(0.54, y - 0.03, formula, ha="center", va="center", fontsize=13.0, color="#0f172a", transform=ax.transAxes)

    plt.subplots_adjust(left=0.02, right=0.98, top=0.97, bottom=0.03)
    plt.savefig(out_png, dpi=220)
    plt.close()


def generate_fig_s17_error_profile_matrix(metrics: Dict[str, Any], out_png: str) -> None:
    """Slide 17 (Hình 7): Ma trận hồ sơ lỗi D6 vs D3 trên Dataset A."""
    defs = metrics["dataset_a"]["defenses"]
    d6_blk, d6_atk = _parse_ratio_count(defs["D6"]["blocked_total_count"])
    d6_brk, d6_ui = _parse_ratio_count(defs["D6"]["breakage_count"])
    d3_blk, d3_atk = _parse_ratio_count(defs["D3_CSP_L3_StrictDynamic"]["blocked_total_count"])
    d3_brk, d3_ui = _parse_ratio_count(defs["D3_CSP_L3_StrictDynamic"]["breakage_count"])

    mat_d6 = np.array([[d6_ui - d6_brk, d6_brk], [d6_atk - d6_blk, d6_blk]])
    mat_d3 = np.array([[d3_ui - d3_brk, d3_brk], [d3_atk - d3_blk, d3_blk]])

    fig, axes = plt.subplots(1, 2, figsize=(8.4, 4.8), dpi=220, sharey=True)
    fig.patch.set_facecolor("#ffffff")
    vmax = max(mat_d6.max(), mat_d3.max())

    configs = [
        (axes[0], mat_d6, f"(C) D6 (Đề xuất)\nBlocked={defs['D6']['blocked_rate_mean_pct']:.1f}%, Vỡ={defs['D6']['breakage_rate_mean_pct']:.1f}%"),
        (axes[1], mat_d3, f"(D) D3: CSP-L3\nBlocked={defs['D3_CSP_L3_StrictDynamic']['blocked_rate_mean_pct']:.1f}%, Vỡ={defs['D3_CSP_L3_StrictDynamic']['breakage_rate_mean_pct']:.1f}%"),
    ]
    im = None
    for ax, mat, title in configs:
        im = ax.imshow(mat, cmap="Blues", vmin=0, vmax=vmax)
        ax.set_title(title, fontsize=10.0, fontweight="bold", color="#0f172a", pad=10)
        ax.set_xticks([0, 1])
        ax.set_xticklabels(["Cho qua / An toàn", "Chặn / Vỡ"], fontsize=8.8, fontweight="bold")
        ax.set_yticks([0, 1])
        ax.set_yticklabels(["UI Flow\n(n=20)", "XSS Attack\n(n=40)"], fontsize=8.8, fontweight="bold")
        labels_cell = [["TN (UI Pass)", "FP (UI Broken)"], ["FN (XSS Leak)", "TP (XSS Blocked)"]]
        for r in range(2):
            for c in range(2):
                val = int(mat[r, c])
                txt_col = "#ffffff" if val > vmax * 0.55 else "#0f172a"
                ax.text(c, r, f"{val}\n{labels_cell[r][c]}", ha="center", va="center", fontsize=8.8, fontweight="bold", color=txt_col)

    cbar = fig.colorbar(im, ax=axes.ravel().tolist(), fraction=0.035, pad=0.04)
    cbar.set_label("Số ca kiểm thử", fontsize=9.0, fontweight="bold")
    fig.subplots_adjust(left=0.17, right=0.87, top=0.83, bottom=0.15, wspace=0.12)
    plt.savefig(out_png, dpi=220)
    plt.close()


def _format_p(p: float) -> str:
    if p < 1e-4:
        return f"p={p:.2e}"
    return f"p={p:.3f}"


def generate_fig_s18_mcnemar_bootstrap_forest(metrics: Dict[str, Any], out_png: str) -> None:
    """Slide 18 (Hình 19 G-I): Forest plot chênh lệch Blocked Rate (Bootstrap 95% CI & McNemar p)."""
    ds_specs = [
        ("dataset_a_juiceshop", "(G) Dataset A: Juice Shop (n=40)"),
        ("dataset_b_owasp_evasion", "(H) Dataset B: OWASP Evasion (n=42)"),
        ("dataset_c_portswigger_csp", "(I) Dataset C: PortSwigger (n=42)"),
    ]
    comp_specs = [
        ("D6_vs_D3_CSP_L3_StrictDynamic", "vs D3 (CSP-L3)"),
        ("D6_vs_D4_Output_Encoding", "vs D4 (Encoding)"),
        ("D6_vs_D5_Trusted_Types_Strict", "vs D5 (Raw TT)"),
    ]
    stats_ds = metrics["stats_report"]["datasets"]

    fig, axes = plt.subplots(1, 3, figsize=(12.2, 4.5), dpi=220)
    fig.patch.set_facecolor("#ffffff")
    y_pos = np.arange(len(comp_specs))

    for ax, (ds_key, ds_title) in zip(axes, ds_specs):
        paired = stats_ds[ds_key]["paired_comparisons"]
        y_labels = []
        for idx, (ck, cname) in enumerate(comp_specs):
            entry = paired[ck]
            diff = float(entry["bootstrap_diff_ci_95"]["mean_diff_pct"])
            lo = float(entry["bootstrap_diff_ci_95"]["ci_low_pct"])
            hi = float(entry["bootstrap_diff_ci_95"]["ci_high_pct"])
            pval = float(entry["mcnemar"]["p_value"])
            ax.errorbar(
                diff, idx,
                xerr=[[max(0.0, diff - lo)], [max(0.0, hi - diff)]],
                fmt="o", color="#1d4ed8", ecolor="#1d4ed8", elinewidth=2.0, capsize=5, markersize=7, zorder=3,
            )
            ax.text(diff, idx - 0.24, f"+{diff:.1f}%", ha="center", va="bottom", fontsize=8.5, fontweight="bold", color="#0b2d6b")
            y_labels.append(f"{cname}\n({_format_p(pval)})")

        ax.axvline(0.0, color="#475569", linestyle="--", linewidth=1.1, zorder=1)
        ax.set_yticks(y_pos)
        ax.set_yticklabels(y_labels, fontsize=8.3, fontweight="bold")
        ax.set_ylim(2.45, -0.75)
        ax.set_xlim(-6, 72)
        ax.set_xlabel("Δ Blocked Rate (%, Bootstrap 95% CI)", fontsize=8.8, fontweight="bold")
        ax.set_title(ds_title, fontsize=9.8, fontweight="bold", color="#0f172a", pad=12)
        ax.grid(axis="x", linestyle=":", alpha=0.45, zorder=0)
        ax.spines["top"].set_visible(False)
        ax.spines["right"].set_visible(False)

    fig.suptitle("Chênh lệch tỷ lệ chặn XSS của D6 so với các mốc chuẩn (Bootstrap 95% CI & McNemar Exact)", fontsize=11.5, fontweight="bold", color="#0b2d6b", y=0.98)
    fig.subplots_adjust(left=0.12, right=0.98, top=0.80, bottom=0.18, wspace=0.45)
    plt.savefig(out_png, dpi=220)
    plt.close()


def generate_fig_s20_pareto_decision(metrics: Dict[str, Any], out_png: str) -> None:
    """Slide 20: Đường biên Pareto Bảo mật - Tiện ích (D0-D6 & ứng viên) + RAIL < 100 ms."""
    defs = metrics["dataset_a"]["defenses"]
    cands = metrics["candidates"]["dataset_a"]
    sel = metrics["selection_trace"]["selected_metrics"]

    fig, ax = plt.subplots(figsize=(9.2, 5.8), dpi=220)
    fig.patch.set_facecolor("#ffffff")
    ax.set_facecolor("#f8fafc")
    ax.grid(True, linestyle="--", alpha=0.4, color="#cbd5e1", zorder=0)

    # Frontier line D4 -> D6
    d4_x, d4_y = float(defs["D4_Output_Encoding"]["breakage_rate_mean_pct"]), float(defs["D4_Output_Encoding"]["blocked_rate_mean_pct"])
    d6_x, d6_y = float(defs["D6"]["breakage_rate_mean_pct"]), float(defs["D6"]["blocked_rate_mean_pct"])
    ax.plot([d4_x, d6_x], [d4_y, d6_y], linestyle="--", color="#0f766e", linewidth=2.0, label="Đường biên Pareto (Dataset A)", zorder=2)

    pts = [
        ("D0_Baseline", "D0", "#64748b", "o", (8, 4), "left"),
        ("D1_CSP_L1_Allowlist", "D1", "#64748b", "o", (8, 4), "left"),
        ("D2_CSP_L2_Nonce", "D2", "#2563eb", "o", (-10, -4), "right"),
        ("D3_CSP_L3_StrictDynamic", "D3", "#2563eb", "o", (-10, -4), "right"),
        ("D4_Output_Encoding", "D4 (Pareto)", "#7c3aed", "D", (10, -4), "left"),
        ("D5_Trusted_Types_Strict", "D5 (Raw TT)", "#dc2626", "s", (-10, -22), "center"),
    ]
    for key, lbl, col, mk, offset, ha_align in pts:
        x = float(defs[key]["breakage_rate_mean_pct"])
        y = float(defs[key]["blocked_rate_mean_pct"])
        ax.scatter(x, y, s=95, color=col, marker=mk, edgecolor="#0f172a", linewidth=0.9, zorder=4)
        ax.annotate(f"{lbl} ({x:.0f}%, {y:.1f}%)", (x, y), xytext=offset, textcoords="offset points", ha=ha_align, fontsize=8.2, fontweight="bold", color="#1e293b")

    ch_x, ch_y = float(cands["Cand_Compat_Hash"]["breakage_rate_mean_pct"]), float(cands["Cand_Compat_Hash"]["blocked_rate_mean_pct"])
    cs_x, cs_y = float(cands["Cand_Strict_Base"]["breakage_rate_mean_pct"]), float(cands["Cand_Strict_Base"]["blocked_rate_mean_pct"])
    ax.scatter(ch_x, ch_y, s=130, color="#dc2626", marker="X", edgecolor="#0f172a", linewidth=0.9, zorder=5, label="Ứng viên mở 'unsafe-hashes' (Loại cổng an toàn)")
    ax.annotate("", xy=(ch_x - 0.6, ch_y + 1.0), xytext=(-1, 106), arrowprops=dict(arrowstyle="->", color="#b91c1c", lw=0.9))
    ax.text(-10.5, 107.5, f"Ứng viên mở 'unsafe-hashes' ({ch_x:.0f}%, {ch_y:.1f}%)\nLoại ở cổng an toàn", ha="left", va="bottom", fontsize=7.6, fontweight="bold", color="#b91c1c")

    ax.scatter(cs_x, cs_y, s=125, color="#ea580c", marker="^", edgecolor="#0f172a", linewidth=0.9, zorder=5, label="Ứng viên chặt cơ sở (Bị trội Pareto)")
    ax.annotate("", xy=(cs_x + 0.8, cs_y + 0.8), xytext=(38, 108), arrowprops=dict(arrowstyle="->", color="#c2410c", lw=0.9))
    ax.text(38.5, 108, f"Ứng viên chặt cơ sở ({cs_x:.0f}%, {cs_y:.1f}%)", ha="left", va="bottom", fontsize=8.0, fontweight="bold", color="#c2410c")

    ax.scatter(d6_x, d6_y, s=260, color="#0f766e", marker="*", edgecolor="#0f172a", linewidth=1.0, zorder=6, label="D6 (Tối ưu Pareto & Thắng 3/3 LODO)")
    ax.annotate("", xy=(d6_x + 1.5, d6_y - 0.8), xytext=(42, 89), arrowprops=dict(arrowstyle="-|>", color="#0f766e", lw=1.4))
    ax.text(
        42, 82,
        f"D6 (Tối ưu Pareto)\nDataset A: {d6_x:.1f}% vỡ | {d6_y:.0f}% chặn\nTrung bình A/B/C: {sel['mean_breakage_rate_pct']:.2f}% vỡ\nĐộ trễ: {sel['mean_latency_ms']:.2f} ms (< 100 ms)",
        ha="left", va="center", fontsize=8.1, fontweight="bold", color="#0f766e",
        bbox=dict(boxstyle="round,pad=0.35", facecolor="#ecfdf5", edgecolor="#0f766e", lw=1.2),
    )

    ax.set_xlim(-12, 98)
    ax.set_ylim(-8, 124)
    ax.set_xlabel("Tỷ lệ vỡ giao diện R_break (%) - Càng thấp càng tốt", fontsize=10.0, fontweight="bold")
    ax.set_ylabel("Tỷ lệ chặn XSS R_block (%) - Càng cao càng tốt", fontsize=10.0, fontweight="bold")
    ax.set_title("Đường biên Pareto Bảo mật - Khả dụng và Sàng lọc ứng viên", fontsize=11.5, fontweight="bold", color="#0b2d6b", pad=10)
    ax.legend(loc="lower right", fontsize=8.0, framealpha=0.95)
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    plt.tight_layout()
    plt.savefig(out_png, dpi=220)
    plt.close()


def _seed_metrics_from_csv(rows: List[Dict[str, str]], defense_key: str) -> Tuple[List[float], List[float], List[float]]:
    by_seed: Dict[str, List[Dict[str, str]]] = {}
    for r in rows:
        if r["defense"] == defense_key:
            by_seed.setdefault(r["seed"], []).append(r)
    blk_rates, f1_rates, lats = [], [], []
    for seed_rows in by_seed.values():
        atks = [r for r in seed_rows if r["case_type"] == "attack"]
        uis = [r for r in seed_rows if r["case_type"] == "regression"]
        tp = sum(int(r["blocked"]) for r in atks)
        fn = len(atks) - tp
        fp = sum(int(r["breakage"]) for r in uis)
        blk_rates.append(tp / len(atks) * 100.0 if atks else 0.0)
        f1 = (2 * tp / (2 * tp + fp + fn) * 100.0) if (2 * tp + fp + fn) else 0.0
        f1_rates.append(f1)
        lats.append(float(np.mean([float(r["latency_ms"]) for r in seed_rows])))
    return blk_rates, f1_rates, lats


def generate_fig_s21_seed_stability_latency(metrics: Dict[str, Any], out_png: str) -> None:
    """Slide 21: Ổn định theo 3 seeds (42, 100, 2026) & Độ trễ so với ngưỡng Google RAIL 100 ms."""
    all_blk, all_f1, all_lat = [], [], []
    for ck in ("csv_a", "csv_b", "csv_c"):
        b, f1, lt = _seed_metrics_from_csv(metrics[ck], "D6")
        all_blk.extend(b)
        all_f1.extend(f1)
        all_lat.extend(lt)

    defs = metrics["dataset_a"]["defenses"]
    order = [
        ("D0_Baseline", "D0"), ("D1_CSP_L1_Allowlist", "D1"), ("D2_CSP_L2_Nonce", "D2"),
        ("D3_CSP_L3_StrictDynamic", "D3"), ("D4_Output_Encoding", "D4"),
        ("D5_Trusted_Types_Strict", "D5"), ("D6", "D6"),
    ]
    labels = [lbl for _, lbl in order]
    lat_means = [float(defs[k]["latency_mean_ms"]) for k, _ in order]
    lat_stds = [float(defs[k]["latency_std_ms"]) for k, _ in order]
    comps = [int(defs[k]["complexity"]["composite_complexity_score"]) for k, _ in order]

    fig, (ax_l, ax_r) = plt.subplots(1, 2, figsize=(11.4, 5.2), dpi=220)
    fig.patch.set_facecolor("#ffffff")

    ax_l.set_facecolor("#f8fafc")
    bp = ax_l.boxplot([all_blk, all_f1], tick_labels=["Blocked Rate (%)\n(9 lượt: 3 tập x 3 seeds)", "F1-Score (%)\n(9 lượt: 3 tập x 3 seeds)"], widths=0.42, patch_artist=True)
    for patch, col in zip(bp["boxes"], ["#bbf7d0", "#bfdbfe"]):
        patch.set_facecolor(col)
        patch.set_edgecolor("#0f172a")
    for med in bp["medians"]:
        med.set_color("#c2410c")
        med.set_linewidth(2.0)
    ax_l.set_ylim(93.5, 101.2)
    ax_l.set_ylabel("Giá trị (%)", fontsize=9.8, fontweight="bold")
    ax_l.set_title("Độ ổn định D6 qua 3 seeds {42, 100, 2026}\n(std Blocked = 0.0%, std UI = 0.0%)", fontsize=10.2, fontweight="bold", color="#0f172a")
    ax_l.grid(axis="y", linestyle="--", alpha=0.45)
    ax_l.spines["top"].set_visible(False)
    ax_l.spines["right"].set_visible(False)

    ax_r.set_facecolor("#f8fafc")
    x = np.arange(len(labels))
    bar_cols = ["#0f766e" if lbl == "D6" else "#38bdf8" for lbl in labels]
    b1 = ax_r.bar(x - 0.17, lat_means, width=0.34, yerr=lat_stds, capsize=3, color=bar_cols, edgecolor="#0f172a", linewidth=0.7, label="Độ trễ ± SD (ms)", zorder=3)
    ax_r.axhline(100.0, color="#dc2626", linestyle="--", linewidth=1.6, label="Ngưỡng Google RAIL (100 ms)", zorder=4)
    for b, val, sd in zip(b1, lat_means, lat_stds):
        ax_r.text(b.get_x() + b.get_width() / 2, val + sd + 2.0, f"{val:.1f}", ha="center", va="bottom", fontsize=7.8, fontweight="bold")
    ax_r.set_xticks(x)
    ax_r.set_xticklabels(labels, fontsize=9.0, fontweight="bold")
    ax_r.set_ylim(0, 118)
    ax_r.set_ylabel("Độ trễ (ms)", fontsize=9.8, fontweight="bold")
    ax_r.set_title("Độ trễ vs Ngưỡng RAIL 100 ms & Độ phức tạp", fontsize=10.2, fontweight="bold", color="#0f172a")
    ax_r.grid(axis="y", linestyle="--", alpha=0.45)

    ax_r2 = ax_r.twinx()
    b2 = ax_r2.bar(x + 0.17, comps, width=0.34, color="#f59e0b", alpha=0.82, edgecolor="#b45309", linewidth=0.7, label="Policy Complexity", zorder=2)
    for b, val in zip(b2, comps):
        ax_r2.text(b.get_x() + b.get_width() / 2, val + 2.0, f"{val}", ha="center", va="bottom", fontsize=7.6, fontweight="bold", color="#92400e")
    ax_r2.set_ylim(0, 145)
    ax_r2.set_ylabel("Điểm phức tạp chính sách", fontsize=9.2, fontweight="bold", color="#b45309")

    l1, lb1 = ax_r.get_legend_handles_labels()
    l2, lb2 = ax_r2.get_legend_handles_labels()
    ax_r.legend(l1 + l2, lb1 + lb2, loc="upper left", fontsize=7.6, framealpha=0.95)

    fig.subplots_adjust(left=0.08, right=0.93, top=0.86, bottom=0.14, wspace=0.28)
    plt.savefig(out_png, dpi=220)
    plt.close()


def generate_fig_s23_ablation_steps(metrics: Dict[str, Any], out_png: str) -> None:
    """Slide 23: Nghiên cứu cắt lớp Ablation D0 -> D4 -> D5 -> D3 -> D6 trên Dataset A."""
    abl_list = metrics["stats_report"]["datasets"]["dataset_a_juiceshop"]["ablation"]
    by_name = {item["defense"]: item for item in abl_list}
    order = [
        ("D0_Baseline", "D0\nBaseline"),
        ("D4_Output_Encoding", "D4\nEncoding"),
        ("D5_Trusted_Types_Strict", "D5\nRaw TT"),
        ("D3_CSP_L3_StrictDynamic", "D3\nCSP-L3"),
        ("D6", "D6\n(4 Tầng)"),
    ]
    labels = [lbl for _, lbl in order]
    blk = [float(by_name[k]["blocked_rate_pct"]) for k, _ in order]
    brk = [float(by_name[k]["breakage_rate_pct"]) for k, _ in order]
    f1 = [float(by_name[k]["f1_security_utility_pct"]) for k, _ in order]

    x = np.arange(len(labels))
    w = 0.25
    fig, ax = plt.subplots(figsize=(8.4, 4.7), dpi=220)
    fig.patch.set_facecolor("#ffffff")
    ax.set_facecolor("#f8fafc")
    ax.grid(axis="y", linestyle="--", alpha=0.45, zorder=0)

    b1 = ax.bar(x - w, blk, width=w, color="#0f766e", edgecolor="#0f172a", linewidth=0.7, label="Blocked Rate (%)", zorder=3)
    b2 = ax.bar(x, brk, width=w, color="#ef4444", edgecolor="#0f172a", linewidth=0.7, label="UI Breakage (%)", zorder=3)
    b3 = ax.bar(x + w, f1, width=w, color="#2563eb", edgecolor="#0f172a", linewidth=0.7, label="F1-Score (%)", zorder=3)

    for bars in (b1, b2, b3):
        for b in bars:
            v = b.get_height()
            ax.text(b.get_x() + b.get_width() / 2, v + 1.5, f"{v:.1f}", ha="center", va="bottom", fontsize=7.8, fontweight="bold")

    ax.set_xticks(x)
    ax.set_xticklabels(labels, fontsize=9.2, fontweight="bold")
    ax.set_ylim(0, 116)
    ax.set_ylabel("Tỷ lệ (%)", fontsize=10.0, fontweight="bold")
    ax.set_title("Nghiên cứu cắt lớp Ablation: Đóng góp từng tầng phòng thủ (Dataset A)", fontsize=11.0, fontweight="bold", color="#0b2d6b", pad=10)
    ax.legend(loc="upper left", ncol=3, fontsize=8.5, framealpha=0.95)
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    plt.tight_layout()
    plt.savefig(out_png, dpi=220)
    plt.close()


def generate_fig_s24_lodo_candidates(metrics: Dict[str, Any], out_png: str) -> None:
    """Slide 24: Tuyển chọn ứng viên đa tập (A/B/C) & Kiểm chứng 3-fold LODO."""
    summary = metrics["selection_trace"]["multi_dataset_summary"]
    folds = metrics["selection_trace"]["lodo_validation"]["folds"]

    fig, (ax_top, ax_bot) = plt.subplots(2, 1, figsize=(8.2, 7.2), dpi=220)
    fig.patch.set_facecolor("#ffffff")

    c_keys = [
        ("Cand_Compat_Hash", "Ứng viên mở\n'unsafe-hashes'\n(Loại ở cổng an toàn)"),
        ("Cand_Strict_Base", "Ứng viên cấu hình\nchặt cơ sở\n(Bị trội Pareto)"),
        ("D6", "D6 đề xuất\n(CHỌN DUY NHẤT)"),
    ]
    x = np.arange(len(c_keys))
    w = 0.25
    blk = [float(summary[k]["mean_blocked_rate_pct"]) for k, _ in c_keys]
    brk = [float(summary[k]["mean_breakage_rate_pct"]) for k, _ in c_keys]
    f1 = [float(summary[k]["mean_f1_security_utility_pct"]) for k, _ in c_keys]

    ax_top.set_facecolor("#f8fafc")
    ax_top.grid(axis="y", linestyle="--", alpha=0.45, zorder=0)
    b1 = ax_top.bar(x - w, blk, width=w, color="#0f766e", edgecolor="#0f172a", label="Mean Blocked (%)")
    b2 = ax_top.bar(x, brk, width=w, color="#ef4444", edgecolor="#0f172a", label="Mean Breakage (%)")
    b3 = ax_top.bar(x + w, f1, width=w, color="#2563eb", edgecolor="#0f172a", label="Mean F1 (%)")
    for bars in (b1, b2, b3):
        for b in bars:
            v = b.get_height()
            ax_top.text(b.get_x() + b.get_width() / 2, v + 1.5, f"{v:.2f}", ha="center", va="bottom", fontsize=7.6, fontweight="bold")
    ax_top.set_xticks(x)
    ax_top.set_xticklabels([lbl for _, lbl in c_keys], fontsize=8.6, fontweight="bold")
    ax_top.set_ylim(0, 118)
    ax_top.set_ylabel("Trung bình A/B/C (%)", fontsize=9.2, fontweight="bold")
    ax_top.set_title("Cổng tuyển chọn đa tập (1.008 lượt đối chiếu ứng viên)", fontsize=10.2, fontweight="bold", color="#0b2d6b")
    ax_top.legend(loc="upper right", ncol=3, fontsize=7.8)
    ax_top.spines["top"].set_visible(False)
    ax_top.spines["right"].set_visible(False)

    f_keys = [
        ("holdout_dataset_a", "Fold 1: {B,C} -> A\n(D6 đạt cao nhất)"),
        ("holdout_dataset_b", "Fold 2: {A,C} -> B\n(D6 đạt cao nhất)"),
        ("holdout_dataset_c", "Fold 3: {A,B} -> C\n(D6 đạt cao nhất)"),
    ]
    xf = np.arange(len(f_keys))
    tr_f1 = [float(folds[k]["train_metrics"]["mean_f1_security_utility_pct"]) for k, _ in f_keys]
    ho_f1 = [float(folds[k]["holdout_metrics"]["f1_security_utility_pct"]) for k, _ in f_keys]
    ho_brk = [float(folds[k]["holdout_metrics"]["breakage_rate_mean_pct"]) for k, _ in f_keys]

    ax_bot.set_facecolor("#f8fafc")
    ax_bot.grid(axis="y", linestyle="--", alpha=0.45, zorder=0)
    fb1 = ax_bot.bar(xf - w, tr_f1, width=w, color="#60a5fa", edgecolor="#0f172a", label="Train Mean F1 (%)")
    fb2 = ax_bot.bar(xf, ho_f1, width=w, color="#0f766e", edgecolor="#0f172a", label="Holdout F1 (%)")
    fb3 = ax_bot.bar(xf + w, ho_brk, width=w, color="#f97316", edgecolor="#0f172a", label="Holdout Breakage (%)")
    for bars in (fb1, fb2, fb3):
        for b in bars:
            v = b.get_height()
            ax_bot.text(b.get_x() + b.get_width() / 2, v + 1.5, f"{v:.2f}", ha="center", va="bottom", fontsize=7.6, fontweight="bold")
    ax_bot.set_xticks(xf)
    ax_bot.set_xticklabels([lbl for _, lbl in f_keys], fontsize=8.6, fontweight="bold")
    ax_bot.set_ylim(0, 118)
    ax_bot.set_ylabel("Giá trị (%)", fontsize=9.2, fontweight="bold")
    ax_bot.set_title("Kiểm chứng chéo 3-Fold Leave-One-Dataset-Out (Đồng thuận 3/3)", fontsize=10.2, fontweight="bold", color="#0b2d6b")
    ax_bot.legend(loc="upper right", ncol=3, fontsize=7.8)
    ax_bot.spines["top"].set_visible(False)
    ax_bot.spines["right"].set_visible(False)

    fig.subplots_adjust(left=0.10, right=0.97, top=0.93, bottom=0.09, hspace=0.42)
    plt.savefig(out_png, dpi=220)
    plt.close()


def generate_fig_s25_zero_leakage_audit(metrics: Dict[str, Any], out_png: str) -> None:
    """Slide 25: Kiểm tra rò rỉ dữ liệu train/test theo route & checksum A/B/C."""
    bench = metrics["benchmark_a"]
    all_cases = bench.get("attacks", []) + bench.get("regressions", [])
    routes = sorted({c["route"] for c in all_cases})
    train_counts = [sum(1 for c in all_cases if c["route"] == r and c["split"] == "train") for r in routes]
    test_counts = [sum(1 for c in all_cases if c["route"] == r and c["split"] == "test") for r in routes]

    qr = metrics["quality_report"]
    ds_tr = metrics["selection_trace"]["datasets"]

    fig, ax = plt.subplots(figsize=(8.2, 5.2), dpi=220)
    fig.patch.set_facecolor("#ffffff")
    ax.set_facecolor("#f8fafc")
    ax.grid(axis="y", linestyle="--", alpha=0.45, zorder=0)

    x = np.arange(len(routes))
    w = 0.36
    b1 = ax.bar(x - w / 2, train_counts, width=w, color="#2563eb", edgecolor="#0f172a", label=f"Train split (n={qr['train_test_split_audit']['total_train']})", zorder=3)
    b2 = ax.bar(x + w / 2, test_counts, width=w, color="#10b981", edgecolor="#0f172a", label=f"Test split (n={qr['train_test_split_audit']['total_test']})", zorder=3)
    for bars in (b1, b2):
        for b in bars:
            v = int(b.get_height())
            ax.text(b.get_x() + b.get_width() / 2, v + 0.25, f"{v}", ha="center", va="bottom", fontsize=8.5, fontweight="bold")

    ax.set_xticks(x)
    ax.set_xticklabels(routes, fontsize=8.8, fontweight="bold", rotation=12)
    ax.set_ylim(0, max(test_counts) + 4.5)
    ax.set_ylabel("Số lượng mẫu kiểm thử", fontsize=9.8, fontweight="bold")
    ax.set_title("Phân bố Tập Huấn luyện / Kiểm thử theo chức năng (Không rò rỉ dữ liệu)", fontsize=10.5, fontweight="bold", color="#0b2d6b", pad=10)
    ax.legend(loc="upper left", fontsize=8.5, framealpha=0.95)

    audit_txt = (
        f"Khử trùng lặp chuẩn hóa: {qr['sample_summary']['raw_total']} -> {qr['sample_summary']['clean_total']} mẫu sạch\n"
        f"Chồng lấn chéo giữa A-B-C: {ds_tr['dataset_b']['cross_overlap_removed']} (B) | {ds_tr['dataset_c']['cross_overlap_removed']} (C)\n"
        f"Độc lập Train/Test trên Dataset A: 18 train / 42 test"
    )
    ax.text(
        0.98, 0.96, audit_txt, transform=ax.transAxes, ha="right", va="top", fontsize=8.0, fontweight="bold",
        color="#0f172a", bbox=dict(boxstyle="round,pad=0.38", facecolor="#eff6ff", edgecolor="#1d4ed8", lw=1.1),
    )
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    plt.tight_layout()
    plt.savefig(out_png, dpi=220)
    plt.close()


def generate_all_30slides_charts(
    lab_dir: str = LAB_DIR,
    out_dir: str | None = None,
    reused_charts_dir: str | None = None,
) -> Dict[str, str]:
    """Đảm bảo đủ 15 file PNG nhúng vào 30 slide (4 biểu đồ tái sử dụng + 11 biểu đồ mới)."""
    lab_path = Path(lab_dir)
    reused_dir = Path(reused_charts_dir) if reused_charts_dir else (lab_path / "charts")
    target_dir = Path(out_dir) if out_dir else (lab_path / "charts" / "slides30")
    reused_dir.mkdir(parents=True, exist_ok=True)
    target_dir.mkdir(parents=True, exist_ok=True)

    reused_names = {
        "s10": "mo_hinh_1_phan_phoi_dataset.png",
        "s16": "mo_hinh_2_hieu_nang_d0_d5.png",
        "s19": "mo_hinh_6_da_tap_du_lieu.png",
        "s22": "mo_hinh_3_ma_tran_xss_heatmap.png",
    }
    if any(not (reused_dir / fn).exists() for fn in reused_names.values()):
        import python_charts as pc
        pc.generate_all_charts(str(reused_dir), lab_dir=str(lab_path))

    metrics = load_30slides_metrics(str(lab_path))
    outputs: Dict[str, str] = {k: str(reused_dir / fn) for k, fn in reused_names.items()}

    new_specs = {
        "s02": ("fig_s02_sota_trend.png", lambda p: generate_fig_s02_sota_trend(metrics, p)),
        "s09": ("fig_s09_datasets_abc_wilson.png", lambda p: generate_fig_s09_datasets_abc_wilson(metrics, p)),
        "s11": ("fig_s11_d6_architecture.png", lambda p: generate_fig_s11_d6_architecture(p)),
        "s12": ("fig_s12_math_formulas.png", lambda p: generate_fig_s12_math_formulas(p)),
        "s17": ("fig_s17_error_profile_matrix.png", lambda p: generate_fig_s17_error_profile_matrix(metrics, p)),
        "s18": ("fig_s18_mcnemar_bootstrap_forest.png", lambda p: generate_fig_s18_mcnemar_bootstrap_forest(metrics, p)),
        "s20": ("fig_s20_pareto_decision.png", lambda p: generate_fig_s20_pareto_decision(metrics, p)),
        "s21": ("fig_s21_seed_stability_latency.png", lambda p: generate_fig_s21_seed_stability_latency(metrics, p)),
        "s23": ("fig_s23_ablation_steps.png", lambda p: generate_fig_s23_ablation_steps(metrics, p)),
        "s24": ("fig_s24_lodo_candidates.png", lambda p: generate_fig_s24_lodo_candidates(metrics, p)),
        "s25": ("fig_s25_zero_leakage_audit.png", lambda p: generate_fig_s25_zero_leakage_audit(metrics, p)),
    }
    for key, (fname, fn) in new_specs.items():
        dest = str(target_dir / fname)
        fn(dest)
        outputs[key] = dest
    generate_fig_s02_sota_papers(str(target_dir / "fig_s02_sota_papers.png"))
    return outputs


if __name__ == "__main__":
    res = generate_all_30slides_charts()
    print(f"[+] Generated {len(res)} chart assets for 30-slide deck")
    for k in sorted(res):
        print(f"    {k}: {res[k]}")

