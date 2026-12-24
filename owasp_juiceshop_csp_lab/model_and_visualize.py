#!/usr/bin/env python3
"""
================================================================================
MÔ HÌNH HÓA DỮ LIỆU & TRỰC QUAN HÓA BIỂU ĐỒ BẰNG PYTHON
Đề tài: Đánh giá CSP Variants (L1, L2, L3), Context-Aware Output Encoding
        và W3C Trusted Types trong OWASP Juice Shop App Lab (v20.2.0 Architecture)
Tác giả: Hồ Ngọc Thái Thông (MSSV: 1150080077) - Lớp: 11CNPM1
Tài liệu nguồn: slide_bao_cao_giua_ki_ho_ngoc_thai_thong.pptx (3 mô hình thực nghiệm)
================================================================================

Chức năng:
1. Đọc và phân tích dữ liệu từ:
   - juiceshop_raw_dataset.json (Tập dữ liệu nguyên mẫu 66 mẫu)
   - juiceshop_benchmark_dataset.json (Tập dữ liệu sau tiền xử lý 60 mẫu)
   - juiceshop_csp_experimental_results.csv (1.260 lượt chạy thực nghiệm Headless Chromium)
   - summary_metrics.json (Bảng tổng hợp chỉ số đo lường)
2. Mô hình hóa toán học & thống kê:
   - Mô hình 1: Phân phối danh mục dữ liệu & quy trình khử trùng lặp .
   - Mô hình 2: Đánh giá hiệu năng phòng thủ & F1 Security-Utility .
   - Mô hình 3: Ma trận nhiệt tỷ lệ chặn chi tiết theo 5 nhóm lỗ hổng XSS .
   - Mô hình 4: Đường cong Pareto đánh đổi Bảo mật vs Khả dụng (Security-Utility Frontier).
   - Mô hình 5: Chi phí tính toán (Latency ms) & Độ phức tạp chính sách (Policy Complexity).
3. Xuất đồ thị chuẩn học thuật:
   - Định dạng vector SVG siêu nét (cho báo cáo Word, PowerPoint, LaTeX).
   - Định dạng ảnh PNG độ phân giải cao (render tự động qua Headless Chrome).
   - Bảng điều khiển tương tác HTML trực quan (Interactive Chart Dashboard).
"""

import csv
import json
import math
import os
import re
import sys
from typing import Any, Dict, List, Tuple

if hasattr(sys.stdout, "reconfigure"):
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:
        pass

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
CHARTS_DIR = os.path.join(BASE_DIR, "charts")
os.makedirs(CHARTS_DIR, exist_ok=True)


# ==============================================================================
# 1. BỘ TRÍCH XUẤT DỮ LIỆU & MÔ HÌNH HÓA THỐNG KÊ
# ==============================================================================
def load_and_model_all_data(base_dir: str = BASE_DIR) -> Dict[str, Any]:
    """Đọc toàn bộ các nguồn dữ liệu dự án và tính toán các mô hình số liệu."""
    raw_path = os.path.join(base_dir, "juiceshop_raw_dataset.json")
    bench_path = os.path.join(base_dir, "juiceshop_benchmark_dataset.json")
    csv_path = os.path.join(base_dir, "juiceshop_csp_experimental_results.csv")
    summary_path = os.path.join(base_dir, "summary_metrics.json")

    # 1. Dữ liệu thô và đã xử lý
    with open(raw_path, "r", encoding="utf-8") as f:
        raw_data = json.load(f)
    with open(bench_path, "r", encoding="utf-8") as f:
        bench_data = json.load(f)

    raw_attacks = raw_data.get("raw_attacks", [])
    raw_regressions = raw_data.get("raw_regressions", [])
    clean_attacks = bench_data.get("attacks", [])
    clean_regressions = bench_data.get("regressions", [])
    removed_dups = bench_data.get("removed_duplicate_ids", [])

    # 2. Thống kê theo danh mục (Tương ứng Mô hình 1 - Chart 1)
    # Danh mục hiển thị trên slide: ['Reflected', 'Stored', 'DOM HTML', 'DOM JS', 'Gadget', 'Regression UI']
    cat_mapping = {
        "Reflected_XSS": "Reflected",
        "Stored_XSS": "Stored",
        "DOM_HTML_Sink": "DOM HTML",
        "DOM_JS_Sink": "DOM JS",
        "CSP_Gadget_Bypass": "Gadget",
    }

    display_cats = ["Reflected", "Stored", "DOM HTML", "DOM JS", "Gadget", "Regression UI"]
    train_dist = {c: 0 for c in display_cats}
    test_dist = {c: 0 for c in display_cats}

    for a in clean_attacks:
        disp_cat = cat_mapping.get(a["category"], a["category"])
        if a["split"] == "train":
            train_dist[disp_cat] += 1
        elif a["split"] == "test":
            test_dist[disp_cat] += 1

    for r in clean_regressions:
        if r["split"] == "train":
            train_dist["Regression UI"] += 1
        elif r["split"] == "test":
            test_dist["Regression UI"] += 1

    # 3. Đọc dữ liệu thực nghiệm (D0–D5 + D6_Compat / D6_Strict × 3 seeds)
    csv_rows = []
    if os.path.exists(csv_path):
        with open(csv_path, "r", encoding="utf-8") as f:
            csv_rows = list(csv.DictReader(f))

    present_defs = {r["defense"] for r in csv_rows}
    defenses = [
        ("D0_Baseline", "D0 Base", "D0: Baseline (No Defense)"),
        ("D1_CSP_L1_Allowlist", "D1 CSP-L1", "D1: CSP Level 1 (Allowlist)"),
        ("D2_CSP_L2_Nonce", "D2 CSP-L2", "D2: CSP Level 2 (Nonce + 'self')"),
        ("D3_CSP_L3_StrictDynamic", "D3 CSP-L3", "D3: CSP Level 3 ('strict-dynamic')"),
        ("D4_Output_Encoding", "D4 Encode", "D4: Context-Aware Output Encoding"),
        ("D5_Trusted_Types_Strict", "D5 T.Types", "D5: W3C Trusted Types (Raw Strict)"),
    ]
    if "D6" in present_defs:
        defenses.append(("D6", "D6 (SOTA)", "D6: Unified SOTA (EasyCSPeasy + Sanitizer/DOMPurify 3.5.1 + TrustyMon)"))
    elif "D6_Compat" in present_defs or "D6_Strict" in present_defs or "D6_SOTA" in present_defs:
        if "D6_SOTA" in present_defs:
            defenses.append(("D6_SOTA", "D6 SOTA", "D6-SOTA: DOMPurify 3.5.1 + EasyCSPeasy + TrustyMon"))
        elif "D6_Strict" in present_defs:
            defenses.append(("D6_Strict", "D6 Strict", "D6-Strict: Zero-Trust Tri-Layer"))
        elif "D6_Compat" in present_defs:
            defenses.append(("D6_Compat", "D6 Compat", "D6-Compat: Tri-Layer Migration Hybrid"))
    else:
        defenses.append(("D6_Hybrid_Adaptive", "D6 Hybrid", "D6: Defense-in-Depth Hybrid (STD)"))

    # 4. Mô hình hóa chỉ số hiệu năng phòng thủ 
    efficacy_metrics = []
    for def_key, short_name, full_name in defenses:
        d_rows = [r for r in csv_rows if r["defense"] == def_key]
        atk_rows = [r for r in d_rows if r["case_type"] == "attack"]
        reg_rows = [r for r in d_rows if r["case_type"] == "regression"]

        # Tỷ lệ chặn tổng thể (%)
        tot_blk = sum(1 for r in atk_rows if int(r["blocked"]) == 1)
        blk_rate = (tot_blk / len(atk_rows) * 100.0) if atk_rows else 0.0

        # Tỷ lệ lỗi UI / Breakage (%)
        tot_brk = sum(1 for r in reg_rows if int(r["breakage"]) == 1)
        brk_rate = (tot_brk / len(reg_rows) * 100.0) if reg_rows else 0.0

        # Độ khả dụng (Utility) và F1-score (classification precision/recall counts)
        utility_rate = max(0.0, 100.0 - brk_rate)
        tp = tot_blk
        fn = len(atk_rows) - tot_blk
        fp = tot_brk
        f1_score = (2.0 * tp / (2.0 * tp + fp + fn) * 100.0) if (2 * tp + fp + fn) > 0 else 0.0

        # Độ trễ trung bình (ms)
        latencies = [float(r["latency_ms"]) for r in d_rows if "latency_ms" in r and r["latency_ms"]]
        avg_lat = (sum(latencies) / len(latencies)) if latencies else 0.0

        efficacy_metrics.append({
            "def_key": def_key,
            "short_name": short_name,
            "full_name": full_name,
            "blocked_rate": round(blk_rate, 1),
            "breakage_rate": round(brk_rate, 1),
            "utility_rate": round(utility_rate, 1),
            "f1_score": round(f1_score, 1),
            "avg_latency_ms": round(avg_lat, 2),
            "blocked_count": f"{int(round(blk_rate * 40 / 100.0))}/40",
            "breakage_count": f"{int(round(brk_rate * 20 / 100.0))}/20",
        })

    # 5. Mô hình hóa Ma trận phòng thủ trên 5 nhóm XSS 
    threat_cats = [
        ("Reflected_XSS", "Reflected (9)", 9),
        ("Stored_XSS", "Stored (7)", 7),
        ("DOM_HTML_Sink", "DOM HTML (11)", 11),
        ("DOM_JS_Sink", "DOM JS (8)", 8),
        ("CSP_Gadget_Bypass", "Gadget (5)", 5),
    ]

    matrix_rows = []
    for def_key, short_name, full_name in defenses:
        row_data = {
            "def_key": def_key,
            "short_name": short_name,
            "full_name": full_name,
            "categories": {},
            "total_blocked_pct": 0.0,
            "total_breakage_pct": 0.0
        }
        d_rows = [r for r in csv_rows if r["defense"] == def_key]
        n_seeds = len({r["seed"] for r in d_rows}) or 1

        for cat_key, cat_label, total_samples in threat_cats:
            c_rows = [r for r in d_rows if r["category"] == cat_key]
            blk_cnt_all = sum(1 for r in c_rows if int(r["blocked"]) == 1)
            pct = (blk_cnt_all / len(c_rows) * 100.0) if c_rows else 0.0
            blk_cnt = int(round(blk_cnt_all / n_seeds))
            row_data["categories"][cat_key] = {
                "blocked_count": blk_cnt,
                "total_count": total_samples,
                "percentage": round(pct, 1),
                "cell_text": f"{pct:.1f}% ({blk_cnt}/{total_samples})" if pct != 100.0 else f"100% ({blk_cnt}/{total_samples})"
            }

        atk_rows = [r for r in d_rows if r["case_type"] == "attack"]
        tot_blk_all = sum(1 for r in atk_rows if int(r["blocked"]) == 1)
        tot_blk = int(round(tot_blk_all / n_seeds))
        tot_atk_n = int(round(len(atk_rows) / n_seeds)) if atk_rows else 40
        row_data["total_blocked_pct"] = round(tot_blk_all / len(atk_rows) * 100.0, 1) if atk_rows else 0.0
        row_data["total_blocked_str"] = f"{row_data['total_blocked_pct']:.1f}% ({tot_blk}/{tot_atk_n})"

        reg_rows = [r for r in d_rows if r["case_type"] == "regression"]
        tot_brk_all = sum(1 for r in reg_rows if int(r["breakage"]) == 1)
        tot_brk = int(round(tot_brk_all / n_seeds))
        tot_reg_n = int(round(len(reg_rows) / n_seeds)) if reg_rows else 20
        row_data["total_breakage_pct"] = round(tot_brk_all / len(reg_rows) * 100.0, 1) if reg_rows else 0.0
        row_data["total_breakage_str"] = f"{row_data['total_breakage_pct']:.1f}% ({tot_brk}/{tot_reg_n})"

        matrix_rows.append(row_data)

        # Độ phức tạp chính sách (Policy Complexity)
    complexity_map = {
        "D0_Baseline": 0,
        "D1_CSP_L1_Allowlist": 44,
        "D2_CSP_L2_Nonce": 51,
        "D3_CSP_L3_StrictDynamic": 51,
        "D4_Output_Encoding": 15,
        "D5_Trusted_Types_Strict": 26,
        "D6_Hybrid_Adaptive": 114,
        "D6_Compat": 111,
        "D6_Strict": 105,
        "D6_SOTA": 107,
        "D6": 107,
    }
    for m in efficacy_metrics:
        m["policy_complexity"] = complexity_map.get(m["def_key"], 0)

    return {
        "display_cats": display_cats,
        "train_dist": train_dist,
        "test_dist": test_dist,
        "removed_dups": removed_dups,
        "raw_count": len(raw_attacks) + len(raw_regressions),
        "clean_count": len(clean_attacks) + len(clean_regressions),
        "defenses": defenses,
        "efficacy_metrics": efficacy_metrics,
        "threat_cats": threat_cats,
        "matrix_rows": matrix_rows
    }


# ==============================================================================
# 2. XÂY DỰNG ĐỒ THỊ VECTOR SVG CHUẨN XUẤT BẢN (PUBLICATION QUALITY)
# ==============================================================================

def generate_svg_chart1_dataset(data: Dict[str, Any], out_path: str) -> None:
    """
    Biểu đồ 1 :
    Phân phối mẫu kiểm thử chuẩn hóa giữa 2 tập Train (30% - 18 mẫu) và Test (70% - 42 mẫu).
    """
    cats = data["display_cats"]
    train_vals = [data["train_dist"][c] for c in cats]
    test_vals = [data["test_dist"][c] for c in cats]

    width, height = 900, 520
    pad_left, pad_right, pad_top, pad_bottom = 80, 50, 80, 80
    chart_w = width - pad_left - pad_right
    chart_h = height - pad_top - pad_bottom

    max_val = 16  # Test max value is 14
    n_groups = len(cats)
    group_w = chart_w / n_groups
    bar_w = 42
    bar_gap = 10

    svg = []
    svg.append(f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" width="{width}" height="{height}">')
    svg.append('<defs>')
    svg.append('  <linearGradient id="trainGrad" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stop-color="#3b82f6"/><stop offset="100%" stop-color="#1d4ed8"/></linearGradient>')
    svg.append('  <linearGradient id="testGrad" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stop-color="#f97316"/><stop offset="100%" stop-color="#ea580c"/></linearGradient>')
    svg.append('  <filter id="shadow" x="-5%" y="-5%" width="110%" height="115%"><feDropShadow dx="0" dy="2" stdDeviation="2" flood-opacity="0.12"/></filter>')
    svg.append('</defs>')
    svg.append(f'<rect width="100%" height="100%" fill="#ffffff" rx="12"/>')

    # Tiêu đề biểu đồ
    svg.append(f'<text x="{pad_left}" y="38" font-family="-apple-system, BlinkMacSystemFont, \'Segoe UI\', Roboto, Arial" font-size="20" font-weight="700" fill="#0f172a">Hình 1: Phân Phối Tập Dữ Liệu Kiểm Thử Theo Danh Mục (D0–D6)</text>')
    svg.append(f'<text x="{pad_left}" y="60" font-family="-apple-system, BlinkMacSystemFont, \'Segoe UI\', Roboto, Arial" font-size="13" font-weight="400" fill="#64748b">Phân bổ 60 mẫu chuẩn (18 Train / 42 Test) sau khi khử 6 mẫu trùng cú pháp</text>')

    # Chú giải (Legend)
    svg.append(f'<g transform="translate({width - 340}, 30)">')
    svg.append('  <rect x="0" y="0" width="16" height="16" rx="3" fill="url(#trainGrad)"/>')
    svg.append('  <text x="24" y="13" font-family="Arial" font-size="13" font-weight="600" fill="#1e293b">Train Split (30% - 18 mẫu)</text>')
    svg.append('  <rect x="175" y="0" width="16" height="16" rx="3" fill="url(#testGrad)"/>')
    svg.append('  <text x="199" y="13" font-family="Arial" font-size="13" font-weight="600" fill="#1e293b">Test Split (70% - 42 mẫu)</text>')
    svg.append('</g>')

    # Đường lưới ngang (Grid lines)
    for y_val in range(0, max_val + 1, 2):
        y_pos = pad_top + chart_h - (y_val / max_val * chart_h)
        svg.append(f'<line x1="{pad_left}" y1="{y_pos:.1f}" x2="{width - pad_right}" y2="{y_pos:.1f}" stroke="#e2e8f0" stroke-width="1" stroke-dasharray="{"none" if y_val==0 else "4 4"}"/>')
        svg.append(f'<text x="{pad_left - 12}" y="{y_pos + 4:.1f}" font-family="Arial" font-size="12" fill="#64748b" text-anchor="end">{y_val}</text>')

    # Vẽ các cột biểu đồ
    for i, cat in enumerate(cats):
        gx = pad_left + i * group_w
        center_x = gx + group_w / 2

        # Cột Train
        v_train = train_vals[i]
        bar_h_train = (v_train / max_val) * chart_h
        bx_train = center_x - bar_w - bar_gap / 2
        by_train = pad_top + chart_h - bar_h_train
        svg.append(f'<rect x="{bx_train:.1f}" y="{by_train:.1f}" width="{bar_w}" height="{bar_h_train:.1f}" fill="url(#trainGrad)" rx="5" filter="url(#shadow)"/>')
        svg.append(f'<text x="{bx_train + bar_w/2:.1f}" y="{by_train - 6:.1f}" font-family="Arial" font-size="13" font-weight="bold" fill="#1d4ed8" text-anchor="middle">{v_train}</text>')

        # Cột Test
        v_test = test_vals[i]
        bar_h_test = (v_test / max_val) * chart_h
        bx_test = center_x + bar_gap / 2
        by_test = pad_top + chart_h - bar_h_test
        svg.append(f'<rect x="{bx_test:.1f}" y="{by_test:.1f}" width="{bar_w}" height="{bar_h_test:.1f}" fill="url(#testGrad)" rx="5" filter="url(#shadow)"/>')
        svg.append(f'<text x="{bx_test + bar_w/2:.1f}" y="{by_test - 6:.1f}" font-family="Arial" font-size="13" font-weight="bold" fill="#ea580c" text-anchor="middle">{v_test}</text>')

        # Nhãn trục X và tổng số
        total_cat = v_train + v_test
        svg.append(f'<text x="{center_x:.1f}" y="{pad_top + chart_h + 24:.1f}" font-family="Arial" font-size="14" font-weight="700" fill="#1e293b" text-anchor="middle">{cat}</text>')
        svg.append(f'<text x="{center_x:.1f}" y="{pad_top + chart_h + 42:.1f}" font-family="Arial" font-size="12" fill="#64748b" text-anchor="middle">(Tổng: {total_cat})</text>')

    svg.append('</svg>')
    with open(out_path, "w", encoding="utf-8") as f:
        f.write("\n".join(svg))


def generate_svg_chart2_efficacy(data: Dict[str, Any], out_path: str) -> None:
    """
    Biểu đồ 2 :
    So sánh 3 chỉ số cốt lõi: Blocked Payloads (%), Breakage Rate (%) và F1 Security-Utility Score (%) của 7 cấu hình.
    """
    metrics = data["efficacy_metrics"]
    width, height = 980, 540
    pad_left, pad_right, pad_top, pad_bottom = 80, 50, 80, 80
    chart_w = width - pad_left - pad_right
    chart_h = height - pad_top - pad_bottom

    max_val = 100
    n_groups = max(1, len(metrics))
    group_w = chart_w / n_groups
    bar_w = 24 if n_groups >= 8 else 34
    bar_gap = 4 if n_groups >= 8 else 6
    best_m = max(metrics, key=lambda x: x["f1_score"]) if metrics else {"short_name": "D6", "blocked_rate": 0, "breakage_rate": 0, "f1_score": 0}

    svg = []
    svg.append(f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" width="{width}" height="{height}">')
    svg.append('<defs>')
    svg.append('  <linearGradient id="blkGrad" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stop-color="#10b981"/><stop offset="100%" stop-color="#059669"/></linearGradient>')
    svg.append('  <linearGradient id="brkGrad" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stop-color="#ef4444"/><stop offset="100%" stop-color="#dc2626"/></linearGradient>')
    svg.append('  <linearGradient id="f1Grad" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stop-color="#6366f1"/><stop offset="100%" stop-color="#4f46e5"/></linearGradient>')
    svg.append('  <filter id="shadow2" x="-5%" y="-5%" width="110%" height="115%"><feDropShadow dx="0" dy="2" stdDeviation="2" flood-opacity="0.12"/></filter>')
    svg.append('</defs>')
    svg.append(f'<rect width="100%" height="100%" fill="#ffffff" rx="12"/>')

    # Tiêu đề
    svg.append(f'<text x="{pad_left}" y="36" font-family="-apple-system, BlinkMacSystemFont, \'Segoe UI\', Roboto, Arial" font-size="20" font-weight="700" fill="#0f172a">Hình 2: Đánh Giá Hiệu Năng Phòng Thủ & Điểm F1 Security-Utility (D0–D6)</text>')
    svg.append(f'<text x="{pad_left}" y="58" font-family="-apple-system, BlinkMacSystemFont, \'Segoe UI\', Roboto, Arial" font-size="13" font-weight="400" fill="#64748b">{best_m["short_name"]} dẫn đầu với chặn {best_m["blocked_rate"]}%, lỗi UI {best_m["breakage_rate"]}% và F1 = {best_m["f1_score"]}%</text>')

    # Legend
    svg.append(f'<g transform="translate({width - 480}, 30)">')
    svg.append('  <rect x="0" y="0" width="14" height="14" rx="3" fill="url(#blkGrad)"/>')
    svg.append('  <text x="20" y="12" font-family="Arial" font-size="12" font-weight="600" fill="#1e293b">Tỷ lệ chặn tấn công (%)</text>')
    svg.append('  <rect x="160" y="0" width="14" height="14" rx="3" fill="url(#brkGrad)"/>')
    svg.append('  <text x="180" y="12" font-family="Arial" font-size="12" font-weight="600" fill="#1e293b">Tỷ lệ lỗi giao diện (%)</text>')
    svg.append('  <rect x="315" y="0" width="14" height="14" rx="3" fill="url(#f1Grad)"/>')
    svg.append('  <text x="335" y="12" font-family="Arial" font-size="12" font-weight="600" fill="#1e293b">Điểm cân bằng F1 (%)</text>')
    svg.append('</g>')

    # Lưới trục Y
    for y_val in range(0, 101, 20):
        y_pos = pad_top + chart_h - (y_val / max_val * chart_h)
        svg.append(f'<line x1="{pad_left}" y1="{y_pos:.1f}" x2="{width - pad_right}" y2="{y_pos:.1f}" stroke="#e2e8f0" stroke-width="1" stroke-dasharray="{"none" if y_val==0 else "4 4"}"/>')
        svg.append(f'<text x="{pad_left - 12}" y="{y_pos + 4:.1f}" font-family="Arial" font-size="12" fill="#64748b" text-anchor="end">{y_val}%</text>')

    # Vẽ từng nhóm 3 cột
    total_group_bars_w = bar_w * 3 + bar_gap * 2
    for i, m in enumerate(metrics):
        gx = pad_left + i * group_w
        start_x = gx + (group_w - total_group_bars_w) / 2

        # 1. Blocked Bar
        v_blk = m["blocked_rate"]
        h_blk = (v_blk / max_val) * chart_h
        bx_blk = start_x
        by_blk = pad_top + chart_h - h_blk
        svg.append(f'<rect x="{bx_blk:.1f}" y="{by_blk:.1f}" width="{bar_w}" height="{h_blk:.1f}" fill="url(#blkGrad)" rx="4" filter="url(#shadow2)"/>')
        svg.append(f'<text x="{bx_blk + bar_w/2:.1f}" y="{by_blk - 5:.1f}" font-family="Arial" font-size="11" font-weight="bold" fill="#059669" text-anchor="middle">{v_blk}%</text>')

        # 2. Breakage Bar
        v_brk = m["breakage_rate"]
        h_brk = (v_brk / max_val) * chart_h
        bx_brk = start_x + bar_w + bar_gap
        by_brk = pad_top + chart_h - h_brk
        svg.append(f'<rect x="{bx_brk:.1f}" y="{by_brk:.1f}" width="{bar_w}" height="{h_brk:.1f}" fill="url(#brkGrad)" rx="4" filter="url(#shadow2)"/>')
        svg.append(f'<text x="{bx_brk + bar_w/2:.1f}" y="{by_brk - 5:.1f}" font-family="Arial" font-size="11" font-weight="bold" fill="#dc2626" text-anchor="middle">{v_brk}%</text>')

        # 3. F1 Bar
        v_f1 = m["f1_score"]
        h_f1 = (v_f1 / max_val) * chart_h
        bx_f1 = start_x + (bar_w + bar_gap) * 2
        by_f1 = pad_top + chart_h - h_f1
        svg.append(f'<rect x="{bx_f1:.1f}" y="{by_f1:.1f}" width="{bar_w}" height="{h_f1:.1f}" fill="url(#f1Grad)" rx="4" filter="url(#shadow2)"/>')
        svg.append(f'<text x="{bx_f1 + bar_w/2:.1f}" y="{by_f1 - 5:.1f}" font-family="Arial" font-size="11" font-weight="bold" fill="#4f46e5" text-anchor="middle">{v_f1}%</text>')

        # Nhãn X
        center_x = gx + group_w / 2
        svg.append(f'<text x="{center_x:.1f}" y="{pad_top + chart_h + 22:.1f}" font-family="Arial" font-size="12" font-weight="bold" fill="#1e293b" text-anchor="middle">{m["short_name"]}</text>')
        desc = "Cân bằng nhất" if m["short_name"] in ("D6 Compat", "D6 Hybrid") else ("100% chặn" if m["short_name"] == "D6 Strict" else ("0% vỡ UI" if m["short_name"] == "D4 Encode" else ""))
        if desc:
            svg.append(f'<text x="{center_x:.1f}" y="{pad_top + chart_h + 38:.1f}" font-family="Arial" font-size="11" font-weight="600" fill="#2563eb" text-anchor="middle">★ {desc}</text>')

    svg.append('</svg>')
    with open(out_path, "w", encoding="utf-8") as f:
        f.write("\n".join(svg))


def generate_svg_chart3_heatmap(data: Dict[str, Any], out_path: str) -> None:
    """
    Biểu đồ 3 :
    Ma trận trực quan tỷ lệ chặn trên 5 nhóm XSS + Tổng chặn + Lỗi UI.
    """
    matrix = data["matrix_rows"]
    cols = [
        ("Reflected_XSS", "Reflected\n(9 mẫu)"),
        ("Stored_XSS", "Stored\n(7 mẫu)"),
        ("DOM_HTML_Sink", "DOM HTML\n(11 mẫu)"),
        ("DOM_JS_Sink", "DOM JS\n(8 mẫu)"),
        ("CSP_Gadget_Bypass", "Gadget\n(5 mẫu)"),
    ]

    pad_left = 180
    pad_top = 110
    col_w = 95
    row_h = 54
    width = 980
    height = max(575, pad_top + len(matrix) * (row_h + 4) + 36)

    svg = []
    svg.append(f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" width="{width}" height="{height}">')
    svg.append(f'<rect width="100%" height="100%" fill="#ffffff" rx="12"/>')

    # Header
    svg.append(f'<text x="40" y="40" font-family="-apple-system, BlinkMacSystemFont, \'Segoe UI\', Roboto, Arial" font-size="20" font-weight="700" fill="#0f172a">Hình 3: Ma Trận Tỷ Lệ Chặn Chi Tiết Trên 5 Nhóm Lỗ Hổng XSS (D0–D6)</text>')
    svg.append(f'<text x="40" y="62" font-family="-apple-system, BlinkMacSystemFont, \'Segoe UI\', Roboto, Arial" font-size="13" fill="#64748b">Thể hiện điểm mạnh & điểm mù của từng cơ chế phòng thủ</text>')

    # Column headers
    all_col_headers = [
        ("Reflected", "(9 mẫu)"),
        ("Stored", "(7 mẫu)"),
        ("DOM HTML", "(11 mẫu)"),
        ("DOM JS", "(8 mẫu)"),
        ("Gadget", "(5 mẫu)"),
        ("Tổng Chặn", "(40 mẫu)"),
        ("Lỗi UI", "(20 mẫu)")
    ]

    for c_idx, (h_title, h_sub) in enumerate(all_col_headers):
        cx = pad_left + c_idx * (col_w + 14) + col_w / 2
        svg.append(f'<text x="{cx:.1f}" y="{pad_top - 24}" font-family="Arial" font-size="13" font-weight="bold" fill="#1e293b" text-anchor="middle">{h_title}</text>')
        svg.append(f'<text x="{cx:.1f}" y="{pad_top - 8}" font-family="Arial" font-size="11" fill="#64748b" text-anchor="middle">{h_sub}</text>')

    def get_color(pct: float, is_breakage: bool = False) -> Tuple[str, str]:
        if is_breakage:
            if pct == 0.0:
                return "#dcfce7", "#166534"  # Great (0% break)
            elif pct <= 25.0:
                return "#fef9c3", "#854d0e"  # Minor break
            else:
                return "#fee2e2", "#991b1b"  # Severe break
        else:
            if pct == 100.0:
                return "#15803d", "#ffffff"  # Perfect block
            elif pct >= 60.0:
                return "#22c55e", "#ffffff"
            elif pct > 0.0:
                return "#bbf7d0", "#14532d"
            else:
                return "#f1f5f9", "#64748b"  # 0% block

    for r_idx, row in enumerate(matrix):
        ry = pad_top + r_idx * (row_h + 10)

        # Row label
        svg.append(f'<text x="{pad_left - 18}" y="{ry + row_h/2 + 5:.1f}" font-family="Arial" font-size="13" font-weight="bold" fill="#0f172a" text-anchor="end">{row["short_name"]}</text>')

        # 5 Attack Categories
        for c_idx, (cat_key, _) in enumerate(cols):
            cat_info = row["categories"][cat_key]
            pct = cat_info["percentage"]
            bg_col, txt_col = get_color(pct, is_breakage=False)
            bx = pad_left + c_idx * (col_w + 14)

            svg.append(f'<rect x="{bx}" y="{ry}" width="{col_w}" height="{row_h}" rx="6" fill="{bg_col}" stroke="#e2e8f0" stroke-width="1"/>')
            svg.append(f'<text x="{bx + col_w/2}" y="{ry + 24}" font-family="Arial" font-size="13" font-weight="bold" fill="{txt_col}" text-anchor="middle">{pct:.1f}%</text>')
            svg.append(f'<text x="{bx + col_w/2}" y="{ry + 42}" font-family="Arial" font-size="11" fill="{txt_col}" opacity="0.85" text-anchor="middle">({cat_info["blocked_count"]}/{cat_info["total_count"]})</text>')

        # Total Blocked Col
        bx_tot = pad_left + 5 * (col_w + 14)
        tot_pct = row["total_blocked_pct"]
        bg_tot, txt_tot = get_color(tot_pct, is_breakage=False)
        svg.append(f'<rect x="{bx_tot}" y="{ry}" width="{col_w}" height="{row_h}" rx="6" fill="{bg_tot}" stroke="#3b82f6" stroke-width="1.5"/>')
        svg.append(f'<text x="{bx_tot + col_w/2}" y="{ry + 24}" font-family="Arial" font-size="13" font-weight="bold" fill="{txt_tot}" text-anchor="middle">{tot_pct:.1f}%</text>')
        svg.append(f'<text x="{bx_tot + col_w/2}" y="{ry + 42}" font-family="Arial" font-size="11" fill="{txt_tot}" opacity="0.85" text-anchor="middle">{row["total_blocked_str"].split(" ")[-1]}</text>')

        # Breakage Col
        bx_brk = pad_left + 6 * (col_w + 14)
        brk_pct = row["total_breakage_pct"]
        bg_brk, txt_brk = get_color(brk_pct, is_breakage=True)
        svg.append(f'<rect x="{bx_brk}" y="{ry}" width="{col_w}" height="{row_h}" rx="6" fill="{bg_brk}" stroke="#f43f5e" stroke-width="1.5"/>')
        svg.append(f'<text x="{bx_brk + col_w/2}" y="{ry + 24}" font-family="Arial" font-size="13" font-weight="bold" fill="{txt_brk}" text-anchor="middle">{brk_pct:.1f}%</text>')
        svg.append(f'<text x="{bx_brk + col_w/2}" y="{ry + 42}" font-family="Arial" font-size="11" fill="{txt_brk}" opacity="0.85" text-anchor="middle">{row["total_breakage_str"].split(" ")[-1]}</text>')

    svg.append('</svg>')
    with open(out_path, "w", encoding="utf-8") as f:
        f.write("\n".join(svg))


def generate_svg_chart4_pareto(data: Dict[str, Any], out_path: str) -> None:
    """
    Biểu đồ 4: Đường cong Đánh đổi Pareto giữa An toàn (Security) và Khả dụng (Utility).
    Trục X: Breakage Rate (%) [Càng thấp càng tốt]
    Trục Y: Blocked Payloads (%) [Càng cao càng tốt]
    """
    metrics = data["efficacy_metrics"]
    width, height = 800, 500
    pad_left, pad_right, pad_top, pad_bottom = 80, 50, 70, 70
    chart_w = width - pad_left - pad_right
    chart_h = height - pad_top - pad_bottom

    svg = []
    svg.append(f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" width="{width}" height="{height}">')
    svg.append('<rect width="100%" height="100%" fill="#ffffff" rx="12"/>')

    # Tiêu đề
    svg.append(f'<text x="{pad_left}" y="36" font-family="-apple-system, BlinkMacSystemFont, \'Segoe UI\', Roboto, Arial" font-size="18" font-weight="700" fill="#0f172a">Hình 4: Không Gian Đánh Đổi Bảo Mật vs Khả Dụng (Pareto Frontier)</text>')
    svg.append(f'<text x="{pad_left}" y="56" font-family="-apple-system, BlinkMacSystemFont, \'Segoe UI\', Roboto, Arial" font-size="12" fill="#64748b">Vị trí tối ưu nằm ở góc trên cùng bên trái (Chặn tối đa ~100%, Lỗi UI tối thiểu ~0%)</text>')

    # Trục tọa độ và lưới
    for v in range(0, 101, 20):
        # Y grid (Blocked)
        y_pos = pad_top + chart_h - (v / 100.0 * chart_h)
        svg.append(f'<line x1="{pad_left}" y1="{y_pos:.1f}" x2="{width - pad_right}" y2="{y_pos:.1f}" stroke="#f1f5f9" stroke-width="1"/>')
        svg.append(f'<text x="{pad_left - 10}" y="{y_pos + 4:.1f}" font-family="Arial" font-size="11" fill="#64748b" text-anchor="end">{v}%</text>')

        # X grid (Breakage)
        x_pos = pad_left + (v / 100.0 * chart_w)
        svg.append(f'<line x1="{x_pos:.1f}" y1="{pad_top}" x2="{x_pos:.1f}" y2="{pad_top + chart_h}" stroke="#f1f5f9" stroke-width="1"/>')
        svg.append(f'<text x="{x_pos:.1f}" y="{pad_top + chart_h + 20:.1f}" font-family="Arial" font-size="11" fill="#64748b" text-anchor="middle">{v}%</text>')

    # Trục chính
    svg.append(f'<line x1="{pad_left}" y1="{pad_top + chart_h}" x2="{width - pad_right}" y2="{pad_top + chart_h}" stroke="#94a3b8" stroke-width="1.5"/>')
    svg.append(f'<line x1="{pad_left}" y1="{pad_top}" x2="{pad_left}" y2="{pad_top + chart_h}" stroke="#94a3b8" stroke-width="1.5"/>')

    # Nhãn trục
    svg.append(f'<text x="{pad_left + chart_w / 2}" y="{height - 18}" font-family="Arial" font-size="13" font-weight="bold" fill="#334155" text-anchor="middle">Tỷ lệ Lỗi Giao diện / Breakage Rate (%) → (Càng thấp càng tốt)</text>')
    svg.append(f'<text x="24" y="{pad_top + chart_h / 2}" font-family="Arial" font-size="13" font-weight="bold" fill="#334155" text-anchor="middle" transform="rotate(-90, 24, {pad_top + chart_h / 2})">Tỷ lệ Chặn Payload (%) → (Càng cao càng tốt)</text>')

    # Vẽ vùng lý tưởng (Ideal Sweet Spot)
    svg.append(f'<rect x="{pad_left}" y="{pad_top}" width="{chart_w * 0.3:.1f}" height="{chart_h * 0.25:.1f}" fill="#dcfce7" opacity="0.4" rx="8"/>')
    svg.append(f'<text x="{pad_left + 12}" y="{pad_top + 24}" font-family="Arial" font-size="11" font-weight="bold" fill="#15803d">VÙNG TỐI ƯU TOÀN CỤC</text>')

    # Vẽ từng điểm cấu hình
    colors = {
        "D0 Base": "#64748b",
        "D1 CSP-L1": "#f59e0b",
        "D2 CSP-L2": "#3b82f6",
        "D3 CSP-L3": "#10b981",
        "D4 Encode": "#8b5cf6",
        "D5 T.Types": "#ef4444",
        "D6 Hybrid": "#e11d48",
        "D6 Compat": "#0ea5e9",
        "D6 Strict": "#e11d48",
    }

    for m in metrics:
        name = m["short_name"]
        x_pct = m["breakage_rate"]
        y_pct = m["blocked_rate"]

        cx = pad_left + (x_pct / 100.0 * chart_w)
        cy = pad_top + chart_h - (y_pct / 100.0 * chart_h)
        col = colors.get(name, "#0f172a")

        # Điểm chấm
        svg.append(f'<circle cx="{cx:.1f}" cy="{cy:.1f}" r="9" fill="{col}" stroke="#ffffff" stroke-width="2.5"/>')

        # Nhãn
        offset_x = 14
        offset_y = -10
        if name == "D3 CSP-L3":
            offset_y = -14
        elif name == "D2 CSP-L2":
            offset_y = 18
        elif name == "D4 Encode":
            offset_x = 16
            offset_y = 4
        elif name == "D6 Compat":
            offset_x = 14
            offset_y = 6
        elif name == "D6 Strict":
            offset_x = 14
            offset_y = -12

        svg.append(f'<text x="{cx + offset_x:.1f}" y="{cy + offset_y:.1f}" font-family="Arial" font-size="12" font-weight="bold" fill="{col}">{name} (F1: {m["f1_score"]}%)</text>')

    svg.append('</svg>')
    with open(out_path, "w", encoding="utf-8") as f:
        f.write("\n".join(svg))


# ==============================================================================
# 3. XÂY DỰNG BẢNG ĐIỀU KHIỂN TƯƠNG TÁC HTML (INTERACTIVE WEB DASHBOARD)
# ==============================================================================
def generate_interactive_html_dashboard(data: Dict[str, Any], out_path: str) -> None:
    """Tạo trang Dashboard HTML hoàn chỉnh tích hợp Chart.js để tương tác trực quan."""
    metrics = data["efficacy_metrics"]
    cats = data["display_cats"]
    train_vals = [data["train_dist"][c] for c in cats]
    test_vals = [data["test_dist"][c] for c in cats]

    def_names = [m["short_name"] for m in metrics]
    blk_vals = [m["blocked_rate"] for m in metrics]
    brk_vals = [m["breakage_rate"] for m in metrics]
    f1_vals = [m["f1_score"] for m in metrics]
    lat_vals = [m["avg_latency_ms"] for m in metrics]
    comp_vals = [m["policy_complexity"] for m in metrics]

    best_m = max(metrics, key=lambda x: x["f1_score"]) if metrics else {"short_name": "D6", "blocked_rate": 0, "breakage_rate": 0, "f1_score": 0}
    html = f"""<!DOCTYPE html>
<html lang="vi">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Mô Hình Hóa Dữ Liệu Thực Nghiệm - OWASP Juice Shop CSP Lab (D0–D6)</title>
  <script src="https://cdn.jsdelivr.net/npm/chart.js"></script>
  <style>
    :root {{
      --bg: #0f172a;
      --card-bg: #1e293b;
      --border: #334155;
      --text: #f8fafc;
      --text-muted: #94a3b8;
      --primary: #3b82f6;
      --success: #10b981;
      --danger: #ef4444;
      --warning: #f59e0b;
      --purple: #8b5cf6;
    }}
    * {{ box-sizing: border-box; margin: 0; padding: 0; }}
    body {{
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
      background: var(--bg);
      color: var(--text);
      padding: 32px 20px;
      line-height: 1.5;
    }}
    .container {{ max-width: 1240px; margin: 0 auto; }}
    header {{
      margin-bottom: 32px;
      padding-bottom: 24px;
      border-bottom: 1px solid var(--border);
    }}
    header h1 {{ font-size: 26px; font-weight: 700; color: #fff; margin-bottom: 8px; }}
    header p {{ color: var(--text-muted); font-size: 14px; }}
    
    .stats-grid {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
      gap: 16px;
      margin-bottom: 32px;
    }}
    .stat-card {{
      background: var(--card-bg);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 20px;
    }}
    .stat-label {{ font-size: 12px; font-weight: 600; text-transform: uppercase; color: var(--text-muted); margin-bottom: 6px; }}
    .stat-value {{ font-size: 28px; font-weight: 800; color: #fff; }}
    .stat-sub {{ font-size: 12px; color: var(--text-muted); margin-top: 4px; }}

    .charts-grid {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(560px, 1fr));
      gap: 24px;
      margin-bottom: 32px;
    }}
    .chart-box {{
      background: var(--card-bg);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 24px;
    }}
    .chart-box h2 {{ font-size: 17px; font-weight: 700; color: #fff; margin-bottom: 4px; }}
    .chart-box .desc {{ font-size: 13px; color: var(--text-muted); margin-bottom: 18px; }}
    .canvas-holder {{ position: relative; height: 320px; width: 100%; }}

    .table-box {{
      background: var(--card-bg);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 24px;
      margin-bottom: 32px;
      overflow-x: auto;
    }}
    table {{ width: 100%; border-collapse: collapse; text-align: left; font-size: 13px; }}
    th, td {{ padding: 12px 14px; border-bottom: 1px solid var(--border); }}
    th {{ background: #0f172a; color: var(--text-muted); font-weight: 600; text-transform: uppercase; font-size: 11px; }}
    tr:hover td {{ background: rgba(255,255,255,0.02); }}
    .badge {{ display: inline-block; padding: 3px 8px; border-radius: 6px; font-weight: 700; font-size: 11px; }}
    .badge-green {{ background: rgba(16, 185, 129, 0.2); color: #34d399; }}
    .badge-red {{ background: rgba(239, 68, 68, 0.2); color: #f87171; }}
    .badge-blue {{ background: rgba(59, 130, 246, 0.2); color: #60a5fa; }}
  </style>
</head>
<body>
  <div class="container">
    <header>
      <h1>Báo Cáo Mô Hình Hóa Dữ Liệu Thực Nghiệm (D0–D6)</h1>
      <p>Sinh viên: <strong>Hồ Ngọc Thái Thông</strong> (MSSV: 1150080077) — Đề tài: Đánh giá CSP Variants, Output Encoding & Trusted Types</p>
    </header>

    <div class="stats-grid">
      <div class="stat-card">
        <div class="stat-label">Tổng Mẫu Thô Thu Thập</div>
        <div class="stat-value">{data["raw_count"]}</div>
        <div class="stat-sub">46 Attack + 20 UI Functional Test</div>
      </div>
      <div class="stat-card">
        <div class="stat-label">Khử Trùng Lặp SHA-256</div>
        <div class="stat-value">-{len(data["removed_dups"])} mẫu</div>
        <div class="stat-sub">Loại bỏ 6 mẫu trùng cú pháp/ngữ nghĩa</div>
      </div>
      <div class="stat-card">
        <div class="stat-label">Tập Dữ Liệu Chuẩn Hóa</div>
        <div class="stat-value">{data["clean_count"]}</div>
        <div class="stat-sub">18 Train (30%) + 42 Test (70%)</div>
      </div>
      <div class="stat-card">
        <div class="stat-label">Cấu Hình Dẫn Đầu (F1)</div>
        <div class="stat-value" style="color: #34d399;">{best_m["short_name"]}</div>
        <div class="stat-sub">Chặn {best_m["blocked_rate"]}%, Lỗi UI {best_m["breakage_rate"]}%, F1 = {best_m["f1_score"]}%</div>
      </div>
    </div>

    <div class="charts-grid">
      <!-- Biểu đồ 1: Phân phối tập dữ liệu (Mô hình 1) -->
      <div class="chart-box">
        <h2>Hình 1: Phân Phối Tập Dữ Liệu Kiểm Thử </h2>
        <div class="desc">Phân bố 60 mẫu chuẩn giữa 2 tập Train (18) và Test (42) trên 6 nhóm</div>
        <div class="canvas-holder">
          <canvas id="chart1Dataset"></canvas>
        </div>
      </div>

      <!-- Biểu đồ 2: So sánh hiệu năng phòng thủ (Mô hình 2) -->
      <div class="chart-box">
        <h2>Hình 2: So Sánh Hiệu Năng Phòng Thủ & Điểm F1 </h2>
        <div class="desc">Chặn payload (%), Lỗi giao diện (%) và Điểm F1 của {len(metrics)} cấu hình D0–D6</div>
        <div class="canvas-holder">
          <canvas id="chart2Efficacy"></canvas>
        </div>
      </div>

      <!-- Biểu đồ 3: Độ trễ và Độ phức tạp chính sách -->
      <div class="chart-box">
        <h2>Hình 3: Đánh Đổi Bảo Mật vs Khả Dụng (Pareto Frontier)</h2>
        <div class="desc">Trục X: Lỗi UI (%) → Càng thấp càng tốt | Trục Y: Chặn (%) → Càng cao càng tốt</div>
        <div class="canvas-holder">
          <canvas id="chart3Pareto"></canvas>
        </div>
      </div>

      <!-- Biểu đồ 4: Chi phí thực thi & Độ phức tạp chính sách -->
      <div class="chart-box">
        <h2>Hình 4: Chi Phí Thực Thi & Độ Phức Tạp Chính Sách</h2>
        <div class="desc">Thời gian phản hồi trình duyệt (Latency ms) và số lượng chỉ thị CSP (Complexity)</div>
        <div class="canvas-holder">
          <canvas id="chart4Complexity"></canvas>
        </div>
      </div>
    </div>

    <!-- Bảng số liệu chi tiết Mô hình 3 -->
    <div class="table-box">
      <h2 style="font-size: 17px; margin-bottom: 12px; color: #fff;">Bảng Chi Tiết: Ma Trận Tỷ Lệ Chặn 5 Nhóm Lỗ Hổng XSS (Mô hình 3)</h2>
      <table>
        <thead>
          <tr>
            <th>Cấu Hình Phòng Thủ</th>
            <th>Reflected (9)</th>
            <th>Stored (7)</th>
            <th>DOM HTML (11)</th>
            <th>DOM JS (8)</th>
            <th>Gadget (5)</th>
            <th>Tổng Chặn (40)</th>
            <th>Lỗi UI (20)</th>
            <th>Điểm F1</th>
          </tr>
        </thead>
        <tbody>"""

    for r in data["matrix_rows"]:
        f1_val = next(m["f1_score"] for m in metrics if m["def_key"] == r["def_key"])
        html += f"""
          <tr>
            <td><strong>{r["full_name"]}</strong></td>
            <td>{r["categories"]["Reflected_XSS"]["cell_text"]}</td>
            <td>{r["categories"]["Stored_XSS"]["cell_text"]}</td>
            <td>{r["categories"]["DOM_HTML_Sink"]["cell_text"]}</td>
            <td>{r["categories"]["DOM_JS_Sink"]["cell_text"]}</td>
            <td>{r["categories"]["CSP_Gadget_Bypass"]["cell_text"]}</td>
            <td><span class="badge badge-green">{r["total_blocked_str"]}</span></td>
            <td><span class="badge badge-red">{r["total_breakage_str"]}</span></td>
            <td><span class="badge badge-blue">{f1_val}%</span></td>
          </tr>"""

    html += f"""
        </tbody>
      </table>
    </div>
  </div>

  <script>
    // 1. Chart 1: Phân phối tập dữ liệu
    new Chart(document.getElementById('chart1Dataset'), {{
      type: 'bar',
      data: {{
        labels: {json.dumps(cats)},
        datasets: [
          {{
            label: 'Train Split (30% - 18 mẫu)',
            data: {json.dumps(train_vals)},
            backgroundColor: '#3b82f6',
            borderRadius: 4
          }},
          {{
            label: 'Test Split (70% - 42 mẫu)',
            data: {json.dumps(test_vals)},
            backgroundColor: '#f97316',
            borderRadius: 4
          }}
        ]
      }},
      options: {{
        responsive: true,
        maintainAspectRatio: false,
        plugins: {{ legend: {{ labels: {{ color: '#94a3b8' }} }} }},
        scales: {{
          x: {{ ticks: {{ color: '#cbd5e1' }}, grid: {{ color: '#334155' }} }},
          y: {{ ticks: {{ color: '#cbd5e1' }}, grid: {{ color: '#334155' }}, beginAtZero: true, max: 16 }}
        }}
      }}
    }});

    // 2. Chart 2: Hiệu năng phòng thủ D0-D6
    new Chart(document.getElementById('chart2Efficacy'), {{
      type: 'bar',
      data: {{
        labels: {json.dumps(def_names)},
        datasets: [
          {{
            label: 'Tỷ lệ chặn tấn công (%)',
            data: {json.dumps(blk_vals)},
            backgroundColor: '#10b981',
            borderRadius: 4
          }},
          {{
            label: 'Tỷ lệ lỗi giao diện (%)',
            data: {json.dumps(brk_vals)},
            backgroundColor: '#ef4444',
            borderRadius: 4
          }},
          {{
            label: 'Điểm cân bằng F1 (%)',
            data: {json.dumps(f1_vals)},
            backgroundColor: '#6366f1',
            borderRadius: 4
          }}
        ]
      }},
      options: {{
        responsive: true,
        maintainAspectRatio: false,
        plugins: {{ legend: {{ labels: {{ color: '#94a3b8' }} }} }},
        scales: {{
          x: {{ ticks: {{ color: '#cbd5e1' }}, grid: {{ color: '#334155' }} }},
          y: {{ ticks: {{ color: '#cbd5e1' }}, grid: {{ color: '#334155' }}, beginAtZero: true, max: 100 }}
        }}
      }}
    }});

    // 3. Chart 3: Pareto Scatter
    new Chart(document.getElementById('chart3Pareto'), {{
      type: 'scatter',
      data: {{
        datasets: ["""

    colors_list = ["#94a3b8", "#f59e0b", "#3b82f6", "#10b981", "#8b5cf6", "#ef4444", "#e11d48", "#06b6d4"]
    for idx, m in enumerate(metrics):
        col = colors_list[idx % len(colors_list)]
        html += f"""
          {{
            label: '{m["short_name"]} (F1: {m["f1_score"]}%)',
            data: [{{ x: {m["breakage_rate"]}, y: {m["blocked_rate"]} }}],
            backgroundColor: '{col}',
            pointRadius: 9,
            pointHoverRadius: 12
          }},"""

    html += f"""
        ]
      }},
      options: {{
        responsive: true,
        maintainAspectRatio: false,
        plugins: {{ legend: {{ labels: {{ color: '#94a3b8' }} }} }},
        scales: {{
          x: {{
            title: {{ display: true, text: 'Tỷ lệ Lỗi Giao diện / Breakage Rate (%)', color: '#94a3b8' }},
            ticks: {{ color: '#cbd5e1' }},
            grid: {{ color: '#334155' }},
            min: -5,
            max: 100
          }},
          y: {{
            title: {{ display: true, text: 'Tỷ lệ Chặn Payload (%)', color: '#94a3b8' }},
            ticks: {{ color: '#cbd5e1' }},
            grid: {{ color: '#334155' }},
            min: -5,
            max: 105
          }}
        }}
      }}
    }});

    // 4. Chart 4: Latency & Complexity
    new Chart(document.getElementById('chart4Complexity'), {{
      type: 'line',
      data: {{
        labels: {json.dumps(def_names)},
        datasets: [
          {{
            label: 'Độ trễ trung bình (ms)',
            data: {json.dumps(lat_vals)},
            borderColor: '#38bdf8',
            backgroundColor: 'rgba(56, 189, 248, 0.2)',
            yAxisID: 'yLatency',
            tension: 0.2,
            fill: true
          }},
          {{
            label: 'Độ phức tạp Policy',
            data: {json.dumps(comp_vals)},
            borderColor: '#fbbf24',
            backgroundColor: '#fbbf24',
            yAxisID: 'yComplexity',
            type: 'bar',
            borderRadius: 4
          }}
        ]
      }},
      options: {{
        responsive: true,
        maintainAspectRatio: false,
        plugins: {{ legend: {{ labels: {{ color: '#94a3b8' }} }} }},
        scales: {{
          x: {{ ticks: {{ color: '#cbd5e1' }}, grid: {{ color: '#334155' }} }},
          yLatency: {{
            type: 'linear',
            position: 'left',
            ticks: {{ color: '#38bdf8' }},
            grid: {{ color: '#334155' }},
            title: {{ display: true, text: 'Latency (ms)', color: '#38bdf8' }}
          }},
          yComplexity: {{
            type: 'linear',
            position: 'right',
            ticks: {{ color: '#fbbf24' }},
            grid: {{ drawOnChartArea: false }},
            title: {{ display: true, text: 'Complexity Score', color: '#fbbf24' }}
          }}
        }}
      }}
    }});
  </script>
</body>
</html>
"""
    with open(out_path, "w", encoding="utf-8") as f:
        f.write(html)


# ==============================================================================
# 4. TỰ ĐỘNG CHUYỂN ĐỔI SVG THÀNH ẢNH PNG BẰNG HEADLESS CHROMIUM
# ==============================================================================
def generate_matplotlib_chart1(data: Dict[str, Any], out_png: str) -> None:
    """Tạo biểu đồ cột nhóm Mô hình 1 bằng Matplotlib (Chuẩn Slide báo cáo)."""
    import numpy as np
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    categories = ['Reflected', 'Stored', 'DOM HTML', 'DOM JS', 'Gadget', 'Regression UI']
    train_vals = [data['train_dist'][c] for c in categories]
    test_vals = [data['test_dist'][c] for c in categories]

    plt.figure(figsize=(10, 6))
    x = np.arange(len(categories))
    width = 0.35

    r1 = plt.bar(x - width/2, train_vals, width, label='Tập huấn luyện (30% - 18 mẫu)', color='#3b82f6', edgecolor='#1d4ed8')
    r2 = plt.bar(x + width/2, test_vals, width, label='Tập kiểm thử (70% - 42 mẫu)', color='#10b981', edgecolor='#047857')

    for bar in r1:
        h = bar.get_height()
        if h > 0:
            plt.text(bar.get_x() + bar.get_width()/2., h + 0.2, f'{h}', ha='center', va='bottom', fontweight='bold')
    for bar in r2:
        h = bar.get_height()
        if h > 0:
            plt.text(bar.get_x() + bar.get_width()/2., h + 0.2, f'{h}', ha='center', va='bottom', fontweight='bold')

    plt.title('MÔ HÌNH 1: PHÂN PHỐI TẬP DỮ LIỆU HUẤN LUYỆN & KIỂM THỬ\n(Phân tích mẫu tấn công XSS và kiểm thử hồi quy trên OWASP Juice Shop)', fontsize=12, fontweight='bold', pad=15)
    plt.xlabel('Danh mục lỗ hổng XSS & Kiểm thử hồi quy', fontsize=11, labelpad=10)
    plt.ylabel('Số lượng mẫu', fontsize=11)
    plt.xticks(x, categories, fontsize=10, fontweight='bold')
    plt.ylim(0, max(test_vals) + 3)
    plt.legend(loc='upper right', fontsize=10)
    plt.grid(axis='y', linestyle='--', alpha=0.5)
    plt.tight_layout()
    plt.savefig(out_png, dpi=200)
    plt.close()


def generate_matplotlib_chart2(data: Dict[str, Any], out_png: str) -> None:
    """Tạo biểu đồ so sánh hiệu năng Mô hình 2 bằng Matplotlib (Chuẩn Slide báo cáo)."""
    import numpy as np
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    labels = []
    blocked_rates = []
    breakage_rates = []
    f1_scores = []

    for m in data['efficacy_metrics']:
        labels.append(m['short_name'])
        blocked_rates.append(m['blocked_rate'])
        breakage_rates.append(m['breakage_rate'])
        f1_scores.append(m['f1_score'])

    plt.figure(figsize=(12.2, 6.2))
    x = np.arange(len(labels))
    width = 0.26

    b1 = plt.bar(x - width, blocked_rates, width, label='Tỷ lệ chặn tấn công (%)', color='#0ea5e9', edgecolor='#0284c7')
    b2 = plt.bar(x, breakage_rates, width, label='Tỷ lệ lỗi giao diện (%)', color='#f43f5e', edgecolor='#e11d48')
    b3 = plt.bar(x + width, f1_scores, width, label='Điểm cân bằng F1 (%)', color='#8b5cf6', edgecolor='#6d28d9')

    for bar in b1:
        h = bar.get_height()
        if h > 0:
            plt.text(bar.get_x() + bar.get_width()/2., h + 1.2, f'{h:.1f}%', ha='center', va='bottom', fontsize=7.8, fontweight='bold')
    for bar in b2:
        h = bar.get_height()
        if h > 0:
            plt.text(bar.get_x() + bar.get_width()/2., h + 1.2, f'{h:.1f}%', ha='center', va='bottom', fontsize=7.8, fontweight='bold')
    for bar in b3:
        h = bar.get_height()
        if h > 0:
            plt.text(bar.get_x() + bar.get_width()/2., h + 1.2, f'{h:.1f}%', ha='center', va='bottom', fontsize=7.8, fontweight='bold')

    num_configs = len(data['efficacy_metrics'])
    total_per_cfg = int(data.get('clean_count', 60)) * 3
    total_runs_str = f"{num_configs * total_per_cfg:,}".replace(",", ".")
    plt.title(f'MÔ HÌNH 2: SO SÁNH HIỆU NĂNG PHÒNG THỦ & ĐỘ TƯƠNG THÍCH D0-D6\n(Đo kiểm trên {num_configs} cấu hình qua {total_runs_str} lượt kiểm thử Chrome)', fontsize=12, fontweight='bold', pad=15)
    plt.xlabel('Cấu hình phòng thủ (D0 - D6)', fontsize=11, labelpad=10)
    plt.ylabel('Tỷ lệ phần trăm (%)', fontsize=11)
    plt.xticks(x, labels, fontsize=9.2, fontweight='bold')
    plt.ylim(0, 118)
    plt.legend(loc='upper left', fontsize=10)
    plt.grid(axis='y', linestyle='--', alpha=0.5)
    plt.tight_layout()
    plt.savefig(out_png, dpi=200)
    plt.close()


def generate_matplotlib_chart3(data: Dict[str, Any], out_png: str) -> None:
    """Tạo biểu đồ ma trận nhiệt Mô hình 3 bằng Matplotlib (Chuẩn Slide báo cáo)."""
    import numpy as np
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    defenses = data['defenses']
    threat_cats = data['threat_cats']

    row_labels = [lbl for _, lbl, _ in defenses]
    col_labels = [lbl for _, lbl, _ in threat_cats]

    matrix_data = []
    for row in data['matrix_rows']:
        row_vals = []
        for cat_key, _, total in threat_cats:
            info = row['categories'].get(cat_key, {})
            pct = info.get('percentage', 0.0)
            row_vals.append(pct)
        matrix_data.append(row_vals)

    matrix_np = np.array(matrix_data)

    plt.figure(figsize=(10, 6.5))
    im = plt.imshow(matrix_np, cmap='YlGnBu', aspect='auto', vmin=0, vmax=100)
    cbar = plt.colorbar(im)
    cbar.set_label('Tỷ lệ chặn thành công (%)', fontsize=10)

    plt.xticks(np.arange(len(col_labels)), col_labels, fontsize=10, fontweight='bold')
    plt.yticks(np.arange(len(row_labels)), row_labels, fontsize=10, fontweight='bold')

    for i in range(len(row_labels)):
        for j in range(len(col_labels)):
            val = matrix_np[i, j]
            txt_color = 'white' if val > 60 else 'black'
            total = threat_cats[j][2]
            blocked_num = int(round(val * total / 100.0))
            plt.text(j, i, f'{val:.1f}%\n({blocked_num}/{total})',
                     ha='center', va='center', color=txt_color, fontsize=9, fontweight='bold')

    num_configs = len(defenses)
    plt.title(f'MÔ HÌNH 3: MA TRẬN NHIỆT HIỆU NĂNG PHÒNG THỦ TRÊN 5 NHÓM LỖ HỔNG XSS\n(Tỷ lệ chặn chi tiết theo từng danh mục tấn công qua {num_configs} cấu hình D0-D6)', fontsize=11.5, fontweight='bold', pad=15)
    plt.xlabel('Nhóm lỗ hổng tấn công XSS & Số lượng mẫu', fontsize=11, labelpad=10)
    plt.ylabel('Cấu hình phòng thủ (D0-D6)', fontsize=11, labelpad=10)
    plt.tight_layout()
    plt.savefig(out_png, dpi=200)
    plt.close()


def generate_matplotlib_chart4_pareto(data: Dict[str, Any], out_png: str) -> None:
    """Tạo biểu đồ Không gian Tối ưu Pareto (Mô hình 4) sạch, không chồng chữ từ dữ liệu D0-D6 mới nhất."""
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    import matplotlib.patches as patches

    metrics = data["efficacy_metrics"]
    colors_map = {
        "D0_Baseline": "#64748b",
        "D1_CSP_L1_Allowlist": "#ea580c",
        "D2_CSP_L2_Nonce": "#2563eb",
        "D3_CSP_L3_StrictDynamic": "#059669",
        "D4_Output_Encoding": "#7c3aed",
        "D5_Trusted_Types_Strict": "#dc2626",
        "D6_Compat": "#0284c7",
        "D6_Strict": "#1e3a8a",
        "D6_SOTA": "#0f766e",
        "D6": "#0f766e",
    }
    offsets = {
        "D0_Baseline": (-55, 8),
        "D1_CSP_L1_Allowlist": (10, 6),
        "D2_CSP_L2_Nonce": (10, -14),
        "D3_CSP_L3_StrictDynamic": (10, -14),
        "D4_Output_Encoding": (12, -16),
        "D5_Trusted_Types_Strict": (-95, 12),
        "D6_Compat": (-34, 12),
        "D6_Strict": (12, -16),
        "D6_SOTA": (6, 12),
        "D6": (10, 8),
    }

    fig, ax = plt.subplots(figsize=(10.5, 6.2))
    ax.set_facecolor("#f8fafc")
    ax.grid(True, linestyle="--", alpha=0.45, color="#cbd5e1", zorder=0)

    # Optimal zone shading
    rect = patches.Rectangle((-2.5, 81), 20.5, 25.0, linewidth=1.2, edgecolor="#10b981", facecolor="#dcfce7", alpha=0.6, zorder=1)
    ax.add_patch(rect)
    ax.text(7.8, 83.2, "VÙNG TỐI ƯU CÂN BẰNG\n(Chặn >=95%, Vỡ <=15%)", fontsize=8.5, fontweight="bold", color="#065f46", ha="center", zorder=2)

    # Compute Pareto-efficient points (no other point has <=brk and >=blk with strictness)
    pareto_pts = []
    for m in metrics:
        dominated = any(
            (o["breakage_rate"] <= m["breakage_rate"] and o["blocked_rate"] >= m["blocked_rate"])
            and (o["breakage_rate"] < m["breakage_rate"] or o["blocked_rate"] > m["blocked_rate"])
            for o in metrics
        )
        if not dominated:
            pareto_pts.append((m["breakage_rate"], m["blocked_rate"]))
    pareto_pts.sort(key=lambda pt: pt[0])
    if len(pareto_pts) >= 2:
        px, py = zip(*pareto_pts)
        ax.plot(px, py, linestyle="--", linewidth=1.8, color="#dc2626", alpha=0.80, label="Đường biên Pareto", zorder=2)

    for m in metrics:
        k = m["def_key"]
        x = m["breakage_rate"]
        y = m["blocked_rate"]
        c = colors_map.get(k, "#0ea5e9")
        is_d6 = k in ("D6", "D6_Compat", "D6_Strict", "D6_SOTA")
        marker = "*" if is_d6 else "o"
        msize = 280 if is_d6 else 110
        ax.scatter([x], [y], s=msize, c=c, marker=marker, edgecolors="#0f172a" if is_d6 else "white", linewidths=1.2, zorder=4)
        dx, dy = offsets.get(k, (8, 6))
        lbl = f"{m['short_name']}\n(F1={m['f1_score']}%)"
        ax.annotate(lbl, (x, y), xytext=(dx, dy), textcoords="offset points",
                    fontsize=9.0 if is_d6 else 8.5, fontweight="bold" if is_d6 else "normal",
                    color=c, zorder=5)

    ax.set_xlim(-6, 95)
    ax.set_ylim(-6, 118)
    ax.set_title("MÔ HÌNH 4: KHÔNG GIAN TỐI ƯU PARETO (BẢO MẬT vs. TÍNH KHẢ DỤNG)", fontsize=12.5, fontweight="bold", color="#1e3a8a", pad=12)
    ax.set_xlabel("Tỷ Lệ Vỡ Giao Diện / Breakage Rate (%)  ←  Càng thấp càng tốt", fontsize=10.5, fontweight="bold")
    ax.set_ylabel("Tỷ Lệ Chặn Mã Độc / Blocked Rate (%)  →  Càng cao càng tốt", fontsize=10.5, fontweight="bold")
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    plt.tight_layout()
    plt.savefig(out_png, dpi=200)
    plt.close()


def convert_svgs_to_png(charts_dir: str = CHARTS_DIR, target_svgs = None) -> None:
    """Sử dụng Selenium WebDriver + Headless Chrome để render các file SVG thành file ảnh PNG độ nét cao."""
    try:
        from selenium import webdriver
        from selenium.webdriver.chrome.options import Options

        opts = Options()
        opts.add_argument("--headless=new")
        opts.add_argument("--no-sandbox")
        opts.add_argument("--disable-dev-shm-usage")
        opts.add_argument("--disable-gpu")
        opts.add_argument("--hide-scrollbars")
        opts.add_argument("--window-size=1280,1000")
        driver = webdriver.Chrome(options=opts)

        if target_svgs is None:
            svg_files = [f for f in os.listdir(charts_dir) if f.endswith(".svg")]
        else:
            svg_files = [f for f in target_svgs if os.path.exists(os.path.join(charts_dir, f))]

        for s in svg_files:
            svg_path = os.path.join(charts_dir, s)
            png_name = s.replace(".svg", ".png")
            png_path = os.path.join(charts_dir, png_name)

            file_url = "file:///" + os.path.abspath(svg_path).replace("\\", "/")
            driver.get(file_url)

            width = driver.execute_script("return document.querySelector('svg')?.getAttribute('width') || 1000;")
            height = driver.execute_script("return document.querySelector('svg')?.getAttribute('height') || 600;")
            driver.set_window_size(int(width) + 20, int(height) + 40)

            driver.save_screenshot(png_path)

        if target_svgs is None or any("fig2" in s or "fig3" in s for s in svg_files):
            dash_path = os.path.join(charts_dir, "data_visualization_dashboard.html")
            if os.path.exists(dash_path):
                driver.set_window_size(1280, 1800)
                driver.get("file:///" + os.path.abspath(dash_path).replace("\\", "/"))
                import time
                time.sleep(1.2)
                full_h = int(driver.execute_script("return Math.max(document.documentElement.scrollHeight, document.body.scrollHeight, 1800);"))
                driver.set_window_size(1280, full_h + 140)
                time.sleep(0.4)
                dash_png = os.path.join(charts_dir, "dashboard_overview.png")
                driver.save_screenshot(dash_png)

        driver.quit()
    except Exception as e:
        pass


# ==============================================================================
# HÀM CHÍNH THỰC THI TOÀN BỘ QUY TRÌNH
# ==============================================================================
def main():
    import shutil
    args = sys.argv[1:]
    run_m1 = False
    run_m2 = False
    run_m3 = False

    if not args or "all" in args or "--all" in args:
        run_m1 = run_m2 = run_m3 = True
    else:
        for a in args:
            if "1" in a or "dataset" in a:
                run_m1 = True
            if "2" in a or "results" in a or "benchmark" in a:
                run_m2 = True
            if "3" in a or "results" in a or "benchmark" in a:
                run_m3 = True

    model_names = []
    if run_m1: model_names.append("Mô hình 1 (Phân phối dữ liệu)")
    if run_m2: model_names.append("Mô hình 2 (Hiệu năng D0-D6)")
    if run_m3: model_names.append("Mô hình 3 (Ma trận nhiệt XSS)")

    print("============================================================================")
    print("  BẮT ĐẦU MÔ HÌNH HÓA DỮ LIỆU & XUẤT BIỂU ĐỒ BẰNG PYTHON")
    print(f"  Phạm vi thực hiện: {', '.join(model_names)}")
    print(f"  Thư mục xuất biểu đồ: {CHARTS_DIR}")
    print("============================================================================")

    data = load_and_model_all_data(BASE_DIR)
    target_svgs = []

    if run_m1:
        # 1. Xuất file ảnh Matplotlib chuẩn Slide
        p1_mat = os.path.join(CHARTS_DIR, "mo_hinh_1_phan_phoi_dataset.png")
        generate_matplotlib_chart1(data, p1_mat)
        print(f"[+] Đã tạo Biểu đồ Mô hình 1: mo_hinh_1_phan_phoi_dataset.png ({os.path.getsize(p1_mat):,} bytes)")

        # 2. Xuất file vector SVG
        p1_svg = os.path.join(CHARTS_DIR, "fig1_dataset_distribution.svg")
        generate_svg_chart1_dataset(data, p1_svg)
        target_svgs.append("fig1_dataset_distribution.svg")
        p1_fig_png = os.path.join(CHARTS_DIR, "fig1_dataset_distribution.png")
        shutil.copyfile(p1_mat, p1_fig_png)

    if run_m2:
        # 1. Xuất file ảnh Matplotlib chuẩn Slide (Mô hình 2)
        p2_mat = os.path.join(CHARTS_DIR, "mo_hinh_2_hieu_nang_d0_d5.png")
        generate_matplotlib_chart2(data, p2_mat)
        print(f"[+] Đã tạo Biểu đồ Mô hình 2: mo_hinh_2_hieu_nang_d0_d5.png ({os.path.getsize(p2_mat):,} bytes)")

        # 2. Xuất file vector SVG
        p2_svg = os.path.join(CHARTS_DIR, "fig2_defense_efficacy.svg")
        generate_svg_chart2_efficacy(data, p2_svg)
        target_svgs.append("fig2_defense_efficacy.svg")
        p2_fig_png = os.path.join(CHARTS_DIR, "fig2_defense_efficacy.png")
        shutil.copyfile(p2_mat, p2_fig_png)

        # Xuất biểu đồ Pareto (Hình 4 SVG + PNG Matplotlib sạch)
        p4_svg = os.path.join(CHARTS_DIR, "fig4_security_utility_pareto.svg")
        generate_svg_chart4_pareto(data, p4_svg)
        target_svgs.append("fig4_security_utility_pareto.svg")
        p4_clean = os.path.join(CHARTS_DIR, "fig4_pareto_clean.png")
        generate_matplotlib_chart4_pareto(data, p4_clean)
        print(f"[+] Đã tạo Biểu đồ Mô hình 4 (Pareto): fig4_pareto_clean.png ({os.path.getsize(p4_clean):,} bytes)")

    if run_m3:
        # 1. Xuất file ảnh Matplotlib chuẩn Slide (Mô hình 3)
        p3_mat = os.path.join(CHARTS_DIR, "mo_hinh_3_ma_tran_xss_heatmap.png")
        generate_matplotlib_chart3(data, p3_mat)
        print(f"[+] Đã tạo Biểu đồ Mô hình 3: mo_hinh_3_ma_tran_xss_heatmap.png ({os.path.getsize(p3_mat):,} bytes)")

        # 2. Xuất file vector SVG
        p3_svg = os.path.join(CHARTS_DIR, "fig3_xss_matrix_heatmap.svg")
        generate_svg_chart3_heatmap(data, p3_svg)
        target_svgs.append("fig3_xss_matrix_heatmap.svg")
        p3_fig_png = os.path.join(CHARTS_DIR, "fig3_xss_matrix_heatmap.png")
        shutil.copyfile(p3_mat, p3_fig_png)

    if run_m2 or run_m3:
        p_dash = os.path.join(CHARTS_DIR, "data_visualization_dashboard.html")
        generate_interactive_html_dashboard(data, p_dash)
        print(f"[+] Đã tạo Trang Bảng điều khiển tương tác: data_visualization_dashboard.html")

    # Render Chrome nếu có thẻ SVG
    convert_svgs_to_png(CHARTS_DIR, target_svgs=target_svgs)

    print("\n============================================================================")
    print(f"  HOÀN TẤT MÔ HÌNH HÓA VÀ XUẤT BIỂU ĐỒ: {', '.join(model_names)}!")
    print(f"  Tất cả biểu đồ đã được lưu trong: {CHARTS_DIR}")
    if run_m1:
        print("  - mo_hinh_1_phan_phoi_dataset.png (Phân phối tập dữ liệu)")
    if run_m2:
        print("  - mo_hinh_2_hieu_nang_d0_d5.png (Hiệu năng phòng thủ D0-D6 & Điểm F1)")
    if run_m3:
        print("  - mo_hinh_3_ma_tran_xss_heatmap.png (Ma trận nhiệt 5 nhóm XSS)")
    if run_m2 or run_m3:
        print("  - data_visualization_dashboard.html & dashboard_overview.png")
    print("============================================================================\n")


if __name__ == "__main__":
    main()
