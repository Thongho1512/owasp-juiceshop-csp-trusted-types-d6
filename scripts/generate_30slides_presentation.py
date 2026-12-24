#!/usr/bin/env python3
"""Sinh bộ slide báo cáo đồ án cuối kỳ đúng 30 trang theo chuẩn cấu trúc mẫu.
Giữ nguyên pipeline cũ; nhúng 15 biểu đồ Python từ dữ liệu thực nghiệm thật.
"""

from __future__ import annotations

import csv
import json
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, Iterable, List, Sequence, Tuple

from PIL import Image
import pptx
from pptx.dml.color import RGBColor
from pptx.enum.text import MSO_ANCHOR, PP_ALIGN
from pptx.oxml import parse_xml
from pptx.oxml.ns import nsdecls
from pptx.util import Inches, Pt

ROOT_DIR = Path(__file__).resolve().parents[1]
LAB_DIR = ROOT_DIR / "owasp_juiceshop_csp_lab"
CHARTS_ROOT = LAB_DIR / "charts"
CHARTS_S30 = CHARTS_ROOT / "slides30"
OUT_PPTX_30 = ROOT_DIR / "report" / "1150080077_HoNgocThaiThong.pptx"

C_WHITE = RGBColor(255, 255, 255)
C_RED = RGBColor(192, 0, 0)         # #C00000 tiêu đề mục giống mẫu
C_NAVY = RGBColor(11, 45, 107)      # #0B2D6B nhấn xanh đậm giống mẫu
C_BLUE = RGBColor(29, 78, 216)      # #1D4ED8 nhấn phụ
C_BODY = RGBColor(17, 24, 39)       # #111827 chữ nội dung chính
C_MUTED = RGBColor(100, 116, 139)   # #64748B số trang / phụ chú
C_ROW_ALT = RGBColor(248, 250, 252) # #F8FAFC
C_ROW_HI = RGBColor(239, 246, 255)  # #EFF6FF highlight D6

FONT_MAIN = "Arial"
FONT_CAPTION = "Times New Roman"
FONT_CODE = "Consolas"


def _read_json(path: Path) -> Dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def _read_csv(path: Path) -> List[Dict[str, str]]:
    with path.open("r", encoding="utf-8", newline="") as f:
        return list(csv.DictReader(f))


def load_metrics(lab_dir: str | Path = LAB_DIR) -> Dict[str, Any]:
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


def ensure_charts(lab_dir: str | Path = LAB_DIR) -> Dict[str, str]:
    lab_path = Path(lab_dir)
    reused_dir = lab_path / "charts"
    s30_dir = reused_dir / "slides30"
    expected = {
        "s02": s30_dir / "fig_s02_sota_trend.png",
        "s09": s30_dir / "fig_s09_datasets_abc_wilson.png",
        "s10": reused_dir / "mo_hinh_1_phan_phoi_dataset.png",
        "s11": s30_dir / "fig_s11_d6_architecture.png",
        "s12": s30_dir / "fig_s12_math_formulas.png",
        "s16": reused_dir / "mo_hinh_2_hieu_nang_d0_d5.png",
        "s17": s30_dir / "fig_s17_error_profile_matrix.png",
        "s18": s30_dir / "fig_s18_mcnemar_bootstrap_forest.png",
        "s19": reused_dir / "mo_hinh_6_da_tap_du_lieu.png",
        "s20": s30_dir / "fig_s20_pareto_decision.png",
        "s21": s30_dir / "fig_s21_seed_stability_latency.png",
        "s22": reused_dir / "mo_hinh_3_ma_tran_xss_heatmap.png",
        "s23": s30_dir / "fig_s23_ablation_steps.png",
        "s24": s30_dir / "fig_s24_lodo_candidates.png",
        "s25": s30_dir / "fig_s25_zero_leakage_audit.png",
    }
    if any(not p.exists() for p in expected.values()):
        venv_py = lab_path / ".venv" / "Scripts" / "python.exe"
        py_exec = str(venv_py) if venv_py.exists() else sys.executable
        subprocess.run([py_exec, str(lab_path / "python_charts_30slides.py")], check=True)
    return {k: str(v) for k, v in expected.items()}


def set_slide_white_bg(slide) -> None:
    fill = slide.background.fill
    fill.solid()
    fill.fore_color.rgb = C_WHITE


def add_page_number(slide, idx: int) -> None:
    tb = slide.shapes.add_textbox(Inches(12.05), Inches(7.02), Inches(0.85), Inches(0.32))
    tf = tb.text_frame
    tf.margin_left = tf.margin_right = tf.margin_top = tf.margin_bottom = 0
    p = tf.paragraphs[0]
    p.text = str(idx)
    p.alignment = PP_ALIGN.RIGHT
    p.font.name = FONT_MAIN
    p.font.size = Pt(11.0)
    p.font.color.rgb = C_MUTED


def add_center_red_header(slide, title_text: str, slide_num: int | None = None, font_sz: float = 24.5) -> None:
    tb = slide.shapes.add_textbox(Inches(0.55), Inches(0.24), Inches(12.23), Inches(0.56))
    tf = tb.text_frame
    tf.word_wrap = True
    tf.margin_left = tf.margin_right = tf.margin_top = tf.margin_bottom = 0
    p = tf.paragraphs[0]
    p.text = title_text
    p.alignment = PP_ALIGN.CENTER
    p.font.name = FONT_MAIN
    p.font.size = Pt(font_sz)
    p.font.bold = True
    p.font.color.rgb = C_RED
    if slide_num is not None:
        add_page_number(slide, slide_num)


def add_section_marker_header(
    slide,
    marker_text: str,
    sub_marker_text: str | None = None,
    slide_num: int | None = None,
    marker_color: RGBColor = C_NAVY,
) -> None:
    tb = slide.shapes.add_textbox(Inches(0.55), Inches(0.28), Inches(12.23), Inches(0.82 if sub_marker_text else 0.48))
    tf = tb.text_frame
    tf.word_wrap = True
    tf.margin_left = tf.margin_right = tf.margin_top = tf.margin_bottom = 0
    p0 = tf.paragraphs[0]
    p0.text = marker_text
    p0.font.name = FONT_MAIN
    p0.font.size = Pt(18.5)
    p0.font.bold = True
    p0.font.color.rgb = marker_color
    if sub_marker_text:
        p1 = tf.add_paragraph()
        p1.text = sub_marker_text
        p1.space_before = Pt(4)
        p1.font.name = FONT_MAIN
        p1.font.size = Pt(16.5)
        p1.font.bold = True
        p1.font.color.rgb = C_BODY
    if slide_num is not None:
        add_page_number(slide, slide_num)


def add_bullets_block(
    slide,
    left: float,
    top: float,
    width: float,
    height: float,
    items: Sequence[Dict[str, Any]],
    default_sz: float = 14.5,
    line_spacing: float = 1.18,
    space_after: float = 5.0,
) -> None:
    """Render structured bullet/paragraph lines.
    Item keys: prefix, lead, body, level (0|1|2), sz, color, bold_body, space_after.
    """
    tb = slide.shapes.add_textbox(Inches(left), Inches(top), Inches(width), Inches(height))
    tf = tb.text_frame
    tf.word_wrap = True
    tf.margin_left = tf.margin_right = tf.margin_top = tf.margin_bottom = 0

    for idx, item in enumerate(items):
        p = tf.paragraphs[0] if idx == 0 else tf.add_paragraph()
        lvl = int(item.get("level", 0))
        p.level = lvl
        p.line_spacing = float(item.get("line_spacing", line_spacing))
        p.space_after = Pt(float(item.get("space_after", space_after)))
        if lvl == 1:
            pPr = p._p.get_or_add_pPr()
            pPr.set("marL", str(int(Inches(0.32))))
            pPr.set("indent", str(int(Inches(-0.18))))

        sz = float(item.get("sz", default_sz))
        prefix = item.get("prefix", "")
        lead = item.get("lead", "")
        body = item.get("body", "")
        prefix_color = item.get("prefix_color", C_NAVY if lvl == 0 else C_BODY)
        body_color = item.get("color", C_BODY)

        if prefix:
            r_pre = p.add_run()
            r_pre.text = prefix
            r_pre.font.name = FONT_MAIN
            r_pre.font.size = Pt(sz)
            r_pre.font.bold = True
            r_pre.font.color.rgb = prefix_color

        if lead:
            r_lead = p.add_run()
            r_lead.text = lead
            r_lead.font.name = FONT_MAIN
            r_lead.font.size = Pt(sz)
            r_lead.font.bold = True
            r_lead.font.color.rgb = item.get("lead_color", body_color)

        if body:
            r_body = p.add_run()
            r_body.text = body
            r_body.font.name = FONT_MAIN
            r_body.font.size = Pt(sz)
            r_body.font.bold = bool(item.get("bold_body", False))
            r_body.font.italic = bool(item.get("italic", False))
            r_body.font.color.rgb = body_color


def _set_cell_3line_borders(cell, top_pt: float | None, bottom_pt: float | None, border_hex: str = "0F172A") -> None:
    tcPr = cell._tc.get_or_add_tcPr()
    for tag in ("lnL", "lnR", "lnT", "lnB"):
        for existing in list(tcPr.findall(f"{{http://schemas.openxmlformats.org/drawingml/2006/main}}{tag}")):
            tcPr.remove(existing)

    def _mk_ln(tag: str, pt_val: float | None, hex_col: str):
        if pt_val is None:
            return parse_xml(f'<a:{tag} {nsdecls("a")} w="0"><a:noFill/></a:{tag}>')
        emu = int(round(pt_val * 12700))
        return parse_xml(
            f'<a:{tag} {nsdecls("a")} w="{emu}" cap="flat" cmpd="sng" algn="ctr">'
            f'<a:solidFill><a:srgbClr val="{hex_col}"/></a:solidFill></a:{tag}>'
        )

    borders = [
        _mk_ln("lnL", None, border_hex),
        _mk_ln("lnR", None, border_hex),
        _mk_ln("lnT", top_pt, border_hex),
        _mk_ln("lnB", bottom_pt, border_hex),
    ]
    for idx, ln in enumerate(borders):
        tcPr.insert(idx, ln)


def add_academic_3line_table(
    slide,
    left: float,
    top: float,
    width: float,
    headers: Sequence[str],
    rows: Sequence[Sequence[str]],
    col_widths: Sequence[float],
    highlight_rows: Iterable[int] = (),
    font_sz: float = 10.8,
    row_height: float = 0.42,
    header_height: float = 0.46,
) -> None:
    n_rows = len(rows) + 1
    n_cols = len(headers)
    total_h = header_height + row_height * len(rows)
    table_shape = slide.shapes.add_table(n_rows, n_cols, Inches(left), Inches(top), Inches(width), Inches(total_h))
    table = table_shape.table
    for ci, cw in enumerate(col_widths):
        table.columns[ci].width = Inches(cw)

    hi_set = set(highlight_rows)
    for ci, h_txt in enumerate(headers):
        cell = table.cell(0, ci)
        table.rows[0].height = Inches(header_height)
        cell.fill.solid()
        cell.fill.fore_color.rgb = C_WHITE
        cell.vertical_anchor = MSO_ANCHOR.MIDDLE
        _set_cell_3line_borders(cell, top_pt=1.5, bottom_pt=0.8)
        p = cell.text_frame.paragraphs[0]
        p.text = h_txt
        p.alignment = PP_ALIGN.LEFT if ci == 0 else PP_ALIGN.CENTER
        p.font.name = FONT_CAPTION
        p.font.size = Pt(font_sz)
        p.font.bold = True
        p.font.italic = True
        p.font.color.rgb = C_BODY

    for ri, row_vals in enumerate(rows):
        table.rows[ri + 1].height = Inches(row_height)
        is_hi = ri in hi_set
        is_last = ri == len(rows) - 1
        bg = C_ROW_HI if is_hi else (C_ROW_ALT if ri % 2 == 1 else C_WHITE)
        for ci, val in enumerate(row_vals):
            cell = table.cell(ri + 1, ci)
            cell.fill.solid()
            cell.fill.fore_color.rgb = bg
            cell.vertical_anchor = MSO_ANCHOR.MIDDLE
            _set_cell_3line_borders(cell, top_pt=None, bottom_pt=1.5 if is_last else None)
            p = cell.text_frame.paragraphs[0]
            p.text = val
            p.alignment = PP_ALIGN.LEFT if ci == 0 else PP_ALIGN.CENTER
            p.font.name = FONT_CAPTION
            p.font.size = Pt(font_sz)
            p.font.bold = is_hi
            p.font.color.rgb = C_NAVY if is_hi else C_BODY


def add_picture_fit(
    slide,
    img_path: str | Path,
    left: float,
    top: float,
    max_w: float,
    max_h: float,
    caption_prefix: str | None = None,
    caption_text: str | None = None,
) -> None:
    cap_h = 0.30 if (caption_prefix or caption_text) else 0.0
    avail_h = max(0.4, max_h - cap_h)
    with Image.open(img_path) as im:
        iw, ih = im.size
    ratio = iw / max(1, ih)
    draw_w = max_w
    draw_h = draw_w / ratio
    if draw_h > avail_h:
        draw_h = avail_h
        draw_w = draw_h * ratio
    x = left + (max_w - draw_w) / 2.0
    y = top + (avail_h - draw_h) / 2.0
    slide.shapes.add_picture(str(img_path), Inches(x), Inches(y), width=Inches(draw_w), height=Inches(draw_h))

    if caption_prefix or caption_text:
        tb = slide.shapes.add_textbox(Inches(left), Inches(y + draw_h + 0.04), Inches(max_w), Inches(0.28))
        tf = tb.text_frame
        tf.word_wrap = True
        tf.margin_left = tf.margin_right = tf.margin_top = tf.margin_bottom = 0
        p = tf.paragraphs[0]
        p.alignment = PP_ALIGN.CENTER
        if caption_prefix:
            r0 = p.add_run()
            r0.text = caption_prefix
            r0.font.name = FONT_CAPTION
            r0.font.size = Pt(12.5)
            r0.font.bold = True
            r0.font.color.rgb = C_BODY
        if caption_text:
            r1 = p.add_run()
            r1.text = caption_text
            r1.font.name = FONT_CAPTION
            r1.font.size = Pt(12.5)
            r1.font.color.rgb = C_BODY


def build_slides_1_to_14(prs, blank_layout, metrics: Dict[str, Any], chart_paths: Dict[str, str]) -> None:
    # Slide 1: Cover (Centered dark navy title, clean white background, HCMUNRE info)
    s1 = prs.slides.add_slide(blank_layout)
    set_slide_white_bg(s1)
    add_bullets_block(s1, 0.55, 0.30, 8.5, 0.65, [
        {"lead": "TRƯỜNG ĐẠI HỌC TÀI NGUYÊN VÀ MÔI TRƯỜNG TP.HCM", "body": "\nKHOA CÔNG NGHỆ THÔNG TIN – BỘ MÔN AN TOÀN THÔNG TIN", "sz": 11.5, "lead_color": C_NAVY, "color": C_RED, "space_after": 0}
    ])
    tb_t = s1.shapes.add_textbox(Inches(1.1), Inches(2.05), Inches(11.13), Inches(2.5))
    tf_t = tb_t.text_frame
    tf_t.word_wrap = True
    p_t = tf_t.paragraphs[0]
    p_t.text = "Defense Pipeline D6: Đánh giá Khung Thực nghiệm\nCSP Variants, Output Encoding & W3C Trusted Types\ntrên OWASP Juice Shop với Chọn lọc Đa tập LODO"
    p_t.alignment = PP_ALIGN.CENTER
    p_t.line_spacing = 1.28
    p_t.font.name = FONT_MAIN
    p_t.font.size = Pt(28.0)
    p_t.font.bold = True
    p_t.font.color.rgb = C_NAVY

    tb_meta = s1.shapes.add_textbox(Inches(1.5), Inches(5.35), Inches(10.33), Inches(1.45))
    tf_m = tb_meta.text_frame
    tf_m.word_wrap = True
    for idx, line in enumerate([
        "Sinh viên thực hiện: Hồ Ngọc Thái Thông  |  MSSV: 1150080077  |  Lớp: 11CNPM1",
        "Giảng viên hướng dẫn: Th.S Phạm Trọng Huynh",
        "Học phần: An toàn và Hệ thống Thông tin  —  Học kỳ I, Năm học 2025–2026",
    ]):
        pm = tf_m.paragraphs[0] if idx == 0 else tf_m.add_paragraph()
        pm.text = line
        pm.alignment = PP_ALIGN.CENTER
        pm.space_after = Pt(4)
        pm.font.name = FONT_MAIN
        pm.font.size = Pt(13.5)
        pm.font.color.rgb = C_MUTED if idx == 2 else C_BODY

    # Slide 2: 1. Giới thiệu (Xu hướng hiệu năng)
    s2 = prs.slides.add_slide(blank_layout)
    set_slide_white_bg(s2)
    add_center_red_header(s2, "1. Giới thiệu", slide_num=2)
    add_picture_fit(
        s2, chart_paths["s02"], 1.15, 0.95, 11.03, 5.90,
        caption_prefix="Hình 1: ", caption_text="Hiệu suất chặn XSS của các cơ chế phòng thủ trên OWASP Juice Shop (Dataset A)",
    )

    # Slide 3: Giới thiệu (Bảng tổng hợp dữ liệu & công trình SOTA)
    s3 = prs.slides.add_slide(blank_layout)
    set_slide_white_bg(s3)
    add_center_red_header(s3, "Giới thiệu", slide_num=3)
    add_bullets_block(s3, 0.55, 1.00, 12.23, 0.40, [
        {"lead": "Bảng 1. ", "body": "Tổng hợp 3 bộ dữ liệu thực nghiệm độc lập (A, B, C) và cơ sở từ 5 công trình bình duyệt SOTA", "sz": 14.5, "lead_color": C_BODY}
    ])
    ds_tr = metrics["selection_trace"]["datasets"]
    add_academic_3line_table(
        s3, 0.55, 1.48, 12.23,
        headers=["Tập dữ liệu / Nguồn", "Năm / Chuẩn", "Nguồn dữ liệu & Cơ quan", "Attack / UI", "Nhóm vector trọng tâm", "Số lượt Chrome", "SHA-256"],
        rows=[
            ["Dataset A\n(Juice Shop Lab)", "2025–2026\nOWASP v20.2.0", "OWASP, PortSwigger, SecLists\n(66 mẫu thô → khử còn 60)", "40 / 20", "Reflected (9), Stored (7), DOM HTML (11), DOM JS (8), Gadget (5)", "1.260 chuẩn\n(360 ứng viên)", f"{ds_tr['dataset_a']['sha256'][:10]}..."],
            ["Dataset B\n(OWASP Evasion)", "2025–2026\nOOD Check", "OWASP Filter Evasion &\nPayloadsAllTheThings", "42 / 12", "Reflected (14), Stored (8), DOM HTML (10), DOM JS (8), Gadget (2)", "1.134 chuẩn\n(324 ứng viên)", f"{ds_tr['dataset_b']['sha256'][:10]}..."],
            ["Dataset C\n(PortSwigger)", "2025–2026\nOOD Check", "PortSwigger XSS Cheat Sheet\n& CSP Bypass Corpus", "42 / 12", "Reflected (11), Stored (6), DOM HTML (10), DOM JS (8), Gadget (7)", "1.134 chuẩn\n(324 ứng viên)", f"{ds_tr['dataset_c']['sha256'][:10]}..."],
            ["5 Bài báo SOTA\n(Cốt lõi)", "2016–2026\nQ1 / Top-tier", "Weichselbaum '16, Roth '24, Kaleli '24, Park '25, Sabino '26", "44.480 URL\n1,68M host", "Allowlist bypass, Trusted Types SUS, EasyCSPeasy, TrustyMon, SWIPE", "Đối chiếu &\ntái lập vào D6", "100% Full-text\nVerified"],
        ],
        col_widths=[1.75, 1.15, 2.55, 0.95, 2.95, 1.48, 1.40],
        highlight_rows=(), font_sz=10.5, row_height=0.92, header_height=0.52,
    )
    add_bullets_block(s3, 0.55, 6.25, 12.23, 0.65, [
        {"prefix": "➤  ", "prefix_color": C_RED, "body": "Tổng cộng 3.528 lượt chạy chuẩn (D0–D6) + 1.008 lượt đối chiếu ứng viên trên Headless Chrome 158 với 0 chồng lấn giữa A, B và C.", "sz": 15.5, "bold_body": True, "color": C_RED}
    ])

    # Slide 4: Khoảng trống — Phương pháp tiếp cận
    s4 = prs.slides.add_slide(blank_layout)
    set_slide_white_bg(s4)
    add_center_red_header(s4, "KHOẢNG TRỐNG TRONG NGHIÊN CỨU PHÒNG THỦ XSS", slide_num=4)
    add_bullets_block(s4, 0.65, 1.25, 12.0, 5.2, [
        {"prefix": "❏  ", "lead": "Phương pháp tiếp cận & kiểm định thực nghiệm", "sz": 18.0, "lead_color": C_BODY, "space_after": 14},
        {"prefix": "▪  ", "level": 1, "body": "Thiếu giao thức tuyển chọn đa tập không thiên vị: tối ưu cấu hình trên một tập dữ liệu duy nhất dễ làm rò rỉ mẫu test; thiếu kiểm chứng Leave-One-Dataset-Out (LODO).", "sz": 16.0, "space_after": 12},
        {"prefix": "▪  ", "level": 1, "body": "Thiếu khoảng tin cậy Wilson 95% CI, kiểm định ghép cặp McNemar và kiểm chứng trình duyệt thực (Sabino NDSS '26 chứng minh máy quét tĩnh OWASP ZAP chỉ bắt 1,03% DOM-XSS).", "sz": 16.0, "space_after": 16},
        {"prefix": "➤  ", "prefix_color": C_RED, "level": 1, "body": "“Đánh giá công bằng, không rò rỉ dữ liệu” là xương sống của nghiên cứu.", "sz": 17.0, "color": C_RED, "bold_body": True},
    ])

    # Slide 5: Khoảng trống — Kiến trúc mô hình
    s5 = prs.slides.add_slide(blank_layout)
    set_slide_white_bg(s5)
    add_center_red_header(s5, "KHOẢNG TRỐNG TRONG NGHIÊN CỨU PHÒNG THỦ XSS", slide_num=5)
    add_bullets_block(s5, 0.65, 1.25, 12.0, 5.4, [
        {"prefix": "❏  ", "lead": "Kiến trúc giải pháp phòng thủ", "sz": 18.0, "lead_color": C_BODY, "space_after": 14},
        {"prefix": "▪  ", "level": 1, "body": "Chưa phối hợp đa tầng cân bằng: 94,72% chính sách CSP allowlist bị qua mặt qua JSONP/gadget (Weichselbaum CCS '16); Output Encoding đơn lẻ bỏ lọt DOM XSS; Trusted Types thô làm vỡ 85% luồng UI.", "sz": 15.8, "space_after": 14},
        {"prefix": "▪  ", "level": 1, "body": "Thiếu thanh lọc chuẩn hóa & chống đệ quy: chỉ 7/13 lập trình viên cài đặt createHTML an toàn khi dùng DOMPurify (Roth USENIX '24); thiếu xử lý inline handler để bỏ 'unsafe-hashes' (EasyCSPeasy '24).", "sz": 15.8, "space_after": 14},
        {"prefix": "▪  ", "level": 1, "body": "Kiểm chứng ablation hạn chế: chưa đo lường đóng góp từng lớp từ Server tới DOM và thiếu cơ chế Extraction chỉ học trên tập train theo TrustyMon ('25).", "sz": 15.8},
    ])

    # Slide 6: Khoảng trống — Đánh giá & triển khai
    s6 = prs.slides.add_slide(blank_layout)
    set_slide_white_bg(s6)
    add_center_red_header(s6, "Khoảng trống – đánh giá & triển khai", slide_num=6)
    add_bullets_block(s6, 0.65, 1.15, 12.0, 5.6, [
        {"prefix": "❏  ", "body": "Các đánh giá trước đây thường chỉ dừng ở tỷ lệ chặn thô trên một ít payload mẫu, thiếu các phân tích sâu về độ tin cậy giao diện (utility) và tính ổn định (stability):", "sz": 16.0, "space_after": 14},
        {"prefix": "▪  ", "level": 1, "body": "Chưa áp dụng đồng thời Security Gate (100% chặn, không 'unsafe-eval'/'unsafe-hashes') và Pareto Frontier bảo mật – tiện ích khi chốt cấu hình triển khai.", "sz": 15.5, "space_after": 12},
        {"prefix": "▪  ", "level": 1, "body": "Thiếu kiểm chứng ổn định theo seed, theo từng nhóm vector tấn công (Reflected, Stored, DOM HTML/JS, Gadget) và kiểm tra rò rỉ đa tầng.", "sz": 15.5, "space_after": 12},
        {"prefix": "▪  ", "level": 1, "body": "Ít công bố manifest tái lập đầy đủ (SHA-256 dataset, phiên bản trình duyệt Chrome 158, DOMPurify 3.5.1 vá CVE-2025-15599).", "sz": 15.5, "space_after": 12},
        {"prefix": "▪  ", "level": 1, "body": "Thiếu đo chi phí độ trễ thực tế dưới ngưỡng Google RAIL (< 100 ms) và kiểm chứng ngoài phân phối (Dataset B, C).", "sz": 15.5},
    ])

    # Slide 7: 2. Mục tiêu nghiên cứu tổng quát
    s7 = prs.slides.add_slide(blank_layout)
    set_slide_white_bg(s7)
    add_center_red_header(s7, "2. Mục tiêu nghiên cứu tổng quát", slide_num=7)
    add_bullets_block(s7, 0.70, 1.35, 11.9, 5.1, [
        {"prefix": "✓  ", "prefix_color": C_NAVY, "body": "Đề xuất Defense Pipeline D6 (4 tầng): Server Output Encoding + EasyCSPeasy inline-rewriter & Dual Safe CSP (C1+C2) + TrustyMon train-only FNV-1a + Trusted Types (DOMPurify 3.5.1 & Chrome Sanitizer API).", "sz": 16.8, "space_after": 18},
        {"prefix": "✓  ", "prefix_color": C_NAVY, "body": "Xây dựng và chuẩn hóa 3 tập dữ liệu độc lập (Dataset A: 40/20, Dataset B: 42/12, Dataset C: 42/12) với 3.528 lượt chuẩn và 1.008 lượt đối chiếu ứng viên trên Chrome 158, 0 chồng lấn chéo.", "sz": 16.8, "space_after": 18},
        {"prefix": "✓  ", "prefix_color": C_NAVY, "body": "Đánh giá công bằng đa tập & 3-fold LODO, kiểm định Wilson 95% CI / McNemar, kiểm tra ngưỡng độ trễ Google RAIL (< 100 ms), nghiên cứu cắt lớp ablation & độ ổn định.", "sz": 16.8},
    ])

    # Slide 8: Kiến Trúc Mô Hình / Defense Pipeline D6
    s8 = prs.slides.add_slide(blank_layout)
    set_slide_white_bg(s8)
    add_section_marker_header(s8, "❏  Kiến Trúc Defense Pipeline D6 & Tiêu Chuẩn Đánh Giá", slide_num=8)
    add_bullets_block(s8, 0.65, 1.02, 12.0, 5.8, [
        {"prefix": "▪  ", "lead": "Tầng 1 – Output Encoding (Server): ", "body": "Mã hóa 6 ký tự HTML (&, <, >, \", ', /) và lọc scheme URL nguy hiểm (javascript:, data:) -> 0% vỡ UI đơn lẻ.", "sz": 14.8, "space_after": 10},
        {"prefix": "▪  ", "lead": "Tầng 2 – EasyCSPeasy & Dual Safe CSP: ", "body": "Chuyển đổi inline onclick sang addEventListener gắn nonce (cứu REG-015) và phát hành Dual CSP C1+C2 ('strict-dynamic'), loại bỏ 'unsafe-hashes'.", "sz": 14.8, "space_after": 10},
        {"prefix": "▪  ", "lead": "Tầng 3 – TrustyMon (2 pha): ", "body": "Pha Extraction chỉ học pathname từ tập train xuất _TT_WHITELISTS FNV-1a 64-bit; pha Enforcement khóa ScriptURL lạ và chặn eval/new Function.", "sz": 14.8, "space_after": 10},
        {"prefix": "▪  ", "lead": "Tầng 4 – Trusted Types & Sanitizer: ", "body": "Policy default tích hợp DOMPurify 3.5.1 (cờ inSanitizer chống đệ quy DOMParser) + Chrome HTML Sanitizer API (allowAttribute id/class).", "sz": 14.8, "space_after": 12},
        {"prefix": "▪  ", "lead": "Chuẩn tuyển chọn & đánh giá: ", "body": "Khóa cấu hình đồng thuận qua Security Gate + Pareto Gate + 3/3 fold LODO trên cả A, B, C; báo cáo R_block (95% CI), R_break, F1 và Latency (ms).", "sz": 14.8},
    ])

    # Slide 9: 3. Dữ liệu và Phương pháp (Mô tả & Phân bố 3 tập A, B, C)
    s9 = prs.slides.add_slide(blank_layout)
    set_slide_white_bg(s9)
    add_center_red_header(s9, "3. DỮ LIỆU VÀ PHƯƠNG PHÁP", slide_num=9)
    add_bullets_block(s9, 0.55, 0.95, 5.55, 5.95, [
        {"prefix": "❖  ", "prefix_color": C_RED, "lead": "DỮ LIỆU (3 TẬP ĐỘC LẬP)", "sz": 15.0, "lead_color": C_RED, "space_after": 6},
        {"prefix": "❏  ", "lead": "Mô tả 3 tập dữ liệu:", "sz": 14.0, "space_after": 4},
        {"prefix": "• ", "level": 1, "lead": "Dataset A (Juice Shop): ", "body": "40 Attack Payloads + 20 Functional UI Flows (train 18 / test 42), 1.260 lượt chạy Chrome.", "sz": 12.8, "space_after": 4},
        {"prefix": "• ", "level": 1, "lead": "Dataset B (OWASP Evasion): ", "body": "42 vector né bộ lọc nâng cao + 12 UI Flows (OOD), 1.134 lượt chạy Chrome.", "sz": 12.8, "space_after": 4},
        {"prefix": "• ", "level": 1, "lead": "Dataset C (PortSwigger): ", "body": "42 vector DOM sinks & CSP Bypass + 12 UI Flows (OOD), 1.134 lượt chạy Chrome.", "sz": 12.8, "space_after": 8},
        {"prefix": "❏  ", "lead": "Phân bố 5 nhóm vector (n=124):", "sz": 14.0, "space_after": 4},
        {"prefix": "• ", "level": 1, "body": "Reflected (34), Stored (21), DOM HTML (31), DOM JS (24), CSP Gadget (14) qua 3 seeds {42, 100, 2026}.", "sz": 12.8, "space_after": 8},
        {"prefix": "➤  ", "prefix_color": C_RED, "body": "Ba tập chuẩn hóa độc lập bảo đảm kiểm chứng cả trong miền lẫn ngoài phân phối.", "sz": 13.0, "bold_body": True, "color": C_NAVY},
    ])
    add_picture_fit(s9, chart_paths["s09"], 6.18, 0.88, 6.62, 6.02)

    # Slide 10: Xây Dựng Cơ Sở Dữ Liệu
    s10 = prs.slides.add_slide(blank_layout)
    set_slide_white_bg(s10)
    add_section_marker_header(s10, "❏  Xây Dựng Cơ Sở Dữ Liệu & Khử Trùng Lặp", slide_num=10)
    add_bullets_block(s10, 0.55, 0.96, 5.45, 5.95, [
        {"prefix": "▪  ", "lead": "Tiền xử lý và khử trùng lặp:", "sz": 14.5, "space_after": 5},
        {"prefix": "o ", "level": 1, "body": "Dataset A: 66 mẫu thô → chuẩn hóa cú pháp & băm SHA-256 → loại 6 biến thể trùng chữ hoa/khoảng trắng → 60 mẫu sạch (40 atk / 20 UI).", "sz": 13.0, "space_after": 5},
        {"prefix": "o ", "level": 1, "body": "Dataset B & C: external_dataset_adapter.py xác minh 0 trùng lặp nội bộ và 0 chồng lấn chéo với Dataset A.", "sz": 13.0, "space_after": 8},
        {"prefix": "▪  ", "lead": "Phân tầng & chống rò rỉ (Zero-Leakage):", "sz": 14.5, "space_after": 5},
        {"prefix": "o ", "level": 1, "body": "Phân chia cố định Dataset A: Train (12 atk + 6 UI = 18) và Test (28 atk + 14 UI = 42).", "sz": 13.0, "space_after": 5},
        {"prefix": "o ", "level": 1, "body": "TrustyMon chỉ trích xuất pathname từ tập train; tuyệt đối không hardcode chuỗi mẫu test.", "sz": 13.0, "space_after": 10},
        {"prefix": "➤  ", "prefix_color": C_RED, "body": "Bảo toàn tính độc lập, loại trừ rò rỉ dữ liệu và đảm bảo đánh giá công bằng trên cả A, B, C.", "sz": 13.2, "bold_body": True, "color": C_NAVY},
    ])
    add_picture_fit(s10, chart_paths["s10"], 6.08, 0.92, 6.72, 5.95, caption_prefix="Hình 2: ", caption_text="Phân bố danh mục và tập Train/Test trên Dataset A (SHA-256 verified)")

    # Slide 11: Xây dựng mô hình — Kiến trúc tổng thể
    s11 = prs.slides.add_slide(blank_layout)
    set_slide_white_bg(s11)
    add_section_marker_header(s11, "❖  Xây dựng giải pháp", sub_marker_text="❏  Kiến trúc tổng thể Defense Pipeline D6", marker_color=C_RED, slide_num=11)
    add_bullets_block(s11, 0.55, 1.25, 5.25, 5.55, [
        {"prefix": "▪  ", "lead": "Lớp Server (Tầng 1–2): ", "body": "Output Encoding 6 ký tự HTML + EasyCSPeasy rewrite inline onclick sang addEventListener & Dual Safe CSP C1+C2.", "sz": 13.5, "space_after": 8},
        {"prefix": "▪  ", "lead": "Lớp Runtime (Tầng 3): ", "body": "TrustyMon Extraction trên train tạo _TT_WHITELISTS FNV-1a 64-bit; chặn ScriptURL ngoài danh sách & eval/new Function.", "sz": 13.5, "space_after": 8},
        {"prefix": "▪  ", "lead": "Lớp DOM Sink (Tầng 4): ", "body": "Trusted Types default policy kết hợp DOMPurify 3.5.1 (CVE-2025-15599) + Chrome Sanitizer API.", "sz": 13.5, "space_after": 8},
        {"prefix": "▪  ", "lead": "Xử lý ca biên kỹ thuật: ", "body": "Khóa cờ inSanitizer trong khối try...finally để triệt tiêu vòng lặp đệ quy DOMParser ↔ createHTML.", "sz": 13.5},
    ])
    add_picture_fit(s11, chart_paths["s11"], 5.95, 0.88, 6.85, 6.02, caption_prefix="Hình 4: ", caption_text="Kiến trúc Defense Pipeline 4 tầng D6")

    # Slide 12: Phương pháp — Đầu ra & Công thức toán học
    s12 = prs.slides.add_slide(blank_layout)
    set_slide_white_bg(s12)
    add_section_marker_header(s12, "❖  Phương pháp", sub_marker_text="▪  Chỉ số đo lường & Mô hình tối ưu Pareto", marker_color=C_RED, slide_num=12)
    add_bullets_block(s12, 0.60, 1.18, 12.1, 1.05, [
        {"prefix": "• ", "body": "Định lượng đồng thời năng lực chặn XSS (R_block), gián đoạn giao diện (R_break), điểm cân bằng F1, khoảng tin cậy Wilson 95% CI và bài toán tối ưu Pareto dưới ngưỡng Google RAIL (≤ 100 ms):", "sz": 14.5}
    ])
    add_picture_fit(s12, chart_paths["s12"], 0.70, 2.25, 11.93, 4.60)

    # Slide 13: Huấn luyện / Tuyển chọn mô hình (Quy trình khóa cấu hình)
    s13 = prs.slides.add_slide(blank_layout)
    set_slide_white_bg(s13)
    add_section_marker_header(s13, "❖  Tuyển chọn & Khóa cấu hình", sub_marker_text="❏  Quy trình chuẩn vận hành (Zero-Leakage & LODO)", marker_color=C_RED, slide_num=13)
    add_bullets_block(s13, 0.65, 1.25, 12.0, 5.45, [
        {"prefix": "▪  ", "lead": "1. Trích xuất giới hạn trên tập Train (Extraction Phase):", "sz": 16.0, "space_after": 4},
        {"prefix": "o ", "level": 1, "body": "TrustyMon chỉ học pathname hợp lệ từ tập train; các mẫu test như REG-010, REG-019 và ATK-036 không xuất hiện trong _TT_WHITELISTS.", "sz": 14.5, "space_after": 10},
        {"prefix": "▪  ", "lead": "2. Đóng băng cấu hình qua Cổng đa tập (A + B + C) & 3-fold LODO:", "sz": 16.0, "space_after": 4},
        {"prefix": "o ", "level": 1, "body": "Chạy cả 3 ứng viên (Cand_Compat_Hash, Cand_Strict_Base, D6) trên cả A, B, C trước khi lọc qua Security Gate & Pareto Gate — không tối ưu riêng theo Dataset A.", "sz": 14.5, "space_after": 10},
        {"prefix": "▪  ", "lead": "3. So sánh công bằng giữa 7 cấu hình D0–D6:", "sz": 16.0, "space_after": 4},
        {"prefix": "o ", "level": 1, "body": "Toàn bộ D0–D6 chạy cùng môi trường Headless Chrome 158, cùng 3 seeds {42, 100, 2026}, xóa sạch trạng thái trình duyệt sau mỗi ca.", "sz": 14.5},
    ])

    # Slide 14: Các phương pháp đánh giá mô hình
    s14 = prs.slides.add_slide(blank_layout)
    set_slide_white_bg(s14)
    add_section_marker_header(s14, "❖  Các phương pháp đánh giá mô hình", marker_color=C_RED, slide_num=14)
    add_bullets_block(s14, 0.65, 1.05, 12.0, 5.75, [
        {"prefix": "❏  ", "lead": "Áp dụng Phân tích thống kê nâng cao:", "sz": 16.5, "space_after": 6},
        {"prefix": "▪  ", "level": 1, "body": "Khoảng tin cậy Wilson Score 95% CI cho tỷ lệ chặn & vỡ UI; Bootstrap ghép cặp & kiểm định McNemar Exact Binomial (n_disc < 25) / Yates χ² đảm bảo ý nghĩa thống kê (p-value < 0.001).", "sz": 14.8, "space_after": 12},
        {"prefix": "❏  ", "lead": "Đánh giá toàn diện đa góc độ:", "sz": 16.5, "space_after": 6},
        {"prefix": "▪  ", "level": 1, "body": "Kiểm chứng ngoài phân phối trên Dataset B (42/12) & Dataset C (42/12); phân tích Đường biên Pareto & độ trễ Google RAIL (< 100 ms).", "sz": 14.8, "space_after": 8},
        {"prefix": "▪  ", "level": 1, "body": "Đánh giá ổn định qua 3 seeds, phân tích 5 nhóm vector XSS, nghiên cứu cắt lớp Ablation (D0→D6), 3-fold LODO và kiểm tra rò rỉ dữ liệu đa tầng.", "sz": 14.8, "space_after": 14},
        {"prefix": "➤  ", "prefix_color": C_RED, "body": "Đây là bộ tiêu chí đánh giá toàn diện bảo đảm tính minh bạch, ổn định và khả năng triển khai thực tế của Defense Pipeline D6.", "sz": 14.8, "bold_body": True, "color": C_NAVY},
    ])


def build_slides_15_to_30(prs, blank_layout, metrics: Dict[str, Any], chart_paths: Dict[str, str]) -> None:
    defs_a = metrics["dataset_a"]["defenses"]
    stats_a = metrics["stats_report"]["datasets"]["dataset_a_juiceshop"]["defenses"]
    stats_b = metrics["stats_report"]["datasets"]["dataset_b_owasp_evasion"]["defenses"]
    stats_c = metrics["stats_report"]["datasets"]["dataset_c_portswigger_csp"]["defenses"]
    sel = metrics["selection_trace"]["selected_metrics"]
    rej = metrics["selection_trace"]["rejected"]

    # Slide 15: 4. KẾT QUẢ THỰC NGHIỆM (Bảng tổng hợp 7 cấu hình)
    s15 = prs.slides.add_slide(blank_layout)
    set_slide_white_bg(s15)
    add_center_red_header(s15, "4. KẾT QUẢ THỰC NGHIỆM", slide_num=15)
    add_bullets_block(s15, 0.55, 0.88, 12.23, 1.35, [
        {"prefix": "❏  ", "lead": "Chạy thực nghiệm 7 cấu hình chuẩn (D0–D6) trên Dataset A (1.260 lượt Chrome 158, 3 seeds):", "sz": 14.2, "space_after": 4},
        {"prefix": "• ", "level": 1, "body": "Defense Pipeline D6 đạt 100.0% chặn XSS (40/40, 95% CI [91.2%, 100.0%]), giảm vỡ UI còn 15.0% (3/20), F1 = 96.4% và độ trễ 64.28 ± 2.10 ms (< 100 ms RAIL).", "sz": 13.0, "space_after": 4},
        {"prefix": "Bảng 2. ", "lead_color": C_BODY, "body": "Kết quả tổng hợp 7 cấu hình chuẩn trên Dataset A (khóa cấu hình qua chọn đa tập A/B/C & LODO)", "sz": 13.2},
    ])
    table_order = [
        ("D6", "D6: Defense Pipeline (Đề xuất)"),
        ("D3_CSP_L3_StrictDynamic", "D3: CSP-L3 ('strict-dynamic')"),
        ("D2_CSP_L2_Nonce", "D2: CSP-L2 (Nonce + 'self')"),
        ("D4_Output_Encoding", "D4: Output Encoding"),
        ("D5_Trusted_Types_Strict", "D5: Trusted Types (Thô)"),
        ("D1_CSP_L1_Allowlist", "D1: CSP-L1 (Allowlist)"),
        ("D0_Baseline", "D0: Baseline (No Defense)"),
    ]
    rows_s15 = []
    for key, label in table_order:
        d = defs_a[key]
        ci = stats_a[key]["blocked_wilson_ci_95_pct"]
        rows_s15.append([
            label,
            f"{d['blocked_rate_mean_pct']:.1f}% ({d['blocked_total_count']})\n[{ci[0]:.1f}%, {ci[1]:.1f}%]",
            f"{d['breakage_rate_mean_pct']:.1f}% ({d['breakage_count']})",
            f"{d['f1_security_utility_pct']:.2f}%",
            f"{d['latency_mean_ms']:.2f} ± {d['latency_std_ms']:.2f}",
            str(d["complexity"]["composite_complexity_score"]),
        ])
    add_academic_3line_table(
        s15, 0.55, 2.28, 12.23,
        headers=["Cấu hình phòng thủ", "Blocked Rate (95% Wilson CI)", "UI Breakage", "F1-Score", "Latency (ms)", "Complexity"],
        rows=rows_s15,
        col_widths=[3.45, 2.75, 1.65, 1.35, 1.83, 1.20],
        highlight_rows=(0,), font_sz=10.8, row_height=0.56, header_height=0.46,
    )

    # Slide 16: 4. Kết quả (Bộ chỉ số & Biểu đồ tổng hợp)
    s16 = prs.slides.add_slide(blank_layout)
    set_slide_white_bg(s16)
    add_center_red_header(s16, "4. Kết quả", slide_num=16)
    add_bullets_block(s16, 0.55, 1.02, 4.95, 5.85, [
        {"prefix": "❏  ", "lead": "Bộ chỉ số: R_block, R_break & F1", "sz": 15.0, "space_after": 8},
        {"prefix": "• ", "lead": "R_block (Tỷ lệ chặn XSS):", "sz": 13.8, "space_after": 3},
        {"prefix": "o ", "level": 1, "body": "Đo tỷ lệ payload bị vô hiệu hóa hoàn toàn, kèm khoảng tin cậy Wilson 95% CI.", "sz": 12.8, "space_after": 8},
        {"prefix": "• ", "lead": "R_break (Tỷ lệ vỡ giao diện):", "sz": 13.8, "space_after": 3},
        {"prefix": "o ", "level": 1, "body": "Đo gián đoạn trên các luồng UI hợp lệ; càng thấp càng bảo toàn trải nghiệm.", "sz": 12.8, "space_after": 8},
        {"prefix": "• ", "lead": "F1 Security-Utility (%):", "sz": 13.8, "space_after": 3},
        {"prefix": "o ", "level": 1, "body": "Tổng hợp hài hòa giữa chặn XSS (TP) và chi phí hỏng UI (FP), phản ánh sát triển khai thực tế.", "sz": 12.8},
    ])
    add_picture_fit(s16, chart_paths["s16"], 5.60, 0.95, 7.20, 5.95, caption_prefix="Hình 6: ", caption_text="So sánh tỷ lệ chặn XSS, vỡ UI và F1-Score của D0–D6 (Dataset A)")

    # Slide 17: 4. Kết quả — Phân tích ma trận lỗi
    s17 = prs.slides.add_slide(blank_layout)
    set_slide_white_bg(s17)
    add_center_red_header(s17, "4. Kết quả", slide_num=17)
    add_bullets_block(s17, 0.55, 0.90, 6.20, 0.42, [
        {"prefix": "❏  ", "lead": "Phân tích ma trận hồ sơ lỗi (D6 vs D3)", "sz": 15.0}
    ])
    add_picture_fit(s17, chart_paths["s17"], 0.48, 1.40, 6.85, 4.95, caption_prefix="Hình 7: ", caption_text="Ma trận lỗi Dataset A: D6 (40/40 chặn, 3/20 vỡ) vs D3")
    add_bullets_block(s17, 7.45, 1.05, 5.35, 5.75, [
        {"prefix": "• ", "body": "Trên Dataset A (40 attack / 20 UI), D6 đạt TP = 40, FN = 0 (0% bỏ sót), TN = 17, FP = 3 (15.0% vỡ UI).", "sz": 13.8, "space_after": 10},
        {"prefix": "• ", "body": "So với D3 (CSP-L3): D6 khóa kín thêm 3 ca DOM JS Sink nguy hiểm (ATK-036, ATK-037, ATK-038) mà D3 bỏ lọt.", "sz": 13.8, "space_after": 10},
        {"prefix": "• ", "body": "So với D3, D6 cứu REG-002, 011, 013, 015 (và cứu REG-006 so với D5), giảm vỡ UI từ 25.0% (D3) và 85.0% (D5) xuống 15.0%.", "sz": 13.8, "space_after": 12},
        {"prefix": "➤  ", "prefix_color": C_RED, "body": "Trong sàng lọc XSS, triệt tiêu FN = 0 (không lọt mã độc) quan trọng hơn chi phí FP fail-closed có kiểm soát.", "sz": 13.8, "bold_body": True, "color": C_NAVY},
    ])

    # Slide 18: Thống kê suy luận: Bootstrap ghép cặp & McNemar
    s18 = prs.slides.add_slide(blank_layout)
    set_slide_white_bg(s18)
    add_section_marker_header(s18, "❏  Thống kê suy luận: Bootstrap ghép cặp & McNemar", slide_num=18)
    add_picture_fit(s18, chart_paths["s18"], 0.55, 0.90, 12.23, 4.45, caption_prefix="Hình 19 (G–I): ", caption_text="Chênh lệch tỷ lệ chặn XSS của D6 vs D3, D4, D5 trên A, B, C (Bootstrap 95% CI & McNemar)")
    p_a_d4 = metrics["stats_report"]["datasets"]["dataset_a_juiceshop"]["paired_comparisons"]["D6_vs_D4_Output_Encoding"]["mcnemar"]["p_value"]
    p_a_d5 = metrics["stats_report"]["datasets"]["dataset_a_juiceshop"]["paired_comparisons"]["D6_vs_D5_Trusted_Types_Strict"]["mcnemar"]["p_value"]
    add_bullets_block(s18, 0.65, 5.48, 12.03, 1.45, [
        {"prefix": "• ", "body": f"D6 nhất quán vượt trội trên cả 3 tập: trên Dataset A, D6 vượt D4 +47.5% (CI [+32.5%, +62.5%], p = {p_a_d4:.2e}) và vượt D5 +42.5% (CI [+27.5%, +57.5%], p = {p_a_d5:.2e}).", "sz": 13.5, "space_after": 5},
        {"prefix": "• ", "body": "Trên Dataset B & C, kiểm định McNemar Exact Binomial cho p < 0.001 trước cả D4 và D5; so với D3, D6 tăng +4.76% đến +7.50% và đạt 100.0% tuyệt đối.", "sz": 13.5},
    ])

    # Slide 19: 4. Kết quả — Kiểm chứng ngoài phân phối (Dataset B & C) [Thay cho ECE/Brier]
    s19 = prs.slides.add_slide(blank_layout)
    set_slide_white_bg(s19)
    add_center_red_header(s19, "4. Kết quả", slide_num=19)
    ci_b = stats_b["D6"]["blocked_wilson_ci_95_pct"]
    ci_c = stats_c["D6"]["blocked_wilson_ci_95_pct"]
    add_bullets_block(s19, 0.55, 0.96, 5.15, 5.95, [
        {"prefix": "❏  ", "lead": "Kiểm chứng ngoài phân phối (Dataset B & C)", "sz": 14.8, "space_after": 6},
        {"prefix": "• ", "body": "Vì D6 thực thi quy tắc DOM/CSP xác định (không xuất xác suất liên tục như ECE/Brier), độ tin cậy được kiểm chứng chéo trên 2 tập OOD độc lập (2.268 lượt Chrome).", "sz": 13.0, "space_after": 8},
        {"prefix": "• ", "lead": "Dataset B (OWASP Evasion, 42/12): ", "body": f"D6 chặn 100.0% [{ci_b[0]:.1f}%, {ci_b[1]:.1f}%], vỡ 8.3% (1/12), F1 = 98.82% (D3: 95.2%, vỡ 33.3%).", "sz": 13.0, "space_after": 8},
        {"prefix": "• ", "lead": "Dataset C (PortSwigger, 42/12): ", "body": f"D6 chặn 100.0% [{ci_c[0]:.1f}%, {ci_c[1]:.1f}%], vỡ 25.0% (3/12), F1 = 96.55% (D3 lọt 3/42 mẫu).", "sz": 13.0, "space_after": 10},
        {"prefix": "➤  ", "prefix_color": C_RED, "body": "D6 duy trì 100.0% chặn XSS trên mọi tập dữ liệu ngoài phân phối, đạt Mean F1 = 97.25%.", "sz": 13.2, "bold_body": True, "color": C_NAVY},
    ])
    add_picture_fit(s19, chart_paths["s19"], 5.80, 0.95, 7.00, 5.95)

    # Slide 20: 4. Kết quả — Đường biên Pareto & Giá trị quyết định RAIL [Thay cho DCA]
    s20 = prs.slides.add_slide(blank_layout)
    set_slide_white_bg(s20)
    add_center_red_header(s20, "4. Kết quả", slide_num=20)
    add_bullets_block(s20, 0.55, 0.96, 5.25, 5.95, [
        {"prefix": "❏  ", "lead": "Đường biên Pareto & Giá trị quyết định RAIL", "sz": 14.8, "space_after": 6},
        {"prefix": "• ", "body": "Thay cho DCA (xác suất y khoa), giá trị ra quyết định triển khai trong bảo mật web được đo qua mặt biên Pareto (R_block vs 1 - R_break) và ngưỡng Google RAIL ≤ 100 ms.", "sz": 13.0, "space_after": 8},
        {"prefix": "• ", "body": "D4 (0.0% vỡ, 52.5% chặn) và D6 (15.0% vỡ, 100.0% chặn) tạo thành mặt biên Pareto duy nhất trên Dataset A.", "sz": 13.0, "space_after": 8},
        {"prefix": "• ", "body": f"D6 trội Pareto trước Cand_Strict_Base (vỡ đều 25.0%, Mean F1 = {rej['Cand_Strict_Base']['mean_f1_security_utility_pct']:.2f}%) và loại bỏ Cand_Compat_Hash ('unsafe-hashes').", "sz": 13.0, "space_after": 8},
        {"prefix": "➤  ", "prefix_color": C_RED, "body": f"D6 là nghiệm duy nhất đạt 100% chặn XSS với độ trễ trung bình {sel['mean_latency_ms']:.2f} ms (< 100 ms RAIL).", "sz": 13.2, "bold_body": True, "color": C_NAVY},
    ])
    add_picture_fit(s20, chart_paths["s20"], 5.90, 0.95, 6.90, 5.95)

    # Slide 21: 4. Kết quả — Ổn định theo seed & Độ phức tạp chính sách
    s21 = prs.slides.add_slide(blank_layout)
    set_slide_white_bg(s21)
    add_center_red_header(s21, "4. Kết quả", slide_num=21)
    add_bullets_block(s21, 0.55, 0.98, 4.65, 5.90, [
        {"prefix": "❏  ", "lead": "Ổn định theo seed & Độ trễ", "sz": 15.0, "space_after": 8},
        {"prefix": "• ", "body": "Chạy 3 seeds {42, 100, 2026} trên cả A, B, C (3.528 lượt chuẩn) với cùng giao thức trình duyệt sạch.", "sz": 13.2, "space_after": 6},
        {"prefix": "• ", "body": "Độ lệch chuẩn Blocked Rate và UI Breakage giữa các seed đều bằng 0.0% (hành vi Chromium hoàn toàn xác định).", "sz": 13.2, "space_after": 6},
        {"prefix": "• ", "body": "Độ trễ D6 ổn định dưới ngưỡng 100 ms RAIL: 64.28 ± 2.10 ms (A), 61.55 ± 0.27 ms (B), 62.24 ± 2.47 ms (C).", "sz": 13.2, "space_after": 10},
        {"prefix": "➤  ", "prefix_color": C_RED, "body": "Khẳng định hệ thống bền vững, dễ tái lập và đủ nhanh cho ứng dụng SPA thời gian thực.", "sz": 13.2, "bold_body": True, "color": C_NAVY},
    ])
    add_picture_fit(s21, chart_paths["s21"], 5.28, 0.98, 7.52, 5.88, caption_prefix="Hình 13: ", caption_text="Ổn định theo 3 seeds và độ trễ vs ngưỡng RAIL 100 ms")

    # Slide 22: 4. Kết quả — Theo 5 nhóm vector XSS [Thay cho Theo độ dài]
    s22 = prs.slides.add_slide(blank_layout)
    set_slide_white_bg(s22)
    add_center_red_header(s22, "4. Kết quả", slide_num=22)
    add_bullets_block(s22, 0.55, 0.98, 4.85, 5.90, [
        {"prefix": "❏  ", "lead": "Theo 5 nhóm vector XSS", "sz": 15.0, "space_after": 8},
        {"prefix": "• ", "body": "D1 (Allowlist) thất bại ở Reflected/Stored/HTML/Gadget (0.0%) do 'unsafe-inline'.", "sz": 13.2, "space_after": 6},
        {"prefix": "• ", "body": "D2 (Nonce+'self') chặn 100% HTML tĩnh nhưng lọt 5/5 Gadget qua 'self' (0% chặn).", "sz": 13.2, "space_after": 6},
        {"prefix": "• ", "body": "D3 ('strict-dynamic') chặn sạch Gadget nhưng còn lọt 3/8 DOM JS Sink (62.5% chặn).", "sz": 13.2, "space_after": 6},
        {"prefix": "• ", "body": "D4 (Encoding) lọt 11/11 DOM HTML Sink; D5 (Raw TT) lọt 7/7 Stored XSS.", "sz": 13.2, "space_after": 10},
        {"prefix": "➤  ", "prefix_color": C_RED, "body": "Chỉ D6 đạt phủ kín 100.0% trên cả 5 nhóm vector XSS across A, B và C.", "sz": 13.4, "bold_body": True, "color": C_NAVY},
    ])
    add_picture_fit(s22, chart_paths["s22"], 5.48, 0.95, 7.32, 5.95, caption_prefix="Hình 14: ", caption_text="Ma trận nhiệt tỷ lệ chặn theo 5 nhóm vector XSS (D0–D6)")

    # Slide 23: 4. Kết quả — Nghiên cứu cắt lớp (Ablation Study) [Thay cho Occlusion]
    s23 = prs.slides.add_slide(blank_layout)
    set_slide_white_bg(s23)
    add_center_red_header(s23, "4. Kết quả", slide_num=23)
    add_bullets_block(s23, 0.55, 0.96, 4.85, 3.65, [
        {"prefix": "❏  ", "lead": "Nghiên cứu cắt lớp (Ablation Study)", "sz": 14.8, "space_after": 8},
        {"prefix": "• ", "body": "D0 (Baseline): 0.0% chặn, 15.0% vỡ sẵn do va chạm HTML (REG-002, 011, 013).", "sz": 13.0, "space_after": 6},
        {"prefix": "• ", "body": "D4 (chỉ Encoding): giải quyết 3 ca vỡ HTML về 0% nhưng lọt 47.5% DOM XSS.", "sz": 13.0, "space_after": 6},
        {"prefix": "• ", "body": "D5 (chỉ Raw TT): khóa DOM sink nhưng vỡ 85.0% UI; D3 (chỉ CSP-L3): lọt 3 DOM JS Sink.", "sz": 13.0},
    ])
    add_picture_fit(s23, chart_paths["s23"], 5.50, 0.88, 7.30, 4.25, caption_prefix="Hình 15: ", caption_text="Cắt lớp đóng góp từng tầng từ D0 đến D6 (Dataset A)")
    add_bullets_block(s23, 0.55, 5.20, 12.23, 1.70, [
        {"prefix": "➤  ", "prefix_color": C_RED, "body": "Khi hợp nhất đủ 4 tầng trong D6, tỷ lệ chặn vọt từ 92.5% (D3) lên 100.0% (+7.5%), khóa kín ATK-036..038.", "sz": 13.4, "space_after": 4},
        {"prefix": "➤  ", "prefix_color": C_RED, "body": "EasyCSPeasy rewriter và Output Encoding cứu REG-002, 011, 013, 015 so với D3 (TrustyMon cứu REG-006 so với D5), hạ vỡ UI còn 15.0% mà không dùng 'unsafe-hashes'.", "sz": 13.4, "space_after": 4},
        {"prefix": "➤  ", "prefix_color": C_RED, "body": "Mọi tầng trong D6 đều thiết yếu: loại bỏ bất kỳ lớp nào đều mở lại điểm mù XSS hoặc phá vỡ luồng UI hợp lệ.", "sz": 13.4, "bold_body": True, "color": C_NAVY},
    ])

    # Slide 24: 4. Kết quả — Cổng chọn đa tập & 3-fold LODO [Thay cho LIME & KernelSHAP]
    s24 = prs.slides.add_slide(blank_layout)
    set_slide_white_bg(s24)
    add_center_red_header(s24, "4. Kết quả", slide_num=24)
    add_bullets_block(s24, 0.55, 0.96, 5.05, 5.95, [
        {"prefix": "❏  ", "lead": "Cổng chọn đa tập & 3-Fold LODO", "sz": 14.8, "space_after": 6},
        {"prefix": "• ", "lead": "Loại Cand_Compat_Hash: ", "body": f"Vi phạm Security Gate đa tập vì giữ 'unsafe-hashes' và min chặn chỉ {rej['Cand_Compat_Hash']['min_blocked_rate_pct']:.1f}% trên A.", "sz": 12.8, "space_after": 6},
        {"prefix": "• ", "lead": "Loại Cand_Strict_Base: ", "body": f"Chặn 100% nhưng vỡ đều 25.0% trên cả A/B/C (Mean F1 = {rej['Cand_Strict_Base']['mean_f1_security_utility_pct']:.2f}%), bị D6 trội Pareto.", "sz": 12.8, "space_after": 8},
        {"prefix": "• ", "lead": "Thắng đồng thuận 3/3 fold LODO: ", "body": "Khi giữ luân phiên từng tập làm holdout ({B,C}→A, {A,C}→B, {A,B}→C), D6 đều đứng đầu (Mean F1 = 97.25%).", "sz": 12.8, "space_after": 10},
        {"prefix": "➤  ", "prefix_color": C_RED, "body": "Chứng minh việc chốt D6 không hề bị thiên vị theo Dataset A (unanimous_winner = True).", "sz": 13.0, "bold_body": True, "color": C_NAVY},
    ])
    add_picture_fit(s24, chart_paths["s24"], 5.70, 0.92, 7.10, 5.98, caption_prefix="Hình 16: ", caption_text="Kết quả lọc ứng viên đa tập (1.008 lượt) & 3-fold LODO")

    # Slide 25: 4. Kết quả — Kiểm tra rò rỉ dữ liệu & khả năng tái lập
    s25 = prs.slides.add_slide(blank_layout)
    set_slide_white_bg(s25)
    add_center_red_header(s25, "4. Kết quả", slide_num=25)
    add_bullets_block(s25, 0.55, 0.95, 5.55, 5.95, [
        {"prefix": "❏  ", "lead": "Kiểm tra rò rỉ dữ liệu & khả năng tái lập", "sz": 14.5, "space_after": 6},
        {"prefix": "• ", "lead": "Mức mẫu & chuỗi: ", "body": "Khử trùng lặp SHA-256 trên A (66→60 mẫu) và external_dataset_adapter.py xác nhận 0 chồng lấn giữa A, B, C.", "sz": 12.6, "space_after": 5},
        {"prefix": "• ", "lead": "Mức quy tắc TrustyMon (train-only): ", "body": "Chỉ học pathname từ train (18 mẫu); các mẫu test REG-010, REG-019 và ATK-036 bị khóa trung thực.", "sz": 12.6, "space_after": 5},
        {"prefix": "• ", "lead": "Không hardcode chuỗi test: ", "body": "Mã D6 tuyệt đối không chứa 'Score:', '/legit_analytics_plugin.js' hay tên miền thử nghiệm.", "sz": 12.6, "space_after": 5},
        {"prefix": "• ", "lead": "Manifest tái lập đầy đủ: ", "body": "1 lệnh run_pipeline.py, Chrome 158, 3 seeds, DOMPurify 3.5.1 (SHA-256 a13be6d8...).", "sz": 12.6, "space_after": 8},
        {"prefix": "➤  ", "prefix_color": C_RED, "body": "Kết luận: 0 rò rỉ dữ liệu đa tầng → đánh giá công bằng, tái lập hoàn toàn.", "sz": 13.0, "bold_body": True, "color": C_NAVY},
    ])
    add_picture_fit(s25, chart_paths["s25"], 6.18, 0.95, 6.62, 5.95, caption_prefix="Hình 18: ", caption_text="Phân bố Train/Test theo Route và xác minh SHA-256 không rò rỉ")

    # Slide 26: 5. Thảo luận
    s26 = prs.slides.add_slide(blank_layout)
    set_slide_white_bg(s26)
    add_center_red_header(s26, "5. Thảo luận", slide_num=26)
    add_bullets_block(s26, 0.65, 1.02, 12.0, 5.80, [
        {"prefix": "▪  ", "lead": "Hiệu năng & ổn định đa tập: ", "body": f"D6 đạt 100.0% chặn XSS trên cả A, B, C; mean vỡ UI {sel['mean_breakage_rate_pct']:.2f}% (A: 15.0%, B: 8.3%, C: 25.0%); mean F1 = {sel['mean_f1_security_utility_pct']:.2f}%.", "sz": 14.8, "space_after": 10},
        {"prefix": "▪  ", "lead": "Hồ sơ lỗi & sàng lọc: ", "body": "Khóa kín 3 ca DOM JS Sink (ATK-036..038) mà D3 bỏ lọt, đồng thời cứu REG-006 và REG-015 mà không cần mở 'unsafe-hashes'.", "sz": 14.8, "space_after": 10},
        {"prefix": "▪  ", "lead": "Độ trễ vận hành thực tế: ", "body": f"Dù chạy trọn 4 tầng cùng DOMPurify 3.5.1 & Sanitizer API, độ trễ trung bình chỉ {sel['mean_latency_ms']:.2f} ms (< 100 ms Google RAIL).", "sz": 14.8, "space_after": 10},
        {"prefix": "▪  ", "lead": "Bền vững & ý nghĩa thống kê: ", "body": "std = 0.0% qua 3 seeds {42, 100, 2026}; McNemar Exact Binomial đạt p < 0.001 trước D4 và D5 trên cả 3 tập.", "sz": 14.8, "space_after": 10},
        {"prefix": "▪  ", "lead": "Ablation & LODO: ", "body": "4 tầng bổ khuyết lẫn nhau; D6 thắng đồng thuận 3/3 fold LODO, chứng minh không phụ thuộc một tập dữ liệu đơn lẻ.", "sz": 14.8, "space_after": 10},
        {"prefix": "▪  ", "lead": "Đối chiếu 5 bài SOTA: ", "body": "Giải quyết thực chứng các khoảng trống từ Weichselbaum '16, Roth '24, Kaleli '24, Park '25 và Sabino '26 trong một pipeline duy nhất.", "sz": 14.8},
    ])

    # Slide 27: 6. Giới hạn của nghiên cứu
    s27 = prs.slides.add_slide(blank_layout)
    set_slide_white_bg(s27)
    add_center_red_header(s27, "6. Giới hạn của nghiên cứu", slide_num=27)
    add_bullets_block(s27, 0.65, 1.05, 12.0, 5.75, [
        {"prefix": "▪  ", "lead": "Phạm vi mô phỏng phòng lab: ", "body": "Thực nghiệm tái tạo bề mặt OWASP Juice Shop v20.2.0 trên máy chủ HTTP/1.1 cục bộ, chưa đo trực tiếp trên hệ thống production đa microservice.", "sz": 15.2, "space_after": 14},
        {"prefix": "▪  ", "lead": "Tương thích đa trình duyệt: ", "body": "Trusted Types và Chrome HTML Sanitizer API tối ưu trên nhân Chromium (Chrome 158); cần lớp fallback DOMPurify 3.5.1 trên Firefox/Safari.", "sz": 15.2, "space_after": 14},
        {"prefix": "▪  ", "lead": "Độ phủ pha Extraction train-only: ", "body": "Script động chỉ xuất hiện ở test (REG-010, REG-019) bị từ chối theo nguyên tắc fail-closed (15.0% vỡ trên A, 25.0% trên C).", "sz": 15.2, "space_after": 14},
        {"prefix": "▪  ", "lead": "Mã thực thi động cũ (REG-016): ", "body": "D6 kiên quyết không bật 'unsafe-eval' cho new Function(), đòi hỏi tái cấu trúc template cũ sang ES module biên dịch trước.", "sz": 15.2, "space_after": 14},
        {"prefix": "▪  ", "lead": "Hướng triển khai thực tế: ", "body": "Cần kết hợp fuzzer tương tác kiểu SWIPE (Sabino '26) ở môi trường staging để tăng độ phủ tự động cho _TT_WHITELISTS.", "sz": 15.2},
    ])

    # Slide 28: 7. Kết luận
    s28 = prs.slides.add_slide(blank_layout)
    set_slide_white_bg(s28)
    add_center_red_header(s28, "7. Kết luận", slide_num=28)
    add_bullets_block(s28, 0.55, 0.92, 12.23, 5.95, [
        {"prefix": "❏  ", "body": "Xây dựng Defense Pipeline 4 tầng D6 và khung thực nghiệm đa tập không thiên vị run_pipeline.py (3.528 lượt chuẩn + 1.008 lượt ứng viên trên Chrome 158).", "sz": 13.6, "space_after": 6},
        {"prefix": "❏  ", "body": f"Hiệu năng vượt trội trên cả A, B, C: chặn 100.0% XSS (A: 40/40, B: 42/42, C: 42/42), mean vỡ UI {sel['mean_breakage_rate_pct']:.2f}% (A: 15.0%, B: 8.3%), mean F1 = {sel['mean_f1_security_utility_pct']:.2f}%.", "sz": 13.6, "space_after": 6},
        {"prefix": "❏  ", "body": "Kiểm định thống kê chặt chẽ: McNemar Exact cho p < 0.001 trước D4 & D5 trên cả 3 tập, kèm khoảng tin cậy Wilson 95% CI và Bootstrap.", "sz": 13.6, "space_after": 6},
        {"prefix": "❏  ", "body": "Hồ sơ lỗi tốt: khóa kín ATK-036..038 mà D3 bỏ lọt, cứu REG-006/015, loại bỏ hoàn toàn 'unsafe-eval' và 'unsafe-hashes'.", "sz": 13.6, "space_after": 6},
        {"prefix": "❏  ", "body": f"Tốc độ đáp ứng thực tế: độ trễ trung bình {sel['mean_latency_ms']:.2f} ms (61.55–64.28 ms), nằm trọn dưới ngưỡng Google RAIL 100 ms.", "sz": 13.6, "space_after": 6},
        {"prefix": "❏  ", "body": "Bền vững & minh bạch: std = 0.0% qua 3 seeds; Ablation & thắng đồng thuận 3/3 fold LODO; xác minh 0 rò rỉ train/test.", "sz": 13.6, "space_after": 10},
        {"prefix": "➤  ", "prefix_color": C_RED, "lead": "Đóng góp tổng thể: ", "body": "(i) Khung đánh giá chuẩn mực đa tập không rò rỉ (Security Gate, Pareto, Wilson CI, McNemar, LODO); (ii) Kiến trúc D6 chặn 100% XSS, đạt RAIL < 100 ms, sẵn sàng tích hợp SPA.", "sz": 13.8, "bold_body": True, "lead_color": C_NAVY, "color": C_NAVY},
    ])

    # Slide 29: TÀI LIỆU THAM KHẢO
    s29 = prs.slides.add_slide(blank_layout)
    set_slide_white_bg(s29)
    add_center_red_header(s29, "TÀI LIỆU THAM KHẢO", slide_num=29)
    refs = [
        "1. Weichselbaum, L., Spagnuolo, M., Lekies, S., & Janc, A. (2016). CSP Is Dead, Long Live CSP! On the Insecurity of Whitelists and the Future of Content Security Policy. ACM CCS '16, pp. 1376–1387. DOI: 10.1145/2976749.2978363.",
        "2. Sabino, N., Cassel, D., Abreu, R., Adao, P., Jia, L., & Santos, N. (2026). DOM-XSS Detection via Webpage Interaction Fuzzing and URL Component Synthesis. NDSS 2026. DOI: 10.14722/ndss.2026.231467.",
        "3. Roth, S., Grober, L., Baus, P., Krombholz, K., & Stock, B. (2024). Trust Me If You Can - How Usable Is Trusted Types In Practice? 33rd USENIX Security Symposium, pp. 6003–6020.",
        "4. Kaleli, B., Egele, M., & Stringhini, G. (2024). EasyCSPeasy: A Server-Side and Language-Agnostic XSS Mitigation by Devising and Ensuring Compliance with CSP. SecureComm 2024, LNICST 629, pp. 320–346.",
        "5. Park, S., Kim, J., Keum, S., Lee, H., & Son, S. (2025). TrustyMon: Practical Detection of DOM-based Cross-Site Scripting Attacks Using Trusted Types. ACM AsiaCCS '25, pp. 1323–1337. DOI: 10.1145/3708821.3733889.",
        "6. World Wide Web Consortium (W3C). (2024–2026). Content Security Policy Level 3 (TR/CSP3) & Trusted Types & HTML Sanitizer API Specifications.",
        "7. Cure53. (2026). DOMPurify v3.5.1: Client-Side HTML, MathML and SVG XSS Sanitizer (Apache-2.0 / MPL-2.0 License, CVE-2025-15599 Patched). https://github.com/cure53/DOMPurify.",
        "8. OWASP Foundation. (2023). OWASP Juice Shop v20.2.0 & Application Security Verification Standard (ASVS) v4.0.3.",
        "9. Google Web Fundamentals. (2024). Strict Content Security Policy & Measure Performance with the RAIL Model. https://web.dev/rail/.",
    ]
    add_bullets_block(
        s29, 0.55, 0.92, 12.23, 5.95,
        [{"body": r, "sz": 11.8, "line_spacing": 1.15, "space_after": 5.5} for r in refs],
    )

    # Slide 30: Trân trọng cảm ơn (Minimalist sample style)
    s30 = prs.slides.add_slide(blank_layout)
    set_slide_white_bg(s30)
    tb30 = s30.shapes.add_textbox(Inches(1.5), Inches(3.05), Inches(10.33), Inches(1.2))
    tf30 = tb30.text_frame
    p30 = tf30.paragraphs[0]
    p30.text = "Trân trọng cảm ơn"
    p30.alignment = PP_ALIGN.CENTER
    p30.font.name = FONT_MAIN
    p30.font.size = Pt(36.0)
    p30.font.bold = True
    p30.font.italic = True
    p30.font.color.rgb = C_NAVY

    tb_date = s30.shapes.add_textbox(Inches(0.55), Inches(6.92), Inches(2.5), Inches(0.35))
    pd = tb_date.text_frame.paragraphs[0]
    pd.text = "12/6/2026"
    pd.font.name = FONT_MAIN
    pd.font.size = Pt(11.0)
    pd.font.color.rgb = C_MUTED

    tb_p30 = s30.shapes.add_textbox(Inches(11.85), Inches(6.82), Inches(1.00), Inches(0.45))
    pp30 = tb_p30.text_frame.paragraphs[0]
    pp30.text = "30"
    pp30.alignment = PP_ALIGN.RIGHT
    pp30.font.name = FONT_MAIN
    pp30.font.size = Pt(22.0)
    pp30.font.color.rgb = C_MUTED


def build_30slides_presentation(out_pptx: str | Path = OUT_PPTX_30) -> Path:
    metrics = load_metrics()
    chart_paths = ensure_charts()

    prs = pptx.Presentation()
    prs.slide_width = Inches(13.333)
    prs.slide_height = Inches(7.5)
    blank_layout = prs.slide_layouts[6]

    build_slides_1_to_14(prs, blank_layout, metrics, chart_paths)
    build_slides_15_to_30(prs, blank_layout, metrics, chart_paths)

    out_path = Path(out_pptx)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    prs.save(str(out_path))
    print(f"[+] Saved 30-slide presentation: {out_path}")
    return out_path


if __name__ == "__main__":
    build_30slides_presentation()

