from pathlib import Path
import sys
from PIL import Image

ROOT = Path(__file__).resolve().parents[1]
LAB_DIR = ROOT / "owasp_juiceshop_csp_lab"
CHARTS_DIR = LAB_DIR / "charts"
PY_CHARTS = LAB_DIR / "python_charts.py"
REPORT_MD = ROOT / "report" / "bao_cao_cuoi_ki_ho_ngoc_thai_thong.md"


def test_python_charts_uses_pure_python_and_generates_only_essential_charts(tmp_path):
    assert PY_CHARTS.exists(), f"Missing pure-Python chart script: {PY_CHARTS}"
    src = PY_CHARTS.read_text(encoding="utf-8")
    for banned_web in ("<html", "<script", "Chart(", "webdriver", "selenium", "data_visualization_dashboard"):
        assert banned_web not in src, f"Web UI artifact '{banned_web}' forbidden in pure-Python python_charts.py"

    sys.path.insert(0, str(LAB_DIR))
    import python_charts as pc

    outputs = pc.generate_all_charts(str(tmp_path))
    expected = {
        "mo_hinh_1_phan_phoi_dataset.png",
        "mo_hinh_2_hieu_nang_d0_d5.png",
        "mo_hinh_3_ma_tran_xss_heatmap.png",
        "fig4_pareto_clean.png",
        "mo_hinh_5_latency_rail.png",
        "mo_hinh_6_da_tap_du_lieu.png",
    }
    assert set(outputs.keys()) == expected
    for name, path_str in outputs.items():
        p = Path(path_str)
        assert p.exists(), f"Missing generated chart: {p}"
        with Image.open(p) as im:
            w, h = im.size
            assert w >= 1200 and h >= 700, f"Chart {name} too small: {(w, h)}"

    keys = {m["def_key"] for m in pc.load_and_model_all_data(str(LAB_DIR))["efficacy_metrics"]}
    assert "D6" in keys
    assert "D6_Compat" not in keys and "D6_Strict" not in keys and "D6_SOTA" not in keys
    assert not (CHARTS_DIR / "dashboard_overview.png").exists(), "Web screenshot dashboard_overview.png must be removed"
    report_src = REPORT_MD.read_text(encoding="utf-8")
    assert "dashboard_overview.png" not in report_src
    assert "mo_hinh_5_latency_rail.png" in report_src
    assert "mo_hinh_6_da_tap_du_lieu.png" in report_src


def test_generate_ppt_pipeline_assets_default_dir_targets_repo_docs():
    sys.path.insert(0, str(LAB_DIR))
    import python_charts as pc

    outputs = pc.generate_ppt_pipeline_assets()
    expected_dir = ROOT / "docs" / "ppt_assets"
    for fname, out_path in outputs.items():
        p = Path(out_path).resolve()
        assert p.parent == expected_dir, f"{fname} wrote outside repo docs/ppt_assets: {p}"
        assert p.is_file()
