from pathlib import Path
import sys
import numpy as np
from PIL import Image

ROOT = Path(__file__).resolve().parents[1]
LAB_DIR = ROOT / "owasp_juiceshop_csp_lab"
if str(LAB_DIR) not in sys.path:
    sys.path.insert(0, str(LAB_DIR))


def _assert_valid_chart_png(path: Path, min_w: int = 1200, min_h: int = 650) -> None:
    assert path.exists(), f"Missing chart PNG: {path}"
    assert path.stat().st_size > 10_000, f"Chart PNG too small: {path}"
    with Image.open(path) as im:
        w, h = im.size
        assert w >= min_w and h >= min_h, f"Unexpected dimensions {(w, h)} for {path.name}"
        arr = np.asarray(im.convert("RGB"))
        assert arr.std() > 5.0, f"Chart PNG looks blank/flat: {path.name}"


def test_loader_and_first_five_charts(tmp_path):
    import python_charts_30slides as pc30

    metrics = pc30.load_30slides_metrics(str(LAB_DIR))
    assert metrics["dataset_a"]["defenses"]["D6"]["blocked_rate_mean_pct"] == 100.0
    assert metrics["dataset_a"]["defenses"]["D6"]["breakage_rate_mean_pct"] == 15.0
    assert metrics["selection_trace"]["selected_metrics"]["mean_f1_security_utility_pct"] == 97.25
    assert metrics["selection_trace"]["lodo_validation"]["unanimous_winner"] is True

    outputs = {
        "fig_s02_sota_trend.png": tmp_path / "fig_s02_sota_trend.png",
        "fig_s09_datasets_abc_wilson.png": tmp_path / "fig_s09_datasets_abc_wilson.png",
        "fig_s11_d6_architecture.png": tmp_path / "fig_s11_d6_architecture.png",
        "fig_s12_math_formulas.png": tmp_path / "fig_s12_math_formulas.png",
        "fig_s17_error_profile_matrix.png": tmp_path / "fig_s17_error_profile_matrix.png",
    }
    pc30.generate_fig_s02_sota_trend(metrics, str(outputs["fig_s02_sota_trend.png"]))
    pc30.generate_fig_s09_datasets_abc_wilson(metrics, str(outputs["fig_s09_datasets_abc_wilson.png"]))
    pc30.generate_fig_s11_d6_architecture(str(outputs["fig_s11_d6_architecture.png"]))
    pc30.generate_fig_s12_math_formulas(str(outputs["fig_s12_math_formulas.png"]))
    pc30.generate_fig_s17_error_profile_matrix(metrics, str(outputs["fig_s17_error_profile_matrix.png"]))

    for name, p in outputs.items():
        min_h = 520 if name == "fig_s12_math_formulas.png" else 650
        _assert_valid_chart_png(p, min_w=1200, min_h=min_h)


def test_remaining_six_charts_and_orchestrator_clean_dir(tmp_path):
    import python_charts_30slides as pc30

    reused_dir = tmp_path / "charts_root"
    slides30_dir = tmp_path / "charts_slides30"
    outputs = pc30.generate_all_30slides_charts(
        lab_dir=str(LAB_DIR),
        out_dir=str(slides30_dir),
        reused_charts_dir=str(reused_dir),
    )

    expected_keys = {
        "s02", "s09", "s10", "s11", "s12",
        "s16", "s17", "s18", "s19", "s20",
        "s21", "s22", "s23", "s24", "s25",
    }
    assert set(outputs.keys()) == expected_keys
    for slide_key, img_path in outputs.items():
        min_h = 520 if slide_key == "s12" else 620
        _assert_valid_chart_png(Path(img_path), min_w=1200, min_h=min_h)


def _bbox_overlaps(a, b, pad: float = 0.0) -> bool:
    return not (a.x1 + pad <= b.x0 or b.x1 + pad <= a.x0 or a.y1 + pad <= b.y0 or b.y1 + pad <= a.y0)


def test_charts_no_clipping_or_label_collisions(tmp_path, monkeypatch):
    import matplotlib.pyplot as plt
    import python_charts_30slides as pc30

    captured = []
    orig_close = plt.close

    def _capture_close(*args, **kwargs):
        captured.append(plt.gcf())

    monkeypatch.setattr(plt, "close", _capture_close)
    metrics = pc30.load_30slides_metrics(str(LAB_DIR))

    try:
        # 1. Slide 9: legend in panel (A) must not overlap bar value texts
        captured.clear()
        pc30.generate_fig_s09_datasets_abc_wilson(metrics, str(tmp_path / "s09.png"))
        fig9 = captured[-1]
        fig9.canvas.draw()
        ren9 = fig9.canvas.get_renderer()
        ax_bl = fig9.axes[1]
        leg9 = ax_bl.get_legend().get_window_extent(ren9)
        for txt in ax_bl.texts:
            assert not _bbox_overlaps(leg9, txt.get_window_extent(ren9)), f"s09 legend overlaps bar text {txt.get_text()!r}"

        # 2. Slide 17: y-axis tick labels must not clip past left canvas edge
        captured.clear()
        pc30.generate_fig_s17_error_profile_matrix(metrics, str(tmp_path / "s17.png"))
        fig17 = captured[-1]
        fig17.canvas.draw()
        ren17 = fig17.canvas.get_renderer()
        for lbl in fig17.axes[0].get_yticklabels():
            assert lbl.get_window_extent(ren17).x0 >= 0.0, f"s17 y-tick clipped: {lbl.get_text()!r}"

        # 3. Slide 18: +diff% labels must stay strictly below subplot titles
        captured.clear()
        pc30.generate_fig_s18_mcnemar_bootstrap_forest(metrics, str(tmp_path / "s18.png"))
        fig18 = captured[-1]
        fig18.canvas.draw()
        ren18 = fig18.canvas.get_renderer()
        for ax in fig18.axes:
            t_bb = ax.title.get_window_extent(ren18)
            for txt in ax.texts:
                assert not _bbox_overlaps(t_bb, txt.get_window_extent(ren18)), f"s18 title overlaps {txt.get_text()!r}"

        # 4. Slide 20: Pareto annotations must not overlap each other
        captured.clear()
        pc30.generate_fig_s20_pareto_decision(metrics, str(tmp_path / "s20.png"))
        fig20 = captured[-1]
        fig20.canvas.draw()
        ren20 = fig20.canvas.get_renderer()
        ann_boxes = [(t.get_text(), t.get_window_extent(ren20)) for t in fig20.axes[0].texts if t.get_text().strip()]
        for i in range(len(ann_boxes)):
            for j in range(i + 1, len(ann_boxes)):
                assert not _bbox_overlaps(ann_boxes[i][1], ann_boxes[j][1]), (
                    f"s20 annotations overlap: {ann_boxes[i][0]!r} vs {ann_boxes[j][0]!r}"
                )
    finally:
        for fig in captured:
            orig_close(fig)


def test_s02_sota_papers_chart_excludes_d6(tmp_path, monkeypatch):
    import matplotlib.pyplot as plt
    import python_charts_30slides as pc30

    captured = []
    orig_close = plt.close
    monkeypatch.setattr(plt, "close", lambda *a, **kw: captured.append(plt.gcf()))

    out_png = tmp_path / "fig_s02_sota_papers.png"
    try:
        pc30.generate_fig_s02_sota_papers(str(out_png))
        fig = captured[-1]
        fig.canvas.draw()
        all_txt = " ".join(
            [fig.axes[0].get_title(), fig.axes[0].get_xlabel(), fig.axes[0].get_ylabel()]
            + [t.get_text() for t in fig.axes[0].get_xticklabels()]
            + [t.get_text() for t in fig.axes[0].texts]
        )
        assert "D6" not in all_txt
        for author in ("Sabino", "Weichselbaum", "Roth", "Kaleli", "Park"):
            assert author in all_txt, f"Missing paper author in Slide 2 chart: {author}"
        for pct in ("1.03%", "5.28%", "53.85%", "100.0%"):
            assert pct in all_txt, f"Missing expected percentage in Slide 2 chart: {pct}"

        ax0 = fig.axes[0]
        ren = fig.canvas.get_renderer()
        for t in [ax0.title] + ax0.texts + ax0.get_xticklabels() + ax0.get_yticklabels():
            assert "Times New Roman" in t.get_fontname() or "Times New Roman" in t.get_fontfamily()
        boxes = [(t.get_text(), t.get_window_extent(ren)) for t in ax0.texts if t.get_text().strip()]
        for i in range(len(boxes)):
            for j in range(i + 1, len(boxes)):
                assert not _bbox_overlaps(boxes[i][1], boxes[j][1])
    finally:
        for f in captured:
            orig_close(f)

    _assert_valid_chart_png(out_png, min_w=1200, min_h=650)

    # Standalone generate_all_30slides_charts also keeps fig_s02_sota_papers.png up to date
    s30_dir = tmp_path / "all_s30"
    reused_dir = tmp_path / "all_reused"
    pc30.generate_all_30slides_charts(
        lab_dir=str(LAB_DIR),
        out_dir=str(s30_dir),
        reused_charts_dir=str(reused_dir),
    )
    _assert_valid_chart_png(s30_dir / "fig_s02_sota_papers.png", min_w=1200, min_h=650)


def test_charts_exclude_source_code_and_sha256_jargon(tmp_path, monkeypatch):
    import matplotlib.pyplot as plt
    import python_charts_30slides as pc30

    captured = []
    orig_close = plt.close
    monkeypatch.setattr(plt, "close", lambda *a, **kw: captured.append(plt.gcf()))
    metrics = pc30.load_30slides_metrics(str(LAB_DIR))
    banned = (
        "_TT_WHITELISTS", "inSanitizer", "DOMParser", "addEventListener",
        "new Function", "FNV-1a", "SHA-256", "Cand_Compat_Hash",
        "Cand_Strict_Base", "external_dataset_adapter", "run_pipeline",
    )

    try:
        pc30.generate_fig_s09_datasets_abc_wilson(metrics, str(tmp_path / "s09.png"))
        pc30.generate_fig_s11_d6_architecture(str(tmp_path / "s11.png"))
        pc30.generate_fig_s12_math_formulas(str(tmp_path / "s12.png"))
        pc30.generate_fig_s17_error_profile_matrix(metrics, str(tmp_path / "s17.png"))
        pc30.generate_fig_s18_mcnemar_bootstrap_forest(metrics, str(tmp_path / "s18.png"))
        pc30.generate_fig_s20_pareto_decision(metrics, str(tmp_path / "s20.png"))
        pc30.generate_fig_s21_seed_stability_latency(metrics, str(tmp_path / "s21.png"))
        pc30.generate_fig_s23_ablation_steps(metrics, str(tmp_path / "s23.png"))
        pc30.generate_fig_s24_lodo_candidates(metrics, str(tmp_path / "s24.png"))
        pc30.generate_fig_s25_zero_leakage_audit(metrics, str(tmp_path / "s25.png"))
        assert len(captured) == 10
        for idx, fig in enumerate(captured):
            fig.canvas.draw()
            texts = []
            for ax in fig.axes:
                texts.extend([ax.get_title(), ax.get_xlabel(), ax.get_ylabel()])
                texts.extend(t.get_text() for t in ax.texts)
                texts.extend(t.get_text() for t in ax.get_xticklabels())
                texts.extend(t.get_text() for t in ax.get_yticklabels())
                leg = ax.get_legend()
                if leg is not None:
                    texts.extend(t.get_text() for t in leg.get_texts())
            joined = " ".join(texts)
            for token in banned:
                assert token not in joined, f"Chart idx {idx} contains code/SHA-256 jargon: {token!r}"
    finally:
        for f in captured:
            orig_close(f)




