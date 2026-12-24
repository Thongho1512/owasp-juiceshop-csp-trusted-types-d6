import json
from pathlib import Path
from PIL import Image

ROOT = Path(__file__).resolve().parents[1]
ASSETS_DIR = ROOT / "docs" / "ppt_assets"

REQUIRED_ASSETS = [
    "assal_2025_fig1_activity_theory.png",
    "assal_2025_fig4_sdt_continuum.png",
    "assal_2025_fig5_internalization.png",
    "assal_2025_table2_taxonomy.png",
    "roth_2020_fig1_csp_example.png",
    "roth_2020_fig5_insecure_csp.png",
    "roth_2020_table1_adoption.png",
    "roth_2020_table3_dropoff.png",
    "sabino_2026_fig1_domxss_flow.png",
    "sabino_2026_table4_tools.png",
    "roth_2024_fig1_tt_workflow.png",
    "easycspeasy_2024_fig1_arch.png",
    "trustymon_2025_fig1_arch.png",
    "formula_f1_score.png",
    "formula_wilson_ci.png",
    "formula_mcnemar.png",
    "formula_pareto.png",
    "spec_trusted_types_algo.png",
    "spec_strict_csp_google.png",
]


def test_required_ppt_visual_assets_exist_and_are_valid_crops():
    manifest_path = ASSETS_DIR / "assets_manifest.json"
    assert manifest_path.exists(), f"Missing manifest: {manifest_path}"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))

    for fname in REQUIRED_ASSETS:
        img_path = ASSETS_DIR / fname
        assert img_path.exists(), f"Missing visual asset: {img_path}"
        with Image.open(img_path) as img:
            w, h = img.size
            assert w >= 180 and h >= 45, f"Asset {fname} too small: {(w, h)}"
            extrema = img.convert("RGB").getextrema()
            assert any(hi > lo for lo, hi in extrema), f"Asset {fname} appears blank/monochrome"
            if fname == "formula_wilson_ci.png":
                assert w >= 1100, f"Wilson CI likely clipped LHS p in (w-, w+): {(w, h)}"
            elif fname == "formula_mcnemar.png":
                assert w >= 600, f"McNemar formula resolution too low for crisp slide display: {(w, h)}"
            elif fname == "spec_strict_csp_google.png":
                assert (w / h) <= 5.2, f"Strict CSP capture includes excessive blank/icon toolbar: {(w, h)}"
            elif fname == "roth_2020_fig5_insecure_csp.png":
                assert h <= 395, f"Roth Fig. 5 still includes bottom English caption: {(w, h)}"
            elif fname == "sabino_2026_fig1_domxss_flow.png":
                assert h <= 415, f"Sabino Fig. 1 still includes bottom English caption: {(w, h)}"
            elif fname == "formula_pareto.png":
                assert 600 <= w <= 900 and h <= 310, f"Pareto formula still includes English prose explanation: {(w, h)}"
            elif fname == "spec_trusted_types_algo.png":
                assert h <= 960, f"Trusted Types algo still includes intro prose/green note box: {(w, h)}"

        assert manifest.get(fname, {}).get("caption_stripped") is True, (
            f"Asset {fname} missing caption_stripped=True tight crop verification"
        )
        assert fname in manifest and manifest[fname].get("source_url"), f"Missing source attribution for {fname}"
