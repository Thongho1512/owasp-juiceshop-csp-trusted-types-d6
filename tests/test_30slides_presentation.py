from pathlib import Path
import sys
import pptx
from pptx.enum.shapes import MSO_SHAPE_TYPE

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))


def _all_slide_text(slide) -> str:
    parts = []
    for sh in slide.shapes:
        if sh.has_text_frame:
            parts.append(sh.text_frame.text)
        if sh.has_table:
            for row in sh.table.rows:
                for cell in row.cells:
                    parts.append(cell.text)
    return "\n".join(parts)


def test_academic_table_xml_and_slides_1_to_14(tmp_path):
    import generate_30slides_presentation as gp30

    prs = pptx.Presentation()
    prs.slide_width = pptx.util.Inches(13.333)
    prs.slide_height = pptx.util.Inches(7.5)
    blank = prs.slide_layouts[6]

    metrics = gp30.load_metrics()
    charts = gp30.ensure_charts()
    gp30.build_slides_1_to_14(prs, blank, metrics, charts)

    assert len(prs.slides) == 14

    s1_txt = _all_slide_text(prs.slides[0])
    assert "HUTECH" not in s1_txt.upper()
    assert "TÀI NGUYÊN VÀ MÔI TRƯỜNG" in s1_txt.upper()
    assert "D6" in s1_txt

    s3_tables = [sh.table for sh in prs.slides[2].shapes if sh.has_table]
    assert len(s3_tables) == 1
    _assert_academic_3line_table_xml(s3_tables[0])

    # Level-1 bullets on Slide 4 must have DrawingML hanging/left indent marL
    s4_pprs = [
        p._p.pPr for sh in prs.slides[3].shapes if sh.has_text_frame
        for p in sh.text_frame.paragraphs if p.level == 1
    ]
    assert s4_pprs and all(ppr is not None and ppr.get("marL") is not None for ppr in s4_pprs)

    for idx in (1, 8, 9, 10, 11):
        pics = [sh for sh in prs.slides[idx].shapes if sh.shape_type == MSO_SHAPE_TYPE.PICTURE]
        assert len(pics) == 1, f"Slide {idx + 1} expected 1 picture, got {len(pics)}"
        pic = pics[0]
        assert pic.left >= 0 and pic.top >= 0
        assert pic.left + pic.width <= prs.slide_width
        assert pic.top + pic.height <= prs.slide_height


def _assert_academic_3line_table_xml(table) -> None:
    ns_a = "{http://schemas.openxmlformats.org/drawingml/2006/main}"
    for r_idx, row in enumerate(table.rows):
        for cell in row.cells:
            tcPr = cell._tc.tcPr
            assert tcPr is not None
            tags = [ch.tag.replace(ns_a, "") for ch in tcPr]
            assert tags[:4] == ["lnL", "lnR", "lnT", "lnB"], f"Invalid tcPr child order at row {r_idx}: {tags}"
            assert tcPr.find(f"{ns_a}lnL/{ns_a}noFill") is not None
            assert tcPr.find(f"{ns_a}lnR/{ns_a}noFill") is not None


def test_full_30_slides_structure_metrics_and_bounds(tmp_path):
    from PIL import Image
    import generate_30slides_presentation as gp30

    out_file = tmp_path / "test_30slides.pptx"
    gp30.build_30slides_presentation(str(out_file))
    assert out_file.exists()

    prs = pptx.Presentation(str(out_file))
    assert len(prs.slides) == 30

    chart_paths = gp30.ensure_charts()
    slide_to_chart = {
        1: "s02", 8: "s09", 9: "s10", 10: "s11", 11: "s12",
        15: "s16", 16: "s17", 17: "s18", 18: "s19", 19: "s20",
        20: "s21", 21: "s22", 22: "s23", 23: "s24", 24: "s25",
    }
    total_pics = 0
    all_texts = []
    for idx, slide in enumerate(prs.slides):
        pics = [sh for sh in slide.shapes if sh.shape_type == MSO_SHAPE_TYPE.PICTURE]
        total_pics += len(pics)
        if idx in slide_to_chart:
            assert len(pics) == 1, f"Slide {idx + 1} should have 1 picture"
            with Image.open(chart_paths[slide_to_chart[idx]]) as im:
                nat_ratio = im.size[0] / im.size[1]
            pic = pics[0]
            box_ratio = pic.width / pic.height
            assert abs(nat_ratio - box_ratio) < 0.03, f"Slide {idx + 1} aspect distortion: {nat_ratio:.3f} vs {box_ratio:.3f}"
        else:
            assert len(pics) == 0, f"Slide {idx + 1} should have 0 pictures"

        for sh in slide.shapes:
            assert sh.left >= -1000 and sh.top >= -1000
            assert sh.left + sh.width <= prs.slide_width + 1000
            assert sh.top + sh.height <= prs.slide_height + 1000
            if 1 <= idx <= 28 and sh.has_text_frame and sh.text_frame.text.strip() != str(idx + 1):
                assert sh.top + sh.height <= pptx.util.Inches(6.95), f"Slide {idx + 1} shape encroaches footer: {sh.text_frame.text[:40]!r}"

        all_texts.append(_all_slide_text(slide))

    assert total_pics == 15
    joined = "\n".join(all_texts)
    assert "HUTECH" not in joined.upper()
    for required_fact in ("100.0%", "16.11%", "97.25%", "66.76", "3/3", "3.528", "Sabino", "v20.2.0", "Apache-2.0"):
        assert required_fact in joined, f"Missing verified fact: {required_fact}"

    # Slide 22 (idx 21): accurate leak counts (never inverted 0/5, 0/11, 0/7)
    s22_txt = all_texts[21]
    for bad in ("lọt 0/5", "lọt 0/11", "lọt 0/7"):
        assert bad not in s22_txt, f"Inverted leak count on Slide 22: {bad}"
    for good in ("lọt 5/5", "lọt 11/11", "lọt 7/7"):
        assert good in s22_txt, f"Missing accurate leak count on Slide 22: {good}"

    # Slide 23 (idx 22): accurate D3 vs D5 regression attribution (REG-015 vs D3, REG-006 vs D5)
    assert "REG-002, 011, 013, 015" in all_texts[22]

    # Slide 15 (idx 14): 7-config table + valid OOXML 3-line border ordering
    s15_tables = [sh.table for sh in prs.slides[14].shapes if sh.has_table]
    assert len(s15_tables) == 1 and len(s15_tables[0].rows) == 8
    _assert_academic_3line_table_xml(s15_tables[0])

    s30_txt = all_texts[29]
    assert "Trân trọng cảm ơn" in s30_txt
    assert "30" in s30_txt

