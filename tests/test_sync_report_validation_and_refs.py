from pathlib import Path
import re
import docx

ROOT = Path(__file__).resolve().parents[1]
MD_PATH = ROOT / "report" / "bao_cao_cuoi_ki_ho_ngoc_thai_thong.md"
DOCX_PATH = ROOT / "report" / "bao_cao_cuoi_ki_ho_ngoc_thai_thong.docx"

CORE_DOIS = (
    "10.1145/2976749.2978363",
    "10.14722/ndss.2020.23046",
    "10.1007/978-3-031-94455-0_15",
    "10.1145/3708821.3733889",
    "10.14722/ndss.2026.231467",
)


def _assert_imrad_paper_facts(text: str) -> None:
    for banned in ("B. Raykwok", "Assal", "10.1093/cybsec/tyaf005", "Saltzer", "N. Santos", "Từ khóa:", "PHỤ LỤC", "Thưa Thầy", "D6_Compat", "D6_Strict", "D6_SOTA", "64.28", "64,28", "62.69", "62,69"):
        assert banned not in text, f"Unexpected legacy/unverified token: {banned}"
    assert not re.search(r"(?im)^\s*\**Từ khóa\s*:", text)
    for required in (
        "L. Weichselbaum",
        "A. Janc",
        "L. Bauer",
        "L. Jia",
        "run_pipeline.py",
        "d6_selection_trace.json",
        "1.260",
        "3.528",
        "66,84",
        "64,35",
        "69,10",
        "66,76",
        "16,11%",
        "97,25%",
        "LODO",
        "Selenium",
        "DOMPurify v3.5.1",
        "HTML Sanitizer API",
        "EasyCSPeasy",
        "TrustyMon",
        "Dataset B",
        "Dataset C",
        "https://github.com/Thongho1512/owasp-juiceshop-csp-trusted-types-d6",
    ):
        assert required in text, f"Missing required fact: {required}"
    for doi in CORE_DOIS:
        assert doi in text, f"Missing verified DOI: {doi}"


def test_markdown_report_has_verified_dois_imrad_and_dec15_metrics():
    text = MD_PATH.read_text(encoding="utf-8")
    _assert_imrad_paper_facts(text)
    assert "—" not in text
    body, refs = text.split("# TÀI LIỆU THAM KHẢO")
    cited = sorted({int(m) for m in re.findall(r"\[(\d+)\]", body)})
    defined = sorted({int(m) for m in re.findall(r"^\[(\d+)\]", refs, re.MULTILINE)})
    assert cited == defined == list(range(1, 14))


def test_docx_report_has_verified_dois_imrad_tables_and_tnr_styles():
    doc = docx.Document(DOCX_PATH)
    non_toc_paras = [p for p in doc.paragraphs if not p.style.name.lower().startswith("toc")]
    toc_paras = [p for p in doc.paragraphs if p.style.name.lower().startswith("toc")]
    toc_text = "\n".join(p.text for p in toc_paras)
    assert "1. GIỚI THIỆU" in toc_text and "7. KẾT LUẬN" in toc_text and "TÀI LIỆU THAM KHẢO" in toc_text
    for legacy_toc in ("CHƯƠNG 1", "I. GIỚI THIỆU", "v15.x", "Kịch bản vấn đáp", "PHỤ LỤC"):
        assert legacy_toc not in toc_text, f"Stale TOC entry found: {legacy_toc}"

    all_text = "\n".join(p.text for p in doc.paragraphs)
    for tbl in doc.tables:
        for row in tbl.rows:
            for cell in row.cells:
                all_text += "\n" + cell.text

    _assert_imrad_paper_facts(all_text)
    h1_texts = [p.text.strip() for p in doc.paragraphs if p.style.name == "Heading 1"]
    assert h1_texts == [
        "1. GIỚI THIỆU",
        "2. MỤC TIÊU NGHIÊN CỨU",
        "3. DỮ LIỆU VÀ PHƯƠNG PHÁP",
        "4. KẾT QUẢ THỰC NGHIỆM",
        "5. THẢO LUẬN",
        "6. GIỚI HẠN CỦA NGHIÊN CỨU",
        "7. KẾT LUẬN",
        "TÀI LIỆU THAM KHẢO",
    ]
    assert any("4.4." in p.text and p.style.name == "Heading 2" for p in doc.paragraphs)
    assert any("TÀI LIỆU THAM KHẢO" == p.text.strip() and p.style.name == "Heading 1" for p in doc.paragraphs)

    for p in non_toc_paras:
        if p.style.name not in ("Front Center",):
            assert "—" not in p.text, f"Em dash found in paragraph: {p.text}"
        for r in p.runs:
            if r.text.strip():
                assert r.font.name in (None, "Times New Roman"), f"Non-TNR font {r.font.name} in {p.text}"


def test_docx_xml_enforces_times_new_roman_in_theme_styles_and_toc():
    import xml.etree.ElementTree as ET
    import zipfile

    W_NS = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
    A_NS = "http://schemas.openxmlformats.org/drawingml/2006/main"

    with zipfile.ZipFile(DOCX_PATH) as z:
        t_root = ET.fromstring(z.read("word/theme/theme1.xml"))
        for tag in ("majorFont", "minorFont"):
            for el in t_root.iter(f"{{{A_NS}}}{tag}"):
                latin = el.find(f"{{{A_NS}}}latin")
                assert latin is not None and latin.get("typeface") == "Times New Roman"

        s_root = ET.fromstring(z.read("word/styles.xml"))
        dd = s_root.find(f"{{{W_NS}}}docDefaults")
        assert dd is not None
        for rf in dd.iter(f"{{{W_NS}}}rFonts"):
            assert not any(k.endswith("Theme") or k.endswith("theme") for k in rf.attrib)
            assert rf.get(f"{{{W_NS}}}ascii") == "Times New Roman"

        d_root = ET.fromstring(z.read("word/document.xml"))
        for rf in d_root.iter(f"{{{W_NS}}}rFonts"):
            assert not any(k.endswith("Theme") or k.endswith("theme") for k in rf.attrib), f"Theme font override left in document.xml: {rf.attrib}"
            for attr in ("ascii", "hAnsi", "cs", "eastAsia"):
                val = rf.get(f"{{{W_NS}}}{attr}")
                if val:
                    assert val == "Times New Roman", f"Non-TNR font in document.xml: {attr}={val}"
