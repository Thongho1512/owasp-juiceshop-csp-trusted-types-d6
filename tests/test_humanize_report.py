from pathlib import Path
import re
import sys
import docx

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

FINAL_PATH = Path(__file__).resolve().parents[1] / "report" / "bao_cao_cuoi_ki_ho_ngoc_thai_thong.docx"


def test_academic_paper_removes_ai_tells_qa_and_preserves_verified_facts():
    doc = docx.Document(FINAL_PATH)
    non_toc_paras = [p for p in doc.paragraphs if not p.style.name.lower().startswith("toc")]
    toc_text = "\n".join(p.text for p in doc.paragraphs if p.style.name.lower().startswith("toc"))
    assert "1. GIỚI THIỆU" in toc_text and "7. KẾT LUẬN" in toc_text and "TÀI LIỆU THAM KHẢO" in toc_text
    for legacy_toc in ("CHƯƠNG 1", "I. GIỚI THIỆU", "v15.x", "Kịch bản vấn đáp", "PHỤ LỤC"):
        assert legacy_toc not in toc_text, f"Stale TOC entry found: {legacy_toc}"
    prose_text = "\n".join(p.text for p in non_toc_paras)
    for tbl in doc.tables:
        for row in tbl.rows:
            for cell in row.cells:
                prose_text += "\n" + cell.text

    for banned in (
        "bất lực trước",
        "gần như tê liệt",
        "Đóng góp Kỹ thuật Độc lập",
        "*(Bao gồm",
        "Đánh giá Định lượng Hiệu năng Toàn diện",
        "Bối cảnh và Thách thức An ninh Ứng dụng Web Hiện đại",
        "Hạn chế của Bài báo Q1",
        "Từ khóa:",
        "PHỤ LỤC",
        "Thưa Thầy",
        "64,28",
        "62,69",
    ):
        assert banned not in prose_text
    assert not re.search(r"(?im)^\s*\**Từ khóa\s*:", prose_text)

    for p in non_toc_paras:
        if p.style.name not in ("Front Center",):
            assert "—" not in p.text, f"Em dash found in paragraph: {p.text}"

    for fact in (
        "Weichselbaum",
        "Sabino",
        "Roth",
        "Kaleli",
        "Park",
        "EasyCSPeasy",
        "TrustyMon",
        "OWASP Juice Shop v20.2.0",
        "1.260",
        "3.528",
        "40",
        "20",
        "7,5%",
        "82,5%",
        "92,5%",
        "25,0%",
        "52,5%",
        "57,5%",
        "85,0%",
        "15,0%",
        "96,39%",
        "100,0%",
        "0,0%",
        "66,84",
        "46,87",
        "66,76",
        "100 ms",
        "inSanitizer",
        "DOMPurify v3.5.1",
        "HTML Sanitizer API",
        "run_pipeline.py",
        "d6_selection_trace.json",
        "LODO",
        "16,11%",
        "38fbd47c268969683f78a4994b005e6e4452052cd649c6df3ea229dfd7d74c7d",
        "10.1007/978-3-031-94455-0_15",
        "10.1145/3708821.3733889",
    ):
        assert fact in prose_text, f"Missing preserved fact: {fact}"

    h1_texts = [p.text.strip() for p in doc.paragraphs if p.style.name == "Heading 1"]
    h2_texts = [p.text.strip() for p in doc.paragraphs if p.style.name == "Heading 2"]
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
    assert "1.1. Bối cảnh và các công trình nền tảng" in h2_texts
    assert "4.1. Hiệu năng trên Dataset A và phân tích theo nhóm vector XSS" in h2_texts

    for p in non_toc_paras:
        for r in p.runs:
            if r.text.strip():
                assert r.font.name in (None, "Times New Roman"), f"Non-TNR font {r.font.name} in {p.text}"
    for tbl in doc.tables:
        for row in tbl.rows:
            for cell in row.cells:
                for p in cell.paragraphs:
                    for r in p.runs:
                        if r.text.strip():
                            assert r.font.name in (None, "Times New Roman")

    # Verify in-text [n] citations are covered by the 13 References
    ref_idx = next(i for i, p in enumerate(doc.paragraphs) if p.style.name == "Heading 1" and p.text.strip() == "TÀI LIỆU THAM KHẢO")
    body_only = "\n".join(p.text for p in doc.paragraphs[:ref_idx] if not p.style.name.lower().startswith("toc"))
    refs_only = "\n".join(p.text for p in doc.paragraphs[ref_idx + 1 :])
    cited = sorted({int(m) for m in re.findall(r"\[(\d+)\]", body_only)})
    defined = sorted({int(m) for m in re.findall(r"^\[(\d+)\]", refs_only, re.MULTILINE)})
    assert cited == defined == list(range(1, 14))

    assert len(doc.sections) == 2
    assert sum(1 for p in doc.paragraphs if "w:drawing" in p._p.xml) == 8
    assert sum(1 for p in doc.paragraphs if p.style.name == "Caption Custom") == 12
