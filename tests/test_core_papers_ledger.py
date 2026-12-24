import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
JSON_PATH = ROOT / "docs" / "verified_references_report.json"
MD_PATH = ROOT / "docs" / "verified_references_report.md"


def test_strict_five_core_papers_ledger_and_markdown():
    data = json.loads(JSON_PATH.read_text(encoding="utf-8"))
    core = data.get("core_papers", [])
    assert len(core) == 5, f"Expected strictly 5 curated SOTA papers, got {len(core)}"

    dois = [p.get("doi") for p in core]
    assert "10.1145/2976749.2978363" in dois
    assert "10.14722/ndss.2026.231467" in dois
    assert "10.1007/978-3-031-94455-0_15" in dois
    assert "10.1145/3708821.3733889" in dois
    urls = " ".join(p.get("url", "") for p in core)
    assert "usenixsecurity24/presentation/roth" in urls
    assert "10.1093/cybsec/tyaf005" not in str(dois)

    for paper in core:
        assert paper["verified"] is True
        assert paper.get("is_preprint", False) is False
        assert paper.get("evidence_notes"), f"Missing verified evidence_notes for {paper['id']}"

    standards = data.get("technical_standards", [])
    std_names = " ".join(s["title"] for s in standards)
    for kw in ("Content Security Policy Level 3", "Trusted Types", "HTML Sanitizer API", "DOMPurify 3.5.1", "Juice Shop", "RAIL"):
        assert kw in std_names

    md = MD_PATH.read_text(encoding="utf-8")
    assert "5-Paper Curated SOTA Core" in md
    assert "B. Raykwok" not in md
    assert "10.1093/cybsec/tyaf005" not in md
    for doi in ("10.1145/2976749.2978363", "10.14722/ndss.2026.231467", "10.1007/978-3-031-94455-0_15", "10.1145/3708821.3733889"):
        assert doi in md
    assert "BLOCKED_ANTIBOT" not in md.split("## 2.")[0]
