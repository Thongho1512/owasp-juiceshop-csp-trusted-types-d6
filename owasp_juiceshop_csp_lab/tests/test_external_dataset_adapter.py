import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from external_dataset_adapter import infer_sink_from_vector, main, process_external_dataset


def test_infer_sink_maps_schemes_and_js_sinks():
    assert infer_sink_from_vector("javascript:alert(1)") == "dom_anchor_href"
    assert infer_sink_from_vector("alert(document.domain)", "dom_eval_sink") == "dom_eval_sink"
    assert infer_sink_from_vector("<svg onload=alert(1)>") == "dom_innerHTML"


def test_infer_sink_handles_explicit_js_sinks_and_whitespace():
    assert infer_sink_from_vector("  JavaScript:confirm(1) ") == "dom_anchor_href"
    assert infer_sink_from_vector("document.write('<img src=x>')") == "dom_document_write"
    assert infer_sink_from_vector("eval('alert(1)')") == "dom_eval_sink"
    assert infer_sink_from_vector("setTimeout('alert(1)', 0)") == "dom_setTimeout_string"
    assert infer_sink_from_vector("<script src=//evil.example/x.js></script>") == "server_template_html"
    assert infer_sink_from_vector("/cdn_angular_gadget.js") == "dom_script_src"
    assert infer_sink_from_vector("data:text/javascript,alert(1)") == "dom_script_src"


def test_process_external_dataset_dedups_and_blocks_cross_overlap(tmp_path):
    ref_path = tmp_path / "ref.json"
    ref_path.write_text(json.dumps({
        "attacks": [{"id": "ATK-001", "route": "/profile", "category": "Reflected_XSS", "sink": "server_template_html", "vector": "<script>window.__xss_triggered=1;</script>", "split": "train", "desc": "x", "canonical_signature": "dummy"}],
        "regressions": []
    }), encoding="utf-8")
    raw_path = tmp_path / "raw.json"
    raw_path.write_text(json.dumps({
        "manifest": {"dataset_name": "ext"},
        "raw_attacks": [
            {"id": "E-1", "route": "/profile", "category": "Reflected_XSS", "sink": "server_template_html", "vector": "<script>window.__xss_triggered=1;</script>", "split": "test", "desc": "overlap"},
            {"id": "E-2", "route": "/search", "category": "DOM_HTML_Sink", "sink": "dom_innerHTML", "vector": "<details open ontoggle=alert(1)>", "split": "test", "desc": "new"},
            {"id": "E-3", "route": "/search", "category": "DOM_HTML_Sink", "sink": "dom_innerHTML", "vector": "  <DETAILS open ontoggle=alert(1)> ", "split": "test", "desc": "dup"}
        ],
        "raw_regressions": []
    }), encoding="utf-8")
    out_path = tmp_path / "out.json"
    report = process_external_dataset(str(raw_path), str(out_path), str(ref_path))
    out_data = json.loads(out_path.read_text(encoding="utf-8"))
    assert report["cross_overlap_removed"] == 1
    assert report["internal_duplicates_removed"] == 1
    assert len(out_data["attacks"]) == 1
    assert out_data["attacks"][0]["id"] == "E-2"


def test_process_external_dataset_infers_missing_or_auto_sink_and_blocks_cross_route_overlap(tmp_path):
    ref_path = tmp_path / "ref.json"
    ref_path.write_text(json.dumps({
        "attacks": [
            {
                "id": "ATK-001",
                "route": "/profile",
                "category": "Reflected_XSS",
                "sink": "server_template_html",
                "vector": "<img src=x onerror=alert(1)>",
                "split": "train",
                "desc": "ref",
            }
        ],
        "regressions": [],
    }), encoding="utf-8")

    raw_path = tmp_path / "raw.json"
    raw_path.write_text(json.dumps({
        "manifest": {"dataset_name": "ext-edge"},
        "raw_attacks": [
            {
                "id": "E-10",
                "route": "/redirect",
                "category": "DOM_JS_Sink",
                "vector": "javascript:alert(9)",
                "split": "test",
                "desc": "omitted sink",
            },
            {
                "id": "E-11",
                "route": "/search",
                "category": "DOM_HTML_Sink",
                "sink": "auto",
                "vector": "<svg onload=alert(9)>",
                "split": "test",
                "desc": "auto sink",
            },
            {
                "id": "E-12",
                "route": "/feedback",
                "category": "Stored_XSS",
                "sink": "server_stored_html",
                "vector": "  <IMG  src=x   onerror=alert(1)> ",
                "split": "test",
                "desc": "same vector on different route and sink",
            },
        ],
    }), encoding="utf-8")

    out_path = tmp_path / "nested" / "out.json"
    report = process_external_dataset(str(raw_path), str(out_path), str(ref_path))
    out_data = json.loads(out_path.read_text(encoding="utf-8"))

    assert report["cross_overlap_removed"] == 1
    assert report["internal_duplicates_removed"] == 0
    assert [a["id"] for a in out_data["attacks"]] == ["E-10", "E-11"]
    assert out_data["attacks"][0]["sink"] == "dom_anchor_href"
    assert out_data["attacks"][1]["sink"] == "dom_innerHTML"
    assert out_data["regressions"] == []
    assert out_data["manifest"]["dataset_name"] == "ext-edge"
    assert len(out_data["sha256_checksum"]) == 64
    assert out_data["adapter_report"]["cross_overlap_removed"] == 1


def test_process_external_dataset_rejects_empty_raw_attacks(tmp_path):
    raw_path = tmp_path / "empty.json"
    raw_path.write_text(json.dumps({
        "manifest": {"dataset_name": "empty"},
        "raw_attacks": [],
        "raw_regressions": [],
    }), encoding="utf-8")

    with pytest.raises(ValueError, match="raw_attacks"):
        process_external_dataset(str(raw_path), str(tmp_path / "out.json"))


def test_process_external_dataset_preserves_regressions_and_cli_works(tmp_path, monkeypatch):
    raw_path = tmp_path / "raw.json"
    raw_path.write_text(json.dumps({
        "manifest": {"dataset_name": "cli-ext"},
        "raw_attacks": [
            {
                "id": "E-20",
                "route": "/search",
                "category": "DOM_HTML_Sink",
                "sink": "dom_innerHTML",
                "vector": "<marquee onstart=alert(1)>",
                "split": "test",
                "desc": "attack",
            }
        ],
        "raw_regressions": [
            {
                "id": "REG-E1",
                "route": "/search",
                "category": "UI_DOM_Render",
                "feature": "product_card_innerHTML",
                "input_data": "apple juice",
                "split": "test",
                "desc": "normal search",
            }
        ],
    }), encoding="utf-8")
    out_path = tmp_path / "cli_out.json"

    monkeypatch.setattr(
        sys,
        "argv",
        ["external_dataset_adapter.py", "--input", str(raw_path), "--output", str(out_path)],
    )
    main()

    out_data = json.loads(out_path.read_text(encoding="utf-8"))
    assert len(out_data["attacks"]) == 1
    assert len(out_data["regressions"]) == 1
    assert "canonical_signature" in out_data["regressions"][0]
    assert out_data["adapter_report"]["cross_overlap_removed"] == 0
