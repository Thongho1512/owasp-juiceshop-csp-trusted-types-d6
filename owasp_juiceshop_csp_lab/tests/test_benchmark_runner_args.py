import json
import sys
import threading
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import run_csp_benchmark as rcb


def test_load_processed_dataset_accepts_custom_path_and_empty_regressions(tmp_path):
    ds = tmp_path / "ext.json"
    ds.write_text(json.dumps({
        "sha256_checksum": "abc123",
        "attacks": [{"id": "E-1", "route": "/search", "category": "DOM_HTML_Sink", "sink": "dom_innerHTML", "vector": "<img src=x onerror=alert(1)>", "split": "test"}],
        "regressions": []
    }), encoding="utf-8")
    attacks, regs, checksum = rcb.load_processed_benchmark_dataset(str(ds))
    assert len(attacks) == 1
    assert regs == []
    assert checksum == "abc123"


def test_harness_hooks_alert_confirm_prompt():
    html_out = rcb.build_harness_script("testnonce", "")
    assert "window.alert" in html_out
    assert "window.confirm" in html_out
    assert "window.prompt" in html_out
    assert "window.__xss_triggered = 1" in html_out


def test_harness_propagates_xss_to_same_origin_parent():
    html_out = rcb.build_harness_script("testnonce", "")
    assert "window.parent.__xss_triggered" in html_out


def test_gadget_endpoints_propagate_to_parent():
    server = rcb.ThreadedTCPServer(("127.0.0.1", 0), rcb.JuiceShopLabHandler)
    port = server.server_address[1]
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    try:
        for ep in ("/cdn_angular_gadget.js", "/trusted_cdn_gadget.js"):
            with urllib.request.urlopen(f"http://127.0.0.1:{port}{ep}", timeout=5) as resp:
                js = resp.read().decode("utf-8")
                assert "window.__xss_triggered = 1;" in js
                assert "window.parent.__xss_triggered = 1;" in js
    finally:
        server.shutdown()
        server.server_close()


def test_parse_args_and_output_paths_defaults_and_prefix():
    default_args = rcb.parse_args([])
    assert default_args.dataset is None
    assert default_args.output_prefix == ""

    custom_args = rcb.parse_args(["--dataset", "ext.json", "--output-prefix", "dataset_b_"])
    assert custom_args.dataset == "ext.json"
    assert custom_args.output_prefix == "dataset_b_"

    csv_default, summary_default = rcb.get_output_paths("")
    assert csv_default.endswith("juiceshop_csp_experimental_results.csv")
    assert summary_default.endswith("summary_metrics.json")

    csv_pref, summary_pref = rcb.get_output_paths("dataset_b_")
    assert csv_pref.endswith("dataset_b_experimental_results.csv")
    assert summary_pref.endswith("dataset_b_summary_metrics.json")


def test_compute_summary_metrics_handles_empty_regressions_and_empty_test_split():
    seeds = [42, 100, 2026]
    rows = []
    for seed in seeds:
        for def_key in rcb.DEFENSE_PROFILES:
            rows.append({
                "seed": seed,
                "defense": def_key,
                "case_type": "attack",
                "case_id": "E-1",
                "split": "train",
                "route": "/search",
                "category": "DOM_HTML_Sink",
                "sink_or_feature": "dom_innerHTML",
                "blocked": 1 if def_key != "D0_Baseline" else 0,
                "breakage": 0,
                "violation_reports": 1,
                "runtime_errors": 0,
                "latency_ms": 5.0,
            })

    summary = rcb.compute_summary_metrics(rows, seeds)
    d0 = summary["D0_Baseline"]
    assert d0["breakage_count"] == "0/0"
    assert d0["breakage_rate_mean_pct"] is None
    assert d0["f1_security_utility_pct"] is None
    assert d0["test_split_blocked_rate_pct"] is None
    # Verify formatting lines do not fail on None
    formatted = rcb.format_summary_line(d0)
    assert "N/A" in formatted


def test_runner_host_hooks_top_dialogs_and_tracks_frame_cid():
    server = rcb.ThreadedTCPServer(("127.0.0.1", 0), rcb.JuiceShopLabHandler)
    port = server.server_address[1]
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/runner_host", timeout=5) as resp:
            runner_html = resp.read().decode("utf-8")
        assert "window.alert" in runner_html
        assert "window.confirm" in runner_html
        assert "window.prompt" in runner_html
        assert "__frame_map" in runner_html
        assert "_cid" in rcb.JS_BATCH_RUNNER
    finally:
        server.shutdown()
        server.server_close()
