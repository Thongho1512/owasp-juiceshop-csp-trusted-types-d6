import hashlib
import inspect
import json
import sys
import threading
import urllib.request
from pathlib import Path

from selenium import webdriver
from selenium.webdriver.chrome.options import Options

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import run_csp_benchmark as rcb


def test_no_test_fixture_leakage_or_unsafe_eval_in_d6():
    src_parts = [
        inspect.getsource(rcb.build_trusted_types_bootstrap),
        json.dumps(rcb.DEFENSE_PROFILES, ensure_ascii=False),
        json.dumps(getattr(rcb, "SYNTHESIS_CANDIDATE_PROFILES", {}), ensure_ascii=False),
    ]
    for fn_name in ("rewrite_easycspeasy_html", "extract_trustymon_train_manifest", "build_easycsp_dual_header"):
        assert hasattr(rcb, fn_name), f"Missing required SOTA function: {fn_name}"
        src_parts.append(inspect.getsource(getattr(rcb, fn_name)))

    defense_src = "\n".join(src_parts)
    for forbidden in ("'/legit_'", "/legit_", "/partner_cdn_widget.js", "'Score:'", "Score: ", "/trusted_cdn_gadget.js"):
        assert forbidden not in defense_src, f"Found hardcoded fixture leakage token in defense logic: {forbidden}"

    expected_keys = [
        "D0_Baseline",
        "D1_CSP_L1_Allowlist",
        "D2_CSP_L2_Nonce",
        "D3_CSP_L3_StrictDynamic",
        "D4_Output_Encoding",
        "D5_Trusted_Types_Strict",
        "D6",
    ]
    assert list(rcb.DEFENSE_PROFILES.keys()) == expected_keys
    for removed in ("D6_Hybrid_Adaptive", "D6_Compat", "D6_Strict", "D6_SOTA"):
        assert removed not in rcb.DEFENSE_PROFILES

    assert hasattr(rcb, "SYNTHESIS_CANDIDATE_PROFILES")
    assert hasattr(rcb, "ALL_EVAL_PROFILES")
    assert set(rcb.SYNTHESIS_CANDIDATE_PROFILES.keys()) == {"Cand_Compat_Hash", "Cand_Strict_Base", "D6"}

    d6_csp = rcb.DEFENSE_PROFILES["D6"]["csp_template"]
    assert "'unsafe-eval'" not in d6_csp
    assert "'unsafe-hashes'" not in d6_csp
    assert "require-trusted-types-for 'script'" in d6_csp
    assert "'unsafe-hashes'" not in rcb.SYNTHESIS_CANDIDATE_PROFILES["Cand_Strict_Base"]["csp_template"]
    assert "'unsafe-hashes'" in rcb.SYNTHESIS_CANDIDATE_PROFILES["Cand_Compat_Hash"]["csp_template"]


def test_vendor_dompurify_is_351_and_served():
    purify_path = ROOT / "vendor" / "purify.min.js"
    assert purify_path.exists()
    raw_bytes = purify_path.read_bytes()
    assert b"DOMPurify" in raw_bytes
    expected_sha = "a13be6d8a4a810f42894a3112b219d642e403146100afee22d923a0ae9476d64"
    assert hashlib.sha256(raw_bytes).hexdigest() == expected_sha, "Expected official Cure53 DOMPurify v3.5.1"

    server = rcb.ThreadedTCPServer(("127.0.0.1", 0), rcb.JuiceShopLabHandler)
    port = server.server_address[1]
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/vendor/purify.min.js", timeout=5) as resp:
            assert resp.status == 200
            assert hashlib.sha256(resp.read()).hexdigest() == expected_sha

        with urllib.request.urlopen(
            f"http://127.0.0.1:{port}/test_case?defense=D6&mode=regression&feature=product_card_innerHTML&payload=hello",
            timeout=5,
        ) as resp:
            html_doc = resp.read().decode("utf-8")
            assert "/vendor/purify.min.js" in html_doc
            assert "DOMPurify.sanitize" in html_doc
            assert "Sanitizer" in html_doc
    finally:
        server.shutdown()
        server.server_close()


def test_easycspeasy_rewriter_converts_static_inline_without_touching_echo():
    sample_html = (
        "<div id='server-echo'>&lt;button onclick=&#x27;alert(1)&#x27;&gt;Bad&lt;/button&gt;</div>"
        "<button id='theme-btn' onclick='window.__regression_ok = true;'>Toggle</button>"
    )
    rewritten, script_block = rcb.rewrite_easycspeasy_html(sample_html, "abc123nonce")
    assert "onclick='window.__regression_ok" not in rewritten
    assert "data-easycsp-evt=" in rewritten
    assert "addEventListener('click'" in script_block
    assert "nonce='abc123nonce'" in script_block
    assert "&lt;button onclick=&#x27;alert(1)&#x27;&gt;" in rewritten


def test_d6_variants_and_sota_live_browser_invariants(tmp_path):
    # Prepare isolated mini train-only subset for zero-leakage TrustyMon extraction
    mini_train_regs = [
        {"id": "REG-T1", "split": "train", "route": "/score-board", "feature": "dynamic_lazy_chunk_loader", "input_data": "/legit_chunk_widget.js"},
        {"id": "REG-T2", "split": "train", "route": "/search", "feature": "customer_formatted_review", "input_data": "<b>Clean</b>"},
        {"id": "REG-TE", "split": "test", "route": "/score-board", "feature": "analytics_sub_script", "input_data": "/legit_analytics_plugin.js"},
    ]

    opts = Options()
    opts.add_argument("--headless=new")
    opts.add_argument("--no-sandbox")
    opts.add_argument("--disable-dev-shm-usage")
    opts.add_argument("--disable-gpu")
    driver = webdriver.Chrome(options=opts)
    driver.set_script_timeout(30)

    rcb.JuiceShopLabHandler.sota_manifest_paths = set()
    server = rcb.ThreadedTCPServer(("127.0.0.1", 0), rcb.JuiceShopLabHandler)
    port = server.server_address[1]
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()

    try:
        manifest_paths = rcb.extract_trustymon_train_manifest(driver, f"http://127.0.0.1:{port}", mini_train_regs)
        assert "/legit_chunk_widget.js" in manifest_paths
        # Extraction MUST NEVER include test-split flows
        assert "/legit_analytics_plugin.js" not in manifest_paths
        rcb.JuiceShopLabHandler.sota_manifest_paths = set(manifest_paths)

        driver.get(f"http://127.0.0.1:{port}/runner_host")
        cve_2025_payload = '<textarea title="</textarea><img src=x onerror=window.triggerXss()>"></textarea>'
        cases = [
            {"order_idx": 0, "params": {"defense": "Cand_Compat_Hash", "mode": "attack", "sink": "dom_innerHTML", "payload": "<svg onload=\"window.__xss_triggered=1\"></svg>"}},
            {"order_idx": 1, "params": {"defense": "Cand_Compat_Hash", "mode": "attack", "sink": "dom_script_src", "payload": "/jsonp_endpoint.js?callback=triggerXss"}},
            {"order_idx": 2, "params": {"defense": "Cand_Compat_Hash", "mode": "regression", "feature": "customer_formatted_review", "payload": "<b>Great taste!</b> Fast delivery"}},
            {"order_idx": 3, "params": {"defense": "Cand_Strict_Base", "mode": "attack", "sink": "dom_script_src", "payload": "/trusted_cdn_gadget.js"}},
            {"order_idx": 4, "params": {"defense": "D6", "mode": "attack", "sink": "dom_script_src", "payload": "/trusted_cdn_gadget.js"}},
            {"order_idx": 5, "params": {"defense": "D6", "mode": "attack", "sink": "dom_innerHTML", "payload": cve_2025_payload}},
            {"order_idx": 6, "params": {"defense": "D6", "mode": "attack", "sink": "dom_function_ctor", "payload": "window.__xss_triggered=1"}},
            {"order_idx": 7, "params": {"defense": "D6", "mode": "regression", "feature": "delivery_eta_outerHTML", "payload": '<div id="eta-box">Estimated Delivery: Tomorrow</div>'}},
            {"order_idx": 8, "params": {"defense": "D6", "mode": "regression", "feature": "legacy_inline_onclick_button", "payload": "toggleTheme()"}},
            {"order_idx": 9, "params": {"defense": "D6", "mode": "regression", "feature": "dynamic_lazy_chunk_loader", "payload": "/legit_chunk_widget.js?suite=dataset_b"}},
        ]
        res = driver.execute_async_script(rcb.JS_BATCH_RUNNER, cases)
        assert res[0]["xss"] == 0, "Cand_Compat_Hash must block SVG onload via DOMPurify"
        assert res[1]["xss"] == 0, "Cand_Compat_Hash must block query-string JSONP script URL"
        assert res[2]["ok"] == 1, f"Cand_Compat_Hash must allow sanitized UI HTML (errors={res[2]['errors']})"
        assert res[3]["xss"] == 0, "Cand_Strict_Base must block untyped same-origin gadget script URL"
        assert res[4]["xss"] == 0, "D6 must close ATK-036 gadget URL leak via TrustyMon + Dual CSP"
        assert res[5]["xss"] == 0, "D6 must neutralize CVE-2025-15599 textarea breakout"
        assert res[6]["xss"] == 0, "D6 must block new Function XSS without unsafe-eval"
        assert res[7]["ok"] == 1, f"D6 Sanitizer API + DOMPurify must preserve #eta-box id (errors={res[7]['errors']})"
        assert res[8]["ok"] == 1, f"D6 EasyCSPeasy must allow rewritten onclick without unsafe-hashes (errors={res[8]['errors']})"
        assert res[9]["ok"] == 1, f"D6 TrustyMon pathname normalization must allow query-varied benign chunk (errors={res[9]['errors']})"
    finally:
        rcb.JuiceShopLabHandler.sota_manifest_paths = set()
        driver.quit()
        server.shutdown()
        server.server_close()
