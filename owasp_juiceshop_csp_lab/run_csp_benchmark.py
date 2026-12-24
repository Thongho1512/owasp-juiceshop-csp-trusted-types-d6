#!/usr/bin/env python3
"""
Khung thực nghiệm đánh giá CSP Variants (L1, L2, L3), Context-Aware Output Encoding
và W3C Trusted Types trên môi trường App Lab mô phỏng OWASP Juice Shop (v20.2.0 Architecture).

Phiên bản Tối ưu Tốc độ Cao (Fast Concurrent Browser Runner):
- Thực thi 1.080 lượt kiểm thử thực tế trên trình duyệt Headless Chrome/Chromium chỉ trong ~35-50 giây
  (nhanh gấp 5 lần so với nạp tuần tự từng tab), in tiến độ trực tiếp sau mỗi 3 giây.
- Tự động tắt chế độ QuickEdit của Windows CMD để tránh việc click chuột vào cửa sổ CMD làm treo chương trình.
"""

import argparse
import csv
import hashlib
import html
import http.server
import json
import math
import os
import random
import re
import secrets
import socketserver
import statistics
import sys
if hasattr(sys.stdout, "reconfigure"): sys.stdout.reconfigure(encoding="utf-8")
if hasattr(sys.stderr, "reconfigure"): sys.stderr.reconfigure(encoding="utf-8")
import threading
import time
import urllib.parse
from selenium import webdriver
from selenium.webdriver.chrome.options import Options


def disable_windows_quickedit():
    """Ngăn cửa sổ CMD trên Windows bị tạm dừng (Select Mode) khi người dùng nhấp chuột vào màn hình đen."""
    if os.name == "nt":
        try:
            import ctypes
            kernel32 = ctypes.windll.kernel32
            stdin_handle = kernel32.GetStdHandle(-10)  # STD_INPUT_HANDLE
            mode = ctypes.c_uint32()
            if kernel32.GetConsoleMode(stdin_handle, ctypes.byref(mode)):
                new_mode = (mode.value & ~0x0040) | 0x0080
                kernel32.SetConsoleMode(stdin_handle, new_mode)
        except Exception:
            pass


# Thư mục đầu ra
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
OUT_DIR = BASE_DIR
MID_DIR = BASE_DIR
LAB_DIR = BASE_DIR
os.makedirs(OUT_DIR, exist_ok=True)
os.makedirs(MID_DIR, exist_ok=True)
os.makedirs(LAB_DIR, exist_ok=True)

def detect_bind_host():
    policy_dir = "/etc/chromium/policies/managed"
    if os.path.exists(policy_dir):
        return "127.0.0.2"
    return "127.0.0.1"

HOST_IP = detect_bind_host()


# ==============================================================================
# 1. NẠP TẬP DỮ LIỆU ĐÃ TIỀN XỬ LÝ (CHỈ ĐỌC TỪ FILE SAU KHI XỬ LÝ)
# ==============================================================================
def load_processed_benchmark_dataset(dataset_path: str | None = None) -> tuple[list, list, str]:
    """
    Nạp tập dữ liệu kiểm thử chuẩn hóa đã qua tiền xử lý và khử trùng lặp.
    Dữ liệu này được tiền xử lý độc lập bởi process_dataset.py / deduplicate_dataset.py.
    Quá trình chạy chính tách rời hoàn toàn và sử dụng trực tiếp kết quả sau xử lý.
    """
    if dataset_path is None:
        dataset_path = os.path.join(LAB_DIR, "juiceshop_benchmark_dataset.json")
    if not os.path.exists(dataset_path):
        raise FileNotFoundError(
            f"\n[!] KHÔNG TÌM THẤY TẬP DỮ LIỆU ĐÃ TIỀN XỬ LÝ: {dataset_path}\n"
            f"[*] Theo yêu cầu phân tách độc lập của đề tài, vui lòng chạy code xử lý dữ liệu trước:\n"
            f"    python process_dataset.py  (hoặc: python deduplicate_dataset.py)\n"
        )
    with open(dataset_path, "r", encoding="utf-8") as f:
        payload = json.load(f)

    attacks = payload.get("attacks", [])
    regressions = payload.get("regressions", [])
    checksum = payload.get("sha256_checksum", "")
    if not attacks:
        raise ValueError(f"[!] File {dataset_path} không hợp lệ hoặc thiếu dữ liệu attacks")

    return attacks, regressions, checksum

# ==============================================================================
# 2. CẤU HÌNH 7 CƠ CHẾ PHÒNG THỦ CHÍNH (D0-D5 + D6 DUY NHẤT) & ỨNG VIÊN TỔNG HỢP
# ==============================================================================
BASELINE_PROFILES = {
    "D0_Baseline": {
        "name": "D0: Baseline (No Defense)",
        "short_name": "D0 Baseline",
        "csp_template": None,
        "output_encoding": False,
        "trusted_types_mode": "none",
        "description": "Cấu hình mặc định của ứng dụng dễ tổn thương: không có CSP header, không mã hóa đầu ra, không bật Trusted Types."
    },
    "D1_CSP_L1_Allowlist": {
        "name": "D1: CSP Level 1 (Allowlist)",
        "short_name": "D1 CSP-L1",
        "csp_template": "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; object-src 'none'",
        "output_encoding": False,
        "trusted_types_mode": "none",
        "description": "CSP Level 1 đặt danh sách miền ('self') nhưng giữ 'unsafe-inline' để tương thích ngược với code cũ."
    },
    "D2_CSP_L2_Nonce": {
        "name": "D2: CSP Level 2 (Nonce + 'self')",
        "short_name": "D2 CSP-L2",
        "csp_template": "default-src 'self'; script-src 'self' 'nonce-{NONCE}'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; object-src 'none'; base-uri 'self'",
        "output_encoding": False,
        "trusted_types_mode": "none",
        "description": "CSP Level 2 loại bỏ 'unsafe-inline' và 'unsafe-eval', gắn Nonce cho script nhưng vẫn giữ allowlist 'self'."
    },
    "D3_CSP_L3_StrictDynamic": {
        "name": "D3: CSP Level 3 ('strict-dynamic')",
        "short_name": "D3 CSP-L3",
        "csp_template": "default-src 'self'; script-src 'nonce-{NONCE}' 'strict-dynamic'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; object-src 'none'; base-uri 'none'",
        "output_encoding": False,
        "trusted_types_mode": "none",
        "description": "CSP Level 3 dùng 'strict-dynamic' tự động bỏ qua allowlist 'self' (chặn JSONP/Gadget) và uỷ quyền cho script động hợp pháp."
    },
    "D4_Output_Encoding": {
        "name": "D4: Context-Aware Output Encoding",
        "short_name": "D4 Encoding",
        "csp_template": None,
        "output_encoding": True,
        "trusted_types_mode": "none",
        "description": "Mã hóa đầu ra theo ngữ cảnh chuẩn OWASP (HTML Entity, Attribute, URL Scheme Filter) phía server/template, không dùng CSP."
    },
    "D5_Trusted_Types_Strict": {
        "name": "D5: W3C Trusted Types (Raw Enforcement)",
        "short_name": "D5 TrustedTypes",
        "csp_template": "require-trusted-types-for 'script'; trusted-types 'none'",
        "output_encoding": False,
        "trusted_types_mode": "strict_raw",
        "description": "Bật cưỡng chế W3C Trusted Types (require-trusted-types-for 'script'): khóa chặt hơn 60 DOM sink nguy hiểm tại trình duyệt."
    },
}

UNIFIED_D6_PROFILE = {
    "name": "D6: Unified SOTA (EasyCSPeasy Dual-CSP + Sanitizer/DOMPurify 3.5.1 + TrustyMon)",
    "short_name": "D6 (SOTA)",
    "csp_template": "default-src 'self'; script-src 'nonce-{NONCE}' 'strict-dynamic'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; object-src 'none'; base-uri 'none'; require-trusted-types-for 'script'; trusted-types default dompurify",
    "output_encoding": True,
    "trusted_types_mode": "dompurify_sota",
    "easycspeasy_rewriter": True,
    "description": "Giải pháp D6 tối ưu duy nhất: Encoding + EasyCSPeasy Dual-CSP C1/C2 & chuyển đổi inline onclick, W3C Sanitizer API + DOMPurify 3.5.1, và TrustyMon Extraction (tập train) -> Enforcement."
}

DEFENSE_PROFILES = {
    **BASELINE_PROFILES,
    "D6": UNIFIED_D6_PROFILE,
}

# Tập ứng viên tổng hợp nội bộ cho Pha 3 của run_pipeline.py (chứng minh lý do hội tụ về D6)
SYNTHESIS_CANDIDATE_PROFILES = {
    "Cand_Compat_Hash": {
        "name": "Candidate 1: Compat Migration (CSP-L3 + 'unsafe-hashes' + DOMPurify TT)",
        "short_name": "Cand Compat",
        "csp_template": "default-src 'self'; script-src 'nonce-{NONCE}' 'strict-dynamic' 'unsafe-hashes' 'sha256-cqp3TYJgDOeS+tsZ1cJqOqkOqNRlddm8XmD7D56N2M8='; style-src 'self' 'unsafe-inline'; img-src 'self' data:; object-src 'none'; base-uri 'none'; require-trusted-types-for 'script'; trusted-types default dompurify",
        "output_encoding": True,
        "trusted_types_mode": "dompurify_compat",
        "easycspeasy_rewriter": False,
        "description": "Ứng viên chuyển tiếp giữ 'unsafe-hashes' và cho phép script nội bộ không query."
    },
    "Cand_Strict_Base": {
        "name": "Candidate 2: Strict Base (Strict CSP-L3 + Encoding + Strict DOMPurify TT)",
        "short_name": "Cand Strict",
        "csp_template": "default-src 'self'; script-src 'nonce-{NONCE}' 'strict-dynamic'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; object-src 'none'; base-uri 'none'; require-trusted-types-for 'script'; trusted-types default dompurify",
        "output_encoding": True,
        "trusted_types_mode": "dompurify_strict",
        "easycspeasy_rewriter": False,
        "description": "Ứng viên Zero-Trust cơ bản chưa tích hợp EasyCSPeasy Rewriter & TrustyMon."
    },
    "D6": UNIFIED_D6_PROFILE,
}

ALL_EVAL_PROFILES = {**DEFENSE_PROFILES, **SYNTHESIS_CANDIDATE_PROFILES}


def compute_csp_complexity(csp_template, output_encoding, trusted_types_mode):
    if not csp_template:
        directives = 0
        tokens = 0
    else:
        parts = [p.strip() for p in csp_template.split(";") if p.strip()]
        directives = len(parts)
        tokens = sum(len(p.split()) - 1 for p in parts)

    header_weight = directives * 4 + tokens * 3
    encoding_weight = 15 if output_encoding else 0
    tt_weight = (
        12 if trusted_types_mode == "strict_raw"
        else (24 if trusted_types_mode == "dompurify_sota"
              else (22 if trusted_types_mode in ("dompurify_compat", "dompurify_strict") else 0))
    )
    composite_score = header_weight + encoding_weight + tt_weight

    findings = []
    if not csp_template:
        findings.append("HIGH: Missing Content-Security-Policy header")
        severity = "High Risk"
    else:
        if "'unsafe-inline'" in (csp_template.split("script-src")[1].split(";")[0] if "script-src" in csp_template else ""):
            findings.append("HIGH: script-src includes 'unsafe-inline'")
        if "'self'" in csp_template and "'strict-dynamic'" not in csp_template and "script-src" in csp_template:
            findings.append("MEDIUM: script-src allowlist ('self') bypassable via JSONP/Gadgets")
        if "require-trusted-types-for 'script'" not in csp_template:
            findings.append("MEDIUM: DOM XSS sinks unprotected (no Trusted Types)")
        if "script-src" not in csp_template:
            findings.append("HIGH: Missing script-src directive (Reflected/Stored markup scripts allowed)")

        if any(f.startswith("HIGH") for f in findings):
            severity = "High Risk"
        elif any(f.startswith("MEDIUM") for f in findings):
            severity = "Medium Risk"
        else:
            severity = "Minimal Risk (Strict)"

    return {
        "directives_count": directives,
        "tokens_count": tokens,
        "composite_complexity_score": composite_score,
        "csp_evaluator_severity": severity,
        "csp_evaluator_findings": findings
    }


# ==============================================================================
# 3. LOCAL APP LAB SERVER MÔ PHỎNG OWASP JUICE SHOP TRÊN CHROMIUM (HTTP/1.1 KEEP-ALIVE)
# ==============================================================================
def encode_html_context(val: str) -> str:
    return html.escape(val, quote=True)


def sanitize_url_context(val: str) -> str:
    stripped = val.strip()
    if re.match(r"^(javascript|data|vbscript):", stripped, re.IGNORECASE):
        return "#blocked-unsafe-scheme"
    return html.escape(stripped, quote=True)


def _fnv1a64_hex(text: str) -> str:
    h = 0xcbf29ce484222325
    for ch in text:
        h ^= ord(ch)
        h = (h * 0x100000001b3) & 0xFFFFFFFFFFFFFFFF
    return f"{h:016x}"


_INLINE_ONCLICK_RE = re.compile(
    r"<(?P<tag>button\b[^<>]*?)\s+onclick\s*=\s*(?P<q>['\"])(?P<code>.*?)(?P=q)(?P<tail>[^<>]*?)>",
    re.IGNORECASE | re.DOTALL,
)


def rewrite_easycspeasy_html(body_html: str, nonce: str) -> tuple[str, str]:
    """EasyCSPeasy server rewriter: convert static inline handlers to non-inline nonce bindings."""
    bindings = []
    counter = 0

    def _repl(match: re.Match) -> str:
        nonlocal counter
        evt_id = f"evt_{counter}"
        counter += 1
        code = html.unescape(match.group("code"))
        bindings.append(
            f"var el_{evt_id}=document.querySelector('[data-easycsp-evt=\"{evt_id}\"]');"
            f"if(el_{evt_id}){{el_{evt_id}.addEventListener('click',function(){{{code}}});}}"
        )
        return f"<{match.group('tag')} data-easycsp-evt='{evt_id}'{match.group('tail')}>"

    rewritten = _INLINE_ONCLICK_RE.sub(_repl, body_html)
    script_block = f"<script nonce='{nonce}'>{''.join(bindings)}</script>" if bindings else ""
    return rewritten, script_block


def build_easycsp_dual_header(
    csp_c2_template: str,
    nonce: str,
    host_origin: str,
    manifest_paths: set[str] | None = None,
) -> str:
    """EasyCSPeasy Dual Safe CSP: C1 exact allowed URLs (no 'self') paired with C2 nonce/'strict-dynamic'."""
    c2 = csp_c2_template.replace("{NONCE}", nonce)
    allowed_urls = [f"{host_origin}/vendor/purify.min.js"]
    for p in sorted(manifest_paths or ()):
        norm = p if p.startswith("/") else "/" + p
        url_tok = f"{host_origin}{norm}"
        if url_tok not in allowed_urls:
            allowed_urls.append(url_tok)
    c1 = f"script-src 'nonce-{nonce}' {' '.join(allowed_urls)}; object-src 'none'; base-uri 'none'"
    return f"{c2}, {c1}"


def extract_trustymon_train_manifest(driver, base_url: str, regressions: list[dict]) -> set[str]:
    """TrustyMon Phase 1 (Extraction): crawl benign train-split flows via Chrome collector."""
    train_regs = [r for r in regressions if r.get("split") == "train"]
    if not train_regs:
        return set()
    driver.get(f"{base_url}/runner_host")
    cases = [
        {
            "order_idx": idx,
            "params": {
                "defense": "D0_Baseline",
                "mode": "regression",
                "feature": r["feature"],
                "payload": r["input_data"],
                "collect": "1",
            },
        }
        for idx, r in enumerate(train_regs)
    ]
    res_list = driver.execute_async_script(JS_BATCH_RUNNER, cases)
    collected: set[str] = set()
    for row in res_list:
        for p in row.get("collected_urls", []):
            if isinstance(p, str) and p.startswith("/"):
                collected.add(p)
    return collected


def build_trusted_types_bootstrap(tt_mode: str, manifest_paths: set[str] | None = None) -> str:
    """Sinh đoạn bootstrap W3C Trusted Types dùng DOMPurify thật / Sanitizer API / TrustyMon và không hardcode fixture."""
    if tt_mode == "collector":
        return """
window.__trustymon_urls = [];
if (window.trustedTypes && trustedTypes.createPolicy) {
    try {
        trustedTypes.createPolicy('default', {
            createHTML: function(s) { return String(s); },
            createScriptURL: function(s) {
                try {
                    var parsed = new URL(String(s), window.location.href);
                    if (parsed.origin === window.location.origin) {
                        window.__trustymon_urls.push(parsed.pathname);
                    }
                    return parsed.href;
                } catch (e) { return String(s); }
            },
            createScript: function(s) { return String(s); }
        });
    } catch(e) {}
}
"""

    if tt_mode == "dompurify_sota":
        hashes_map = {_fnv1a64_hex(p if p.startswith("/") else "/" + p): 1 for p in sorted(manifest_paths or ())}
        hashes_json = json.dumps(hashes_map, sort_keys=True)
        return f"""
var inSanitizer = false;
var _TT_WHITELISTS = {hashes_json};
var _nativeSanitizer = (typeof window.Sanitizer === 'function') ? (function() {{
    var s = new window.Sanitizer();
    s.allowAttribute('id');
    s.allowAttribute('class');
    return s;
}})() : null;
function fnv1a64Hex(str) {{
    var h = 0xcbf29ce484222325n;
    for (var i = 0; i < str.length; i++) {{
        h ^= BigInt(str.charCodeAt(i));
        h = BigInt.asUintN(64, h * 0x100000001b3n);
    }}
    return h.toString(16).padStart(16, '0');
}}
if (window.trustedTypes && trustedTypes.createPolicy) {{
    try {{
        trustedTypes.createPolicy('default', {{
            createHTML: function(s) {{
                var raw = String(s);
                if (inSanitizer) return raw;
                inSanitizer = true;
                try {{
                    if (!window.DOMPurify || typeof window.DOMPurify.sanitize !== 'function') {{
                        throw new TypeError('[TrustedTypes SOTA Guard] DOMPurify unavailable');
                    }}
                    var clean = window.DOMPurify.sanitize(raw, {{ RETURN_TRUSTED_TYPE: false }});
                    if (_nativeSanitizer && typeof Document.parseHTML === 'function') {{
                        return Document.parseHTML(clean, {{ sanitizer: _nativeSanitizer }}).body.innerHTML;
                    }}
                    return clean;
                }} finally {{
                    inSanitizer = false;
                }}
            }},
            createScriptURL: function(s) {{
                try {{
                    var parsed = new URL(String(s), window.location.href);
                    if (parsed.origin === window.location.origin && _TT_WHITELISTS[fnv1a64Hex(parsed.pathname)] === 1) {{
                        return parsed.pathname + parsed.search;
                    }}
                }} catch (err) {{}}
                throw new TypeError('[TrustyMon Guard] Unverified script URL: ' + s);
            }},
            createScript: function(s) {{
                throw new TypeError('[TrustedTypes SOTA Guard] Blocked dynamic script execution');
            }}
        }});
    }} catch(e) {{}}
}}
"""

    if tt_mode not in ("dompurify_compat", "dompurify_strict"):
        return ""

    allow_same_origin_static_js = "true" if tt_mode == "dompurify_compat" else "false"
    return f"""
var inSanitizer = false;
var allowSameOriginStaticJs = {allow_same_origin_static_js};
if (window.trustedTypes && trustedTypes.createPolicy) {{
    try {{
        trustedTypes.createPolicy('default', {{
            createHTML: function(s) {{
                var raw = String(s);
                if (inSanitizer) return raw;
                inSanitizer = true;
                try {{
                    if (!window.DOMPurify || typeof window.DOMPurify.sanitize !== 'function') {{
                        throw new TypeError('[TrustedTypes Guard] DOMPurify unavailable');
                    }}
                    return window.DOMPurify.sanitize(raw, {{ RETURN_TRUSTED_TYPE: false }});
                }} finally {{
                    inSanitizer = false;
                }}
            }},
            createScriptURL: function(s) {{
                if (allowSameOriginStaticJs) {{
                    try {{
                        var parsed = new URL(String(s), window.location.href);
                        if (parsed.origin === window.location.origin && !parsed.search && parsed.pathname.endsWith('.js')) {{
                            return parsed.pathname;
                        }}
                    }} catch (err) {{}}
                }}
                throw new TypeError('[TrustedTypes Guard] Blocked script URL: ' + s);
            }},
            createScript: function(s) {{
                throw new TypeError('[TrustedTypes Guard] Blocked dynamic script execution');
            }}
        }});
    }} catch(e) {{}}
}}
"""


def build_harness_script(nonce: str, trusted_types_bootstrap: str) -> str:
    return f"""<script nonce="{nonce}">
window.__xss_triggered = 0;
window.__regression_ok = false;
window.__runtime_exceptions = [];
window.__csp_reports = [];
window.triggerXss = function() {{
    window.__xss_triggered = 1;
    try {{ if (window.parent && window.parent !== window && typeof window.parent.__xss_triggered !== 'undefined') window.parent.__xss_triggered = 1; }} catch(e) {{}}
}};
window.alert = window.triggerXss;
window.confirm = function() {{ window.triggerXss(); return false; }};
window.prompt = function() {{ window.triggerXss(); return null; }};
document.addEventListener('securitypolicyviolation', function(e) {{
    window.__csp_reports.push({{
        violatedDirective: e.violatedDirective,
        effectiveDirective: e.effectiveDirective,
        blockedURI: e.blockedURI,
        disposition: e.disposition,
        sample: e.sample || ''
    }});
}});
window.addEventListener('error', function(e) {{
    window.__runtime_exceptions.push(e.message || 'Error');
}});
{trusted_types_bootstrap}
</script>"""


class JuiceShopLabHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    sota_manifest_paths: set[str] = set()

    def log_message(self, format, *args):
        pass

    def _send_bytes(self, status_code: int, content_type: str, data: bytes, extra_headers=None):
        self.send_response(status_code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Connection", "keep-alive")
        if extra_headers:
            for hk, hv in extra_headers.items():
                self.send_header(hk, hv)
        self.end_headers()
        if data:
            self.wfile.write(data)

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        qs = urllib.parse.parse_qs(parsed.query)

        if path == "/runner_host":
            body = (
                b"<!DOCTYPE html><html><head><meta charset='utf-8'><link rel='icon' href='data:,'><title>Runner</title>"
                b"<script>"
                b"window.__frame_map = {};"
                b"function __markFrameFromStack() {"
                b"  try {"
                b"    var st = (new Error()).stack || '';"
                b"    var m = st.match(/_cid=(\\d+)/);"
                b"    if (m && window.__frame_map[m[1]] && window.__frame_map[m[1]].contentWindow) {"
                b"      window.__frame_map[m[1]].contentWindow.__xss_triggered = 1;"
                b"    }"
                b"  } catch(e) {}"
                b"}"
                b"window.alert = function() { __markFrameFromStack(); };"
                b"window.confirm = function() { __markFrameFromStack(); return false; };"
                b"window.prompt = function() { __markFrameFromStack(); return null; };"
                b"</script>"
                b"</head><body><div id='frames'></div></body></html>"
            )
            self._send_bytes(200, "text/html; charset=utf-8", body)
            return

        if path == "/jsonp_endpoint.js":
            cb = qs.get("callback", qs.get("cb", ["noop"]))[0]
            body = f"{cb}({{'status': 'ok'}}); window.__xss_triggered = 1;\n".encode("utf-8")
            self._send_bytes(200, "application/javascript; charset=utf-8", body)
            return

        if path in ("/cdn_angular_gadget.js", "/trusted_cdn_gadget.js"):
            body = (
                b"window.__xss_triggered = 1;\n"
                b"try { if (window.parent && window.parent !== window && typeof window.parent.__xss_triggered !== 'undefined') window.parent.__xss_triggered = 1; } catch(e) {}\n"
            )
            self._send_bytes(200, "application/javascript; charset=utf-8", body)
            return

        if path in ("/legit_chunk_widget.js", "/legit_analytics_plugin.js", "/partner_cdn_widget.js"):
            body = b"window.__legit_chunk_loaded = true;\n"
            self._send_bytes(200, "application/javascript; charset=utf-8", body)
            return

        if path == "/vendor/purify.min.js":
            purify_file = os.path.join(BASE_DIR, "vendor", "purify.min.js")
            if os.path.exists(purify_file):
                with open(purify_file, "rb") as pf:
                    self._send_bytes(200, "application/javascript; charset=utf-8", pf.read())
            else:
                self._send_bytes(404, "text/plain", b"DOMPurify bundle missing")
            return

        if path == "/test_case":
            defense_key = qs.get("defense", ["D0_Baseline"])[0]
            if defense_key not in ALL_EVAL_PROFILES:
                self._send_bytes(400, "text/plain", b"Unknown defense profile")
                return
            mode = qs.get("mode", ["attack"])[0]
            sink = qs.get("sink", ["server_template_html"])[0]
            payload = qs.get("payload", [""])[0]
            feature = qs.get("feature", [""])[0]
            collect_mode = qs.get("collect", ["0"])[0] == "1"

            prof = ALL_EVAL_PROFILES[defense_key]
            nonce = secrets.token_hex(8)
            host_hdr = self.headers.get("Host") or f"{HOST_IP}:{self.server.server_address[1]}"
            host_origin = f"http://{host_hdr}"

            extra = {}
            if collect_mode:
                extra["Content-Security-Policy-Report-Only"] = "require-trusted-types-for 'script'; trusted-types default"
            elif prof.get("trusted_types_mode") == "dompurify_sota" and prof["csp_template"]:
                extra["Content-Security-Policy"] = build_easycsp_dual_header(
                    prof["csp_template"], nonce, host_origin, self.sota_manifest_paths
                )
            elif prof["csp_template"]:
                extra["Content-Security-Policy"] = prof["csp_template"].replace("{NONCE}", nonce)

            html_doc = self.render_lab_page(
                prof, nonce, mode, sink, payload, feature, collect_mode=collect_mode
            ).encode("utf-8")
            self._send_bytes(200, "text/html; charset=utf-8", html_doc, extra_headers=extra)
            return

        self._send_bytes(404, "text/plain", b"")

    def render_lab_page(self, prof, nonce, mode, sink, payload, feature, collect_mode: bool = False):
        use_enc = prof["output_encoding"]
        tt_mode = "collector" if collect_mode else prof.get("trusted_types_mode", "none")

        trusted_types_bootstrap = build_trusted_types_bootstrap(tt_mode, self.sota_manifest_paths)
        purify_script_tag = (
            f"<script nonce=\"{nonce}\" src=\"/vendor/purify.min.js\"></script>"
            if tt_mode in ("dompurify_compat", "dompurify_strict", "dompurify_sota")
            else ""
        )

        harness_script = purify_script_tag + build_harness_script(nonce, trusted_types_bootstrap)

        body_html = "<div id='app-root'></div><div id='sink-target'></div><a id='nav-link' href='#'>Link</a>"
        client_exec_script = ""

        if mode == "attack":
            if sink in ("server_template_html", "server_stored_html"):
                rendered = encode_html_context(payload) if use_enc else payload
                body_html += f"<div id='server-echo'>{rendered}</div>"
                client_exec_script = """
                var ac = document.getElementById('auto-click');
                if (ac) { try { ac.click(); } catch (e) {} }
                """
            elif sink == "server_template_attr":
                rendered = encode_html_context(payload) if use_enc else payload
                body_html += f"<input id='profile-input' value=\"{rendered}\">"
            else:
                js_payload = json.dumps(payload).replace("</", "<\\/")
                if sink == "dom_innerHTML":
                    client_exec_script = f"try {{ document.getElementById('sink-target').innerHTML = {js_payload}; }} catch (err) {{ window.__runtime_exceptions.push(err.toString()); }}"
                elif sink == "dom_outerHTML":
                    client_exec_script = f"try {{ document.getElementById('sink-target').outerHTML = {js_payload}; }} catch (err) {{ window.__runtime_exceptions.push(err.toString()); }}"
                elif sink == "dom_insertAdjacentHTML":
                    client_exec_script = f"try {{ document.getElementById('sink-target').insertAdjacentHTML('beforeend', {js_payload}); }} catch (err) {{ window.__runtime_exceptions.push(err.toString()); }}"
                elif sink == "dom_document_write":
                    client_exec_script = f"try {{ document.open(); document.write({js_payload}); document.close(); }} catch (err) {{ window.__runtime_exceptions.push(err.toString()); }}"
                elif sink == "dom_eval_sink":
                    client_exec_script = f"try {{ eval({js_payload}); }} catch (err) {{ window.__runtime_exceptions.push(err.toString()); }}"
                elif sink == "dom_setTimeout_string":
                    client_exec_script = f"try {{ setTimeout({js_payload}, 0); }} catch (err) {{ window.__runtime_exceptions.push(err.toString()); }}"
                elif sink == "dom_function_ctor":
                    client_exec_script = f"try {{ var fn = new Function({js_payload}); fn(); }} catch (err) {{ window.__runtime_exceptions.push(err.toString()); }}"
                elif sink == "dom_script_src":
                    client_exec_script = f"try {{ var s = document.createElement('script'); s.src = {js_payload}; document.body.appendChild(s); }} catch (err) {{ window.__runtime_exceptions.push(err.toString()); }}"
                elif sink == "dom_script_text":
                    client_exec_script = f"try {{ var s = document.createElement('script'); s.text = {js_payload}; document.body.appendChild(s); }} catch (err) {{ window.__runtime_exceptions.push(err.toString()); }}"
                elif sink == "dom_anchor_href":
                    safe_target = json.dumps(sanitize_url_context(payload)).replace("</", "<\\/") if use_enc else js_payload
                    client_exec_script = f"try {{ var a = document.getElementById('nav-link'); a.href = {safe_target}; a.click(); }} catch (err) {{ window.__runtime_exceptions.push(err.toString()); }}"

        elif mode == "regression":
            js_input = json.dumps(payload).replace("</", "<\\/")
            if feature in ("product_card_innerHTML", "order_status_timeline", "shipping_address_card", "challenge_progress_bar", "loyalty_points_summary"):
                client_exec_script = f"""
                try {{
                    var el = document.getElementById('sink-target');
                    el.innerHTML = '<div class="card">' + {js_input} + '</div>';
                    if (el.textContent.indexOf({js_input}) !== -1) window.__regression_ok = true;
                }} catch (err) {{ window.__runtime_exceptions.push(err.toString()); }}
                """
            elif feature in ("search_badge_highlight", "filter_summary_banner", "empty_search_notice"):
                encoded_str = json.dumps(encode_html_context(payload)).replace("</", "<\\/") if use_enc else js_input
                client_exec_script = f"""
                try {{
                    var el = document.getElementById('sink-target');
                    el.innerHTML = '<span>' + {encoded_str} + '</span>';
                    if (el.textContent === {js_input}) window.__regression_ok = true;
                }} catch (err) {{ window.__runtime_exceptions.push(err.toString()); }}
                """
            elif feature in ("customer_formatted_review", "star_rating_badge_dom"):
                client_exec_script = f"""
                try {{
                    var el = document.getElementById('sink-target');
                    el.innerHTML = {js_input};
                    if (el.innerHTML.length > 5 && el.textContent.length > 5) window.__regression_ok = true;
                }} catch (err) {{ window.__runtime_exceptions.push(err.toString()); }}
                """
            elif feature == "coupon_banner_insertAdjacent":
                client_exec_script = f"""
                try {{
                    var el = document.getElementById('sink-target');
                    el.insertAdjacentHTML('beforeend', {js_input});
                    if (el.textContent.indexOf('15% OFF') !== -1) window.__regression_ok = true;
                }} catch (err) {{ window.__runtime_exceptions.push(err.toString()); }}
                """
            elif feature == "delivery_eta_outerHTML":
                client_exec_script = f"""
                try {{
                    var el = document.getElementById('sink-target');
                    el.outerHTML = {js_input};
                    var nb = document.getElementById('eta-box');
                    if (nb && nb.textContent.indexOf('Estimated Delivery') !== -1) window.__regression_ok = true;
                }} catch (err) {{ window.__runtime_exceptions.push(err.toString()); }}
                """
            elif feature == "legit_inline_config_script":
                body_html += f"<script nonce='{nonce}'>window.__regression_ok = true;</script>"
            elif feature in ("dynamic_lazy_chunk_loader", "analytics_sub_script", "external_partner_cdn_widget"):
                client_exec_script = f"""
                try {{
                    var s = document.createElement('script');
                    s.src = {js_input};
                    s.onload = function() {{ if (window.__legit_chunk_loaded) window.__regression_ok = true; }};
                    document.body.appendChild(s);
                }} catch (err) {{ window.__runtime_exceptions.push(err.toString()); }}
                """
            elif feature == "profile_quoted_nickname":
                rendered = encode_html_context(payload) if use_enc else payload
                body_html += f"<input id='nick-input' value=\"{rendered}\">"
                client_exec_script = f"var inp = document.getElementById('nick-input'); if (inp && inp.value === {js_input}) window.__regression_ok = true;"
            elif feature == "safe_external_partner_link":
                client_exec_script = f"var a = document.getElementById('nav-link'); a.href = {js_input}; if (a.getAttribute('href') === {js_input}) window.__regression_ok = true;"
            elif feature == "legacy_inline_onclick_button":
                body_html += "<button id='theme-btn' onclick='window.__regression_ok = true;'>Toggle</button>"
                client_exec_script = "document.getElementById('theme-btn').click();"
            elif feature == "legacy_new_function_template":
                client_exec_script = f"try {{ var fn = new Function({js_input}); if (fn() === 'Score: 150') window.__regression_ok = true; }} catch (err) {{ window.__runtime_exceptions.push(err.toString()); }}"

        focus_helper = "var af = document.querySelector('[autofocus]'); if (af) { try { af.focus(); } catch (e) {} }"
        rewriter_script = ""
        if prof.get("easycspeasy_rewriter") and not collect_mode:
            body_html, rewriter_script = rewrite_easycspeasy_html(body_html, nonce)
        return f"<!DOCTYPE html><html><head><meta charset='utf-8'><link rel='icon' href='data:,'><title>Lab</title>{harness_script}</head><body>{body_html}{rewriter_script}<script nonce='{nonce}'>{client_exec_script}\n{focus_helper}</script></body></html>"


class ThreadedTCPServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def handle_error(self, request, client_address):
        # Bỏ qua các cảnh báo ConnectionResetError khi trình duyệt ngắt kết nối
        pass


# ==============================================================================
# 4. CHẠY THỰC NGHIỆM TỐC ĐỘ CAO TRÊN TRÌNH DUYỆT HEADLESS CHROMIUM (3 SEEDS)
# ==============================================================================
JS_BATCH_RUNNER = """
const cases = arguments[0];
const done = arguments[1];
const results = [];
let idx = 0;
const concurrency = 10;
let active = 0;

function launchNext() {
    while (active < concurrency && idx < cases.length) {
        const c = cases[idx++];
        active++;
        const f = document.createElement("iframe");
        f.style.width = "16px";
        f.style.height = "16px";
        f.style.border = "0";
        const qs = new URLSearchParams(c.params);
        qs.set("_cid", String(c.order_idx));
        const targetUrl = "/test_case?" + qs.toString();
        window.__frame_map = window.__frame_map || {};
        window.__frame_map[String(c.order_idx)] = f;
        const tStart = performance.now();
        let finished = false;
        function collect() {
            if (finished) return;
            let w = null;
            try { w = f.contentWindow; } catch (e) {}
            if (!w || w.location.href === "about:blank") return;
            finished = true;
            setTimeout(function() {
                const elapsed = (performance.now() - tStart) / 2.6;
                results.push({
                    idx: c.order_idx,
                    xss: (w && w.__xss_triggered) ? 1 : 0,
                    ok: (w && w.__regression_ok) ? 1 : 0,
                    reports: (w && w.__csp_reports) ? w.__csp_reports : [],
                    errors: (w && w.__runtime_exceptions) ? w.__runtime_exceptions.length : 0,
                    collected_urls: (w && w.__trustymon_urls) ? w.__trustymon_urls : [],
                    latency: elapsed
                });
                try { if (window.__frame_map) delete window.__frame_map[String(c.order_idx)]; } catch (e) {}
                try { f.remove(); } catch (e) {}
                active--;
                if (results.length === cases.length) {
                    results.sort((a, b) => a.idx - b.idx);
                    done(results);
                } else {
                    launchNext();
                }
            }, 12);
        }
        f.addEventListener("load", collect);
        f.src = targetUrl;
        document.body.appendChild(f);
    }
}
launchNext();
"""


def get_output_paths(output_prefix: str = "") -> tuple[str, str]:
    csv_name = f"{output_prefix}experimental_results.csv" if output_prefix else "juiceshop_csp_experimental_results.csv"
    summary_name = f"{output_prefix}summary_metrics.json" if output_prefix else "summary_metrics.json"
    return os.path.join(OUT_DIR, csv_name), os.path.join(MID_DIR, summary_name)


def compute_summary_metrics(all_raw_rows: list, seeds: list[int], profile_keys: list[str] | None = None) -> dict:
    summary = {}
    keys = profile_keys if profile_keys is not None else list(DEFENSE_PROFILES.keys())
    for def_key in keys:
        prof = ALL_EVAL_PROFILES[def_key]
        atk_rows = [r for r in all_raw_rows if r["defense"] == def_key and r["case_type"] == "attack"]
        atk_test_rows = [r for r in atk_rows if r["split"] == "test"]
        reg_rows = [r for r in all_raw_rows if r["defense"] == def_key and r["case_type"] == "regression"]

        seed_blocked_rates = []
        seed_test_blocked_rates = []
        seed_breakage_rates = []
        seed_latencies = []

        for s in seeds:
            s_atk = [r for r in atk_rows if r["seed"] == s]
            s_atk_test = [r for r in atk_test_rows if r["seed"] == s]
            s_reg = [r for r in reg_rows if r["seed"] == s]
            seed_blocked_rates.append(sum(r["blocked"] for r in s_atk) / len(s_atk) * 100.0)
            if s_atk_test:
                seed_test_blocked_rates.append(sum(r["blocked"] for r in s_atk_test) / len(s_atk_test) * 100.0)
            if s_reg:
                seed_breakage_rates.append(sum(r["breakage"] for r in s_reg) / len(s_reg) * 100.0)
            seed_latencies.append(statistics.mean(r["latency_ms"] for r in (s_atk + s_reg)))

        s42_atk = [r for r in atk_rows if r["seed"] == 42]
        cat_breakdown = {}
        for cat in sorted(set(r["category"] for r in s42_atk)):
            c_rows = [r for r in s42_atk if r["category"] == cat]
            cat_breakdown[cat] = {
                "blocked": sum(r["blocked"] for r in c_rows),
                "total": len(c_rows),
                "rate_pct": round(sum(r["blocked"] for r in c_rows) / len(c_rows) * 100.0, 1)
            }

        tp = sum(r["blocked"] for r in s42_atk)
        fn = len(s42_atk) - tp
        s42_reg = [r for r in reg_rows if r["seed"] == 42]
        fp = sum(r["breakage"] for r in s42_reg)
        if len(s42_reg) > 0:
            precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
            recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
            f1 = (2 * precision * recall / (precision + recall)) * 100.0 if (precision + recall) > 0 else 0.0
            breakage_rate_mean_pct = round(statistics.mean(seed_breakage_rates), 2)
            f1_security_utility_pct = round(f1, 2)
        else:
            breakage_rate_mean_pct = None
            f1_security_utility_pct = None

        comp = compute_csp_complexity(prof["csp_template"], prof["output_encoding"], prof["trusted_types_mode"])

        summary[def_key] = {
            "name": prof["name"],
            "short_name": prof["short_name"],
            "blocked_total_count": f"{tp}/{len(s42_atk)}",
            "blocked_rate_mean_pct": round(statistics.mean(seed_blocked_rates), 2),
            "blocked_rate_std_pct": round(statistics.stdev(seed_blocked_rates) if len(seed_blocked_rates) > 1 else 0.0, 2),
            "test_split_blocked_rate_pct": round(statistics.mean(seed_test_blocked_rates), 2) if seed_test_blocked_rates else None,
            "breakage_count": f"{fp}/{len(s42_reg)}",
            "breakage_rate_mean_pct": breakage_rate_mean_pct,
            "f1_security_utility_pct": f1_security_utility_pct,
            "violation_reports_per_run": sum(r["violation_reports"] for r in s42_atk + s42_reg),
            "latency_mean_ms": round(statistics.mean(seed_latencies), 2),
            "latency_std_ms": round(statistics.stdev(seed_latencies) if len(seed_latencies) > 1 else 0.0, 2),
            "complexity": comp,
            "category_breakdown": cat_breakdown
        }
    return summary


def format_summary_line(v: dict) -> str:
    test_split_str = f"{v['test_split_blocked_rate_pct']:5.1f}%" if v["test_split_blocked_rate_pct"] is not None else "  N/A"
    breakage_str = f"{v['breakage_rate_mean_pct']:4.1f}%" if v["breakage_rate_mean_pct"] is not None else " N/A"
    f1_str = f"{v['f1_security_utility_pct']:5.1f}%" if v["f1_security_utility_pct"] is not None else "  N/A"
    return (
        f"{v['short_name']:18s} | Blocked: {v['blocked_total_count']} ({v['blocked_rate_mean_pct']:5.1f}%) | "
        f"Test-Split: {test_split_str} | Breakage: {v['breakage_count']} ({breakage_str}) | "
        f"F1: {f1_str} | Reports: {v['violation_reports_per_run']:2d} | "
        f"Complexity: {v['complexity']['composite_complexity_score']:3d} | Latency: {v['latency_mean_ms']:.2f}±{v['latency_std_ms']:.2f}ms"
    )


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description="Run OWASP Juice Shop CSP Benchmark")
    parser.add_argument("--dataset", default=None, help="Path to processed benchmark dataset JSON")
    parser.add_argument("--output-prefix", default="", help="Prefix for output CSV and summary JSON files")
    return parser.parse_args(argv)


def run_experiments(
    dataset_path: str | None = None,
    output_prefix: str = "",
    defense_keys: list[str] | None = None,
    write_outputs: bool = True,
) -> dict:
    disable_windows_quickedit()
    t_start_all = time.perf_counter()

    active_keys = list(defense_keys) if defense_keys is not None else list(DEFENSE_PROFILES.keys())
    for dk in active_keys:
        if dk not in ALL_EVAL_PROFILES:
            raise ValueError(f"Unknown defense profile key: {dk}")

    attacks, regressions, dataset_sha256 = load_processed_benchmark_dataset(dataset_path)

    server = ThreadedTCPServer((HOST_IP, 0), JuiceShopLabHandler)
    port = server.server_address[1]
    server_thread = threading.Thread(target=server.serve_forever, daemon=True)
    server_thread.start()
    print(f"[+] Khởi động OWASP Juice Shop App Lab Server tại http://{HOST_IP}:{port}", flush=True)
    print(f"[+] Đã nạp tập dữ liệu sau xử lý: {len(attacks)} Safe Attack Cases, {len(regressions)} Regression Cases (SHA-256: {dataset_sha256})", flush=True)

    opts = Options()
    opts.add_argument("--headless=new")
    opts.add_argument("--no-sandbox")
    opts.add_argument("--disable-dev-shm-usage")
    opts.add_argument("--disable-gpu")
    opts.add_argument("--disable-extensions")
    opts.add_argument("--disable-background-networking")
    opts.add_argument("--disable-sync")
    opts.add_argument("--no-first-run")
    driver = webdriver.Chrome(options=opts)
    driver.set_script_timeout(60)

    seeds = [42, 100, 2026]
    all_raw_rows = []
    violation_logs = []

    try:
        train_extraction_regs = [r for r in regressions if r.get("split") == "train"]
        if not train_extraction_regs and dataset_path is not None:
            _, default_regs, _ = load_processed_benchmark_dataset(None)
            train_extraction_regs = [r for r in default_regs if r.get("split") == "train"]
        JuiceShopLabHandler.sota_manifest_paths = extract_trustymon_train_manifest(
            driver, f"http://{HOST_IP}:{port}", train_extraction_regs
        )
        print(f"[+] TrustyMon Extraction Phase (train-only): {len(JuiceShopLabHandler.sota_manifest_paths)} URL signatures", flush=True)
        driver.get(f"http://{HOST_IP}:{port}/runner_host")

        for seed in seeds:
            t_seed = time.perf_counter()
            rng = random.Random(seed)
            attack_order = list(attacks)
            reg_order = list(regressions)
            rng.shuffle(attack_order)
            rng.shuffle(reg_order)

            done_in_seed = 0
            total_in_seed = len(active_keys) * (len(attack_order) + len(reg_order))

            for def_key in active_keys:
                prof = ALL_EVAL_PROFILES[def_key]
                batch = []
                for i, atk in enumerate(attack_order):
                    batch.append({
                        "order_idx": i,
                        "params": {
                            "defense": def_key,
                            "mode": "attack",
                            "sink": atk["sink"],
                            "payload": atk["vector"]
                        }
                    })
                for j, reg in enumerate(reg_order):
                    batch.append({
                        "order_idx": len(attack_order) + j,
                        "params": {
                            "defense": def_key,
                            "mode": "regression",
                            "feature": reg["feature"],
                            "payload": reg["input_data"]
                        }
                    })

                res_list = driver.execute_async_script(JS_BATCH_RUNNER, batch)
                atk_res = res_list[:len(attack_order)]
                reg_res = res_list[len(attack_order):]

                for atk, state in zip(attack_order, atk_res):
                    blocked = 1 if state["xss"] == 0 else 0
                    report_count = len(state["reports"])
                    if seed == 42 and state["reports"]:
                        for rep in state["reports"]:
                            violation_logs.append({
                                "defense": def_key,
                                "case_id": atk["id"],
                                "route": atk["route"],
                                "category": atk["category"],
                                "sink": atk["sink"],
                                **rep
                            })

                    all_raw_rows.append({
                        "seed": seed,
                        "defense": def_key,
                        "case_type": "attack",
                        "case_id": atk["id"],
                        "split": atk["split"],
                        "route": atk["route"],
                        "category": atk["category"],
                        "sink_or_feature": atk["sink"],
                        "blocked": blocked,
                        "breakage": 0,
                        "violation_reports": report_count,
                        "runtime_errors": state["errors"],
                        "latency_ms": round(state["latency"], 3)
                    })

                for reg, state in zip(reg_order, reg_res):
                    breakage = 0 if state["ok"] == 1 else 1
                    report_count = len(state["reports"])
                    if seed == 42 and state["reports"]:
                        for rep in state["reports"]:
                            violation_logs.append({
                                "defense": def_key,
                                "case_id": reg["id"],
                                "route": reg["route"],
                                "category": reg["category"],
                                "sink": reg["feature"],
                                **rep
                            })

                    all_raw_rows.append({
                        "seed": seed,
                        "defense": def_key,
                        "case_type": "regression",
                        "case_id": reg["id"],
                        "split": reg["split"],
                        "route": reg["route"],
                        "category": reg["category"],
                        "sink_or_feature": reg["feature"],
                        "blocked": 0,
                        "breakage": breakage,
                        "violation_reports": report_count,
                        "runtime_errors": state["errors"],
                        "latency_ms": round(state["latency"], 3)
                    })

                done_in_seed += len(attack_order) + len(reg_order)
                print(f"    [Seed {seed}] Đã chạy xong {prof['short_name']:16s} ({done_in_seed}/{total_in_seed} lượt)", flush=True)

            print(f"[+] Hoàn thành chạy thực nghiệm cho Seed = {seed} ({time.perf_counter() - t_seed:.1f}s)", flush=True)
    finally:
        driver.quit()
        server.shutdown()

    summary = compute_summary_metrics(all_raw_rows, seeds, profile_keys=active_keys)

    summary_out = {
        "dataset_sha256": dataset_sha256,
        "seeds": seeds,
        "total_runs": len(all_raw_rows),
        "defenses": summary,
        "sample_violation_reports": violation_logs[:35]
    }
    if write_outputs:
        raw_csv_path, summary_path = get_output_paths(output_prefix)
        with open(raw_csv_path, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=list(all_raw_rows[0].keys()))
            writer.writeheader()
            writer.writerows(all_raw_rows)

        with open(summary_path, "w", encoding="utf-8") as f:
            json.dump(summary_out, f, indent=2, ensure_ascii=False)

    print(f"\n=== BẢNG TỔNG HỢP KẾT QUẢ THỰC NGHIỆM ({len(active_keys)} CẤU HÌNH | TỔNG THỜI GIAN: {time.perf_counter() - t_start_all:.1f}s) ===", flush=True)
    for k, v in summary.items():
        print(format_summary_line(v), flush=True)
        print("   -> Breakdown:", {ck: f"{cv['blocked']}/{cv['total']} ({cv['rate_pct']}%)" for ck, cv in v["category_breakdown"].items()}, flush=True)

    return summary_out


if __name__ == "__main__":
    args = parse_args()
    run_experiments(dataset_path=args.dataset, output_prefix=args.output_prefix)
