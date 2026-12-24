import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

SUPPORTED_ATTACK_CATEGORIES = {
    "Reflected_XSS",
    "Stored_XSS",
    "DOM_HTML_Sink",
    "DOM_JS_Sink",
    "CSP_Gadget_Bypass",
}

SUPPORTED_SINKS = {
    "server_template_html",
    "server_stored_html",
    "server_template_attr",
    "dom_innerHTML",
    "dom_outerHTML",
    "dom_insertAdjacentHTML",
    "dom_document_write",
    "dom_eval_sink",
    "dom_setTimeout_string",
    "dom_function_ctor",
    "dom_script_src",
    "dom_script_text",
    "dom_anchor_href",
}

SUPPORTED_FEATURES = {
    "product_card_innerHTML",
    "order_status_timeline",
    "shipping_address_card",
    "challenge_progress_bar",
    "loyalty_points_summary",
    "search_badge_highlight",
    "filter_summary_banner",
    "empty_search_notice",
    "customer_formatted_review",
    "star_rating_badge_dom",
    "coupon_banner_insertAdjacent",
    "delivery_eta_outerHTML",
    "legit_inline_config_script",
    "dynamic_lazy_chunk_loader",
    "analytics_sub_script",
    "external_partner_cdn_widget",
    "profile_quoted_nickname",
    "safe_external_partner_link",
    "legacy_inline_onclick_button",
    "legacy_new_function_template",
}

EXTERNAL_DATASETS = [
    "dataset_b_owasp_evasion_raw.json",
    "dataset_c_portswigger_csp_raw.json",
]


def _norm_text(value: str) -> str:
    return re.sub(r"\s+", " ", value.strip().lower())


def test_external_raw_datasets_exist_and_valid_schema():
    juiceshop_raw = json.loads(
        (ROOT / "juiceshop_raw_dataset.json").read_text(encoding="utf-8")
    )
    baseline_vectors = {
        _norm_text(item["vector"]) for item in juiceshop_raw["raw_attacks"]
    }

    seen_external_vectors = set()

    for name in EXTERNAL_DATASETS:
        path = ROOT / "datasets" / "external" / name
        assert path.exists(), f"Missing {path}"
        data = json.loads(path.read_text(encoding="utf-8"))

        manifest = data.get("manifest", {})
        assert manifest.get("source_url"), f"{name}: missing manifest.source_url"
        assert manifest.get("license"), f"{name}: missing manifest.license"

        attacks = data.get("raw_attacks", [])
        regressions = data.get("raw_regressions", [])
        assert len(attacks) >= 40, f"{name}: expected >= 40 raw_attacks, got {len(attacks)}"
        assert len(regressions) >= 10, f"{name}: expected >= 10 raw_regressions, got {len(regressions)}"

        seen_ids = set()
        seen_signatures = set()
        for item in attacks:
            for field in ("id", "route", "category", "sink", "vector", "split", "desc"):
                assert field in item and item[field], f"{name}: missing {field} in {item}"
            assert item["id"] not in seen_ids, f"{name}: duplicate id {item['id']}"
            seen_ids.add(item["id"])
            assert item["category"] in SUPPORTED_ATTACK_CATEGORIES, f"{name}: unsupported category {item['category']}"
            assert item["sink"] in SUPPORTED_SINKS, f"{name}: unsupported sink {item['sink']}"
            assert item["split"] in {"train", "test"}, f"{name}: invalid split {item['split']}"

            norm_vec = _norm_text(item["vector"])
            sig = (item["route"], item["sink"], norm_vec)
            assert sig not in seen_signatures, f"{name}: duplicate signature {sig}"
            seen_signatures.add(sig)
            assert norm_vec not in baseline_vectors, f"{name}: duplicates juiceshop vector {item['vector']}"
            assert norm_vec not in seen_external_vectors, f"{name}: duplicates external vector {item['vector']}"
            seen_external_vectors.add(norm_vec)

        for item in regressions:
            for field in ("id", "route", "category", "feature", "input_data", "split", "desc"):
                assert field in item and item[field], f"{name}: missing {field} in {item}"
            assert item["id"] not in seen_ids, f"{name}: duplicate id {item['id']}"
            seen_ids.add(item["id"])
            assert item["feature"] in SUPPORTED_FEATURES, f"{name}: unsupported feature {item['feature']}"
            assert item["split"] in {"train", "test"}, f"{name}: invalid split {item['split']}"
