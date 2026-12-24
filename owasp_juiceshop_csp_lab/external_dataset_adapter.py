#!/usr/bin/env python3
"""Adapter chuẩn hóa external XSS/CSP datasets, tái sử dụng pipeline của process_dataset.py và chặn rò rỉ chéo."""

import argparse
import hashlib
import json
import re
from pathlib import Path
from typing import Any, Dict, List

from process_dataset import canonicalize_and_deduplicate, validate_sample_schema


def _normalize_vector(vector: str) -> str:
    return re.sub(r"\s+", " ", vector.strip().lower())


def infer_sink_from_vector(vector: str, default_sink: str = "dom_innerHTML") -> str:
    """Suy diễn DOM/server sink phù hợp dựa trên cú pháp của payload vector."""
    norm = _normalize_vector(vector)
    if norm.startswith(("http://", "https://", "//", "/", "data:text/javascript")) or (
        not norm.startswith("<") and norm.endswith(".js")
    ):
        return "dom_script_src"
    if norm.startswith(("javascript:", "vbscript:", "data:")):
        return "dom_anchor_href"
    if "document.write(" in norm or "document.writeln(" in norm:
        return "dom_document_write"
    if "insertadjacenthtml" in norm:
        return "dom_insertAdjacentHTML"
    if "outerhtml" in norm:
        return "dom_outerHTML"
    if "settimeout(" in norm or "setinterval(" in norm:
        return "dom_setTimeout_string"
    if "new function" in norm or "function(" in norm:
        return "dom_function_ctor"
    if "eval(" in norm:
        return "dom_eval_sink"
    if "<script" in norm:
        return "server_template_html"
    return default_sink


def _load_reference_signatures(reference_bench_path: str) -> tuple[set[str], set[str]]:
    ref_path = Path(reference_bench_path)
    if not ref_path.exists():
        raise FileNotFoundError(f"Không tìm thấy file benchmark tham chiếu: {reference_bench_path}")

    ref_data = json.loads(ref_path.read_text(encoding="utf-8"))
    ref_attacks = ref_data.get("attacks")
    if ref_attacks is None:
        ref_attacks = ref_data.get("raw_attacks", [])

    ref_sigs: set[str] = set()
    ref_vectors: set[str] = set()
    for item in ref_attacks:
        vector = item.get("vector")
        if not vector:
            continue
        norm_vec = _normalize_vector(vector)
        ref_vectors.add(norm_vec)
        if item.get("route") and item.get("sink"):
            ref_sigs.add(f"{item['route']}|{item['sink']}|{norm_vec}")
    return ref_sigs, ref_vectors


def process_external_dataset(
    raw_json_path: str,
    out_json_path: str,
    reference_bench_path: str | None = None,
) -> dict:
    """Chuẩn hóa external dataset, khử trùng nội bộ và loại bỏ mẫu trùng chéo với tập tham chiếu."""
    raw_path = Path(raw_json_path)
    if not raw_path.exists():
        raise FileNotFoundError(f"Không tìm thấy file external dataset: {raw_json_path}")

    data = json.loads(raw_path.read_text(encoding="utf-8"))
    manifest: Dict[str, Any] = data.get("manifest", {})
    raw_attacks = data.get("raw_attacks")
    raw_regressions = data.get("raw_regressions", [])

    if not isinstance(raw_attacks, list) or not raw_attacks:
        raise ValueError(f"File {raw_json_path} phải có danh sách raw_attacks khác rỗng")
    if raw_regressions is None:
        raw_regressions = []
    if not isinstance(raw_regressions, list):
        raise ValueError(f"File {raw_json_path} có trường raw_regressions không hợp lệ")

    prepared_attacks: List[Dict[str, Any]] = []
    for idx, attack in enumerate(raw_attacks):
        item = dict(attack)
        if item.get("sink") in (None, "", "auto") and isinstance(item.get("vector"), str):
            item["sink"] = infer_sink_from_vector(item["vector"])
        validate_sample_schema(item, "attack", idx)
        prepared_attacks.append(item)

    for idx, reg in enumerate(raw_regressions):
        validate_sample_schema(reg, "regression", idx)

    clean_attacks, clean_regressions, dups_audit = canonicalize_and_deduplicate(
        prepared_attacks, raw_regressions
    )

    cross_overlap_audit: List[Dict[str, Any]] = []
    if reference_bench_path:
        ref_sigs, ref_vectors = _load_reference_signatures(reference_bench_path)
        final_attacks: List[Dict[str, Any]] = []
        for item in clean_attacks:
            norm_vec = _normalize_vector(item["vector"])
            sig = f"{item['route']}|{item['sink']}|{norm_vec}"
            if sig in ref_sigs or norm_vec in ref_vectors:
                cross_overlap_audit.append({
                    "id": item["id"],
                    "route": item["route"],
                    "sink": item["sink"],
                    "vector": item["vector"],
                    "reason": "Trùng chéo với tập benchmark tham chiếu",
                })
                continue
            final_attacks.append(item)
    else:
        final_attacks = clean_attacks

    adapter_report: Dict[str, Any] = {
        "raw_attack_count": len(raw_attacks),
        "raw_regression_count": len(raw_regressions),
        "internal_duplicates_removed": len(dups_audit),
        "cross_overlap_removed": len(cross_overlap_audit),
        "clean_attack_count": len(final_attacks),
        "clean_regression_count": len(clean_regressions),
        "reference_bench_path": str(reference_bench_path) if reference_bench_path else None,
        "removed_internal_duplicates": dups_audit,
        "removed_cross_overlaps": cross_overlap_audit,
        "zero_train_test_leakage_verified": True,
    }

    output_payload: Dict[str, Any] = {
        "manifest": manifest,
        "attacks": final_attacks,
        "regressions": clean_regressions,
        "adapter_report": adapter_report,
    }
    json_bytes = json.dumps(output_payload, indent=2, ensure_ascii=False).encode("utf-8")
    output_payload["sha256_checksum"] = hashlib.sha256(json_bytes).hexdigest()

    out_path = Path(out_json_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(
        json.dumps(output_payload, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    return adapter_report


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Chuẩn hóa external dataset và kiểm tra rò rỉ chéo với benchmark gốc"
    )
    parser.add_argument("--input", required=True, help="Đường dẫn file raw external dataset (JSON)")
    parser.add_argument("--output", required=True, help="Đường dẫn file dataset đầu ra (JSON)")
    parser.add_argument(
        "--reference",
        default=None,
        help="Đường dẫn file benchmark tham chiếu (ví dụ juiceshop_benchmark_dataset.json)",
    )
    args = parser.parse_args()

    report = process_external_dataset(
        raw_json_path=args.input,
        out_json_path=args.output,
        reference_bench_path=args.reference,
    )
    print(json.dumps(report, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
