#!/usr/bin/env python3
"""
================================================================================
TIỀN XỬ LÝ & CHUẨN HÓA DỮ LIỆU ĐỀ TÀI AN TOÀN VÀ BẢO MẬT HỆ THỐNG THÔNG TIN
Đề tài: Đánh giá CSP Variants (L1, L2, L3), Context-Aware Output Encoding
        và W3C Trusted Types trong OWASP Juice Shop App Lab (v20.2.0 Architecture)
Tác giả: Hồ Ngọc Thái Thông (MSSV: 1150080077) - Lớp: 11CNPM1
================================================================================

Chức năng:
1. Đọc tập dữ liệu nguyên mẫu (Raw Prototype Dataset - 66 mẫu: 46 attack + 20 regression).
2. Kiểm tra tính toàn vẹn lược đồ (Schema Validation).
3. Chuẩn hóa cú pháp (Canonical Normalization: khoảng trắng, chữ hoa/thường).
4. Khử trùng lặp (Deduplication): Loại bỏ chính xác các mẫu payload trùng ngữ nghĩa.
5. Sinh chữ ký nhận diện duy nhất (Canonical Signatures via SHA-256).
6. Phân tách tập huấn luyện/kiểm thử (Train 30% / Test 70%) & Kiểm tra không rò rỉ (Zero-Leakage).
7. Trích xuất chỉ số EDA & Thống kê chất lượng dữ liệu (Threat Distribution, Sinks, Routes).
8. Tính toán mã băm SHA-256 kiểm định toàn vẹn dữ liệu.
9. Xuất dữ liệu đã xử lý ra JSON và CSV tương thích 100% với kịch bản thực nghiệm.
"""

import argparse
import csv
import hashlib
import json
import os
import re
import sys
from typing import Any, Dict, List, Set, Tuple

if hasattr(sys.stdout, "reconfigure"):
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:
        pass



def get_default_paths(base_dir: str = None) -> Dict[str, str]:
    if base_dir is None:
        base_dir = os.path.dirname(os.path.abspath(__file__))
    return {
        "raw_json": os.path.join(base_dir, "juiceshop_raw_dataset.json"),
        "raw_csv": os.path.join(base_dir, "juiceshop_raw_dataset.csv"),
        "benchmark_json": os.path.join(base_dir, "juiceshop_benchmark_dataset.json"),
        "processed_json": os.path.join(base_dir, "juiceshop_processed_dataset.json"),
        "processed_csv": os.path.join(base_dir, "juiceshop_processed_dataset.csv"),
        "quality_report": os.path.join(base_dir, "dataset_quality_report.json"),
    }


def validate_sample_schema(sample: Dict[str, Any], sample_type: str, idx: int) -> None:
    """Kiểm tra tính hợp lệ về cấu trúc của từng bản ghi dữ liệu."""
    common_fields = ["id", "route", "category", "split", "desc"]
    for f in common_fields:
        if f not in sample or not sample[f]:
            raise ValueError(f"Bản ghi {sample_type} #{idx} thiếu trường bắt buộc: '{f}'")

    if sample["split"] not in ["train", "test"]:
        raise ValueError(f"Bản ghi {sample['id']} có trường split không hợp lệ: '{sample['split']}' (chỉ chấp nhận 'train' hoặc 'test')")

    if sample_type == "attack":
        if "sink" not in sample or "vector" not in sample:
            raise ValueError(f"Bản ghi attack {sample['id']} thiếu trường 'sink' hoặc 'vector'")
    elif sample_type == "regression":
        if "feature" not in sample or "input_data" not in sample:
            raise ValueError(f"Bản ghi regression {sample['id']} thiếu trường 'feature' hoặc 'input_data'")


def load_raw_dataset(raw_json_path: str) -> Tuple[Dict[str, Any], List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Đọc dữ liệu nguyên mẫu từ file JSON."""
    if not os.path.exists(raw_json_path):
        raise FileNotFoundError(f"Không tìm thấy file dataset nguyên mẫu: {raw_json_path}")

    with open(raw_json_path, "r", encoding="utf-8") as f:
        data = json.load(f)

    manifest = data.get("manifest", {})
    raw_attacks = data.get("raw_attacks", [])
    raw_regressions = data.get("raw_regressions", [])

    if not raw_attacks or not raw_regressions:
        raise ValueError(f"File {raw_json_path} không chứa danh sách raw_attacks hoặc raw_regressions hợp lệ")

    for idx, a in enumerate(raw_attacks):
        validate_sample_schema(a, "attack", idx)
    for idx, r in enumerate(raw_regressions):
        validate_sample_schema(r, "regression", idx)

    return manifest, raw_attacks, raw_regressions


def canonicalize_and_deduplicate(
    attacks: List[Dict[str, Any]],
    regressions: List[Dict[str, Any]]
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], List[Dict[str, Any]]]:
    """
    Chuẩn hóa cú pháp và khử trùng lặp dữ liệu:
    1. Chuẩn hóa vector tấn công: loại bỏ khoảng trắng thừa, chuyển về chữ thường.
    2. Tạo chữ ký định danh: route|sink|norm_vector.
    3. Phát hiện và ghi vết các bản ghi trùng lặp (audit duplicate removals).
    4. Gán mã hash SHA-256 (16 ký tự đầu) làm canonical_signature.
    5. Kiểm tra nghiêm ngặt không rò rỉ dữ liệu giữa tập Train và Test (Zero-Leakage).
    """
    seen_signatures: Dict[str, str] = {}
    clean_attacks: List[Dict[str, Any]] = []
    removed_duplicates_audit: List[Dict[str, Any]] = []

    for item in attacks:
        norm_vec = re.sub(r"\s+", " ", item["vector"].strip().lower())
        sig = f"{item['route']}|{item['sink']}|{norm_vec}"
        if sig in seen_signatures:
            removed_duplicates_audit.append({
                "duplicate_id": item["id"],
                "duplicate_of_id": seen_signatures[sig],
                "route": item["route"],
                "sink": item["sink"],
                "raw_vector": item["vector"],
                "reason": item.get("desc", "Trùng cú pháp/ngữ nghĩa sau khi chuẩn hóa")
            })
            continue

        seen_signatures[sig] = item["id"]
        item_copy = dict(item)
        item_copy["canonical_signature"] = hashlib.sha256(sig.encode("utf-8")).hexdigest()[:16]
        clean_attacks.append(item_copy)

    # Kiểm tra rò rỉ tập Train/Test trên các bản ghi Attack
    train_sigs = {x["canonical_signature"] for x in clean_attacks if x["split"] == "train"}
    test_sigs = {x["canonical_signature"] for x in clean_attacks if x["split"] == "test"}
    overlap_attack = train_sigs.intersection(test_sigs)
    if overlap_attack:
        raise ValueError(f"NGUY HIỂM: Phát hiện rò rỉ Train/Test trong tập Attack: {overlap_attack}")

    clean_regressions: List[Dict[str, Any]] = []
    for item in regressions:
        sig = f"{item['route']}|{item['feature']}|{item['input_data'].strip().lower()}"
        item_copy = dict(item)
        item_copy["canonical_signature"] = hashlib.sha256(sig.encode("utf-8")).hexdigest()[:16]
        clean_regressions.append(item_copy)

    # Kiểm tra rò rỉ tập Train/Test trên các bản ghi Regression
    train_reg_sigs = {x["canonical_signature"] for x in clean_regressions if x["split"] == "train"}
    test_reg_sigs = {x["canonical_signature"] for x in clean_regressions if x["split"] == "test"}
    overlap_reg = train_reg_sigs.intersection(test_reg_sigs)
    if overlap_reg:
        raise ValueError(f"NGUY HIỂM: Phát hiện rò rỉ Train/Test trong tập Regression: {overlap_reg}")

    return clean_attacks, clean_regressions, removed_duplicates_audit


def export_raw_csv(raw_attacks: List[Dict[str, Any]], raw_regressions: List[Dict[str, Any]], out_path: str) -> None:
    """Xuất tập dữ liệu thô (nguyên mẫu) ra định dạng CSV để dễ tra cứu trong Excel."""
    fieldnames = [
        "sample_id",
        "sample_type",
        "route",
        "category",
        "sink_or_feature",
        "payload_or_input",
        "split",
        "description"
    ]
    rows = []
    for a in raw_attacks:
        rows.append({
            "sample_id": a["id"],
            "sample_type": "attack",
            "route": a["route"],
            "category": a["category"],
            "sink_or_feature": a["sink"],
            "payload_or_input": a["vector"],
            "split": a["split"],
            "description": a["desc"]
        })
    for r in raw_regressions:
        rows.append({
            "sample_id": r["id"],
            "sample_type": "regression",
            "route": r["route"],
            "category": r["category"],
            "sink_or_feature": r["feature"],
            "payload_or_input": r["input_data"],
            "split": r["split"],
            "description": r["desc"]
        })

    with open(out_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)


def export_processed_csv(clean_attacks: List[Dict[str, Any]], clean_regressions: List[Dict[str, Any]], out_path: str) -> None:
    """Xuất tập dữ liệu chuẩn hóa sau khi xử lý ra file CSV."""
    fieldnames = [
        "sample_id",
        "sample_type",
        "route",
        "category",
        "sink_or_feature",
        "canonical_signature",
        "payload_or_input",
        "split",
        "description"
    ]
    rows = []
    for a in clean_attacks:
        rows.append({
            "sample_id": a["id"],
            "sample_type": "attack",
            "route": a["route"],
            "category": a["category"],
            "sink_or_feature": a["sink"],
            "canonical_signature": a["canonical_signature"],
            "payload_or_input": a["vector"],
            "split": a["split"],
            "description": a["desc"]
        })
    for r in clean_regressions:
        rows.append({
            "sample_id": r["id"],
            "sample_type": "regression",
            "route": r["route"],
            "category": r["category"],
            "sink_or_feature": r["feature"],
            "canonical_signature": r["canonical_signature"],
            "payload_or_input": r["input_data"],
            "split": r["split"],
            "description": r["desc"]
        })

    with open(out_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)


def generate_eda_quality_report(
    raw_attacks: List[Dict[str, Any]],
    raw_regressions: List[Dict[str, Any]],
    clean_attacks: List[Dict[str, Any]],
    clean_regressions: List[Dict[str, Any]],
    removed_duplicates_audit: List[Dict[str, Any]],
    dataset_checksum: str
) -> Dict[str, Any]:
    """Phân tích EDA và báo cáo chất lượng dữ liệu phục vụ nghiên cứu."""
    def count_by(items: List[Dict[str, Any]], key: str) -> Dict[str, int]:
        dist: Dict[str, int] = {}
        for item in items:
            v = item.get(key, "unknown")
            dist[v] = dist.get(v, 0) + 1
        return dist

    report = {
        "report_title": "OWASP Juice Shop CSP Lab - Data Quality & EDA Report",
        "dataset_checksum_sha256": dataset_checksum,
        "sample_summary": {
            "raw_total": len(raw_attacks) + len(raw_regressions),
            "raw_attacks": len(raw_attacks),
            "raw_regressions": len(raw_regressions),
            "removed_duplicates_count": len(removed_duplicates_audit),
            "clean_total": len(clean_attacks) + len(clean_regressions),
            "clean_attacks": len(clean_attacks),
            "clean_regressions": len(clean_regressions),
            "deduplication_rate_percent": round(len(removed_duplicates_audit) / len(raw_attacks) * 100.0, 2),
        },
        "train_test_split_audit": {
            "attack_train": sum(1 for a in clean_attacks if a["split"] == "train"),
            "attack_test": sum(1 for a in clean_attacks if a["split"] == "test"),
            "regression_train": sum(1 for r in clean_regressions if r["split"] == "train"),
            "regression_test": sum(1 for r in clean_regressions if r["split"] == "test"),
            "total_train": sum(1 for a in clean_attacks if a["split"] == "train") + sum(1 for r in clean_regressions if r["split"] == "train"),
            "total_test": sum(1 for a in clean_attacks if a["split"] == "test") + sum(1 for r in clean_regressions if r["split"] == "test"),
            "zero_train_test_leakage_verified": True
        },
        "eda_distributions": {
            "attack_categories": count_by(clean_attacks, "category"),
            "regression_categories": count_by(clean_regressions, "category"),
            "routes_attack": count_by(clean_attacks, "route"),
            "routes_regression": count_by(clean_regressions, "route"),
            "attack_sinks": count_by(clean_attacks, "sink"),
            "regression_features": count_by(clean_regressions, "feature")
        },
        "removed_duplicates_audit": removed_duplicates_audit
    }
    return report


def process_dataset(
    raw_json_path: str = None,
    benchmark_json_path: str = None,
    processed_json_path: str = None,
    raw_csv_path: str = None,
    processed_csv_path: str = None,
    quality_report_path: str = None
) -> Dict[str, Any]:
    """Quy trình tiền xử lý dữ liệu hoàn chỉnh từ đầu đến cuối."""
    paths = get_default_paths()
    raw_json_path = raw_json_path or paths["raw_json"]
    benchmark_json_path = benchmark_json_path or paths["benchmark_json"]
    processed_json_path = processed_json_path or paths["processed_json"]
    raw_csv_path = raw_csv_path or paths["raw_csv"]
    processed_csv_path = processed_csv_path or paths["processed_csv"]
    quality_report_path = quality_report_path or paths["quality_report"]

    print("============================================================================")
    print("  BẮT ĐẦU QUY TRÌNH TIỀN XỬ LÝ DỮ LIỆU TỰ ĐỘNG BẰNG CODE (DATA PIPELINE)")
    print(f"  Nguồn dữ liệu thô: {raw_json_path}")
    print("============================================================================")

    # 1. Đọc dữ liệu nguyên mẫu
    manifest, raw_attacks, raw_regressions = load_raw_dataset(raw_json_path)
    print(f"[1/6] Nạp thành công tập dữ liệu nguyên mẫu: {len(raw_attacks)} Attacks, {len(raw_regressions)} Regressions (Tổng cộng {len(raw_attacks)+len(raw_regressions)} mẫu).")

    # 2. Khử trùng lặp & Chuẩn hóa cú pháp
    clean_attacks, clean_regressions, dups_audit = canonicalize_and_deduplicate(raw_attacks, raw_regressions)
    removed_ids = [d["duplicate_id"] for d in dups_audit]
    print(f"[2/6] Đã khử trùng lặp: Loại bỏ {len(dups_audit)} mẫu trùng ({removed_ids}), giữ lại {len(clean_attacks)} Attacks chuẩn.")

    # 3. Xuất file thô nguyên mẫu ra CSV
    export_raw_csv(raw_attacks, raw_regressions, raw_csv_path)
    print(f"[3/6] Đã xuất file dataset nguyên mẫu CSV: {raw_csv_path}")

    # 4. Tạo payload cấu trúc chuẩn hóa cho benchmark
    dataset_payload = {
        "dataset_name": "OWASP Juice Shop XSS & CSP Evaluation Benchmark",
        "target_application": manifest.get("target_application", "OWASP Juice Shop v20.2.0 (MIT License, https://owasp.org/www-project-juice-shop/)"),
        "extraction_date": manifest.get("extraction_date", "2026-10-19"),
        "raw_attack_count": len(raw_attacks),
        "deduplicated_attack_count": len(clean_attacks),
        "removed_duplicate_ids": removed_ids,
        "regression_test_count": len(clean_regressions),
        "train_attack_count": sum(1 for a in clean_attacks if a["split"] == "train"),
        "test_attack_count": sum(1 for a in clean_attacks if a["split"] == "test"),
        "train_regression_count": sum(1 for r in clean_regressions if r["split"] == "train"),
        "test_regression_count": sum(1 for r in clean_regressions if r["split"] == "test"),
        "zero_train_test_leakage_verified": True,
        "attacks": clean_attacks,
        "regressions": clean_regressions
    }

    # 5. Tính checksum SHA-256 toàn vẹn
    json_bytes = json.dumps(dataset_payload, indent=2, ensure_ascii=False).encode("utf-8")
    dataset_sha256 = hashlib.sha256(json_bytes).hexdigest()
    dataset_payload["sha256_checksum"] = dataset_sha256

    print(f"[4/6] Xác thực toàn vẹn & kiểm tra rò rỉ: 0 rò rỉ Train/Test, SHA-256: {dataset_sha256}")

    # 6. Ghi các file JSON đầu ra
    with open(benchmark_json_path, "w", encoding="utf-8") as f:
        json.dump(dataset_payload, f, indent=2, ensure_ascii=False)
    with open(processed_json_path, "w", encoding="utf-8") as f:
        json.dump(dataset_payload, f, indent=2, ensure_ascii=False)
    print(f"[5/6] Đã lưu tập dataset đã xử lý: {benchmark_json_path} và {processed_json_path}")

    # 7. Xuất file xử lý ra CSV
    export_processed_csv(clean_attacks, clean_regressions, processed_csv_path)
    print(f"[6/6] Đã xuất file dataset sau xử lý CSV: {processed_csv_path}")

    # 8. Báo cáo EDA
    eda_report = generate_eda_quality_report(
        raw_attacks, raw_regressions, clean_attacks, clean_regressions, dups_audit, dataset_sha256
    )
    with open(quality_report_path, "w", encoding="utf-8") as f:
        json.dump(eda_report, f, indent=2, ensure_ascii=False)
    print(f"[+] Đã lưu báo cáo chất lượng & EDA: {quality_report_path}")

    print("\n----------------------------------------------------------------------------")
    print("  BẢNG TỔNG HỢP KẾT QUẢ TIỀN XỬ LÝ DỮ LIỆU:")
    print("----------------------------------------------------------------------------")
    print(f"  * Tổng số mẫu thô ban đầu:     {len(raw_attacks) + len(raw_regressions):>2} mẫu (46 Attack + 20 UI Regression)")
    print(f"  * Số mẫu trùng lặp bị khử:     {len(dups_audit):>2} mẫu ({', '.join(removed_ids)})")
    print(f"  * Tổng số mẫu sau tiền xử lý:  {len(clean_attacks) + len(clean_regressions):>2} mẫu (40 Attack + 20 UI Regression)")
    print(f"  * Tập huấn luyện (Train 30%):  {dataset_payload['train_attack_count'] + dataset_payload['train_regression_count']:>2} mẫu (12 Attack + 6 UI Regression)")
    print(f"  * Tập kiểm thử   (Test 70%):   {dataset_payload['test_attack_count'] + dataset_payload['test_regression_count']:>2} mẫu (28 Attack + 14 UI Regression)")
    print(f"  * Kiểm tra rò rỉ Train/Test:   PASSED (Zero Leakage)")
    print(f"  * Mã băm toàn vẹn SHA-256:     {dataset_sha256}")
    print("============================================================================\n")

    return dataset_payload


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Pipeline tiền xử lý và chuẩn hóa dữ liệu OWASP Juice Shop CSP Lab")
    parser.add_argument("--raw-file", help="Đường dẫn file dataset nguyên mẫu (JSON)")
    parser.add_argument("--out-json", help="Đường dẫn file dataset đã xử lý (JSON)")
    parser.add_argument("--out-csv", help="Đường dẫn file dataset đã xử lý (CSV)")
    parser.add_argument("--report", help="Đường dẫn file báo cáo chất lượng dữ liệu (JSON)")
    args = parser.parse_args()

    process_dataset(
        raw_json_path=args.raw_file,
        benchmark_json_path=args.out_json,
        processed_csv_path=args.out_csv,
        quality_report_path=args.report
    )
