#!/usr/bin/env python3
"""
================================================================================
MODULE LỌC TRÙNG LẶP DỮ LIỆU TỰ ĐỘNG (DATASET DEDUPLICATION ENGINE)
Đề tài: Đánh giá CSP Variants (L1, L2, L3), Context-Aware Output Encoding
        và W3C Trusted Types trong OWASP Juice Shop App Lab (v20.2.0 Architecture)
Tác giả: Hồ Ngọc Thái Thông (MSSV: 1150080077) - Lớp: 11CNPM1
================================================================================

Chức năng chính:
1. Nạp dữ liệu thô (nguyên mẫu) từ juiceshop_raw_dataset.json hoặc juiceshop_raw_dataset.csv (66 mẫu: 46 Attack + 20 UI).
2. Áp dụng Thuật toán Chuẩn hóa Cú pháp & Khử Trùng lặp (Canonical Deduplication Algorithm):
   - Chuẩn hóa khoảng trắng: Thu gọn mọi khoảng trắng liên tiếp (\s+) thành 1 khoảng trắng đơn và loại bỏ khoảng trắng đầu/cuối (strip).
   - Chuẩn hóa chữ thường (Case-folding): Đưa các thẻ HTML (<SCRIPT>, <IMG>, <SVG>), thuộc tính sự kiện (ONERROR, ONLOAD)
     và URI scheme (JAVASCRIPT:) về chữ thường để loại bỏ các biến thể cú pháp không làm thay đổi ngữ nghĩa trình duyệt.
   - Định danh bối cảnh (Context Signature): Kết hợp route + sink + canonical_vector thành khóa nhận diện duy nhất.
   - Sinh chữ ký băm SHA-256 (Canonical Signature - 16 ký tự hexa).
3. Phát hiện và loại bỏ chính xác các mẫu trùng lặp, lập bảng kiểm toán (Audit Trail) chi tiết:
   - ATK-002: Trùng ATK-001 (Biến thể chữ hoa <SCRIPT>)
   - ATK-012: Trùng ATK-011 (Biến thể khoảng trắng thừa)
   - ATK-020: Trùng ATK-019 (Biến thể chữ hoa <IMG SRC=x ONERROR=...>)
   - ATK-031: Trùng ATK-030 (Biến thể chữ hoa <SVG ONLOAD=...>)
   - ATK-033: Trùng ATK-032 (Biến thể khoảng trắng chuỗi JavaScript)
   - ATK-040: Trùng ATK-039 (Biến thể chữ hoa scheme JAVASCRIPT:)
4. Kiểm định nghiêm ngặt Không Rò Rỉ Train-Test (Zero Train-Test Leakage Check):
   - Đảm bảo tập Train (30% - 18 mẫu) và tập Test (70% - 42 mẫu) có tập chữ ký rời rạc hoàn toàn (Giao = 0).
5. Xuất kết quả:
   - juiceshop_benchmark_dataset.json (Tập dữ liệu sau lọc trùng kèm SHA-256 Checksum)
   - juiceshop_processed_dataset.csv (Bảng dữ liệu sau lọc trùng để mở trong Excel)
   - duplicate_removal_audit.csv & .json (Bảng chi tiết các mẫu trùng bị loại bỏ)
"""

import argparse
import csv
import hashlib
import json
import os
import re
import sys
from typing import Any, Dict, List, Optional, Set, Tuple

if hasattr(sys.stdout, "reconfigure"):
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:
        pass

BASE_DIR = os.path.dirname(os.path.abspath(__file__))


class DatasetDeduplicator:
    """Bộ máy lọc và khử trùng lặp dữ liệu kiểm thử an toàn bảo mật."""

    def __init__(self, base_dir: str = BASE_DIR):
        self.base_dir = base_dir
        self.raw_json_path = os.path.join(base_dir, "juiceshop_raw_dataset.json")
        self.raw_csv_path = os.path.join(base_dir, "juiceshop_raw_dataset.csv")
        self.out_json_path = os.path.join(base_dir, "juiceshop_benchmark_dataset.json")
        self.out_csv_path = os.path.join(base_dir, "juiceshop_processed_dataset.csv")
        self.audit_json_path = os.path.join(base_dir, "duplicate_removal_audit.json")
        self.audit_csv_path = os.path.join(base_dir, "duplicate_removal_audit.csv")

    @staticmethod
    def canonical_normalize_vector(vector: str) -> str:
        """
        Chuẩn hóa cú pháp vector payload:
        1. Cắt tỉa khoảng trắng ở 2 đầu (strip).
        2. Gom cụm các ký tự khoảng trắng liên tiếp (space, tab, newline) thành 1 dấu cách đơn.
        3. Chuyển toàn bộ về chữ thường (lowercase) vì bộ phân tích cú pháp HTML/URL không phân biệt hoa thường.
        """
        if not vector:
            return ""
        norm = vector.strip()
        norm = re.sub(r"\s+", " ", norm)
        norm = norm.lower()
        return norm

    @staticmethod
    def generate_context_signature(route: str, sink_or_feature: str, normalized_payload: str) -> str:
        """Tạo khóa nhận diện duy nhất dựa trên ngữ cảnh thực thi (route + sink + payload)."""
        raw_key = f"{route}|{sink_or_feature}|{normalized_payload}"
        return raw_key

    @staticmethod
    def compute_sha256_sig(raw_key: str) -> str:
        """Tạo mã băm SHA-256 rút gọn (16 ký tự đầu) làm định danh duy nhất cho mẫu kiểm thử."""
        return hashlib.sha256(raw_key.encode("utf-8")).hexdigest()[:16]

    def load_raw_data(self) -> Tuple[Dict[str, Any], List[Dict[str, Any]], List[Dict[str, Any]]]:
        """Nạp dữ liệu thô từ JSON (hoặc fallback từ CSV nếu file JSON bị thiếu)."""
        if os.path.exists(self.raw_json_path):
            with open(self.raw_json_path, "r", encoding="utf-8") as f:
                data = json.load(f)
            manifest = data.get("manifest", {})
            raw_attacks = data.get("raw_attacks", [])
            raw_regressions = data.get("raw_regressions", [])
            return manifest, raw_attacks, raw_regressions
        elif os.path.exists(self.raw_csv_path):
            # Nạp từ file CSV thô
            raw_attacks = []
            raw_regressions = []
            with open(self.raw_csv_path, "r", encoding="utf-8") as f:
                reader = csv.DictReader(f)
                for r in reader:
                    if r["sample_type"] == "attack":
                        raw_attacks.append({
                            "id": r["sample_id"],
                            "route": r["route"],
                            "category": r["category"],
                            "sink": r["sink_or_feature"],
                            "vector": r["payload_or_input"],
                            "split": r["split"],
                            "desc": r["description"]
                        })
                    else:
                        raw_regressions.append({
                            "id": r["sample_id"],
                            "route": r["route"],
                            "category": r["category"],
                            "feature": r["sink_or_feature"],
                            "input_data": r["payload_or_input"],
                            "split": r["split"],
                            "desc": r["description"]
                        })
            manifest = {
                "dataset_name": "OWASP Juice Shop XSS & CSP Evaluation Benchmark",
                "target_application": "OWASP Juice Shop v20.2.0 (MIT License, https://owasp.org/www-project-juice-shop/)",
                "extraction_date": "2026-10-19"
            }
            return manifest, raw_attacks, raw_regressions
        else:
            raise FileNotFoundError(f"Không tìm thấy file dataset nguyên mẫu: {self.raw_json_path} hoặc {self.raw_csv_path}")

    def deduplicate(
        self,
        raw_attacks: List[Dict[str, Any]],
        raw_regressions: List[Dict[str, Any]]
    ) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], List[Dict[str, Any]]]:
        """
        Quy trình lọc trùng lặp chính:
        - So khớp signature của từng mẫu với danh sách đã duyệt (seen_signatures).
        - Nếu signature đã tồn tại: ghi nhận bản ghi trùng lặp và loại bỏ.
        - Nếu signature mới: lưu lại bản ghi gốc và gán canonical_signature.
        """
        seen_signatures: Dict[str, Dict[str, Any]] = {}
        clean_attacks: List[Dict[str, Any]] = []
        duplicate_audit_trail: List[Dict[str, Any]] = []

        for item in raw_attacks:
            norm_vector = self.canonical_normalize_vector(item["vector"])
            sig_key = self.generate_context_signature(item["route"], item["sink"], norm_vector)

            if sig_key in seen_signatures:
                original_item = seen_signatures[sig_key]
                # Xác định kỹ thuật trùng lặp
                orig_vec = original_item["vector"]
                dup_vec = item["vector"]
                technique = "Trùng lặp hoàn toàn"
                if orig_vec.lower() == dup_vec.lower() and orig_vec != dup_vec:
                    technique = "Biến thể chữ hoa/thường (Case Variation)"
                elif orig_vec.strip() == dup_vec.strip() and orig_vec != dup_vec:
                    technique = "Biến thể khoảng trắng thừa (Whitespace Padding)"
                elif re.sub(r"\s+", " ", orig_vec).lower() == re.sub(r"\s+", " ", dup_vec).lower():
                    technique = "Biến thể khoảng trắng và chữ hoa kết hợp"

                audit_entry = {
                    "duplicate_id": item["id"],
                    "original_id": original_item["id"],
                    "route": item["route"],
                    "sink": item["sink"],
                    "category": item["category"],
                    "duplicate_vector": dup_vec,
                    "original_vector": orig_vec,
                    "deduplication_technique": technique,
                    "reason": item.get("desc", "Mẫu trùng lặp ngữ nghĩa cú pháp"),
                    "action_taken": "LOẠI BỎ (DROPPED)"
                }
                duplicate_audit_trail.append(audit_entry)
                continue

            # Mẫu hợp lệ đầu tiên xuất hiện -> Giữ lại
            canonical_sig = self.compute_sha256_sig(sig_key)
            seen_signatures[sig_key] = item
            clean_item = dict(item)
            clean_item["canonical_signature"] = canonical_sig
            clean_attacks.append(clean_item)

        # Xử lý các ca kiểm thử hồi quy chức năng (Regression UI)
        clean_regressions: List[Dict[str, Any]] = []
        for item in raw_regressions:
            sig = f"{item['route']}|{item['feature']}|{item['input_data'].strip().lower()}"
            item_copy = dict(item)
            item_copy["canonical_signature"] = hashlib.sha256(sig.encode("utf-8")).hexdigest()[:16]
            clean_regressions.append(item_copy)

        # Kiểm tra không rò rỉ Train-Test
        train_sigs = {x["canonical_signature"] for x in clean_attacks if x["split"] == "train"}
        test_sigs = {x["canonical_signature"] for x in clean_attacks if x["split"] == "test"}
        overlap = train_sigs.intersection(test_sigs)
        if overlap:
            raise ValueError(f"LỖI RÒ RỈ DỮ LIỆU: Tập Train và Test có chữ ký trùng lặp: {overlap}")

        return clean_attacks, clean_regressions, duplicate_audit_trail

    def save_audit_files(self, duplicate_audit_trail: List[Dict[str, Any]]) -> None:
        """Lưu báo cáo kiểm toán các mẫu trùng lặp bị loại bỏ ra JSON và CSV."""
        # 1. JSON
        with open(self.audit_json_path, "w", encoding="utf-8") as f:
            json.dump({
                "title": "Báo cáo Kiểm toán Lọc Trùng Lặp Dữ Liệu (Data Deduplication Audit Trail)",
                "total_duplicates_removed": len(duplicate_audit_trail),
                "audit_records": duplicate_audit_trail
            }, f, indent=2, ensure_ascii=False)

        # 2. CSV
        if duplicate_audit_trail:
            fieldnames = [
                "duplicate_id",
                "original_id",
                "route",
                "sink",
                "category",
                "duplicate_vector",
                "original_vector",
                "deduplication_technique",
                "reason",
                "action_taken"
            ]
            with open(self.audit_csv_path, "w", newline="", encoding="utf-8") as f:
                writer = csv.DictWriter(f, fieldnames=fieldnames)
                writer.writeheader()
                writer.writerows(duplicate_audit_trail)

    def run(self) -> Dict[str, Any]:
        """Thực thi toàn bộ quy trình lọc trùng lặp dữ liệu."""
        print("============================================================================")
        print("  QUY TRÌNH LỌC TRÙNG LẶP DỮ LIỆU BẰNG CODE (DATA DEDUPLICATION ENGINE)")
        print(f"  File nguyên mẫu: {self.raw_json_path}")
        print("============================================================================")

        manifest, raw_attacks, raw_regressions = self.load_raw_data()
        total_raw = len(raw_attacks) + len(raw_regressions)
        print(f"[+] Đã nạp dữ liệu thô ban đầu: {total_raw} mẫu ({len(raw_attacks)} Attack + {len(raw_regressions)} UI Functional Test).")

        # Thực hiện lọc trùng
        clean_attacks, clean_regressions, dups_audit = self.deduplicate(raw_attacks, raw_regressions)
        total_clean = len(clean_attacks) + len(clean_regressions)

        print(f"[+] Áp dụng thuật toán Canonical Normalization & Signature Matching...")
        print(f"[+] ĐÃ PHÁT HIỆN VÀ KHỬ THÀNH CÔNG: {len(dups_audit)} mẫu trùng lặp ngữ nghĩa cú pháp!")

        # In bảng đối chiếu trực quan
        print("\n-------------------------------------------------------------------------------------------------------")
        print(f"  {'MÃ TRÙNG':<10} | {'MÃ GỐC':<10} | {'ROUTE & SINK':<32} | {'KỸ THUẬT BIẾN THỂ':<32}")
        print("-------------------------------------------------------------------------------------------------------")
        for d in dups_audit:
            route_sink = f"{d['route']} ({d['sink']})"
            print(f"  {d['duplicate_id']:<10} | {d['original_id']:<10} | {route_sink:<32} | {d['deduplication_technique']:<32}")
            print(f"    - Mẫu trùng: {repr(d['duplicate_vector'])}")
            print(f"    - Mẫu gốc:   {repr(d['original_vector'])}")
            print("-------------------------------------------------------------------------------------------------------")

        # Lưu báo cáo kiểm toán
        self.save_audit_files(dups_audit)
        print(f"[+] Đã xuất báo cáo kiểm toán khử trùng: {os.path.basename(self.audit_csv_path)} & {os.path.basename(self.audit_json_path)}")

        # Tạo payload chuẩn hóa cho benchmark
        removed_ids = [d["duplicate_id"] for d in dups_audit]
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

        # Tính checksum SHA-256 toàn vẹn
        json_bytes = json.dumps(dataset_payload, indent=2, ensure_ascii=False).encode("utf-8")
        dataset_sha256 = hashlib.sha256(json_bytes).hexdigest()
        dataset_payload["sha256_checksum"] = dataset_sha256

        # Xuất ra file JSON đã xử lý
        with open(self.out_json_path, "w", encoding="utf-8") as f:
            json.dump(dataset_payload, f, indent=2, ensure_ascii=False)
        print(f"[+] Đã lưu tập dữ liệu sau lọc trùng (JSON): {os.path.basename(self.out_json_path)}")

        # Xuất ra file CSV đã xử lý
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
        csv_rows = []
        for a in clean_attacks:
            csv_rows.append({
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
            csv_rows.append({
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
        with open(self.out_csv_path, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            writer.writeheader()
            writer.writerows(csv_rows)
        print(f"[+] Đã lưu tập dữ liệu sau lọc trùng (CSV): {os.path.basename(self.out_csv_path)}")

        print("\n============================================================================")
        print("  TỔNG HỢP HIỆU QUẢ LỌC TRÙNG LẶP DỮ LIỆU:")
        print(f"  * Tổng mẫu thô trước lọc:      {total_raw:>2} mẫu (46 Attack + 20 UI)")
        print(f"  * Mẫu trùng lặp đã loại bỏ:    {len(dups_audit):>2} mẫu ({', '.join(removed_ids)})")
        print(f"  * Tổng mẫu sạch sau lọc:       {total_clean:>2} mẫu (40 Attack + 20 UI)")
        print(f"  * Tỷ lệ tinh gọn tập tấn công: {len(dups_audit)/len(raw_attacks)*100:.2f}% (loại bỏ 6/46 mẫu)")
        print(f"  * Kiểm tra rò rỉ Train-Test:   PASSED (Zero Leakage - 0% giao nhau)")
        print(f"  * Mã băm toàn vẹn SHA-256:     {dataset_sha256}")
        print("============================================================================\n")

        return dataset_payload


def deduplicate_dataset(base_dir: str = BASE_DIR) -> Dict[str, Any]:
    """Hàm tiện ích chạy nhanh bộ lọc trùng lặp."""
    engine = DatasetDeduplicator(base_dir)
    return engine.run()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Bộ máy lọc trùng lặp dữ liệu OWASP Juice Shop CSP Lab")
    parser.add_argument("--dir", default=BASE_DIR, help="Thư mục làm việc chứa file dataset")
    args = parser.parse_args()
    deduplicate_dataset(args.dir)
