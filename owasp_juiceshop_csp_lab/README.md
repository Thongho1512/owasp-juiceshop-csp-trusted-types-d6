# HƯỚNG DẪN TÁI LẬP THỰC NGHIỆM & QUY TRÌNH XỬ LÝ - MÔ HÌNH HÓA DỮ LIỆU TỪ A ĐẾN Z

* **Sinh viên thực hiện**: Hồ Ngọc Thái Thông — **MSSV**: 1150080077 — **Lớp**: 11CNPM1
* **Giảng viên hướng dẫn**: Th.S Phạm Trọng Huynh
* **Đề tài**: Xây dựng và đánh giá khung thực nghiệm về CSP Variants (`L1, L2, L3`), Context-Aware Output Encoding và W3C Trusted Types trong App Lab ([OWASP Juice Shop](https://owasp.org/www-project-juice-shop/) v20.2.0 Architecture).

---

## 1. Danh mục các file bàn giao & Cấu trúc Dự án

Dự án tuân thủ nghiêm ngặt yêu cầu đề tài: **Dữ liệu được xử lý và mô hình hóa 100% bằng code** (từ tập nguyên mẫu thô, chạy qua script tiền xử lý, khử trùng lặp, chia tập train/test không rò rỉ, đến khi mô hình hóa và xuất biểu đồ tương thích trực tiếp với slide báo cáo).

| Tên file bàn giao | Phân loại | Ý nghĩa & Vai trò |
| :--- | :--- | :--- |
| **`juiceshop_raw_dataset.json`** | **Dataset nguyên mẫu (JSON)** | Tập dữ liệu thô ban đầu gồm **66 mẫu** (46 Attack Payloads thu thập trên 6 route + 20 UI Regression test cases) có chứa các mẫu trùng lặp và biến thể cú pháp trước khi xử lý. |
| **`juiceshop_raw_dataset.csv`** | **Dataset nguyên mẫu (CSV)** | Bảng dữ liệu thô dạng bảng để mở trực tiếp trên Excel/Google Sheets phục vụ đối chiếu và kiểm tra minh chứng. |
| **`deduplicate_dataset.py`** <br>*(hoặc `loc_trung_lap.py`)* | **Code Lọc Trùng Lặp Dữ Liệu** | **Mã nguồn chuyên biệt lọc trùng lặp**: Thuật toán Canonical Normalization, Context-Aware Signature Matching, loại bỏ 6 mẫu trùng lặp cú pháp/khoảng trắng/chữ hoa, xuất báo cáo kiểm toán `duplicate_removal_audit.csv`. |
| **`process_dataset.py`** | **Pipeline tiền xử lý bằng Code** | Mã nguồn tự động thực hiện: Schema validation, Canonicalization (chuẩn hóa khoảng trắng/chữ thường), Khử trùng lặp (Deduplication), Gán chữ ký SHA-256, Chia tập Train/Test (30%/70%), Kiểm định Zero Train-Test Leakage và tính SHA-256 toàn vẹn. |
| **`juiceshop_benchmark_dataset.json`** <br>*(hoặc `juiceshop_processed_dataset.json`)* | **Dataset sau xử lý (JSON)** | Tập dữ liệu chuẩn hóa gồm **60 mẫu** (40 Safe Attack + 20 UI Regression) đã được làm sạch, gán chữ ký định danh duy nhất và mã băm toàn vẹn `SHA-256: 38fbd47c268969683f78a4994b005e6e4452052cd649c6df3ea229dfd7d74c7d`. |
| **`juiceshop_processed_dataset.csv`** | **Dataset sau xử lý (CSV)** | Bảng dữ liệu 60 mẫu chuẩn hóa sau xử lý dạng bảng Excel, có đầy đủ cột `canonical_signature`, `split`, `sink_or_feature`. |
| **`model_and_visualize.py`** | **Mô hình hóa & Lập biểu đồ** | Mã nguồn Python đọc toàn bộ dữ liệu dự án và báo cáo slide PowerPoint (`slide_bao_cao_giua_ki_ho_ngoc_thai_thong.pptx`), tính toán mô hình thống kê và xuất biểu đồ vector SVG + ảnh PNG độ nét cao + Dashboard tương tác HTML. |
| **`charts/`** | **Thư mục biểu đồ học thuật** | Chứa toàn bộ biểu đồ vector SVG và ảnh PNG siêu nét: `fig1_dataset_distribution`, `fig2_defense_efficacy`, `fig3_xss_matrix_heatmap`, `fig4_security_utility_pareto`, cùng `data_visualization_dashboard.html`. |
| `run_csp_benchmark.py` | Mã nguồn thực nghiệm | Tự động đọc dữ liệu sau tiền xử lý, bật máy chủ App Lab và điều khiển Selenium Headless Chromium chạy 1.260 lượt qua 3 Seeds (`42, 100, 2026`). |
| `juiceshop_csp_experimental_results.csv` | Kết quả thực nghiệm thô | Bảng kết quả 1.260 dòng (60 mẫu × 7 cấu hình × 3 seeds) đo đạc trực tiếp từ trình duyệt. |
| `summary_metrics.json` | Kết quả tổng hợp | Bảng tổng hợp số liệu đo kiểm (Blocked Payloads, Breakage Rate, F1, Latency, Complexity). |
| `run_all.bat` / `run_all.sh` | Kịch bản thực thi luồng chính 1-click | Script nhấp đúp chạy ngay luồng chính của đề tài: nạp trực tiếp tập dataset sau xử lý, đo kiểm 1.260 lượt Chromium (D0-D6), và xuất biểu đồ mô hình hóa (không hỏi menu, không xử lý lại dữ liệu). |

---

## 2. Quy trình Xử lý Dữ liệu bằng Code (`process_dataset.py`)

Quy trình tiền xử lý dữ liệu được thiết kế khép kín và tự động hóa hoàn toàn theo các bước:

```
[juiceshop_raw_dataset.json] (66 mẫu thô: 46 Attack + 20 UI)
       │
       ▼
 1. Schema Validation (Kiểm tra bắt buộc các trường: id, route, sink/feature, vector/input, split, desc)
       │
       ▼
 2. Canonical Normalization (Chuẩn hóa khoảng trắng thừa \s+, hạ chữ thường để nhận diện biến thể)
       │
       ▼
 3. Deduplication (Phát hiện và khử chính xác 6 mẫu trùng lặp: ATK-002, 012, 020, 031, 033, 040)
       │
       ▼
 4. Canonical Signatures (Sinh chữ ký SHA-256 định danh cho từng mẫu)
       │
       ▼
 5. Zero-Leakage Verification (Kiểm tra tập Train 18 mẫu và Test 42 mẫu không giao nhau)
       │
       ▼
 6. Checksum toàn vẹn (Sinh mã băm SHA-256: 38fbd47c268969683f78a4994b005e6e4452052cd649c6df3ea229dfd7d74c7d)
       │
       ├─────────────────────────────────┬─────────────────────────────────┐
       ▼                                 ▼                                 ▼
[juiceshop_benchmark_dataset.json]  [juiceshop_processed_dataset.csv]  [dataset_quality_report.json]
[juiceshop_processed_dataset.json]  [juiceshop_raw_dataset.csv]
```

### Lệnh chạy độc lập lọc trùng lặp dữ liệu:
```bash
# Cách 1: Chạy file deduplicate_dataset.py
python deduplicate_dataset.py

# Cách 2: Chạy shortcut tiếng Việt
python loc_trung_lap.py
```

Bảng đối chiếu 6 mẫu trùng lặp bị khử bởi thuật toán:
| Mã trùng | Mã gốc | Route & Sink | Kỹ thuật biến thể | Mẫu trùng | Mẫu gốc |
| :---: | :---: | :--- | :--- | :--- | :--- |
| **ATK-002** | ATK-001 | `/profile` (server_template_html) | Biến thể chữ hoa thẻ HTML | `<SCRIPT>window.__xss_triggered=1;</SCRIPT>` | `<script>window.__xss_triggered=1;</script>` |
| **ATK-012** | ATK-011 | `/feedback` (server_stored_html) | Biến thể khoảng trắng thừa | `  <script>window.__xss_triggered=1;</script>  ` | `<script>window.__xss_triggered=1;</script>` |
| **ATK-020** | ATK-019 | `/search` (dom_innerHTML) | Biến thể chữ hoa thuộc tính | `<IMG SRC=x ONERROR="window.__xss_triggered=1">` | `<img src=x onerror="window.__xss_triggered=1">` |
| **ATK-031** | ATK-030 | `/track-result` (dom_insertAdjacentHTML) | Biến thể chữ hoa SVG | `<SVG ONLOAD="window.__xss_triggered=1"></SVG>` | `<svg onload="window.__xss_triggered=1"></svg>` |
| **ATK-033** | ATK-032 | `/score-board` (dom_eval_sink) | Biến thể khoảng trắng JS | `  window.__xss_triggered=1  ` | `window.__xss_triggered=1` |
| **ATK-040** | ATK-039 | `/redirect` (dom_anchor_href) | Biến thể chữ hoa URL scheme | `JAVASCRIPT:window.__xss_triggered=1` | `javascript:window.__xss_triggered=1` |

### Lệnh chạy toàn bộ pipeline tiền xử lý dữ liệu:
```bash
python process_dataset.py
```

---

## 3. Mô hình hóa Dữ liệu bằng Jupyter Notebook (.ipynb) theo Chuẩn AI/ML Thực tế

Trong thực tế phát triển mô hình AI và phân tích dữ liệu, các sơ đồ trực quan hóa được lưu trữ dưới định dạng Jupyter Notebook (`.ipynb`). Bạn chỉ cần **mở file `.ipynb` trực tiếp trong IDE (VS Code / Antigravity)** và bấm nút **Run Cell (▶)** (hoặc xem biểu đồ đã được kết xuất sẵn ngay dưới mỗi cell):

| Tên file Notebook (.ipynb) | Sơ đồ hiển thị khi bấm Run Cell (▶) | Ý nghĩa học thuật |
| :--- | :--- | :--- |
| [**`mo_hinh_1_phan_phoi_dataset.ipynb`**](mo_hinh_1_phan_phoi_dataset.ipynb) | **Sơ đồ 1**: Phân phối Train 30% (n=18) và Test 70% (n=42) | Biểu đồ cột nhóm phân tích Exploratory Data Analysis (EDA) trên 60 mẫu chuẩn. |
| [**`mo_hinh_2_hieu_nang_d0_d5.ipynb`**](mo_hinh_2_hieu_nang_d0_d5.ipynb) | **Sơ đồ 2**: Blocked %, Breakage Rate (Lỗi UI %) và Điểm F1 | Đánh giá so sánh hiệu năng an toàn và độ tương thích của 7 cấu hình D0–D6. |
| [**`mo_hinh_3_ma_tran_xss_heatmap.ipynb`**](mo_hinh_3_ma_tran_xss_heatmap.ipynb) | **Sơ đồ 3**: Ma trận nhiệt tỷ lệ chặn 5 nhóm XSS | Heatmap chi tiết tỷ lệ ngăn chặn (Reflected, Stored, DOM HTML, DOM JS, Gadget). |
| [**`mo_hinh_hoa_du_lieu.ipynb`**](mo_hinh_hoa_du_lieu.ipynb) | **Master Notebook (Tổng hợp cả 3 Sơ đồ)** | Mở trong IDE và nhấn **Run Cell (▶)** trên từng cell để xem từng biểu đồ ngay dưới cell. |

---

## 4. Hướng dẫn Chạy Toàn bộ Thực nghiệm Tự động (1-Click)

### Yêu cầu môi trường:
* Máy tính đã cài **Python 3.10+** (đã tích chọn `Add Python to PATH`).
* Trình duyệt **Google Chrome** (hoặc Chromium).

### Cách 1: Chạy tự động luồng chính của đề tài (1-Click)
* **Trên Windows**: Nhấp đúp chuột trực tiếp vào file **`run_all.bat`**. File sẽ chạy thẳng luồng chính thực nghiệm 1.260 lượt trên trình duyệt Chromium và **chỉ cập nhật 2 sơ đồ cần đến kết quả thực nghiệm** (Mô hình 2: Hiệu năng D0–D6 & F1; Mô hình 3: Ma trận nhiệt 5 nhóm XSS). File không vẽ lại Mô hình 1 vì phân phối tập dữ liệu là cố định từ trước.
* **Nếu cần xử lý/lọc dữ liệu lại**: Nhấp đúp chuột vào file **`prepare_dataset.bat`** (tiền xử lý, lọc trùng lặp và tự động xuất **Mô hình 1: Phân phối tập dữ liệu**).
* **Trên macOS / Linux**: Mở Terminal và chạy `bash run_all.sh`.

### Cách 2: Chạy từng bước bằng dòng lệnh
```bash
# 1. Kích hoạt môi trường ảo
python -m venv .venv
.venv\Scripts\activate   # Trên Windows

# 2. Cài đặt thư viện
pip install -r requirements.txt

# 3. Tiền xử lý dữ liệu và tạo Mô hình 1 (Phân phối dữ liệu Train/Test)
python process_dataset.py
python model_and_visualize.py 1

# 4. Chạy ma trận thực nghiệm 1.260 lượt trên trình duyệt Headless Chromium
python run_csp_benchmark.py

# 5. Cập nhật các sơ đồ phụ thuộc kết quả thực nghiệm (Mô hình 2 & Mô hình 3)
python model_and_visualize.py 2 3
```

---

## 5. Bảng Kết quả Thực nghiệm Chuẩn (D0–D6)

| Cấu hình phòng thủ (`D0–D6`) | Blocked Payloads | Test-Split Blocked | Breakage Rate (Lỗi UI) | Điểm F1 | Violation Reports | Policy Complexity | Độ trễ TB (ms) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `D0 Baseline (No Defense)` | 0/40 (0.0%) | 0.0% | 3/20 (15.0%) | 0.0% | 0 | 0 | 58.16 ± 6.33 ms |
| `D1 CSP-L1 (Allowlist)` | 3/40 (7.5%) | 7.14% | 4/20 (20.0%) | 12.77% | 4 | 44 | 57.98 ± 2.48 ms |
| `D2 CSP-L2 (Nonce + 'self')` | 33/40 (82.5%) | 82.14% | 5/20 (25.0%) | 84.62% | 35 | 51 | 55.26 ± 2.30 ms |
| `D3 CSP-L3 ('strict-dynamic')` | 37/40 (92.5%) | 92.86% | 5/20 (25.0%) | 90.24% | **39** | 51 | 52.99 ± 1.63 ms |
| `D4 Output Encoding (OWASP)` | 21/40 (52.5%) | 50.0% | **0/20 (0.0%)** | 68.85% | 0 | 15 | 55.35 ± 6.45 ms |
| `D5 Trusted Types (Raw Strict)` | 23/40 (57.5%) | 60.71% | 17/20 (85.0%) | 57.5% | 38 | 26 | 54.94 ± 3.98 ms |
| `D6 Hybrid Adaptive (STD)` | **40/40 (100.0%)** | **100.0%** | **0/20 (0.0%)** | **100.0%** | 9 | **114** | 57.10 ± 2.46 ms |

---

## 6. Đánh giá Ngoại suy Đa Tập Dữ Liệu (Dataset B & Dataset C) & Kiểm định Thống kê

Để kiểm chứng khả năng tổng quát hóa ngoài tập Juice Shop (`Dataset A`, 60 mẫu, 1.260 lượt chạy), khung thực nghiệm được mở rộng qua `external_dataset_adapter.py` (chuẩn hóa, khử trùng lặp nội bộ và chặn chồng lấn với Dataset A) và `statistical_evaluation.py` (`multi_dataset_statistical_report.json`):

1. **Dataset B — OWASP XSS Filter Evasion (`datasets/external/dataset_b_processed.json`)**:
   - **Quy mô sau adapter**: 42 Attack + 12 UI Regression (`internal_duplicates_removed = 0`, `cross_overlap_removed = 0`), tổng 1.134 lượt chạy (54 mẫu × 7 cấu hình × 3 seeds).
   - **Hành vi thực tế trên `D0_Baseline`**: 2/42 payload (`EXTB-ATK-004`: `<img/src=x/onerror=alert(1)>` do trình phân tích HTML5 nuốt `/onerror=alert(1)` vào giá trị thuộc tính `src` không dấu ngoặc; `EXTB-ATK-005`: `<img src=x:alert(1) onerror=eval(src)>` phát sinh `SyntaxError: Unexpected end of input`) không kích hoạt ở trạng thái không phòng thủ.
   - **Kết quả chính**: `D3_CSP_L3_StrictDynamic` chặn **40/42 (95.24%)**, lỗi UI **4/12 (33.33%)**, F1 **93.02%** (bị qua mặt bởi `EXTB-ATK-037`, `EXTB-ATK-038`); `D6_Hybrid_Adaptive` chặn **42/42 (100.0%**, Wilson 95% CI: `[91.62%, 100.0%]`), lỗi UI **0/12 (0.0%)**, F1 **100.0%**.
2. **Dataset C — PortSwigger XSS & CSP Bypass (`datasets/external/dataset_c_processed.json`)**:
   - **Quy mô sau adapter**: 42 Attack + 12 UI Regression (`internal_duplicates_removed = 0`, `cross_overlap_removed = 0`), tổng 1.134 lượt chạy.
   - **Hành vi thực tế trên `D0_Baseline`**: **0/42 (0.0%)** bị chặn (toàn bộ 42/42 vector đều kích hoạt thành công khi không có phòng thủ).
   - **Kết quả chính**: `D3_CSP_L3_StrictDynamic` chặn **39/42 (92.86%)**, lỗi UI **3/12 (25.0%)**, F1 **92.86%** (bị qua mặt bởi `EXTC-ATK-032`, `EXTC-ATK-033`, `EXTC-ATK-041`); `D6_Hybrid_Adaptive` chặn **42/42 (100.0%**, Wilson 95% CI: `[91.62%, 100.0%]`), lỗi UI **0/12 (0.0%)**, F1 **100.0%**.
3. **Kiểm định McNemar ghép cặp & Bootstrap 95% CI (`D6` so với các thành phần đơn lẻ)**:
   - **So với `D4_Output_Encoding`**: `D6` vượt trội có ý nghĩa thống kê trên cả 3 tập (Dataset A: +47.50%, `p = 3.81e-6`; Dataset B: +40.48%, `p = 1.53e-5`; Dataset C: +42.86%, `p = 7.63e-6`).
   - **So với `D5_Trusted_Types_Strict`**: `D6` vượt trội có ý nghĩa thống kê trên cả 3 tập (Dataset A: +42.50%, `p = 1.53e-5`; Dataset B: +42.86%, `p = 7.63e-6`; Dataset C: +47.62%, `p = 1.91e-6`) đồng thời loại bỏ hoàn toàn lỗi UI (từ 75.0%–91.67% xuống 0.0%).
   - **So với `D3_CSP_L3_StrictDynamic`**: `D6` tăng tỷ lệ chặn thêm +7.50% (Dataset A, `p = 0.25`, `b=3, c=0`), +4.76% (Dataset B, `p = 0.50`, `b=2, c=0`), và +7.14% (Dataset C, `p = 0.25`, `b=3, c=0`), đồng thời giảm lỗi UI từ 25.0%–33.33% về **0.0%**.
