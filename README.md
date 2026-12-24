# Đánh giá Khung Thực nghiệm CSP Variants, Output Encoding và W3C Trusted Types trên OWASP Juice Shop (Defense Pipeline D6 & LODO)

Đồ án cuối kỳ học phần **An toàn và Hệ thống Thông tin** — Khoa Công nghệ Thông tin, Trường Đại học Tài nguyên và Môi trường TP.HCM.

* **Sinh viên thực hiện:** Hồ Ngọc Thái Thông — **MSSV:** `1150080077` — **Lớp:** `11CNPM1`
* **Giảng viên hướng dẫn:** Th.S Phạm Trọng Huynh
* **Năm học:** 2025 – 2026

---

## 1. Giới thiệu & Tóm tắt Kết quả

Đề tài xây dựng khung thực nghiệm tự động hợp nhất (`owasp_juiceshop_csp_lab/run_pipeline.py`) trên Selenium WebDriver và trình duyệt Headless Chrome đối với bề mặt mô phỏng kiến trúc **OWASP Juice Shop v20.2.0** (6 route: `/profile`, `/feedback`, `/search`, `/track-result`, `/score-board`, `/redirect`).

Hệ thống đối chiếu 6 cấu hình nền (`D0`–`D5`) với kiến trúc phòng thủ bốn tầng **`D6`** trên 3 tập dữ liệu độc lập (Dataset A: 40 tấn công / 20 UI; Dataset B: 42 / 12; Dataset C: 42 / 12) qua 3 hạt giống ngẫu nhiên (`42, 100, 2026`), tổng cộng **3.528 lượt chạy chuẩn** và **1.008 lượt đối chiếu ứng viên**:

* **Tầng 1:** Context-Aware Output Encoding theo chuẩn OWASP ASVS.
* **Tầng 2:** Chuyển đổi sự kiện nội tuyến sang `addEventListener` kèm Dual Safe CSP `C1+C2` (EasyCSPeasy, loại bỏ `'unsafe-inline'` và `'unsafe-hashes'`).
* **Tầng 3:** Giám sát TrustyMon hai pha (`Extraction` thuần trên tập huấn luyện 30% của Dataset A, chuẩn hóa `pathname` và băm FNV-1a 64-bit).
* **Tầng 4:** W3C Trusted Types `"default"` policy tích hợp **DOMPurify v3.5.1** và **HTML Sanitizer API** (`inSanitizer` recursion guard).

| Tập dữ liệu | Tỷ lệ chặn XSS (`D6`) | Wilson 95% CI | Lỗi giao diện (`D6`) | Điểm $F_1$ | Độ trễ trung bình |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Dataset A (Juice Shop)** | **100,0%** (40/40) | `[91,24%, 100,0%]` | 15,00% (3/20) | 96,39% | 66,84 ± 6,61 ms |
| **Dataset B (OWASP Evasion)** | **100,0%** (42/42) | `[91,62%, 100,0%]` | 8,33% (1/12) | 98,82% | 64,35 ± 3,86 ms |
| **Dataset C (PortSwigger CSP)** | **100,0%** (42/42) | `[91,62%, 100,0%]` | 25,00% (3/12) | 96,55% | 69,10 ± 6,53 ms |
| **Trung bình đa tập (3-fold LODO)** | **100,0%** | — | **16,11%** | **97,25%** | **66,76 ms** (< 100 ms RAIL) |

---

## 2. Cấu trúc Thư mục Dự án

```text
.
├── README.md                                  # Tài liệu tổng quan & hướng dẫn chạy dự án
├── requirements.txt                           # Thư viện Python cho thực nghiệm, báo cáo và kiểm thử
├── .gitignore                                 # Loại trừ môi trường ảo (.venv), cache và tệp tạm Office
├── owasp_juiceshop_csp_lab/                   # Mã nguồn cốt lõi của khung thực nghiệm D0–D6
│   ├── README.md                              # Hướng dẫn chi tiết quy trình tiền xử lý & notebook
│   ├── requirements.txt                       # Thư viện riêng cho lab thực nghiệm
│   ├── run_pipeline.py                        # Pipeline hợp nhất 5 giai đoạn (Dataset A/B/C, LODO, thống kê, biểu đồ)
│   ├── run_csp_benchmark.py                   # Máy chủ App Lab cục bộ & trình chạy Selenium Chrome
│   ├── process_dataset.py                     # Chuẩn hóa, khử trùng lặp, tách Train/Test 30/70, SHA-256
│   ├── deduplicate_dataset.py                 # Bộ lọc trùng lặp chuẩn hóa cú pháp
│   ├── external_dataset_adapter.py            # Bộ chuyển đổi & kiểm định chéo Dataset B, Dataset C
│   ├── statistical_evaluation.py              # Wilson 95% CI, kiểm định McNemar, Bootstrap 95% CI
│   ├── model_and_visualize.py                 # Mô hình hóa và trực quan hóa dữ liệu
│   ├── python_charts.py                       # Sinh 6 biểu đồ học thuật chuẩn báo cáo
│   ├── python_charts_30slides.py              # Sinh các biểu đồ bổ sung cho slide 30 trang
│   ├── vendor/                                # Thư viện DOMPurify v3.5.1 (purify.min.js + license)
│   ├── datasets/                              # Dữ liệu thô, đã xử lý và dữ liệu ngoài phân phối (A, B, C)
│   ├── charts/                                # Toàn bộ biểu đồ PNG/SVG, slides30/ và minh chứng terminal
│   ├── mo_hinh_*.ipynb                        # 4 Jupyter Notebook trực quan hóa EDA, D0–D6 và Heatmap
│   ├── *.json / *.csv                         # Kết quả thực nghiệm thô, summary metrics và LODO trace
│   └── tests/                                 # 38 unit/integration tests của khung thực nghiệm
├── report/                                    # Sản phẩm báo cáo & trình chiếu cuối kỳ
│   ├── bao_cao_cuoi_ki_ho_ngoc_thai_thong.docx  # Báo cáo Word cuối kỳ (.docx)
│   ├── bao_cao_cuoi_ki_ho_ngoc_thai_thong.md    # Bản nguồn Markdown của báo cáo
│   └── 1150080077_HoNgocThaiThong.pptx          # Slide thuyết trình 30 trang (.pptx)
├── docs/                                      # Tài liệu tham khảo & tài nguyên minh họa
│   ├── ppt_assets/                            # Hình trích xuất từ bài báo khoa học & công thức toán
│   ├── references/                            # Các bài báo tham khảo PDF (Weichselbaum, Roth, Kaleli, Sabino)
│   ├── verified_citations_ledger_2026-12-17.md
│   └── verified_references_report.{md,json}
├── scripts/                                   # Script sinh slide & hỗ trợ rà soát tài liệu tham khảo
│   ├── generate_30slides_presentation.py
│   ├── scrapling_lit_search.py
│   └── requirements_lit_search.txt
└── tests/                                     # Kiểm thử tự động cho báo cáo, slide, biểu đồ và trích dẫn
```

---

## 3. Hướng dẫn Cài đặt & Chạy Chương trình

### Yêu cầu môi trường
* **Python 3.10+** (đã kiểm thử trên Python 3.11)
* **Google Chrome** (hoặc Chromium) nếu chạy lại thực nghiệm trình duyệt từ đầu

### Bước 1: Tạo môi trường ảo và cài đặt thư viện
```bash
python -m venv .venv
# Windows:
.venv\Scripts\activate
# macOS / Linux:
# source .venv/bin/activate

pip install -r requirements.txt
```

### Bước 2: Chạy tái lập dữ liệu, thống kê và sinh lại toàn bộ biểu đồ (nhanh, không cần mở Chrome)
```bash
cd owasp_juiceshop_csp_lab
python run_pipeline.py --skip-benchmarks
```

### Bước 3: Chạy toàn bộ thực nghiệm trên Headless Chrome (3.528 + 1.008 lượt)
```bash
cd owasp_juiceshop_csp_lab
python run_pipeline.py
# Hoặc trên Windows: chạy run_all.bat
```

### Bước 4: Sinh lại bộ slide PowerPoint 30 trang
```bash
python scripts/generate_30slides_presentation.py
```

---

## 4. Kiểm thử Tự động (Verification)

Chạy toàn bộ kiểm thử của lab, biểu đồ, báo cáo Word, slide thuyết trình và sổ trích dẫn (khi cài đủ `requirements.txt` ở root vào `.venv` chung hoặc chạy từng môi trường):
```bash
# Nếu dùng 1 môi trường ảo đã cài đầy đủ root requirements.txt:
pytest owasp_juiceshop_csp_lab/tests tests/ -q

# Hoặc tách riêng môi trường lab (.venv) và môi trường báo cáo/slide:
owasp_juiceshop_csp_lab\.venv\Scripts\python.exe -m pytest owasp_juiceshop_csp_lab/tests tests/test_python_charts.py tests/test_30slides_charts.py -q
python -m pytest tests/test_30slides_presentation.py tests/test_core_papers_ledger.py tests/test_humanize_report.py tests/test_ppt_visual_assets.py tests/test_scrapling_lit_search.py tests/test_sync_report_validation_and_refs.py -q
```
