# TRƯỜNG ĐẠI HỌC TÀI NGUYÊN VÀ MÔI TRƯỜNG TP.HCM
## KHOA CÔNG NGHỆ THÔNG TIN – BỘ MÔN AN TOÀN THÔNG TIN
***

# BÁO CÁO ĐỒ ÁN CUỐI KỲ
### HỌC PHẦN: AN TOÀN VÀ HỆ THỐNG THÔNG TIN
**ĐỀ TÀI:**
## ĐÁNH GIÁ KHUNG THỰC NGHIỆM VỀ CSP VARIANTS, OUTPUT ENCODING VÀ W3C TRUSTED TYPES TRÊN OWASP JUICE SHOP: DEFENSE PIPELINE D6 VÀ CHỌN LỌC ĐA TẬP LODO

***

**Giảng viên hướng dẫn:** Th.S Phạm Trọng Huynh  
**Sinh viên thực hiện:** Hồ Ngọc Thái Thông  
**Mã số sinh viên:** 1150080077  
**Lớp sinh hoạt:** 11CNPM1  
**Thời gian thực hiện:** Học kỳ I – Năm học 2025–2026  
**Mã nguồn GitHub:** https://github.com/Thongho1512/owasp-juiceshop-csp-trusted-types-d6  

***

## TÓM TẮT

Cross-Site Scripting (XSS) chiếm 12,25% tổng số lỗ hổng phần mềm công bố trên Cơ sở dữ liệu Lỗ hổng Quốc gia (NVD) [6] và xuất hiện trên khoảng 25% số website được khảo sát [5]. Trên các ứng dụng web đơn trang (SPA), dữ liệu đầu vào thường đi qua hơn 60 điểm tiếp nhận nguy hiểm trên Document Object Model (DOM injection sinks) [8]. Khi áp dụng các biện pháp đơn lẻ như mã hóa đầu ra phía máy chủ hoặc danh sách trắng Content Security Policy (CSP), hệ thống thường bỏ sót lỗ hổng phía máy khách hoặc làm gián đoạn các luồng giao diện đang hoạt động [1], [2], [3].

Đề tài xây dựng khung thực nghiệm tự động hợp nhất (`run_pipeline.py`) trên Selenium WebDriver và trình duyệt Headless Chrome 158 đối với bề mặt mô phỏng OWASP Juice Shop v20.2.0 [11]. Hệ thống đánh giá đồng thời sáu cấu hình cơ sở (`D0` đến `D5`) cùng kiến trúc phòng thủ bốn tầng `D6` trên ba tập dữ liệu độc lập (Dataset A gồm 40 vector tấn công và 20 luồng giao diện; Dataset B gồm 42 và 12; Dataset C gồm 42 và 12) qua ba hạt giống ngẫu nhiên (`42, 100, 2026`), tương ứng 3.528 lượt chạy chuẩn và 1.008 lượt đối chiếu ứng viên. Trên Dataset A, cấu hình `D1` chỉ chặn được 7,5% mẫu tấn công (vỡ 20,0% giao diện), `D3` chặn 92,5% nhưng bỏ sót 3/8 mẫu `DOM_JS_Sink` và vỡ 25,0% giao diện, `D4` giữ nguyên vẹn giao diện (0,0% lỗi) nhưng chỉ chặn 52,5%, còn `D5` bật thô Trusted Types gây lỗi 85,0% luồng chức năng và chỉ chặn 57,5%.

Qua cổng tuyển chọn đa tập kết hợp kiểm chứng chéo 3-fold Leave-One-Dataset-Out (`LODO`), cấu hình `D6` (gồm mã hóa đầu ra theo ngữ cảnh [12], chuyển đổi sự kiện nội tuyến kèm Dual Safe CSP `C1+C2` [4], giám sát TrustyMon học thuần trên tập huấn luyện [5], và `default` policy sử dụng DOMPurify v3.5.1 [10] cùng HTML Sanitizer API [9]) thắng đồng thuận trên cả ba phép tách `LODO`. Cấu hình `D6` đạt tỷ lệ chặn 100,0% trên cả ba tập A, B, C (khác biệt có ý nghĩa thống kê với $p < 0,001$ theo kiểm định McNemar so với `D4` và `D5`), giảm tỷ lệ lỗi giao diện trung bình xuống 16,11% (15,0% trên A, 8,33% trên B, 25,0% trên C), đạt điểm cân bằng trung bình $F_1 = 97,25\%$ và độ trễ trung bình 66,76 ms (66,84 ms trên A, 64,35 ms trên B, 69,10 ms trên C), nằm dưới ngưỡng phản hồi 100 ms của mô hình Google RAIL [13].

***

# 1. GIỚI THIỆU

## 1.1. Bối cảnh và các công trình nền tảng

Các ứng dụng web hiện đại ngày càng chuyển dịch sang kiến trúc Single-Page Application (SPA) với Node.js, Express và các thư viện phía máy khách như Angular, nơi thao tác kết xuất và điều hướng diễn ra trực tiếp trên cây Document Object Model (DOM) tại trình duyệt [11]. Do dữ liệu đi qua API dưới dạng JSON rồi được mã JavaScript gán trực tiếp vào các hàm DOM như `innerHTML`, `outerHTML`, `eval()` hoặc `script.src`, bề mặt tấn công DOM-based XSS mở rộng nhanh hơn khả năng kiểm soát của các bộ lọc phía máy chủ. Theo thống kê NVD được Sabino và cộng sự dẫn lại, XSS chiếm 12,25% tổng số lỗ hổng phần mềm đã công bố [6]; trong khi Park và cộng sự ghi nhận khoảng 25% website tồn tại lỗ hổng XSS, gần 10% trang thuộc Alexa Top 10.000 từng mắc DOM-XSS, và chỉ 10,5% lỗ hổng DOM-XSS được vá trong vòng một tháng [5].

Để kiểm soát các đường tiêm nhiễm này, cộng đồng phát triển chuẩn web tập trung vào ba cơ chế chính: mã hóa đầu ra và làm sạch theo ngữ cảnh trong OWASP ASVS [12], chính sách Content Security Policy (CSP) giới hạn nguồn thực thi mã kịch bản [7], và đặc tả W3C Trusted Types nhằm kiểm soát hơn 60 DOM injection sinks thông qua các kiểu đối tượng bắt buộc (`TrustedHTML`, `TrustedScript`, `TrustedScriptURL`) [8]. Tuy vậy, các nghiên cứu thực nghiệm quy mô lớn ghi nhận khoảng cách đáng kể giữa năng lực lý thuyết và thực tế vận hành.

Weichselbaum và cộng sự khảo sát khoảng 100 tỷ trang (1.680.867 máy chủ và 26.011 chính sách CSP duy nhất) và phát hiện 94,72% chính sách chống XSS có thể bị qua mặt; 14 trong số 15 tên miền được đưa vào danh sách trắng phổ biến nhất chứa điểm cuối JSONP hoặc script gadget không an toàn, 75,81% chính sách dựa vào danh sách trắng dễ bị vô hiệu hóa, khiến 99,34% máy chủ triển khai CSP thiếu lớp bảo vệ XSS hữu hiệu [1]. Tác giả đề xuất cơ chế cryptographic nonce kết hợp từ khóa `'strict-dynamic'` [1], về sau được đưa vào W3C CSP Level 3 và tài liệu Strict CSP của Google [7], [13]. Mở rộng góc nhìn theo chiều dọc trên 10.000 tên miền qua Internet Archive, Roth và cộng sự (NDSS 2020) cho thấy 56% website thử nghiệm `Content-Security-Policy-Report-Only` để hạn chế nội dung đã dừng lại mà không chuyển sang chế độ cưỡng chế (trong 449 trang thử nghiệm, 233 trang không bao giờ bật cưỡng chế, 216 trang bật nhưng chỉ 130 trang giữ mục tiêu hạn chế nội dung), còn ở nhóm 1.032 trang cưỡng chế cuối kỳ khảo sát thì chỉ 421 trang (~41%) hạn chế script và gần 90% vẫn giữ `'unsafe-inline'` [2].

Đối với cơ chế Trusted Types ở tầng DOM, dù số liệu Chrome Platform Status ghi nhận mức áp dụng khoảng 13,3% (tăng từ 5,8%) [6], nghiên cứu khả dụng của Roth và cộng sự (USENIX Security 2024) trên 13 lập trình viên web cho điểm System Usability Scale (SUS) trung bình chỉ đạt 58,75 (dao động từ 32,5 đến 80) [3]. Các bộ lọc `createHTML` tự viết của lập trình viên đều bị qua mặt, trong khi 7/13 người tham gia triển khai thành công `createHTML` nhờ dùng thư viện DOMPurify, dù 6 người ban đầu áp dụng nhầm thư viện này cho cả JavaScript và URL [3]. Tác giả cũng chỉ ra lỗi kế thừa trên iframe không đặt thuộc tính `src` (kế thừa CSP bắt buộc Trusted Types từ trang cha nhưng không kế thừa các hàm policy đã đăng ký), lỗ hổng vượt mặt `createScriptURL` dùng hàm `startsWith` qua JSONP hoặc open redirect, và khuyến nghị sử dụng `"default"` policy kết hợp DOMPurify hoặc Web Sanitizer API [3].

Hai công trình gần đây cung cấp trực tiếp các thành phần kỹ thuật để tự động hóa khả năng tương thích và giám sát. Kaleli và cộng sự (SecureComm 2024) đề xuất hệ thống EasyCSPeasy đặt tại máy chủ, độc lập ngôn ngữ, chuyển đổi tự động các thuộc tính sự kiện nội tuyến (`inline event handlers`) sang `addEventListener` kèm Mutation Observer và phát hành chính sách CSP kép (`C1` allowlist/hash cùng `C2` nonce + `'strict-dynamic'`) để chặn Type 1 Script Gadgets [4]. Thử nghiệm trên 6 ứng dụng web (5 PHP, 1 Perl) đạt 49/51 ca thành công trực tiếp, 2/51 ca đạt có điều kiện và 0 thất bại, với phụ trội độ trễ trung vị 53 ms (9,6% trên tổng 550 ms tải trang) [4]. Park và cộng sự (ASIA CCS 2025) đề xuất TrustyMon, khung phát hiện DOM-XSS hai pha dùng Trusted Types gốc của trình duyệt bằng cách trích xuất chữ ký HTML, AST script và đường dẫn `ScriptURL` bỏ tham số query ở pha học để đối chiếu ở pha giám sát [5]. Trên 16 ứng dụng thực tế (19 lỗ hổng CVE, 75 payload trên Chrome 126), TrustyMon thu thập 546 chữ ký, phát hiện đủ 19/19 lỗ hổng không có âm tính giả với độ trễ tăng trung bình 27,02 ms (5,68%) ở chế độ giám sát và 26,57 ms (5,58%) ở chế độ chặn, đồng thời thu thập 19.667 chữ ký từ 727 website thuộc Tranco Top 1.000 [5].

Ở góc độ kiểm chứng quy mô lớn, Sabino và cộng sự (NDSS 2026) phát triển công cụ SWIPE kết hợp fuzzing tương tác giao diện và thực thi tượng trưng động (DSE) trên 44.480 URL từ Tranco top 30.000 tên miền, phát hiện 194 trang nhiễm DOM-XSS và chỉ ra máy quét hộp đen OWASP ZAP chỉ phát hiện được 2/194 trang (1,03%) do thiếu tương tác giao diện và bỏ sót luồng DOM động [6]. Ngoài ra, bốn chuẩn kỹ thuật được tham chiếu xuyên suốt thiết kế hệ thống gồm W3C CSP Level 3 (Working Draft tháng 12/2026) quy định cơ chế bỏ qua `host-source`, `'unsafe-inline'`, `'self'` khi có `'strict-dynamic'` và tách biệt `script-src-elem` với `script-src-attr` [7]; W3C Trusted Types (Editor's Draft tháng 11/2026) chuẩn hóa chỉ thị `require-trusted-types-for 'script'` và `"default"` policy [8]; WHATWG HTML Standard chuẩn hóa `Element.prototype.setHTML()`, `Document.parseHTML()` và `Sanitizer.allowAttribute()` [9] kết hợp thư viện Cure53 DOMPurify v3.5.1 (giấy phép kép MPL-2.0 / Apache-2.0) [10]; cùng OWASP ASVS v5.0.0 (`V1.2.1`–`V1.2.3`, `V1.3.1`, `V3.4.3`) [12] và mô hình Google RAIL với ngân sách phản hồi tương tác 0–100 ms [13].

## 1.2. Khoảng trống nghiên cứu và đối chiếu giải pháp

Tổng hợp từ các công trình trên cho thấy bốn khoảng trống chính về cả thiết kế phòng thủ lẫn phương pháp đánh giá: (i) CSP danh sách trắng dễ bị qua mặt qua endpoint trên `'self'` và khó áp dụng nếu còn trình xử lý sự kiện nội tuyến; (ii) Trusted Types thiếu `"default"` policy gây gãy diện rộng giao diện SPA, còn hàm kiểm tra URL tự viết dễ hở JSONP hoặc tự làm lộ dữ liệu kiểm thử; (iii) nhiều nghiên cứu chỉ đo tỷ lệ chặn trên một tập mẫu cố định mà thiếu đánh đổi định lượng với tỷ lệ lỗi giao diện, độ trễ và kiểm chứng chéo ngoài phân phối; và (iv) thiếu thông số tái lập đồng bộ giữa dữ liệu chuẩn hóa, phiên bản trình duyệt và kiểm định thống kê cặp. Các khoảng trống này và phương án giải quyết trong kiến trúc `D6` được đối chiếu ở Bảng 1.

**Bảng 1: Tổng hợp khoảng trống nghiên cứu và hướng giải quyết trong kiến trúc D6**

| Công trình / Chuẩn tham chiếu | Khoảng trống hoặc hạn chế ghi nhận | Giải pháp tích hợp trong kiến trúc D6 |
|---|---|---|
| Weichselbaum et al. (2016) [1], Roth et al. (2020) [2] | 94,72% chính sách CSP bị qua mặt qua allowlist `'self'`/CDN; gần 90% giữ `'unsafe-inline'`; 56% dừng ở Report-Only. | Bỏ `'self'` và `'unsafe-inline'`, dùng cryptographic nonce kết hợp `'strict-dynamic'` theo CSP Level 3 [7], [13]. |
| Kaleli et al. (2024) [4] | Thuộc tính `onclick` nội tuyến làm nghẽn Strict CSP hoặc buộc mở `'unsafe-hashes'`, dễ hở gadget Type 1. | Viết lại sự kiện nội tuyến phía máy chủ sang `addEventListener` gắn nonce và phát hành Dual Safe CSP `C1+C2`, bỏ hoàn toàn `'unsafe-hashes'` [4]. |
| Roth et al. (2024) [3], W3C Trusted Types [8] | Bộ lọc `createHTML` tự viết dễ lỗi; `createScriptURL` dùng `startsWith` dễ bị JSONP/open redirect vượt mặt; thiếu `default` policy làm vỡ UI. | Dùng `"default"` policy với DOMPurify v3.5.1 [10] kết hợp HTML Sanitizer API (`allowAttribute`) [9] và khóa đệ quy `inSanitizer`. |
| Park et al. (2025) [5] | Cần tách biệt dữ liệu học và kiểm thử để tránh rò rỉ chữ ký hoặc chặn nhầm chunk hợp lệ khi tham số query thay đổi. | Chạy pha Extraction trên riêng tập `train`, chuẩn hóa `parsed.pathname` bỏ query và đối chiếu băm FNV-1a 64-bit khi Enforcement [5]. |
| Sabino et al. (2026) [6], Google RAIL [13] | Máy quét hộp đen như OWASP ZAP chỉ phát hiện 1,03% DOM-XSS; cần kiểm chứng trình duyệt thật đa tập trong ngân sách độ trễ. | Đánh giá trên Selenium Chrome 158 qua ba tập A, B, C (3.528 lượt chuẩn), kiểm định McNemar/Wilson CI và giữ độ trễ dưới 100 ms RAIL [13]. |

***

# 2. MỤC TIÊU NGHIÊN CỨU

## 2.1. Mục tiêu nghiên cứu tổng quát

Đồ án hướng tới ba mục tiêu cụ thể: (1) xây dựng và tích hợp kiến trúc phòng thủ bốn tầng `D6` phối hợp từ tầng kết xuất máy chủ đến DOM trình duyệt (mã hóa đầu ra theo ngữ cảnh, chuyển đổi sự kiện nội tuyến EasyCSPeasy kèm Dual Safe CSP, giám sát TrustyMon học thuần trên tập huấn luyện, và `default` policy Trusted Types dùng DOMPurify v3.5.1 cùng HTML Sanitizer API); (2) chuẩn hóa ba tập dữ liệu kiểm thử độc lập (Dataset A: 40 tấn công / 20 luồng UI; Dataset B: 42 / 12; Dataset C: 42 / 12) với quy trình khử trùng lặp và không rò rỉ dữ liệu qua 3.528 lượt thực thi chuẩn; và (3) thiết lập quy trình sàng lọc khách quan dựa trên cổng an toàn, tối ưu Pareto, kiểm chứng chéo `3-fold LODO`, khoảng tin cậy Wilson 95%, kiểm định McNemar và độ trễ theo ngưỡng Google RAIL.

## 2.2. Câu hỏi nghiên cứu, giả thuyết và phạm vi thực nghiệm

Nghiên cứu giải đáp hai câu hỏi định lượng trên bề mặt mô phỏng OWASP Juice Shop v20.2.0 [11]:

- **RQ1 (Giới hạn của các cơ chế đơn lẻ):** Khi triển khai riêng lẻ trên ứng dụng SPA, các biến thể CSP (`D1` đến `D3`), mã hóa đầu ra (`D4`) và Trusted Types bật thô (`D5`) đạt tỷ lệ chặn XSS, tỷ lệ lỗi giao diện và độ trễ thực thi ở mức nào? Giả thuyết `H1` cho rằng không có cơ chế đơn lẻ nào vừa chặn toàn bộ XSS vừa giữ ổn định giao diện; các cấu hình CSP thuần bỏ sót DOM JS sinks [1], [7], mã hóa đầu ra phía máy chủ bỏ sót DOM-XSS [12], còn Trusted Types thiếu `"default"` policy gây lỗi diện rộng trên các thành phần UI hiện hữu [3], [8].
- **RQ2 (Chọn lọc đa tập cấu hình `D6` duy nhất):** Làm thế nào xác định một kiến trúc `D6` duy nhất chặn 100,0% XSS mà không phụ thuộc `'unsafe-eval'` hay `'unsafe-hashes'` và không bị thiên lệch theo riêng một tập mẫu? Giả thuyết `H2` cho rằng phối hợp bốn tầng trong `D6` cùng quy trình sàng lọc đa tập và kiểm chứng `3-fold LODO` giúp chặn 100,0% XSS trên cả ba tập A, B, C, giảm tỷ lệ lỗi giao diện so với `D3` và giữ độ trễ trung bình dưới 100 ms [13].

Toàn bộ thí nghiệm được tiến hành cục bộ trên địa chỉ `127.0.0.1` với máy chủ thử nghiệm cô lập, không gửi lưu lượng kiểm thử lên dịch vụ công cộng nào và chỉ sử dụng chỉ dấu thực thi vô hại để ghi nhận kích hoạt XSS.

***

# 3. DỮ LIỆU VÀ PHƯƠNG PHÁP

## 3.1. Tập dữ liệu kiểm thử và quy trình loại bỏ mẫu trùng

Quy trình chuẩn bị dữ liệu được thực thi tự động trong giai đoạn 1 của `run_pipeline.py` thông qua `process_dataset.py` và `external_dataset_adapter.py`. Môi trường mục tiêu xây dựng một máy chủ HTTP/1.1 Keep-Alive mô phỏng bề mặt lỗ hổng và luồng tương tác của OWASP Juice Shop v20.2.0 (kiến trúc Node.js, Express và Angular) [11] trên sáu route: `/profile`, `/feedback`, `/search`, `/track-result`, `/score-board` và `/redirect`. Các route này bao phủ ngữ cảnh HTML phản hồi máy chủ (`server_template_html`, `server_template_attr`, `server_stored_html`), các sink DOM (`innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, `eval`, `setTimeout`, `Function()`, `script.src`, `script.text`, `anchor.href`) và điểm cuối JSONP/widget cục bộ.

Đối với tập chính Dataset A (Juice Shop), từ 66 mẫu thu thập ban đầu (46 payload tấn công và 20 luồng kiểm thử hồi quy giao diện), thuật toán chuẩn hóa chuỗi đã loại bỏ chính xác 6 mẫu trùng biến thể chữ hoa hoặc khoảng trắng (`ATK-002`, `ATK-012`, `ATK-020`, `ATK-031`, `ATK-033`, `ATK-040`, tỷ lệ khử 13,04%), còn lại 60 mẫu chuẩn gồm 40 vector tấn công (9 `Reflected_XSS`, 7 `Stored_XSS`, 11 `DOM_HTML_Sink`, 8 `DOM_JS_Sink`, 5 `CSP_Gadget_Bypass`) và 20 luồng chức năng hợp lệ. Tập A được tách cố định thành 30% huấn luyện (18 mẫu: 12 tấn công, 6 UI) và 70% kiểm thử (42 mẫu: 28 tấn công, 14 UI), kiểm chứng tập giao rỗng (`Train ∩ Test = {}`) và gắn mã băm SHA-256 `38fbd47c268969683f78a4994b005e6e4452052cd649c6df3ea229dfd7d74c7d`. Hai tập độc lập ngoài phân phối gồm Dataset B (kỹ thuật né bộ lọc OWASP: 42 tấn công, 12 UI, SHA-256 `626d199f6032e47261bd411a5d9e4bdb11c94af9e18534240ccaecc093bd3c3b`) và Dataset C (vượt mặt CSP theo PortSwigger: 42 tấn công, 12 UI, SHA-256 `8c777e3fb4f1761bb9abeb360d686c6a66a7aa9231bf609a51dd0f608b359ab6`) được kiểm tra tự động nhằm bảo đảm 0 mẫu trùng nội bộ và 0 mẫu chồng lấn với Dataset A (Hình 1).

![Hình 1: Phân bố cấu trúc tập dữ liệu thực nghiệm Dataset A](../owasp_juiceshop_csp_lab/charts/mo_hinh_1_phan_phoi_dataset.png)
*Hình 1: Phân bố 60 mẫu chuẩn hóa trên Dataset A theo năm nhóm lỗ hổng XSS và nhóm kiểm thử giao diện (Train 30% / Test 70%).*

## 3.2. Kiến trúc phòng thủ đa tầng D6 và xử lý ca biên

Hệ thống đối chiếu sáu cấu hình nền gồm `D0` (Baseline không phòng thủ), `D1` (CSP Level 1 cho phép `'self' 'unsafe-inline'` [1], [2]), `D2` (CSP Level 2 dùng nonce nhưng giữ `'self'`), `D3` (CSP Level 3 dùng `'nonce-{NONCE}' 'strict-dynamic'`, `object-src 'none'`, `base-uri 'none'` [7], [13]), `D4` (mã hóa 6 ký tự HTML đặc biệt và lọc giao thức URL nguy hiểm phía máy chủ theo OWASP ASVS [12]), và `D5` (W3C Trusted Types chế độ nghiêm ngặt `require-trusted-types-for 'script'; trusted-types 'none'` [8] không có policy chuyển đổi).

Để xử lý toàn bộ đường đi dữ liệu từ phản hồi HTTP đến khi trình duyệt thay đổi cây DOM, kiến trúc `D6` ghép nối bốn tầng phòng thủ hoạt động liên hoàn (Hình 2). Tầng 1 thực hiện mã hóa đầu ra theo ngữ cảnh (HTML entity, attribute và kiểm tra URL scheme) tại máy chủ theo chuẩn OWASP ASVS [12] nhằm chặn Reflected XSS, Stored XSS và loại bỏ va chạm cú pháp HTML trên dữ liệu hợp lệ. Tầng 2 áp dụng bộ chuyển đổi sự kiện nội tuyến và chính sách CSP kép của EasyCSPeasy [4]: thuộc tính `onclick` được chuyển sang `addEventListener` mang nonce (loại bỏ hoàn toàn `'unsafe-inline'` và `'unsafe-hashes'`), đồng thời máy chủ gửi song song hai header `C1` (URL script tĩnh hợp lệ và nonce) cùng `C2` (`'nonce-{NONCE}' 'strict-dynamic'`, `object-src 'none'`, `base-uri 'none'`) [4], [7]. Tầng 3 triển khai cơ chế TrustyMon hai pha [5]: pha Extraction chỉ học trên 18 mẫu của tập `train`, chuẩn hóa đường dẫn `parsed.pathname` bỏ tham số truy vấn và lưu mã băm FNV-1a 64-bit vào `_TT_WHITELISTS`; pha Enforcement chỉ cấp `TrustedScriptURL` cho các pathname nằm trong danh sách này và khóa `createScript` nhằm giữ nguyên tắc không dùng `'unsafe-eval'`. Tầng 4 kích hoạt `require-trusted-types-for 'script'; trusted-types default dompurify` [8] kết hợp DOMPurify v3.5.1 [10] và HTML Sanitizer API (`Document.parseHTML` với `allowAttribute('id')`, `allowAttribute('class')`) [9] trong hàm `createHTML` của `"default"` policy.

![Hình 2: Kiến trúc Defense Pipeline 4 tầng hợp nhất D6](../owasp_juiceshop_csp_lab/charts/slides30/fig_s11_d6_architecture.png)
*Hình 2: Kiến trúc phòng thủ bốn tầng hợp nhất (D6) từ phản hồi máy chủ đến thực thi DOM an toàn trên trình duyệt.*

Quá trình tích hợp trên nhân Chromium 158 cần xử lý hai tình huống biên kỹ thuật. Thứ nhất, khi policy `"default"` của Trusted Types đang bật, `DOMPurify.sanitize()` gọi nội bộ `DOMParser.parseFromString` khiến trình duyệt coi đó là một sink mới và gọi đệ quy ngược lại `createHTML`, gây tràn ngăn xếp. Kiến trúc `D6` ngăn vòng lặp này bằng biến khóa trạng thái `inSanitizer` đặt trong khối `try ... finally`, sau đó chuẩn hóa kết quả qua `Document.parseHTML` để giữ lại các thuộc tính trình bày `id` và `class` [9]. Thứ hai, nhờ chuẩn hóa theo `parsed.pathname`, các lazy chunk hợp lệ đã ghi nhận trong tập `train` (như `REG-006`) vẫn chạy bình thường khi tham số URL thay đổi ở tập kiểm thử [5], trong khi các lệnh tạo hàm từ chuỗi (`new Function()` ở `REG-016`) hoặc script bên thứ ba ngoài tập huấn luyện (`REG-010`, `REG-019`) bị từ chối theo nguyên tắc fail-closed thay vì nới lỏng `'unsafe-eval'` hay `'unsafe-hashes'`.

## 3.3. Phương pháp đo lường, tối ưu Pareto và sàng lọc LODO

Mỗi ca kiểm thử được chạy bằng Python 3.11 và Selenium WebDriver trên Headless Chrome 158 qua ba hạt giống ngẫu nhiên (`42, 100, 2026`), khởi tạo trạng thái sạch cho từng lượt đo và ghi nhận đồng thời bốn kênh dữ liệu: hook đồng bộ `alert`/`confirm`/`prompt` (kèm đồng bộ từ iframe cùng nguồn), sự kiện lỗi `window.onerror` và console log của Chromium, sự kiện `securitypolicyviolation` kèm report endpoint, và thời gian đồng hồ thực (ms). Các chỉ số đánh giá gồm tỷ lệ chặn mã độc $R_{\mathrm{block}} = (N_{\mathrm{blocked}} / N_{\mathrm{total\_attacks}}) \times 100\%$, tỷ lệ lỗi giao diện $R_{\mathrm{break}} = (N_{\mathrm{broken\_flows}} / N_{\mathrm{total\_ui\_flows}}) \times 100\%$, và điểm cân bằng $F_1 = (2 \cdot TP) / (2 \cdot TP + FP + FN) \times 100\%$ với $TP = N_{\mathrm{blocked}}$, $FN = N_{\mathrm{total\_attacks}} - N_{\mathrm{blocked}}$ và $FP = N_{\mathrm{broken\_flows}}$. Bài toán chọn cấu hình tối ưu trong tập $D = \{D_0, \dots, D_6\}$ tìm nghiệm không bị trội Pareto thỏa mãn ngân sách độ trễ Google RAIL [13]:

$$\max_{d \in D} \bigl[ R_{\mathrm{block}}(d),\; 1 - R_{\mathrm{break}}(d) \bigr], \quad \text{với } T_{\mathrm{lat}}(d) \le 100\text{ ms}$$

Để tránh thiên lệch tham số theo một tập dữ liệu duy nhất, `run_pipeline.py` chạy song song ba ứng viên (`Cand_Compat_Hash`, `Cand_Strict_Base` và `D6`) trên cả ba tập A, B, C, sau đó áp dụng cổng sàng lọc hai tầng (`select_optimal_d6_multi_dataset`) và kiểm chứng chéo `3-fold LODO` (`run_lodo_selection`). Cổng thứ nhất (Multi-Dataset Security Gate) loại mọi ứng viên có tỷ lệ chặn nhỏ hơn 100,0% trên bất kỳ tập nào hoặc chứa `'unsafe-eval'`, `'unsafe-hashes'`. Cổng thứ hai (Multi-Dataset Pareto Gate) chọn ứng viên đạt tỷ lệ lỗi giao diện trung bình thấp nhất, trường hợp xấu nhất thấp nhất và $F_1$ trung bình cao nhất. Để kiểm định ý nghĩa thống kê, nghiên cứu tính khoảng tin cậy Wilson 95% ($z = 1,96$) cho từng tỷ lệ chặn, áp dụng kiểm định ghép cặp McNemar (Exact Binomial khi số cặp lệch $n_{\mathrm{disc}} < 25$, hoặc Yates $\chi^2$ khi $n_{\mathrm{disc}} \ge 25$) cùng khoảng tin cậy Bootstrap 95% khi đối chiếu `D6` với `D3`, `D4` và `D5`.

***

# 4. KẾT QUẢ THỰC NGHIỆM

## 4.1. Hiệu năng trên Dataset A và phân tích theo nhóm vector XSS

Trên Dataset A (1.260 lượt chạy Chrome 158 qua ba seed), sáu cấu hình cơ sở bộc lộ rõ giới hạn của phòng thủ đơn tầng, trong khi `D6` đạt tỷ lệ chặn 100,0% (40/40) với 15,0% (3/20) lỗi giao diện và $F_1 = 96,39\%$ (Bảng 2 và Hình 3). Cấu hình `D0` gặp sẵn 15,0% lỗi hiển thị do ba luồng hợp lệ chứa ký tự HTML (`REG-002`, `REG-011`, `REG-013`) va chạm cú pháp khi không có mã hóa. Cấu hình `D1` chỉ chặn được 7,5% (3/40) do còn `'unsafe-inline'`, `D2` nâng tỷ lệ chặn lên 82,5% nhưng hỏng 25,0% giao diện, còn `D3` đạt 92,5% nhưng vẫn làm vỡ 25,0% giao diện (5/20) và bỏ sót 3/8 mẫu `DOM_JS_Sink`. Cấu hình `D4` giữ nguyên vẹn giao diện (0,0% lỗi) nhưng chỉ đạt 52,5% tỷ lệ chặn, còn `D5` khóa được các DOM sink nhưng gây ngoại lệ `TypeError` làm vỡ tới 85,0% (17/20) chức năng giao diện do thiếu `"default"` policy.

**Bảng 2: Kết quả thực nghiệm 7 cấu hình chuẩn D0–D6 trên Dataset A (1.260 lượt Chrome 158)**

| Cấu hình phòng thủ | Tỷ lệ chặn XSS ($R_{\mathrm{block}}$) | Chặn tập Test (70%) | Lỗi giao diện ($R_{\mathrm{break}}$) | Điểm $F_1$ (%) | Độ phức tạp ($C_{\mathrm{pol}}$) | Độ trễ $\mu \pm \sigma$ (ms) |
|---|---:|---:|---:|---:|---:|---:|
| **D0: Baseline (No Defense)** | 0,0% (0/40) | 0,0% | 15,0% (3/20) | 0,00 | 0 | 46,87 ± 3,71 |
| **D1: CSP-L1 (Allowlist)** | 7,5% (3/40) | 7,14% | 20,0% (4/20) | 12,77 | 44 | 45,75 ± 2,46 |
| **D2: CSP-L2 (Nonce + `'self'`)** | 82,5% (33/40) | 82,14% | 25,0% (5/20) | 84,62 | 51 | 44,87 ± 3,05 |
| **D3: CSP-L3 (`'strict-dynamic'`)** | 92,5% (37/40) | 92,86% | 25,0% (5/20) | 90,24 | 51 | 45,22 ± 3,73 |
| **D4: Output Encoding** | 52,5% (21/40) | 50,0% | 0,0% (0/20) | 68,85 | 15 | 45,43 ± 5,38 |
| **D5: Trusted Types (Raw)** | 57,5% (23/40) | 60,71% | 85,0% (17/20) | 57,50 | 26 | 40,65 ± 1,57 |
| **D6: Unified Optimal Defense** | **100,0% (40/40)** | **100,0%** | **15,0% (3/20)** | **96,39** | **107** | **66,84 ± 6,61** |

![Hình 3: So sánh hiệu năng phòng thủ và tỷ lệ lỗi giao diện D0–D6](../owasp_juiceshop_csp_lab/charts/mo_hinh_2_hieu_nang_d0_d5.png)
*Hình 3: So sánh tỷ lệ chặn mã độc, tỷ lệ lỗi giao diện và điểm cân bằng F1 giữa bảy cấu hình chuẩn D0–D6 trên Dataset A.*

Phân tích theo năm nhóm vector XSS trên Dataset A (Bảng 3 và Hình 4) cho thấy sự bổ trợ rõ giữa các lớp trong `D6`. Cấu hình `D2` bỏ sót toàn bộ 5/5 mẫu `CSP_Gadget_Bypass` qua `'self'`, `D3` chặn được toàn bộ nhóm gadget (5/5) nhờ `'strict-dynamic'` nhưng vẫn lọt 3/8 mẫu `DOM_JS_Sink`, còn `D4` chặn 100% Reflected và Stored XSS nhưng lọt toàn bộ 11/11 mẫu `DOM_HTML_Sink`. Khi hợp nhất trong `D6`, cả năm nhóm vector tấn công đều đạt tỷ lệ chặn 100,0%, đồng thời khôi phục các luồng giao diện cũ như `REG-006` và `REG-015` (giảm tỷ lệ lỗi giao diện từ 25,0% của `D3` xuống 15,0%).

**Bảng 3: Tỷ lệ chặn XSS (%) theo từng nhóm vector tấn công trên Dataset A**

| Nhóm vector tấn công (Số mẫu) | D0 | D1 | D2 | D3 | D4 | D5 | D6 |
|---|---:|---:|---:|---:|---:|---:|---:|
| Reflected XSS (9 mẫu) | 0,0% | 0,0% | 100,0% | 100,0% | 100,0% | 22,2% | **100,0%** |
| Stored XSS (7 mẫu) | 0,0% | 0,0% | 100,0% | 100,0% | 100,0% | 0,0% | **100,0%** |
| DOM HTML Sink (11 mẫu) | 0,0% | 0,0% | 100,0% | 100,0% | 0,0% | 100,0% | **100,0%** |
| DOM JS Sink (8 mẫu) | 0,0% | 37,5% | 75,0% | 62,5% | 25,0% | 100,0% | **100,0%** |
| CSP Gadget Bypass (5 mẫu) | 0,0% | 0,0% | 0,0% | 100,0% | 60,0% | 40,0% | **100,0%** |
| **Tổng tỷ lệ chặn (40 mẫu)** | **0,0%** | **7,5%** | **82,5%** | **92,5%** | **52,5%** | **57,5%** | **100,0%** |

![Hình 4: Ma trận nhiệt tỷ lệ chặn theo nhóm vector tấn công D0–D6](../owasp_juiceshop_csp_lab/charts/mo_hinh_3_ma_tran_xss_heatmap.png)
*Hình 4: Ma trận nhiệt (Heatmap) tỷ lệ chặn của bảy cấu hình D0–D6 qua năm nhóm vector tấn công XSS trên Dataset A.*

## 4.2. Kiểm định thống kê suy luận và kiểm chứng ngoài phân phối

Khả năng tổng quát hóa của `D6` được kiểm chứng tiếp trên hai tập dữ liệu độc lập ngoài phân phối là Dataset B (42 tấn công, 12 UI) và Dataset C (42 tấn công, 12 UI) với tổng cộng 2.268 lượt chạy trình duyệt bổ sung (Bảng 4 và Hình 5). Cấu hình `D6` tiếp tục đạt tỷ lệ chặn 100,0% (42/42) trên cả hai tập (khoảng tin cậy Wilson 95% `[91,62%, 100,0%]`), giảm tỷ lệ lỗi giao diện trên Dataset B xuống còn 8,33% (1/12, $F_1 = 98,82\%$) và giữ ở mức 25,0% (3/12, $F_1 = 96,55\%$) trên Dataset C, trong khi `D3` để lọt 2/42 mẫu trên B (95,24%) và 3/42 mẫu trên C (92,86%).

**Bảng 4: Đối chiếu hiệu năng D3, D4, D5 và D6 trên ba tập dữ liệu (A, B, C) kèm Wilson 95% CI và McNemar**

| Tập dữ liệu (Tấn công / UI) | D3 CSP-L3 (Chặn / Vỡ / $F_1$) | D4 Encoding (Chặn / Vỡ / $F_1$) | D5 Raw TT (Chặn / Vỡ / $F_1$) | D6 (Chặn [Wilson 95% CI] / Vỡ / $F_1$) | McNemar $p$-value (D6 vs D4 / D5) |
|---|---|---|---|---|---|
| **Dataset A: Juice Shop (40 / 20)** | 92,50% / 25,00% / 90,24% | 52,50% / 0,00% / 68,85% | 57,50% / 85,00% / 57,50% | **100,0%** [91,24%, 100,0%] / **15,00%** / **96,39%** | 3,81e-6 / 1,53e-5 |
| **Dataset B: OWASP Evasion (42 / 12)** | 95,24% / 33,33% / 93,02% | 59,52% / 0,00% / 74,63% | 57,14% / 75,00% / 64,00% | **100,0%** [91,62%, 100,0%] / **8,33%** / **98,82%** | 1,53e-5 / 7,63e-6 |
| **Dataset C: PortSwigger (42 / 12)** | 92,86% / 25,00% / 92,86% | 57,14% / 0,00% / 72,73% | 52,38% / 91,67% / 58,67% | **100,0%** [91,62%, 100,0%] / **25,00%** / **96,55%** | 7,63e-6 / 1,91e-6 |

Phép thử McNemar (Exact Binomial) xác nhận mức cải thiện tỷ lệ chặn của `D6` so với `D4` và `D5` đều có ý nghĩa thống kê ($p < 0,001$ trên cả ba tập). Khoảng tin cậy 95% Bootstrap cho hiệu số tỷ lệ chặn của `D6` so với `D4` đạt $+47,5\%$ (`[+32,5%, +62,5%]`) trên Dataset A, $+40,48\%$ (`[+26,19%, +57,14%]`) trên Dataset B và $+42,86\%$ (`[+28,57%, +59,52%]`) trên Dataset C. So với `D3`, `D6` chặn trọn vẹn toàn bộ 2 đến 3 mẫu còn lọt lưới ($b = 3, c = 0$ trên A và C; $b = 2, c = 0$ trên B).

![Hình 5: Đối chiếu hiệu năng đa tập dữ liệu A, B, C](../owasp_juiceshop_csp_lab/charts/mo_hinh_6_da_tap_du_lieu.png)
*Hình 5: Đối chiếu tỷ lệ chặn mã độc, tỷ lệ lỗi giao diện và điểm F1 của D3, D4, D5 và D6 trên ba tập dữ liệu A, B và C.*

## 4.3. Đường biên Pareto, độ ổn định theo seed và độ trễ thực thi

Trên mặt phẳng hai mục tiêu $(R_{\mathrm{break}}, R_{\mathrm{block}})$ của Dataset A, chỉ có hai nghiệm không bị trội thuộc đường biên Pareto là `D4` tại tọa độ `(0,0%, 52,5%)` và `D6` tại `(15,0%, 100,0%)`; các cấu hình `D0`, `D1`, `D2`, `D3` và `D5` đều nằm dưới đường biên này (Hình 6).

![Hình 6: Mặt biên tối ưu Pareto giữa bảo mật và khả dụng giao diện](../owasp_juiceshop_csp_lab/charts/fig4_pareto_clean.png)
*Hình 6: Không gian tối ưu Pareto giữa tỷ lệ chặn mã độc và tỷ lệ lỗi giao diện trên Dataset A.*

Qua ba hạt giống ngẫu nhiên (`42, 100, 2026`) trên cả ba tập dữ liệu (3.528 lượt chuẩn), độ lệch chuẩn giữa các lần chạy về tỷ lệ chặn và tỷ lệ lỗi giao diện đều bằng `0,0%`, phản ánh hành vi thực thi hoàn toàn xác định của nhân Chromium 158. Về hiệu năng thời gian, vận hành đủ bốn tầng cùng DOMPurify v3.5.1, HTML Sanitizer API và kiểm chứng `_TT_WHITELISTS` làm độ trễ của `D6` đạt `66,84 ± 6,61 ms` trên Dataset A (so với `D0` 46,87 ± 3,71 ms và `D3` 45,22 ± 3,73 ms), `64,35 ± 3,86 ms` trên Dataset B và `69,10 ± 6,53 ms` trên Dataset C. Độ trễ trung bình đa tập của `D6` là 66,76 ms, thấp hơn 33,24 ms so với ngưỡng phản hồi tức thời 100 ms của mô hình Google RAIL [13] (Hình 7).

![Hình 7: Độ trễ thực thi so với ngưỡng Google RAIL 100 ms và độ phức tạp chính sách](../owasp_juiceshop_csp_lab/charts/mo_hinh_5_latency_rail.png)
*Hình 7: So sánh độ trễ thực thi (ms) của các cấu hình D0–D6 so với ngưỡng Google RAIL 100 ms và độ phức tạp chính sách.*

## 4.4. Thử nghiệm tách thành phần, sàng lọc đa tập LODO và kiểm tra rò rỉ

Đối chiếu cắt lớp thành phần (Ablation Study) trên Dataset A cho thấy mức đóng góp trực tiếp khi ghép nối các tầng vào `D6` (Bảng 5): so với `D0_Baseline`, `D6` tăng +100,0 điểm phần trăm tỷ lệ chặn; so với `D5_Trusted_Types_Strict`, `D6` tăng +42,5 điểm phần trăm tỷ lệ chặn đồng thời kéo tỷ lệ lỗi giao diện từ 85,0% xuống còn 15,0%.

**Bảng 5: Nghiên cứu cắt lớp thành phần (Ablation Study) trên Dataset A**

| Cấu hình đối chiếu | Chặn XSS (%) | Chênh lệch so với D0 (%) | Lỗi UI (%) | Điểm $F_1$ (%) |
|---|---:|---:|---:|---:|
| D0_Baseline | 0,00 | 0,00 | 15,00 | 0,00 |
| D3_CSP_L3_StrictDynamic | 92,50 | +92,50 | 25,00 | 90,24 |
| D4_Output_Encoding | 52,50 | +52,50 | 0,00 | 68,85 |
| D5_Trusted_Types_Strict | 57,50 | +57,50 | 85,00 | 57,50 |
| **D6 (Defense Pipeline 4 tầng)** | **100,00** | **+100,00** | **15,00** | **96,39** |

Tại bước sàng lọc đa tập (`d6_selection_trace.json`) trên tổng cộng 1.008 lượt chạy ứng viên qua cả A, B và C, ứng viên `Cand_Compat_Hash` (dùng `'unsafe-hashes'`, độ trễ 60,63 ms, trung bình chặn 99,17% và lỗi 15,56%) bị loại ngay ở Security Gate vì dùng `'unsafe-hashes'` và chỉ chặn được 97,5% (39/40) trên Dataset A. Ứng viên `Cand_Strict_Base` (chặn 100,0% trên cả ba tập, độ trễ 61,17 ms, nhưng thiếu EasyCSPeasy và TrustyMon nên lỗi đều 25,0% giao diện trên cả ba tập, $F_1$ trung bình 95,74%) bị loại ở Pareto Gate bởi `D6` (lỗi giao diện trung bình 16,11%, $F_1$ trung bình 97,25%). Trong kiểm chứng `3-fold LODO`, `D6` được chọn đồng thuận trên cả ba phép tách: huấn luyện `{B, C}` đạt lỗi 16,66% / $F_1 = 97,69\%$ (`66,72 ms`) và kiểm thử giữ lại A đạt 100,0% chặn / 15,0% lỗi / $F_1 = 96,39\%$ (`66,84 ms`); huấn luyện `{A, C}` đạt lỗi 20,0% / $F_1 = 96,47\%$ (`67,97 ms`) và kiểm thử B đạt 100,0% chặn / 8,33% lỗi / $F_1 = 98,82\%$ (`64,35 ms`); huấn luyện `{A, B}` đạt lỗi 11,66% / $F_1 = 97,60\%$ (`65,59 ms`) và kiểm thử C đạt 100,0% chặn / 25,0% lỗi / $F_1 = 96,55\%$ (`69,10 ms`). Quy trình kiểm toán dữ liệu xác nhận không có rò rỉ Train/Test trên Dataset A (`Train ∩ Test = {}`), không chồng lấn giữa A, B và C, và toàn bộ bộ nhớ whitelist của TrustyMon chỉ học trên 18 mẫu huấn luyện.

***

# 5. THẢO LUẬN

## 5.1. Đánh đổi giữa bảo mật và ổn định giao diện

Kết quả thực nghiệm lý giải trực tiếp vì sao việc triển khai bảo vệ XSS trên ứng dụng SPA thường gặp bế tắc nếu chỉ dựa vào từng cơ chế tách rời [2], [6]. Mã hóa đầu ra phía máy chủ (`D4`) hầu như không làm gián đoạn giao diện nhưng bỏ sót gần một nửa lượng tấn công do không can thiệp được vào DOM sinks phía trình duyệt. Ngược lại, bật thô Trusted Types (`D5`) khóa chặt sink DOM nhưng làm sập 75,0% đến 91,67% luồng người dùng tùy tập dữ liệu vì thiếu lớp chuyển đổi tương thích [3], [8]. Khi kết hợp mã hóa đầu ra [12], chuyển đổi sự kiện nội tuyến theo EasyCSPeasy [4] và `"default"` policy dùng DOMPurify v3.5.1 [10] cùng HTML Sanitizer API [9], `D6` khắc phục được toàn bộ 2 đến 3 ca `DOM_JS_Sink` mà `D3` để lọt, đồng thời hạ tỷ lệ lỗi giao diện từ 25,0% của `D3` xuống 15,0% trên Dataset A và từ 33,33% xuống 8,33% trên Dataset B mà không cần mở `'unsafe-hashes'` hay tự viết bộ lọc HTML thủ công [3].

## 5.2. Lộ trình triển khai thực tiễn

Từ kiến trúc của `D6`, các nhóm phát triển có thể áp dụng lộ trình chuyển đổi bốn bước cho ứng dụng SPA đang vận hành. Bước đầu là chuẩn hóa mã hóa đầu ra theo ngữ cảnh trên toàn bộ mẫu HTML máy chủ theo chuẩn OWASP ASVS [12] để xử lý triệt để XSS phản hồi và va chạm ký tự hiển thị. Bước thứ hai thu thập chữ ký `ScriptURL` trong giai đoạn kiểm thử tự động hoặc staging theo mô hình pha Extraction của TrustyMon [5]. Bước thứ ba bật bộ chuyển đổi sự kiện nội tuyến kèm Dual Safe CSP `C1+C2` [4] và `"default"` policy DOMPurify/Sanitizer API ở chế độ Report-Only để đo lường trước khi chuyển sang cưỡng chế [3]. Bước cuối cùng tái cấu trúc các hàm tạo mã động kiểu `new Function()` sang module tĩnh gắn nonce để triệt tiêu phần gián đoạn giao diện còn lại.

***

# 6. GIỚI HẠN CỦA NGHIÊN CỨU

Nghiên cứu còn bốn giới hạn kỹ thuật cần ghi nhận rõ. Thứ nhất, hệ thống đánh giá chạy trên máy chủ cục bộ mô phỏng các route của OWASP Juice Shop v20.2.0 [11] thay vì ứng dụng sản xuất có tích hợp nhiều iframe quảng cáo hoặc script đối tác phức tạp [3]. Thứ hai, W3C Trusted Types [8] và HTML Sanitizer API [9] được kiểm chứng đầy đủ trên nhân Chromium (Chrome 158), nên các ứng dụng phục vụ trình duyệt ngoài hệ sinh thái này vẫn cần duy trì lớp dự phòng DOMPurify v3.5.1 [10] ở tầng ứng dụng. Thứ ba, do pha học của TrustyMon chỉ đọc dữ liệu từ 18 mẫu huấn luyện, mọi script động mới chỉ xuất hiện ở tập kiểm thử (`REG-010`, `REG-019`) đều bị chặn theo nguyên tắc fail-closed nhằm tránh rò rỉ dữ liệu. Thứ tư, vì `D6` không cấp quyền `'unsafe-eval'`, các đoạn mã cũ dùng `eval()` hoặc `new Function()` (`REG-016`) sẽ bị chặn thực thi (góp phần tạo ra mức lỗi 15,0% trên Dataset A và 25,0% trên Dataset C) và đòi hỏi tái cấu trúc mã nguồn sang mẫu biên dịch trước.

***

# 7. KẾT LUẬN

Đề tài đã xây dựng và đánh giá khung thực nghiệm hợp nhất (`run_pipeline.py`) trên Headless Chrome 158 qua 3.528 lượt chạy chuẩn và 1.008 lượt đối chiếu ứng viên trên ba tập dữ liệu độc lập A, B và C. Kết quả đối chứng cho thấy các cấu hình đơn lẻ `D0`–`D5` đều không giải quyết đồng thời mục tiêu chặn toàn bộ tấn công và giữ ổn định giao diện. Khi tích hợp bốn tầng phòng thủ trong kiến trúc `D6` gồm mã hóa đầu ra theo ngữ cảnh [12], chuyển đổi sự kiện nội tuyến kèm Dual Safe CSP `C1+C2` [4], giám sát TrustyMon học thuần trên tập huấn luyện [5], và `"default"` policy Trusted Types kết hợp DOMPurify v3.5.1 [10] với HTML Sanitizer API [9], hệ thống vượt qua cổng sàng lọc đa tập và thắng đồng thuận 3/3 fold `LODO`. Cấu hình `D6` đạt tỷ lệ chặn 100,0% trên cả ba tập dữ liệu (ý nghĩa thống kê $p < 0,001$ theo McNemar so với `D4` và `D5`), giảm tỷ lệ lỗi giao diện trung bình xuống 16,11%, đạt điểm cân bằng trung bình $F_1 = 97,25\%$ và độ trễ trung bình 66,76 ms, đáp ứng ngưỡng phản hồi dưới 100 ms của Google RAIL [13].

Trong hướng phát triển tiếp theo, khung thực nghiệm có thể mở rộng theo ba trục: tích hợp trình thu thập tương tác giao diện tự động kết hợp phân tích luồng dữ liệu động theo hướng SWIPE [6] vào pha Extraction nhằm tăng độ phủ nhánh script trong môi trường staging; xây dựng bước quét cây cú pháp trừu tượng (AST) trong quy trình CI/CD để tự động phát hiện và chuyển đổi các lời gọi `new Function()` hoặc `eval()`; và mở rộng đo kiểm đa trình duyệt giữa Chromium, Firefox và WebKit để đánh giá sự đồng nhất giữa API làm sạch gốc và lớp tương thích DOMPurify.

***

# TÀI LIỆU THAM KHẢO

[1] L. Weichselbaum, M. Spagnuolo, S. Lekies, and A. Janc, "CSP Is Dead, Long Live CSP! On the Insecurity of Whitelists and the Future of Content Security Policy," *Proceedings of the 2016 ACM SIGSAC Conference on Computer and Communications Security (CCS '16)*, pp. 1376–1387, Oct. 2016, doi: `10.1145/2976749.2978363`.

[2] S. Roth, T. Barron, S. Calzavara, N. Nikiforakis, and B. Stock, "Complex Security Policy? A Longitudinal Analysis of Deployed Content Security Policies," *Proceedings of the Network and Distributed System Security Symposium (NDSS 2020)*, Feb. 2020, doi: `10.14722/ndss.2020.23046`.

[3] S. Roth, L. Gröber, P. Baus, K. Krombholz, and B. Stock, "Trust Me If You Can – How Usable Is Trusted Types In Practice?," *Proceedings of the 33rd USENIX Security Symposium (USENIX Security '24)*, pp. 6003–6020, Aug. 2024, ISBN `978-1-939133-44-1`.

[4] B. Kaleli, M. Egele, and G. Stringhini, "EasyCSPeasy: A Server-Side and Language-Agnostic XSS Mitigation by Devising and Ensuring Compliance with CSP," *Security and Privacy in Communication Networks (SecureComm 2024)*, Springer LNICST, vol. 629, pp. 320–346, 2024, doi: `10.1007/978-3-031-94455-0_15`.

[5] S. Park, J. Kim, S. Keum, H. Lee, and S. Son, "TrustyMon: Practical Detection of DOM-based Cross-Site Scripting Attacks Using Trusted Types," *Proceedings of the 20th ACM Asia Conference on Computer and Communications Security (ASIA CCS '25)*, pp. 1323–1337, Aug. 2025, doi: `10.1145/3708821.3733889`.

[6] N. Sabino, D. Cassel, R. Abreu, P. Adão, L. Bauer, and L. Jia, "DOM-XSS Detection via Webpage Interaction Fuzzing and URL Component Synthesis," *Proceedings of the Network and Distributed System Security Symposium (NDSS 2026)*, Feb. 2026, doi: `10.14722/ndss.2026.231467`.

[7] M. West and A. Sartori (Eds.), *Content Security Policy Level 3*, W3C Working Draft, Dec. 8, 2026. [Online]. Available: `https://www.w3.org/TR/CSP3/`.

[8] K. Kotowicz (Ed.), *Trusted Types*, W3C Editor's Draft, Nov. 18, 2026. [Online]. Available: `https://w3c.github.io/trusted-types/dist/spec/`.

[9] WHATWG, *HTML Living Standard: HTML Sanitization (`Element.setHTML`, `Document.parseHTML`, `Sanitizer`)*, moved from W3C/WICG HTML Sanitizer API (`https://wicg.github.io/sanitizer-api/`, Aug. 31, 2026). [Online]. Available: `https://html.spec.whatwg.org/multipage/dynamic-markup-insertion.html#html-sanitization`.

[10] Cure53, *DOMPurify v3.5.1: DOM-only, super-fast, uber-tolerant XSS sanitizer for HTML, MathML and SVG* (MPL-2.0 OR Apache-2.0), 2026. [Online]. Available: `https://github.com/cure53/DOMPurify`.

[11] OWASP Foundation, *OWASP Juice Shop (v20.2.0)*, MIT License. [Online]. Available: `https://owasp.org/projects/juice-shop`.

[12] OWASP Foundation, *OWASP Application Security Verification Standard (ASVS) v5.0.0* (May 30, 2025; prior stable v4.0.3, Oct. 28, 2021). [Online]. Available: `https://asvs.owasp.org/`.

[13] L. Weichselbaum, *Mitigate cross-site scripting (XSS) with a strict Content Security Policy (CSP)*; Google Web Fundamentals, *Measure performance with the RAIL model*, web.dev. [Online]. Available: `https://web.dev/articles/strict-csp` and `https://web.dev/rail/`.
