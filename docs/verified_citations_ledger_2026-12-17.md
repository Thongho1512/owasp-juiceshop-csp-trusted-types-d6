# Bảng Chứng Cứ Trích Dẫn Đã Xác Minh (100% Verifiable Citation Ledger)

**Ngày xác minh:** 2026-12-17  
**Phương pháp xác minh:** Trích xuất nguyên văn từ tệp PDF gốc trong `bai_bao_tham_khao/` và mở trực tiếp từng URL chính thức qua `/browser` (Chrome DevTools). Tuyệt đối không sử dụng nguồn chưa kiểm chứng.

---

## Danh Mục Tài Liệu Tham Khảo Chuẩn `[1]..[13]`

### `[1]` Weichselbaum et al. (ACM CCS 2016)
- **Trích dẫn chuẩn:** L. Weichselbaum, M. Spagnuolo, S. Lekies, and A. Janc, "CSP Is Dead, Long Live CSP! On the Insecurity of Whitelists and the Future of Content Security Policy," *Proceedings of the 2016 ACM SIGSAC Conference on Computer and Communications Security (CCS '16)*, pp. 1376–1387, Oct. 2016, doi: `10.1145/2976749.2978363`.
- **Nguồn xác minh:** Browser-verified URL `https://dl.acm.org/doi/10.1145/2976749.2978363` (Open Access, published 24 Oct 2016).
- **Sự kiện & số liệu đã xác minh nguyên văn:**
  - Khảo sát tập dữ liệu ~100 tỷ trang từ hơn 1 tỷ hostname; phân tích **1.680.867 host** và **26.011 chính sách CSP duy nhất**.
  - **94,72%** chính sách CSP có thể bị vượt qua; **14/15** tên miền whitelist phổ biến nhất để tải script chứa endpoint kém an toàn; **75,81%** chính sách dùng whitelist cho phép kẻ tấn công vượt qua CSP.
  - **94,68%** chính sách cố gắng giới hạn thực thi script không hiệu quả, và **99,34%** host triển khai CSP dùng chính sách không đem lại bảo vệ thực tế chống XSS.
  - Đề xuất từ khóa `'strict-dynamic'` kết hợp nonce/hash.

### `[2]` Roth et al. (NDSS 2020)
- **Trích dẫn chuẩn:** S. Roth, T. Barron, S. Calzavara, N. Nikiforakis, and B. Stock, "Complex Security Policy? A Longitudinal Analysis of Deployed Content Security Policies," *Proceedings of the Network and Distributed System Security Symposium (NDSS 2020)*, Feb. 2020, doi: `10.14722/ndss.2020.23046`.
- **Nguồn xác minh:** Local PDF `bai_bao_tham_khao/roth_ndss2020.pdf` (18 pages).
- **Sự kiện & số liệu đã xác minh nguyên văn:**
  - Phân tích theo chiều dọc (longitudinal) trên tập **10.000** domain xếp hạng cao qua Internet Archive (PDF p.1, p.3).
  - Trong **1.032** website áp dụng cưỡng chế CSP ở cuối giai đoạn phân tích, chỉ **421 (~41%)** đặt chính sách hạn chế nội dung script, và gần **90%** trong số đó vẫn chứa `'unsafe-inline'` không có nonce/hash (PDF p.5).
  - Trong **449** website thử nghiệm `Content-Security-Policy-Report-Only` (CSP-RO) nhằm hạn chế nội dung, **56% (251/449)** được nêu ở tóm tắt (PDF p.1) và chi tiết Bảng III cho thấy **233** trang không bao giờ bật bất kỳ CSP cưỡng chế nào, **216 (48%)** có bật cưỡng chế, nhưng chỉ **130 (29%)** thực sự cưỡng chế chính sách hạn chế nội dung (PDF p.8, Table III).

### `[3]` Roth et al. (USENIX Security 2024)
- **Trích dẫn chuẩn:** S. Roth, L. Gröber, P. Baus, K. Krombholz, and B. Stock, "Trust Me If You Can – How Usable Is Trusted Types In Practice?," *Proceedings of the 33rd USENIX Security Symposium (USENIX Security '24)*, pp. 6003–6020, Aug. 2024, ISBN `978-1-939133-44-1`.
- **Nguồn xác minh:** Local PDF `bai_bao_tham_khao/roth_usenix2024.pdf` (19 pages).
- **Sự kiện & số liệu đã xác minh nguyên văn:**
  - Nghiên cứu khả năng sử dụng với **N = 13** lập trình viên web; điểm System Usability Scale (SUS) trung bình đạt **58,75** (cao nhất 80, thấp nhất 32,5), chỉ ở mức chấp nhận cận biên (PDF p.12).
  - **7/13** lập trình viên sử dụng thư viện làm sạch bên thứ ba như **DOMPurify**; tuy nhiên **6** người trong số đó ban đầu dùng nhầm nó cho cả JS và URL trước khi phát hiện không hoạt động (PDF p.13, Sec. 5.2). Các bộ lọc `createHTML` tự viết không dùng DOMPurify thất bại, trong khi các thí sinh `P4, P7, P8, P11, P12` triển khai `createHTML` thành công nhờ DOMPurify (PDF p.10).
  - Cảnh báo vấn đề **sourceless same-origin iframe**: iframe không có thuộc tính `src` kế thừa CSP yêu cầu Trusted Types nhưng không kế thừa các hàm policy JS đã đăng ký ở trang cha (PDF p.9, p.12, Sec. 5.1).
  - Chỉ ra kiểm tra `createScriptURL` bằng `startsWith` hoặc hostname allowlist có thể bị vượt qua qua JSONP hoặc open redirect (PDF p.11).
  - Khuyến nghị dùng `default` policy cho hệ thống cũ để tránh viết lại toàn bộ mã nguồn, kết hợp DOMPurify hoặc Web Sanitizer API cho `createHTML`, đồng thời chỉ ra `createScript` là phần khó nhất vì chưa có thư viện làm sạch tương đương (PDF p.13–15, Sec. 5.2–5.6).

### `[4]` Kaleli et al. (SecureComm 2024 — EasyCSPeasy)
- **Trích dẫn chuẩn:** B. Kaleli, M. Egele, and G. Stringhini, "EasyCSPeasy: A Server-Side and Language-Agnostic XSS Mitigation by Devising and Ensuring Compliance with CSP," *Security and Privacy in Communication Networks (SecureComm 2024)*, Springer LNICST, vol. 629, pp. 320–346, 2024, doi: `10.1007/978-3-031-94455-0_15`.
- **Nguồn xác minh:** Local PDF `bai_bao_tham_khao/easycspeasy_securecomm2024.pdf` (27 pages).
- **Sự kiện & số liệu đã xác minh nguyên văn:**
  - Kiến trúc phía máy chủ, độc lập ngôn ngữ, gồm hai pha (học cấu hình + viết lại nội dung HTML trong phản hồi HTTP) nhằm loại bỏ `'unsafe-inline'` (PDF p.1, p.15–16).
  - Tự động chuyển đổi các trình xử lý sự kiện nội tuyến (`inline event handlers`) sang hàm `addEventListener` gắn định danh phần tử (kèm script hợp lệ và Mutation Observer theo dõi DOM động) (PDF p.15).
  - Sinh chính sách **CSP kép (`C1` và `C2`)** qua hai header `Content-Security-Policy` (`C1` gồm danh sách URL script và hash hợp lệ; `C2` gồm `nonce` ngẫu nhiên và `'strict-dynamic'`) để ngăn Type 1 Script Gadgets (PDF p.16, p.24–25).
  - Đánh giá trên **6** ứng dụng web mã nguồn mở (5 PHP, 1 Perl) với **51** ca kiểm thử chức năng: **49** đạt trực tiếp, **2** đạt có điều kiện, **0** thất bại (PDF p.17, Table 2); phụ trội độ trễ trung vị **53 ms** (tương ứng **9,6%** tổng thời gian tải 550 ms, dưới ngưỡng 100 ms) (PDF p.20, Table 3).

### `[5]` Park et al. (ACM ASIA CCS 2025 — TrustyMon)
- **Trích dẫn chuẩn:** S. Park, J. Kim, S. Keum, H. Lee, and S. Son, "TrustyMon: Practical Detection of DOM-based Cross-Site Scripting Attacks Using Trusted Types," *Proceedings of the 20th ACM Asia Conference on Computer and Communications Security (ASIA CCS '25)*, pp. 1323–1337, Aug. 2025, doi: `10.1145/3708821.3733889`.
- **Nguồn xác minh:** Browser-verified URL `https://dl.acm.org/doi/10.1145/3708821.3733889` (Open Access HTML, published 24 Aug 2025).
- **Sự kiện & số liệu đã xác minh nguyên văn:**
  - Khung phát hiện DOM-XSS hai pha (**Extraction Phase** và **Monitoring Phase**) dựa trên W3C Trusted Types không cần chỉnh sửa trình duyệt (Abstract, §5).
  - Bối cảnh: dẫn chứng khoảng **25%** website có lỗ hổng XSS, ~**10%** trong Alexa Top 10.000 từng tồn tại DOM-XSS, và chỉ **10,5%** lỗ hổng DOM-XSS được vá trong vòng một tháng (§1).
  - Thử nghiệm trên **16** ứng dụng web thực tế (19 lỗ hổng CVE, **75** payload tấn công trên Chrome 126): thu thập **546 chữ ký** (18 HTML, 145 Script, 383 ScriptURL), phát hiện toàn bộ **19/19** lỗ hổng không có âm tính giả (0 false negatives) (§5.1–5.2).
  - Độ trễ trung bình khi tải trang tăng khoảng **27,02 ms (5,68%)** ở chế độ giám sát và **26,57 ms (5,58%)** ở chế độ chặn (§5.4.1).
  - Thử nghiệm trên Tranco Top 1.000 (thu được **19.667** chữ ký từ **727** website khả dụng) (§5.6).

### `[6]` Sabino et al. (NDSS 2026 — SWIPE)
- **Trích dẫn chuẩn:** N. Sabino, D. Cassel, R. Abreu, P. Adão, L. Bauer, and L. Jia, "DOM-XSS Detection via Webpage Interaction Fuzzing and URL Component Synthesis," *Proceedings of the Network and Distributed System Security Symposium (NDSS 2026)*, Feb. 2026, doi: `10.14722/ndss.2026.231467`.
- **Nguồn xác minh:** Local PDF `bai_bao_tham_khao/sabino_ndss2026.pdf` (20 pages).
- **Sự kiện & số liệu đã xác minh nguyên văn:**
  - Dẫn thống kê NVD cho biết **12,25%** tổng số lỗ hổng được báo cáo là XSS (PDF p.1, Sec. I).
  - Đánh giá công cụ **SWIPE** (kết hợp fuzzing tương tác giao diện và thực thi tượng trưng động DSE tổng hợp tham số GET/fragment) trên **44.480 URL** từ Tranco top 30.000 domain (PDF p.1, p.7).
  - Phát hiện **194** trang tồn tại lỗ hổng DOM-XSS trong tập Core; đối chiếu cho thấy máy quét hộp đen **OWASP ZAP** chỉ phát hiện được **2/194 (1,03%)** trang nhiễm lỗ hổng (PDF p.11, Table IV).
  - Ghi nhận số liệu Chrome Platform Status về tỷ lệ trang web cưỡng chế Trusted Types đạt khoảng **13,3%** (tăng từ 5,8%) (PDF p.14, Sec. V).

### `[7]` W3C Content Security Policy Level 3
- **Trích dẫn chuẩn:** M. West and A. Sartori (Eds.), *Content Security Policy Level 3*, W3C Working Draft, Dec. 8, 2026. [Online]. Available: `https://www.w3.org/TR/CSP3/`
- **Nguồn xác minh:** Browser-verified URL `https://www.w3.org/TR/CSP3/` (`WD-CSP3-20261208`).
- **Sự kiện đã xác minh nguyên văn:**
  - Mục §8.2: Khi `'strict-dynamic'` xuất hiện trong `script-src` hoặc `default-src`, các biểu thức `host-source`, `scheme-source`, `'unsafe-inline'` và `'self'` sẽ bị bỏ qua khi tải script, đồng thời cho phép script được tạo động không chèn qua parser (`non-"parser-inserted"`, như `document.createElement('script')`, khác với `document.write()`).
  - Mục §2.2, §6.7.2.3, §6.7.3.3: `nonce-source` áp dụng cho inline script/style hoặc request có metadata nonce hợp lệ; `hash-source` (`sha256`/`sha384`/`sha512`) áp dụng cho inline script/style và chỉ mở rộng sang event handler hay `javascript:` khi có `'unsafe-hashes'`.
  - Mục §6.1.11–6.1.12: `script-src-elem` kiểm soát thẻ/request script còn `script-src-attr` kiểm soát các thuộc tính trình xử lý sự kiện (event handlers).

### `[8]` W3C Trusted Types Specification
- **Trích dẫn chuẩn:** K. Kotowicz (Ed.), *Trusted Types*, W3C Editor's Draft, Nov. 18, 2026. [Online]. Available: `https://w3c.github.io/trusted-types/dist/spec/`
- **Nguồn xác minh:** Browser-verified URL `https://w3c.github.io/trusted-types/dist/spec/`.
- **Sự kiện đã xác minh nguyên văn:**
  - Mục §1: DOM-XSS phổ biến do tồn tại **hơn 60 injection sinks** khác nhau trên trình duyệt (như `Element.innerHTML`, `Location.href` setters).
  - Mục §2.2: Định nghĩa ba kiểu bọc bất biến chính là `TrustedHTML` (`createHTML`), `TrustedScript` (`createScript`) và `TrustedScriptURL` (`createScriptURL`).
  - Mục §4.2.1: Chỉ thị `require-trusted-types-for 'script'` kích hoạt cưỡng chế Trusted Types cho các DOM-XSS injection sinks (bao gồm kiểm tra pre-navigation với URL `javascript:` thông qua `createScript` của `default` policy).
  - Mục §2.3.5: Policy mang tên `"default"` được trình duyệt tự động gọi khi sink nhận chuỗi thô thay vì đối tượng Trusted Type; nếu thiếu `"default"` policy hoặc hàm `create*` trả về `null`/`undefined`, trình duyệt phát báo cáo vi phạm CSP và ném lỗi ở chế độ cưỡng chế.

### `[9]` WHATWG HTML Standard — HTML Sanitization (Sanitizer API)
- **Trích dẫn chuẩn:** WHATWG, *HTML Living Standard — §8.5–8.6 HTML Sanitization (`Element.setHTML`, `Document.parseHTML`, `Sanitizer`)*, moved from W3C/WICG HTML Sanitizer API (`Draft Community Group Report, Aug. 31, 2026`). [Online]. Available: `https://html.spec.whatwg.org/multipage/dynamic-markup-insertion.html#html-sanitization`
- **Nguồn xác minh:** Browser-verified URLs `https://wicg.github.io/sanitizer-api/` (chuyển sang WHATWG HTML) và `https://html.spec.whatwg.org/multipage/dynamic-markup-insertion.html#html-sanitization`.
- **Sự kiện đã xác minh nguyên văn:**
  - Chuẩn hóa phương thức `Element.prototype.setHTML(html, options)` và `Document.parseHTML(html, options)` thực hiện làm sạch mã đánh dấu HTML ngay trong quá trình phân tích cú pháp, loại bỏ nội dung không an toàn dựa trên `SanitizerConfig` (các thuộc tính `elements`, `attributes`, `removeAttributes`, `comments`, `javascriptURLs`, và phương thức `allowAttribute()`, `removeUnsafe()`).

### `[10]` Cure53 DOMPurify v3.5.1
- **Trích dẫn chuẩn:** Cure53, *DOMPurify v3.5.1: DOM-only, super-fast, uber-tolerant XSS sanitizer for HTML, MathML and SVG* (Dual-licensed: `MPL-2.0 OR Apache-2.0`), 2026. [Online]. Available: `https://github.com/cure53/DOMPurify`
- **Nguồn xác minh:** Browser-verified URL `https://github.com/cure53/DOMPurify` và trang Releases.
- **Sự kiện đã xác minh nguyên văn:**
  - Phiên bản mới nhất được xác minh trên kho mã nguồn là **v3.5.1** (commit `64db587`), cấp phép kép **MPL-2.0 OR Apache-2.0** (`package.json`), bổ sung gia cố cho chế độ `IN_PLACE` với `<selectedcontent>`, xử lý an toàn node gốc `body`/`html` và chuẩn hóa kiểu trả về của `sanitize()`.
  - *(Lưu ý kiểm toán: Không gán trực tiếp `CVE-2025-15599` vào release notes của `v3.5.1` vì mã CVE này chỉ xuất hiện trong câu hỏi ở Issue `#1209` đối với bản `3.3.2`, không nằm trong changelog của `3.5.1`.)*

### `[11]` OWASP Juice Shop
- **Trích dẫn chuẩn:** OWASP Foundation, *OWASP Juice Shop (v20.2.0)*, MIT License. [Online]. Available: `https://owasp.org/projects/juice-shop`
- **Nguồn xác minh:** Browser-verified URL `https://owasp.org/www-project-juice-shop/` (chuyển hướng tới `https://owasp.org/projects/juice-shop`).
- **Sự kiện đã xác minh nguyên văn:**
  - Dự án Flagship của OWASP, phát triển bằng **Node.js, Express và Angular** (ngôn ngữ TypeScript, giấy phép MIT, phiên bản mới nhất hiển thị **v20.2.0**), đóng vai trò ứng dụng web không an toàn phục vụ đào tạo bảo mật và kiểm thử tự động trong các pipeline DevSecOps.

### `[12]` OWASP Application Security Verification Standard (ASVS)
- **Trích dẫn chuẩn:** OWASP Foundation, *OWASP Application Security Verification Standard (ASVS) v5.0.0* (May 30, 2025; prior stable v4.0.3, Oct. 28, 2021). [Online]. Available: `https://asvs.owasp.org/`
- **Nguồn xác minh:** Browser-verified URLs `https://asvs.owasp.org/`, `/downloads/`, và nhánh `https://github.com/OWASP/ASVS/tree/v5.0.0` (`0x10-V1-Encoding-and-Sanitization.md`, `0x12-V3-Web-Frontend-Security.md`).
- **Sự kiện đã xác minh nguyên văn:**
  - Yêu cầu `V1.1.2` và `V1.2.1`–`V1.2.3`: thực hiện mã hóa đầu ra theo đúng ngữ cảnh cú pháp (HTML element, attribute, JavaScript/JSON, URL) ngay trước khi đưa tới trình thông dịch, và lọc giao thức URL không an toàn như `javascript:` hoặc `data:`.
  - Yêu cầu `V1.3.1` & `V3.2.2`: làm sạch HTML không tin cậy bằng thư viện đáng tin cậy hoặc dùng API kết xuất văn bản an toàn như `textContent`/`createTextNode`.
  - Yêu cầu `V3.4.3` & `V3.4.7`: triển khai header `Content-Security-Policy` với cấu hình tối thiểu gồm `object-src 'none'`, `base-uri 'none'`, sử dụng nonce/hash theo từng phản hồi ở mức L3 và khai báo đích nhận báo cáo vi phạm.

### `[13]` Google web.dev — Strict CSP & RAIL Performance Model
- **Trích dẫn chuẩn:** L. Weichselbaum, *Mitigate cross-site scripting (XSS) with a strict Content Security Policy (CSP)*; Google Web Fundamentals, *Measure performance with the RAIL model*, web.dev. [Online]. Available: `https://web.dev/articles/strict-csp` & `https://web.dev/rail/`
- **Nguồn xác minh:** Browser-verified URLs `https://web.dev/articles/strict-csp?hl=en` và `https://web.dev/rail/?hl=en`.
- **Sự kiện đã xác minh nguyên văn:**
  - Strict CSP khuyến nghị mẫu chính sách dựa trên nonce: `script-src 'nonce-{RANDOM}' 'strict-dynamic'; object-src 'none'; base-uri 'none';` (hoặc dùng `'sha256-...'` cho trang tĩnh), giải thích `'strict-dynamic'` tự động cho phép script do script đáng tin cậy tạo ra, đồng thời chặn trình xử lý sự kiện nội tuyến (`onclick`, `onerror`) và URL `javascript:`.
  - Mô hình RAIL đặt ngưỡng phản hồi **0–100 ms** để người dùng cảm nhận tương tác là tức thời (và khuyến nghị xử lý sự kiện đầu vào dưới **50 ms** nhằm dự phòng idle task tối đa 50 ms). Lưu ý Google hiện khuyến nghị **Core Web Vitals** là chuẩn mới hơn cho mục tiêu hiệu năng, còn ngưỡng 100 ms của RAIL vẫn là mốc tham chiếu tương tác tức thời phổ biến.

---

## Kiểm Soát Loại Trừ Nguồn Chưa Xác Minh
- **Loại bỏ khỏi bài báo:** Mọi nhắc đến `Assal et al. (2025)` (`DOI: 10.1093/cybsec/tyaf005`, khi mở trực tiếp qua `/browser` ngày 17/12/2026 gặp tường xác minh Cloudflare Turnstile trên `academic.oup.com`, không đọc được nguyên văn nên giữ nguyên tắc không trích dẫn nguồn chưa xác minh trực tiếp) và `Saltzer & Schroeder (1975)`.
- **Sửa lỗi danh mục cũ:** Đính chính tác giả thứ 5–6 của `[6]` Sabino et al. (NDSS 2026) thành `L. Bauer, and L. Jia` (bỏ tên sai `N. Santos`); đính chính giấy phép DOMPurify `[10]` thành `MPL-2.0 OR Apache-2.0`; cập nhật OWASP ASVS `[12]` kèm phiên bản `v5.0.0` (2025) và chuẩn Sanitizer API `[9]` sang WHATWG HTML Living Standard.
