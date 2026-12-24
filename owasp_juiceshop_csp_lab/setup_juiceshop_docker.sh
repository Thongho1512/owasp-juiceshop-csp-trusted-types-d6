#!/usr/bin/env bash
set -euo pipefail

echo "====================================================================="
echo " KỊCH BẢN TẢI VÀ KHỞI CHẠY OWASP JUICE SHOP v20.2.0 (LOCAL DOCKER)"
echo " Nguồn chính thức: https://owasp.org/www-project-juice-shop/"
echo " GitHub Repository: https://github.com/juice-shop/juice-shop"
echo " Giấy phép: MIT License"
echo "====================================================================="

if command -v docker >/dev/null 2>&1; then
    echo "[*] Đang tải image chính thức bkimminich/juice-shop:v20.2.0..."
    docker pull bkimminich/juice-shop:v20.2.0
    echo "[*] Khởi chạy container OWASP Juice Shop tại http://127.0.0.1:3000 (chỉ lắng nghe loopback)..."
    docker run --rm -d -p 127.0.0.1:3000:3000 --name juiceshop-lab bkimminich/juice-shop:v20.2.0
    echo "[+] OWASP Juice Shop đã sẵn sàng tại http://127.0.0.1:3000"
else
    echo "[!] Máy chưa cài đặt Docker. Bạn không bắt buộc phải cài Docker vì"
    echo "    script run_csp_benchmark.py đã tích hợp sẵn máy chủ HTTP giả lập"
    echo "    6 route của OWASP Juice Shop. Hãy chạy: python3 run_csp_benchmark.py"
fi
