@echo off
chcp 65001 >nul
cd /d "%~dp0"
echo ============================================================================
echo   [GIAI DOAN 1] TIEN XU LY VA LOC TRUNG LAP DU LIEU DE TAI
echo   File nguyen mau: juiceshop_raw_dataset.json (66 mau tho)
echo ============================================================================
echo.

if exist .venv\Scripts\activate.bat (
    call .venv\Scripts\activate.bat
)

echo [*] Thuc thi thuat toan loc trung lap du lieu (deduplicate_dataset.py)...
python deduplicate_dataset.py

echo.
echo [*] Thuc thi pipeline kiem dinh schema, chong ro ri train-test (process_dataset.py)...
python process_dataset.py

echo.
echo [*] MO HINH HOA DU LIEU: Xuat bieu do phan phoi tap du lieu (Mo hinh 1)...
python model_and_visualize.py 1

echo.
echo ============================================================================
echo   HOAN TAT GIAI DOAN XU LY DU LIEU!
echo   - Tap du lieu sau xu ly: juiceshop_benchmark_dataset.json
echo   - Bieu do phan phoi:     charts/fig1_dataset_distribution.png (Mo hinh 1)
echo ============================================================================
pause