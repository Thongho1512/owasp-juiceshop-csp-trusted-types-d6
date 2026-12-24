@echo off
chcp 65001 >nul
cd /d "%~dp0"
echo ============================================================================
echo   PIPELINE DUY NHAT 5 GIAI DOAN: CHUAN HOA DU LIEU - DO D0..D5 - CHON D6
echo   7 cau hinh chuan (D0-D5 + D6) tren 3 tap du lieu (A, B, C) & 6 bieu do Python
echo ============================================================================
echo.

if exist .venv\Scripts\activate.bat (
    call .venv\Scripts\activate.bat
)

python run_pipeline.py %*
if %errorlevel% neq 0 (
    echo [LOI] Co van de trong qua trinh chay pipeline.
    pause
    exit /b %errorlevel%
)

echo.
echo ============================================================================
echo   HOAN TAT TOAN BO PIPELINE!
echo   - Dau vet chon D6:    d6_selection_trace.json
echo   - Bao cao thong ke:   multi_dataset_statistical_report.json
echo   - 6 bieu do Python:   charts\
echo ============================================================================
pause
