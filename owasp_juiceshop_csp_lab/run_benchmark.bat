@echo off
chcp 65001 >nul
cd /d "%~dp0"
if exist .venv\Scripts\activate.bat (
    call .venv\Scripts\activate.bat
)
echo [*] Dang goi pipeline duy nhat run_pipeline.py...
python run_pipeline.py %*
pause
