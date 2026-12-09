@echo off
title MITM Sentinel - Network Security Dashboard
cd /d "%~dp0"
echo ============================================================
echo   MITM Sentinel - Starting Streamlit Security Dashboard...
echo   URL: http://localhost:8501
echo   Press Ctrl+C in this window to stop the server.
echo ============================================================
python -m streamlit run app.py
if %errorlevel% neq 0 (
    echo.
    echo [ERROR] Failed to start MITM Sentinel.
    echo Ensure Python and requirements are installed:
    echo   pip install -r requirements.txt
    pause
)
