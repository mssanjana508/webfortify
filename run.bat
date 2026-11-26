@echo off
title WEBFORTIFY Security Platform
echo ========================================================
echo   WEBFORTIFY: Web Application Security Platform
echo ========================================================
echo.
cd /d "%~dp0"
set PYTHONPATH=.

echo Checking dependencies...
python -m pip install -r requirements.txt --quiet

echo.
echo Launching WEBFORTIFY Server at http://127.0.0.1:5000 ...
echo Press Ctrl+C to stop the server.
echo.
python app.py
pause
