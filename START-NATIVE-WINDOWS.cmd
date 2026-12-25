@echo off
cd /d "%~dp0"
where py >nul 2>nul
if errorlevel 1 (
  python scripts\start_native.py
) else (
  py -3.12 scripts\start_native.py
)
pause
