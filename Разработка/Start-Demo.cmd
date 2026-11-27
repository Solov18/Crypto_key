@echo off
setlocal
cd /d "%~dp0"
set PYTHONUTF8=1
py -3.11 "%~dp0issuer.py" --demo
if errorlevel 1 pause
