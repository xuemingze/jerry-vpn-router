@echo off
chcp 65001 >nul
python "%~dp0scripts\recover_network.py"
echo.
pause
