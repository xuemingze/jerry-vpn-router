@echo off
chcp 65001 >nul
cd /d "%~dp0"
if exist "dist\Jerry分流.exe" del /f /q "dist\Jerry分流.exe"
python -m PyInstaller --clean --noconfirm build_exe.spec
if not exist "dist\Jerry分流\Jerry分流.exe" (
    echo Build failed!
    pause
    exit /b 1
)
if not exist "dist\Jerry分流\deps" mkdir "dist\Jerry分流\deps"
if exist "deps\*.exe" (
    for %%F in ("deps\*.exe") do (
        echo %%~nxF | findstr /i /b "python-" >nul || copy /y "%%F" "dist\Jerry分流\deps\" >nul
    )
)
if exist "scripts\sign_exe.ps1" (
    powershell -NoProfile -ExecutionPolicy Bypass -File "scripts\sign_exe.ps1" -TargetExe "dist\Jerry分流\Jerry分流.exe"
)
echo Build succeeded: "%~dp0dist\Jerry分流\Jerry分流.exe"
pause
