@echo off
chcp 65001 >nul
setlocal EnableDelayedExpansion
cd /d "%~dp0"

set "PY_EXE="
set "PYW_EXE="

call :find_python
if defined PY_EXE goto :check_deps

echo [Jerry分流] 未检测到 Python 3.10+ 运行环境，正在准备自动安装 Python 3.12.9 ...
if not exist "%~dp0deps" mkdir "%~dp0deps"

set "PY_INSTALLER="
for /f "delims=" %%F in ('dir /b /a-d "%~dp0deps\python-*.exe" 2^>nul') do set "PY_INSTALLER=%~dp0deps\%%F"

if not defined PY_INSTALLER goto :download_python
goto :install_python

:download_python
set "PY_INSTALLER=%~dp0deps\python-3.12.9-amd64.exe"
echo [Jerry分流] 正在从 Python 官网下载安装包...
powershell -NoProfile -ExecutionPolicy Bypass -Command "Invoke-WebRequest -Uri 'https://www.python.org/ftp/python/3.12.9/python-3.12.9-amd64.exe' -OutFile '%PY_INSTALLER%' -UseBasicParsing"
if errorlevel 1 (
    echo [错误] Python 安装包下载失败，请检查网络或手动安装 Python 3.12+ 后重试。
    pause
    exit /b 1
)

:install_python
echo [Jerry分流] 正在静默安装 Python 3.12.9（约需 20-40 秒，请勿关闭窗口）...
"%PY_INSTALLER%" /quiet InstallAllUsers=0 PrependPath=1 Include_test=0
if errorlevel 1 (
    echo [错误] Python 自动安装失败，请尝试右键以管理员身份运行或手动安装。
    pause
    exit /b 1
)

call :find_python
if not defined PY_EXE (
    echo [错误] Python 安装完成但未找到可执行文件，请重新打开本脚本重试。
    pause
    exit /b 1
)

:check_deps
"%PY_EXE%" -c "import PySide6" >nul 2>&1
if not errorlevel 1 goto :launch_app

echo [Jerry分流] 正在自动安装运行依赖 PySide6...
"%PY_EXE%" -m pip install -r "%~dp0requirements.txt" -i https://pypi.tuna.tsinghua.edu.cn/simple
if errorlevel 1 (
    echo [Jerry分流] 镜像安装失败，尝试使用官方源安装...
    "%PY_EXE%" -m pip install -r "%~dp0requirements.txt"
)
"%PY_EXE%" -c "import PySide6" >nul 2>&1
if errorlevel 1 (
    echo [错误] PySide6 依赖安装失败，请检查网络连接后重试。
    pause
    exit /b 1
)

:launch_app
if not defined PYW_EXE set "PYW_EXE=%PY_EXE%"
start "" "%PYW_EXE%" "%~dp0app.py"
exit /b 0

:try_candidate
if defined PY_EXE goto :eof
set "CAND=%~1"
if not exist "%CAND%" goto :eof
"%CAND%" -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)" >nul 2>&1
if errorlevel 1 goto :eof
set "PY_EXE=%CAND%"
set "PYW_EXE=%~dp1pythonw.exe"
if not exist "%PYW_EXE%" set "PYW_EXE=%CAND%"
goto :eof

:find_python
call :try_candidate "%LocalAppData%\Programs\Python\Python312\python.exe"
call :try_candidate "%LocalAppData%\Programs\Python\Python313\python.exe"
call :try_candidate "%LocalAppData%\Programs\Python\Python311\python.exe"
call :try_candidate "%ProgramFiles%\Python312\python.exe"
call :try_candidate "%ProgramFiles%\Python313\python.exe"
call :try_candidate "%ProgramFiles%\Python311\python.exe"
if defined PY_EXE goto :eof

for /f "delims=" %%P in ('where python 2^>nul') do call :try_candidate "%%P"
if defined PY_EXE goto :eof

for /f "delims=" %%P in ('py -3 -c "import sys; print(sys.executable)" 2^>nul') do call :try_candidate "%%P"
goto :eof
