$ErrorActionPreference = "Continue"
$RootDir = Split-Path -Parent $PSScriptRoot
Set-Location $RootDir

function Test-PythonExe {
    param([string]$ExePath)
    if (-not $ExePath -or -not (Test-Path $ExePath)) { return $false }
    try {
        & $ExePath -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)" 2>$null
        return ($LASTEXITCODE -eq 0)
    } catch {
        return $false
    }
}

function Find-Python310Plus {
    $candidates = New-Object System.Collections.Generic.List[string]

    # 1. Registry PythonCore (finds custom install paths like D:\Python312)
    foreach ($hive in @("HKCU:\Software\Python\PythonCore", "HKLM:\SOFTWARE\Python\PythonCore", "HKLM:\SOFTWARE\WOW6432Node\Python\PythonCore")) {
        if (Test-Path $hive) {
            Get-ChildItem $hive -ErrorAction SilentlyContinue | Sort-Object PSChildName -Descending | ForEach-Object {
                $ip = Join-Path $_.PSPath "InstallPath"
                if (Test-Path $ip) {
                    $prop = Get-ItemProperty $ip -ErrorAction SilentlyContinue
                    if ($prop.ExecutablePath) { $candidates.Add($prop.ExecutablePath) }
                    if ($prop.'(default)') { $candidates.Add((Join-Path $prop.'(default)' "python.exe")) }
                }
            }
        }
    }

    # 2. Common paths
    foreach ($ver in @("Python313", "Python312", "Python311", "Python310")) {
        $candidates.Add((Join-Path $env:LocalAppData "Programs\Python\$ver\python.exe"))
        $candidates.Add((Join-Path $env:ProgramFiles "$ver\python.exe"))
        $candidates.Add("C:\$ver\python.exe")
    }

    # 3. PATH & py launcher
    $cmd = Get-Command python -ErrorAction SilentlyContinue
    if ($cmd -and $cmd.Source) { $candidates.Add($cmd.Source) }
    $pyLauncher = Get-Command py -ErrorAction SilentlyContinue
    if ($pyLauncher) {
        try {
            $exe = & py -3 -c "import sys; print(sys.executable)" 2>$null
            if ($exe) { $candidates.Add($exe.Trim()) }
        } catch {}
    }

    foreach ($c in ($candidates | Select-Object -Unique)) {
        if (Test-PythonExe $c) {
            return $c
        }
    }
    return $null
}

$pyExe = Find-Python310Plus

if (-not $pyExe) {
    Write-Host "[Jerry分流] 未检测到 Python 3.10+ 运行环境，准备自动安装 Python 3.12.9..." -ForegroundColor Cyan
    $depsDir = Join-Path $RootDir "deps"
    if (-not (Test-Path $depsDir)) { New-Item -ItemType Directory -Path $depsDir -Force | Out-Null }

    $installer = Get-ChildItem -Path $depsDir -Filter "python-*.exe" -File -ErrorAction SilentlyContinue | Select-Object -First 1 -ExpandProperty FullName
    if (-not $installer) {
        $installer = Join-Path $depsDir "python-3.12.9-amd64.exe"
        Write-Host "[Jerry分流] 正在从 Python 官网下载安装包..." -ForegroundColor Cyan
        Invoke-WebRequest -Uri "https://www.python.org/ftp/python/3.12.9/python-3.12.9-amd64.exe" -OutFile $installer -UseBasicParsing
    }

    Write-Host "[Jerry分流] 正在静默安装 Python 3.12.9（约需 20-40 秒，请勿关闭窗口）..." -ForegroundColor Yellow
    $proc = Start-Process -FilePath $installer -ArgumentList "/quiet", "InstallAllUsers=0", "PrependPath=1", "Include_test=0" -Wait -PassThru
    if ($proc.ExitCode -ne 0) {
        Write-Host "[错误] Python 安装失败（退出码 $($proc.ExitCode)），请尝试右键以管理员身份运行或手动安装。" -ForegroundColor Red
        Read-Host "按回车键退出"
        exit 1
    }

    $pyExe = Find-Python310Plus
    if (-not $pyExe) {
        Write-Host "[错误] Python 安装完成但未找到可执行文件，请重新打开本脚本重试。" -ForegroundColor Red
        Read-Host "按回车键退出"
        exit 1
    }
}

# Check PySide6
$null = & $pyExe -c "import PySide6" 2>&1
if ($LASTEXITCODE -ne 0) {
    Write-Host "[Jerry分流] 正在自动安装运行依赖 (PySide6)..." -ForegroundColor Cyan
    $req = Join-Path $RootDir "requirements.txt"
    & $pyExe -m pip install -r $req -i https://pypi.tuna.tsinghua.edu.cn/simple
    if ($LASTEXITCODE -ne 0) {
        Write-Host "[Jerry分流] 镜像安装失败，尝试使用官方 PyPI 源..." -ForegroundColor Yellow
        & $pyExe -m pip install -r $req
    }
    $null = & $pyExe -c "import PySide6" 2>&1
    if ($LASTEXITCODE -ne 0) {
        Write-Host "[错误] PySide6 安装失败，请检查网络连接后重试。" -ForegroundColor Red
        Read-Host "按回车键退出"
        exit 1
    }
}

$pywExe = Join-Path (Split-Path -Parent $pyExe) "pythonw.exe"
if (-not (Test-Path $pywExe)) { $pywExe = $pyExe }

$appPy = Join-Path $RootDir "app.py"
Start-Process -FilePath $pywExe -ArgumentList "`"$appPy`"" -WorkingDirectory $RootDir
