#Requires -Version 5.1
<#
.SYNOPSIS
  一键启动 ARGUS 前端与后端（开发模式）。

.DESCRIPTION
  - 首次运行创建 backend/.venv 并安装依赖
  - 不存在 .env 时从 .env.example 复制
  - 启动后端并等待健康检查
  - 首次运行安装前端依赖并启动 Vite
  - Ctrl+C 时尝试同时停止后端

.EXAMPLE
  .\scripts\dev.ps1
#>

$ErrorActionPreference = 'Stop'

$root = Split-Path -Parent $PSScriptRoot
$backendDir = Join-Path $root 'backend'
$frontendDir = Join-Path $root 'frontend'
$venvDir = Join-Path $backendDir '.venv'
$venvPython = Join-Path $venvDir 'Scripts\python.exe'
$requirements = Join-Path $backendDir 'requirements.txt'
$marker = Join-Path $venvDir '.argus-requirements.sha256'

function Require-Command([string]$Name, [string]$Hint) {
    if (-not (Get-Command $Name -ErrorAction SilentlyContinue)) {
        throw "未找到 $Name。$Hint"
    }
}

Require-Command 'python' '请先安装 Python 3.11+ 并加入 PATH。'
Require-Command 'node' '请先安装 Node.js 20.19+ 或 22.12+。'
Require-Command 'npm' '请先安装 npm 10+。'

if (-not (Test-Path $venvPython)) {
    Write-Host '[setup] 创建后端虚拟环境 backend/.venv ...'
    python -m venv $venvDir
}

$requirementsHash = (Get-FileHash $requirements -Algorithm SHA256).Hash
$installedHash = if (Test-Path $marker) { (Get-Content $marker -Raw).Trim() } else { '' }
if ($installedHash -ne $requirementsHash) {
    Write-Host '[setup] 安装后端依赖 ...'
    & $venvPython -m pip install --upgrade pip
    & $venvPython -m pip install -r $requirements
    Set-Content -Path $marker -Value $requirementsHash -Encoding ascii
} else {
    Write-Host '[setup] 后端依赖已就绪'
}

$envFile = Join-Path $root '.env'
$envExample = Join-Path $root '.env.example'
if (-not (Test-Path $envFile)) {
    Copy-Item $envExample $envFile
    Write-Host '[setup] 已从 .env.example 创建 .env'
}

$llmLine = Select-String -Path $envFile -Pattern '^LLM_ENABLED=' | Select-Object -First 1
if ($llmLine -and $llmLine.Line -match '=\s*true') {
    Write-Host '[info] LLM_ENABLED=true：扫描与审计会调用配置的模型服务。'
} else {
    Write-Host '[info] LLM_ENABLED=false：可以浏览界面与特征提取，但不会产生候选发现。'
    Write-Host '       需要完整演示时，请在 .env 中配置 LLM_* 后重启。'
}

if (-not (Test-Path (Join-Path $frontendDir 'node_modules'))) {
    Write-Host '[setup] 安装前端依赖 ...'
    npm install --prefix $frontendDir
} else {
    Write-Host '[setup] 前端依赖已就绪'
}

Write-Host '[start] 启动后端 http://127.0.0.1:8000 ...'
$backend = Start-Process -FilePath $venvPython `
    -ArgumentList '-m', 'uvicorn', 'app.main:app', '--app-dir', 'backend', '--host', '127.0.0.1', '--port', '8000' `
    -WorkingDirectory $root -PassThru

try {
    $ready = $false
    for ($i = 0; $i -lt 60; $i++) {
        if ($backend.HasExited) {
            throw "后端进程已退出（退出码 $($backend.ExitCode)）。请检查 8000 端口是否被占用，或查看上方错误。"
        }
        try {
            $response = Invoke-WebRequest -Uri 'http://127.0.0.1:8000/api/v1/health' -UseBasicParsing -TimeoutSec 2
            if ($response.StatusCode -eq 200) {
                $ready = $true
                break
            }
        } catch {
            Start-Sleep -Seconds 1
        }
    }
    if (-not $ready) {
        throw '后端健康检查超时（60 秒）。请检查 Python 依赖与日志。'
    }

    Write-Host '[start] 后端已就绪'
    Write-Host '[start] 启动前端 http://localhost:5173 ...'
    Write-Host '按 Ctrl+C 停止。关闭本窗口后，如后端仍在运行，请手动结束对应 python 进程。'

    Push-Location $frontendDir
    try {
        npm run dev
    } finally {
        Pop-Location
    }
} finally {
    if ($backend -and -not $backend.HasExited) {
        Write-Host '[stop] 停止后端 ...'
        Stop-Process -Id $backend.Id -Force -ErrorAction SilentlyContinue
    }
}