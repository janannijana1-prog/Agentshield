# AGENTSHIELD 2.0 — One-command Windows Startup Script
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $Root

Write-Host "Starting AGENTSHIELD 2.0 (FastAPI + LangGraph + React)..." -ForegroundColor Cyan

if (-Not (Test-Path "$Root\frontend\dist\index.html")) {
    Write-Host "Building React TypeScript frontend..." -ForegroundColor Yellow
    Set-Location "$Root\frontend"
    npm install
    npm run build
    Set-Location $Root
}

Write-Host "Launching unified server at http://127.0.0.1:8000 ..." -ForegroundColor Green
python -m uvicorn backend.main:app --host 127.0.0.1 --port 8000
