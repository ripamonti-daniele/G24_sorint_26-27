$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

Write-Host "=== [1/4] Verifica build frontend (frontend/dist) ===" -ForegroundColor Cyan
if (-not (Test-Path "frontend\dist\index.html")) {
    Push-Location frontend
    if (-not (Test-Path "node_modules")) { npm install }
    npm run build
    Pop-Location
}

Write-Host "=== [2/4] Preparazione ambiente di build isolato (.venv_build) ===" -ForegroundColor Cyan
if (-not (Test-Path ".venv_build\Scripts\python.exe")) {
    python -m venv .venv_build
}
$py = "$PSScriptRoot\.venv_build\Scripts\python.exe"
& $py -m pip install --upgrade pip --quiet
& $py -m pip install fastapi "uvicorn[standard]" pydantic networkx sqlalchemy websockets pyinstaller --quiet

Write-Host "=== [3/4] Compilazione EnterpriseCyberRange.exe (PyInstaller --onefile) ===" -ForegroundColor Cyan
& $py -m PyInstaller `
    --noconfirm `
    --clean `
    --onefile `
    --console `
    --name EnterpriseCyberRange `
    --paths backend `
    --add-data "frontend\dist;frontend_dist" `
    --add-data "backend\app;app" `
    --hidden-import uvicorn.logging `
    --hidden-import uvicorn.loops.auto `
    --hidden-import uvicorn.protocols.http.auto `
    --hidden-import uvicorn.protocols.websockets.auto `
    --hidden-import uvicorn.lifespan.on `
    --exclude-module numpy `
    --exclude-module scipy `
    --exclude-module matplotlib `
    --exclude-module pandas `
    --exclude-module PIL `
    --exclude-module tkinter `
    launcher.py

Write-Host "=== [4/4] Copia eseguibile nella root del progetto ===" -ForegroundColor Cyan
Copy-Item -Force "dist\EnterpriseCyberRange.exe" "EnterpriseCyberRange.exe"
$sizeMb = [math]::Round((Get-Item "EnterpriseCyberRange.exe").Length / 1MB, 2)
Write-Host "[OK] Generato EnterpriseCyberRange.exe ($sizeMb MB)" -ForegroundColor Green
