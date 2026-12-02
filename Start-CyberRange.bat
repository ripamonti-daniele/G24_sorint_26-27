@echo off
setlocal
cd /d "%~dp0"

if exist "EnterpriseCyberRange.exe" (
    echo Avvio EnterpriseCyberRange.exe...
    start "" "%~dp0EnterpriseCyberRange.exe"
    exit /b 0
)

if exist "dist\EnterpriseCyberRange.exe" (
    echo Avvio dist\EnterpriseCyberRange.exe...
    start "" "%~dp0dist\EnterpriseCyberRange.exe"
    exit /b 0
)

echo [1/3] Verifica dipendenze Python backend...
python -c "import fastapi, uvicorn, networkx, sqlalchemy, pydantic" 2>nul
if errorlevel 1 (
    python -m pip install -r backend\requirements.txt
)

if not exist "frontend\dist\index.html" (
    echo [2/3] Build interfaccia frontend React...
    pushd frontend
    if not exist "node_modules" call npm install
    call npm run build
    popd
) else (
    echo [2/3] Build frontend gia presente.
)

echo [3/3] Avvio Enterprise Cyber Range (Server Unico + Apertura Browser)...
python launcher.py
pause
