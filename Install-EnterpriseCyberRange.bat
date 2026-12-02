@echo off
setlocal
cd /d "%~dp0"

if exist "EnterpriseCyberRange.exe" (
    "EnterpriseCyberRange.exe" --install
    exit /b 0
)

if exist "dist\EnterpriseCyberRange.exe" (
    "dist\EnterpriseCyberRange.exe" --install
    exit /b 0
)

echo Costruzione eseguibile standalone e installazione in corso...
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0build_exe.ps1"
if errorlevel 1 (
    echo Errore durante la creazione dell'eseguibile.
    pause
    exit /b 1
)

if exist "EnterpriseCyberRange.exe" (
    "EnterpriseCyberRange.exe" --install
)
