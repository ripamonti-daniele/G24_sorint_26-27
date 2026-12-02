"""
Enterprise Cyber Range - Single-Step Desktop/Browser Launcher
Starts the FastAPI + WebSocket + React SPA server on a local port and opens
the platform automatically in the default browser.
Supports `--install` on Windows to install to %LOCALAPPDATA% and create Desktop/Start Menu shortcuts.
"""
from __future__ import annotations
import os
import shutil
import socket
import subprocess
import sys
import threading
import time
import urllib.request
import webbrowser
from pathlib import Path


def _setup_paths() -> None:
    if getattr(sys, "frozen", False):
        meipass = Path(getattr(sys, "_MEIPASS"))
        dist_dir = meipass / "frontend_dist"
        if dist_dir.is_dir():
            os.environ.setdefault("FRONTEND_DIST_DIR", str(dist_dir))
        if str(meipass) not in sys.path:
            sys.path.insert(0, str(meipass))
    else:
        root = Path(__file__).resolve().parent
        backend_dir = root / "backend"
        dist_dir = root / "frontend" / "dist"
        if str(backend_dir) not in sys.path:
            sys.path.insert(0, str(backend_dir))
        if dist_dir.is_dir():
            os.environ.setdefault("FRONTEND_DIST_DIR", str(dist_dir))


def _find_free_port(preferred: int = 8000) -> int:
    for port in range(preferred, preferred + 100):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            try:
                s.bind(("127.0.0.1", port))
                return port
            except OSError:
                continue
    return 8000


def _install_on_windows() -> None:
    if os.name != "nt":
        print("Installer shortcut automatico supportato su Windows.")
        return
    if not getattr(sys, "frozen", False):
        print("Esegui --install dal file EnterpriseCyberRange.exe compilato.")
        return

    local_app = Path(os.getenv("LOCALAPPDATA", str(Path.home() / "AppData" / "Local")))
    install_dir = local_app / "Programs" / "EnterpriseCyberRange"
    install_dir.mkdir(parents=True, exist_ok=True)
    target_exe = install_dir / "EnterpriseCyberRange.exe"
    current_exe = Path(sys.executable).resolve()

    if current_exe != target_exe.resolve():
        shutil.copy2(current_exe, target_exe)

    ps_script = f"""
$WshShell = New-Object -ComObject WScript.Shell
$Desktop = [Environment]::GetFolderPath('Desktop')
$StartMenu = Join-Path $env:APPDATA 'Microsoft\\Windows\\Start Menu\\Programs'
foreach ($dir in @($Desktop, $StartMenu)) {{
  $lnk = $WshShell.CreateShortcut((Join-Path $dir 'Enterprise Cyber Range.lnk'))
  $lnk.TargetPath = '{str(target_exe)}'
  $lnk.WorkingDirectory = '{str(install_dir)}'
  $lnk.Description = 'Enterprise Cyber Range - SORINT.lab Simulation Platform'
  $lnk.Save()
}}
"""
    subprocess.run(["powershell", "-NoProfile", "-Command", ps_script], check=False)
    print(f"[OK] Installato in: {target_exe}")
    print("[OK] Collegamenti creati sul Desktop e nel Menu Start.")


def _wait_and_open_browser(url: str) -> None:
    health_url = f"{url}/api/health"
    for _ in range(60):
        try:
            with urllib.request.urlopen(health_url, timeout=1.0) as resp:
                if resp.status == 200:
                    webbrowser.open(url)
                    return
        except Exception:
            time.sleep(0.25)
    webbrowser.open(url)


def main() -> None:
    if "--install" in sys.argv:
        _install_on_windows()
        if "--no-launch" in sys.argv:
            return

    _setup_paths()

    import uvicorn
    from app.api.main import app, get_runtime

    port = int(os.getenv("CYBER_RANGE_PORT", str(_find_free_port(8000))))
    url = f"http://127.0.0.1:{port}"
    rt = get_runtime()

    print("=" * 64)
    print("  ENTERPRISE CYBER RANGE - SORINT.lab MSP Simulation Platform")
    print("=" * 64)
    print(f"  URL Piattaforma : {url}")
    print(f"  API Swagger     : {url}/docs")
    print(f"  Database Locale : {rt.repo.db_path}")
    print("  Premi Ctrl+C o chiudi questa finestra per arrestare il server.")
    print("=" * 64)

    if "--no-browser" not in sys.argv:
        threading.Thread(target=_wait_and_open_browser, args=(url,), daemon=True).start()

    uvicorn.run(app, host="127.0.0.1", port=port, log_level="warning", log_config=None)


if __name__ == "__main__":
    main()
