"""Entry point of the PACKAGED engine (netshield-engine.exe, built by installer\\Build-Installer.bat with PyInstaller).

It runs the same FastAPI app as `uvicorn main:app`, bound to 127.0.0.1 only, so the installed product needs no Python on the customer's PC.
During development you do not use this file: run `uvicorn main:app --host 127.0.0.1 --port 8765` (or let the app start it).
"""
import uvicorn

from main import app

if __name__ == "__main__":
    # The app object is imported directly (not by "main:app" string) so PyInstaller can see and bundle it.
    uvicorn.run(app, host="127.0.0.1", port=8765, log_level="info")
