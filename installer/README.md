# Building the installer

Result: `installer\Output\NetShield-Setup-<version>.exe`, one file that installs the desktop app (self-contained .NET), the scan engine (packaged with PyInstaller, so no Python is needed), the standalone Agent and the guides.

## Build it
1. Install once on the build PC: **.NET 10 SDK**, **Python 3.10+** (on PATH) and **Inno Setup 6**.
2. Double-click **`installer\Build-Installer.bat`** (no PowerShell needed).
3. Take `installer\Output\NetShield-Setup-<version>.exe`. The first build downloads packages.

For the portable Agent only, run `installer\Build-Agent-Package.bat`; it needs just the .NET SDK and produces `NetShield-Agent-<version>.zip`.

## What the installer does
- Installs to `Program Files\NetShield` (`app`, `engine`, `agent`, `docs`) with Start-menu entries and an optional desktop shortcut.
- Marks NetShield and the Agent "run as administrator" (they read Windows settings and capture traffic).
- Checks for Nmap, TShark and Npcap and says where to get anything missing. The app's **System Check** screen repeats this later.
- Shows an authorised-use notice before installing.
- Uninstall stops the background engine and removes what it installed; your scan data is left alone.

## Not bundled, on purpose
Nmap, Npcap and Wireshark have licences that restrict redistribution, so users install them from the official sites.

## Before publishing a release
- Sign the executables and the installer (without a certificate Windows SmartScreen warns).
- Test on a clean PC with no Python or .NET: install, run System Check, run a discovery scan, uninstall.
- An antivirus may flag `netshield-engine.exe`; this is a known PyInstaller false positive, solved by signing or submitting it to the vendor.
