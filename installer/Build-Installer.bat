@echo off
REM ============================================================================
REM  NetShield: build the ONE-FILE installer  (installer\Output\NetShield-Setup-<version>.exe)
REM
REM    installer\Build-Installer.bat
REM
REM  Needs on THIS computer (only to build; customers need none of them):
REM    - .NET 10 SDK          https://dotnet.microsoft.com/download
REM    - Python 3.10+         https://www.python.org/downloads/   (used once to package the engine with PyInstaller)
REM    - Inno Setup 6         https://jrsoftware.org/isdl.php     (free; makes the setup .exe)
REM  Internet is needed for the first run (NuGet and pip packages).
REM  No PowerShell is used.
REM ============================================================================
setlocal EnableExtensions
cd /d "%~dp0.."
set "ROOT=%CD%"

echo.
echo  NetShield installer build
echo  -------------------------
set /p VERSION=<"%ROOT%\VERSION"
echo  Version: %VERSION%
echo.

REM ---- 0. tools present? -------------------------------------------------------
where dotnet >nul 2>nul || (echo  [X] .NET SDK not found. Install the .NET 10 SDK and run this again. & goto :fail)
where python >nul 2>nul || (echo  [X] Python not found on PATH. Install Python 3 ^(tick "Add python.exe to PATH"^) and run this again. & goto :fail)
set "ISCC="
for %%P in ("%ProgramFiles(x86)%\Inno Setup 6\ISCC.exe" "%ProgramFiles%\Inno Setup 6\ISCC.exe" "%LocalAppData%\Programs\Inno Setup 6\ISCC.exe") do if exist %%~P set "ISCC=%%~P"
if not defined ISCC (echo  [X] Inno Setup 6 not found. Install it from https://jrsoftware.org/isdl.php and run this again. & goto :fail)
echo  [OK] dotnet, python and Inno Setup found.

if exist "%ROOT%\publish" rmdir /s /q "%ROOT%\publish"
if exist "%ROOT%\installer\Output" rmdir /s /q "%ROOT%\installer\Output"

REM ---- 1. desktop app ----------------------------------------------------------
echo.
echo  [1/4] Publishing the desktop app...
dotnet publish "%ROOT%\src\NetShield.Desktop" -c Release -r win-x64 --self-contained true -o "%ROOT%\publish\desktop"
if errorlevel 1 goto :fail

REM ---- 2. agent ----------------------------------------------------------------
echo.
echo  [2/4] Building the standalone Agent (also written as installer\Output\NetShield-Agent-%VERSION%.zip)...
call "%ROOT%\installer\Build-Agent-Package.bat" nopause %~1
if errorlevel 1 goto :fail

REM ---- 3. engine ---------------------------------------------------------------
echo.
echo  [3/4] Packaging the scan engine (PyInstaller): no Python will be needed on the customer's PC...
set "VENV=%ROOT%\installer\.build-venv"
if not exist "%VENV%\Scripts\python.exe" python -m venv "%VENV%"
if errorlevel 1 goto :fail
"%VENV%\Scripts\python.exe" -m pip install --quiet --upgrade pip
"%VENV%\Scripts\python.exe" -m pip install --quiet -r "%ROOT%\python-engine\requirements.txt" pyinstaller
if errorlevel 1 goto :fail
pushd "%ROOT%\python-engine"
"%VENV%\Scripts\python.exe" -m PyInstaller --noconfirm --clean --onedir --name netshield-engine ^
    --collect-submodules uvicorn --collect-submodules app --hidden-import main ^
    --distpath "%ROOT%\publish\engine" --workpath "%ROOT%\installer\.build-engine" --specpath "%ROOT%\installer\.build-engine" ^
    engine_launcher.py
set "PYI=%ERRORLEVEL%"
popd
if not "%PYI%"=="0" goto :fail

REM ---- 4. the setup .exe -------------------------------------------------------
echo.
echo  [4/4] Building the setup program with Inno Setup...
"%ISCC%" "%ROOT%\installer\NetShield.iss"
if errorlevel 1 goto :fail

echo.
echo  ============================================================================
echo   DONE.  Two things to give to customers:
echo     The full product (one file):  %ROOT%\installer\Output\NetShield-Setup-%VERSION%.exe
echo     The portable Agent (one zip):  %ROOT%\installer\Output\NetShield-Agent-%VERSION%.zip
echo  ============================================================================
echo   Before you ship it: test it on a clean PC ^(no Python, no .NET^) and read installer\README.md.
goto :end

:fail
echo.
echo  *** The build stopped. Read the message above ^(the first [X] or error^). ***
:end
echo.
pause
