@echo off
REM ============================================================================
REM  NetShield Agent: build the portable Agent package  (installer\Output\NetShield-Agent-<version>.zip)
REM
REM    installer\Build-Agent-Package.bat
REM
REM  Needs only the .NET 10 SDK (and internet the first time). Customers need nothing installed. No PowerShell.
REM  The zip holds netshield-agent.exe (ONE self-contained file), Scan-This-PC.bat and README.txt.
REM ============================================================================
setlocal EnableExtensions
cd /d "%~dp0.."
set "ROOT=%CD%"
set "NOPAUSE="
for %%A in (%*) do (
    if /i "%%A"=="nopause" set "NOPAUSE=1"
)
set /p VERSION=<"%ROOT%\VERSION"

echo.
echo  NetShield Agent package %VERSION%
where dotnet >nul 2>nul || (echo  [X] .NET SDK not found. Install the .NET 10 SDK and run this again. & goto :fail)

if exist "%ROOT%\publish\agent" rmdir /s /q "%ROOT%\publish\agent"
echo  Publishing the Agent (one self-contained file)...
dotnet publish "%ROOT%\src\NetShield.Agent" -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true -p:EnableCompressionInSingleFile=true -p:DebugType=None -o "%ROOT%\publish\agent"
if errorlevel 1 goto :fail
copy /y "%ROOT%\installer\agent-package\*" "%ROOT%\publish\agent\" >nul

if not exist "%ROOT%\installer\Output" mkdir "%ROOT%\installer\Output"
set "ZIP=%ROOT%\installer\Output\NetShield-Agent-%VERSION%.zip"
if exist "%ZIP%" del "%ZIP%"
echo  Making the zip...
tar -a -c -f "%ZIP%" -C "%ROOT%\publish\agent" netshield-agent.exe Scan-This-PC.bat README.txt
if errorlevel 1 goto :fail

echo.
echo  DONE: %ZIP%
goto :end
:fail
echo.
echo  *** The Agent package build stopped. Read the message above. ***
if defined NOPAUSE exit /b 1
:end
if not defined NOPAUSE (echo. & pause)
