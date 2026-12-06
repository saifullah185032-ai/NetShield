@echo off
REM NetShield Agent: scan THIS computer. Double-click. It asks for Administrator rights, scans (read-only: nothing is changed),
REM writes result.json and report.html into the Results folder next to this file, and opens the report.
setlocal
cd /d "%~dp0"

net session >nul 2>&1
if %errorlevel%==0 goto :admin
echo  Asking Windows for Administrator rights (needed to read all settings)...
> "%TEMP%\netshield-elevate.vbs" echo Set sh = CreateObject("Shell.Application")
>> "%TEMP%\netshield-elevate.vbs" echo sh.ShellExecute "cmd.exe", "/c ""%~f0""", "", "runas", 1
cscript //nologo "%TEMP%\netshield-elevate.vbs"
del "%TEMP%\netshield-elevate.vbs" >nul 2>&1
exit /b

:admin
cd /d "%~dp0"
if not exist "Results" mkdir "Results"
cd Results
"%~dp0netshield-agent.exe" scan
set "CODE=%ERRORLEVEL%"
echo.
set "LAST="
for /f "delims=" %%D in ('dir /b /ad /o-d') do (
    set "LAST=%%D"
    goto :found
)
:found
if defined LAST (
    echo  Opening the report: Results\%LAST%\report.html
    start "" "%~dp0Results\%LAST%\report.html"
)
:end
echo.
pause
