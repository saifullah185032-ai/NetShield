@echo off
REM NetShield (OWNER, once, optional but recommended): switch the database from the stop-gap SchemaUpgrader to real EF Core Migrations.
REM The app already switches automatically once a migration exists (DatabaseBootstrapper); an existing database is marked "baseline applied", nothing is recreated.
setlocal
cd /d "%~dp0.."
where dotnet >nul 2>nul || (echo .NET SDK not found. & goto :end)
echo Checking the EF tool...
dotnet ef --version >nul 2>nul
if errorlevel 1 (
    echo Installing the dotnet-ef tool ^(needs internet^)...
    dotnet tool install --global dotnet-ef
    if errorlevel 1 goto :failed
)
echo.
echo Creating the Baseline migration...
dotnet ef migrations add Baseline --project src\NetShield.Infrastructure --startup-project src\NetShield.Infrastructure --output-dir Persistence\Migrations
if errorlevel 1 goto :failed
echo.
echo  Done. New files are in src\NetShield.Infrastructure\Persistence\Migrations.
echo  Build, run the app once, and check Audit Logs/Findings still show your data. Then commit those files.
goto :end
:failed
echo.
echo  The migration was not created. Read the message above ^(common cause: the solution does not build yet^).
:end
echo.
pause
