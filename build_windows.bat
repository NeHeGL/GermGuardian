@echo off
setlocal
cd /d "%~dp0"

rem -- the .NET 10 SDK: if it is missing, offer to install it with winget --
dotnet --list-sdks 2>nul | findstr /b "10." >nul
if errorlevel 1 if not defined CI (
    echo The .NET 10 SDK was not found.
    choice /m "Install it now with winget"
    if not errorlevel 2 winget install -e --id Microsoft.DotNet.SDK.10 --accept-package-agreements --accept-source-agreements
    set "PATH=%ProgramFiles%\dotnet;%PATH%"
)


echo ============================================================
echo  GermGuardian Tray - self-contained single-file release build
echo ============================================================
echo.

where dotnet >nul 2>nul
if errorlevel 1 (
    echo ERROR: .NET SDK not found on PATH.
    echo Install the .NET 10 SDK from https://dotnet.microsoft.com/download
    echo ^(the SDK, not just the runtime - you need it to build from source^)
    echo.
    if not defined CI pause
    exit /b 1
)

echo Publishing a self-contained, single-file win-x64 build...
echo The result does NOT require .NET to be installed on the machine that runs it.
echo.

dotnet publish GermGuardianTray.csproj ^
    -c Release ^
    -r win-x64 ^
    --self-contained true ^
    -p:PublishSingleFile=true ^
    -p:IncludeNativeLibrariesForSelfExtract=true ^
    -p:IncludeAllContentForSelfExtract=true ^
    -p:DebugType=none ^
    -o publish

if errorlevel 1 (
    echo.
    echo Build failed - see errors above.
    if not defined CI pause
    exit /b 1
)

echo.
echo ============================================================
echo  Done. GermGuardianTray.exe is in the "publish" folder.
echo ============================================================
if not defined CI pause
