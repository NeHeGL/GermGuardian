@echo off
setlocal

echo ============================================================
echo  GermGuardian Tray - self-contained single-file release build
echo ============================================================
echo.

where dotnet >nul 2>nul
if errorlevel 1 (
    echo ERROR: .NET SDK not found on PATH.
    echo Install the .NET 8 SDK from https://dotnet.microsoft.com/download
    echo ^(the SDK, not just the runtime - you need it to build from source^)
    echo.
    pause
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
    pause
    exit /b 1
)

echo.
echo ============================================================
echo  Done. GermGuardianTray.exe is in the "publish" folder.
echo ============================================================
pause
