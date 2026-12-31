@echo off
rem GermGuardian Tray: setup for Windows. Double-click for the menu, or name what you want: setup.bat app | build | shortcuts
rem It prepares what is needed the first time. The GitHub release is built with: setup.bat build
setlocal
cd /d "%~dp0"
set "DO=%~1"
if defined DO goto :go
echo.
echo   GermGuardian Tray
echo.
echo     1. Start app
echo     2. Build .exe
echo     3. Add to Start menu and desktop
echo.
choice /c 123Q /n /m "  Pick a number, or Q to quit: "
if errorlevel 4 exit /b 0
if errorlevel 3 set "DO=shortcuts" & goto :go
if errorlevel 2 set "DO=build" & goto :go
if errorlevel 1 set "DO=app" & goto :go
:go
call :dispatch %2
set RC=%errorlevel%
rem a double-clicked window must not vanish before the problem can be read
if not "%RC%"=="0" if "%~1"=="" if not defined CI (
    echo.
    echo Something did not work. The messages above say why.
    pause
)
exit /b %RC%

:dispatch
set "DO=%DO:-=_%"
if /i "%DO%"=="app" goto :do_app
if /i "%DO%"=="build" goto :do_build
if /i "%DO%"=="shortcuts" goto :do_shortcuts
echo Use: setup.bat app | build | shortcuts
exit /b 2

:do_app
if not exist "publish\GermGuardianTray.exe" call :build
if not exist "publish\GermGuardianTray.exe" exit /b 1
start "" "publish\GermGuardianTray.exe"
exit /b 0

:do_build
call :build %1
set RC=%errorlevel%
exit /b %RC%

:do_shortcuts
goto :shortcuts

:shortcuts
if not exist "publish\GermGuardianTray.exe" call :build
if not exist "publish\GermGuardianTray.exe" exit /b 1
set "TARGET=%~dp0publish\GermGuardianTray.exe"
set "ARGS="
powershell -NoProfile -Command "$w = New-Object -ComObject WScript.Shell; $to = if ($env:SETUP_SHORTCUT_DIR) { $env:SETUP_SHORTCUT_DIR } else { $null }; foreach ($p in 'Programs','Desktop') { $f = if ($to) { $to } else { [Environment]::GetFolderPath($p) }; $l = $w.CreateShortcut((Join-Path $f 'GermGuardian Tray.lnk')); $l.TargetPath = $env:TARGET; $l.Arguments = $env:ARGS; $l.WorkingDirectory = (Get-Location).Path; $l.Save() }; 'Shortcuts added: Start menu and desktop'"
if not defined CI pause
exit /b 0

rem ---- build the program ----
:build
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
exit /b %errorlevel%
