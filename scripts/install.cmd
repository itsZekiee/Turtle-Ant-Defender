@echo off
setlocal EnableExtensions EnableDelayedExpansion
chcp 65001 >nul 2>&1

set "REPO=itsZekiee/Turtle-Ant-Defender"
set "INSTALL_DIR=%LOCALAPPDATA%\TurtleAnt\bin"
set "TARGET_EXE=%INSTALL_DIR%\turtle-ant.exe"

set "ARCH=amd64"
if /I "%PROCESSOR_ARCHITECTURE%"=="ARM64" set "ARCH=arm64"
if /I "%PROCESSOR_ARCHITEW6432%"=="ARM64" set "ARCH=arm64"

set "ASSET=turtle-ant-windows-%ARCH%.exe"
set "DOWNLOAD_URL=https://github.com/%REPO%/releases/latest/download/%ASSET%"
set "CHECKSUMS_URL=https://github.com/%REPO%/releases/latest/download/checksums.txt"

echo.
echo [Turtle Ant - Defender] Installing for Windows (%ARCH%)...
echo   Target: %TARGET_EXE%
echo.

if not exist "%INSTALL_DIR%" mkdir "%INSTALL_DIR%"

set "TMP_EXE=%TEMP%\turtle-ant-download-%RANDOM%.exe"
set "TMP_SUMS=%TEMP%\turtle-ant-checksums-%RANDOM%.txt"

echo [1/3] Downloading latest release binary from GitHub...
curl.exe -fsSL "%DOWNLOAD_URL%" -o "%TMP_EXE%" >nul 2>&1
if "%ERRORLEVEL%"=="0" (
    curl.exe -fsSL "%CHECKSUMS_URL%" -o "%TMP_SUMS%" >nul 2>&1
    if "!ERRORLEVEL!"=="0" (
        echo [2/3] Verifying SHA-256 checksum...
        powershell -NoProfile -ExecutionPolicy Bypass -Command "$expected = (Select-String -Path '%TMP_SUMS%' -Pattern '\s%ASSET%$' | ForEach-Object { ($_.Line -split '\s+')[0].ToLower() } | Select-Object -First 1); if (-not $expected) { exit 0 }; $actual = (Get-FileHash -Path '%TMP_EXE%' -Algorithm SHA256).Hash.ToLower(); if ($actual -ne $expected) { Write-Error ('SHA-256 mismatch: expected ' + $expected + ', got ' + $actual); exit 1 }"
        if not "!ERRORLEVEL!"=="0" (
            del /f /q "%TMP_EXE%" "%TMP_SUMS%" >nul 2>&1
            echo [ERROR] Checksum verification failed. Installation aborted.
            exit /b 1
        )
    ) else (
        echo [2/3] Checksum file not present; continuing...
    )
    move /y "%TMP_EXE%" "%TARGET_EXE%" >nul
    del /f /q "%TMP_SUMS%" >nul 2>&1
    goto :configure_path
)

del /f /q "%TMP_EXE%" "%TMP_SUMS%" >nul 2>&1
echo   No published Windows release binary found yet. Checking for Go toolchain fallback...

set "GO_BIN="
where go >nul 2>&1
if "%ERRORLEVEL%"=="0" set "GO_BIN=go"
if not defined GO_BIN if exist "C:\Program Files\Go\bin\go.exe" set "GO_BIN=C:\Program Files\Go\bin\go.exe"

if not defined GO_BIN (
    echo.
    echo [ERROR] Could not download a prebuilt release binary and Go is not installed.
    echo   1. Check https://github.com/%REPO%/releases for published binaries, OR
    echo   2. Install Go 1.22+ from https://go.dev/dl/ and re-run this installer.
    exit /b 1
)

echo [2/3] Building Turtle Ant - Defender from GitHub via Go...
set "GOBIN=%INSTALL_DIR%"
"%GO_BIN%" install "github.com/%REPO%/cli/cmd/turtle-ant@main"
if not "%ERRORLEVEL%"=="0" (
    echo [ERROR] Failed to build from source via Go.
    exit /b 1
)

:configure_path
echo [3/3] Adding %INSTALL_DIR% to your User PATH...
powershell -NoProfile -ExecutionPolicy Bypass -Command "$dir = '%INSTALL_DIR%'; $cur = [Environment]::GetEnvironmentVariable('Path', 'User'); if (-not $cur) { $cur = '' }; $parts = $cur -split ';' | Where-Object { $_.Trim() -ne '' }; if ($parts -notcontains $dir) { $next = ($parts + $dir) -join ';'; [Environment]::SetEnvironmentVariable('Path', $next, 'User'); Write-Output '  PATH updated.' } else { Write-Output '  PATH already configured.' }"

echo.
echo ============================================================================
echo  Turtle Ant - Defender installed successfully!
echo ============================================================================
echo.
echo  Open a NEW Command Prompt (cmd.exe) and run:
echo    turtle-ant
echo.
echo  Or test any Git repository directly by pasting its link:
echo    turtle-ant https://github.com/owner/repo
echo.
exit /b 0
