@echo off
setlocal
chcp 65001 >nul 2>&1

set "ROOT_DIR=%~dp0"
set "BIN_PATH=%ROOT_DIR%cli\bin\turtle-ant.exe"

if not exist "%BIN_PATH%" (
    set "GO_BIN=go"
    where go >nul 2>&1
    if errorlevel 1 (
        if exist "C:\Program Files\Go\bin\go.exe" (
            set "GO_BIN=C:\Program Files\Go\bin\go.exe"
        ) else (
            echo [Turtle Ant - Defender] Go compiler not found. Install Go 1.22+ and re-run.
            exit /b 1
        )
    )
    pushd "%ROOT_DIR%cli"
    "%GO_BIN%" build -o bin\turtle-ant.exe .\cmd\turtle-ant
    set "BUILD_ERR=%ERRORLEVEL%"
    popd
    if not "%BUILD_ERR%"=="0" exit /b %BUILD_ERR%
)

"%BIN_PATH%" %*
exit /b %ERRORLEVEL%
