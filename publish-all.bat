@echo off
setlocal enabledelayedexpansion
pushd "%~dp0"

set "PROJECT=SNIProxy2Socks.csproj"
set "APP_NAME=SNIProxy2Socks"
set "OUT_DIR=bin\Release\publish"

if not exist "%OUT_DIR%" (
    mkdir "%OUT_DIR%"
    if !errorlevel! neq 0 goto :fail
)

if "%~1"=="" (
    set "RIDS=linux-musl-x64 linux-musl-arm64 linux-x64 linux-arm64 osx-arm64 osx-x64 win-x64"
) else (
    set "RIDS=%*"
)

for %%R in (%RIDS%) do (
    call :publish_rid %%R
    if !errorlevel! neq 0 goto :fail
)

popd
endlocal
exit /b 0

:publish_rid
set "RID=%~1"
set "EXT="
if /i "!RID:~0,4!"=="win-" set "EXT=.exe"

echo Publishing %APP_NAME% for %RID%...
dotnet publish "%PROJECT%" -c Release -r %RID%
if !errorlevel! neq 0 (
    echo [ERR] dotnet publish failed for %RID% 1>&2
    exit /b 1
)

set "SRC=bin\Release\net10.0\%RID%\publish\%APP_NAME%%EXT%"
set "DST=%OUT_DIR%\%APP_NAME%-%RID%%EXT%"

if not exist "%SRC%" (
    echo [ERR] output not found: %SRC% 1>&2
    exit /b 1
)

copy /y "%SRC%" "%DST%" >nul
if !errorlevel! neq 0 (
    echo [ERR] copy failed: %DST% 1>&2
    exit /b 1
)

echo [OK] %DST%
exit /b 0

:fail
popd
endlocal
exit /b 1
