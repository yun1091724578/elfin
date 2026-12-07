@echo off
setlocal EnableDelayedExpansion
if not defined CORDIS_CACHE_BASE (
  if exist "E:\" (
    set "CORDIS_CACHE_BASE=E:\cordis-cache"
  ) else (
    set "CORDIS_CACHE_BASE=%LOCALAPPDATA%\cordis-cache"
  )
)
if not defined CARGO_TARGET_DIR set "CARGO_TARGET_DIR=%CORDIS_CACHE_BASE%\elfin-target"

set "ELFIN_BIN=%CARGO_TARGET_DIR%\release\elfin.exe"
if not exist "%ELFIN_BIN%" (
  if exist "%CARGO_TARGET_DIR%\debug\elfin.exe" (
    set "ELFIN_BIN=%CARGO_TARGET_DIR%\debug\elfin.exe"
  ) else (
    call "%~dp0cargo.cmd" build --release --locked --offline -p elfin-cli --bin elfin
    if errorlevel 1 exit /b !errorlevel!
  )
)

"%ELFIN_BIN%" %*
exit /b %errorlevel%
