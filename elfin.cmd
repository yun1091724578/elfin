@echo off
setlocal DisableDelayedExpansion
if not defined CORIN_CACHE_BASE (
  if exist "E:\" (
    set "CORIN_CACHE_BASE=E:\corin-cache"
  ) else (
    set "CORIN_CACHE_BASE=%LOCALAPPDATA%\corin-cache"
  )
)
if not defined CARGO_TARGET_DIR set "CARGO_TARGET_DIR=%CORIN_CACHE_BASE%\elfin-target"

call "%~dp0cargo.cmd" build --quiet --release --locked --manifest-path "%~dp0Cargo.toml" -p elfin-cli -p elfin-tools --bins
if errorlevel 1 exit /b %errorlevel%
"%CARGO_TARGET_DIR%\release\elfin.exe" %*
exit /b %errorlevel%
