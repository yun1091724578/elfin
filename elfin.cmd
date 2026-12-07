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

set "ELFIN_PROFILE=release"
set "ELFIN_BIN=%CARGO_TARGET_DIR%\release\elfin.exe"
if not exist "%ELFIN_BIN%" (
  if exist "%CARGO_TARGET_DIR%\debug\elfin.exe" (
    set "ELFIN_PROFILE=debug"
    set "ELFIN_BIN=%CARGO_TARGET_DIR%\debug\elfin.exe"
  ) else (
    call "%~dp0cargo.cmd" build --release --locked --offline -p elfin-cli --bin elfin
    if errorlevel 1 exit /b !errorlevel!
  )
)

set "NEED_WORKER=0"
for %%A in (%*) do (
  if /I "%%~A"=="--isolate-tools" set "NEED_WORKER=1"
)
if "!NEED_WORKER!"=="1" (
  set "WORKER_BIN=%CARGO_TARGET_DIR%\!ELFIN_PROFILE!\elfin-tools-worker.exe"
  if not exist "!WORKER_BIN!" (
    if /I "!ELFIN_PROFILE!"=="release" (
      call "%~dp0cargo.cmd" build --release --locked --offline -p elfin-tools --bin elfin-tools-worker
    ) else (
      call "%~dp0cargo.cmd" build --locked --offline -p elfin-tools --bin elfin-tools-worker
    )
    if errorlevel 1 exit /b !errorlevel!
  )
)

"%ELFIN_BIN%" %*
exit /b %errorlevel%
