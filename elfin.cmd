@echo off
setlocal DisableDelayedExpansion
if not defined CORIN_CACHE_BASE (
  if exist "E:\" (
    set "CORIN_CACHE_BASE=E:\corin-cache"
  ) else (
    set "CORIN_CACHE_BASE=%LOCALAPPDATA%\corin-cache"
  )
)
if not defined CARGO_HOME set "CARGO_HOME=%CORIN_CACHE_BASE%\cargo-home"
if not defined CARGO_TARGET_DIR set "CARGO_TARGET_DIR=%CORIN_CACHE_BASE%\elfin-target"

set "ELFIN_PROFILE=fast"
if defined ELFIN_BUILD_PROFILE set "ELFIN_PROFILE=%ELFIN_BUILD_PROFILE%"

set "ELFIN_CARGO_PROFILE_ARGS="
set "ELFIN_BIN_DIR=debug"
if /i "%ELFIN_PROFILE%"=="release" (
  set "ELFIN_CARGO_PROFILE_ARGS=--release"
  set "ELFIN_BIN_DIR=release"
) else if /i not "%ELFIN_PROFILE%"=="dev" if /i not "%ELFIN_PROFILE%"=="debug" (
  set "ELFIN_CARGO_PROFILE_ARGS=--profile %ELFIN_PROFILE%"
  set "ELFIN_BIN_DIR=%ELFIN_PROFILE%"
)

set "ELFIN_BIN=%CARGO_TARGET_DIR%\%ELFIN_BIN_DIR%\elfin.exe"

set "ELFIN_NEED_WORKER=0"
if defined ELFIN_BUILD_WORKER set "ELFIN_NEED_WORKER=1"
call :detect_worker %*

set "ELFIN_SKIP_BUILD=0"
if "%ELFIN_NO_BUILD%"=="1" (
  if exist "%ELFIN_BIN%" set "ELFIN_SKIP_BUILD=1"
)

if "%ELFIN_SKIP_BUILD%"=="0" (
  set "ELFIN_OFFLINE_ARG="
  if not defined ELFIN_ONLINE if exist "%CARGO_HOME%\registry\cache" set "ELFIN_OFFLINE_ARG=--offline"

  if "%ELFIN_NEED_WORKER%"=="1" (
    call "%~dp0cargo.cmd" build %ELFIN_CARGO_PROFILE_ARGS% %ELFIN_OFFLINE_ARG% --locked --manifest-path "%~dp0Cargo.toml" -p elfin-cli --bin elfin -p elfin-tools --bin elfin-tools-worker
  ) else (
    call "%~dp0cargo.cmd" build %ELFIN_CARGO_PROFILE_ARGS% %ELFIN_OFFLINE_ARG% --locked --manifest-path "%~dp0Cargo.toml" -p elfin-cli --bin elfin
  )
  if errorlevel 1 exit /b %errorlevel%
)

"%ELFIN_BIN%" %*
exit /b %errorlevel%

:detect_worker
if "%~1"=="" (
  if [%1]==[] exit /b 0
  shift
  goto :detect_worker
)
if /i "%~1"=="--isolate-tools" set "ELFIN_NEED_WORKER=1"
if /i "%~1"=="--sandbox-root" set "ELFIN_NEED_WORKER=1"
shift
goto :detect_worker
