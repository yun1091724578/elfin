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
rem SHIFT leaves %* intact. Never CALL with user input (CALL expands it twice).
set "ELFIN_WORKER_BIN=%CARGO_TARGET_DIR%\%ELFIN_BIN_DIR%\elfin-tools-worker.exe"
set "ELFIN_GROUP="
set "ELFIN_FIRST=1"

:detect_worker
set "ELFIN_ARG="
set ELFIN_ARG=%1
if not defined ELFIN_ARG goto :build
rem Store the original quoting before expanding comparisons, with metacharacters inert.
setlocal EnableDelayedExpansion
set "ELFIN_ARG=!ELFIN_ARG:"=!"
if "!ELFIN_ARG!"=="--" goto :end_scan
if /i "!ELFIN_ARG!"=="--init-sandbox" goto :worker
if /i "!ELFIN_ARG!"=="--sandbox" goto :sandbox_option
if /i "!ELFIN_ARG!"=="--isolate-tools" goto :worker
if defined ELFIN_GROUP if /i "!ELFIN_ARG!"=="init" goto :worker
if defined ELFIN_FIRST if /i "!ELFIN_ARG!"=="sandbox" goto :group
for %%F in (-p --prompt -m --model -s --session --workspace --base-url --provider --api-key --api-key-env --api --settings --system --ca-cert --reasoning --reasoning-effort --sandbox-mode --sandbox-allow-domain --sandbox-allow-preset --sandbox-credential --sandbox-memory-mb --sandbox-max-procs --add-read-dir --add-write-dir --sandbox-write-dir --access --commit-base --ask-for-approval --approvals-reviewer --deny-approval --permission-mode --audit-log --session-dir --spill-dir --session-id --import-legacy-session --max-turns --max-tool-calls --max-wall-time-ms --max-cost-usd --trace-jsonl --mcp-repin) do if /i "!ELFIN_ARG!"=="%%F" goto :skip_value
endlocal
goto :next_arg

:sandbox_option
rem CMD splits unquoted --sandbox=dir at "=". Require a separate option token.
endlocal
set ELFIN_RAW=%*
setlocal EnableDelayedExpansion
set "ELFIN_RAW=!ELFIN_RAW:"=!"
if not "!ELFIN_RAW:--sandbox =!"=="!ELFIN_RAW!" goto :worker
if not "!ELFIN_RAW:--sandbox	=!"=="!ELFIN_RAW!" goto :worker
if /i "!ELFIN_RAW:~-9!"=="--sandbox" goto :worker
endlocal
goto :next_arg

:skip_value
endlocal
shift /1
:next_arg
set "ELFIN_GROUP="
goto :advance

:group
endlocal
set "ELFIN_GROUP=1"
:advance
set "ELFIN_FIRST="
shift /1
goto :detect_worker

:worker
endlocal
set "ELFIN_NEED_WORKER=1"
goto :build
:end_scan
endlocal

:build
set "ELFIN_RAW="
set "ELFIN_ARG="
rem ELFIN_NO_BUILD=1 reuses a complete set of artifacts, building any missing binaries.
if not "%ELFIN_NO_BUILD%"=="1" goto :compile
if not exist "%ELFIN_BIN%" goto :compile
if "%ELFIN_NEED_WORKER%"=="1" if not exist "%ELFIN_WORKER_BIN%" goto :compile
goto :run_elfin

:compile
set "ELFIN_OFFLINE_ARG="
if not defined ELFIN_ONLINE if exist "%CARGO_HOME%\registry\cache" set "ELFIN_OFFLINE_ARG=--offline"
if "%ELFIN_NEED_WORKER%"=="1" (
  call "%~dp0cargo.cmd" build %ELFIN_CARGO_PROFILE_ARGS% %ELFIN_OFFLINE_ARG% --locked --manifest-path "%~dp0Cargo.toml" -p elfin-cli --bin elfin -p elfin-tools --bin elfin-tools-worker
) else (
  call "%~dp0cargo.cmd" build %ELFIN_CARGO_PROFILE_ARGS% %ELFIN_OFFLINE_ARG% --locked --manifest-path "%~dp0Cargo.toml" -p elfin-cli --bin elfin
)
set "ELFIN_BUILD_RC=%errorlevel%"
if not "%ELFIN_BUILD_RC%"=="0" exit /b %ELFIN_BUILD_RC%

:run_elfin
"%ELFIN_BIN%" %*
exit /b %errorlevel%
