@echo off
rem Local convenience wrapper for Windows GNU + non-ASCII workspace paths.
setlocal
if not defined CORDIS_CACHE_BASE (
  if exist "E:\" (
    set "CORDIS_CACHE_BASE=E:\cordis-cache"
  ) else (
    set "CORDIS_CACHE_BASE=%LOCALAPPDATA%\cordis-cache"
  )
)
if not defined CARGO_HOME set "CARGO_HOME=%CORDIS_CACHE_BASE%\cargo-home"
if not exist "%CARGO_HOME%" mkdir "%CARGO_HOME%"
if not defined CARGO_TARGET_DIR set "CARGO_TARGET_DIR=%CORDIS_CACHE_BASE%\elfin-target"
if not defined CORDIS_TMP_DIR set "CORDIS_TMP_DIR=%CORDIS_CACHE_BASE%\tmp"
if not exist "%CORDIS_TMP_DIR%" mkdir "%CORDIS_TMP_DIR%"
set "TEMP=%CORDIS_TMP_DIR%"
set "TMP=%CORDIS_TMP_DIR%"
if not defined RUSTFLAGS set "RUSTFLAGS=-C prefer-dynamic=no"
set "CORDIS_TOOLCHAIN="
set "CORDIS_ARG=%~1"
if "%CORDIS_ARG:~0,1%"=="+" set "CORDIS_TOOLCHAIN=%CORDIS_ARG:~1%"
if not defined CORDIS_TOOLCHAIN if not defined RUSTUP_TOOLCHAIN (
  set "CORDIS_PINNED_CH="
  if exist "%~dp0rust-toolchain.toml" (
    for /f "usebackq tokens=2 delims==" %%a in (`findstr /r /c:"^[ 	]*channel[ 	]*=" "%~dp0rust-toolchain.toml"`) do set "CORDIS_PINNED_CH=%%a"
  )
  if defined CORDIS_PINNED_CH (
    setlocal enabledelayedexpansion
    set "CH=!CORDIS_PINNED_CH:"=!"
    set "CH=!CH: =!"
    set "RESOLVED_TC="
    set "RHOME=!RUSTUP_HOME!"
    if not defined RHOME set "RHOME=!USERPROFILE!\.rustup"
    if exist "!RHOME!\toolchains\!CH!-x86_64-pc-windows-gnu" (
      set "RESOLVED_TC=!CH!-x86_64-pc-windows-gnu"
    ) else if exist "!RHOME!\toolchains\stable-x86_64-pc-windows-gnu" (
      for /f "usebackq tokens=2" %%v in (`rustup run stable-x86_64-pc-windows-gnu rustc --version 2^>nul`) do (
        if "%%v"=="!CH!" set "RESOLVED_TC=stable-x86_64-pc-windows-gnu"
      )
    )
    if defined RESOLVED_TC (
      for /f "delims=" %%t in ("!RESOLVED_TC!") do (
        endlocal
        set "RUSTUP_TOOLCHAIN=%%t"
      )
    ) else (
      endlocal
    )
  )
)
if defined CORDIS_TOOLCHAIN (
  for /f "usebackq delims=" %%i in (`rustup run %CORDIS_TOOLCHAIN% rustc --print sysroot 2^>nul`) do set "CORDIS_SYSROOT=%%i"
) else (
  for /f "usebackq delims=" %%i in (`rustc.exe --print sysroot 2^>nul`) do set "CORDIS_SYSROOT=%%i"
)
if exist "%CORDIS_SYSROOT%\lib\rustlib\x86_64-pc-windows-gnu\bin\self-contained\dlltool.exe" set "PATH=%CORDIS_SYSROOT%\lib\rustlib\x86_64-pc-windows-gnu\bin\self-contained;%PATH%"
cargo.exe %*
set "CORDIS_EXIT_CODE=%ERRORLEVEL%"
endlocal & exit /b %CORDIS_EXIT_CODE%
