@echo off
rem Local convenience wrapper for Windows GNU + non-ASCII workspace paths.
setlocal
if not defined CORIN_CACHE_BASE (
  if exist "E:\" (
    set "CORIN_CACHE_BASE=E:\corin-cache"
  ) else (
    set "CORIN_CACHE_BASE=%LOCALAPPDATA%\corin-cache"
  )
)
if not defined CARGO_HOME set "CARGO_HOME=%CORIN_CACHE_BASE%\cargo-home"
if not exist "%CARGO_HOME%" mkdir "%CARGO_HOME%"
if not defined CARGO_TARGET_DIR set "CARGO_TARGET_DIR=%CORIN_CACHE_BASE%\elfin-target"
if not defined CORIN_TMP_DIR set "CORIN_TMP_DIR=%CORIN_CACHE_BASE%\tmp"
if not exist "%CORIN_TMP_DIR%" mkdir "%CORIN_TMP_DIR%"
set "TEMP=%CORIN_TMP_DIR%"
set "TMP=%CORIN_TMP_DIR%"
if not defined RUSTFLAGS set "RUSTFLAGS=-C prefer-dynamic=no -C link-self-contained=yes"
set "CORIN_TOOLCHAIN="
set "CORIN_ARG=%~1"
if "%CORIN_ARG:~0,1%"=="+" set "CORIN_TOOLCHAIN=%CORIN_ARG:~1%"
if not defined CORIN_TOOLCHAIN if not defined RUSTUP_TOOLCHAIN (
  set "CORIN_PINNED_CH="
  if exist "%~dp0rust-toolchain.toml" (
    for /f "usebackq tokens=2 delims==" %%a in (`findstr /r /c:"^[ 	]*channel[ 	]*=" "%~dp0rust-toolchain.toml"`) do set "CORIN_PINNED_CH=%%a"
  )
  if defined CORIN_PINNED_CH (
    setlocal enabledelayedexpansion
    set "CH=!CORIN_PINNED_CH:"=!"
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
if defined CORIN_TOOLCHAIN (
  for /f "usebackq delims=" %%i in (`rustup run %CORIN_TOOLCHAIN% rustc --print sysroot 2^>nul`) do set "CORIN_SYSROOT=%%i"
) else (
  for /f "usebackq delims=" %%i in (`rustc.exe --print sysroot 2^>nul`) do set "CORIN_SYSROOT=%%i"
)
set "CORIN_LLVM_BIN=%CORIN_SYSROOT%\lib\rustlib\x86_64-pc-windows-gnu\bin"
if exist "%CORIN_LLVM_BIN%\self-contained\dlltool.exe" (
  call :gnu_dlltool
  if errorlevel 1 exit /b 1
)
cargo.exe %*
set "CORIN_EXIT_CODE=%ERRORLEVEL%"
endlocal & exit /b %CORIN_EXIT_CODE%

:gnu_dlltool
rem Rust's GNU dlltool requires an external assembler. The Rust llvm-tools
rem component ships a multicall llvm-ar which also runs as dlltool.
if not exist "%CORIN_LLVM_BIN%\llvm-ar.exe" (
  where.exe as.exe >nul 2>&1
  if errorlevel 1 (
    echo Windows GNU needs Rust LLVM tools. Run rustup component add llvm-tools --toolchain 1.98.1-x86_64-pc-windows-gnu 1>&2
    exit /b 1
  )
  set "PATH=%CORIN_LLVM_BIN%\self-contained;%PATH%"
  exit /b 0
)
for %%T in ("%CORIN_SYSROOT%") do set "CORIN_DLLTOOL_DIR=%CORIN_CACHE_BASE%\llvm-tools\%%~nxT"
if not exist "%CORIN_DLLTOOL_DIR%" mkdir "%CORIN_DLLTOOL_DIR%"
if not exist "%CORIN_DLLTOOL_DIR%\dlltool.exe" (
  copy /b "%CORIN_LLVM_BIN%\llvm-ar.exe" "%CORIN_DLLTOOL_DIR%\dlltool.exe" >nul
  if errorlevel 1 exit /b 1
)
set "PATH=%CORIN_DLLTOOL_DIR%;%PATH%"
exit /b 0
