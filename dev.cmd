@echo off
setlocal
call "%~dp0cargo.cmd" run --locked --offline -p elfin-cli --bin elfin -- %*
exit /b %errorlevel%
