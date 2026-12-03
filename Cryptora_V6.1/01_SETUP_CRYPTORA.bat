@echo off
setlocal EnableExtensions
set "CRYPTORA_DIR=%~dp0"
call "%CRYPTORA_DIR%Setup_Cryptora.bat" %*
set "SETUP_RESULT=%errorlevel%"
exit /b %SETUP_RESULT%
