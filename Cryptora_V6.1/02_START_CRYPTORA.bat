@echo off
setlocal EnableExtensions
set "CRYPTORA_DIR=%~dp0"
call "%CRYPTORA_DIR%Start_Cryptora.bat" %*
set "START_RESULT=%errorlevel%"
exit /b %START_RESULT%
