@echo off
setlocal EnableExtensions
cd /d "%~dp0"
set "CRYPTORA_VERSION=6.1"
if exist "%~dp0VERSION" set /p CRYPTORA_VERSION=<"%~dp0VERSION"
title Cryptora %CRYPTORA_VERSION% - Uninstall
if not exist "dist\Cryptora\Cryptora.exe" goto no_app
start "" "%~dp0dist\Cryptora\Cryptora.exe"
exit /b 0

:no_app
echo To uninstall, run Cryptora and choose Settings, Advanced, Full uninstall.
echo The app asks for your password and a final confirmation before deleting data.
pause
exit /b 1
