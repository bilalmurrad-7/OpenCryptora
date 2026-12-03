@echo off
setlocal EnableExtensions
cd /d "%~dp0"
set "CRYPTORA_VERSION=6.1"
if exist "%~dp0VERSION" set /p CRYPTORA_VERSION=<"%~dp0VERSION"
title Cryptora %CRYPTORA_VERSION% - Start
if not exist "dist\Cryptora\Cryptora.exe" goto not_built
start "" "%~dp0dist\Cryptora\Cryptora.exe"
exit /b 0

:not_built
echo Cryptora has not been built yet.
echo Run 01_SETUP_CRYPTORA.bat first and wait for Setup abgeschlossen.
pause
exit /b 1
