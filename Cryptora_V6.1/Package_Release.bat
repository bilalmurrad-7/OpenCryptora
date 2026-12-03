@echo off
setlocal EnableExtensions
cd /d "%~dp0"
set "CRYPTORA_VERSION=6.1"
if exist "%~dp0VERSION" set /p CRYPTORA_VERSION=<"%~dp0VERSION"
title Cryptora %CRYPTORA_VERSION% - Clean Release Package
if not exist ".venv\Scripts\python.exe" goto use_system_python
".venv\Scripts\python.exe" package_release.py
goto package_result

:use_system_python
python package_release.py

:package_result
if errorlevel 1 goto package_failed
echo Release ZIP and SHA-256 file were created in the release folder.
pause
exit /b 0

:package_failed
echo Release package could not be created.
pause
exit /b 1
