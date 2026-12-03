@echo off
setlocal EnableExtensions
cd /d "%~dp0"
set "CRYPTORA_VERSION=6.1"
if exist "%~dp0VERSION" set /p CRYPTORA_VERSION=<"%~dp0VERSION"
title Cryptora %CRYPTORA_VERSION% - App Builder

if not exist ".venv\Scripts\python.exe" goto no_venv

echo Installing the pinned build toolchain ...
".venv\Scripts\python.exe" -m pip install -r build-requirements.lock
if errorlevel 1 goto error

if exist "build\Cryptora" rmdir /s /q "build\Cryptora"
if exist "build\CryptoraParser" rmdir /s /q "build\CryptoraParser"
if exist "dist\Cryptora" rmdir /s /q "dist\Cryptora"
if exist "Cryptora.spec" del /q "Cryptora.spec"

echo.
echo Building the standalone Cryptora Windows application ...
".venv\Scripts\python.exe" -m PyInstaller --noconfirm --clean --windowed --onedir --noupx ^
    --name Cryptora ^
    --icon "cryptora.ico" ^
    --add-data "cryptora.ico;." ^
    --add-data "VERSION;." ^
    --collect-all tkinterdnd2 ^
    --collect-all pygments ^
    --collect-all pypdfium2 ^
    --collect-all docx ^
    --collect-all openpyxl ^
    --collect-all pptx ^
    --collect-all argon2 ^
    --collect-all cryptography ^
    --hidden-import tkinterdnd2.TkinterDnD ^
    --hidden-import profile_migration ^
    --hidden-import backup_crypto ^
    --hidden-import windows_job ^
    cryptora.py
if errorlevel 1 goto error

if not exist "dist\Cryptora\Cryptora.exe" goto error
if not exist "dist\Cryptora\cryptora.ico" copy /y "cryptora.ico" "dist\Cryptora\cryptora.ico" >nul

echo.
echo Building the isolated console parser helper ...
".venv\Scripts\python.exe" -m PyInstaller --noconfirm --clean --console --onedir --noupx ^
    --name CryptoraParser ^
    --distpath "dist\Cryptora" ^
    --workpath "build\CryptoraParser" ^
    --specpath "build\CryptoraParser" ^
    --collect-all PIL ^
    --collect-all pypdfium2 ^
    --collect-all docx ^
    --collect-all openpyxl ^
    --collect-all pptx ^
    cryptora_parser_worker.py
if errorlevel 1 goto error
if not exist "dist\Cryptora\CryptoraParser\CryptoraParser.exe" goto error

echo.
echo Build successful: dist\Cryptora\Cryptora.exe + CryptoraParser\CryptoraParser.exe
if /i not "%~1"=="--no-pause" pause
exit /b 0

:no_venv
echo ERROR: Virtual environment not found. Run 01_SETUP_CRYPTORA.bat first.
goto error

:error
echo.
echo Build failed. Existing Cryptora vault data was not modified.
if /i not "%~1"=="--no-pause" pause
exit /b 1
