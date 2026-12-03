@echo off
setlocal EnableExtensions
chcp 65001 >nul
cd /d "%~dp0"
set "CRYPTORA_VERSION=6.1"
if exist "%~dp0VERSION" set /p CRYPTORA_VERSION=<"%~dp0VERSION"
title Cryptora %CRYPTORA_VERSION% - Setup

echo ==========================================================
echo                  CRYPTORA 6.1 SETUP
echo ==========================================================
echo.
echo Sprache waehlen / Select language:
echo   1  Deutsch        2  English       3  French
echo   4  Espanol        5  Italiano      6  Nederlands
echo   7  Portugues      8  Polski        9  Turkce
echo   A  Ukrayinska     B  Russkiy       C  Al-Arabiya
echo   D  Zhongwen       E  Nihongo       F  Hangugeo
echo   G  Hindi          H  Svenska       I  Romana
echo.
choice /c 123456789ABCDEFGHI /n /m "Select / Auswahl [1-9,A-I]: "
if errorlevel 18 goto lang_ro
if errorlevel 17 goto lang_sv
if errorlevel 16 goto lang_hi
if errorlevel 15 goto lang_ko
if errorlevel 14 goto lang_ja
if errorlevel 13 goto lang_zh
if errorlevel 12 goto lang_ar
if errorlevel 11 goto lang_ru
if errorlevel 10 goto lang_uk
if errorlevel 9 goto lang_tr
if errorlevel 8 goto lang_pl
if errorlevel 7 goto lang_pt
if errorlevel 6 goto lang_nl
if errorlevel 5 goto lang_it
if errorlevel 4 goto lang_es
if errorlevel 3 goto lang_fr
if errorlevel 2 goto lang_en
goto lang_de

:lang_de
set "CRYPTORA_LANG=de"
goto lang_saved
:lang_en
set "CRYPTORA_LANG=en"
goto lang_saved
:lang_fr
set "CRYPTORA_LANG=fr"
goto lang_saved
:lang_es
set "CRYPTORA_LANG=es"
goto lang_saved
:lang_it
set "CRYPTORA_LANG=it"
goto lang_saved
:lang_nl
set "CRYPTORA_LANG=nl"
goto lang_saved
:lang_pt
set "CRYPTORA_LANG=pt"
goto lang_saved
:lang_pl
set "CRYPTORA_LANG=pl"
goto lang_saved
:lang_tr
set "CRYPTORA_LANG=tr"
goto lang_saved
:lang_uk
set "CRYPTORA_LANG=uk"
goto lang_saved
:lang_ru
set "CRYPTORA_LANG=ru"
goto lang_saved
:lang_ar
set "CRYPTORA_LANG=ar"
goto lang_saved
:lang_zh
set "CRYPTORA_LANG=zh"
goto lang_saved
:lang_ja
set "CRYPTORA_LANG=ja"
goto lang_saved
:lang_ko
set "CRYPTORA_LANG=ko"
goto lang_saved
:lang_hi
set "CRYPTORA_LANG=hi"
goto lang_saved
:lang_sv
set "CRYPTORA_LANG=sv"
goto lang_saved
:lang_ro
set "CRYPTORA_LANG=ro"

:lang_saved
if not defined LOCALAPPDATA goto language_save_skipped
if exist "%LOCALAPPDATA%\Cryptora\V6.0" goto language_dir_ready
mkdir "%LOCALAPPDATA%\Cryptora\V6.0" >nul 2>nul
if errorlevel 1 goto language_save_failed

:language_dir_ready
>"%LOCALAPPDATA%\Cryptora\V6.0\ui_language.json" echo {"language":"%CRYPTORA_LANG%"}
if errorlevel 1 goto language_save_failed
goto language_saved

:language_save_skipped
echo Warning: LOCALAPPDATA is not defined. Cryptora will use its default language.
goto language_saved

:language_save_failed
echo Warning: The selected language could not be saved. Setup will continue.

:language_saved
echo.
echo Cryptora 6.1 keeps the existing V6.0 data profile for compatible updates.
echo No older files, passwords, recovery keys or settings are imported automatically.
echo On first start, choose either a clean new vault or an explicit migration from an older profile.
echo The old profile will remain untouched; migration copies it into V6.0 and keeps the source as fallback.
echo.
echo INSTALLATION NOTICE:
echo Installation can take several minutes. Please wait for "Setup abgeschlossen".
echo DO NOT close this terminal window while installation is running.
echo If the final success message does not appear, setup did not complete successfully.
echo.
echo A clean setup creates a new password and recovery key.
echo If you select migration later, the old vault credentials are required for the copied vault.
echo.
echo Searching for a supported Python installation ...
set "PYTHON_EXE="
for /f "delims=" %%P in ('python -c "import sys; print(sys.executable)" 2^>nul') do set "PYTHON_EXE=%%P"
if not defined PYTHON_EXE goto no_python
"%PYTHON_EXE%" -c "import sys; raise SystemExit(0 if (3,11) <= sys.version_info[:2] < (3,14) else 1)" >nul 2>nul
if errorlevel 1 goto unsupported_python
for /f "delims=" %%V in ('"%PYTHON_EXE%" --version 2^>^&1') do echo Found: %%V
echo Interpreter: "%PYTHON_EXE%"
echo.
goto check_venv

:no_python
echo ERROR: Python was not found through the command "python".
echo Install Python 3.11, 3.12 or 3.13, enable Add Python to PATH, then run setup again.
goto error

:unsupported_python
echo ERROR: The detected Python version is not supported. Required: 3.11 to 3.13.
echo Interpreter: "%PYTHON_EXE%"
goto error

:check_venv
if not exist ".venv\Scripts\python.exe" goto check_partial_venv
echo Checking the existing virtual environment ...
".venv\Scripts\python.exe" -c "import sys,pathlib; p=pathlib.Path(sys.executable).resolve(); v=pathlib.Path('.venv').resolve(); assert v in p.parents; assert (3,11) <= sys.version_info[:2] < (3,14)" >nul 2>nul
if errorlevel 1 goto backup_invalid_venv
goto venv_ready

:backup_invalid_venv
echo Existing .venv is invalid or belongs to another PC. Renaming it for safety ...
ren ".venv" ".venv.invalid_%RANDOM%"
if errorlevel 1 goto error
goto create_venv

:check_partial_venv
if not exist ".venv" goto create_venv
echo Incomplete .venv found. Renaming it for safety ...
ren ".venv" ".venv.invalid_%RANDOM%"
if errorlevel 1 goto error
goto create_venv

:create_venv
echo Creating a fresh virtual environment ...
"%PYTHON_EXE%" -m venv .venv
if errorlevel 1 goto error
if not exist ".venv\Scripts\python.exe" goto error

:venv_ready
".venv\Scripts\python.exe" -c "import sys; assert sys.executable.lower().find('\\.venv\\') >= 0" >nul 2>nul
if errorlevel 1 goto error

echo.
echo Installing pinned Cryptora runtime dependencies ...
".venv\Scripts\python.exe" -m pip install "pip==25.3"
if errorlevel 1 goto error
".venv\Scripts\python.exe" -m pip install -r requirements.lock
if errorlevel 1 goto error
".venv\Scripts\python.exe" -m pip check
if errorlevel 1 goto error

echo.
echo ==========================================================
echo BUILD PHASE - KEEP THIS WINDOW OPEN
echo ==========================================================
echo The Windows application is now being built. This can take several minutes.
echo Do not close this terminal. Wait for "Setup abgeschlossen" at the end.
echo.
echo Building Cryptora as a standalone Windows application ...
call "%~dp0Build_EXE.bat" --no-pause
if errorlevel 1 goto error

echo.
echo Creating desktop and Start Menu shortcuts ...
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0Create_Desktop_Shortcut.ps1"
if errorlevel 1 goto error

".venv\Scripts\python.exe" -c "import hashlib,json,pathlib; p=pathlib.Path('release_files.json'); d={'product':'Cryptora','token':'cryptora-install-v1-8f2d6c9e7a4b41b3','version':'%CRYPTORA_VERSION%','manifest_sha256':hashlib.sha256(p.read_bytes()).hexdigest()}; pathlib.Path('.cryptora_install.json').write_text(json.dumps(d),encoding='utf-8')"
if errorlevel 1 goto error

echo.
echo ==========================================================
echo Setup abgeschlossen.
echo ==========================================================
echo Existing V6.0 data profile (preserved by 6.1):
echo %%LOCALAPPDATA%%\Cryptora\V6.0\vault
echo First start asks whether to create a fresh vault, copy an older profile, or restore an encrypted backup.
echo.
pause
exit /b 0

:error
echo.
echo SETUP FAILED. Existing Cryptora vault data was not modified.
echo Check Python 3.11 to 3.13 and your internet connection, then run setup again.
echo This terminal will stay open so you can read the error above.
pause
exit /b 1
