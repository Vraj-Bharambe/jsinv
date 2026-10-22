@echo off
REM ===================================================================
REM  Builds jsinv.exe - standalone Windows binary, no Python needed on
REM  the machine that runs it.
REM
REM  Put this beside jsinv.py AND jsinv_core.py, then double-click.
REM  (jsinv_core.py is required - it holds all detection logic.)
REM ===================================================================
setlocal
cd /d "%~dp0"

echo.
echo === [1/5] Checking files ===
if not exist "jsinv.py"      ( echo ERROR: jsinv.py not found in %cd% & pause & exit /b 1 )
if not exist "jsinv_core.py" ( echo ERROR: jsinv_core.py not found - it is required & pause & exit /b 1 )
echo OK

echo.
echo === [2/5] Checking Python ===
python --version >nul 2>&1
if errorlevel 1 (
    echo ERROR: Python not on PATH. Install Python 3 from python.org
    echo and tick "Add python.exe to PATH".
    pause
    exit /b 1
)
python --version

echo.
echo === [3/5] Verifying detection engine before building ===
python jsinv.py --selftest
if errorlevel 1 (
    echo.
    echo ERROR: the detection self-test FAILED. Building now would ship a
    echo binary that under-reports. Fix the regression first.
    pause
    exit /b 1
)

echo.
echo === [4/5] Installing build dependencies and signature DB ===
python -m pip install --upgrade pip --quiet
python -m pip install --upgrade pyinstaller requests --quiet
if errorlevel 1 (
    echo ERROR: pip install failed. Behind a proxy? Try:
    echo    python -m pip install --proxy http://user:pass@proxy:port pyinstaller requests
    pause
    exit /b 1
)
if exist "jsrepository-v2.json" (
    echo retire.js DB already present.
) else (
    powershell -NoProfile -Command ^
      "try { Invoke-WebRequest -UseBasicParsing -Uri 'https://raw.githubusercontent.com/RetireJS/retire.js/master/repository/jsrepository-v2.json' -OutFile 'jsrepository-v2.json'; Write-Host 'Downloaded retire.js DB.' } catch { Write-Host 'Download failed - the exe still works, without CVE mapping.' }"
)

echo.
echo === [5/5] Building jsinv.exe ===
python -m PyInstaller --onefile --console --clean ^
    --name jsinv ^
    --hidden-import requests ^
    --hidden-import urllib3 ^
    --hidden-import jsinv_core ^
    jsinv.py
if errorlevel 1 ( echo ERROR: PyInstaller build failed. & pause & exit /b 1 )

if exist "jsrepository-v2.json" copy /y "jsrepository-v2.json" "dist\jsrepository-v2.json" >nul

echo.
echo ===================================================================
echo  BUILD COMPLETE
echo.
echo  Binary: %cd%\dist\jsinv.exe
echo  The retire.js DB was copied next to it and loads automatically.
echo.
echo  Double-click for interactive mode, or:
echo     jsinv.exe -u https://target.tld/ --proxy http://127.0.0.1:8080 --md inv.md
echo     jsinv.exe --selftest
echo.
echo  NOTE: PyInstaller one-file binaries unpack to %%TEMP%% at runtime, which
echo  commonly trips Defender/EDR. On a client machine, running
echo  "python jsinv.py" directly avoids that entirely.
echo ===================================================================
echo.
pause
