@echo off
chcp 65001 >nul
setlocal
title Ubuntu Security Scanner
cd /d "%~dp0"

echo ========================================
echo    Ubuntu Security Scanner
echo ========================================
echo.

if not exist "main.py" (
    echo [ERROR] main.py not found.
    pause
    exit /b 1
)

echo [*] Starting application...

if exist ".venv\Scripts\python.exe" (
    ".venv\Scripts\python.exe" "main.py"
) else (
    python "main.py"
)

echo.
if exist "startup-error.log" (
    echo ===== Startup error log =====
    type "startup-error.log"
    echo.
)

pause
endlocal
@echo off
chcp 65001 >nul
setlocal
title Ubuntu Security Scanner
cd /d "%~dp0"

echo ========================================
echo    Ubuntu Security Scanner
echo ========================================
echo.

if not exist "main.py" (
    echo [ERROR] main.py not found.
    pause
    exit /b 1
)

echo [*] Starting application...

if exist ".venv\Scripts\python.exe" (
    ".venv\Scripts\python.exe" "main.py"
) else (
    python "main.py"
)

echo.
if exist "startup-error.log" (
    echo ===== Startup error log =====
    type "startup-error.log"
    echo.
)

pause
endlocal
