@echo off
setlocal
pushd "%~dp0"

if not exist ".venv\Scripts\python.exe" (
    echo Run install_windows.ps1 before starting AI-IPS.
    popd
    exit /b 1
)

if not defined LOCALAPPDATA (
    echo LOCALAPPDATA is not available for this user.
    popd
    exit /b 1
)

set "AI_IPS_DATA_DIR=%LOCALAPPDATA%\AI-IPS"
if not exist "%AI_IPS_DATA_DIR%" mkdir "%AI_IPS_DATA_DIR%"

".venv\Scripts\python.exe" -m backend.main --rules-only %*
set "EXIT_CODE=%ERRORLEVEL%"
popd
exit /b %EXIT_CODE%
