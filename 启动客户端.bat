@echo off
chcp 65001 >nul
setlocal
cd /d "%~dp0"
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0tools\rlinker.ps1" start -NoSignal
set "RC=%ERRORLEVEL%"
if "%~1"=="-q" goto :done
echo.
pause
:done
exit /b %RC%
