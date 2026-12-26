@echo off
setlocal
cd /d "%~dp0"
set "APP_DIR=%~dp0"
set "PYW=%LOCALAPPDATA%\Programs\Python\Python311\pythonw.exe"
if exist "%PYW%" goto run
for /f "delims=" %%i in ('where pythonw.exe 2^>nul') do (
    set "PYW=%%i"
    goto run
)
echo pythonw.exe not found. Install Python 3.11+ or edit PYW in this file.
pause
exit /b 1

:run
echo Requesting administrator rights to control winws2...
powershell -NoProfile -ExecutionPolicy Bypass -Command "try { Start-Process -FilePath $env:PYW -ArgumentList 'server.py','--no-browser' -WorkingDirectory $env:APP_DIR -Verb RunAs -ErrorAction Stop } catch { Write-Host ('Launch failed: ' + $_.Exception.Message); exit 1 }"
if errorlevel 1 (
    pause
    exit /b 1
)
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0open_window.ps1" -Port 8787 -PortFile "%~dp0data\port.txt"
if errorlevel 1 pause
endlocal
