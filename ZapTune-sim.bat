@echo off
setlocal
cd /d "%~dp0"
set "ZAPTUNE_DATA_DIR=%~dp0data_sim"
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
echo Starting ZapTune in simulation mode (no admin, no winws2 control)...
start "" "%PYW%" "server.py" --simulate --no-browser --port 8788
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0open_window.ps1" -Port 8788 -PortFile "%~dp0data_sim\port.txt"
if errorlevel 1 pause
endlocal
