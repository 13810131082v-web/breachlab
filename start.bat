@echo off
setlocal
cd /d "%~dp0"
where python >nul 2>nul
if errorlevel 1 goto no_python
python -m breachlab.server %*
if errorlevel 1 pause
exit /b 0
:no_python
echo Python 3.11 or newer was not found in PATH.
echo Install Python, then run start.bat again.
pause
exit /b 1
