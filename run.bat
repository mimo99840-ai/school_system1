@echo off
chcp 65001 >nul
title School System
cd /d "%~dp0"
where python >nul 2>nul
if errorlevel 1 goto nopython
echo.
echo Installing requirements...
python -m pip install --quiet --disable-pip-version-check -r requirements.txt
if errorlevel 1 goto piperror
echo.
echo Starting the server...
start "School System Server" cmd /k "python app.py"
timeout /t 5 >nul
start "" http://127.0.0.1:5000
exit /b

:nopython
echo.
echo Python is not installed on this PC.
echo Install it from https://www.python.org/downloads/
echo During setup, tick: Add python.exe to PATH
echo.
start "" https://www.python.org/downloads/
pause
exit /b

:piperror
echo.
echo Could not install Flask. Check your internet connection and try again.
pause
exit /b
