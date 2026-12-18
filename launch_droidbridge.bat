@echo off
rem DroidBridge launcher - no console window. Use this if .vbs is blocked.
setlocal
set "PY="
if exist "%~dp0.venv\Scripts\pythonw.exe" set "PY=%~dp0.venv\Scripts\pythonw.exe"
if not defined PY if exist "%LOCALAPPDATA%\Programs\Python\Launcher\pyw.exe" set "PY=%LOCALAPPDATA%\Programs\Python\Launcher\pyw.exe"
for /d %%D in ("%LOCALAPPDATA%\Programs\Python\Python3*") do if not defined PY if exist "%%~D\pythonw.exe" set "PY=%%~D\pythonw.exe"
if not defined PY for /f "delims=" %%P in ('where pythonw.exe 2^>nul') do if not defined PY set "PY=%%P"
if not defined PY set "PY=pythonw.exe"
start "" "%PY%" "%~dp0droidbridge.py"
endlocal
