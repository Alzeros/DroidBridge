@echo off
setlocal
pushd "%~dp0"

set "PY="
if exist "%~dp0.venv\Scripts\python.exe" set "PY=%~dp0.venv\Scripts\python.exe"
if not defined PY if exist "%LOCALAPPDATA%\Programs\Python\Launcher\py.exe" set "PY=%LOCALAPPDATA%\Programs\Python\Launcher\py.exe"
for /d %%D in ("%LOCALAPPDATA%\Programs\Python\Python3*") do if not defined PY if exist "%%~D\python.exe" set "PY=%%~D\python.exe"
if not defined PY for /f "delims=" %%P in ('where python.exe 2^>nul') do if not defined PY set "PY=%%P"
if not defined PY set "PY=python.exe"

echo [1/3] Python syntax check
"%PY%" -m compileall -q droidbridge.py scrcpy_bridge.py conn_tracker.py win32_local.py
if errorlevel 1 goto :failed

echo [2/3] Python tests
"%PY%" -m unittest -v test_routing test_adb test_scrcpy test_connections test_local_security
if errorlevel 1 goto :failed

echo [3/3] Node.js UI tests
node --test "%~dp0test_ui.mjs"
if errorlevel 1 goto :failed

echo.
echo All DroidBridge tests passed.
pause
popd
exit /b 0

:failed
echo.
echo DroidBridge tests failed. Check the output above.
pause
popd
exit /b 1
