@echo off
setlocal
set "ROOT=%~dp0"

if exist "%ROOT%portable-python\python.exe" (
    "%ROOT%portable-python\python.exe" "%ROOT%url_guard.py" %*
    exit /b %errorlevel%
)

where py >nul 2>nul
if %errorlevel%==0 (
    py "%ROOT%url_guard.py" %*
    exit /b %errorlevel%
)

where python >nul 2>nul
if %errorlevel%==0 (
    python "%ROOT%url_guard.py" %*
    exit /b %errorlevel%
)

echo Python 3.10 or newer was not found.
exit /b 1
