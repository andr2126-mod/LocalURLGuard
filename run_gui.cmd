@echo off
setlocal
set "ROOT=%~dp0"

if exist "%ROOT%portable-python\pythonw.exe" (
    "%ROOT%portable-python\pythonw.exe" "%ROOT%url_guard_gui.pyw" %*
    exit /b %errorlevel%
)

where pyw >nul 2>nul
if %errorlevel%==0 (
    pyw "%ROOT%url_guard_gui.pyw" %*
    exit /b %errorlevel%
)

where pythonw >nul 2>nul
if %errorlevel%==0 (
    pythonw "%ROOT%url_guard_gui.pyw" %*
    exit /b %errorlevel%
)

echo Python 3.10 or newer was not found.
echo Restore the portable-python folder or install requirements.txt.
pause
exit /b 1
