@echo off
setlocal
set ROOT=%~dp0..
set PYTHONPATH=%ROOT%\src;%PYTHONPATH%
cd /d "%ROOT%"
set PY_CMD=
where python >nul 2>nul && set PY_CMD=python
if not defined PY_CMD (
    where py >nul 2>nul && set PY_CMD=py
)
if not defined PY_CMD (
    echo ERROR: Python 3.11+ not found in PATH. Install Python 3.11+ and try again.
    pause
    exit /b 1
)
echo Opening Skydiving Control Panel (unprivileged; no admin prompt required until you enable routing)...
%PY_CMD% -m skydiving ui %*
if errorlevel 1 pause
