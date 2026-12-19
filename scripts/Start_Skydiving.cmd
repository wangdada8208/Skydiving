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
echo Starting Skydiving (press Ctrl+C or close window to auto-rollback hosts)...
%PY_CMD% -m skydiving up --apply
pause
