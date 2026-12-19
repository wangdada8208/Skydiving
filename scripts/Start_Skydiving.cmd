@echo off
setlocal
set ROOT=%~dp0..
set PYTHONPATH=%ROOT%\src;%PYTHONPATH%
cd /d "%ROOT%"
echo Starting Skydiving (press Ctrl+C or close window to auto-rollback hosts)...
python -m skydiving up --apply
pause
