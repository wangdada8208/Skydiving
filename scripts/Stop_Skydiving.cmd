@echo off
setlocal
set ROOT=%~dp0..
set PYTHONPATH=%ROOT%\src;%PYTHONPATH%
cd /d "%ROOT%"
python -m skydiving down --apply
echo Skydiving stopped and routes rolled back.
pause
