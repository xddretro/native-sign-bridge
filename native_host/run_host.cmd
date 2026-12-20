@echo off
if exist "%~dp0..\.venv\Scripts\python.exe" (
    "%~dp0..\.venv\Scripts\python.exe" -u "%~dp0host_main.py" %*
) else (
    python -u "%~dp0host_main.py" %*
)