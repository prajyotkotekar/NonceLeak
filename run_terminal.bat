@echo off
REM NonceLeak - run the terminal demo (fallback for the viva).
cd /d "%~dp0"
where py >nul 2>nul && (py demo_terminal.py & pause & goto :eof)
python demo_terminal.py
pause
