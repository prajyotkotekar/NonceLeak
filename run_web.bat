@echo off
REM NonceLeak - launch the web demo. Double-click this file.
cd /d "%~dp0"
where py >nul 2>nul && (py app.py & goto :eof)
python app.py
