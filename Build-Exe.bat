@echo off
title Build MonitorProses.exe
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0Build-Exe.ps1"
echo.
pause
