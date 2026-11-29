@echo off
title Monitor Proses & Jaringan
net session >nul 2>&1
if %errorlevel% neq 0 (
  powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
  exit /b
)
rem Jendela PowerShell disembunyikan; hanya jendela aplikasi yang terlihat
start "" powershell.exe -NoProfile -WindowStyle Hidden -STA -ExecutionPolicy Bypass -File "%~dp0Monitor-Proses.ps1"
exit
