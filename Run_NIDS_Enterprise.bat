@echo off
color 0A
title NIDS Enterprise Standalone Launcher

:: Check for Administrator Rights
net session >nul 2>&1
if %errorLevel% equ 0 goto run_nids

echo =======================================================
echo   [!] Administrator Rights Required for Packet Sniffing
echo =======================================================
echo Please Right-Click this launcher file and select "Run as Administrator".
echo.
pause
exit /b 1

:run_nids
echo =======================================================
echo   Launching NIDS Enterprise System...
echo =======================================================
cd /d "%~dp0"
if exist "dist\NIDS_App\NIDS_Enterprise\NIDS_Enterprise.exe" (
    start "" "dist\NIDS_App\NIDS_Enterprise\NIDS_Enterprise.exe"
) else (
    start "" "dist\NIDS_Enterprise\NIDS_Enterprise.exe"
)
timeout /t 3 >nul
start http://localhost:5000/
exit
