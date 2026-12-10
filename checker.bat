@echo off
chcp 65001 >nul 2>&1
title HWID Checker — cut by lil bro
color 0A

echo.
echo ================================================================
echo   FULL HARDWARE ID CHECKER
echo   cut by lil bro
echo ================================================================
echo.

powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0checker.ps1"

echo.
pause
