@echo off
chcp 65001 >nul 2>&1
title HWID Restore — cut by lil bro
color 0E

echo.
echo ================================================================
echo   HWID RESTORE — YEDEKTEN GERI YUKLE
echo   cut by lil bro
echo ================================================================
echo.

:: find latest backup folder
set "LATEST="
for /d %%D in ("%~dp0backup_*") do set "LATEST=%%D"

if "%LATEST%"=="" (
    echo [!] Yedek klasoru bulunamadi!
    echo [!] Once spoof.bat calistirin — otomatik yedek alir.
    pause
    exit /b 1
)

echo [*] Yedek klasoru: %LATEST%
echo.

:: admin check
net session >nul 2>&1
if %errorlevel% neq 0 (
    echo [X] ADMIN DEGIL — sag tikla "Yonetici olarak calistir"
    pause
    exit /b 1
)

echo Geri yuklemek istediginize emin misiniz?
choice /c EH /n /m "[E]vet / [H]ayir: "
if %errorlevel% neq 1 exit /b 0

for %%F in ("%LATEST%\backup_*.reg") do (
    echo [*] Yukleniyor: %%~nxF
    reg import "%%F" >nul 2>&1
)

echo.
echo [+] Registry geri yuklendi.
echo [+] Restart gerekli.
echo.
pause
