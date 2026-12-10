@echo off
chcp 65001 >nul 2>&1
title HWID Spoofer Autostart Setup — cut by lil bro
color 0A

echo.
echo ============================================
echo   AUTOSTART KURULUMU
echo   cut by lil bro
echo ============================================
echo.

:: admin check
net session >nul 2>&1
if %errorlevel% neq 0 (
    echo   [X] ADMIN DEGIL — sag tikla "Yonetici olarak calistir"
    pause
    exit /b 1
)

:: get script directory
set "SPOOF_DIR=%~dp0"

:: create the boot script that runs mapper
echo @echo off > "%SPOOF_DIR%boot_spoof.bat"
echo cd /d "%SPOOF_DIR%" >> "%SPOOF_DIR%boot_spoof.bat"
echo if exist mapper.exe ( >> "%SPOOF_DIR%boot_spoof.bat"
echo     if exist hwidspoof.sys ( >> "%SPOOF_DIR%boot_spoof.bat"
echo         if exist RTCore64.sys ( >> "%SPOOF_DIR%boot_spoof.bat"
echo             mapper.exe hwidspoof.sys >> "%SPOOF_DIR%boot_spoof.bat"
echo         ) >> "%SPOOF_DIR%boot_spoof.bat"
echo     ) >> "%SPOOF_DIR%boot_spoof.bat"
echo ) >> "%SPOOF_DIR%boot_spoof.bat"

:: remove old task if exists
schtasks /delete /tn "HwidSpoofBoot" /f >nul 2>&1

:: create scheduled task — runs at startup, BEFORE user logon, as SYSTEM
:: delay 0 seconds, highest privileges, runs before Vanguard service starts
schtasks /create /tn "HwidSpoofBoot" /tr "\"%SPOOF_DIR%boot_spoof.bat\"" /sc onstart /ru SYSTEM /rl HIGHEST /delay 0000:00 /f

if %errorlevel% equ 0 (
    echo.
    echo   [+] Autostart gorevi olusturuldu: "HwidSpoofBoot"
    echo   [+] Her acilista SYSTEM olarak, Vanguard'dan ONCE calisacak
    echo   [+] Task Scheduler'da gorebilirsin
    echo.
) else (
    echo.
    echo   [!] Task olusturulamadi. Manuel ayarlamak icin:
    echo   [!] Task Scheduler ac ^> Create Task ^> Trigger: At Startup
    echo   [!] Action: "%SPOOF_DIR%boot_spoof.bat"
    echo   [!] "Run with highest privileges" tikla
    echo   [!] User: SYSTEM
    echo.
)

echo   Autostart'i kaldirmak icin:
echo     schtasks /delete /tn "HwidSpoofBoot" /f
echo.
pause
