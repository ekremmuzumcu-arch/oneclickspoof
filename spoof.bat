@echo off
chcp 65001 >nul 2>&1
title HWID Spoofer - cut by lil bro
color 0C

echo.
echo ================================================================
echo   ONE-CLICK HWID SPOOFER
echo   cut by lil bro
echo ================================================================
echo.
echo   Bir kere calistir, restart et, bitti.
echo   Registry + boot sector + AMIDeWin = kalici spoof.
echo.

:: admin check
net session >nul 2>&1
if %errorlevel% neq 0 (
    echo   [X] ADMIN DEGIL - sag tikla "Yonetici olarak calistir"
    pause
    exit /b 1
)
echo   [*] Admin OK.
echo.

:: ============================================
:: STEP 1 - VANGUARD KILL
:: ============================================
echo ============================================
echo   ADIM 1: VANGUARD KALDIRILIYOR...
echo ============================================
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0kill_vanguard.ps1"
echo.

:: ============================================
:: STEP 2 - BACKUP
:: ============================================
echo ============================================
echo   ADIM 2: YEDEK ALINIYOR...
echo ============================================
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0backup.ps1"
echo.

:: ============================================
:: STEP 3 - FULL REGISTRY SPOOF
:: ============================================
echo ============================================
echo   ADIM 3: REGISTRY SPOOF (HERSEY)
echo ============================================
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0spoof_all.ps1"
echo.

:: ============================================
:: STEP 4 - AMIDEWIN (SMBIOS + TPM)
:: ============================================
echo ============================================
echo   ADIM 4: AMIDEWIN - SMBIOS + TPM
echo ============================================
if exist "%~dp0AMIDEWINx64.EXE" (
    echo   [*] AMIDeWin bulundu, SMBIOS spoof basliyor...
    call "%~dp0amidewin_spoof.bat"
) else (
    echo   [!] AMIDEWINx64.EXE bulunamadi.
    echo   [!] SMBIOS/TPM icin AMIDeWin'i bu klasore koyun.
)

:: ============================================
:: DONE
:: ============================================
echo.
echo ============================================
echo   TAMAMLANDI
echo ============================================
echo.
echo   Restart et, checker.bat ile kontrol et.
echo   Hash degismis olmali - yeni hesapla giris yap.
echo.

echo   Simdi restart etmek ister misiniz?
choice /c EH /n /m "   [E]vet / [H]ayir: "
if %errorlevel% equ 1 (
    shutdown /r /t 5 /f
    echo   [*] 5 saniye icinde restart...
)

pause
