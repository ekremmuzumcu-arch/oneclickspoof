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
echo   Driver yok, mapper yok, imza yok.
echo   Registry + AMIDeWin + boot sector = tum HWID degisir.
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
:: STEP 0 - VANGUARD KILL
:: ============================================
echo ============================================
echo   ADIM 0: VANGUARD KALDIRILIYOR...
echo ============================================
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0kill_vanguard.ps1"
echo.

:: ============================================
:: STEP 1 - BACKUP
:: ============================================
echo ============================================
echo   ADIM 1: YEDEK ALINIYOR...
echo ============================================
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0backup.ps1"
echo.

:: ============================================
:: STEP 2 - FULL REGISTRY SPOOF
:: ============================================
echo ============================================
echo   ADIM 2: REGISTRY SPOOF (HERSEY)
echo ============================================
echo   SSD serial, MAC, volume serial, EDID,
echo   MachineGuid, ComputerName, ProductId, GPU...
echo.
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0spoof_all.ps1"
echo.

:: ============================================
:: STEP 3 - AMIDEWIN (SMBIOS + TPM)
:: ============================================
echo ============================================
echo   ADIM 3: AMIDEWIN - SMBIOS + TPM
echo ============================================
if exist "%~dp0AMIDEWINx64.EXE" (
    echo   [*] AMIDeWin bulundu, SMBIOS spoof basliyor...
    call "%~dp0amidewin_spoof.bat"
) else (
    echo   [!] AMIDEWINx64.EXE bulunamadi.
    echo   [!] SMBIOS/TPM icin AMIDeWin'i bu klasore koyun.
)

:: ============================================
:: STEP 4 - VERIFY
:: ============================================
echo.
echo ============================================
echo   ADIM 4: DOGRULAMA
echo ============================================

sc query vgc >nul 2>&1
if %errorlevel% neq 0 (
    echo   [+] Vanguard: KALDIRILDI
) else (
    echo   [!] Vanguard: hala var - restart sonrasi temizlenecek
)

echo   [+] Registry: SSD + MAC + Volume + EDID + WinID + GPU
if exist "%~dp0AMIDEWINx64.EXE" (
    echo   [+] AMIDeWin: SMBIOS serial + UUID + Board + Chassis
) else (
    echo   [-] AMIDeWin: yok (SMBIOS spoof yapilmadi)
)

echo.
echo ============================================
echo   TAMAMLANDI
echo ============================================
echo.
echo   SIRA:
echo   1. Restart et
echo   2. checker.bat ile kontrol et - hash degismis olmali
echo   3. Valorant'i kur (Vanguard yeniden yuklenecek)
echo   4. Yeni hesapla giris yap
echo.

echo   Simdi restart etmek ister misiniz?
choice /c EH /n /m "   [E]vet / [H]ayir: "
if %errorlevel% equ 1 (
    shutdown /r /t 5 /f
    echo   [*] 5 saniye icinde restart...
)

pause
