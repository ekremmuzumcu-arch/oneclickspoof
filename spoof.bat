@echo off
chcp 65001 >nul 2>&1
title HWID Spoofer — cut by lil bro
color 0C

echo.
echo ================================================================
echo   ONE-CLICK HWID SPOOFER
echo   cut by lil bro
echo ================================================================
echo.
echo   [!] ADMIN OLARAK CALISTIRIN
echo   [!] TPM icin AMIDeWin bu klasorde olmali
echo.

:: admin check
net session >nul 2>&1
if %errorlevel% neq 0 (
    echo   [X] ADMIN DEGIL — sag tikla "Yonetici olarak calistir"
    pause
    exit /b 1
)

echo   [*] Admin OK.
echo.

:: ============================================
:: STEP 0 — VANGUARD KILL
:: ============================================
echo ============================================
echo   ADIM 0: VANGUARD KALDIRILIYOR...
echo ============================================
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0kill_vanguard.ps1"
echo.

:: ============================================
:: STEP 1 — BACKUP
:: ============================================
echo ============================================
echo   ADIM 1: YEDEK ALINIYOR...
echo ============================================
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0backup.ps1"
echo.

:: ============================================
:: STEP 2 — KERNEL DRIVER (MANUAL MAP)
:: ============================================
echo ============================================
echo   ADIM 2: KERNEL DRIVER (MANUAL MAP)...
echo ============================================
if exist "%~dp0mapper.exe" (
    if exist "%~dp0hwidspoof.sys" (
        if exist "%~dp0RTCore64.sys" (
            echo   [*] mapper.exe + hwidspoof.sys + RTCore64.sys bulundu
            echo   [*] Kernel'a mapleniyor (imzasiz, iz birakmaz^)...
            "%~dp0mapper.exe" "%~dp0hwidspoof.sys"
            if %errorlevel% equ 0 (
                echo   [+] KERNEL DRIVER AKTIF — servis kaydi yok, disk izi yok
            ) else (
                echo   [!] Mapping basarisiz — registry spoof ile devam ediliyor
            )
        ) else (
            echo   [!] RTCore64.sys bulunamadi — mapper calisamaz
            echo   [!] RTCore64.sys dosyasini bu klasore koyun (MSI Afterburner'dan)
        )
    ) else (
        echo   [!] hwidspoof.sys bulunamadi — once driver.c'yi derleyin
    )
) else (
    echo   [!] mapper.exe bulunamadi — once mapper.c'yi derleyin
    echo   [!] Kernel spoof atlanacak, registry spoof ile devam
)
echo.

:: ============================================
:: STEP 3 — REGISTRY-LEVEL SPOOF (backup layer)
:: ============================================
echo ============================================
echo   ADIM 3: REGISTRY SPOOF (yedek katman)...
echo ============================================
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0spoof_all.ps1"
echo.

:: ============================================
:: STEP 4 — AMIDEWIN (SMBIOS + TPM)
:: ============================================
echo ============================================
echo   ADIM 4: AMIDEWIN — SMBIOS
echo ============================================
if exist "%~dp0AMIDEWINx64.EXE" (
    echo   [*] AMIDeWin bulundu, SMBIOS spoof basliyor...
    call "%~dp0amidewin_spoof.bat"
) else (
    echo   [!] AMIDEWINx64.EXE bulunamadi.
    echo   [!] SMBIOS icin AMIDeWin'i bu klasore koyun.
)

:: ============================================
:: STEP 5 — VERIFY
:: ============================================
echo.
echo ============================================
echo   ADIM 5: DOGRULAMA
echo ============================================

:: verify vanguard gone
sc query vgc >nul 2>&1
if %errorlevel% neq 0 (
    echo   [+] Vanguard: KALDIRILDI
) else (
    echo   [!] Vanguard: hala var — restart sonrasi temizlenecek
)

:: verify driver
sc query HwidSpoof >nul 2>&1
if %errorlevel% equ 0 (
    echo   [+] Kernel Driver: KURULU
) else (
    echo   [-] Kernel Driver: kurulu degil
)

echo.
echo ============================================
echo   TAMAMLANDI
echo ============================================
echo.
echo   SIRA:
echo   1. Restart et
echo   2. checker.bat ile kontrol et — hash degismis olmali
echo   3. Valorant'i kur (Vanguard yeniden yuklenecek)
echo   4. Yeni hesapla giris yap
echo.
echo   [*] Kernel driver manual map ile yuklendi — Secure Boot/test-signing GEREKMEZ
echo   [*] RTCore64.sys imzali MSI Afterburner driver uzerinden, iz birakmadan
echo.

echo   Simdi restart etmek ister misiniz?
choice /c EH /n /m "   [E]vet / [H]ayir: "
if %errorlevel% equ 1 (
    shutdown /r /t 5 /f
    echo   [*] 5 saniye icinde restart...
)

pause
