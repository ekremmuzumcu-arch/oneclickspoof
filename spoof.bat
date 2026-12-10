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
:: STEP 2 — KERNEL DRIVER INSTALL
:: ============================================
echo ============================================
echo   ADIM 2: KERNEL DRIVER KURULUYOR...
echo ============================================
if exist "%~dp0hwidspoof.sys" (
    echo   [*] Driver dosyasi bulundu, kaydediliyor...
    sc create HwidSpoof type= kernel start= boot binPath= "%~dp0hwidspoof.sys" group= "PnP Filter" >nul 2>&1
    if %errorlevel% equ 0 (
        echo   [+] Driver servisi olusturuldu
    ) else (
        echo   [*] Driver servisi zaten var veya hata
    )

    :: register as disk lower filter
    powershell -NoProfile -ExecutionPolicy Bypass -Command ^
        "$key='HKLM:\SYSTEM\CurrentControlSet\Control\Class\{4d36e967-e325-11ce-bfc1-08002be10318}'; " ^
        "$v=Get-ItemProperty $key -Name LowerFilters -EA SilentlyContinue; " ^
        "if($v.LowerFilters -notcontains 'HwidSpoof'){" ^
        "$new=@($v.LowerFilters)+'HwidSpoof'; " ^
        "Set-ItemProperty $key -Name LowerFilters -Value $new -Type MultiString; " ^
        "Write-Host '  [+] LowerFilter kaydedildi'}" ^
        "else{Write-Host '  [*] LowerFilter zaten kayitli'}"
    echo.
) else (
    echo   [!] hwidspoof.sys bulunamadi — kernel spoof atlanacak
    echo   [!] Driver'i WDK ile derleyip bu klasore koyun
    echo.
)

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
echo   [!] Secure Boot kapali olmali (test-signed driver icin)
echo   [!] bcdedit /set testsigning on (bir kere calistir)
echo.

echo   Simdi restart etmek ister misiniz?
choice /c EH /n /m "   [E]vet / [H]ayir: "
if %errorlevel% equ 1 (
    shutdown /r /t 5 /f
    echo   [*] 5 saniye icinde restart...
)

pause
