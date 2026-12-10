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
echo   SSD Serial    = Registry spoof
echo   SMBIOS/UUID   = Kernel driver (fiziksel bellek patch)
echo   Volume Serial = Kernel driver (IRP intercept)
echo   Disk IOCTL    = Kernel driver (STORAGE_QUERY_PROPERTY)
echo   MAC/WinID/EDID = Registry spoof
echo   TPM           = AMIDeWin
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
:: STEP 2 - KERNEL DRIVER (sc create)
:: ============================================
echo ============================================
echo   ADIM 2: KERNEL DRIVER YUKLENIYOR...
echo ============================================

if not exist "%~dp0hwidspoof.sys" (
    echo   [!] hwidspoof.sys bulunamadi - once driver.c'yi derleyin
    echo   [!] Kernel spoof atlanacak, registry spoof ile devam
    goto :skip_driver
)

:: driver'i system32\drivers'a kopyala
echo   [*] Driver kopyalaniyor...
copy /Y "%~dp0hwidspoof.sys" "%SystemRoot%\System32\drivers\hwidspoof.sys" >nul 2>&1
if %errorlevel% neq 0 (
    echo   [!] Driver kopyalanamadi
    goto :skip_driver
)

:: mevcut servisi kaldir (varsa)
sc stop HwidSpoof >nul 2>&1
sc delete HwidSpoof >nul 2>&1
timeout /t 1 /nobreak >nul

:: servis olustur ve baslat
echo   [*] Servis olusturuluyor...
sc create HwidSpoof type= kernel start= demand binPath= "%SystemRoot%\System32\drivers\hwidspoof.sys" >nul 2>&1
if %errorlevel% neq 0 (
    echo   [!] Servis olusturulamadi
    goto :skip_driver
)

echo   [*] Driver baslatiliyor...
sc start HwidSpoof >nul 2>&1
if %errorlevel% equ 0 (
    echo   [+] KERNEL DRIVER AKTIF
    echo   [+] SMBIOS/UUID/Volume Serial/Disk IOCTL kernel seviyede spoof edildi
) else (
    echo   [!] Driver baslatilamadi (DSE aktif olabilir)
    echo.
    echo   DSE kapatmak icin (admin CMD):
    echo     bcdedit /set nointegritychecks on
    echo     restart et, sonra tekrar calistir
    echo.
    echo   [*] Registry spoof ile devam ediliyor...
    sc delete HwidSpoof >nul 2>&1
)

:skip_driver
echo.

:: ============================================
:: STEP 3 - REGISTRY SPOOF (SSD + MAC + WinID + EDID)
:: ============================================
echo ============================================
echo   ADIM 3: REGISTRY SPOOF...
echo ============================================
echo   [*] SSD serial, MAC, Windows IDs, Monitor EDID...
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0spoof_all.ps1"
echo.

:: ============================================
:: STEP 4 - AMIDEWIN (SMBIOS + TPM)
:: ============================================
echo ============================================
echo   ADIM 4: AMIDEWIN - TPM + SMBIOS
echo ============================================
if exist "%~dp0AMIDEWINx64.EXE" (
    echo   [*] AMIDeWin bulundu, TPM/SMBIOS spoof basliyor...
    call "%~dp0amidewin_spoof.bat"
) else (
    echo   [!] AMIDEWINx64.EXE bulunamadi.
    echo   [!] TPM icin AMIDeWin'i bu klasore koyun.
)

:: ============================================
:: STEP 5 - VERIFY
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
    echo   [!] Vanguard: hala var - restart sonrasi temizlenecek
)

:: verify driver
sc query HwidSpoof >nul 2>&1
if %errorlevel% equ 0 (
    echo   [+] Kernel Driver: AKTIF (SMBIOS+UUID+Volume+Disk)
) else (
    echo   [-] Kernel Driver: yuklenmedi (registry spoof aktif)
)

echo   [+] Registry Spoof: SSD + MAC + WinID + EDID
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
echo   KATMANLAR:
echo   - Kernel: SMBIOS serial/UUID, volume serial, disk IOCTL
echo   - Registry: SSD serial, MAC, MachineGuid, ProductId, EDID
echo   - AMIDeWin: TPM, ek SMBIOS
echo.

echo   Simdi restart etmek ister misiniz?
choice /c EH /n /m "   [E]vet / [H]ayir: "
if %errorlevel% equ 1 (
    shutdown /r /t 5 /f
    echo   [*] 5 saniye icinde restart...
)

pause
