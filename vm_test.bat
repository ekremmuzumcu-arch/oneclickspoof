@echo off
title HWID Spoofer VM Test - cut by lil bro
color 0A

echo ============================================
echo   HWID SPOOFER - VM TEST
echo   cut by lil bro
echo ============================================
echo.

:: admin check
net session >nul 2>&1
if %errorlevel% neq 0 (
    echo   [X] ADMIN DEGIL - sag tikla "Yonetici olarak calistir"
    pause
    exit /b
)

:: check test signing
bcdedit /enum {current} | findstr /i "testsigning.*Yes" >nul 2>&1
if %errorlevel% neq 0 (
    echo   [!] Test Signing KAPALI - aciliyor...
    bcdedit /set testsigning on
    echo.
    echo   [+] Test Signing acildi.
    echo   [!] RESTART GEREKLI - restart sonrasi bu scripti tekrar calistir.
    echo.
    pause
    shutdown /r /t 5 /c "Test Signing icin restart"
    exit /b
)

echo   [+] Test Signing: ACIK
echo.

:: check driver file
if not exist "%~dp0hwidspoof.sys" (
    echo   [X] hwidspoof.sys bulunamadi!
    echo   [X] Once driver.c'yi derleyin.
    pause
    exit /b
)

:: STEP 1 - checker before
echo ============================================
echo   ADIM 1: SPOOF ONCESI HWID DUMP
echo ============================================
if exist "%~dp0checker.ps1" (
    copy /y "%~dp0hwid_dump.txt" "%~dp0hwid_dump_BEFORE.txt" >nul 2>&1
    powershell -ExecutionPolicy Bypass -File "%~dp0checker.ps1"
    copy /y "%~dp0hwid_dump.txt" "%~dp0hwid_dump_BEFORE.txt" >nul 2>&1
    echo   [+] Onceki dump: hwid_dump_BEFORE.txt
)
echo.

:: STEP 2 - stop old service if exists
echo ============================================
echo   ADIM 2: KERNEL DRIVER YUKLENIYOR
echo ============================================
sc stop hwidspoof >nul 2>&1
sc delete hwidspoof >nul 2>&1
timeout /t 1 /nobreak >nul

:: create and start
echo   [*] Service olusturuluyor...
sc create hwidspoof type= kernel binPath= "%~dp0hwidspoof.sys"
if %errorlevel% neq 0 (
    echo   [!] Service olusturulamadi!
    pause
    exit /b
)

echo   [*] Driver yukleniyor...
sc start hwidspoof
if %errorlevel% neq 0 (
    echo   [!] Driver baslatilamadi! Hata kodu: %errorlevel%
    echo   [!] Event Viewer'dan detayli hata bakabilirsin.
    echo   [!] sc delete ile temizleniyor...
    sc delete hwidspoof >nul 2>&1
    pause
    exit /b
)

echo   [+] KERNEL DRIVER YUKLENDI!
echo.

:: STEP 3 - registry spoof
echo ============================================
echo   ADIM 3: REGISTRY SPOOF
echo ============================================
if exist "%~dp0spoof_all.ps1" (
    powershell -ExecutionPolicy Bypass -File "%~dp0spoof_all.ps1"
    echo   [+] Registry spoof tamamlandi
) else (
    echo   [!] spoof_all.ps1 bulunamadi - atlanacak
)
echo.

:: STEP 4 - checker after
echo ============================================
echo   ADIM 4: SPOOF SONRASI KONTROL
echo ============================================
if exist "%~dp0checker.ps1" (
    powershell -ExecutionPolicy Bypass -File "%~dp0checker.ps1"
    echo.
    echo   [+] Sonraki dump: hwid_dump.txt
    echo   [+] Onceki dump: hwid_dump_BEFORE.txt
    echo.
    echo   Karsilastir: iki dosyadaki HWID HASH farkli mi?
)
echo.

:: STEP 5 - cleanup option
echo ============================================
echo   ADIM 5: TEMIZLIK
echo ============================================
echo.
echo   Driver bellekte aktif. Restart'ta otomatik silinir.
echo   Simdi silmek icin: sc stop hwidspoof ^& sc delete hwidspoof
echo.
echo ============================================
echo   TEST TAMAMLANDI
echo ============================================
pause
