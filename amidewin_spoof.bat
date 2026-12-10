@echo off
:: amidewin_spoof.bat — SMBIOS spoofing via AMIDeWin
:: cut by lil bro
:: AMIDEWINx64.EXE bu klasorde olmali

setlocal enabledelayedexpansion

set "AMIDE=%~dp0AMIDEWINx64.EXE"

if not exist "%AMIDE%" (
    echo [!] AMIDEWINx64.EXE bulunamadi!
    echo [!] AMIDeWin'i bu klasore kopyalayin.
    exit /b 1
)

:: random serial generator (8 char)
set "CHARS=0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"
set "SERIAL="
for /L %%i in (1,1,12) do (
    set /a "idx=!random! %% 36"
    for %%j in (!idx!) do set "SERIAL=!SERIAL!!CHARS:~%%j,1!"
)

set "UUID="
for /L %%i in (1,1,32) do (
    set /a "idx=!random! %% 16"
    for %%j in (!idx!) do set "UUID=!UUID!!CHARS:~%%j,1!"
)
:: format UUID with dashes
set "FUUID=!UUID:~0,8!-!UUID:~8,4!-!UUID:~12,4!-!UUID:~16,4!-!UUID:~20,12!"

echo.
echo === AMIDEWIN SMBIOS SPOOF ===
echo   Serial : SPOOF-%SERIAL%
echo   UUID   : %FUUID%
echo.

:: BIOS serial (Type 1 — System Serial)
echo [*] System Serial Number spoofing...
"%AMIDE%" /SS "SPOOF-%SERIAL%"

:: System Manufacturer
echo [*] System Manufacturer spoofing...
"%AMIDE%" /SM "Default string"

:: System Product Name
echo [*] System Product spoofing...
"%AMIDE%" /SP "System Product Name"

:: System UUID
echo [*] System UUID spoofing...
"%AMIDE%" /SU "%FUUID%"

:: Baseboard (Motherboard) Serial
echo [*] Baseboard Serial spoofing...
set "BSERIAL="
for /L %%i in (1,1,12) do (
    set /a "idx=!random! %% 36"
    for %%j in (!idx!) do set "BSERIAL=!BSERIAL!!CHARS:~%%j,1!"
)
"%AMIDE%" /BS "BOARD-%BSERIAL%"

:: Baseboard Product
echo [*] Baseboard Product spoofing...
"%AMIDE%" /BP "Base Board"

:: Baseboard Manufacturer
echo [*] Baseboard Manufacturer spoofing...
"%AMIDE%" /BM "Default string"

:: Chassis Serial
echo [*] Chassis Serial spoofing...
set "CSERIAL="
for /L %%i in (1,1,10) do (
    set /a "idx=!random! %% 36"
    for %%j in (!idx!) do set "CSERIAL=!CSERIAL!!CHARS:~%%j,1!"
)
"%AMIDE%" /CS "CHAS-%CSERIAL%"

:: Chassis Asset Tag
echo [*] Chassis Asset Tag spoofing...
"%AMIDE%" /CT "No Asset Tag"

:: SKU Number
echo [*] SKU Number spoofing...
"%AMIDE%" /PSK "SKU-%SERIAL:~0,8%"

echo.
echo [+] SMBIOS spoof tamamlandi.
echo [+] TPM icin AMIDeWin GUI kullanin:
echo     AMIDEWINx64.EXE /TCG (TPM clear)
echo     veya BIOS'tan TPM sifirlayin.
echo.

endlocal
