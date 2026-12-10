# kill_vanguard.ps1 — Vanguard full removal
# cut by lil bro
# stops all services, kills processes, removes driver + files

$ErrorActionPreference = "SilentlyContinue"

Write-Host ""
Write-Host "=== VANGUARD REMOVAL ===" -ForegroundColor Red
Write-Host ""

# 1. kill riot/vanguard processes
$procs = @("vgtray", "vgc", "RiotClientServices", "RiotClientCrashHandler", "VALORANT-Win64-Shipping")
foreach ($p in $procs) {
    $running = Get-Process -Name $p -ErrorAction SilentlyContinue
    if ($running) {
        Stop-Process -Name $p -Force -ErrorAction SilentlyContinue
        Write-Host "  [+] Process durduruldu: $p" -ForegroundColor Green
    }
}

# 2. stop vgc service (Vanguard user-mode service)
Write-Host "  [*] vgc servisi durduruluyor..."
Stop-Service -Name "vgc" -Force -ErrorAction SilentlyContinue
Set-Service -Name "vgc" -StartupType Disabled -ErrorAction SilentlyContinue
sc.exe stop vgc 2>$null | Out-Null
sc.exe config vgc start= disabled 2>$null | Out-Null
Write-Host "  [+] vgc servisi durduruldu + devre disi" -ForegroundColor Green

# 3. stop vgk driver (Vanguard kernel driver — ring-0)
Write-Host "  [*] vgk kernel driver durduruluyor..."
sc.exe stop vgk 2>$null | Out-Null
# vgk is a boot driver, disable it
sc.exe config vgk start= disabled 2>$null | Out-Null
# also via registry to be sure
$vgkKey = "HKLM:\SYSTEM\CurrentControlSet\Services\vgk"
if (Test-Path $vgkKey) {
    Set-ItemProperty -Path $vgkKey -Name "Start" -Value 4 -Type DWord -ErrorAction SilentlyContinue  # 4 = disabled
    Write-Host "  [+] vgk driver devre disi birakildi (registry)" -ForegroundColor Green
}

# 4. remove vgk minifilter altitude registration
$vgkInstances = "HKLM:\SYSTEM\CurrentControlSet\Services\vgk\Instances"
if (Test-Path $vgkInstances) {
    Remove-Item -Path $vgkInstances -Recurse -Force -ErrorAction SilentlyContinue
    Write-Host "  [+] vgk minifilter instance kaldirildi" -ForegroundColor Green
}

# 5. unload vgk if still loaded (needs SeLoadDriverPrivilege)
Write-Host "  [*] vgk driver unload deneniyor..."
$ntStatus = & fltmc unload vgk 2>&1
Write-Host "  [*] fltmc: $ntStatus"

# 6. delete Vanguard files
$vanguardPaths = @(
    "$env:ProgramFiles\Riot Vanguard",
    "${env:ProgramFiles(x86)}\Riot Vanguard",
    "$env:ProgramData\Riot Vanguard"
)
foreach ($vp in $vanguardPaths) {
    if (Test-Path $vp) {
        # take ownership first — vanguard protects its folder
        takeown /f "$vp" /r /d y 2>$null | Out-Null
        icacls "$vp" /grant "$($env:USERNAME):F" /t /c 2>$null | Out-Null
        Remove-Item -Path $vp -Recurse -Force -ErrorAction SilentlyContinue
        Write-Host "  [+] Silindi: $vp" -ForegroundColor Green
    }
}

# 7. remove vgk.sys from System32\drivers
$vgkSys = "$env:SystemRoot\System32\drivers\vgk.sys"
if (Test-Path $vgkSys) {
    takeown /f "$vgkSys" /d y 2>$null | Out-Null
    icacls "$vgkSys" /grant "$($env:USERNAME):F" 2>$null | Out-Null
    Remove-Item -Path $vgkSys -Force -ErrorAction SilentlyContinue
    Write-Host "  [+] Silindi: vgk.sys" -ForegroundColor Green
}

# 8. delete vgc service registration
sc.exe delete vgc 2>$null | Out-Null
Write-Host "  [+] vgc servisi kaldirildi" -ForegroundColor Green

# 9. delete vgk service registration
sc.exe delete vgk 2>$null | Out-Null
Write-Host "  [+] vgk servisi kaldirildi" -ForegroundColor Green

# 10. clean vanguard registry traces
$vanguardRegKeys = @(
    "HKLM:\SYSTEM\CurrentControlSet\Services\vgc",
    "HKLM:\SYSTEM\CurrentControlSet\Services\vgk",
    "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Riot Vanguard",
    "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\Riot Vanguard"
)
foreach ($rk in $vanguardRegKeys) {
    if (Test-Path $rk) {
        Remove-Item -Path $rk -Recurse -Force -ErrorAction SilentlyContinue
        Write-Host "  [+] Registry temizlendi: $rk" -ForegroundColor Green
    }
}

# 11. clean Riot Client traces that contain HWID fingerprints
$riotLogPaths = @(
    "$env:LOCALAPPDATA\Riot Games",
    "$env:APPDATA\Riot Games"
)
foreach ($rl in $riotLogPaths) {
    if (Test-Path $rl) {
        Remove-Item -Path $rl -Recurse -Force -ErrorAction SilentlyContinue
        Write-Host "  [+] Riot logs temizlendi: $rl" -ForegroundColor Green
    }
}

# 12. clear vanguard event logs
wevtutil cl "Riot Vanguard" 2>$null | Out-Null
Write-Host "  [+] Vanguard event loglari temizlendi" -ForegroundColor Green

# 13. verify
Write-Host ""
$vgcExists = Get-Service -Name "vgc" -ErrorAction SilentlyContinue
$vgkExists = Get-Service -Name "vgk" -ErrorAction SilentlyContinue
$vgkLoaded = & fltmc 2>&1 | Select-String "vgk"

if (-not $vgcExists -and -not $vgkExists -and -not $vgkLoaded) {
    Write-Host "  [+] VANGUARD TAMAMEN KALDIRILDI" -ForegroundColor Green
} else {
    if ($vgcExists) { Write-Host "  [!] vgc servisi hala var — restart sonrasi silinecek" -ForegroundColor Yellow }
    if ($vgkExists) { Write-Host "  [!] vgk servisi hala var — restart sonrasi silinecek" -ForegroundColor Yellow }
    if ($vgkLoaded) { Write-Host "  [!] vgk driver hala yuklu — restart gerekli" -ForegroundColor Yellow }
    Write-Host "  [*] Restart sonrasi tamamen temizlenecek" -ForegroundColor Yellow
}

Write-Host ""
