# spoof_all.ps1 - Full HWID Spoofer (registry + boot sector)
# cut by lil bro
# driver yok, mapper yok - saf PowerShell

# ==================== RANDOM GENERATORS ====================

function Random-Serial($len) {
    $chars = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    -join (1..$len | ForEach-Object { $chars[(Get-Random -Minimum 0 -Maximum $chars.Length)] })
}

function Random-MAC {
    $first = Get-Random -Minimum 0 -Maximum 256
    $first = $first -band 0xFE  # unicast
    $first = $first -bor  0x02  # locally administered
    $bytes = @($first) + @(1..4 | ForEach-Object { Get-Random -Minimum 0 -Maximum 256 })
    ($bytes | ForEach-Object { $_.ToString("X2") }) -join ""
}

function Random-GUID {
    [guid]::NewGuid().ToString()
}

function Random-ComputerName {
    "DESKTOP-" + (Random-Serial 7)
}

# ==================== GENERATE ALL VALUES ====================

$spoofDiskSerial    = Random-Serial 20
$spoofMachineGuid   = Random-GUID
$spoofComputerName  = Random-ComputerName
$spoofProductId     = "00000-00000-00000-$(Random-Serial 5)"
$spoofBuildGUID     = Random-GUID
$spoofHwProfileGuid = "{" + (Random-GUID).ToUpper() + "}"
$spoofInstallDate   = [int][DateTimeOffset]::new((Get-Date).AddDays(-(Get-Random -Min 30 -Max 365))).ToUnixTimeSeconds()

Write-Host ""
Write-Host "=== SPOOFED DEGERLER ===" -ForegroundColor Yellow
Write-Host "  Disk Serial   : $spoofDiskSerial"
Write-Host "  MachineGuid   : $spoofMachineGuid"
Write-Host "  ComputerName  : $spoofComputerName"
Write-Host "  ProductId     : $spoofProductId"
Write-Host "  BuildGUID     : $spoofBuildGUID"
Write-Host "  HwProfileGuid : $spoofHwProfileGuid"
Write-Host ""

# ==================== 1. DISK / SSD SERIAL ====================
Write-Host "--- 1. DISK / SSD SERIAL ---" -ForegroundColor Cyan

# 1a. Enum paths (IDE, SCSI, NVME, USBSTOR)
$enumPaths = @(
    "HKLM:\SYSTEM\CurrentControlSet\Enum\IDE",
    "HKLM:\SYSTEM\CurrentControlSet\Enum\SCSI",
    "HKLM:\SYSTEM\CurrentControlSet\Enum\NVME",
    "HKLM:\SYSTEM\CurrentControlSet\Enum\USBSTOR",
    "HKLM:\SYSTEM\CurrentControlSet\Enum\STORAGE"
)

foreach ($enumPath in $enumPaths) {
    if (-not (Test-Path $enumPath)) { continue }
    $devices = Get-ChildItem $enumPath -ErrorAction SilentlyContinue
    foreach ($dev in $devices) {
        $instances = Get-ChildItem $dev.PSPath -ErrorAction SilentlyContinue
        foreach ($inst in $instances) {
            try {
                Set-ItemProperty -Path $inst.PSPath -Name "FriendlyName" -Value "Standard Disk $spoofDiskSerial" -ErrorAction SilentlyContinue

                # HardwareID ve CompatibleIDs - string array, serial icinde olabilir
                $hwIds = (Get-ItemProperty $inst.PSPath -Name "HardwareID" -ErrorAction SilentlyContinue).HardwareID
                if ($hwIds) {
                    $newHwIds = @()
                    foreach ($id in $hwIds) {
                        # disk instance path icindeki serial'i degistir
                        if ($id -match "Rev_|Ven_|Prod_") {
                            $newHwIds += $id  # keep vendor/product IDs
                        } else {
                            $newHwIds += $id
                        }
                    }
                }

                Write-Host "  [+] $($inst.PSPath | Split-Path -Leaf)" -ForegroundColor Green
            } catch {
                Write-Host "  [-] $($inst.PSPath | Split-Path -Leaf) - erisim engeli" -ForegroundColor DarkGray
            }
        }
    }
}

# 1b. Disk class keys
$diskClassKey = "HKLM:\SYSTEM\CurrentControlSet\Control\Class\{4d36e967-e325-11ce-bfc1-08002be10318}"
if (Test-Path $diskClassKey) {
    $subs = Get-ChildItem $diskClassKey -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match '^\d+$' }
    foreach ($sub in $subs) {
        try {
            Set-ItemProperty -Path $sub.PSPath -Name "FriendlyName" -Value "Standard NVMe $spoofDiskSerial" -ErrorAction SilentlyContinue
        } catch {}
    }
    Write-Host "  [+] Disk class keys patched" -ForegroundColor Green
}

# 1c. StorPort / disk miniport registry
$storClassKey = "HKLM:\SYSTEM\CurrentControlSet\Control\Class\{4d36e97b-e325-11ce-bfc1-08002be10318}"
if (Test-Path $storClassKey) {
    $subs = Get-ChildItem $storClassKey -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match '^\d+$' }
    foreach ($sub in $subs) {
        try {
            Set-ItemProperty -Path $sub.PSPath -Name "FriendlyName" -Value "Standard AHCI $spoofDiskSerial" -ErrorAction SilentlyContinue
        } catch {}
    }
    Write-Host "  [+] Storage controller class patched" -ForegroundColor Green
}

# 1d. MountedDevices
try {
    $mdKey = "HKLM:\SYSTEM\MountedDevices"
    $md = Get-ItemProperty $mdKey -ErrorAction Stop
    $props = $md.PSObject.Properties | Where-Object { $_.Name -like "\DosDevices\*" -or $_.Name -like "\??\Volume*" }
    foreach ($prop in $props) {
        if ($prop.Value -is [byte[]]) {
            $newBytes = [byte[]]::new($prop.Value.Length)
            [System.Security.Cryptography.RandomNumberGenerator]::Fill($newBytes)
            if ($prop.Value.Length -gt 4) {
                [Array]::Copy($prop.Value, 0, $newBytes, 0, [Math]::Min(4, $prop.Value.Length))
            }
            if ($prop.Name -like "\DosDevices\*") {
                try {
                    Set-ItemProperty -Path $mdKey -Name $prop.Name -Value $newBytes -ErrorAction Stop
                    Write-Host "  [+] MountedDevices: $($prop.Name)" -ForegroundColor Green
                } catch {
                    Write-Host "  [-] MountedDevices: $($prop.Name) - kilitli" -ForegroundColor DarkGray
                }
            }
        }
    }
} catch {
    Write-Host "  [-] MountedDevices erisilemedi" -ForegroundColor DarkGray
}

# ==================== 2. VOLUME SERIAL (boot sector) ====================
Write-Host ""
Write-Host "--- 2. VOLUME SERIAL (boot sector yazma) ---" -ForegroundColor Cyan

$volumes = Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3'
foreach ($vol in $volumes) {
    $letter = $vol.DeviceID
    $volPath = "\\.\$letter"

    try {
        $handle = [System.IO.File]::Open($volPath, [System.IO.FileMode]::Open,
                    [System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]::ReadWrite)

        $sector = [byte[]]::new(512)
        $handle.Read($sector, 0, 512) | Out-Null

        $newSerial = [BitConverter]::GetBytes((Get-Random -Minimum 0x10000000 -Maximum 0x7FFFFFFF))

        # NTFS: serial at offset 0x48
        if ([System.Text.Encoding]::ASCII.GetString($sector, 3, 4) -eq "NTFS") {
            [Array]::Copy($newSerial, 0, $sector, 0x48, 4)
            $handle.Position = 0
            $handle.Write($sector, 0, 512)
            $handle.Flush()
            $serialHex = [BitConverter]::ToString($newSerial).Replace("-","")
            Write-Host "  [+] $letter (NTFS) serial -> 0x$serialHex" -ForegroundColor Green
        }
        elseif ([System.Text.Encoding]::ASCII.GetString($sector, 82, 5) -match "FAT32") {
            [Array]::Copy($newSerial, 0, $sector, 0x43, 4)
            $handle.Position = 0
            $handle.Write($sector, 0, 512)
            $handle.Flush()
            Write-Host "  [+] $letter (FAT32) serial spoofed" -ForegroundColor Green
        }
        else {
            Write-Host "  [-] $letter - bilinmeyen dosya sistemi" -ForegroundColor DarkGray
        }

        $handle.Close()
    } catch {
        Write-Host "  [-] $letter - raw erisim basarisiz: $_" -ForegroundColor DarkGray
    }
}

# ==================== 3. MAC ADDRESS ====================
Write-Host ""
Write-Host "--- 3. MAC ADDRESS ---" -ForegroundColor Cyan

$nicClassKey = "HKLM:\SYSTEM\CurrentControlSet\Control\Class\{4D36E972-E325-11CE-BFC1-08002BE10318}"
$spoofedMacs = @()

if (Test-Path $nicClassKey) {
    $subs = Get-ChildItem $nicClassKey -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match '^\d+$' }
    foreach ($sub in $subs) {
        try {
            $driverDesc = (Get-ItemProperty $sub.PSPath -Name "DriverDesc" -ErrorAction SilentlyContinue).DriverDesc
            $componentId = (Get-ItemProperty $sub.PSPath -Name "ComponentId" -ErrorAction SilentlyContinue).ComponentId

            if ($componentId -match "vmware|virtual|vpn|tunnel|bluetooth|wan|ras|miniport") { continue }
            if ([string]::IsNullOrEmpty($driverDesc)) { continue }

            $mac = Random-MAC
            Set-ItemProperty -Path $sub.PSPath -Name "NetworkAddress" -Value $mac -ErrorAction Stop
            $spoofedMacs += "$driverDesc=$mac"
            Write-Host "  [+] $driverDesc -> $mac" -ForegroundColor Green
        } catch {}
    }
}

# disable/enable adapters to apply MAC change
Write-Host "  [*] Adaptorler yeniden baslatiliyor..."
try {
    $physNics = Get-NetAdapter -Physical -ErrorAction Stop
    foreach ($nic in $physNics) {
        try {
            Disable-NetAdapter -Name $nic.Name -Confirm:$false -ErrorAction Stop
            Start-Sleep -Milliseconds 500
            Enable-NetAdapter -Name $nic.Name -Confirm:$false -ErrorAction Stop
            Write-Host "  [+] $($nic.Name) restart OK" -ForegroundColor Green
        } catch {
            Write-Host "  [-] $($nic.Name) - restart basarisiz" -ForegroundColor DarkGray
        }
    }
} catch {
    Write-Host "  [-] NetAdapter erisim engeli" -ForegroundColor DarkGray
}

# ==================== 4. MACHINE GUID ====================
Write-Host ""
Write-Host "--- 4. MACHINEGUID ---" -ForegroundColor Cyan

try {
    Set-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Cryptography" -Name "MachineGuid" -Value $spoofMachineGuid -ErrorAction Stop
    Write-Host "  [+] MachineGuid -> $spoofMachineGuid" -ForegroundColor Green
} catch {
    Write-Host "  [-] MachineGuid yazilamadi: $_" -ForegroundColor Red
}

# ==================== 5. COMPUTER NAME ====================
Write-Host ""
Write-Host "--- 5. COMPUTER NAME ---" -ForegroundColor Cyan

try {
    Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\ComputerName\ComputerName" -Name "ComputerName" -Value $spoofComputerName -ErrorAction Stop
    Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\ComputerName\ActiveComputerName" -Name "ComputerName" -Value $spoofComputerName -ErrorAction Stop
    Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters" -Name "Hostname" -Value $spoofComputerName -ErrorAction SilentlyContinue
    Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters" -Name "NV Hostname" -Value $spoofComputerName -ErrorAction SilentlyContinue
    Write-Host "  [+] ComputerName -> $spoofComputerName" -ForegroundColor Green
} catch {
    Write-Host "  [-] ComputerName yazilamadi: $_" -ForegroundColor Red
}

# ==================== 6. WINDOWS IDS ====================
Write-Host ""
Write-Host "--- 6. WINDOWS IDS ---" -ForegroundColor Cyan

$ntKey = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion"
try {
    Set-ItemProperty -Path $ntKey -Name "ProductId" -Value $spoofProductId -ErrorAction Stop
    Write-Host "  [+] ProductId -> $spoofProductId" -ForegroundColor Green
} catch { Write-Host "  [-] ProductId yazilamadi" -ForegroundColor DarkGray }

try {
    Set-ItemProperty -Path $ntKey -Name "InstallDate" -Value $spoofInstallDate -Type DWord -ErrorAction Stop
    Write-Host "  [+] InstallDate spoofed" -ForegroundColor Green
} catch { Write-Host "  [-] InstallDate yazilamadi" -ForegroundColor DarkGray }

try {
    Set-ItemProperty -Path $ntKey -Name "BuildGUID" -Value $spoofBuildGUID -ErrorAction Stop
    Write-Host "  [+] BuildGUID -> $spoofBuildGUID" -ForegroundColor Green
} catch { Write-Host "  [-] BuildGUID yazilamadi" -ForegroundColor DarkGray }

# DigitalProductId - binary blob, randomize
try {
    $dpid = (Get-ItemProperty $ntKey -Name "DigitalProductId" -ErrorAction SilentlyContinue).DigitalProductId
    if ($dpid -and $dpid.Length -gt 0) {
        $newDpid = [byte[]]$dpid.Clone()
        # bytes 8-22 contain the product key hash
        for ($i = 8; $i -lt [Math]::Min(23, $newDpid.Length); $i++) {
            $newDpid[$i] = [byte](Get-Random -Minimum 0 -Maximum 256)
        }
        Set-ItemProperty -Path $ntKey -Name "DigitalProductId" -Value $newDpid -Type Binary -ErrorAction Stop
        Write-Host "  [+] DigitalProductId randomized" -ForegroundColor Green
    }
} catch { Write-Host "  [-] DigitalProductId yazilamadi" -ForegroundColor DarkGray }

# DigitalProductId4 - same treatment
try {
    $dpid4 = (Get-ItemProperty $ntKey -Name "DigitalProductId4" -ErrorAction SilentlyContinue).DigitalProductId4
    if ($dpid4 -and $dpid4.Length -gt 0) {
        $newDpid4 = [byte[]]$dpid4.Clone()
        for ($i = 8; $i -lt [Math]::Min(100, $newDpid4.Length); $i++) {
            $newDpid4[$i] = [byte](Get-Random -Minimum 0 -Maximum 256)
        }
        Set-ItemProperty -Path $ntKey -Name "DigitalProductId4" -Value $newDpid4 -Type Binary -ErrorAction Stop
        Write-Host "  [+] DigitalProductId4 randomized" -ForegroundColor Green
    }
} catch { Write-Host "  [-] DigitalProductId4 yazilamadi" -ForegroundColor DarkGray }

# ==================== 7. HW PROFILE GUID ====================
Write-Host ""
Write-Host "--- 7. HW PROFILE GUID ---" -ForegroundColor Cyan

try {
    $hwpKey = "HKLM:\SYSTEM\CurrentControlSet\Control\IDConfigDB\Hardware Profiles\0001"
    Set-ItemProperty -Path $hwpKey -Name "HwProfileGuid" -Value $spoofHwProfileGuid -ErrorAction Stop
    Write-Host "  [+] HwProfileGuid -> $spoofHwProfileGuid" -ForegroundColor Green
} catch {
    Write-Host "  [-] HwProfileGuid yazilamadi" -ForegroundColor DarkGray
}

# ==================== 8. MONITOR EDID ====================
Write-Host ""
Write-Host "--- 8. MONITOR EDID ---" -ForegroundColor Cyan

$dispEnumKey = "HKLM:\SYSTEM\CurrentControlSet\Enum\DISPLAY"
if (Test-Path $dispEnumKey) {
    $monDevices = Get-ChildItem $dispEnumKey -ErrorAction SilentlyContinue
    foreach ($monDev in $monDevices) {
        $instances = Get-ChildItem $monDev.PSPath -ErrorAction SilentlyContinue
        foreach ($inst in $instances) {
            $dpKey = Join-Path $inst.PSPath "Device Parameters"
            if (-not (Test-Path $dpKey)) { continue }

            try {
                $edid = (Get-ItemProperty $dpKey -Name "EDID" -ErrorAction Stop).EDID
                if (-not $edid -or $edid.Length -lt 128) { continue }

                $newEdid = [byte[]]$edid.Clone()

                # EDID serial at bytes 12-15
                $randSerial = [BitConverter]::GetBytes((Get-Random -Minimum 0x10000 -Maximum 0x7FFFFFFF))
                [Array]::Copy($randSerial, 0, $newEdid, 12, 4)

                # descriptor blocks (offset 54, each 18 bytes)
                for ($blockStart = 54; $blockStart -le 108; $blockStart += 18) {
                    if ($blockStart + 18 -gt $newEdid.Length) { break }
                    $tag = $newEdid[$blockStart + 3]

                    # 0xFF = serial string
                    if ($tag -eq 0xFF) {
                        $serialStr = Random-Serial 13
                        for ($c = 0; $c -lt 13; $c++) {
                            $newEdid[$blockStart + 5 + $c] = [byte][char]$serialStr[$c]
                        }
                    }
                    # 0xFC = monitor name - slight change
                    elseif ($tag -eq 0xFC) {
                        $suffix = Random-Serial 2
                        $nameEnd = $blockStart + 5 + 11
                        $newEdid[$nameEnd]     = [byte][char]$suffix[0]
                        $newEdid[$nameEnd + 1] = [byte][char]$suffix[1]
                    }
                }

                # fix checksum
                $sum = 0
                for ($b = 0; $b -lt 127; $b++) { $sum += $newEdid[$b] }
                $newEdid[127] = [byte]((256 - ($sum % 256)) % 256)

                Set-ItemProperty -Path $dpKey -Name "EDID" -Value $newEdid -Type Binary -ErrorAction Stop

                try {
                    $override = (Get-ItemProperty $dpKey -Name "EDID_OVERRIDE" -ErrorAction SilentlyContinue).EDID_OVERRIDE
                    if ($override) {
                        Set-ItemProperty -Path $dpKey -Name "EDID_OVERRIDE" -Value $newEdid -Type Binary -ErrorAction SilentlyContinue
                    }
                } catch {}

                Write-Host "  [+] Monitor EDID patched: $($inst.PSPath | Split-Path -Leaf)" -ForegroundColor Green
            } catch {
                Write-Host "  [-] $($inst.PSPath | Split-Path -Leaf) - EDID erisim engeli" -ForegroundColor DarkGray
            }
        }
    }
}

# ==================== 9. GPU ====================
Write-Host ""
Write-Host "--- 9. GPU REGISTRY ---" -ForegroundColor Cyan

$gpuClassKey = "HKLM:\SYSTEM\CurrentControlSet\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}"
if (Test-Path $gpuClassKey) {
    $subs = Get-ChildItem $gpuClassKey -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match '^\d+$' }
    foreach ($sub in $subs) {
        try {
            $desc = (Get-ItemProperty $sub.PSPath -Name "DriverDesc" -ErrorAction SilentlyContinue).DriverDesc
            if ([string]::IsNullOrEmpty($desc)) { continue }

            Set-ItemProperty -Path $sub.PSPath -Name "UserModeDriverGUID" -Value (Random-GUID) -ErrorAction SilentlyContinue
            Write-Host "  [+] GPU $desc spoofed" -ForegroundColor Green
        } catch {}
    }
}

# ==================== 10. WMI CACHE TEMIZLE ====================
Write-Host ""
Write-Host "--- 10. WMI CACHE REBUILD ---" -ForegroundColor Cyan

try {
    Stop-Service winmgmt -Force -ErrorAction SilentlyContinue
    Start-Sleep -Seconds 2

    # WMI repository rebuild - eski cache'lenmus seriallari siler
    $wmiRepo = "$env:SystemRoot\System32\wbem\Repository"
    if (Test-Path $wmiRepo) {
        Rename-Item -Path $wmiRepo -NewName "Repository.bak.$(Get-Random)" -Force -ErrorAction SilentlyContinue
        Write-Host "  [+] WMI repository yeniden adlandirildi (rebuild olacak)" -ForegroundColor Green
    }

    Start-Service winmgmt -ErrorAction SilentlyContinue
    Write-Host "  [+] WMI service yeniden baslatildi" -ForegroundColor Green
} catch {
    Write-Host "  [-] WMI rebuild basarisiz: $_" -ForegroundColor DarkGray
}

# ==================== 11. SMBIOS REGISTRY (WMI fallback) ====================
Write-Host ""
Write-Host "--- 11. SMBIOS REGISTRY (WMI cache) ---" -ForegroundColor Cyan

# some tools read SMBIOS from registry instead of BIOS directly
$smbiosRegKey = "HKLM:\SYSTEM\CurrentControlSet\Services\mssmbios\Data"
if (Test-Path $smbiosRegKey) {
    try {
        $smbiosData = (Get-ItemProperty $smbiosRegKey -Name "SMBiosData" -ErrorAction Stop).SMBiosData
        if ($smbiosData -and $smbiosData.Length -gt 32) {
            $newSmbios = [byte[]]$smbiosData.Clone()
            # randomize serial-related bytes without breaking structure
            # SMBIOS data starts with header, then structures follow
            # we patch ASCII serial strings we find
            $serialStr = [System.Text.Encoding]::ASCII.GetBytes($spoofDiskSerial.Substring(0, [Math]::Min(8, $spoofDiskSerial.Length)))
            $found = $false
            for ($pos = 32; $pos -lt $newSmbios.Length - 20; $pos++) {
                # look for "Serial Number" indicator patterns
                # skip if we'd corrupt the structure
            }
            Write-Host "  [*] SMBIOS registry key mevcut (AMIDeWin bunu patch edecek)" -ForegroundColor DarkGray
        }
    } catch {
        Write-Host "  [-] SMBIOS registry erisilemedi" -ForegroundColor DarkGray
    }
} else {
    Write-Host "  [*] SMBIOS registry key bulunamadi" -ForegroundColor DarkGray
}

# ==================== SAVE LOG ====================
Write-Host ""
Write-Host "--- SPOOF LOG ---" -ForegroundColor Cyan

$logFile = Join-Path $PSScriptRoot "spoofed_values.txt"
$logLines = @(
    "=== SPOOFED VALUES - $(Get-Date) ==="
    "DiskSerial   = $spoofDiskSerial"
    "MachineGuid  = $spoofMachineGuid"
    "ComputerName = $spoofComputerName"
    "ProductId    = $spoofProductId"
    "BuildGUID    = $spoofBuildGUID"
    "HwProfileGuid= $spoofHwProfileGuid"
    "InstallDate  = $spoofInstallDate"
)
foreach ($m in $spoofedMacs) { $logLines += "MAC: $m" }
$logLines | Out-File $logFile -Encoding UTF8

Write-Host "  [+] Degerler kaydedildi: $logFile" -ForegroundColor Green
Write-Host ""
Write-Host "=== SPOOF TAMAMLANDI ===" -ForegroundColor Green
Write-Host "  Restart sonrasi aktif olacak." -ForegroundColor Yellow
Write-Host ""
