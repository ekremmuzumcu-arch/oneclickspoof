# spoof_all.ps1 - Full HWID Spoofer (registry-level)
# cut by lil bro
# TPM + SMBIOS = AMIDeWin (ayri bat)

# ==================== RANDOM GENERATORS ====================

function Random-Serial($len) {
    $chars = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    -join (1..$len | ForEach-Object { $chars[(Get-Random -Minimum 0 -Maximum $chars.Length)] })
}

function Random-MAC {
    # bit 1 of first octet = 0 (unicast), bit 0 = 0 (globally unique look)
    $first = Get-Random -Minimum 0 -Maximum 256
    $first = $first -band 0xFE  # unicast
    $first = $first -bor  0x02  # locally administered
    $bytes = @($first) + @(1..4 | ForEach-Object { Get-Random -Minimum 0 -Maximum 256 })
    ($bytes | ForEach-Object { $_.ToString("X2") }) -join ""
}

function Random-GUID {
    [guid]::NewGuid().ToString()
}

function Random-VolumeSerial {
    $a = Get-Random -Minimum 0x1000 -Maximum 0xFFFF
    $b = Get-Random -Minimum 0x1000 -Maximum 0xFFFF
    "{0:X4}-{1:X4}" -f $a, $b
}

function Random-ComputerName {
    "DESKTOP-" + (Random-Serial 7)
}

# generate all spoofed values upfront
$spoofDiskSerial   = Random-Serial 20
$spoofMAC          = Random-MAC
$spoofMachineGuid  = Random-GUID
$spoofComputerName = Random-ComputerName
$spoofProductId    = "00000-00000-00000-$(Random-Serial 5)"
$spoofBuildGUID    = Random-GUID
$spoofHwProfileGuid = "{" + (Random-GUID).ToUpper() + "}"
$spoofInstallDate  = [int][DateTimeOffset]::new((Get-Date).AddDays(-(Get-Random -Min 30 -Max 365))).ToUnixTimeSeconds()

Write-Host ""
Write-Host "=== SPOOFED DEGERLER ===" -ForegroundColor Yellow
Write-Host "  Disk Serial   : $spoofDiskSerial"
Write-Host "  MAC           : $spoofMAC"
Write-Host "  MachineGuid   : $spoofMachineGuid"
Write-Host "  ComputerName  : $spoofComputerName"
Write-Host "  ProductId     : $spoofProductId"
Write-Host "  BuildGUID     : $spoofBuildGUID"
Write-Host "  HwProfileGuid : $spoofHwProfileGuid"
Write-Host ""

# ==================== 1. DISK SERIALS (Registry) ====================
Write-Host "--- DISK SERIAL SPOOF ---" -ForegroundColor Cyan

$enumPaths = @(
    "HKLM:\SYSTEM\CurrentControlSet\Enum\IDE",
    "HKLM:\SYSTEM\CurrentControlSet\Enum\SCSI",
    "HKLM:\SYSTEM\CurrentControlSet\Enum\NVME",
    "HKLM:\SYSTEM\CurrentControlSet\Enum\USBSTOR"
)

foreach ($enumPath in $enumPaths) {
    if (-not (Test-Path $enumPath)) { continue }
    $devices = Get-ChildItem $enumPath -ErrorAction SilentlyContinue
    foreach ($dev in $devices) {
        $instances = Get-ChildItem $dev.PSPath -ErrorAction SilentlyContinue
        foreach ($inst in $instances) {
            try {
                # patch FriendlyName
                Set-ItemProperty -Path $inst.PSPath -Name "FriendlyName" -Value "Standard Disk $spoofDiskSerial" -ErrorAction SilentlyContinue
                Write-Host "  [+] $($inst.PSPath | Split-Path -Leaf)" -ForegroundColor Green
            } catch {
                Write-Host "  [-] $($inst.PSPath | Split-Path -Leaf) - erisim engeli" -ForegroundColor DarkGray
            }
        }
    }
}

# disk class - hardware IDs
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

# MountedDevices - volume->disk mapping, binary blobs with serial inside
try {
    $mdKey = "HKLM:\SYSTEM\MountedDevices"
    $md = Get-ItemProperty $mdKey -ErrorAction Stop
    $props = $md.PSObject.Properties | Where-Object { $_.Name -like "\DosDevices\*" -or $_.Name -like "\??\Volume*" }
    foreach ($prop in $props) {
        if ($prop.Value -is [byte[]]) {
            # these contain the disk signature / serial in binary - randomize
            $newBytes = [byte[]]::new($prop.Value.Length)
            [System.Security.Cryptography.RandomNumberGenerator]::Fill($newBytes)
            # keep the structure prefix (first 4 bytes often = disk signature)
            if ($prop.Value.Length -gt 4) {
                [Array]::Copy($prop.Value, 0, $newBytes, 0, [Math]::Min(4, $prop.Value.Length))
            }
            # only patch DosDevices entries (drive letters)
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

# ==================== 2. VOLUME SERIAL ====================
Write-Host ""
Write-Host "--- VOLUME SERIAL SPOOF ---" -ForegroundColor Cyan

# Volume serials are in boot sector - need raw disk write or volumeid tool
# Using label command changes label not serial; we patch via direct access
$volumes = Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3'
foreach ($vol in $volumes) {
    $letter = $vol.DeviceID
    $volPath = "\\.\$letter"

    try {
        # open volume for raw access
        $handle = [System.IO.File]::Open($volPath, [System.IO.FileMode]::Open,
                    [System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]::ReadWrite)

        $sector = [byte[]]::new(512)
        $handle.Read($sector, 0, 512) | Out-Null

        $newSerial = [BitConverter]::GetBytes((Get-Random -Minimum 0x10000000 -Maximum 0x7FFFFFFF))

        # NTFS: serial at offset 0x48 (8 bytes, but first 4 is volume serial)
        if ([System.Text.Encoding]::ASCII.GetString($sector, 3, 4) -eq "NTFS") {
            [Array]::Copy($newSerial, 0, $sector, 0x48, 4)
            $handle.Position = 0
            $handle.Write($sector, 0, 512)
            $handle.Flush()
            $serialHex = [BitConverter]::ToString($newSerial).Replace("-","")
            Write-Host "  [+] $letter (NTFS) serial -> 0x$serialHex" -ForegroundColor Green
        }
        # FAT32: serial at offset 0x43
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
        Write-Host "  [-] $letter - raw erisim basarisiz (normal): $_" -ForegroundColor DarkGray
        Write-Host "       Boot volume icin: restart sonrasi uygulanir" -ForegroundColor DarkGray
    }
}

# ==================== 3. MAC ADDRESS ====================
Write-Host ""
Write-Host "--- MAC ADDRESS SPOOF ---" -ForegroundColor Cyan

$nicClassKey = "HKLM:\SYSTEM\CurrentControlSet\Control\Class\{4D36E972-E325-11CE-BFC1-08002BE10318}"
if (Test-Path $nicClassKey) {
    $subs = Get-ChildItem $nicClassKey -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match '^\d+$' }
    foreach ($sub in $subs) {
        try {
            $driverDesc = (Get-ItemProperty $sub.PSPath -Name "DriverDesc" -ErrorAction SilentlyContinue).DriverDesc
            $componentId = (Get-ItemProperty $sub.PSPath -Name "ComponentId" -ErrorAction SilentlyContinue).ComponentId

            # skip virtual adapters
            if ($componentId -match "vmware|virtual|vpn|tunnel|bluetooth|wan|ras") { continue }
            if ([string]::IsNullOrEmpty($driverDesc)) { continue }

            $mac = Random-MAC
            Set-ItemProperty -Path $sub.PSPath -Name "NetworkAddress" -Value $mac -ErrorAction Stop
            Write-Host "  [+] $driverDesc -> $mac" -ForegroundColor Green
        } catch {
            # skip unwritable
        }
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
            Write-Host "  [+] $($nic.Name) yeniden baslatildi" -ForegroundColor Green
        } catch {
            Write-Host "  [-] $($nic.Name) - restart basarisiz" -ForegroundColor DarkGray
        }
    }
} catch {
    Write-Host "  [-] NetAdapter cmdlet yok veya erisim engeli" -ForegroundColor DarkGray
}

# ==================== 4. MACHINE GUID ====================
Write-Host ""
Write-Host "--- MACHINEGUID SPOOF ---" -ForegroundColor Cyan

try {
    Set-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Cryptography" -Name "MachineGuid" -Value $spoofMachineGuid -ErrorAction Stop
    Write-Host "  [+] MachineGuid -> $spoofMachineGuid" -ForegroundColor Green
} catch {
    Write-Host "  [-] MachineGuid yazilamadi: $_" -ForegroundColor Red
}

# ==================== 5. COMPUTER NAME ====================
Write-Host ""
Write-Host "--- COMPUTER NAME SPOOF ---" -ForegroundColor Cyan

try {
    Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\ComputerName\ComputerName" -Name "ComputerName" -Value $spoofComputerName -ErrorAction Stop
    Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\ComputerName\ActiveComputerName" -Name "ComputerName" -Value $spoofComputerName -ErrorAction Stop
    # also the TCP hostname
    Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters" -Name "Hostname" -Value $spoofComputerName -ErrorAction SilentlyContinue
    Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters" -Name "NV Hostname" -Value $spoofComputerName -ErrorAction SilentlyContinue
    Write-Host "  [+] ComputerName -> $spoofComputerName" -ForegroundColor Green
} catch {
    Write-Host "  [-] ComputerName yazilamadi: $_" -ForegroundColor Red
}

# ==================== 6. WINDOWS PRODUCT ID / INSTALL DATE ====================
Write-Host ""
Write-Host "--- WINDOWS IDS SPOOF ---" -ForegroundColor Cyan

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

# ==================== 7. HW PROFILE GUID ====================
Write-Host ""
Write-Host "--- HW PROFILE GUID SPOOF ---" -ForegroundColor Cyan

try {
    $hwpKey = "HKLM:\SYSTEM\CurrentControlSet\Control\IDConfigDB\Hardware Profiles\0001"
    Set-ItemProperty -Path $hwpKey -Name "HwProfileGuid" -Value $spoofHwProfileGuid -ErrorAction Stop
    Write-Host "  [+] HwProfileGuid -> $spoofHwProfileGuid" -ForegroundColor Green
} catch {
    Write-Host "  [-] HwProfileGuid yazilamadi" -ForegroundColor DarkGray
}

# ==================== 8. MONITOR EDID SPOOF ====================
Write-Host ""
Write-Host "--- MONITOR EDID SPOOF ---" -ForegroundColor Cyan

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

                # EDID serial number is at bytes 12-15 (4 bytes, little-endian)
                $randSerial = [BitConverter]::GetBytes((Get-Random -Minimum 0x10000 -Maximum 0x7FFFFFFF))
                [Array]::Copy($randSerial, 0, $newEdid, 12, 4)

                # descriptor blocks start at offset 54, each 18 bytes
                # type 0xFF = serial string descriptor
                # type 0xFC = monitor name descriptor
                for ($blockStart = 54; $blockStart -le 108; $blockStart += 18) {
                    if ($blockStart + 18 -gt $newEdid.Length) { break }

                    $tag = $newEdid[$blockStart + 3]

                    # 0xFF = serial string - randomize
                    if ($tag -eq 0xFF) {
                        $serialStr = Random-Serial 13
                        for ($c = 0; $c -lt 13; $c++) {
                            $newEdid[$blockStart + 5 + $c] = [byte][char]$serialStr[$c]
                        }
                    }
                    # 0xFC = monitor name - keep but slight change
                    elseif ($tag -eq 0xFC) {
                        $suffix = Random-Serial 2
                        $nameEnd = $blockStart + 5 + 11  # last 2 chars
                        $newEdid[$nameEnd]     = [byte][char]$suffix[0]
                        $newEdid[$nameEnd + 1] = [byte][char]$suffix[1]
                    }
                }

                # fix EDID checksum (byte 127 = 256 - (sum of bytes 0-126) mod 256)
                $sum = 0
                for ($b = 0; $b -lt 127; $b++) { $sum += $newEdid[$b] }
                $newEdid[127] = [byte]((256 - ($sum % 256)) % 256)

                Set-ItemProperty -Path $dpKey -Name "EDID" -Value $newEdid -Type Binary -ErrorAction Stop

                # also patch EDID_OVERRIDE if it exists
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
} else {
    Write-Host "  [-] DISPLAY enum key bulunamadi" -ForegroundColor DarkGray
}

# ==================== 9. GPU INSTANCE PATH ====================
Write-Host ""
Write-Host "--- GPU REGISTRY SPOOF ---" -ForegroundColor Cyan

$gpuClassKey = "HKLM:\SYSTEM\CurrentControlSet\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}"
if (Test-Path $gpuClassKey) {
    $subs = Get-ChildItem $gpuClassKey -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match '^\d+$' }
    foreach ($sub in $subs) {
        try {
            $desc = (Get-ItemProperty $sub.PSPath -Name "DriverDesc" -ErrorAction SilentlyContinue).DriverDesc
            if ([string]::IsNullOrEmpty($desc)) { continue }

            # some AC reads these undocumented values
            Set-ItemProperty -Path $sub.PSPath -Name "UserModeDriverGUID" -Value (Random-GUID) -ErrorAction SilentlyContinue
            Write-Host "  [+] GPU $desc - UserModeDriverGUID spoofed" -ForegroundColor Green
        } catch {}
    }
}

# ==================== 10. RAM SERIAL (limited) ====================
Write-Host ""
Write-Host "--- RAM SERIAL ---" -ForegroundColor Cyan
Write-Host "  [i] RAM seri numaralari SPD chip'te - registry'den degistirilemez." -ForegroundColor DarkGray
Write-Host "  [i] Vanguard genelde RAM serial okumaz, ama WMI cache temizlenecek." -ForegroundColor DarkGray

# clear WMI repository cache (forces re-enumeration)
try {
    Stop-Service winmgmt -Force -ErrorAction SilentlyContinue
    Start-Sleep -Seconds 1
    Start-Service winmgmt -ErrorAction SilentlyContinue
    Write-Host "  [+] WMI service yeniden baslatildi" -ForegroundColor Green
} catch {
    Write-Host "  [-] WMI restart basarisiz" -ForegroundColor DarkGray
}

# ==================== SAVE SPOOFED VALUES ====================
Write-Host ""
Write-Host "--- SPOOF LOG ---" -ForegroundColor Cyan

$logFile = Join-Path $PSScriptRoot "spoofed_values.txt"
@(
    "=== SPOOFED VALUES - $(Get-Date) ==="
    "DiskSerial   = $spoofDiskSerial"
    "MAC          = $spoofMAC"
    "MachineGuid  = $spoofMachineGuid"
    "ComputerName = $spoofComputerName"
    "ProductId    = $spoofProductId"
    "BuildGUID    = $spoofBuildGUID"
    "HwProfileGuid= $spoofHwProfileGuid"
    "InstallDate  = $spoofInstallDate"
) | Out-File $logFile -Encoding UTF8

Write-Host "  [+] Degerler kaydedildi: $logFile" -ForegroundColor Green
Write-Host ""
Write-Host "=== SPOOF TAMAMLANDI ===" -ForegroundColor Green
Write-Host "  Restart sonrasi aktif olacak." -ForegroundColor Yellow
Write-Host ""
