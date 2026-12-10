# checker.ps1 - Full HWID dump + composite hash
# cut by lil bro

$allSerials = @()

function Log($label, $value) {
    if ([string]::IsNullOrWhiteSpace($value)) { $value = "(bos)" }
    Write-Host "  $label : $value"
    $script:allSerials += "$label=$value"
}

function Section($name) {
    Write-Host ""
    Write-Host "--- $name ---" -ForegroundColor Cyan
}

# ==================== DISK ====================
Section "DISK / SSD / NVME"
try {
    $disks = Get-CimInstance Win32_DiskDrive
    foreach ($d in $disks) {
        Log "Disk Model"      $d.Model
        Log "Disk Serial"     $d.SerialNumber.Trim()
        Log "Disk InterfaceType" $d.InterfaceType
        Log "Disk PNPDeviceID"   $d.PNPDeviceID
        Log "Disk FirmwareRev"   $d.FirmwareRevision
        Write-Host ""
    }
} catch { Write-Host "  [!] Disk bilgisi alinamadi: $_" }

# ==================== VOLUME ====================
Section "VOLUME SERIALS"
try {
    $vols = Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3'
    foreach ($v in $vols) {
        Log "Volume $($v.DeviceID) Serial" $v.VolumeSerialNumber
    }
} catch { Write-Host "  [!] Volume bilgisi alinamadi: $_" }

# ==================== CPU ====================
Section "CPU"
try {
    $cpu = Get-CimInstance Win32_Processor
    Log "CPU Name"        $cpu.Name
    Log "CPU ProcessorId" $cpu.ProcessorId
    Log "CPU UniqueId"    $cpu.UniqueId
} catch { Write-Host "  [!] CPU bilgisi alinamadi: $_" }

# ==================== BIOS / SMBIOS ====================
Section "BIOS / SMBIOS"
try {
    $bios = Get-CimInstance Win32_BIOS
    Log "BIOS Serial"     $bios.SerialNumber
    Log "BIOS Version"    $bios.SMBIOSBIOSVersion
    Log "BIOS Manufacturer" $bios.Manufacturer
} catch { Write-Host "  [!] BIOS bilgisi alinamadi: $_" }

# ==================== MOTHERBOARD ====================
Section "MOTHERBOARD"
try {
    $mb = Get-CimInstance Win32_BaseBoard
    Log "Board Serial"    $mb.SerialNumber
    Log "Board Product"   $mb.Product
    Log "Board Manufacturer" $mb.Manufacturer
} catch { Write-Host "  [!] Motherboard bilgisi alinamadi: $_" }

# ==================== SYSTEM UUID ====================
Section "SYSTEM"
try {
    $sys = Get-CimInstance Win32_ComputerSystemProduct
    Log "System UUID"     $sys.UUID
    Log "System Name"     $sys.Name
    Log "System Vendor"   $sys.Vendor
} catch { Write-Host "  [!] System bilgisi alinamadi: $_" }

# ==================== TPM ====================
Section "TPM"
try {
    $tpm = Get-CimInstance -Namespace "root/cimv2/Security/MicrosoftTpm" -ClassName Win32_Tpm -ErrorAction Stop
    Log "TPM Manufacturer"    $tpm.ManufacturerIdTxt
    Log "TPM ManufacturerVer" $tpm.ManufacturerVersion
    Log "TPM SpecVersion"     $tpm.SpecVersion
    Log "TPM IsActivated"     $tpm.IsActivated_InitialValue
    Log "TPM IsEnabled"       $tpm.IsEnabled_InitialValue
    # EK public key hash
    try {
        $ekInfo = Get-TpmEndorsementKeyInfo -Hash "Sha256" -ErrorAction Stop
        Log "TPM EK Hash (SHA256)" $ekInfo.PublicKeyHash
    } catch {
        Log "TPM EK Hash" "(erisilemedi - admin gerekli)"
    }
} catch {
    Write-Host "  [!] TPM bilgisi alinamadi (admin olarak calistirin) ..."
}

# ==================== MONITOR ====================
Section "MONITOR / EKRAN"
try {
    $monitors = Get-CimInstance -Namespace "root/wmi" -ClassName WmiMonitorID -ErrorAction Stop
    foreach ($mon in $monitors) {
        $name   = ($mon.UserFriendlyName | Where-Object {$_ -ne 0} | ForEach-Object {[char]$_}) -join ''
        $serial = ($mon.SerialNumberID   | Where-Object {$_ -ne 0} | ForEach-Object {[char]$_}) -join ''
        $mfr    = ($mon.ManufacturerName | Where-Object {$_ -ne 0} | ForEach-Object {[char]$_}) -join ''
        $prodCode = ($mon.ProductCodeID  | Where-Object {$_ -ne 0} | ForEach-Object {[char]$_}) -join ''

        Log "Monitor Name"    $name
        Log "Monitor Serial"  $serial
        Log "Monitor Mfr"     $mfr
        Log "Monitor Product" $prodCode
        Log "Monitor Year"    $mon.YearOfManufacture
        Log "Monitor InstanceName" $mon.InstanceName
        Write-Host ""
    }

    # EDID raw dump
    $edids = Get-CimInstance -Namespace "root/wmi" -ClassName WmiMonitorRawEDIDV1Block -ErrorAction SilentlyContinue
    foreach ($e in $edids) {
        if ($e.BlockId -eq 0) {
            $hex = ($e.BlockContent | ForEach-Object { $_.ToString("X2") }) -join ''
            Log "Monitor EDID Block0 (hex)" $hex
        }
    }
} catch {
    # fallback - registry EDID
    Write-Host "  WMI monitor bilgisi yok, registry'den okuyorum..."
    try {
        $dispKey = "HKLM:\SYSTEM\CurrentControlSet\Enum\DISPLAY"
        $monitors2 = Get-ChildItem $dispKey -ErrorAction Stop
        foreach ($m in $monitors2) {
            $instances = Get-ChildItem $m.PSPath -ErrorAction SilentlyContinue
            foreach ($inst in $instances) {
                $dp = Join-Path $inst.PSPath "Device Parameters"
                if (Test-Path $dp) {
                    $edid = (Get-ItemProperty $dp -Name EDID -ErrorAction SilentlyContinue).EDID
                    if ($edid) {
                        $hex = ($edid | ForEach-Object { $_.ToString("X2") }) -join ''
                        Log "Monitor EDID (registry)" $hex.Substring(0, [Math]::Min(80, $hex.Length)) + "..."
                        Log "Monitor RegPath" $inst.PSPath
                    }
                }
            }
        }
    } catch { Write-Host "  [!] Monitor bilgisi alinamadi: $_" }
}

# ==================== GPU ====================
Section "GPU / EKRAN KARTI"
try {
    $gpus = Get-CimInstance Win32_VideoController
    foreach ($g in $gpus) {
        Log "GPU Name"        $g.Name
        Log "GPU PNPDeviceID" $g.PNPDeviceID
        Log "GPU DriverVer"   $g.DriverVersion
        Log "GPU AdapterRAM"  "$([math]::Round($g.AdapterRAM / 1GB, 1)) GB"
        Write-Host ""
    }
} catch { Write-Host "  [!] GPU bilgisi alinamadi: $_" }

# ==================== RAM ====================
Section "RAM"
try {
    $rams = Get-CimInstance Win32_PhysicalMemory
    foreach ($r in $rams) {
        Log "RAM Serial"       $r.SerialNumber
        Log "RAM PartNumber"   $r.PartNumber.Trim()
        Log "RAM Manufacturer" $r.Manufacturer
        Log "RAM Capacity"     "$([math]::Round($r.Capacity / 1GB, 1)) GB"
        Log "RAM DeviceLocator" $r.DeviceLocator
        Write-Host ""
    }
} catch { Write-Host "  [!] RAM bilgisi alinamadi: $_" }

# ==================== NETWORK / MAC ====================
Section "NETWORK / MAC"
try {
    $nics = Get-CimInstance Win32_NetworkAdapter -Filter "MACAddress IS NOT NULL AND PhysicalAdapter=True"
    foreach ($n in $nics) {
        Log "NIC Name"       $n.Name
        Log "NIC MAC"        $n.MACAddress
        Log "NIC PNPDevice"  $n.PNPDeviceID
        Log "NIC GUID"       $n.GUID
        Write-Host ""
    }
} catch { Write-Host "  [!] Network bilgisi alinamadi: $_" }

# ==================== WINDOWS IDs ====================
Section "WINDOWS IDENTIFIERS"
try {
    $mg = (Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Cryptography" -Name MachineGuid).MachineGuid
    Log "MachineGuid" $mg
} catch { Log "MachineGuid" "(okunamadi)" }

try {
    $wnt = Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion"
    Log "ProductId"    $wnt.ProductId
    Log "InstallDate"  ([DateTimeOffset]::FromUnixTimeSeconds($wnt.InstallDate).DateTime.ToString("yyyy-MM-dd HH:mm:ss"))
    Log "BuildGUID"    $wnt.BuildGUID
    Log "DisplayVersion" $wnt.DisplayVersion
    Log "EditionID"    $wnt.EditionID
} catch { Write-Host "  [!] Windows bilgisi alinamadi: $_" }

Log "ComputerName" $env:COMPUTERNAME
Log "UserName"     $env:USERNAME

# ==================== HWID PROFILE PATH ====================
Section "HWID PROFILE REGISTRY"
try {
    $hwProfile = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\IDConfigDB\Hardware Profiles\0001" -ErrorAction Stop)
    Log "HwProfileGuid" $hwProfile.HwProfileGuid
} catch { Log "HwProfileGuid" "(okunamadi)" }

# ==================== EFI VARIABLES ====================
Section "EFI"
try {
    $efiVars = Get-CimInstance -Namespace "root/wmi" -ClassName MSSmBios_RawSMBiosTables -ErrorAction Stop
    Log "SMBIOS Raw Size" "$($efiVars.Size) bytes"
} catch { Log "EFI/SMBIOS" "(erisilemedi)" }

# ==================== COMPOSITE HASH ====================
Section "COMPOSITE HWID HASH"
$raw = $allSerials -join "|"
$sha = [System.Security.Cryptography.SHA256]::Create()
$hash = ($sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($raw)) | ForEach-Object { $_.ToString("x2") }) -join ''
Write-Host ""
Write-Host "  RAW STRING (ilk 200 char):" -ForegroundColor Yellow
Write-Host "  $($raw.Substring(0, [Math]::Min(200, $raw.Length)))..."
Write-Host ""
Write-Host "  HWID HASH (SHA256): $hash" -ForegroundColor Green
Write-Host ""

# save to file
$outFile = Join-Path $PSScriptRoot "hwid_dump.txt"
$allSerials | Out-File $outFile -Encoding UTF8
"HWID_HASH=$hash" | Out-File $outFile -Append -Encoding UTF8
Write-Host "  Dump kaydedildi: $outFile" -ForegroundColor DarkGray
