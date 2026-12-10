# backup.ps1 - Registry backup before spoof
# cut by lil bro

$backupDir = Join-Path $PSScriptRoot "backup_$(Get-Date -Format 'yyyyMMdd_HHmmss')"
New-Item -ItemType Directory -Path $backupDir -Force | Out-Null

$keys = @(
    "HKLM\SYSTEM\CurrentControlSet\Control\Class\{4D36E972-E325-11CE-BFC1-08002BE10318}"
    "HKLM\SYSTEM\CurrentControlSet\Control\Class\{4d36e967-e325-11ce-bfc1-08002be10318}"
    "HKLM\SYSTEM\CurrentControlSet\Enum\IDE"
    "HKLM\SYSTEM\CurrentControlSet\Enum\SCSI"
    "HKLM\SYSTEM\CurrentControlSet\Enum\NVME"
    "HKLM\SYSTEM\CurrentControlSet\Enum\DISPLAY"
    "HKLM\SOFTWARE\Microsoft\Cryptography"
    "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion"
    "HKLM\SYSTEM\CurrentControlSet\Control\ComputerName"
    "HKLM\SYSTEM\CurrentControlSet\Control\IDConfigDB"
    "HKLM\SYSTEM\MountedDevices"
)

$i = 0
foreach ($key in $keys) {
    $file = Join-Path $backupDir "backup_$i.reg"
    $proc = Start-Process "reg.exe" -ArgumentList "export `"$key`" `"$file`" /y" -NoNewWindow -Wait -PassThru
    if ($proc.ExitCode -eq 0) {
        Write-Host "  [+] Yedeklendi: $key"
    } else {
        Write-Host "  [-] Atlanildi:  $key"
    }
    $i++
}

# checker dump before spoof
Write-Host "  [+] Spoof oncesi HWID dump aliniyor..."
& "$PSScriptRoot\checker.ps1" *> (Join-Path $backupDir "hwid_before.txt")

Write-Host "  [+] Yedek klasoru: $backupDir"
