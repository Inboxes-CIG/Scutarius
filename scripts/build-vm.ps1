#Requires -Version 5.1
<#
.SYNOPSIS
    Erstellt die Ubuntu-26.04-Firewall-VM "fw01" in VirtualBox (unattended).

.DESCRIPTION
    Laedt die Ubuntu-Server-ISO (falls noetig), prueft die SHA256-Summe,
    erzeugt ein cloud-init-Seed-ISO (Autoinstall) und legt die VM mit
    zwei Netzwerkkarten an: NAT (WAN) + Host-Only (LAN 192.168.56.10).

.PARAMETER SkipIsoCheck
    Ueberspringt die SHA256-Pruefung der ISO (schneller, unsicherer).

.PARAMETER TimeoutMinutes
    Maximale Wartezeit auf SSH nach dem Start (Standard: 25).

.EXAMPLE
    .\scripts\build-vm.ps1
#>
[CmdletBinding()]
param(
    [switch]$SkipIsoCheck,
    [int]$TimeoutMinutes = 25
)

$ErrorActionPreference = "Stop"
. (Join-Path $PSScriptRoot "lib\Common.ps1")

$started = Get-Date

Write-Step "Voraussetzungen pruefen"
if (-not (Test-Path $script:VBox)) { throw "VirtualBox nicht gefunden: $($script:VBox)" }
if (-not (Test-Path (Split-Path $script:SshKey))) { New-Item -ItemType Directory -Force -Path (Split-Path $script:SshKey) | Out-Null }
Assert-Command ssh "OpenSSH-Client fehlt (Windows-Feature 'OpenSSH Client')."
Assert-Command scp "OpenSSH-Client fehlt (Windows-Feature 'OpenSSH Client')."
Assert-Command py "Python 3 wird fuer den Seed-ISO-Build benoetigt (py launcher)."
Assert-Command tar "tar.exe fehlt."

if (Test-VmRegistered) {
    throw "VM '$($script:VmName)' ist bereits registriert. Zum Neuaufbau zuerst .\scripts\remove-vm.ps1 ausfuehren."
}

$hostOnly = (& $script:VBox list hostonlyifs | Out-String)
if ($hostOnly -notmatch [regex]::Escape($script:HostOnlyAdapter)) {
    throw "Host-Only-Adapter '$($script:HostOnlyAdapter)' fehlt. In VirtualBox unter Datei > Manager fuer virtuelle Medien anlegen (192.168.56.1/24)."
}
Write-Ok "VirtualBox $(& $script:VBox --version)"

# ---------------------------------------------------------------- ISO --------
Write-Step "Ubuntu-ISO bereitstellen"
if (-not (Test-Path $script:IsoPath)) {
    $url = "https://releases.ubuntu.com/26.04/ubuntu-26.04.1-live-server-amd64.iso"
    $cache = Split-Path $script:IsoPath
    if (-not (Test-Path $cache)) { New-Item -ItemType Directory -Force -Path $cache | Out-Null }
    Write-Host "    Download: $url"
    Invoke-Native -FilePath "curl.exe" -Arguments @(
        "-L", "--fail", "--retry", "5", "--retry-delay", "5", "-C", "-", "-o", $script:IsoPath, $url
    )
}
$isoItem = Get-Item $script:IsoPath
Write-Ok ("ISO vorhanden: {0:N0} MB" -f ($isoItem.Length / 1MB))

if (-not $SkipIsoCheck) {
    Write-Host "    Pruefe SHA256 (dauert ~10 s) ..."
    $hash = (Get-FileHash $script:IsoPath -Algorithm SHA256).Hash.ToLower()
    if ($hash -ne $script:IsoSha256) {
        throw "ISO-Pruefsumme stimmt nicht. Datei loeschen und erneut herunterladen.`n  erwartet: $($script:IsoSha256)`n  erhalten: $hash"
    }
    Write-Ok "SHA256 korrekt"
} else {
    Write-Warn2 "SHA256-Pruefung uebersprungen"
}

# ----------------------------------------------------------- SSH key --------
Write-Step "SSH-Schluessel fuer die VM"
if (-not (Test-Path $script:SshKey)) {
    Invoke-Native -FilePath "ssh-keygen" -Arguments @(
        "-q", "-t", "ed25519", "-f", $script:SshKey, "-N", '""', "-C", "fw01-fwadmin"
    )
    Write-Ok "Neuer Schluessel: $($script:SshKey)"
} else {
    Write-Ok "Vorhandener Schluessel wird verwendet"
}
$pubKey = (Get-Content "$($script:SshKey).pub" -Raw).Trim()
if (-not $pubKey.StartsWith("ssh-ed25519")) { throw "Oeffentlicher Schluessel ungueltig: $($script:SshKey).pub" }

# --------------------------------------------------------- Autoinstall ------
Write-Step "Autoinstall-Konfiguration erzeugen"
$tpl = Get-Content (Join-Path $script:RepoRoot "vm\autoinstall\user-data.tpl") -Raw
$macWanColon = ($script:MacWan -replace '(..)(?=.)', '$1:').ToLower()
$macLanColon = ($script:MacLan -replace '(..)(?=.)', '$1:').ToLower()
$rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
$bytes = New-Object byte[] 18
$rng.GetBytes($bytes)
$rng.Dispose()
$vmPassword = -join ($bytes | ForEach-Object { $_.ToString("x2") })
$vmPasswordPath = Join-Path (Split-Path $script:SshKey) "fw01-password.txt"
[System.IO.File]::WriteAllText($vmPasswordPath, "$vmPassword`n", (New-Object System.Text.UTF8Encoding($false)))
$userData = $tpl.Replace("__SSH_PUBKEY__", $pubKey).Replace("__MAC_WAN__", $macWanColon).Replace("__MAC_LAN__", $macLanColon).Replace("__VM_PASSWORD__", $vmPassword)
$userDataPath = Join-Path $script:RepoRoot "vm\autoinstall\user-data"
[System.IO.File]::WriteAllText($userDataPath, $userData, (New-Object System.Text.UTF8Encoding($false)))
Write-Ok "user-data geschrieben (WAN-MAC $macWanColon, LAN-MAC $macLanColon, Zufallspasswort in $vmPasswordPath)"

Write-Host "    Baue Seed-ISO ..."
Invoke-Native -FilePath "py" -Arguments @(
    (Join-Path $script:RepoRoot "scripts\make-seed.py"), (Split-Path $userDataPath), $script:SeedIso
)
Write-Ok "Seed-ISO: $($script:SeedIso)"

# --------------------------------------------------------------- VM ---------
Write-Step "VM '$($script:VmName)' anlegen"
if (-not (Test-Path $script:VmFolder)) { New-Item -ItemType Directory -Force -Path $script:VmFolder | Out-Null }

Invoke-VBox createvm --name $script:VmName --ostype Ubuntu_64 --basefolder $script:VmFolder --register
$vmDir = Join-Path $script:VmFolder $script:VmName

Invoke-VBox modifyvm $script:VmName `
    --memory 4096 --cpus 4 --ioapic on --rtcuseutc on `
    --firmware bios --boot1 disk --boot2 dvd --boot3 none --boot4 none `
    --graphicscontroller vmsvga --vram 16 --accelerate-3d off `
    --audio-driver none --clipboard-mode disabled --draganddrop disabled `
    --nic1 nat --nic-type1 82540EM --mac-address1 $script:MacWan `
    --nic2 hostonly --host-only-adapter2 $script:HostOnlyAdapter --nic-type2 82540EM --mac-address2 $script:MacLan `
    --nested-hw-virt off

Invoke-VBox createmedium disk --filename (Join-Path $vmDir "fw01.vdi") --size 40960 --format VDI
Invoke-VBox storagectl $script:VmName --name "SATA" --add sata --controller IntelAhci --portcount 4 --bootable on
Invoke-VBox storageattach $script:VmName --storagectl "SATA" --port 0 --device 0 --type hdd --medium (Join-Path $vmDir "fw01.vdi")
Invoke-VBox storageattach $script:VmName --storagectl "SATA" --port 1 --device 0 --type dvddrive --medium $script:IsoPath
Invoke-VBox storageattach $script:VmName --storagectl "SATA" --port 2 --device 0 --type dvddrive --medium $script:SeedIso

Write-Ok "4 vCPU / 4096 MB / 40 GB, NAT + Host-Only"

# --------------------------------------------------------------- Start ------
Write-Step "VM starten (headless)"
Invoke-VBox startvm $script:VmName --type headless | Out-Null
Write-Ok "gestartet - Autoinstall laeuft jetzt (~8-12 Minuten)"

# Subiquity asks "Continue with autoinstall? (yes|no)" unless the kernel
# command line contains "autoinstall" (safety prompt). We answer it over the
# virtual keyboard. The installer console uses the German keymap (layout: de),
# so the physical key at scancode 0x2c produces "y"; attempts alternate
# between the German and US mappings to be layout independent.
function Send-AutoinstallYes {
    param([int]$Attempt)
    try {
       Invoke-Native -FilePath $script:VBox -Arguments @(
            "controlvm", $script:VmName, "keyboardputscancode", "1d", "16", "96", "9d"
        ) | Out-Null
        Start-Sleep -Milliseconds 250
        if ($Attempt % 2 -eq 1) {
            Invoke-Native -FilePath $script:VBox -Arguments @(
                "controlvm", $script:VmName, "keyboardputscancode", "2c", "ac"
            ) | Out-Null
            Start-Sleep -Milliseconds 250
            Invoke-Native -FilePath $script:VBox -Arguments @(
                "controlvm", $script:VmName, "keyboardputstring", "es"
            ) | Out-Null
        } else {
            Invoke-Native -FilePath $script:VBox -Arguments @(
                "controlvm", $script:VmName, "keyboardputstring", "yes"
            ) | Out-Null
        }
        Start-Sleep -Milliseconds 500
        Invoke-Native -FilePath $script:VBox -Arguments @(
            "controlvm", $script:VmName, "keyboardputscancode", "1c", "9c"
        ) | Out-Null
    } catch {
        Write-Warn2 "Autoinstall-Bestaetigung konnte nicht gesendet werden: $($_.Exception.Message)"
    }
}

Write-Host "    Beantworte die Autoinstall-Rueckfrage automatisch ..." -ForegroundColor Gray
$approveUntil = (Get-Date).AddMinutes(12)
$attempt = 0
while ((Get-Date) -lt $approveUntil) {
    if (Test-Ssh) { break }
    $attempt++
    Send-AutoinstallYes -Attempt $attempt
    Start-Sleep -Seconds 20
}

Write-Host ""
Write-Host "    Warte auf SSH auf $($script:LanIp) ..." -ForegroundColor Gray
$up = Wait-VmSsh -TimeoutMinutes $TimeoutMinutes
if (-not $up) {
    Save-VmScreenshot (Join-Path $script:RepoRoot "vm\cache\fw01-failure.png")
    throw "SSH nach $TimeoutMinutes Minuten nicht erreichbar. Screenshot und VM-Konsole pruefen."
}

$hostname = (Invoke-Ssh @("hostname"))
Write-Ok "SSH erreichbar, Hostname: $hostname"
Write-Ok ("Gesamtdauer: {0:N1} min" -f ((Get-Date) - $started).TotalMinutes)

Write-Host ""
Write-Host "Naechster Schritt:" -ForegroundColor Cyan
Write-Host "    .\scripts\provision.ps1" -ForegroundColor White
exit 0
