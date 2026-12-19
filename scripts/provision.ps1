#Requires -Version 5.1
<#
.SYNOPSIS
    Kopiert das Provisioning-Bundle in die VM und fuehrt install.sh aus.
#>
[CmdletBinding()]
param()

$ErrorActionPreference = "Stop"
. (Join-Path $PSScriptRoot "lib\Common.ps1")

$started = Get-Date

Write-Step "Verbindung pruefen"
if (-not (Test-Ssh)) { throw "VM nicht erreichbar. Laeuft 'fw01'? Ggf. .\scripts\start-vm.ps1 ausfuehren." }
Write-Ok "SSH zu $($script:SshUser)@$($script:LanIp)"

Write-Step "Auf cloud-init warten"
try {
    Invoke-Ssh @("cloud-init status --wait 2>/dev/null || true")
    Write-Ok "cloud-init abgeschlossen"
} catch {
    Write-Warn2 "cloud-init-Status nicht ermittelbar - fahre trotzdem fort"
}

$bundle = Join-Path $script:RepoRoot "vm\cache\provision.tar.gz"
Write-Step "Bundle packen"
if (Test-Path $bundle) { Remove-Item $bundle -Force }
& tar.exe -czf $bundle --exclude=__pycache__ --exclude=*.pyc -C $script:RepoRoot provision webgui
if ($LASTEXITCODE -ne 0) { throw "tar fehlgeschlagen (exit $LASTEXITCODE)" }
Write-Ok ("provision.tar.gz: {0:N0} KB" -f ((Get-Item $bundle).Length / 1KB))

Write-Step "Bundle in die VM kopieren"
Send-ToVm -LocalPath $bundle -RemotePath "/tmp/fw-provision.tar.gz"
Write-Ok "kopiert nach /tmp/fw-provision.tar.gz"

Write-Step "Provisioning starten (dauert 5-15 Minuten)"
Write-Host "    Pakete: nftables, Suricata (IPS), strongSwan, WireGuard, OpenConnect, WebGUI" -ForegroundColor Gray
$cmd = "sudo rm -rf /opt/fw-install && sudo mkdir -p /opt/fw-install && sudo tar -xzf /tmp/fw-provision.tar.gz -C /opt/fw-install && sudo bash /opt/fw-install/provision/install.sh"
Invoke-Ssh @($cmd)

Write-Ok ("Provisioning beendet nach {0:N1} min" -f ((Get-Date) - $started).TotalMinutes)

Write-Host ""
Write-Host "Naechster Schritt:" -ForegroundColor Cyan
Write-Host "    .\scripts\verify.ps1" -ForegroundColor White
Write-Host ""
exit 0
