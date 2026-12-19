#Requires -Version 5.1
<#
.SYNOPSIS
    Fuegt der VM fw01 eine dritte Netzwerkkarte (DMZ, Internal Network) hinzu.

.DESCRIPTION
    Die VM wird bei Bedarf sauber heruntergefahren, NIC3 angelegt und die VM
    wieder gestartet. Die NIC erscheint im Gast als enp0sX und kann ueber die
    Interfaces-Seite als dmz0 konfiguriert werden.
#>
[CmdletBinding()]
param(
    [string]$Network = "dmz",
    [string]$Mac = "080027AA0003"
)

$ErrorActionPreference = "Stop"
. (Join-Path $PSScriptRoot "lib\Common.ps1")

if (-not (Test-VmRegistered)) { throw "VM '$($script:VmName)' ist nicht registriert." }

$info = (Invoke-Native -FilePath $script:VBox -Arguments @("showvminfo", $script:VmName, "--machinereadable") | Out-String)
$nic3 = [regex]::Match($info, 'nic3="([^"]*)"').Groups[1].Value
if ($nic3 -and $nic3 -ne "none") {
    Write-Ok "NIC3 ist bereits konfiguriert ($nic3)."
    exit 0
}

$state = [regex]::Match($info, 'VMState="([^"]+)"').Groups[1].Value
if ($state -eq "running") {
    Write-Step "VM sauber herunterfahren"
    Invoke-VBox controlvm $script:VmName acpipowerbutton | Out-Null
    $deadline = (Get-Date).AddMinutes(3)
    while ((Get-Date) -lt $deadline) {
        Start-Sleep -Seconds 3
        $info = (Invoke-Native -FilePath $script:VBox -Arguments @("showvminfo", $script:VmName, "--machinereadable") | Out-String)
        $state = [regex]::Match($info, 'VMState="([^"]+)"').Groups[1].Value
        if ($state -eq "poweroff" -or $state -eq "aborted") { break }
    }
    if ($state -ne "poweroff" -and $state -ne "aborted") {
        throw "VM ist nicht heruntergefahren (Status: $state)."
    }
    Write-Ok "VM ist aus"
}

Write-Step "NIC3 hinzufuegen ($Network, $Mac)"
Invoke-VBox modifyvm $script:VmName `
    --nic3 intnet --intnet3 $Network --nic-type3 82540EM --mac-address3 $Mac
Write-Ok "NIC3 konfiguriert"

Write-Step "VM starten"
Invoke-VBox startvm $script:VmName --type headless | Out-Null
if (Wait-VmSsh -TimeoutMinutes 5) {
    Write-Ok "SSH erreichbar"
    Write-Host ""
    Write-Host "Naechster Schritt: Interfaces-Seite oeffnen und 'dmz0' konfigurieren." -ForegroundColor Cyan
} else {
    Write-Warn2 "SSH noch nicht erreichbar - Bootvorgang pruefen."
}
exit 0
