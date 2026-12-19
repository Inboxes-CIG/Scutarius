#Requires -Version 5.1
<#
.SYNOPSIS
    Entfernt die VM fw01 komplett (inkl. virtueller Festplatte).
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = "High")]
param(
    [switch]$Force
)

$ErrorActionPreference = "Stop"
. (Join-Path $PSScriptRoot "lib\Common.ps1")

if (-not (Test-VmRegistered)) {
    Write-Ok "VM '$($script:VmName)' ist nicht registriert - nichts zu tun."
    return
}

if (-not $Force) {
    $answer = Read-Host "VM '$($script:VmName)' inklusive 40-GB-Festplatte wirklich loeschen? (ja/NEIN)"
    if ($answer -ne "ja") { Write-Warn2 "Abgebrochen."; return }
}

Write-Step "VM stoppen"
try {
    Invoke-VBox controlvm $script:VmName poweroff | Out-Null
} catch {
    Write-Warn2 "Poweroff nicht noetig oder fehlgeschlagen: $($_.Exception.Message)"
}
Start-Sleep -Seconds 3

Write-Step "VM deregistrieren und loeschen"
Invoke-VBox unregistervm $script:VmName --delete
Write-Ok "VM entfernt"

$vmDir = Join-Path $script:VmFolder $script:VmName
if (Test-Path $vmDir) {
    Remove-Item -Recurse -Force $vmDir -ErrorAction SilentlyContinue
    Write-Ok "Verzeichnis entfernt: $vmDir"
}
if (Test-Path $script:KnownHosts) {
    Remove-Item -Force $script:KnownHosts -ErrorAction SilentlyContinue
    Write-Ok "Bekannte SSH-Hostkeys entfernt"
}
