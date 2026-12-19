#Requires -Version 5.1
<#
.SYNOPSIS
    Prueft die laufende Firewall-VM (Dienste, Regeln, VPN, WebGUI).
#>
[CmdletBinding()]
param()

$ErrorActionPreference = "Stop"
. (Join-Path $PSScriptRoot "lib\Common.ps1")

$allOk = $true

Write-Step "Erreichbarkeit"
if (-not (Test-Ssh)) { throw "VM nicht erreichbar. .\scripts\vm.ps1 start" }
Write-Ok "SSH erreichbar"

Write-Step "Selbsttest in der VM"
try {
    Invoke-Ssh @("sudo bash /opt/fw-install/provision/verify.sh")
} catch {
    $allOk = $false
    Write-Warn2 "Der Selbsttest meldet Fehler - Details siehe FAIL-Zeilen oben."
}

Write-Step "WebGUI vom Windows-Host"
$gui = & curl.exe -k -s -o NUL -w "%{http_code}" --max-time 15 "https://$($script:LanIp):8443/login"
if ($gui -eq "200") {
    Write-Ok "GUI antwortet (HTTP 200): https://$($script:LanIp):8443"
} else {
    $allOk = $false
    Write-Warn2 "GUI antwortet mit HTTP $gui - Log pruefen: ssh -i $($script:SshKey) $($script:SshUser)@$($script:LanIp) 'sudo journalctl -u scutarius -n 50'"
}

Write-Host ""
Write-Host "WebGUI : https://$($script:LanIp):8443  (Benutzer admin, Passwort aus Provisioning)" -ForegroundColor Cyan
Write-Host "SSH    : ssh -i $($script:SshKey) $($script:SshUser)@$($script:LanIp)" -ForegroundColor Cyan
Write-Host ""
if ($allOk) { exit 0 } else { exit 1 }
