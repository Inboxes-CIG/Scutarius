#Requires -Version 5.1
param([ValidateSet("start", "stop", "reset", "status")][string]$Action = "status")

$ErrorActionPreference = "Stop"
. (Join-Path $PSScriptRoot "lib\Common.ps1")

if (-not (Test-VmRegistered)) { throw "VM '$($script:VmName)' ist nicht registriert. Zuerst .\scripts\build-vm.ps1." }

switch ($Action) {
    "start" {
        Invoke-VBox startvm $script:VmName --type headless | Out-Null
        Write-Ok "VM gestartet - warte auf SSH ..."
        if (Wait-VmSsh -TimeoutMinutes 5) { Write-Ok "SSH erreichbar: $($script:LanIp)" }
        else { Write-Warn2 "SSH noch nicht erreichbar - Bootvorgang pruefen." }
    }
    "stop" {
        & $script:VBox controlvm $script:VmName acpipowerbutton | Out-Null
        Write-Ok "ACPI-Shutdown gesendet"
    }
    "reset" {
        Invoke-VBox controlvm $script:VmName reset | Out-Null
        Write-Ok "VM zurueckgesetzt"
    }
    "status" {
        $info = (Invoke-Native -FilePath $script:VBox -Arguments @("showvminfo", $script:VmName, "--machinereadable") | Out-String)
        $state = [regex]::Match($info, 'VMState="([^"]+)"').Groups[1].Value
        $memory = [regex]::Match($info, 'memory=(\d+)').Groups[1].Value
        $cpus = [regex]::Match($info, 'cpus=(\d+)').Groups[1].Value
        $ssh = Test-Ssh
        Write-Host ("VM      : {0}" -f $script:VmName)
        Write-Host ("Status  : {0}" -f $state)
        Write-Host ("Ressourcen: {0} vCPU / {1} MB" -f $cpus, $memory)
        Write-Host ("LAN IP  : {0}" -f $script:LanIp)
        Write-Host ("SSH     : {0}" -f $(if ($ssh) { "erreichbar" } else { "nicht erreichbar" }))
        Write-Host ("GUI     : https://{0}:8443" -f $script:LanIp)
    }
}
