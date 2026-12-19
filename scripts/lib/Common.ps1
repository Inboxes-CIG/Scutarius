# Shared helpers for the fw01 VirtualBox automation scripts.
# Dot-sourced by build-vm.ps1 / provision.ps1 / verify.ps1 / start-stop.ps1

$ErrorActionPreference = "Stop"

# Common.ps1 lives in <repo>\scripts\lib - two levels up is the repo root.
$script:RepoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$script:VBox = "C:\Program Files\Oracle\VirtualBox\VBoxManage.exe"
$script:VmName = "fw01"
$script:VmFolder = Join-Path $script:RepoRoot "vm\cache\fw01"
$script:IsoPath = Join-Path $script:RepoRoot "vm\cache\ubuntu-26.04.1-live-server-amd64.iso"
$script:IsoSha256 = "cc8a95cde20f6ced61a322420de00f10cc3c90ced545daa46cb9c1a117f1d927"
$script:SeedIso = Join-Path $script:RepoRoot "vm\cache\seed.iso"
$script:LanIp = "192.168.56.10"
# NOTE: Ubuntu reserves the username "admin" - the Linux account is "fwadmin".
$script:SshUser = "fwadmin"
$script:SshKey = Join-Path $script:RepoRoot "vm\keys\id_ed25519"
$script:KnownHosts = Join-Path $env:TEMP "fw01_known_hosts"
$script:HostOnlyAdapter = "VirtualBox Host-Only Ethernet Adapter"
$script:MacWan = "080027AA0001"
$script:MacLan = "080027AA0002"

function Write-Step {
    param([string]$Message)
    Write-Host ""
    Write-Host ("==> " + $Message) -ForegroundColor Cyan
}

function Write-Ok {
    param([string]$Message)
    Write-Host ("    OK  " + $Message) -ForegroundColor Green
}

function Write-Warn2 {
    param([string]$Message)
    Write-Host ("    !!  " + $Message) -ForegroundColor Yellow
}

function Assert-Command {
    param([string]$Name, [string]$Hint)
    if (-not (Get-Command $Name -ErrorAction SilentlyContinue)) {
        throw "Required command '$Name' not found. $Hint"
    }
}

function Invoke-Native {
    <# Run a native command live (stdout/stderr visible) without letting
       PowerShell 5.1 turn native stderr into a terminating error. #>
    param(
        [Parameter(Mandatory = $true)][string]$FilePath,
        [Parameter(ValueFromRemainingArguments = $true)][string[]]$Arguments
    )
    $old = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        # 2>&1 turns native stderr into normal output instead of PowerShell
        # error records (which would otherwise make the script exit 1).
        & $FilePath @Arguments 2>&1
        $code = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $old
    }
    if ($code -ne 0) {
        throw ("{0} failed (exit {1}): {2}" -f $FilePath, $code, ($Arguments -join " "))
    }
}

function Invoke-VBox {
    param([Parameter(ValueFromRemainingArguments = $true)][string[]]$VBoxArgs)
    Invoke-Native -FilePath $script:VBox -Arguments $VBoxArgs
}

function Test-VmRegistered {
    $vms = & $script:VBox list vms
    return [bool]($vms -match ('"' + [regex]::Escape($script:VmName) + '"'))
}

function Get-SshBaseArgs {
    return @(
        "-i", $script:SshKey,
        "-o", "StrictHostKeyChecking=no",
        "-o", "UserKnownHostsFile=$script:KnownHosts",
        "-o", "ConnectTimeout=10",
        "-o", "LogLevel=ERROR",
        "-o", "ServerAliveInterval=15"
    )
}

function Invoke-Ssh {
    param([Parameter(Mandatory = $true)][string[]]$RemoteArgs)
    $sshArgs = Get-SshBaseArgs
    $target = "$script:SshUser@$script:LanIp"
    Invoke-Native -FilePath "ssh" -Arguments ($sshArgs + @($target) + $RemoteArgs)
}

function Test-Ssh {
    param([int]$ConnectTimeout = 5)
    $sshArgs = @(
        "-i", $script:SshKey,
        "-o", "StrictHostKeyChecking=no",
        "-o", "UserKnownHostsFile=$script:KnownHosts",
        "-o", "BatchMode=yes",
        "-o", "ConnectTimeout=$ConnectTimeout",
        "-o", "LogLevel=ERROR"
    )
    $old = $ErrorActionPreference
    $ErrorActionPreference = "SilentlyContinue"
    try {
        & ssh @sshArgs "$script:SshUser@$script:LanIp" "true" *> $null
        $code = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $old
    }
    return ($code -eq 0)
}

function Wait-VmSsh {
    param([int]$TimeoutMinutes = 25)
    $deadline = (Get-Date).AddMinutes($TimeoutMinutes)
    $lastReport = Get-Date
    while ((Get-Date) -lt $deadline) {
        if (Test-Ssh) { return $true }
        if (((Get-Date) - $lastReport).TotalSeconds -ge 30) {
            $left = [math]::Round(($deadline - (Get-Date)).TotalMinutes, 1)
            Write-Host ("    ... waiting for SSH on {0} ({1} min left)" -f $script:LanIp, $left) -ForegroundColor DarkGray
            $lastReport = Get-Date
        }
        Start-Sleep -Seconds 5
    }
    return $false
}

function Save-VmScreenshot {
    param([string]$Path)
    try {
        Invoke-VBox controlvm $script:VmName screenshotpng $Path | Out-Null
        Write-Warn2 "Screenshot saved: $Path"
    } catch {
        Write-Warn2 "Could not take screenshot: $($_.Exception.Message)"
    }
}

function Send-ToVm {
    param(
        [Parameter(Mandatory = $true)][string]$LocalPath,
        [Parameter(Mandatory = $true)][string]$RemotePath
    )
    $scpArgs = Get-SshBaseArgs
    Invoke-Native -FilePath "scp" -Arguments ($scpArgs + @($LocalPath, "$script:SshUser@$script:LanIp`:$RemotePath"))
}
