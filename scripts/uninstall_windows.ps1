[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [string]$ConfigPath = "config\skydiving.example.toml",
    [switch]$Apply,
    [ValidateSet("user", "machine")]
    [string]$CaScope = "user"
)

$ErrorActionPreference = "Stop"

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RootDir = Resolve-Path (Join-Path $ScriptDir "..")
$FullConfig = if ([System.IO.Path]::IsPathRooted($ConfigPath)) { $ConfigPath } else { Join-Path $RootDir $ConfigPath }
$env:PYTHONPATH = if ($env:PYTHONPATH) { "$RootDir\src;$env:PYTHONPATH" } else { "$RootDir\src" }

$python = Get-Command python -ErrorAction SilentlyContinue
if (-not $python) {
    $python = Get-Command py -ErrorAction SilentlyContinue
}
if (-not $python) {
    throw "Python 3.11+ not found in PATH."
}

if ($Apply -and $PSCmdlet.ShouldProcess($FullConfig, "Rollback Skydiving managed hosts snapshot")) {
    Write-Host "==> Rolling back managed hosts snapshot"
    & $python.Source -m skydiving --config $FullConfig routes --platform win32 rollback --apply
    Write-Host "==> Run manually in elevated PowerShell if you previously added proxy/firewall/CA rules:"
    Write-Host "    netsh interface portproxy delete v4tov4 listenaddress=127.0.0.1 listenport=443"
    Write-Host '    netsh advfirewall firewall delete rule name="Skydiving Loopback Bridge"'
    Write-Host "    ipconfig /flushdns"
} else {
    Write-Host "==> Rollback preview (dry-run)"
    & $python.Source -m skydiving --config $FullConfig routes --platform win32 rollback
    Write-Host "==> Root CA removal command preview (scope=$CaScope)"
    & $python.Source -m skydiving --config $FullConfig ca-commands --platform win32 --scope $CaScope
    Write-Host "==> Dry-run complete. Re-run with -Apply to restore the hosts snapshot."
}
