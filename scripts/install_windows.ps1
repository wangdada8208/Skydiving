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

function Test-IsAdmin {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

Write-Host "==> Checking Python runtime"
$python = Get-Command python -ErrorAction SilentlyContinue
if (-not $python) {
    $python = Get-Command py -ErrorAction SilentlyContinue
}
if (-not $python) {
    throw "Python 3.11+ not found in PATH."
}
& $python.Source --version

Write-Host "==> Validating config: $FullConfig"
& $python.Source -m skydiving --config $FullConfig config validate

Write-Host "==> Running diagnostics (skydiving doctor --platform win32)"
& $python.Source -m skydiving --config $FullConfig doctor --platform win32

Write-Host "==> Planned Windows route & proxy commands (dry-run)"
& $python.Source -m skydiving --config $FullConfig routes --platform win32 plan

Write-Host "==> Planned Root CA trust commands (scope=$CaScope, dry-run)"
& $python.Source -m skydiving --config $FullConfig ca-commands --platform win32 --scope $CaScope

if (-not $Apply) {
    Write-Host "==> Dry-run complete. Re-run with -Apply to initialize local directories."
    Write-Host "==> Note: hosts, netsh portproxy/firewall, ipconfig /flushdns, and certutil are NOT auto-executed."
    exit 0
}

$DataRoot = Join-Path $env:LOCALAPPDATA "Skydiving"
$Dirs = @(
    (Join-Path $DataRoot "state"),
    (Join-Path $DataRoot "logs\traces"),
    (Join-Path $DataRoot "certs")
)
foreach ($d in $Dirs) {
    if ($PSCmdlet.ShouldProcess($d, "Create directory")) {
        New-Item -ItemType Directory -Force -Path $d | Out-Null
    }
}

if (-not (Test-IsAdmin)) {
    Write-Warning "Not running as Administrator. Hosts edits, netsh portproxy/firewall rules, and machine-scope certutil require an elevated PowerShell prompt."
}

Write-Host "==> Initialized Skydiving Windows data directories under $DataRoot"
Write-Host "==> Tip: Launch the Control Panel anytime with scripts\Skydiving.cmd (or python -m skydiving)."
Write-Host "==> Review planned commands above before applying hosts/netsh/certutil changes manually."
