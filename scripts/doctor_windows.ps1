[CmdletBinding()]
param(
    [string]$ConfigPath = ""
)

$ErrorActionPreference = "Stop"

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RootDir = (Resolve-Path (Join-Path $ScriptDir "..")).Path
if ([string]::IsNullOrWhiteSpace($ConfigPath)) {
    $UserConfig = if ($env:APPDATA) { Join-Path $env:APPDATA "Skydiving\skydiving.toml" } else { "" }
    if ($UserConfig -and (Test-Path $UserConfig)) {
        $FullConfig = $UserConfig
    } else {
        $FullConfig = Join-Path $RootDir "config\skydiving.example.toml"
    }
} else {
    $FullConfig = if ([System.IO.Path]::IsPathRooted($ConfigPath)) { $ConfigPath } else { Join-Path $RootDir $ConfigPath }
}
$env:PYTHONPATH = if ($env:PYTHONPATH) { "$RootDir\src;$env:PYTHONPATH" } else { "$RootDir\src" }

$python = Get-Command python -ErrorAction SilentlyContinue
if (-not $python) {
    $python = Get-Command py -ErrorAction SilentlyContinue
}
if (-not $python) {
    throw "Python 3.11+ not found in PATH."
}

Write-Host "==> Skydiving Windows Diagnostics"
Write-Host ("OS Version: " + [System.Environment]::OSVersion.VersionString)
Write-Host ("Config Path: " + $FullConfig)
Write-Host ("Hosts Path: " + (Join-Path $env:SystemRoot "System32\drivers\etc\hosts"))
& $python.Source -m skydiving --config $FullConfig doctor --platform win32
