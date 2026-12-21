Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing

$ErrorActionPreference = "Stop"
$script:TrayVersion = "0.3.16"
$script:HttpPort = 8765
$script:SvcProc = $null
$script:Quitting = $false

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RootDir = (Resolve-Path (Join-Path $ScriptDir "..")).Path
$DataDir = Join-Path $env:LOCALAPPDATA "Skydiving"
$CfgDir = if ($env:APPDATA) { Join-Path $env:APPDATA "Skydiving" } else { $DataDir }
$LogDir = Join-Path $DataDir "logs"
New-Item -ItemType Directory -Force -Path $CfgDir, $LogDir | Out-Null
$LogFile = Join-Path $LogDir "tray.log"
$PrefsFile = Join-Path $DataDir "prefs.json"
$ConfigPath = Join-Path $CfgDir "skydiving.toml"
$EnvPath = Join-Path $CfgDir ".env"

$script:State = [hashtable]::Synchronized(@{
    Running      = $false
    Routed       = $false
    CaExists     = $false
    CaTrusted    = $false
    Busy         = $false
    BusyText     = ""
    Provider     = ""
    PrimaryModel = ""
    HttpPort     = 8765
    LastError    = ""
    ProbeActive  = $false
    Initialized  = $false
})

$script:ActiveJobs = New-Object System.Collections.ArrayList
$script:Icons = @{}

function Write-TrayLog([string]$msg) {
    try {
        $ts = (Get-Date).ToUniversalTime().ToString("s") + "Z"
        Add-Content -Path $LogFile -Value "[$ts] $msg" -Encoding UTF8
    } catch {}
}

function Resolve-PythonExe {
    $cmd = Get-Command python -ErrorAction SilentlyContinue
    if (-not $cmd) {
        $cmd = Get-Command py -ErrorAction SilentlyContinue
    }
    if (-not $cmd) {
        throw "Python 3.11+ not found in PATH (checked 'python' and 'py')."
    }
    return $cmd.Source
}

function ConvertTo-PsSingleQuoted([string]$val) {
    return "'" + ($val -replace "'", "''") + "'"
}

function Get-ConfigArgs {
    if (Test-Path $ConfigPath) {
        return @("--config", $ConfigPath)
    }
    return @()
}

function Get-Language {
    if (Test-Path $PrefsFile) {
        try {
            $obj = Get-Content $PrefsFile -Raw -Encoding UTF8 | ConvertFrom-Json
            if ($obj.language -eq "zh" -or $obj.language -eq "en") { return $obj.language }
        } catch {}
    }
    if ((Get-UICulture).TwoLetterISOLanguageName -eq "zh") { return "zh" }
    return "en"
}

function Set-Language([string]$lang) {
    @{ language = $lang } | ConvertTo-Json | Set-Content -Path $PrefsFile -Encoding UTF8
}

$script:Lang = Get-Language
$script:Catalog = $null
function Load-I18nCatalog {
    $catPath = Join-Path $RootDir "src\skydiving\i18n\catalog.json"
    if (Test-Path $catPath) {
        try {
            return (Get-Content $catPath -Raw -Encoding UTF8 | ConvertFrom-Json)
        } catch {}
    }
    return $null
}
$script:Catalog = Load-I18nCatalog

function T([string]$zh, [string]$en) {
    if ($script:Lang -eq "zh") { return $zh }
    return $en
}

function TR([string]$key, [string]$zh, [string]$en) {
    try {
        if ($script:Catalog) {
            $langNode = $script:Catalog.$($script:Lang)
            if ($langNode -and $langNode.tray) {
                $val = $langNode.tray.$key
                if ($val) { return [string]$val }
            }
        }
    } catch {}
    return T $zh $en
}

function New-StatusIcon([System.Drawing.Color]$BadgeColor) {
    $bmp = New-Object System.Drawing.Bitmap(16, 16)
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    try {
        $g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
        $g.Clear([System.Drawing.Color]::Transparent)
        $bgBrush = New-Object System.Drawing.SolidBrush([System.Drawing.Color]::FromArgb(240, 24, 34, 52))
        $ringPen = New-Object System.Drawing.Pen([System.Drawing.Color]::FromArgb(220, 255, 255, 255), 1.2)
        $dotBrush = New-Object System.Drawing.SolidBrush($BadgeColor)
        try {
            $g.FillEllipse($bgBrush, 1, 1, 14, 14)
            $g.DrawEllipse($ringPen, 1, 1, 14, 14)
            $g.FillEllipse($dotBrush, 4, 4, 8, 8)
        } finally {
            $bgBrush.Dispose()
            $ringPen.Dispose()
            $dotBrush.Dispose()
        }
    } finally {
        $g.Dispose()
    }
    $hIcon = $bmp.GetHicon()
    $icon = [System.Drawing.Icon]::FromHandle($hIcon)
    $cloned = [System.Drawing.Icon]$icon.Clone()
    $bmp.Dispose()
    return $cloned
}

function Initialize-StatusIcons {
    $script:Icons["connected"] = New-StatusIcon ([System.Drawing.Color]::FromArgb(255, 34, 197, 94))
    $script:Icons["partial"]   = New-StatusIcon ([System.Drawing.Color]::FromArgb(255, 245, 158, 11))
    $script:Icons["error"]     = New-StatusIcon ([System.Drawing.Color]::FromArgb(255, 239, 68, 68))
    $script:Icons["stopped"]   = New-StatusIcon ([System.Drawing.Color]::FromArgb(255, 100, 116, 139))
}

function Set-NotifyTooltip([string]$Text) {
    if (-not $notify) { return }
    $clean = if ($Text) { $Text } else { "Skydiving" }
    if ($clean.Length -gt 63) {
        $clean = $clean.Substring(0, 60) + "..."
    }
    $notify.Text = $clean
}

function Start-BackgroundTask {
    param(
        [Parameter(Mandatory = $true)][scriptblock]$ScriptBlock,
        [hashtable]$Parameters = @{},
        [scriptblock]$OnComplete = $null,
        [string]$Kind = "task"
    )
    $ps = [powershell]::Create()
    [void]$ps.AddScript($ScriptBlock)
    foreach ($key in $Parameters.Keys) {
        [void]$ps.AddParameter($key, $Parameters[$key])
    }
    $handle = $ps.BeginInvoke()
    [void]$script:ActiveJobs.Add(@{
        Ps         = $ps
        Handle     = $handle
        OnComplete = $OnComplete
        Kind       = $Kind
    })
}

function Show-PlainErrorDialog {
    param(
        [string]$Title,
        [string]$Message,
        [bool]$AllowRollback = $false
    )
    $dlg = New-Object System.Windows.Forms.Form
    $dlg.Text = if ($Title) { $Title } else { "Skydiving" }
    $dlg.Size = New-Object System.Drawing.Size(440, 195)
    $dlg.StartPosition = "CenterScreen"
    $dlg.FormBorderStyle = "FixedDialog"
    $dlg.MaximizeBox = $false
    $dlg.MinimizeBox = $false
    $dlg.TopMost = $true

    $lbl = New-Object System.Windows.Forms.Label
    $lbl.Location = New-Object System.Drawing.Point(18, 18)
    $lbl.Size = New-Object System.Drawing.Size(390, 88)
    $lbl.Text = $Message

    $btnLog = New-Object System.Windows.Forms.Button
    $btnLog.Text = T "查看日志" "Open Log"
    $btnLog.Location = New-Object System.Drawing.Point(18, 118)
    $btnLog.Size = New-Object System.Drawing.Size(110, 28)
    $btnLog.Add_Click({
        try { Start-Process $LogFile } catch {}
    })

    $btnOk = New-Object System.Windows.Forms.Button
    $btnOk.Text = T "确定" "OK"
    $btnOk.Location = New-Object System.Drawing.Point(318, 118)
    $btnOk.Size = New-Object System.Drawing.Size(90, 28)
    $btnOk.DialogResult = [System.Windows.Forms.DialogResult]::OK

    $dlg.Controls.AddRange(@($lbl, $btnLog, $btnOk))

    if ($AllowRollback) {
        $btnRb = New-Object System.Windows.Forms.Button
        $btnRb.Text = T "回滚路由" "Rollback Routes"
        $btnRb.Location = New-Object System.Drawing.Point(140, 118)
        $btnRb.Size = New-Object System.Drawing.Size(140, 28)
        $btnRb.Add_Click({
            $dlg.Close()
            Start-RollbackRoutesAsync
        })
        $dlg.Controls.Add($btnRb)
    }

    $dlg.AcceptButton = $btnOk
    [void]$dlg.ShowDialog()
    $dlg.Dispose()
}

function Get-ControlPanelUrl([string]$Fragment = "") {
    $port = if ($script:State.HttpPort) { [int]$script:State.HttpPort } else { [int]$script:HttpPort }
    return "http://127.0.0.1:$($port)/ui?lang=$($script:Lang)$Fragment"
}

function Update-MenuFromState {
    if (-not $script:MenuItems) { return }
    $running = [bool]$script:State.Running
    $routed = [bool]$script:State.Routed
    $busy = [bool]$script:State.Busy
    $busyText = [string]$script:State.BusyText
    $initialized = [bool]$script:State.Initialized
    $provider = [string]$script:State.Provider
    $model = [string]$script:State.PrimaryModel

    if ($busy -and $busyText) {
        $script:MenuItems.Status.Text = $busyText
    } elseif (-not $initialized) {
        $script:MenuItems.Status.Text = T "状态：检查中…" "Status: Checking…"
    } elseif ($running -and $routed) {
        $script:MenuItems.Status.Text = T "状态：已连接 · 正在接管流量" "Status: Connected · Routing active"
    } elseif ($running) {
        $script:MenuItems.Status.Text = T "状态：控制面板已就绪（未接管流量）" "Status: Control Panel ready (not routed)"
    } elseif ($routed) {
        $script:MenuItems.Status.Text = T "状态：服务已停止（存在残留路由，请断开回滚）" "Status: Stopped (routes active — Disconnect to roll back)"
    } else {
        $script:MenuItems.Status.Text = T "状态：已停止" "Status: Stopped"
    }

    if ($provider -or $model) {
        $mText = if ($provider -and $model) { "$provider / $model" } elseif ($model) { $model } else { $provider }
        $script:MenuItems.Model.Text = (T "当前模型：" "Active Model: ") + $mText
    } else {
        $script:MenuItems.Model.Text = T "当前模型：尚未配置" "Active Model: Not configured"
    }

    if ($running -and $routed) {
        $script:MenuItems.Toggle.Text = T "断开并回滚路由" "Disconnect & Rollback"
    } elseif ($routed -and -not $running) {
        $script:MenuItems.Toggle.Text = T "回滚残留路由" "Rollback Active Routes"
    } else {
        $script:MenuItems.Toggle.Text = T "启动并接管流量" "Connect (Start & Route)"
    }

    $script:MenuItems.Toggle.Enabled = (-not $busy)
    $script:MenuItems.Panel.Enabled = (-not $busy)
    $script:MenuItems.Doctor.Enabled = (-not $busy)
    $script:MenuItems.RouteOnly.Enabled = (-not $busy) -and (-not $routed)
    $script:MenuItems.RollbackOnly.Enabled = (-not $busy) -and ($routed -or $running)
    $script:MenuItems.CaSetup.Enabled = (-not $busy)
    $script:MenuItems.Update.Enabled = (-not $busy)
}

function Update-TrayVisuals {
    $running = [bool]$script:State.Running
    $routed = [bool]$script:State.Routed
    $busy = [bool]$script:State.Busy
    $lastErr = [string]$script:State.LastError

    if ($busy) {
        $notify.Icon = $script:Icons["partial"]
        $tip = if ($script:State.BusyText) { "Skydiving - $($script:State.BusyText)" } else { T "Skydiving - 正在处理…" "Skydiving - Working…" }
        Set-NotifyTooltip $tip
    } elseif ($running -and $routed) {
        $notify.Icon = $script:Icons["connected"]
        Set-NotifyTooltip (T "Skydiving - 已连接并接管流量" "Skydiving - Connected & routing")
    } elseif ($routed -and -not $running) {
        $notify.Icon = $script:Icons["error"]
        Set-NotifyTooltip (T "Skydiving - 存在残留路由，请回滚" "Skydiving - Routes active without service")
    } elseif ($lastErr) {
        $notify.Icon = $script:Icons["error"]
        Set-NotifyTooltip (T "Skydiving - 需要处理" "Skydiving - Attention needed")
    } elseif ($running) {
        $notify.Icon = $script:Icons["partial"]
        Set-NotifyTooltip (T "Skydiving - 控制面板运行中" "Skydiving - Control Panel running")
    } else {
        $notify.Icon = $script:Icons["stopped"]
        Set-NotifyTooltip (T "Skydiving - 已停止" "Skydiving - Stopped")
    }
    Update-MenuFromState
}

function Start-StatusProbeAsync {
    if ($script:State.ProbeActive -or $script:Quitting) { return }
    $script:State.ProbeActive = $true
    $probeScript = {
        param($Port, $ConfigPath, $EnvPath, $RootDir, $PyExe, $PrefsFile)
        $running = $false
        $routed = $false
        $provider = ""
        $model = ""
        $effPort = $Port
        $caExists = $false

        try {
            $resp = Invoke-WebRequest -Uri "http://127.0.0.1:$($Port)/healthz" -TimeoutSec 1 -UseBasicParsing -ErrorAction Stop
            $running = ($resp.StatusCode -eq 200)
        } catch {
            $running = $false
        }

        if ($running) {
            try {
                $st = Invoke-RestMethod -Uri "http://127.0.0.1:$($Port)/skydiving/ui/api/state" -TimeoutSec 2 -ErrorAction Stop
                if ($st.server_port) { $effPort = [int]$st.server_port }
                if ($st.provider) { $provider = [string]$st.provider }
                if ($st.primary_model) { $model = [string]$st.primary_model }
                if ($null -ne $st.ca_exists) { $caExists = [bool]$st.ca_exists }
            } catch {}
        }

        try {
            $sysRoot = if ($env:SystemRoot) { $env:SystemRoot } else { "C:\Windows" }
            $hostsPath = Join-Path $sysRoot "System32\drivers\etc\hosts"
            if (Test-Path $hostsPath) {
                $txt = Get-Content -Path $hostsPath -Raw -Encoding UTF8 -ErrorAction SilentlyContinue
                $routed = [bool]($txt -and $txt.Contains("SKYDIVING MANAGED ROUTE"))
            }
        } catch {
            $routed = $false
        }

        $savedLang = ""
        try {
            if ($PrefsFile -and (Test-Path $PrefsFile)) {
                $pObj = Get-Content -Path $PrefsFile -Raw -Encoding UTF8 -ErrorAction SilentlyContinue | ConvertFrom-Json
                if ($pObj -and ($pObj.language -eq "zh" -or $pObj.language -eq "en")) {
                    $savedLang = [string]$pObj.language
                }
            }
        } catch {}

        return @{
            Running      = $running
            Routed       = $routed
            HttpPort     = $effPort
            Provider     = $provider
            PrimaryModel = $model
            CaExists     = $caExists
            Language     = $savedLang
        }
    }

    $pyExe = ""
    try { $pyExe = Resolve-PythonExe } catch {}
    Start-BackgroundTask -Kind "probe" -ScriptBlock $probeScript -Parameters @{
        Port       = $script:State.HttpPort
        ConfigPath = $ConfigPath
        EnvPath    = $EnvPath
        RootDir    = $RootDir
        PyExe      = $pyExe
        PrefsFile  = $PrefsFile
    } -OnComplete {
        param($Result, $ErrorMsg)
        $script:State.ProbeActive = $false
        $script:State.Initialized = $true
        if ($Result -and ($Result -is [hashtable])) {
            $script:State.Running = [bool]$Result.Running
            $script:State.Routed = [bool]$Result.Routed
            if ($Result.HttpPort) {
                $script:State.HttpPort = [int]$Result.HttpPort
                $script:HttpPort = [int]$Result.HttpPort
            }
            if ($Result.Provider) { $script:State.Provider = [string]$Result.Provider }
            if ($Result.PrimaryModel) { $script:State.PrimaryModel = [string]$Result.PrimaryModel }
            $script:State.CaExists = [bool]$Result.CaExists
            if ($Result.Language -and ($Result.Language -eq "zh" -or $Result.Language -eq "en") -and $Result.Language -ne $script:Lang) {
                $script:Lang = [string]$Result.Language
                Build-TrayMenu
            }
        }
        Update-TrayVisuals
    }
}

function Start-ServiceOnlyAsync([scriptblock]$OnReady = $null) {
    if ($script:State.Busy) { return }
    if ($script:State.Running) {
        if ($OnReady) { & $OnReady }
        return
    }
    $script:State.Busy = $true
    $script:State.BusyText = T "正在启动控制面板…" "Starting Control Panel…"
    $script:State.LastError = ""
    Update-TrayVisuals

    $pyExe = Resolve-PythonExe
    $svcOutLog = Join-Path $LogDir "service.out.log"
    $svcErrLog = Join-Path $LogDir "service.err.log"
    $cfgArgs = Get-ConfigArgs
    $startScript = {
        param($PyExe, $RootDir, $EnvPath, $CfgArgs, $OutLog, $ErrLog, $Port)
        $alreadyHealthy = $false
        try {
            $r = Invoke-WebRequest -Uri "http://127.0.0.1:$($Port)/healthz" -TimeoutSec 1 -UseBasicParsing -ErrorAction Stop
            $alreadyHealthy = ($r.StatusCode -eq 200)
        } catch {}
        if ($alreadyHealthy) {
            return @{ Ok = $true; Pid = 0 }
        }

        $env:PYTHONPATH = if ($env:PYTHONPATH) { "$RootDir\src;$env:PYTHONPATH" } else { "$RootDir\src" }
        $env:SKYDIVING_ENV_FILE = $EnvPath
        $pyArgs = @("-m", "skydiving") + $CfgArgs + @("serve")
        $proc = Start-Process -FilePath $PyExe -ArgumentList $pyArgs -WorkingDirectory $RootDir -RedirectStandardOutput $OutLog -RedirectStandardError $ErrLog -WindowStyle Hidden -PassThru
        $healthy = $false
        for ($i = 0; $i -lt 32; $i++) {
            try {
                $r = Invoke-WebRequest -Uri "http://127.0.0.1:$($Port)/healthz" -TimeoutSec 1 -UseBasicParsing -ErrorAction Stop
                if ($r.StatusCode -eq 200) { $healthy = $true; break }
            } catch {}
            if ($proc.HasExited) { break }
            Start-Sleep -Milliseconds 250
        }
        if (-not $healthy) {
            if ($proc -and -not $proc.HasExited) {
                try { $proc.Kill() } catch {}
            }
            return @{ Ok = $false; Pid = 0 }
        }
        return @{ Ok = $true; Pid = $proc.Id }
    }

    Start-BackgroundTask -Kind "start-service" -ScriptBlock $startScript -Parameters @{
        PyExe   = $pyExe
        RootDir = $RootDir
        EnvPath = $EnvPath
        CfgArgs = $cfgArgs
        OutLog  = $svcOutLog
        ErrLog  = $svcErrLog
        Port    = $script:State.HttpPort
    } -OnComplete {
        param($Result, $ErrorMsg)
        $script:State.Busy = $false
        $script:State.BusyText = ""
        if ($Result -and $Result.Ok) {
            $script:State.Running = $true
            $script:State.LastError = ""
            if ($Result.Pid -gt 0) {
                try { $script:SvcProc = Get-Process -Id $Result.Pid -ErrorAction SilentlyContinue } catch {}
            }
            Update-TrayVisuals
            Start-StatusProbeAsync
            if ($OnReady) { & $OnReady }
        } else {
            $script:State.LastError = "start_failed"
            Write-TrayLog "Control Panel service failed to start within 8s. $ErrorMsg"
            Update-TrayVisuals
            Show-PlainErrorDialog `
                -Title (T "无法打开控制面板" "Could Not Open Control Panel") `
                -Message (T "Skydiving 本地服务未能在 8 秒内启动。`n`n请查看日志排查原因，或先回滚系统路由后再重试。" "Skydiving did not become ready within 8 seconds.`n`nOpen the log for details, or roll back system routes before trying again.") `
                -AllowRollback $true
        }
    }
}

function Open-ControlPanelUrl([string]$Fragment = "") {
    $url = Get-ControlPanelUrl -Fragment $Fragment
    if ($script:State.Running) {
        Start-Process $url
        return
    }
    Start-ServiceOnlyAsync -OnReady {
        $target = Get-ControlPanelUrl -Fragment $Fragment
        Start-Process $target
    }
}

function Start-UnifiedConnectAsync {
    if ($script:State.Busy) { return }
    $script:State.Busy = $true
    $script:State.BusyText = T "正在初始化证书、路由并启动服务…" "Setting up CA, routing, and starting service…"
    $script:State.LastError = ""
    Update-TrayVisuals

    $pyExe = Resolve-PythonExe
    $cfgArgs = Get-ConfigArgs
    $svcOutLog = Join-Path $LogDir "service.out.log"
    $svcErrLog = Join-Path $LogDir "service.err.log"

    $connectScript = {
        param($PyExe, $RootDir, $ConfigPath, $EnvPath, $CfgArgs, $OutLog, $ErrLog, $Port)
        function Quote-Ps([string]$v) { return "'" + ($v -replace "'", "''") + "'" }

        $env:PYTHONPATH = if ($env:PYTHONPATH) { "$RootDir\src;$env:PYTHONPATH" } else { "$RootDir\src" }
        $env:SKYDIVING_ENV_FILE = $EnvPath

        # 1. Unprivileged local workspace + CA generation
        $initCode = 'import json,sys; from pathlib import Path; from skydiving.lifecycle import initialize_local_workspace, ensure_local_ca; from skydiving.config import load_config; cp=Path(sys.argv[1]); c=load_config(cp if cp.is_file() else None); initialize_local_workspace(c, config_path=cp); ca=Path(c.routing.ca_cert_path).expanduser(); ensure_local_ca(ca, apply=True); print(json.dumps({"ca": str(ca), "port": c.server.port}))'
        $initOut = & $PyExe -c $initCode $ConfigPath 2>&1
        if ($LASTEXITCODE -ne 0) {
            return @{ Ok = $false; Stage = "init"; Detail = ($initOut -join "`n") }
        }
        $initJson = ($initOut | Select-Object -Last 1) | ConvertFrom-Json
        $caPath = [string]$initJson.ca
        if ($initJson.port) { $Port = [int]$initJson.port }

        # 2. Check if CA is already trusted & hosts already routed
        $caTrusted = $false
        try {
            $cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($caPath)
            $store = New-Object System.Security.Cryptography.X509Certificates.X509Store("Root", "LocalMachine")
            $store.Open("ReadOnly")
            $found = $store.Certificates.Find([System.Security.Cryptography.X509Certificates.X509FindType]::FindByThumbprint, $cert.Thumbprint, $false)
            $caTrusted = ($found.Count -gt 0)
            $store.Close()
        } catch {
            $caTrusted = $false
        }

        $routed = $false
        try {
            $sysRoot = if ($env:SystemRoot) { $env:SystemRoot } else { "C:\Windows" }
            $hostsPath = Join-Path $sysRoot "System32\drivers\etc\hosts"
            if (Test-Path $hostsPath) {
                $txt = Get-Content -Path $hostsPath -Raw -Encoding UTF8 -ErrorAction SilentlyContinue
                $routed = [bool]($txt -and $txt.Contains("SKYDIVING MANAGED ROUTE"))
            }
        } catch {}

        # 3. Combine CA trust + Windows route apply into ONE elevated UAC prompt
        if (-not $caTrusted -or -not $routed) {
            $srcPath = Join-Path $RootDir "src"
            $elevParts = @(
                "`$ErrorActionPreference = 'Stop'",
                "`$env:PYTHONPATH = $(Quote-Ps $srcPath)",
                "`$env:SKYDIVING_ENV_FILE = $(Quote-Ps $EnvPath)",
                "Set-Location $(Quote-Ps $RootDir)"
            )
            if (-not $caTrusted -and (Test-Path $caPath)) {
                $elevParts += "& certutil -addstore -f Root $(Quote-Ps $caPath)"
            }
            if (-not $routed) {
                $routeArgs = @("-m", "skydiving") + $CfgArgs + @("routes", "--platform", "win32", "apply", "--apply")
                $qArgs = ($routeArgs | ForEach-Object { Quote-Ps $_ }) -join " "
                $elevParts += "& $(Quote-Ps $PyExe) $qArgs"
            }
            $elevCmd = $elevParts -join "; "
            $elevProc = Start-Process -FilePath "powershell" -ArgumentList @("-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", $elevCmd) -Verb RunAs -Wait -PassThru
            if ($elevProc.ExitCode -ne 0) {
                return @{ Ok = $false; Stage = "elevated"; ExitCode = $elevProc.ExitCode }
            }
        }

        # 4. Start unprivileged local service and wait up to 8s for /healthz
        $alreadyHealthy = $false
        try {
            $r = Invoke-WebRequest -Uri "http://127.0.0.1:$($Port)/healthz" -TimeoutSec 1 -UseBasicParsing -ErrorAction Stop
            $alreadyHealthy = ($r.StatusCode -eq 200)
        } catch {}
        $svcPid = 0
        if (-not $alreadyHealthy) {
            $pyArgs = @("-m", "skydiving") + $CfgArgs + @("serve")
            $proc = Start-Process -FilePath $PyExe -ArgumentList $pyArgs -WorkingDirectory $RootDir -RedirectStandardOutput $OutLog -RedirectStandardError $ErrLog -WindowStyle Hidden -PassThru
            $healthy = $false
            for ($i = 0; $i -lt 32; $i++) {
                try {
                    $r = Invoke-WebRequest -Uri "http://127.0.0.1:$($Port)/healthz" -TimeoutSec 1 -UseBasicParsing -ErrorAction Stop
                    if ($r.StatusCode -eq 200) { $healthy = $true; break }
                } catch {}
                if ($proc.HasExited) { break }
                Start-Sleep -Milliseconds 250
            }
            if (-not $healthy) {
                if ($proc -and -not $proc.HasExited) {
                    try { $proc.Kill() } catch {}
                }
                return @{ Ok = $false; Stage = "service" }
            }
            $svcPid = $proc.Id
        }
        return @{ Ok = $true; Pid = $svcPid; Port = $Port }
    }

    Start-BackgroundTask -Kind "connect" -ScriptBlock $connectScript -Parameters @{
        PyExe      = $pyExe
        RootDir    = $RootDir
        ConfigPath = $ConfigPath
        EnvPath    = $EnvPath
        CfgArgs    = $cfgArgs
        OutLog     = $svcOutLog
        ErrLog     = $svcErrLog
        Port       = $script:State.HttpPort
    } -OnComplete {
        param($Result, $ErrorMsg)
        $script:State.Busy = $false
        $script:State.BusyText = ""
        if ($Result -and $Result.Ok) {
            $script:State.Running = $true
            $script:State.Routed = $true
            $script:State.LastError = ""
            if ($Result.Port) {
                $script:State.HttpPort = [int]$Result.Port
                $script:HttpPort = [int]$Result.Port
            }
            if ($Result.Pid -gt 0) {
                try { $script:SvcProc = Get-Process -Id $Result.Pid -ErrorAction SilentlyContinue } catch {}
            }
            Update-TrayVisuals
            Start-StatusProbeAsync
            $notify.ShowBalloonTip(3000, "Skydiving", (T "已连接：本地服务与流量接管均已就绪。" "Connected: local service and traffic routing are active."), [System.Windows.Forms.ToolTipIcon]::Info)
        } else {
            $script:State.LastError = "connect_failed"
            Write-TrayLog "Unified connect failed. Stage=$($Result.Stage) Detail=$($Result.Detail) Err=$ErrorMsg"
            Update-TrayVisuals
            Start-StatusProbeAsync
            Show-PlainErrorDialog `
                -Title (T "启动或接管未完成" "Could Not Connect") `
                -Message (T "Skydiving 未能完成启动与流量接管（可能是管理员授权被取消或端口被占用）。`n`n请查看日志了解详情，或回滚路由恢复网络设置。" "Skydiving could not complete startup and traffic routing (administrator approval may have been cancelled or a port is busy).`n`nOpen the log for details or roll back routes to restore network settings.") `
                -AllowRollback $true
        }
    }
}

function Start-DisconnectAsync([scriptblock]$AfterDisconnect = $null) {
    if ($script:State.Busy) { return }
    $script:State.Busy = $true
    $script:State.BusyText = T "正在停止服务并回滚路由…" "Stopping service and rolling back routes…"
    Update-TrayVisuals

    if ($script:SvcProc -and -not $script:SvcProc.HasExited) {
        try {
            $script:SvcProc.Kill()
            [void]$script:SvcProc.WaitForExit(3000)
        } catch {}
    }
    $script:SvcProc = $null

    $pyExe = Resolve-PythonExe
    $cfgArgs = Get-ConfigArgs
    $disconnectScript = {
        param($PyExe, $RootDir, $EnvPath, $CfgArgs)
        function Quote-Ps([string]$v) { return "'" + ($v -replace "'", "''") + "'" }
        $srcPath = Join-Path $RootDir "src"
        $downArgs = @("-m", "skydiving") + $CfgArgs + @("down", "--apply", "--platform", "win32")
        $qArgs = ($downArgs | ForEach-Object { Quote-Ps $_ }) -join " "
        $psCmd = @(
            "`$env:PYTHONPATH = $(Quote-Ps $srcPath)",
            "`$env:SKYDIVING_ENV_FILE = $(Quote-Ps $EnvPath)",
            "Set-Location $(Quote-Ps $RootDir)",
            "& $(Quote-Ps $PyExe) $qArgs"
        ) -join "; "
        $proc = Start-Process -FilePath "powershell" -ArgumentList @("-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", $psCmd) -Verb RunAs -Wait -PassThru
        return @{ Ok = ($proc.ExitCode -eq 0); ExitCode = $proc.ExitCode }
    }

    Start-BackgroundTask -Kind "disconnect" -ScriptBlock $disconnectScript -Parameters @{
        PyExe   = $pyExe
        RootDir = $RootDir
        EnvPath = $EnvPath
        CfgArgs = $cfgArgs
    } -OnComplete {
        param($Result, $ErrorMsg)
        $script:State.Busy = $false
        $script:State.BusyText = ""
        if ($Result -and $Result.Ok) {
            $script:State.Running = $false
            $script:State.Routed = $false
            $script:State.LastError = ""
            Update-TrayVisuals
            Start-StatusProbeAsync
            if (-not $AfterDisconnect) {
                $notify.ShowBalloonTip(3000, "Skydiving", (T "服务已停止并已回滚 Windows 路由与 Hosts。" "Service stopped and Windows routes/hosts rolled back."), [System.Windows.Forms.ToolTipIcon]::Info)
            }
        } else {
            Write-TrayLog "Disconnect/rollback failed. ExitCode=$($Result.ExitCode) Err=$ErrorMsg"
            Update-TrayVisuals
            Start-StatusProbeAsync
            if (-not $AfterDisconnect) {
                Show-PlainErrorDialog `
                    -Title (T "停止并回滚未完成" "Disconnect Incomplete") `
                    -Message (T "未能完成 Windows 路由与 Hosts 回滚（管理员授权可能被取消）。请重试或查看日志。" "Windows route and hosts rollback did not complete (administrator approval may have been cancelled). Please retry or inspect the log.") `
                    -AllowRollback $false
            }
        }
        if ($AfterDisconnect) { & $AfterDisconnect }
    }
}

function Start-EnableRoutingOnlyAsync {
    if ($script:State.Busy) { return }
    $script:State.Busy = $true
    $script:State.BusyText = T "正在启用 Windows 路由…" "Enabling Windows routing…"
    Update-TrayVisuals

    $pyExe = Resolve-PythonExe
    $cfgArgs = Get-ConfigArgs
    $routeScript = {
        param($PyExe, $RootDir, $EnvPath, $CfgArgs)
        function Quote-Ps([string]$v) { return "'" + ($v -replace "'", "''") + "'" }
        $srcPath = Join-Path $RootDir "src"
        $routeArgs = @("-m", "skydiving") + $CfgArgs + @("routes", "--platform", "win32", "apply", "--apply")
        $qArgs = ($routeArgs | ForEach-Object { Quote-Ps $_ }) -join " "
        $psCmd = @(
            "`$env:PYTHONPATH = $(Quote-Ps $srcPath)",
            "`$env:SKYDIVING_ENV_FILE = $(Quote-Ps $EnvPath)",
            "Set-Location $(Quote-Ps $RootDir)",
            "& $(Quote-Ps $PyExe) $qArgs"
        ) -join "; "
        $proc = Start-Process -FilePath "powershell" -ArgumentList @("-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", $psCmd) -Verb RunAs -Wait -PassThru
        return @{ Ok = ($proc.ExitCode -eq 0); ExitCode = $proc.ExitCode }
    }

    Start-BackgroundTask -Kind "route-only" -ScriptBlock $routeScript -Parameters @{
        PyExe   = $pyExe
        RootDir = $RootDir
        EnvPath = $EnvPath
        CfgArgs = $cfgArgs
    } -OnComplete {
        param($Result, $ErrorMsg)
        $script:State.Busy = $false
        $script:State.BusyText = ""
        Start-StatusProbeAsync
        if ($Result -and $Result.Ok) {
            $notify.ShowBalloonTip(3000, "Skydiving", (T "已启用 Windows 流量接管。" "Windows traffic routing enabled."), [System.Windows.Forms.ToolTipIcon]::Info)
        } else {
            Write-TrayLog "Enable routing failed. ExitCode=$($Result.ExitCode) Err=$ErrorMsg"
            Show-PlainErrorDialog `
                -Title (T "启用路由失败" "Enable Routing Failed") `
                -Message (T "未能启用 Windows 流量接管（管理员授权可能被取消）。请查看日志。" "Could not enable Windows traffic routing (administrator approval may have been cancelled). Open the log for details.") `
                -AllowRollback $true
        }
    }
}

function Start-RollbackRoutesAsync {
    if ($script:State.Busy) { return }
    $script:State.Busy = $true
    $script:State.BusyText = T "正在回滚 Windows 路由…" "Rolling back Windows routes…"
    Update-TrayVisuals

    $pyExe = Resolve-PythonExe
    $cfgArgs = Get-ConfigArgs
    $rbScript = {
        param($PyExe, $RootDir, $EnvPath, $CfgArgs)
        function Quote-Ps([string]$v) { return "'" + ($v -replace "'", "''") + "'" }
        $srcPath = Join-Path $RootDir "src"
        $rbArgs = @("-m", "skydiving") + $CfgArgs + @("routes", "--platform", "win32", "rollback", "--apply")
        $qArgs = ($rbArgs | ForEach-Object { Quote-Ps $_ }) -join " "
        $psCmd = @(
            "`$env:PYTHONPATH = $(Quote-Ps $srcPath)",
            "`$env:SKYDIVING_ENV_FILE = $(Quote-Ps $EnvPath)",
            "Set-Location $(Quote-Ps $RootDir)",
            "& $(Quote-Ps $PyExe) $qArgs"
        ) -join "; "
        $proc = Start-Process -FilePath "powershell" -ArgumentList @("-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", $psCmd) -Verb RunAs -Wait -PassThru
        return @{ Ok = ($proc.ExitCode -eq 0); ExitCode = $proc.ExitCode }
    }

    Start-BackgroundTask -Kind "rollback-only" -ScriptBlock $rbScript -Parameters @{
        PyExe   = $pyExe
        RootDir = $RootDir
        EnvPath = $EnvPath
        CfgArgs = $cfgArgs
    } -OnComplete {
        param($Result, $ErrorMsg)
        $script:State.Busy = $false
        $script:State.BusyText = ""
        Start-StatusProbeAsync
        if ($Result -and $Result.Ok) {
            $notify.ShowBalloonTip(3000, "Skydiving", (T "已回滚 Windows 路由与 Hosts。" "Windows routes and hosts rolled back."), [System.Windows.Forms.ToolTipIcon]::Info)
        } else {
            Write-TrayLog "Rollback routes failed. ExitCode=$($Result.ExitCode) Err=$ErrorMsg"
            Show-PlainErrorDialog `
                -Title (T "回滚路由失败" "Rollback Failed") `
                -Message (T "未能回滚 Windows 路由与 Hosts（管理员授权可能被取消）。请查看日志。" "Could not roll back Windows routes and hosts (administrator approval may have been cancelled). Open the log for details.") `
                -AllowRollback $false
        }
    }
}

function Start-CaSetupAsync {
    if ($script:State.Busy) { return }
    $script:State.Busy = $true
    $script:State.BusyText = T "正在生成并信任本地 CA…" "Preparing and trusting local CA…"
    Update-TrayVisuals

    $pyExe = Resolve-PythonExe
    $caScript = {
        param($PyExe, $RootDir, $ConfigPath, $EnvPath)
        function Quote-Ps([string]$v) { return "'" + ($v -replace "'", "''") + "'" }
        $env:PYTHONPATH = if ($env:PYTHONPATH) { "$RootDir\src;$env:PYTHONPATH" } else { "$RootDir\src" }
        $env:SKYDIVING_ENV_FILE = $EnvPath
        $code = 'import json,sys; from pathlib import Path; from skydiving.config import load_config; from skydiving.lifecycle import ensure_local_ca; cp=Path(sys.argv[1]); c=load_config(cp if cp.is_file() else None); ca=Path(c.routing.ca_cert_path).expanduser(); res=ensure_local_ca(ca, apply=True); print(json.dumps({"ca": str(ca), "status": res.get("status", "ready")}))'
        $out = & $PyExe -c $code $ConfigPath 2>&1
        if ($LASTEXITCODE -ne 0) {
            return @{ Ok = $false; Detail = ($out -join "`n") }
        }
        $info = ($out | Select-Object -Last 1) | ConvertFrom-Json
        $caPath = [string]$info.ca
        $elevCmd = "& certutil -addstore -f Root $(Quote-Ps $caPath)"
        $proc = Start-Process -FilePath "powershell" -ArgumentList @("-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", $elevCmd) -Verb RunAs -Wait -PassThru
        return @{ Ok = ($proc.ExitCode -eq 0); Status = [string]$info.status; ExitCode = $proc.ExitCode }
    }

    Start-BackgroundTask -Kind "ca-setup" -ScriptBlock $caScript -Parameters @{
        PyExe      = $pyExe
        RootDir    = $RootDir
        ConfigPath = $ConfigPath
        EnvPath    = $EnvPath
    } -OnComplete {
        param($Result, $ErrorMsg)
        $script:State.Busy = $false
        $script:State.BusyText = ""
        Start-StatusProbeAsync
        if ($Result -and $Result.Ok) {
            [System.Windows.Forms.MessageBox]::Show(
                (T "本地 HTTPS 证书已就绪并已添加到 Windows 受信任的根证书颁发机构。" "Local HTTPS CA certificate is ready and trusted in the Windows Root certificate store."),
                "Skydiving",
                [System.Windows.Forms.MessageBoxButtons]::OK,
                [System.Windows.Forms.MessageBoxIcon]::Information
            ) | Out-Null
        } else {
            Write-TrayLog "CA setup failed. Detail=$($Result.Detail) ExitCode=$($Result.ExitCode) Err=$ErrorMsg"
            Show-PlainErrorDialog `
                -Title (T "证书配置未完成" "Certificate Setup Incomplete") `
                -Message (T "本地 CA 证书未能完成信任安装（管理员授权可能被取消）。请查看日志。" "Could not complete local CA trust installation (administrator approval may have been cancelled). Open the log for details.") `
                -AllowRollback $false
        }
    }
}

function Start-UpdateCheckAsync {
    if ($script:State.Busy) { return }
    $script:State.Busy = $true
    $script:State.BusyText = T "正在检查更新…" "Checking for updates…"
    Update-TrayVisuals

    $pForm = New-Object System.Windows.Forms.Form
    $pForm.Text = T "Skydiving 更新" "Skydiving Update"
    $pForm.Size = New-Object System.Drawing.Size(420, 140)
    $pForm.StartPosition = "CenterScreen"
    $pForm.FormBorderStyle = "FixedDialog"
    $pForm.MaximizeBox = $false
    $pForm.MinimizeBox = $false
    $pForm.TopMost = $true

    $pLbl = New-Object System.Windows.Forms.Label
    $pLbl.Location = New-Object System.Drawing.Point(20, 18)
    $pLbl.Size = New-Object System.Drawing.Size(370, 24)
    $pLbl.Text = T "正在检查最新版本…" "Checking for the latest release…"

    $pBar = New-Object System.Windows.Forms.ProgressBar
    $pBar.Location = New-Object System.Drawing.Point(20, 52)
    $pBar.Size = New-Object System.Drawing.Size(370, 22)
    $pBar.Style = "Marquee"

    $pForm.Controls.AddRange(@($pLbl, $pBar))
    $pForm.Show()

    $pyExe = Resolve-PythonExe
    $checkScript = {
        param($PyExe, $RootDir)
        $env:PYTHONPATH = if ($env:PYTHONPATH) { "$RootDir\src;$env:PYTHONPATH" } else { "$RootDir\src" }
        $out = & $PyExe -m skydiving update --check --json 2>&1
        return @{ Code = $LASTEXITCODE; Out = ($out -join "`n") }
    }

    Start-BackgroundTask -Kind "update-check" -ScriptBlock $checkScript -Parameters @{
        PyExe   = $pyExe
        RootDir = $RootDir
    } -OnComplete {
        param($Result, $ErrorMsg)
        $script:State.Busy = $false
        $script:State.BusyText = ""
        Update-TrayVisuals
        try { $pForm.Close(); $pForm.Dispose() } catch {}

        if (-not $Result -or $Result.Code -ne 0) {
            Write-TrayLog "Update check failed: $($Result.Out) $ErrorMsg"
            Show-PlainErrorDialog `
                -Title (T "检查更新失败" "Update Check Failed") `
                -Message (T "无法连接到更新服务器。请检查网络后重试，或查看日志。" "Could not reach the update service. Check your network connection and try again, or open the log.") `
                -AllowRollback $false
            return
        }

        try {
            $info = $Result.Out | ConvertFrom-Json
        } catch {
            Write-TrayLog "Update check parse error: $($Result.Out)"
            Show-PlainErrorDialog `
                -Title (T "检查更新失败" "Update Check Failed") `
                -Message (T "解析版本信息失败，请查看日志。" "Could not parse version information. Open the log for details.") `
                -AllowRollback $false
            return
        }

        $cur = [string]$info.current_version
        $latest = [string]$info.latest_version
        if (-not $info.update_available) {
            [System.Windows.Forms.MessageBox]::Show(
                (T "当前版本 v$cur 已是最新。" "Skydiving v$cur is already up to date."),
                "Skydiving",
                [System.Windows.Forms.MessageBoxButtons]::OK,
                [System.Windows.Forms.MessageBoxIcon]::Information
            ) | Out-Null
            return
        }

        $msg = T "发现新版本 v$latest（当前 v$cur）。`n`n是否立即使用内置更新器原地升级？" "Skydiving v$latest is available (current: v$cur).`n`nInstall the update in place now?"
        $ans = [System.Windows.Forms.MessageBox]::Show($msg, (TR "update_title" "Skydiving 更新" "Skydiving Update"), [System.Windows.Forms.MessageBoxButtons]::YesNo, [System.Windows.Forms.MessageBoxIcon]::Information)
        if ($ans -ne [System.Windows.Forms.DialogResult]::Yes) { return }

        $script:State.Busy = $true
        $script:State.BusyText = T "正在下载并安装更新…" "Downloading and installing update…"
        Update-TrayVisuals

        $uForm = New-Object System.Windows.Forms.Form
        $uForm.Text = T "Skydiving 更新" "Skydiving Update"
        $uForm.Size = New-Object System.Drawing.Size(420, 140)
        $uForm.StartPosition = "CenterScreen"
        $uForm.FormBorderStyle = "FixedDialog"
        $uForm.MaximizeBox = $false
        $uForm.MinimizeBox = $false
        $uForm.TopMost = $true

        $uLbl = New-Object System.Windows.Forms.Label
        $uLbl.Location = New-Object System.Drawing.Point(20, 18)
        $uLbl.Size = New-Object System.Drawing.Size(370, 24)
        $uLbl.Text = T "正在更新至 v$latest…" "Updating to v$latest…"

        $uBar = New-Object System.Windows.Forms.ProgressBar
        $uBar.Location = New-Object System.Drawing.Point(20, 52)
        $uBar.Size = New-Object System.Drawing.Size(370, 22)
        $uBar.Style = "Marquee"

        $uForm.Controls.AddRange(@($uLbl, $uBar))
        $uForm.Show()

        $applyScript = {
            param($PyExe, $RootDir)
            $env:PYTHONPATH = if ($env:PYTHONPATH) { "$RootDir\src;$env:PYTHONPATH" } else { "$RootDir\src" }
            $out = & $PyExe -m skydiving update --apply --json 2>&1
            return @{ Code = $LASTEXITCODE; Out = ($out -join "`n") }
        }
        Start-BackgroundTask -Kind "update-apply" -ScriptBlock $applyScript -Parameters @{
            PyExe   = $pyExe
            RootDir = $RootDir
        } -OnComplete {
            param($ApplyRes, $ApplyErr)
            $script:State.Busy = $false
            $script:State.BusyText = ""
            Update-TrayVisuals
            try { $uForm.Close(); $uForm.Dispose() } catch {}
            if ($ApplyRes -and $ApplyRes.Code -eq 0) {
                [System.Windows.Forms.MessageBox]::Show(
                    (T "更新已完成。请重新启动 Skydiving 以使用新版本。" "Update installed. Please restart Skydiving to use the new version."),
                    "Skydiving",
                    [System.Windows.Forms.MessageBoxButtons]::OK,
                    [System.Windows.Forms.MessageBoxIcon]::Information
                ) | Out-Null
            } else {
                Write-TrayLog "Update apply failed: $($ApplyRes.Out) $ApplyErr"
                Show-PlainErrorDialog `
                    -Title (T "更新未完成" "Update Failed") `
                    -Message (T "原地更新未能完成，请查看日志了解详情。" "In-place update did not complete. Open the log for details.") `
                    -AllowRollback $false
            }
        }
    }
}

try {
    $env:PYTHONPATH = if ($env:PYTHONPATH) { "$RootDir\src;$env:PYTHONPATH" } else { "$RootDir\src" }
    Write-TrayLog "Starting Skydiving tray (v$script:TrayVersion). RootDir=$RootDir, Lang=$script:Lang"

    Initialize-StatusIcons

    $notify = New-Object System.Windows.Forms.NotifyIcon
    $notify.Icon = $script:Icons["stopped"]
    $notify.Text = "Skydiving"
    $notify.Visible = $true

    function Build-TrayMenu {
        $menu = New-Object System.Windows.Forms.ContextMenuStrip

        $miStatus = $menu.Items.Add((T "状态：检查中…" "Status: Checking…"))
        $miStatus.Enabled = $false

        $miModel = $menu.Items.Add((T "当前模型：尚未配置" "Active Model: Not configured"))
        $miModel.Enabled = $false

        $menu.Items.Add("-") | Out-Null

        $miToggle = $menu.Items.Add((T "启动并接管流量" "Connect (Start & Route)"))
        $miToggle.Add_Click({
            if ($script:State.Running -and $script:State.Routed) {
                Start-DisconnectAsync
            } elseif ($script:State.Routed -and -not $script:State.Running) {
                Start-RollbackRoutesAsync
            } else {
                Start-UnifiedConnectAsync
            }
        })

        $miPanel = $menu.Items.Add((T "打开控制面板…" "Open Control Panel…"))
        $miPanel.Add_Click({ Open-ControlPanelUrl })

        $miDoctor = $menu.Items.Add((T "运行健康检查" "Run Health Check"))
        $miDoctor.Add_Click({ Open-ControlPanelUrl -Fragment "#ops" })

        $menu.Items.Add("-") | Out-Null

        $miAdv = New-Object System.Windows.Forms.ToolStripMenuItem((T "高级" "Advanced"))

        $miRouteOnly = New-Object System.Windows.Forms.ToolStripMenuItem((T "仅启用流量接管（管理员）…" "Enable Routing Only (Admin)…"))
        $miRouteOnly.Add_Click({ Start-EnableRoutingOnlyAsync })

        $miRollbackOnly = New-Object System.Windows.Forms.ToolStripMenuItem((T "仅回滚路由与 Hosts（管理员）…" "Rollback Routes Only (Admin)…"))
        $miRollbackOnly.Add_Click({ Start-RollbackRoutesAsync })

        $miCa = New-Object System.Windows.Forms.ToolStripMenuItem((T "生成并信任本地 CA 证书…" "Generate & Trust Local CA…"))
        $miCa.Add_Click({ Start-CaSetupAsync })

        $miWinDoc = New-Object System.Windows.Forms.ToolStripMenuItem((T "Windows 终端诊断…" "Windows Diagnostics (CLI)…"))
        $miWinDoc.Add_Click({
            $docScript = Join-Path $ScriptDir "doctor_windows.ps1"
            if (Test-Path $ConfigPath) {
                Start-Process -FilePath "powershell" -ArgumentList @("-NoExit", "-File", $docScript, "-ConfigPath", $ConfigPath)
            } else {
                Start-Process -FilePath "powershell" -ArgumentList @("-NoExit", "-File", $docScript)
            }
        })

        $miUpdate = New-Object System.Windows.Forms.ToolStripMenuItem((T "检查更新…" "Check for Updates…"))
        $miUpdate.Add_Click({ Start-UpdateCheckAsync })

        $miLang = New-Object System.Windows.Forms.ToolStripMenuItem((T "语言 / Language" "Language / 语言"))
        $miZh = New-Object System.Windows.Forms.ToolStripMenuItem("中文")
        $miZh.Checked = ($script:Lang -eq "zh")
        $miZh.Add_Click({ $script:Lang = "zh"; Set-Language "zh"; Build-TrayMenu })
        $miEn = New-Object System.Windows.Forms.ToolStripMenuItem("English")
        $miEn.Checked = ($script:Lang -eq "en")
        $miEn.Add_Click({ $script:Lang = "en"; Set-Language "en"; Build-TrayMenu })
        [void]$miLang.DropDownItems.Add($miZh)
        [void]$miLang.DropDownItems.Add($miEn)

        $miLog = New-Object System.Windows.Forms.ToolStripMenuItem((T "查看日志" "Open Log"))
        $miLog.Add_Click({ Start-Process $LogFile })

        [void]$miAdv.DropDownItems.Add($miRouteOnly)
        [void]$miAdv.DropDownItems.Add($miRollbackOnly)
        [void]$miAdv.DropDownItems.Add($miCa)
        [void]$miAdv.DropDownItems.Add($miWinDoc)
        [void]$miAdv.DropDownItems.Add("-")
        [void]$miAdv.DropDownItems.Add($miUpdate)
        [void]$miAdv.DropDownItems.Add($miLang)
        [void]$miAdv.DropDownItems.Add($miLog)
        [void]$menu.Items.Add($miAdv)

        $menu.Items.Add("-") | Out-Null

        $miExit = $menu.Items.Add((T "退出" "Quit"))
        $miExit.Add_Click({
            $hadService = ($script:SvcProc -and -not $script:SvcProc.HasExited) -or [bool]$script:State.Running
            $hadRoutes = [bool]$script:State.Routed
            $finishExit = {
                $script:Quitting = $true
                if ($script:JobTimer) { $script:JobTimer.Stop(); $script:JobTimer.Dispose() }
                if ($script:PollTimer) { $script:PollTimer.Stop(); $script:PollTimer.Dispose() }
                $notify.Visible = $false
                $notify.Dispose()
                foreach ($ic in $script:Icons.Values) {
                    try { $ic.Dispose() } catch {}
                }
                [System.Windows.Forms.Application]::Exit()
            }
            if ($hadService -or $hadRoutes) {
                $ans = [System.Windows.Forms.MessageBox]::Show(
                    (T "退出前是否停止 Skydiving 服务并回滚 Windows 路由与 Hosts？`n`n如果选择「是」，Windows 将请求一次管理员授权以恢复系统网络设置。" "Stop Skydiving and restore Windows routes and hosts before quitting?`n`nChoosing Yes will request administrator approval once to restore network settings."),
                    "Skydiving",
                    [System.Windows.Forms.MessageBoxButtons]::YesNoCancel,
                    [System.Windows.Forms.MessageBoxIcon]::Question
                )
                if ($ans -eq [System.Windows.Forms.DialogResult]::Cancel) {
                    return
                }
                if ($ans -eq [System.Windows.Forms.DialogResult]::Yes) {
                    Start-DisconnectAsync -AfterDisconnect $finishExit
                    return
                }
                if ($script:SvcProc -and -not $script:SvcProc.HasExited) {
                    try { $script:SvcProc.Kill() } catch {}
                    $script:SvcProc = $null
                }
            }
            & $finishExit
        })

        $script:MenuItems = @{
            Status       = $miStatus
            Model        = $miModel
            Toggle       = $miToggle
            Panel        = $miPanel
            Doctor       = $miDoctor
            RouteOnly    = $miRouteOnly
            RollbackOnly = $miRollbackOnly
            CaSetup      = $miCa
            Update       = $miUpdate
        }

        # Non-blocking: reads only synchronized cached state
        $menu.Add_Opening({ Update-MenuFromState })
        $notify.ContextMenuStrip = $menu
        Update-TrayVisuals
    }

    $script:JobTimer = New-Object System.Windows.Forms.Timer
    $script:JobTimer.Interval = 200
    $script:JobTimer.Add_Tick({
        for ($i = $script:ActiveJobs.Count - 1; $i -ge 0; $i--) {
            $job = $script:ActiveJobs[$i]
            if ($job.Handle.IsCompleted) {
                $script:ActiveJobs.RemoveAt($i)
                $res = $null
                $errMsg = ""
                try {
                    $outCol = $job.Ps.EndInvoke($job.Handle)
                    if ($outCol -and $outCol.Count -gt 0) {
                        $res = $outCol[$outCol.Count - 1]
                    }
                } catch {
                    $errMsg = $_.Exception.Message
                } finally {
                    try { $job.Ps.Dispose() } catch {}
                }
                if ($job.OnComplete) {
                    try { & $job.OnComplete $res $errMsg } catch {
                        Write-TrayLog "Background callback error ($($job.Kind)): $($_.Exception.Message)"
                    }
                }
            }
        }
    })
    $script:JobTimer.Start()

    $script:PollTimer = New-Object System.Windows.Forms.Timer
    $script:PollTimer.Interval = 5000
    $script:PollTimer.Add_Tick({ Start-StatusProbeAsync })
    $script:PollTimer.Start()

    Build-TrayMenu
    $notify.Add_DoubleClick({ Open-ControlPanelUrl })
    Start-StatusProbeAsync
    $notify.ShowBalloonTip(3000, "Skydiving", (T "系统托盘已启动，双击图标打开控制面板，右键查看控制菜单。" "Tray started. Double-click to open the Control Panel or right-click for controls."), [System.Windows.Forms.ToolTipIcon]::Info)
    Write-TrayLog "Tray icon initialized."
    [System.Windows.Forms.Application]::Run()
} catch {
    $err = $_.Exception.Message
    Write-TrayLog "ERROR: $err"
    [System.Windows.Forms.MessageBox]::Show((T "Skydiving 托盘遇到意外错误，请查看日志了解详情。" "Skydiving Tray encountered an unexpected error. Please open the log for details."), (TR "error_title" "Skydiving 错误" "Skydiving Error"), [System.Windows.Forms.MessageBoxButtons]::OK, [System.Windows.Forms.MessageBoxIcon]::Error) | Out-Null
    exit 1
}
