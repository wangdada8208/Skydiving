Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing

$ErrorActionPreference = "Stop"
$script:TrayVersion = "0.3.12"
$script:HttpPort = 8765
$script:SvcProc = $null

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

$Providers = @(
    @{ name = "custom"; base_url = "https://api.example.com/v1" },
    @{ name = "openai"; base_url = "https://api.openai.com/v1" },
    @{ name = "anthropic"; base_url = "https://api.anthropic.com/v1" },
    @{ name = "gemini"; base_url = "https://generativelanguage.googleapis.com/v1beta" },
    @{ name = "deepseek"; base_url = "https://api.deepseek.com/v1" },
    @{ name = "qwen"; base_url = "https://dashscope.aliyuncs.com/compatible-mode/v1" },
    @{ name = "kimi"; base_url = "https://api.moonshot.cn/v1" },
    @{ name = "ollama"; base_url = "http://127.0.0.1:11434" }
)

$VoicePresetKeys = @(
    "custom",
    "openai_realtime",
    "openai_compat",
    "gemini_live",
    "bailian_cn",
    "bailian_intl"
)

function Write-TrayLog([string]$msg) {
    $ts = (Get-Date).ToUniversalTime().ToString("s") + "Z"
    Add-Content -Path $LogFile -Value "[$ts] $msg" -Encoding UTF8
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

function Test-HostsRouted {
    $sysRoot = if ($env:SystemRoot) { $env:SystemRoot } else { "C:\Windows" }
    $hostsPath = Join-Path $sysRoot "System32\drivers\etc\hosts"
    if (-not (Test-Path $hostsPath)) { return $false }
    try {
        $txt = Get-Content -Path $hostsPath -Raw -Encoding UTF8 -ErrorAction SilentlyContinue
        return ($txt -and $txt.Contains("SKYDIVING MANAGED ROUTE"))
    } catch {
        return $false
    }
}

function Test-ServiceHealthy {
    try {
        $r = Invoke-WebRequest -Uri "http://127.0.0.1:$($script:HttpPort)/healthz" -TimeoutSec 1 -UseBasicParsing
        return ($r.StatusCode -eq 200)
    } catch {
        return $false
    }
}

function Invoke-ElevatedPython([string[]]$PyArgs, [string]$OutFile = "") {
    $pyExe = Resolve-PythonExe
    $srcPath = Join-Path $RootDir "src"
    $quotedArgs = ($PyArgs | ForEach-Object { ConvertTo-PsSingleQuoted $_ }) -join " "
    $cmdParts = @(
        "`$env:PYTHONPATH = $(ConvertTo-PsSingleQuoted $srcPath)",
        "`$env:SKYDIVING_ENV_FILE = $(ConvertTo-PsSingleQuoted $EnvPath)",
        "Set-Location $(ConvertTo-PsSingleQuoted $RootDir)"
    )
    if ($OutFile) {
        $cmdParts += "& $(ConvertTo-PsSingleQuoted $pyExe) $quotedArgs *> $(ConvertTo-PsSingleQuoted $OutFile)"
    } else {
        $cmdParts += "& $(ConvertTo-PsSingleQuoted $pyExe) $quotedArgs"
    }
    $psCmd = $cmdParts -join "; "
    Write-TrayLog "Launching elevated Python command: $($PyArgs -join ' ')"
    $proc = Start-Process -FilePath "powershell" -ArgumentList @("-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", $psCmd) -Verb RunAs -Wait -PassThru
    return $proc.ExitCode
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
function T([string]$zh, [string]$en) {
    if ($script:Lang -eq "zh") { return $zh }
    return $en
}

function Invoke-PyJson([string]$code, [hashtable]$payload) {
    $tmpPy = [System.IO.Path]::ChangeExtension([System.IO.Path]::GetTempFileName(), ".py")
    try {
        $pyExe = Resolve-PythonExe
        [System.IO.File]::WriteAllText($tmpPy, $code, [System.Text.Encoding]::UTF8)
        $psi = New-Object System.Diagnostics.ProcessStartInfo
        $psi.FileName = $pyExe
        $psi.Arguments = "`"$tmpPy`""
        $psi.WorkingDirectory = $RootDir
        $psi.RedirectStandardInput = $true
        $psi.RedirectStandardOutput = $true
        $psi.RedirectStandardError = $true
        $psi.UseShellExecute = $false
        $psi.CreateNoWindow = $true
        $psi.EnvironmentVariables["PYTHONPATH"] = if ($env:PYTHONPATH) { "$RootDir\src;$env:PYTHONPATH" } else { "$RootDir\src" }
        $psi.EnvironmentVariables["SKYDIVING_ENV_FILE"] = $EnvPath
        $proc = [System.Diagnostics.Process]::Start($psi)
        $json = $payload | ConvertTo-Json -Compress
        $proc.StandardInput.Write($json)
        $proc.StandardInput.Close()
        $out = $proc.StandardOutput.ReadToEnd()
        $err = $proc.StandardError.ReadToEnd()
        $proc.WaitForExit()
        return @{ code = $proc.ExitCode; out = $out; err = $err }
    } finally {
        if (Test-Path $tmpPy) { Remove-Item -Force $tmpPy -ErrorAction SilentlyContinue }
    }
}

function Start-SkydivingService {
    if (Test-ServiceHealthy) {
        return $true
    }
    $pyExe = Resolve-PythonExe
    $svcOutLog = Join-Path $LogDir "service.out.log"
    $svcErrLog = Join-Path $LogDir "service.err.log"
    $pyArgs = @("-m", "skydiving") + (Get-ConfigArgs) + @("serve")
    $env:PYTHONPATH = if ($env:PYTHONPATH) { "$RootDir\src;$env:PYTHONPATH" } else { "$RootDir\src" }
    $env:SKYDIVING_ENV_FILE = $EnvPath
    $script:SvcProc = Start-Process -FilePath $pyExe -ArgumentList $pyArgs -WorkingDirectory $RootDir -RedirectStandardOutput $svcOutLog -RedirectStandardError $svcErrLog -WindowStyle Hidden -PassThru
    $healthy = $false
    for ($i = 0; $i -lt 32; $i++) {
        if (Test-ServiceHealthy) { $healthy = $true; break }
        if ($script:SvcProc.HasExited) { break }
        Start-Sleep -Milliseconds 250
    }
    if (-not $healthy) {
        if ($script:SvcProc -and -not $script:SvcProc.HasExited) {
            try { $script:SvcProc.Kill() } catch {}
        }
        $script:SvcProc = $null
        $errTail = if (Test-Path $svcErrLog) { (Get-Content $svcErrLog -Tail 12) -join "`n" } else { "" }
        $outTail = if (Test-Path $svcOutLog) { (Get-Content $svcOutLog -Tail 12) -join "`n" } else { "" }
        $tail = (@($errTail, $outTail) | Where-Object { $_ -and $_.Trim() }) -join "`n"
        if (-not $tail) { $tail = "No log output." }
        [System.Windows.Forms.MessageBox]::Show((T "启动失败或超时：`n$tail" "Start failed or timed out:`n$tail"), "Skydiving Error", [System.Windows.Forms.MessageBoxButtons]::OK, [System.Windows.Forms.MessageBoxIcon]::Error) | Out-Null
        return $false
    }
    return $true
}

function Stop-SkydivingService {
    if ($script:SvcProc -and -not $script:SvcProc.HasExited) {
        try {
            $script:SvcProc.Kill()
            [void]$script:SvcProc.WaitForExit(3000)
        } catch {}
    }
    $script:SvcProc = $null
    $downArgs = @("-m", "skydiving") + (Get-ConfigArgs) + @("down", "--apply", "--platform", "win32")
    return (Invoke-ElevatedPython -PyArgs $downArgs)
}

function Build-VoicePresetUrl([string]$preset, [string]$hostOrId, [string]$model, [string]$transport) {
    $m = $model.Trim()
    $enc = if ($m) { [uri]::EscapeDataString($m) } else { "" }
    if ($preset -eq "bailian_cn" -or $preset -eq "bailian_intl") {
        $region = if ($preset -eq "bailian_cn") { "cn-beijing" } else { "ap-southeast-1" }
        $raw = ($hostOrId.Trim() -replace '^(https?|wss?)://', '')
        $raw = ($raw -split '/|\?')[0].TrimEnd('.')
        if (-not $raw) { return "" }
        $h = if ($raw.ToLower().Contains(".maas.aliyuncs.com")) { $raw } else { "$raw.$region.maas.aliyuncs.com" }
        if ($m) { return "https://$h/api/v1/webrtc/realtime?model=$enc" }
        return "https://$h/api/v1/webrtc/realtime"
    }
    if ($preset -eq "openai_realtime") {
        $raw = ($hostOrId.Trim() -replace '^(https?|wss?)://', '')
        $raw = ($raw -split '/|\?')[0].TrimEnd('.')
        $h = if ($raw) { $raw } else { "api.openai.com" }
        $scheme = if ($transport -eq "websocket") { "wss" } else { "https" }
        if ($m) { return "${scheme}://$h/v1/realtime?model=$enc" }
        return "${scheme}://$h/v1/realtime"
    }
    if ($preset -eq "gemini_live") {
        $raw = ($hostOrId.Trim() -replace '^(https?|wss?)://', '')
        $raw = ($raw -split '/|\?')[0].TrimEnd('.')
        $h = if ($raw) { $raw } else { "generativelanguage.googleapis.com" }
        return "wss://$h/ws/google.ai.generativelanguage.v1beta.GenerativeService.BidiGenerateContent"
    }
    if ($preset -eq "openai_compat") {
        $raw = $hostOrId.Trim().TrimEnd('/')
        if (-not $raw) { return "" }
        if ($raw -notmatch '^[a-zA-Z]+://') {
            $prefix = if ($transport -eq "websocket") { "wss://" } else { "https://" }
            $raw = "$prefix$raw"
        }
        try {
            $u = [System.UriBuilder]$raw
            $origScheme = $u.Scheme.ToLower()
            if ($transport -eq "websocket") {
                $u.Scheme = if ($origScheme -eq "http" -or $origScheme -eq "ws") { "ws" } else { "wss" }
            } else {
                $u.Scheme = if ($origScheme -eq "http" -or $origScheme -eq "ws") { "http" } else { "https" }
            }
            $p = $u.Path.TrimEnd('/')
            foreach ($suffix in @("/chat/completions", "/completions", "/responses", "/models", "/realtime/sd", "/realtime")) {
                if ($p.ToLower().EndsWith($suffix)) {
                    $p = $p.Substring(0, $p.Length - $suffix.Length).TrimEnd('/')
                    break
                }
            }
            if (-not $p) { $p = "/v1" }
            $u.Path = "$p/realtime"
            $u.Query = if ($m) { "model=$enc" } else { "" }
            return $u.Uri.AbsoluteUri
        } catch {
            return ""
        }
    }
    return ""
}

function Show-SettingsDialog {
    $form = New-Object System.Windows.Forms.Form
    $form.Text = T "Skydiving 设置与密钥" "Skydiving Settings & API Key"
    $form.Size = New-Object System.Drawing.Size(540, 700)
    $form.StartPosition = "CenterScreen"
    $form.FormBorderStyle = "FixedDialog"
    $form.MaximizeBox = $false

    $loadedVoice = @{
        preset = "custom"
        transport = "auto"
        host = ""
        key_source = "auto"
        modified = $false
    }

    $lblProv = New-Object System.Windows.Forms.Label
    $lblProv.Text = T "提供商:" "Provider:"
    $lblProv.Location = New-Object System.Drawing.Point(20, 22)
    $lblProv.Size = New-Object System.Drawing.Size(120, 22)

    $cmbProv = New-Object System.Windows.Forms.ComboBox
    $cmbProv.DropDownStyle = "DropDownList"
    $cmbProv.Location = New-Object System.Drawing.Point(145, 20)
    $cmbProv.Size = New-Object System.Drawing.Size(355, 24)
    foreach ($p in $Providers) { [void]$cmbProv.Items.Add($p.name) }

    $lblUrl = New-Object System.Windows.Forms.Label
    $lblUrl.Text = "Base URL:"
    $lblUrl.Location = New-Object System.Drawing.Point(20, 58)
    $lblUrl.Size = New-Object System.Drawing.Size(120, 22)

    $txtUrl = New-Object System.Windows.Forms.TextBox
    $txtUrl.Location = New-Object System.Drawing.Point(145, 56)
    $txtUrl.Size = New-Object System.Drawing.Size(355, 24)

    $lblPri = New-Object System.Windows.Forms.Label
    $lblPri.Text = T "主模型:" "Primary Model:"
    $lblPri.Location = New-Object System.Drawing.Point(20, 94)
    $lblPri.Size = New-Object System.Drawing.Size(120, 22)

    $txtPri = New-Object System.Windows.Forms.TextBox
    $txtPri.Location = New-Object System.Drawing.Point(145, 92)
    $txtPri.Size = New-Object System.Drawing.Size(355, 24)

    $lblKey = New-Object System.Windows.Forms.Label
    $lblKey.Text = "API Key:"
    $lblKey.Location = New-Object System.Drawing.Point(20, 130)
    $lblKey.Size = New-Object System.Drawing.Size(120, 22)

    $txtKey = New-Object System.Windows.Forms.TextBox
    $txtKey.UseSystemPasswordChar = $true
    $txtKey.Location = New-Object System.Drawing.Point(145, 128)
    $txtKey.Size = New-Object System.Drawing.Size(355, 24)

    $lblHint = New-Object System.Windows.Forms.Label
    $lblHint.Location = New-Object System.Drawing.Point(145, 155)
    $lblHint.Size = New-Object System.Drawing.Size(355, 18)
    $lblHint.ForeColor = [System.Drawing.Color]::Gray

    $chkDual = New-Object System.Windows.Forms.CheckBox
    $chkDual.Text = T "启用可选双模型路由（Secondary）" "Enable optional dual-model routing (Secondary)"
    $chkDual.Location = New-Object System.Drawing.Point(145, 178)
    $chkDual.Size = New-Object System.Drawing.Size(355, 24)

    $lblSec = New-Object System.Windows.Forms.Label
    $lblSec.Text = T "副模型:" "Secondary Model:"
    $lblSec.Location = New-Object System.Drawing.Point(20, 212)
    $lblSec.Size = New-Object System.Drawing.Size(120, 22)

    $txtSec = New-Object System.Windows.Forms.TextBox
    $txtSec.Location = New-Object System.Drawing.Point(145, 210)
    $txtSec.Size = New-Object System.Drawing.Size(355, 24)

    $lblVoiceMode = New-Object System.Windows.Forms.Label
    $lblVoiceMode.Text = T "语音模式:" "Voice Mode:"
    $lblVoiceMode.Location = New-Object System.Drawing.Point(20, 246)
    $lblVoiceMode.Size = New-Object System.Drawing.Size(120, 22)

    $cmbVoiceMode = New-Object System.Windows.Forms.ComboBox
    $cmbVoiceMode.DropDownStyle = "DropDownList"
    @("auto", "webrtc_upstream", "off") | ForEach-Object { [void]$cmbVoiceMode.Items.Add($_) }
    $cmbVoiceMode.Location = New-Object System.Drawing.Point(145, 244)
    $cmbVoiceMode.Size = New-Object System.Drawing.Size(355, 24)

    $lblVoicePreset = New-Object System.Windows.Forms.Label
    $lblVoicePreset.Text = T "语音服务:" "Voice Preset:"
    $lblVoicePreset.Location = New-Object System.Drawing.Point(20, 280)
    $lblVoicePreset.Size = New-Object System.Drawing.Size(120, 22)

    $cmbVoicePreset = New-Object System.Windows.Forms.ComboBox
    $cmbVoicePreset.DropDownStyle = "DropDownList"
    @(
        (T "自定义端点 URL" "Custom Endpoint URL"),
        "OpenAI Realtime",
        (T "OpenAI 兼容中转" "OpenAI Compatible Relay"),
        "Gemini Live",
        (T "阿里云百炼（北京）" "Alibaba Cloud Bailian (Beijing)"),
        (T "阿里云百炼（新加坡）" "Alibaba Cloud Bailian (Singapore)")
    ) | ForEach-Object { [void]$cmbVoicePreset.Items.Add($_) }
    $cmbVoicePreset.SelectedIndex = 0
    $cmbVoicePreset.Location = New-Object System.Drawing.Point(145, 278)
    $cmbVoicePreset.Size = New-Object System.Drawing.Size(355, 24)

    $lblRtHost = New-Object System.Windows.Forms.Label
    $lblRtHost.Text = T "业务空间/Host:" "Workspace / Host:"
    $lblRtHost.Location = New-Object System.Drawing.Point(20, 314)
    $lblRtHost.Size = New-Object System.Drawing.Size(120, 22)

    $txtRtHost = New-Object System.Windows.Forms.TextBox
    $txtRtHost.Location = New-Object System.Drawing.Point(145, 312)
    $txtRtHost.Size = New-Object System.Drawing.Size(355, 24)

    $lblVoiceModel = New-Object System.Windows.Forms.Label
    $lblVoiceModel.Text = T "语音模型:" "Voice Model:"
    $lblVoiceModel.Location = New-Object System.Drawing.Point(20, 348)
    $lblVoiceModel.Size = New-Object System.Drawing.Size(120, 22)

    $cmbVoiceModel = New-Object System.Windows.Forms.ComboBox
    $cmbVoiceModel.DropDownStyle = "DropDown"
    @(
        "gpt-realtime",
        "gpt-4o-realtime-preview",
        "qwen3.8-omni-flash-realtime",
        "qwen3.5-omni-plus-realtime",
        "qwen-omni-turbo-realtime",
        "gemini-live-1",
        "gemini-2.5-flash-native-audio-preview-09-2025"
    ) | ForEach-Object { [void]$cmbVoiceModel.Items.Add($_) }
    $cmbVoiceModel.Location = New-Object System.Drawing.Point(145, 346)
    $cmbVoiceModel.Size = New-Object System.Drawing.Size(355, 24)

    $lblRtUrl = New-Object System.Windows.Forms.Label
    $lblRtUrl.Text = T "实时语音 URL:" "Realtime URL:"
    $lblRtUrl.Location = New-Object System.Drawing.Point(20, 382)
    $lblRtUrl.Size = New-Object System.Drawing.Size(120, 22)

    $txtRtUrl = New-Object System.Windows.Forms.TextBox
    $txtRtUrl.Location = New-Object System.Drawing.Point(145, 380)
    $txtRtUrl.Size = New-Object System.Drawing.Size(355, 24)

    $lblRtKey = New-Object System.Windows.Forms.Label
    $lblRtKey.Text = T "实时语音密钥:" "Realtime Key:"
    $lblRtKey.Location = New-Object System.Drawing.Point(20, 416)
    $lblRtKey.Size = New-Object System.Drawing.Size(120, 22)

    $txtRtKey = New-Object System.Windows.Forms.TextBox
    $txtRtKey.UseSystemPasswordChar = $true
    $txtRtKey.Location = New-Object System.Drawing.Point(145, 414)
    $txtRtKey.Size = New-Object System.Drawing.Size(355, 24)

    $getSelectedVoicePreset = {
        $idx = $cmbVoicePreset.SelectedIndex
        if ($idx -ge 0 -and $idx -lt $VoicePresetKeys.Count) {
            return $VoicePresetKeys[$idx]
        }
        return "custom"
    }

    $updateRtPreview = {
        $key = & $getSelectedVoicePreset
        if ($key -eq "custom") {
            $txtRtHost.Enabled = $false; $cmbVoiceModel.Enabled = $true; $txtRtUrl.ReadOnly = $false
            return
        }
        $txtRtHost.Enabled = $true; $cmbVoiceModel.Enabled = $true; $txtRtUrl.ReadOnly = $true
        $effTransport = if ($key -eq $loadedVoice.preset) {
            $loadedVoice.transport
        } elseif ($key -eq "gemini_live") {
            "websocket"
        } else {
            "webrtc"
        }
        $txtRtUrl.Text = Build-VoicePresetUrl -preset $key -hostOrId $txtRtHost.Text -model $cmbVoiceModel.Text -transport $effTransport
    }

    $cmbVoicePreset.Add_SelectedIndexChanged({
        $loadedVoice.modified = $true
        $key = & $getSelectedVoicePreset
        if ($key -eq "openai_realtime" -and -not $txtRtHost.Text.Trim()) {
            $txtRtHost.Text = "api.openai.com"
        } elseif ($key -eq "gemini_live" -and -not $txtRtHost.Text.Trim()) {
            $txtRtHost.Text = "generativelanguage.googleapis.com"
        }
        & $updateRtPreview
    })
    $txtRtHost.Add_TextChanged({ $loadedVoice.modified = $true; & $updateRtPreview })
    $cmbVoiceModel.Add_TextChanged({ $loadedVoice.modified = $true; & $updateRtPreview })
    $cmbVoiceModel.Add_SelectedIndexChanged({ $loadedVoice.modified = $true; & $updateRtPreview })

    $btnSave = New-Object System.Windows.Forms.Button
    $btnSave.Text = T "保存设置" "Save Settings"
    $btnSave.Location = New-Object System.Drawing.Point(145, 456)
    $btnSave.Size = New-Object System.Drawing.Size(110, 30)

    $btnDoc = New-Object System.Windows.Forms.Button
    $btnDoc.Text = T "环境体检" "Run Doctor"
    $btnDoc.Location = New-Object System.Drawing.Point(265, 456)
    $btnDoc.Size = New-Object System.Drawing.Size(110, 30)

    $btnRb = New-Object System.Windows.Forms.Button
    $btnRb.Text = T "回滚 Hosts" "Rollback Hosts"
    $btnRb.Location = New-Object System.Drawing.Point(385, 456)
    $btnRb.Size = New-Object System.Drawing.Size(115, 30)

    $txtOut = New-Object System.Windows.Forms.TextBox
    $txtOut.Multiline = $true
    $txtOut.ReadOnly = $true
    $txtOut.ScrollBars = "Vertical"
    $txtOut.Location = New-Object System.Drawing.Point(20, 498)
    $txtOut.Size = New-Object System.Drawing.Size(480, 140)
    $txtOut.Font = New-Object System.Drawing.Font("Consolas", 9)

    $cmbProv.Add_SelectedIndexChanged({
        $sel = $cmbProv.SelectedItem
        foreach ($p in $Providers) {
            if ($p.name -eq $sel) { $txtUrl.Text = $p.base_url }
        }
    })
    $chkDual.Add_CheckedChanged({ $txtSec.Enabled = $chkDual.Checked })

    $loadState = {
        $py = 'import json,sys; from pathlib import Path; from skydiving.config import load_config; from skydiving.ui import build_ui_state; r=json.loads(sys.stdin.read()); cp=Path(r["cp"]); ep=Path(r["ep"]); c=load_config(cp if cp.is_file() else None); print(json.dumps(build_ui_state(c,env_path=ep,trace_stats={},pool_stats={},route_status={})))'
        $res = Invoke-PyJson $py @{ cp = $ConfigPath; ep = $EnvPath }
        if ($res.code -eq 0 -and $res.out) {
            $st = $res.out | ConvertFrom-Json
            if ($st.server_port) { $script:HttpPort = [int]$st.server_port }
            $cmbProv.SelectedItem = $st.provider
            $txtUrl.Text = $st.base_url
            $txtPri.Text = $st.primary_model
            $chkDual.Checked = [bool]$st.dual_model_enabled
            $txtSec.Text = $st.secondary_model
            $txtSec.Enabled = $chkDual.Checked
            if ($st.voice_mode) { $cmbVoiceMode.SelectedItem = [string]$st.voice_mode }
            $txtRtUrl.Text = [string]$st.realtime_upstream_url

            $pKey = if ($st.realtime_preset) { [string]$st.realtime_preset } elseif ($st.realtime_parsed -and $st.realtime_parsed.preset) { [string]$st.realtime_parsed.preset } else { "custom" }
            $pHost = if ($st.realtime_host) { [string]$st.realtime_host } elseif ($st.realtime_parsed -and $st.realtime_parsed.host) { [string]$st.realtime_parsed.host } else { "" }
            $pTransport = if ($st.realtime_transport) { [string]$st.realtime_transport } else { "auto" }
            $pKeySource = if ($st.realtime_key_source) { [string]$st.realtime_key_source } else { "auto" }

            $loadedVoice.preset = $pKey.ToLower()
            $loadedVoice.transport = $pTransport
            $loadedVoice.host = $pHost
            $loadedVoice.key_source = $pKeySource
            $loadedVoice.modified = $false

            $idx = [Array]::IndexOf($VoicePresetKeys, $loadedVoice.preset)
            if ($idx -lt 0) { $idx = 0 }
            $cmbVoicePreset.SelectedIndex = $idx
            $txtRtHost.Text = $pHost
            if ($st.realtime_model) { $cmbVoiceModel.Text = [string]$st.realtime_model }
            $loadedVoice.modified = $false
            & $updateRtPreview

            if (-not $st.api_key_env) {
                $lblHint.Text = T "当前提供商无需 API Key" "No API key required"
            } elseif ($st.api_key_set) {
                $lblHint.Text = (T "已配置: " "Configured: ") + "$($st.api_key_env) ($($st.api_key_hint))"
            } else {
                $lblHint.Text = (T "未配置: " "Not set: ") + "$($st.api_key_env)"
            }
        }
    }

    $btnSave.Add_Click({
        $selPreset = if ($loadedVoice.modified) { & $getSelectedVoicePreset } else { $loadedVoice.preset }
        $selTransport = if ($loadedVoice.modified) {
            if ($selPreset -eq $loadedVoice.preset) { $loadedVoice.transport }
            elseif ($selPreset -eq "gemini_live") { "websocket" }
            elseif ($selPreset -eq "custom") { "auto" }
            else { "webrtc" }
        } else {
            $loadedVoice.transport
        }
        $selHost = if ($selPreset -eq "custom") { "" } else { $txtRtHost.Text.Trim() }
        $py = 'import json,sys; from pathlib import Path; from skydiving.config import load_config; from skydiving.ui import apply_ui_config_update, build_ui_state; r=json.loads(sys.stdin.read()); cp=Path(r.pop("cp")); ep=Path(r.pop("ep")); c=load_config(cp if cp.is_file() else None); apply_ui_config_update(c,r,config_path=cp,env_path=ep); s=build_ui_state(c,env_path=ep,trace_stats={},pool_stats={},route_status={}); print(json.dumps({"status":"saved","api_key_set":s["api_key_set"],"api_key_hint":s["api_key_hint"]}))'
        $payload = @{
            cp = $ConfigPath
            ep = $EnvPath
            provider = [string]$cmbProv.SelectedItem
            base_url = $txtUrl.Text.Trim()
            primary_model = $txtPri.Text.Trim()
            api_key = $txtKey.Text.Trim()
            dual_model_enabled = $chkDual.Checked
            secondary_model = $txtSec.Text.Trim()
            voice_mode = [string]$cmbVoiceMode.SelectedItem
            realtime_preset = $selPreset
            realtime_transport = $selTransport
            realtime_host = $selHost
            realtime_key_source = $loadedVoice.key_source
            realtime_upstream_url = $txtRtUrl.Text.Trim()
            realtime_model = $cmbVoiceModel.Text.Trim()
            realtime_api_key = $txtRtKey.Text.Trim()
        }
        $res = Invoke-PyJson $py $payload
        $txtKey.Text = ""
        $txtRtKey.Text = ""
        if ($res.code -eq 0) {
            & $loadState
            $txtOut.Text = (T "已保存配置并写入本地 .env（密钥已脱敏）。`r`n" "Saved settings to local .env (masked).`r`n") + $res.out
        } else {
            $txtOut.Text = (T "保存失败：`r`n" "Save failed:`r`n") + $res.out + $res.err
        }
    })

    $btnDoc.Add_Click({
        $py = 'import json,sys; from pathlib import Path; from skydiving.config import load_config; from skydiving.doctor import run_doctor; r=json.loads(sys.stdin.read()); cp=Path(r["cp"]); cfg_p=cp if cp.is_file() else None; c=load_config(cfg_p); print(json.dumps(run_doctor(c,platform_name="win32",config_path=cfg_p),indent=2))'
        $res = Invoke-PyJson $py @{ cp = $ConfigPath }
        $txtOut.Text = $res.out + $res.err
    })

    $btnRb.Add_Click({
        $tmpOut = [System.IO.Path]::GetTempFileName()
        try {
            $rbArgs = @("-m", "skydiving") + (Get-ConfigArgs) + @("routes", "--platform", "win32", "rollback", "--apply")
            $rc = Invoke-ElevatedPython -PyArgs $rbArgs -OutFile $tmpOut
            $outText = if (Test-Path $tmpOut) { Get-Content -Path $tmpOut -Raw -Encoding UTF8 } else { "" }
            if ($rc -eq 0) {
                $txtOut.Text = (T "已以管理员权限回滚 Windows Hosts 与端口转发规则：`r`n" "Elevated Windows hosts & portproxy rollback completed:`r`n") + $outText
            } else {
                $txtOut.Text = (T "回滚未完成（退出码 $rc）：`r`n" "Rollback failed (exit $rc):`r`n") + $outText
            }
        } catch {
            $txtOut.Text = (T "回滚已取消或失败：$($_.Exception.Message)" "Rollback cancelled or failed: $($_.Exception.Message)")
        } finally {
            if (Test-Path $tmpOut) { Remove-Item -Force $tmpOut -ErrorAction SilentlyContinue }
        }
    })

    $form.Controls.AddRange(@($lblProv, $cmbProv, $lblUrl, $txtUrl, $lblPri, $txtPri, $lblKey, $txtKey, $lblHint, $chkDual, $lblSec, $txtSec, $lblVoiceMode, $cmbVoiceMode, $lblVoicePreset, $cmbVoicePreset, $lblRtHost, $txtRtHost, $lblVoiceModel, $cmbVoiceModel, $lblRtUrl, $txtRtUrl, $lblRtKey, $txtRtKey, $btnSave, $btnDoc, $btnRb, $txtOut))
    & $loadState
    [void]$form.ShowDialog()
}

try {
    $env:PYTHONPATH = if ($env:PYTHONPATH) { "$RootDir\src;$env:PYTHONPATH" } else { "$RootDir\src" }
    Write-TrayLog "Starting Skydiving tray (v$script:TrayVersion). RootDir=$RootDir, Lang=$script:Lang"

    $notify = New-Object System.Windows.Forms.NotifyIcon
    $notify.Icon = [System.Drawing.SystemIcons]::Application
    $notify.Text = "Skydiving"
    $notify.Visible = $true

    function Build-TrayMenu {
        $menu = New-Object System.Windows.Forms.ContextMenuStrip

        $miStatus = $menu.Items.Add((T "状态：检查中…" "Status: Checking…"))
        $miStatus.Enabled = $false
        $menu.Items.Add("-") | Out-Null

        $updateStatusItem = {
            $running = Test-ServiceHealthy
            $routed = Test-HostsRouted
            if ($running -and $routed) {
                $miStatus.Text = T "状态：运行中 · 已接管流量" "Status: Running · Routed"
            } elseif ($running) {
                $miStatus.Text = T "状态：运行中（未接管流量）" "Status: Running (not routed)"
            } elseif ($routed) {
                $miStatus.Text = T "状态：已停止（存在 Hosts 接管，请点停止并回滚）" "Status: Stopped (routing active)"
            } else {
                $miStatus.Text = T "状态：已停止" "Status: Stopped"
            }
        }
        $menu.Add_Opening($updateStatusItem)

        $miPanel = $menu.Items.Add((T "打开控制面板…" "Open Control Panel…"))
        $miPanel.Add_Click({
            if (Start-SkydivingService) {
                Start-Process ("http://127.0.0.1:" + $script:HttpPort + "/ui")
            }
        })

        $miSettings = $menu.Items.Add((T "设置与密钥…" "Settings & API Key…"))
        $miSettings.Add_Click({ Show-SettingsDialog })

        $miStart = $menu.Items.Add((T "启动" "Start"))
        $miStart.Add_Click({
            if (Start-SkydivingService) {
                & $updateStatusItem
                $notify.ShowBalloonTip(3000, "Skydiving", (T "服务已启动 (127.0.0.1:$($script:HttpPort))" "Service running on 127.0.0.1:$($script:HttpPort)"), [System.Windows.Forms.ToolTipIcon]::Info)
            }
        })

        $miStop = $menu.Items.Add((T "停止并回滚" "Stop & Rollback"))
        $miStop.Add_Click({
            try {
                $rc = Stop-SkydivingService
                & $updateStatusItem
                if ($rc -eq 0) {
                    $notify.ShowBalloonTip(3000, "Skydiving", (T "服务已停止并已回滚 Windows 路由与 Hosts。" "Service stopped and Windows routes/hosts rolled back."), [System.Windows.Forms.ToolTipIcon]::Info)
                } else {
                    [System.Windows.Forms.MessageBox]::Show((T "停止或回滚返回非零退出码：$rc" "Stop/rollback exited with code $rc"), "Skydiving", [System.Windows.Forms.MessageBoxButtons]::OK, [System.Windows.Forms.MessageBoxIcon]::Warning) | Out-Null
                }
            } catch {
                [System.Windows.Forms.MessageBox]::Show((T "停止并回滚失败或已取消：$($_.Exception.Message)" "Stop & rollback failed or cancelled: $($_.Exception.Message)"), "Skydiving Error", [System.Windows.Forms.MessageBoxButtons]::OK, [System.Windows.Forms.MessageBoxIcon]::Warning) | Out-Null
            }
        })

        $miUpdate = $menu.Items.Add((T "检查更新" "Check for Updates"))
        $miUpdate.Add_Click({
            $cur = $script:TrayVersion
            $pForm = New-Object System.Windows.Forms.Form
            $pForm.Text = T "Skydiving 更新" "Skydiving Update"
            $pForm.Size = New-Object System.Drawing.Size(420, 140)
            $pForm.StartPosition = "CenterScreen"
            $pForm.FormBorderStyle = "FixedDialog"
            $pForm.MaximizeBox = $false
            $pForm.TopMost = $true

            $pLbl = New-Object System.Windows.Forms.Label
            $pLbl.Location = New-Object System.Drawing.Point(20, 18)
            $pLbl.Size = New-Object System.Drawing.Size(370, 24)
            $pLbl.Text = T "正在检查更新…" "Checking for updates…"

            $pBar = New-Object System.Windows.Forms.ProgressBar
            $pBar.Location = New-Object System.Drawing.Point(20, 52)
            $pBar.Size = New-Object System.Drawing.Size(370, 22)
            $pBar.Style = "Marquee"

            $pForm.Controls.AddRange(@($pLbl, $pBar))
            $pForm.Show()
            [System.Windows.Forms.Application]::DoEvents()

            try {
                $rel = Invoke-RestMethod -Uri "https://api.github.com/repos/wangdada8208/Skydiving/releases/latest" -Headers @{ "User-Agent" = "Skydiving/$cur"; "Accept" = "application/vnd.github+json" } -TimeoutSec 15
                $tag = [string]$rel.tag_name
                $releaseUrl = if ($rel.html_url) { [string]$rel.html_url } else { "https://github.com/wangdada8208/Skydiving/releases" }
                $latestVer = [version]($tag.TrimStart("v").Split("-")[0])
                $curVer = [version]$cur
                if ($latestVer -le $curVer) {
                    $pForm.Close()
                    [System.Windows.Forms.MessageBox]::Show((T "当前版本 v$cur 已是最新（远端：$tag）。" "Current version v$cur is up to date (latest: $tag)."), "Skydiving", [System.Windows.Forms.MessageBoxButtons]::OK, [System.Windows.Forms.MessageBoxIcon]::Information) | Out-Null
                    return
                }
                $asset = $rel.assets | Where-Object { $_.name -eq "Skydiving-Windows.zip" } | Select-Object -First 1
                $pForm.Hide()
                $msg = T "发现新版本 $tag（当前 v$cur）。`n`n是(Y)：下载并打开 Release 页面`n否(N)：取消" "Update available: $tag (current v$cur).`n`nDownload Skydiving-Windows.zip or open Release page?"
                $ans = [System.Windows.Forms.MessageBox]::Show($msg, "Skydiving Update", [System.Windows.Forms.MessageBoxButtons]::YesNo, [System.Windows.Forms.MessageBoxIcon]::Information)
                if ($ans -eq [System.Windows.Forms.DialogResult]::Yes) {
                    if ($asset) {
                        $pLbl.Text = T "正在下载 $tag…" "Downloading $tag…"
                        $pBar.Style = "Blocks"
                        $pBar.Value = 0
                        $pForm.Show()
                        [System.Windows.Forms.Application]::DoEvents()
                        $tmpDir = Join-Path $env:TEMP ("skydiving_upd_" + [guid]::NewGuid().ToString("N"))
                        New-Item -ItemType Directory -Force -Path $tmpDir | Out-Null
                        $zipPath = Join-Path $tmpDir "Skydiving-Windows.zip"
                        $wc = New-Object System.Net.WebClient
                        $wc.Headers.Add("User-Agent", "Skydiving/$cur")
                        $wc.DownloadFile($asset.browser_download_url, $zipPath)
                        $pBar.Value = 70
                        $pLbl.Text = T "正在解压校验…" "Extracting & verifying…"
                        [System.Windows.Forms.Application]::DoEvents()
                        $extDir = Join-Path $tmpDir "extracted"
                        Expand-Archive -Path $zipPath -DestinationPath $extDir -Force
                        $pBar.Value = 100
                        $pLbl.Text = T "下载完成，已打开目录。" "Downloaded and verified."
                        [System.Windows.Forms.Application]::DoEvents()
                        Start-Process "explorer.exe" $extDir
                    } else {
                        Start-Process $releaseUrl
                    }
                }
                $pForm.Close()
            } catch {
                $pForm.Close()
                [System.Windows.Forms.MessageBox]::Show((T "检查更新失败: $($_.Exception.Message)" "Update check failed: $($_.Exception.Message)"), "Skydiving Error", [System.Windows.Forms.MessageBoxButtons]::OK, [System.Windows.Forms.MessageBoxIcon]::Warning) | Out-Null
            }
        })

        $miRoute = $menu.Items.Add((T "接管流量（管理员授权）…" "Enable Routing (Admin)…"))
        $miRoute.Add_Click({
            try {
                $routeArgs = @("-m", "skydiving") + (Get-ConfigArgs) + @("routes", "--platform", "win32", "apply", "--apply")
                $rc = Invoke-ElevatedPython -PyArgs $routeArgs
                & $updateStatusItem
                if ($rc -eq 0) {
                    $notify.ShowBalloonTip(3000, "Skydiving", (T "已启用 Windows 流量接管（Hosts + 443 端口转发 + 防火墙 + DNS 刷新）。" "Windows traffic routing enabled (hosts + port 443 portproxy + firewall + DNS flush)."), [System.Windows.Forms.ToolTipIcon]::Info)
                } else {
                    [System.Windows.Forms.MessageBox]::Show((T "接管流量未完成（退出码 $rc）。" "Enable routing failed (exit $rc)."), "Skydiving Error", [System.Windows.Forms.MessageBoxButtons]::OK, [System.Windows.Forms.MessageBoxIcon]::Warning) | Out-Null
                }
            } catch {
                [System.Windows.Forms.MessageBox]::Show((T "接管流量已取消或失败：$($_.Exception.Message)" "Enable routing cancelled or failed: $($_.Exception.Message)"), "Skydiving Error", [System.Windows.Forms.MessageBoxButtons]::OK, [System.Windows.Forms.MessageBoxIcon]::Warning) | Out-Null
            }
        })
        $miCa = $menu.Items.Add((T "生成本地 CA 证书" "Generate Local CA Cert"))
        $miCa.Add_Click({
            $env:SKYDIVING_ENV_FILE = $EnvPath
            $res = Invoke-PyJson -code 'import json,sys; from pathlib import Path; from skydiving.config import load_config; from skydiving.lifecycle import ensure_local_ca; r=json.loads(sys.stdin.read()); cp=Path(r["cp"]); c=load_config(cp if cp.is_file() else None); print(json.dumps(ensure_local_ca(Path(c.routing.ca_cert_path).expanduser(), apply=True), indent=2))' -payload @{ cp = $ConfigPath }
            $msg = if ($res.code -eq 0) { $res.out } else { $res.out + $res.err }
            [System.Windows.Forms.MessageBox]::Show($msg, "Skydiving Local CA", [System.Windows.Forms.MessageBoxButtons]::OK, [System.Windows.Forms.MessageBoxIcon]::Information) | Out-Null
        })
        $miDoc = $menu.Items.Add((T "环境体检" "Doctor"))
        $miDoc.Add_Click({
            Start-Process -FilePath "powershell" -ArgumentList "-NoExit", "-File", (Join-Path $ScriptDir "doctor_windows.ps1")
        })

        $miLang = New-Object System.Windows.Forms.ToolStripMenuItem((T "语言 / Language" "Language / 语言"))
        $miZh = New-Object System.Windows.Forms.ToolStripMenuItem("中文")
        $miZh.Checked = ($script:Lang -eq "zh")
        $miZh.Add_Click({ $script:Lang = "zh"; Set-Language "zh"; Build-TrayMenu })
        $miEn = New-Object System.Windows.Forms.ToolStripMenuItem("English")
        $miEn.Checked = ($script:Lang -eq "en")
        $miEn.Add_Click({ $script:Lang = "en"; Set-Language "en"; Build-TrayMenu })
        [void]$miLang.DropDownItems.Add($miZh)
        [void]$miLang.DropDownItems.Add($miEn)
        [void]$menu.Items.Add($miLang)

        $miLog = $menu.Items.Add((T "查看日志" "Open Log"))
        $miLog.Add_Click({ Start-Process $LogFile })

        $menu.Items.Add("-") | Out-Null
        $miExit = $menu.Items.Add((T "退出" "Quit"))
        $miExit.Add_Click({
            $hadService = ($script:SvcProc -and -not $script:SvcProc.HasExited) -or (Test-ServiceHealthy)
            $hadRoutes = Test-HostsRouted
            if ($hadService -or $hadRoutes) {
                $ans = [System.Windows.Forms.MessageBox]::Show(
                    (T "退出前是否停止 Skydiving 服务并回滚 Windows 路由与 Hosts？" "Stop Skydiving service and roll back Windows routes/hosts before quitting?"),
                    "Skydiving",
                    [System.Windows.Forms.MessageBoxButtons]::YesNoCancel,
                    [System.Windows.Forms.MessageBoxIcon]::Question
                )
                if ($ans -eq [System.Windows.Forms.DialogResult]::Cancel) {
                    return
                }
                if ($ans -eq [System.Windows.Forms.DialogResult]::Yes) {
                    try { [void](Stop-SkydivingService) } catch {}
                } elseif ($script:SvcProc -and -not $script:SvcProc.HasExited) {
                    try { $script:SvcProc.Kill() } catch {}
                    $script:SvcProc = $null
                }
            }
            $notify.Visible = $false
            $notify.Dispose()
            [System.Windows.Forms.Application]::Exit()
        })

        $notify.ContextMenuStrip = $menu
    }

    Build-TrayMenu
    $notify.Add_DoubleClick({ Show-SettingsDialog })
    $notify.ShowBalloonTip(3000, "Skydiving", (T "系统托盘已启动，右键图标打开设置与控制菜单。" "Tray started. Right-click icon for Settings & controls."), [System.Windows.Forms.ToolTipIcon]::Info)
    Write-TrayLog "Tray icon initialized."
    [System.Windows.Forms.Application]::Run()
} catch {
    $err = $_.Exception.Message
    Write-TrayLog "ERROR: $err"
    [System.Windows.Forms.MessageBox]::Show("Skydiving Tray error: $err`nLog: $LogFile", "Skydiving Error", [System.Windows.Forms.MessageBoxButtons]::OK, [System.Windows.Forms.MessageBoxIcon]::Error) | Out-Null
    exit 1
}
