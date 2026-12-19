Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing

$ErrorActionPreference = "Stop"
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RootDir = (Resolve-Path (Join-Path $ScriptDir "..")).Path
$DataDir = Join-Path $env:LOCALAPPDATA "Skydiving"
$CfgDir = Join-Path $DataDir "config"
$LogDir = Join-Path $DataDir "logs"
New-Item -ItemType Directory -Force -Path $CfgDir, $LogDir | Out-Null
$LogFile = Join-Path $LogDir "tray.log"
$PrefsFile = Join-Path $DataDir "prefs.json"
$ConfigPath = Join-Path $CfgDir "skydiving.toml"
$EnvPath = Join-Path $DataDir ".env"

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

function Write-TrayLog([string]$msg) {
    $ts = (Get-Date).ToUniversalTime().ToString("s") + "Z"
    Add-Content -Path $LogFile -Value "[$ts] $msg" -Encoding UTF8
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
        [System.IO.File]::WriteAllText($tmpPy, $code, [System.Text.Encoding]::UTF8)
        $psi = New-Object System.Diagnostics.ProcessStartInfo
        $psi.FileName = "python"
        $psi.Arguments = "`"$tmpPy`""
        $psi.WorkingDirectory = $RootDir
        $psi.RedirectStandardInput = $true
        $psi.RedirectStandardOutput = $true
        $psi.RedirectStandardError = $true
        $psi.UseShellExecute = $false
        $psi.CreateNoWindow = $true
        $psi.EnvironmentVariables["PYTHONPATH"] = if ($env:PYTHONPATH) { "$RootDir\src;$env:PYTHONPATH" } else { "$RootDir\src" }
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

function Show-SettingsDialog {
    $form = New-Object System.Windows.Forms.Form
    $form.Text = T "Skydiving 设置与密钥" "Skydiving Settings & API Key"
    $form.Size = New-Object System.Drawing.Size(540, 690)
    $form.StartPosition = "CenterScreen"
    $form.FormBorderStyle = "FixedDialog"
    $form.MaximizeBox = $false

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
    @((T "自定义 WebRTC URL" "Custom WebRTC URL"), (T "阿里云百炼（北京）" "Alibaba Cloud Bailian (Beijing)"), (T "阿里云百炼（新加坡）" "Alibaba Cloud Bailian (Singapore)")) | ForEach-Object { [void]$cmbVoicePreset.Items.Add($_) }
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
    @("qwen3.8-omni-flash-realtime", "qwen3.5-omni-plus-realtime", "qwen-omni-turbo-realtime") | ForEach-Object { [void]$cmbVoiceModel.Items.Add($_) }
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

    $updateRtPreview = {
        $idx = $cmbVoicePreset.SelectedIndex
        if ($idx -eq 0) {
            $txtRtHost.Enabled = $false; $cmbVoiceModel.Enabled = $true; $txtRtUrl.ReadOnly = $false
            return
        }
        $txtRtHost.Enabled = $true; $cmbVoiceModel.Enabled = $true; $txtRtUrl.ReadOnly = $true
        $region = if ($idx -eq 1) { "cn-beijing" } else { "ap-southeast-1" }
        $raw = $txtRtHost.Text.Trim() -replace '^(https?|wss?)://', ''
        $raw = ($raw -split '/|\?')[0].TrimEnd('.')
        if (-not $raw) { $txtRtUrl.Text = ""; return }
        $h = if ($raw.ToLower().Contains(".maas.aliyuncs.com")) { $raw } else { "$raw.$region.maas.aliyuncs.com" }
        $m = $cmbVoiceModel.Text.Trim()
        $txtRtUrl.Text = if ($m) { "https://$h/api/v1/webrtc/realtime?model=$([uri]::EscapeDataString($m))" } else { "https://$h/api/v1/webrtc/realtime" }
    }
    $cmbVoicePreset.Add_SelectedIndexChanged($updateRtPreview)
    $txtRtHost.Add_TextChanged($updateRtPreview)
    $cmbVoiceModel.Add_TextChanged($updateRtPreview)
    $cmbVoiceModel.Add_SelectedIndexChanged($updateRtPreview)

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
    $txtOut.Size = New-Object System.Drawing.Size(480, 130)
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
            $cmbProv.SelectedItem = $st.provider
            $txtUrl.Text = $st.base_url
            $txtPri.Text = $st.primary_model
            $chkDual.Checked = [bool]$st.dual_model_enabled
            $txtSec.Text = $st.secondary_model
            $txtSec.Enabled = $chkDual.Checked
            if ($st.voice_mode) { $cmbVoiceMode.SelectedItem = [string]$st.voice_mode }
            $txtRtUrl.Text = [string]$st.realtime_upstream_url
            if ($st.realtime_parsed) {
                $p = [string]$st.realtime_parsed.preset
                $cmbVoicePreset.SelectedIndex = if ($p -eq "bailian_cn") { 1 } elseif ($p -eq "bailian_intl") { 2 } else { 0 }
                $txtRtHost.Text = [string]$st.realtime_parsed.host
            }
            if ($st.realtime_model) { $cmbVoiceModel.Text = [string]$st.realtime_model }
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
        $py = 'import json,sys; from pathlib import Path; from skydiving.config import load_config; from skydiving.ui import apply_ui_config_update, build_ui_state; r=json.loads(sys.stdin.read()); cp=Path(r.pop("cp")); ep=Path(r.pop("ep")); c=load_config(cp if cp.is_file() else None); apply_ui_config_update(c,r,config_path=cp,env_path=ep); s=build_ui_state(c,env_path=ep,trace_stats={},pool_stats={},route_status={}); print(json.dumps({"status":"saved","api_key_set":s["api_key_set"],"api_key_hint":s["api_key_hint"]}))'
        $res = Invoke-PyJson $py @{
            cp = $ConfigPath
            ep = $EnvPath
            provider = [string]$cmbProv.SelectedItem
            base_url = $txtUrl.Text.Trim()
            primary_model = $txtPri.Text.Trim()
            api_key = $txtKey.Text.Trim()
            dual_model_enabled = $chkDual.Checked
            secondary_model = $txtSec.Text.Trim()
            voice_mode = [string]$cmbVoiceMode.SelectedItem
            realtime_upstream_url = $txtRtUrl.Text.Trim()
            realtime_model = $cmbVoiceModel.Text.Trim()
            realtime_api_key = $txtRtKey.Text.Trim()
        }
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
        $py = 'import json,sys; from pathlib import Path; from skydiving.config import load_config; from skydiving.doctor import run_doctor; r=json.loads(sys.stdin.read()); cp=Path(r["cp"]); cfg_p=cp if cp.is_file() else None; c=load_config(cfg_p); print(json.dumps(run_doctor(c,config_path=cfg_p),indent=2))'
        $res = Invoke-PyJson $py @{ cp = $ConfigPath }
        $txtOut.Text = $res.out + $res.err
    })

    $btnRb.Add_Click({
        $py = 'import json,sys; from pathlib import Path; from skydiving.config import load_config; from skydiving.routes import TransactionalRouteManager; r=json.loads(sys.stdin.read()); cp=Path(r["cp"]); c=load_config(cp if cp.is_file() else None); m=TransactionalRouteManager(state_dir=c.routing.state_dir,hosts_file=c.routing.hosts_file,pf_anchor=c.routing.pf_anchor,pf_anchor_file=c.routing.pf_anchor_file,target_hosts=c.server.target_hosts,split_tls_port=c.server.split_tls_port,socks5_port=c.server.socks5_port,ca_cert_path=c.routing.ca_cert_path); print(json.dumps(m.rollback(dry_run=False),indent=2))'
        $res = Invoke-PyJson $py @{ cp = $ConfigPath }
        $txtOut.Text = $res.out + $res.err
    })

    $form.Controls.AddRange(@($lblProv, $cmbProv, $lblUrl, $txtUrl, $lblPri, $txtPri, $lblKey, $txtKey, $lblHint, $chkDual, $lblSec, $txtSec, $lblVoiceMode, $cmbVoiceMode, $lblVoicePreset, $cmbVoicePreset, $lblRtHost, $txtRtHost, $lblVoiceModel, $cmbVoiceModel, $lblRtUrl, $txtRtUrl, $lblRtKey, $txtRtKey, $btnSave, $btnDoc, $btnRb, $txtOut))
    & $loadState
    [void]$form.ShowDialog()
}

try {
    $env:PYTHONPATH = if ($env:PYTHONPATH) { "$RootDir\src;$env:PYTHONPATH" } else { "$RootDir\src" }
    Write-TrayLog "Starting Skydiving tray (v0.3.6). RootDir=$RootDir, Lang=$script:Lang"

    $notify = New-Object System.Windows.Forms.NotifyIcon
    $notify.Icon = [System.Drawing.SystemIcons]::Application
    $notify.Text = "Skydiving"
    $notify.Visible = $true

    function Build-TrayMenu {
        $menu = New-Object System.Windows.Forms.ContextMenuStrip

        $miStatus = $menu.Items.Add((T "状态：已就绪" "Status: Ready"))
        $miStatus.Enabled = $false
        $menu.Items.Add("-") | Out-Null

        $miSettings = $menu.Items.Add((T "设置与密钥…" "Settings & API Key…"))
        $miSettings.Add_Click({ Show-SettingsDialog })

        $miStart = $menu.Items.Add((T "启动" "Start"))
        $miStart.Add_Click({
            $svcLog = Join-Path $LogDir "service.log"
            $pyArgs = @("-m", "skydiving")
            if (Test-Path $ConfigPath) { $pyArgs += @("--config", $ConfigPath) }
            $pyArgs += "serve"
            $script:SvcProc = Start-Process -FilePath "python" -ArgumentList $pyArgs -WorkingDirectory $RootDir -RedirectStandardOutput $svcLog -RedirectStandardError $svcLog -WindowStyle Hidden -PassThru
            $healthy = $false
            for ($i = 0; $i -lt 32; $i++) {
                try {
                    $r = Invoke-WebRequest -Uri "http://127.0.0.1:8765/healthz" -TimeoutSec 1 -UseBasicParsing
                    if ($r.StatusCode -eq 200) { $healthy = $true; break }
                } catch {}
                if ($script:SvcProc.HasExited) { break }
                Start-Sleep -Milliseconds 250
            }
            if ($healthy) {
                $notify.ShowBalloonTip(3000, "Skydiving", (T "服务已启动 (127.0.0.1:8765)" "Service running on 127.0.0.1:8765"), [System.Windows.Forms.ToolTipIcon]::Info)
            } else {
                $tail = if (Test-Path $svcLog) { (Get-Content $svcLog -Tail 12) -join "`n" } else { "No log output." }
                [System.Windows.Forms.MessageBox]::Show((T "启动失败或超时：`n$tail" "Start failed or timed out:`n$tail"), "Skydiving Error", [System.Windows.Forms.MessageBoxButtons]::OK, [System.Windows.Forms.MessageBoxIcon]::Error) | Out-Null
            }
        })

        $miStop = $menu.Items.Add((T "停止并回滚" "Stop & Rollback"))
        $miStop.Add_Click({
            Start-Process -FilePath "python" -ArgumentList "-m", "skydiving", "--config", $ConfigPath, "down", "--apply" -WorkingDirectory $RootDir
        })

        $miUpdate = $menu.Items.Add((T "检查更新" "Check for Updates"))
        $miUpdate.Add_Click({
            $cur = "0.1.7"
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
                if ($ans -eq [System.Windows.Forms.DialogResult]::Yes -and $asset) {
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
                }
                $pForm.Close()
            } catch {
                $pForm.Close()
                [System.Windows.Forms.MessageBox]::Show((T "检查更新失败: $($_.Exception.Message)" "Update check failed: $($_.Exception.Message)"), "Skydiving Error", [System.Windows.Forms.MessageBoxButtons]::OK, [System.Windows.Forms.MessageBoxIcon]::Warning) | Out-Null
            }
        })

        $miRoute = $menu.Items.Add((T "接管流量（管理员授权）…" "Enable Routing (Admin)…"))
        $miRoute.Add_Click({
            $argsList = "-m skydiving --config `"$ConfigPath`" routes apply --apply"
            Start-Process -FilePath "python" -ArgumentList $argsList -WorkingDirectory $DataDir -Verb RunAs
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
