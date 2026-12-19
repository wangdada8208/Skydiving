Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RootDir = Resolve-Path (Join-Path $ScriptDir "..")
$env:PYTHONPATH = if ($env:PYTHONPATH) { "$RootDir\src;$env:PYTHONPATH" } else { "$RootDir\src" }
$UiUrl = "http://127.0.0.1:8765/ui"

$notify = New-Object System.Windows.Forms.NotifyIcon
$notify.Icon = [System.Drawing.SystemIcons]::Application
$notify.Text = "Skydiving Control Panel"
$notify.Visible = $true

$menu = New-Object System.Windows.Forms.ContextMenuStrip

$miOpen = $menu.Items.Add("Open Control Panel (设置面板)")
$miOpen.Add_Click({ Start-Process $UiUrl })

$miStart = $menu.Items.Add("Start Skydiving")
$miStart.Add_Click({
    Start-Process -FilePath "python" -ArgumentList "-m", "skydiving", "ui" -WorkingDirectory $RootDir
})

$miStop = $menu.Items.Add("Stop & Rollback")
$miStop.Add_Click({
    Start-Process -FilePath "python" -ArgumentList "-m", "skydiving", "down", "--apply" -WorkingDirectory $RootDir
})

$miDoc = $menu.Items.Add("Run Doctor")
$miDoc.Add_Click({
    Start-Process -FilePath "powershell" -ArgumentList "-NoExit", "-File", (Join-Path $ScriptDir "doctor_windows.ps1")
})

$miUpdate = $menu.Items.Add("Check for Updates / 一键更新")
$miUpdate.Add_Click({
    Start-Process -FilePath "powershell" -ArgumentList "-NoExit", "-Command", "python -m skydiving update --apply" -WorkingDirectory $RootDir
})

$menu.Items.Add("-") | Out-Null
$miExit = $menu.Items.Add("Exit")
$miExit.Add_Click({
    $notify.Visible = $false
    [System.Windows.Forms.Application]::Exit()
})

$notify.ContextMenuStrip = $menu
$notify.Add_DoubleClick({ Start-Process $UiUrl })
[System.Windows.Forms.Application]::Run()
