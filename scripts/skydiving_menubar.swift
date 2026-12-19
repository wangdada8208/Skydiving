import AppKit
import Foundation

private let kProviders: [(name: String, baseURL: String, keyEnv: String)] = [
    ("custom", "https://api.example.com/v1", "SKYDIVING_API_KEY"),
    ("openai", "https://api.openai.com/v1", "OPENAI_API_KEY"),
    ("anthropic", "https://api.anthropic.com/v1", "ANTHROPIC_API_KEY"),
    ("gemini", "https://generativelanguage.googleapis.com/v1beta", "GEMINI_API_KEY"),
    ("deepseek", "https://api.deepseek.com/v1", "DEEPSEEK_API_KEY"),
    ("qwen", "https://dashscope.aliyuncs.com/compatible-mode/v1", "DASHSCOPE_API_KEY"),
    ("kimi", "https://api.moonshot.cn/v1", "MOONSHOT_API_KEY"),
    ("ollama", "http://127.0.0.1:11434", ""),
]

private func supportDirURL() -> URL {
    let base = FileManager.default.homeDirectoryForCurrentUser
        .appendingPathComponent("Library/Application Support/Skydiving", isDirectory: true)
    try? FileManager.default.createDirectory(at: base, withIntermediateDirectories: true)
    return base
}

private func logDirURL() -> URL {
    let base = FileManager.default.homeDirectoryForCurrentUser
        .appendingPathComponent("Library/Logs/Skydiving", isDirectory: true)
    try? FileManager.default.createDirectory(at: base, withIntermediateDirectories: true)
    return base
}

private func logMessage(_ msg: String) {
    let logFile = logDirURL().appendingPathComponent("menubar.log")
    let stamp = ISO8601DateFormatter().string(from: Date())
    let line = "[\(stamp)] \(msg)\n"
    if let data = line.data(using: .utf8) {
        if FileManager.default.fileExists(atPath: logFile.path),
           let handle = try? FileHandle(forWritingTo: logFile) {
            handle.seekToEndOfFile()
            handle.write(data)
            try? handle.close()
        } else {
            try? data.write(to: logFile)
        }
    }
}

private func resolveAppRoot() -> String {
    if CommandLine.arguments.count > 1 {
        let arg = CommandLine.arguments[1]
        if FileManager.default.fileExists(atPath: arg + "/src/skydiving") {
            return arg
        }
    }
    if let resURL = Bundle.main.resourceURL {
        let bundled = resURL.appendingPathComponent("app", isDirectory: true).path
        if FileManager.default.fileExists(atPath: bundled + "/src/skydiving") {
            return bundled
        }
    }
    return FileManager.default.currentDirectoryPath
}

private func findPython3() -> String? {
    let candidates = [
        "/opt/homebrew/bin/python3.13",
        "/opt/homebrew/bin/python3.12",
        "/opt/homebrew/bin/python3.11",
        "/opt/homebrew/bin/python3",
        "/usr/local/bin/python3.13",
        "/usr/local/bin/python3.12",
        "/usr/local/bin/python3.11",
        "/usr/local/bin/python3",
        "/Library/Frameworks/Python.framework/Versions/3.13/bin/python3",
        "/Library/Frameworks/Python.framework/Versions/3.12/bin/python3",
        "/Library/Frameworks/Python.framework/Versions/3.11/bin/python3",
        "/Library/Frameworks/Python.framework/Versions/Current/bin/python3",
        "/usr/bin/python3",
    ]
    for path in candidates {
        if FileManager.default.isExecutableFile(atPath: path) {
            return path
        }
    }
    return nil
}

private func detectDefaultLanguage() -> String {
    let pref = Locale.preferredLanguages.first?.lowercased() ?? "en"
    return pref.hasPrefix("zh") ? "zh" : "en"
}

private func loadSavedLanguage() -> String {
    let prefsURL = supportDirURL().appendingPathComponent("prefs.json")
    if let data = try? Data(contentsOf: prefsURL),
       let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
       let lang = obj["language"] as? String,
       lang == "zh" || lang == "en" {
        return lang
    }
    return detectDefaultLanguage()
}

private func saveLanguage(_ lang: String) {
    let prefsURL = supportDirURL().appendingPathComponent("prefs.json")
    let payload: [String: String] = ["language": lang]
    if let data = try? JSONSerialization.data(withJSONObject: payload, options: [.prettyPrinted]) {
        try? data.write(to: prefsURL, options: .atomic)
    }
}

private func resolveUserConfigPaths(appRoot: String) -> (configPath: String, envPath: String) {
    let fm = FileManager.default
    let inBundle = Bundle.main.bundlePath.hasSuffix(".app")
    if inBundle {
        let dir = supportDirURL()
        let cfgDir = dir.appendingPathComponent("config", isDirectory: true)
        try? fm.createDirectory(at: cfgDir, withIntermediateDirectories: true)
        return (
            cfgDir.appendingPathComponent("skydiving.toml").path,
            dir.appendingPathComponent(".env").path
        )
    }
    return (
        appRoot + "/config/skydiving.toml",
        appRoot + "/.env"
    )
}

final class SettingsWindowController: NSObject, NSWindowDelegate, NSTextFieldDelegate, NSComboBoxDelegate {
    let window: NSWindow
    private let appRoot: String
    private var lang: String
    private let onStatusChange: (String) -> Void

    private let lblProvider = NSTextField(labelWithString: "")
    private let lblBaseURL = NSTextField(labelWithString: "")
    private let lblPrimary = NSTextField(labelWithString: "")
    private let lblApiKey = NSTextField(labelWithString: "")
    private let lblKeyHint = NSTextField(labelWithString: "")
    private let lblSecondary = NSTextField(labelWithString: "")
    private let lblVoiceMode = NSTextField(labelWithString: "")
    private let lblVoicePreset = NSTextField(labelWithString: "")
    private let lblRealtimeHost = NSTextField(labelWithString: "")
    private let lblVoiceModel = NSTextField(labelWithString: "")
    private let lblRealtimeURL = NSTextField(labelWithString: "")
    private let lblRealtimeKey = NSTextField(labelWithString: "")
    private let lblRealtimeKeyHint = NSTextField(labelWithString: "")

    private let popProvider = NSPopUpButton()
    private let txtBaseURL = NSTextField()
    private let txtPrimary = NSTextField()
    private let txtApiKey = NSSecureTextField()
    private let chkDual = NSButton(checkboxWithTitle: "", target: nil, action: nil)
    private let txtSecondary = NSTextField()
    private let popVoiceMode = NSPopUpButton()
    private let popVoicePreset = NSPopUpButton()
    private let txtRealtimeHost = NSTextField()
    private let cmbVoiceModel = NSComboBox()
    private let txtRealtimeURL = NSTextField()
    private let txtRealtimeKey = NSSecureTextField()

    private let btnSave = NSButton()
    private let btnDoctor = NSButton()
    private let btnRollback = NSButton()
    private let txtOutput = NSTextView()

    init(appRoot: String, lang: String, onStatusChange: @escaping (String) -> Void) {
        self.appRoot = appRoot
        self.lang = lang
        self.onStatusChange = onStatusChange

        let rect = NSRect(x: 0, y: 0, width: 540, height: 720)
        self.window = NSWindow(
            contentRect: rect,
            styleMask: [.titled, .closable, .miniaturizable],
            backing: .buffered,
            defer: false
        )
        super.init()
        self.window.isReleasedWhenClosed = false
        self.window.center()
        self.window.delegate = self

        buildUI()
        applyLanguage(lang)
        loadCurrentState()
    }

    private func t(_ zh: String, _ en: String) -> String {
        return lang == "zh" ? zh : en
    }

    private func buildUI() {
        guard let content = window.contentView else { return }

        popProvider.addItems(withTitles: kProviders.map { $0.name })
        popProvider.target = self
        popProvider.action = #selector(providerChanged)

        chkDual.target = self
        chkDual.action = #selector(dualToggled)

        for tf in [txtBaseURL, txtPrimary, txtApiKey, txtSecondary, txtRealtimeHost, txtRealtimeURL, txtRealtimeKey] {
            tf.isEditable = true
            tf.isSelectable = true
        }
        popVoiceMode.addItems(withTitles: ["auto", "webrtc_upstream", "off"])
        popVoicePreset.target = self
        popVoicePreset.action = #selector(voicePresetChanged)
        txtRealtimeHost.target = self
        txtRealtimeHost.action = #selector(updateRealtimeURLPreview)
        txtRealtimeHost.delegate = self
        cmbVoiceModel.isEditable = true
        cmbVoiceModel.isSelectable = true
        cmbVoiceModel.usesDataSource = false
        cmbVoiceModel.addItems(withObjectValues: [
            "qwen3.8-omni-flash-realtime",
            "qwen3.5-omni-plus-realtime",
            "qwen-omni-turbo-realtime",
        ])
        cmbVoiceModel.delegate = self
        cmbVoiceModel.target = self
        cmbVoiceModel.action = #selector(updateRealtimeURLPreview)
        txtRealtimeURL.placeholderString = "https://your-realtime-server.example/realtime/sd"
        lblRealtimeKeyHint.textColor = .secondaryLabelColor
        lblRealtimeKeyHint.font = NSFont.systemFont(ofSize: 11)
        txtBaseURL.placeholderString = "https://api.example.com/v1"
        txtPrimary.placeholderString = "your-primary-model"
        txtSecondary.placeholderString = "your-secondary-model"
        lblKeyHint.textColor = .secondaryLabelColor
        lblKeyHint.font = NSFont.systemFont(ofSize: 11)

        btnSave.bezelStyle = .rounded
        btnSave.keyEquivalent = "\r"
        btnSave.target = self
        btnSave.action = #selector(saveClicked)

        btnDoctor.bezelStyle = .rounded
        btnDoctor.target = self
        btnDoctor.action = #selector(doctorClicked)

        btnRollback.bezelStyle = .rounded
        btnRollback.target = self
        btnRollback.action = #selector(rollbackClicked)

        let leftX: CGFloat = 24
        let fieldX: CGFloat = 156
        let fieldW: CGFloat = 356
        var y: CGFloat = 670

        func placeRow(_ label: NSTextField, _ control: NSView, height: CGFloat = 24) {
            label.frame = NSRect(x: leftX, y: y + 2, width: 124, height: 20)
            label.alignment = .right
            control.frame = NSRect(x: fieldX, y: y, width: fieldW, height: height)
            content.addSubview(label)
            content.addSubview(control)
            y -= 36
        }

        placeRow(lblProvider, popProvider)
        placeRow(lblBaseURL, txtBaseURL)
        placeRow(lblPrimary, txtPrimary)
        placeRow(lblApiKey, txtApiKey)

        lblKeyHint.frame = NSRect(x: fieldX, y: y + 16, width: fieldW, height: 18)
        content.addSubview(lblKeyHint)
        y -= 14

        chkDual.frame = NSRect(x: fieldX, y: y, width: fieldW, height: 22)
        content.addSubview(chkDual)
        y -= 34

        placeRow(lblSecondary, txtSecondary)

        placeRow(lblVoiceMode, popVoiceMode)
        placeRow(lblVoicePreset, popVoicePreset)
        placeRow(lblRealtimeHost, txtRealtimeHost)
        placeRow(lblVoiceModel, cmbVoiceModel)
        placeRow(lblRealtimeURL, txtRealtimeURL)
        placeRow(lblRealtimeKey, txtRealtimeKey)
        lblRealtimeKeyHint.frame = NSRect(x: fieldX, y: y + 16, width: fieldW, height: 18)
        content.addSubview(lblRealtimeKeyHint)
        y -= 14

        btnSave.frame = NSRect(x: fieldX, y: y - 4, width: 108, height: 30)
        btnDoctor.frame = NSRect(x: fieldX + 118, y: y - 4, width: 112, height: 30)
        btnRollback.frame = NSRect(x: fieldX + 240, y: y - 4, width: 116, height: 30)
        content.addSubview(btnSave)
        content.addSubview(btnDoctor)
        content.addSubview(btnRollback)
        y -= 22

        let scroll = NSScrollView(frame: NSRect(x: leftX, y: 20, width: 492, height: max(110, y - 24)))
        scroll.hasVerticalScroller = true
        scroll.borderType = .bezelBorder
        txtOutput.isEditable = false
        txtOutput.font = NSFont.monospacedSystemFont(ofSize: 11, weight: .regular)
        txtOutput.frame = NSRect(x: 0, y: 0, width: 490, height: max(110, y - 24))
        scroll.documentView = txtOutput
        content.addSubview(scroll)
    }

    func applyLanguage(_ newLang: String) {
        self.lang = newLang
        window.title = t("Skydiving 设置与密钥", "Skydiving Settings & API Key")
        lblProvider.stringValue = t("提供商:", "Provider:")
        lblBaseURL.stringValue = t("Base URL:", "Base URL:")
        lblPrimary.stringValue = t("主模型:", "Primary Model:")
        lblApiKey.stringValue = t("API Key:", "API Key:")
        txtApiKey.placeholderString = t("输入新密钥以保存/更新（留空则保持不变）", "Enter new key to save/update (blank keeps current)")
        chkDual.title = t("启用可选双模型路由（Secondary）", "Enable optional dual-model routing (Secondary)")
        lblSecondary.stringValue = t("副模型:", "Secondary Model:")
        lblVoiceMode.stringValue = t("语音模式:", "Voice Mode:")
        lblVoicePreset.stringValue = t("语音服务:", "Voice Preset:")
        let prevIdx = popVoicePreset.indexOfSelectedItem
        popVoicePreset.removeAllItems()
        popVoicePreset.addItems(withTitles: [
            t("自定义 WebRTC URL", "Custom WebRTC URL"),
            t("阿里云百炼（北京）", "Alibaba Cloud Bailian (Beijing)"),
            t("阿里云百炼（新加坡）", "Alibaba Cloud Bailian (Singapore)"),
        ])
        if prevIdx >= 0 && prevIdx < popVoicePreset.numberOfItems {
            popVoicePreset.selectItem(at: prevIdx)
        }
        lblRealtimeHost.stringValue = t("业务空间/Host:", "Workspace / Host:")
        txtRealtimeHost.placeholderString = t("llm-xxx 或完整 *.maas.aliyuncs.com 域名", "llm-xxx or full *.maas.aliyuncs.com host")
        lblVoiceModel.stringValue = t("语音模型:", "Voice Model:")
        cmbVoiceModel.placeholderString = t("选择或输入模型 ID", "Pick or type model ID")
        lblRealtimeURL.stringValue = t("实时语音 URL:", "Realtime URL:")
        lblRealtimeKey.stringValue = t("实时语音密钥:", "Realtime Key:")
        txtRealtimeKey.placeholderString = t("可选；留空保持不变或复用主密钥", "Optional; blank keeps current or reuses primary")
        btnSave.title = t("保存设置", "Save Settings")
        btnDoctor.title = t("环境体检", "Run Doctor")
        btnRollback.title = t("回滚 Hosts", "Rollback Hosts")
        if txtOutput.string.isEmpty {
            txtOutput.string = t("就绪。所有 API Key 仅以 0600 权限保存在本地 .env，绝不回显明文。", "Ready. API keys are stored locally in .env (0600) and never echoed.")
        }
    }

    func show() {
        loadCurrentState()
        NSApp.activate(ignoringOtherApps: true)
        window.makeKeyAndOrderFront(nil)
    }

    private func runPythonJSON(script: String, stdinPayload: [String: Any]? = nil) -> (Int32, String) {
        guard let py = findPython3() else {
            return (1, "{\"error\":\"python3 not found\"}")
        }
        let task = Process()
        task.executableURL = URL(fileURLWithPath: py)
        task.arguments = ["-c", script]
        task.currentDirectoryURL = URL(fileURLWithPath: appRoot)

        var env = ProcessInfo.processInfo.environment
        let prevPP = env["PYTHONPATH"] ?? ""
        env["PYTHONPATH"] = prevPP.isEmpty ? "\(appRoot)/src" : "\(appRoot)/src:\(prevPP)"
        task.environment = env

        let inPipe = Pipe()
        let outPipe = Pipe()
        task.standardInput = inPipe
        task.standardOutput = outPipe
        task.standardError = outPipe

        do {
            try task.run()
            if let payload = stdinPayload,
               let data = try? JSONSerialization.data(withJSONObject: payload) {
                inPipe.fileHandleForWriting.write(data)
            }
            try? inPipe.fileHandleForWriting.close()
            let outData = outPipe.fileHandleForReading.readDataToEndOfFile()
            task.waitUntilExit()
            return (task.terminationStatus, String(data: outData, encoding: .utf8) ?? "")
        } catch {
            return (1, "{\"error\":\"\(error.localizedDescription)\"}")
        }
    }

    private func loadCurrentState() {
        let paths = resolveUserConfigPaths(appRoot: appRoot)
        let pyScript = """
        import json, sys
        from pathlib import Path
        from skydiving.config import load_config
        from skydiving.ui import build_ui_state
        req = json.loads(sys.stdin.read())
        cp = Path(req["config_path"])
        ep = Path(req["env_path"])
        cfg = load_config(cp if cp.is_file() else None)
        st = build_ui_state(cfg, env_path=ep, trace_stats={}, pool_stats={}, route_status={})
        print(json.dumps(st, ensure_ascii=False))
        """
        let (code, out) = runPythonJSON(
            script: pyScript,
            stdinPayload: ["config_path": paths.configPath, "env_path": paths.envPath]
        )
        guard code == 0,
              let data = out.data(using: .utf8),
              let st = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            return
        }
        if let prov = st["provider"] as? String {
            popProvider.selectItem(withTitle: prov)
        }
        txtBaseURL.stringValue = (st["base_url"] as? String) ?? ""
        txtPrimary.stringValue = (st["primary_model"] as? String) ?? ""
        let dual = (st["dual_model_enabled"] as? Bool) ?? false
        chkDual.state = dual ? .on : .off
        txtSecondary.stringValue = (st["secondary_model"] as? String) ?? ""
        txtSecondary.isEnabled = dual

        let envName = (st["api_key_env"] as? String) ?? ""
        let keySet = (st["api_key_set"] as? Bool) ?? false
        let hint = (st["api_key_hint"] as? String) ?? ""
        if envName.isEmpty {
            lblKeyHint.stringValue = t("当前提供商无需 API Key", "No API key required for this provider")
        } else if keySet {
            lblKeyHint.stringValue = t("已配置 (\(envName): \(hint.isEmpty ? "****" : hint))", "Configured (\(envName): \(hint.isEmpty ? "****" : hint))")
        } else {
            lblKeyHint.stringValue = t("未配置 (\(envName))", "Not set (\(envName))")
        }

        let vm = (st["voice_mode"] as? String) ?? "auto"
        if popVoiceMode.itemTitles.contains(vm) {
            popVoiceMode.selectItem(withTitle: vm)
        }
        txtRealtimeURL.stringValue = (st["realtime_upstream_url"] as? String) ?? ""
        let parsed = st["realtime_parsed"] as? [String: Any]
        let pKey = (parsed?["preset"] as? String) ?? "custom"
        let pHost = (parsed?["host"] as? String) ?? ""
        let pModel = (st["realtime_model"] as? String) ?? ((parsed?["model"] as? String) ?? "")
        if pKey == "bailian_cn" {
            popVoicePreset.selectItem(at: 1)
        } else if pKey == "bailian_intl" {
            popVoicePreset.selectItem(at: 2)
        } else {
            popVoicePreset.selectItem(at: 0)
        }
        txtRealtimeHost.stringValue = pHost
        cmbVoiceModel.stringValue = pModel
        let isCustom = (pKey == "custom")
        txtRealtimeHost.isEnabled = !isCustom
        cmbVoiceModel.isEnabled = true
        txtRealtimeURL.isEditable = isCustom
        let rtEnv = (st["realtime_api_key_env"] as? String) ?? "SKYDIVING_REALTIME_API_KEY"
        let rtSet = (st["realtime_api_key_set"] as? Bool) ?? false
        let rtHint = (st["realtime_api_key_hint"] as? String) ?? ""
        if rtSet {
            lblRealtimeKeyHint.stringValue = t("已配置 (\(rtEnv): \(rtHint.isEmpty ? "****" : rtHint))", "Configured (\(rtEnv): \(rtHint.isEmpty ? "****" : rtHint))")
        } else {
            lblRealtimeKeyHint.stringValue = t("未单独配置 (\(rtEnv))；留空则复用主密钥", "Not set (\(rtEnv)); falls back to primary key")
        }
    }

    @objc private func providerChanged() {
        let name = popProvider.titleOfSelectedItem ?? "custom"
        if let info = kProviders.first(where: { $0.name == name }) {
            txtBaseURL.stringValue = info.baseURL
        }
    }

    @objc private func dualToggled() {
        txtSecondary.isEnabled = (chkDual.state == .on)
    }

    private func selectedVoicePresetKey() -> String {
        switch popVoicePreset.indexOfSelectedItem {
        case 1: return "bailian_cn"
        case 2: return "bailian_intl"
        default: return "custom"
        }
    }

    private func buildBailianURL(preset: String, hostOrID: String, model: String) -> String {
        let region = (preset == "bailian_cn") ? "cn-beijing" : "ap-southeast-1"
        var raw = hostOrID.trimmingCharacters(in: .whitespacesAndNewlines)
        for pfx in ["https://", "http://", "wss://", "ws://"] {
            if raw.lowercased().hasPrefix(pfx) {
                raw = String(raw.dropFirst(pfx.count))
            }
        }
        if let slash = raw.firstIndex(of: "/") { raw = String(raw[..<slash]) }
        if let q = raw.firstIndex(of: "?") { raw = String(raw[..<q]) }
        while raw.hasSuffix(".") { raw.removeLast() }
        if raw.isEmpty { return "" }
        let host = raw.lowercased().contains(".maas.aliyuncs.com") ? raw : "\(raw).\(region).maas.aliyuncs.com"
        let m = model.trimmingCharacters(in: .whitespacesAndNewlines)
        if m.isEmpty {
            return "https://\(host)/api/v1/webrtc/realtime"
        }
        let enc = m.addingPercentEncoding(withAllowedCharacters: CharacterSet.alphanumerics.union(CharacterSet(charactersIn: "-_."))) ?? m
        return "https://\(host)/api/v1/webrtc/realtime?model=\(enc)"
    }

    @objc private func voicePresetChanged() {
        let key = selectedVoicePresetKey()
        let isCustom = (key == "custom")
        txtRealtimeHost.isEnabled = !isCustom
        cmbVoiceModel.isEnabled = true
        txtRealtimeURL.isEditable = isCustom
        if !isCustom && cmbVoiceModel.stringValue.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            cmbVoiceModel.stringValue = "qwen3.8-omni-flash-realtime"
        }
        updateRealtimeURLPreview()
    }

    @objc private func updateRealtimeURLPreview() {
        let key = selectedVoicePresetKey()
        if key == "custom" { return }
        txtRealtimeURL.stringValue = buildBailianURL(
            preset: key,
            hostOrID: txtRealtimeHost.stringValue,
            model: cmbVoiceModel.stringValue
        )
    }

    func controlTextDidChange(_ obj: Notification) {
        if let tf = obj.object as? NSControl, (tf === txtRealtimeHost || tf === cmbVoiceModel) {
            updateRealtimeURLPreview()
        }
    }

    func comboBoxSelectionDidChange(_ notification: Notification) {
        if let cb = notification.object as? NSComboBox, cb === cmbVoiceModel {
            DispatchQueue.main.async { self.updateRealtimeURLPreview() }
        }
    }

    @objc private func saveClicked() {
        let paths = resolveUserConfigPaths(appRoot: appRoot)
        let payload: [String: Any] = [
            "config_path": paths.configPath,
            "env_path": paths.envPath,
            "provider": popProvider.titleOfSelectedItem ?? "custom",
            "base_url": txtBaseURL.stringValue.trimmingCharacters(in: .whitespacesAndNewlines),
            "primary_model": txtPrimary.stringValue.trimmingCharacters(in: .whitespacesAndNewlines),
            "api_key": txtApiKey.stringValue.trimmingCharacters(in: .whitespacesAndNewlines),
            "dual_model_enabled": (chkDual.state == .on),
            "secondary_model": txtSecondary.stringValue.trimmingCharacters(in: .whitespacesAndNewlines),
            "voice_mode": popVoiceMode.titleOfSelectedItem ?? "auto",
            "realtime_upstream_url": txtRealtimeURL.stringValue.trimmingCharacters(in: .whitespacesAndNewlines),
            "realtime_model": cmbVoiceModel.stringValue.trimmingCharacters(in: .whitespacesAndNewlines),
            "realtime_api_key": txtRealtimeKey.stringValue.trimmingCharacters(in: .whitespacesAndNewlines),
        ]
        let pyScript = """
        import json, sys
        from pathlib import Path
        from skydiving.config import load_config
        from skydiving.ui import apply_ui_config_update, build_ui_state
        req = json.loads(sys.stdin.read())
        cp = Path(req.pop("config_path"))
        ep = Path(req.pop("env_path"))
        cfg = load_config(cp if cp.is_file() else None)
        apply_ui_config_update(cfg, req, config_path=cp, env_path=ep)
        st = build_ui_state(cfg, env_path=ep, trace_stats={}, pool_stats={}, route_status={})
        print(json.dumps({"status": "saved", "config_path": str(cp), "api_key_set": st["api_key_set"], "api_key_hint": st["api_key_hint"]}, ensure_ascii=False))
        """
        let (code, out) = runPythonJSON(script: pyScript, stdinPayload: payload)
        txtApiKey.stringValue = ""
        txtRealtimeKey.stringValue = ""
        if code == 0 {
            logMessage("Settings saved to \(paths.configPath) (secret masked).")
            loadCurrentState()
            txtOutput.string = t("已保存配置并写入本地 .env（0600 权限，密钥已脱敏）。\n", "Settings saved and key written to local .env (0600, masked).\n") + out
            onStatusChange(t("配置已保存", "Settings saved"))
        } else {
            logMessage("Settings save failed: \(out)")
            txtOutput.string = t("保存失败：\n", "Save failed:\n") + out
        }
    }

    @objc private func doctorClicked() {
        let paths = resolveUserConfigPaths(appRoot: appRoot)
        let pyScript = """
        import json, sys
        from pathlib import Path
        from skydiving.config import load_config
        from skydiving.doctor import run_doctor
        req = json.loads(sys.stdin.read())
        cp = Path(req["config_path"])
        cfg_p = cp if cp.is_file() else None
        cfg = load_config(cfg_p)
        print(json.dumps(run_doctor(cfg, config_path=cfg_p), ensure_ascii=False, indent=2))
        """
        let (_, out) = runPythonJSON(script: pyScript, stdinPayload: ["config_path": paths.configPath])
        txtOutput.string = out
    }

    @objc private func rollbackClicked() {
        let paths = resolveUserConfigPaths(appRoot: appRoot)
        let pyScript = """
        import json, sys
        from pathlib import Path
        from skydiving.config import load_config
        from skydiving.routes import TransactionalRouteManager
        req = json.loads(sys.stdin.read())
        cp = Path(req["config_path"])
        cfg = load_config(cp if cp.is_file() else None)
        mgr = TransactionalRouteManager(
            state_dir=cfg.routing.state_dir, hosts_file=cfg.routing.hosts_file,
            pf_anchor=cfg.routing.pf_anchor, pf_anchor_file=cfg.routing.pf_anchor_file,
            target_hosts=cfg.server.target_hosts, split_tls_port=cfg.server.split_tls_port,
            socks5_port=cfg.server.socks5_port, ca_cert_path=cfg.routing.ca_cert_path,
        )
        print(json.dumps(mgr.rollback(dry_run=False), ensure_ascii=False, indent=2))
        """
        let (_, out) = runPythonJSON(script: pyScript, stdinPayload: ["config_path": paths.configPath])
        txtOutput.string = out
        onStatusChange(t("已执行回滚", "Rollback executed"))
    }
}

final class SkydivingMenuBarApp: NSObject, NSApplicationDelegate {
    private var statusItem: NSStatusItem!
    private var statusLine: NSMenuItem!
    private var startMenuItem: NSMenuItem!
    private var stopMenuItem: NSMenuItem!
    private var isServiceRunning: Bool = false
    private var serverProcess: Process?
    private var settingsController: SettingsWindowController?
    private var updateProgressController: UpdateProgressWindowController?
    private var activeDownloader: AppUpdateDownloader?
    private var lang: String
    private let rootDir: String

    init(rootDir: String) {
        self.rootDir = rootDir
        self.lang = loadSavedLanguage()
        super.init()
    }

    private func t(_ zh: String, _ en: String) -> String {
        return lang == "zh" ? zh : en
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        logMessage("Launching Skydiving menu bar (v0.2.2). rootDir=\(rootDir), lang=\(lang)")

        let item = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
        self.statusItem = item
        if let button = item.button {
            if #available(macOS 11.0, *),
               let img = NSImage(systemSymbolName: "airplane.circle", accessibilityDescription: "Skydiving") {
                img.isTemplate = true
                button.image = img
                button.imagePosition = .imageLeading
                button.title = " SD"
            } else {
                button.title = "SD"
            }
            button.toolTip = "Skydiving"
        }

        setupMainMenu()
        rebuildMenu()

        if findPython3() == nil {
            statusLine.title = t("状态：未检测到 python3", "Status: python3 not found")
            showAlert(
                title: t("Skydiving 未检测到 Python 3", "Python 3 Not Found"),
                message: t(
                    "请安装 Python 3.11+（例如 brew install python），然后重启 Skydiving。",
                    "Please install Python 3.11+ (e.g. brew install python) and restart Skydiving."
                )
            )
            return
        }
        if !FileManager.default.fileExists(atPath: rootDir + "/src/skydiving") {
            statusLine.title = t("状态：缺少 src/ 目录", "Status: missing src/")
            showAlert(
                title: t("Skydiving 资源目录缺失", "Missing Resources"),
                message: t("未找到 \(rootDir)/src/skydiving。", "Could not find \(rootDir)/src/skydiving.")
            )
            return
        }
        logMessage("Status bar item initialized successfully.")
        DispatchQueue.global(qos: .utility).async {
            let ok = self.checkHealthz()
            DispatchQueue.main.async {
                if ok { self.setRunningUI(true) }
            }
        }
    }

    private func setupMainMenu() {
        let mainMenu = NSMenu()

        let appMenuItem = NSMenuItem()
        let appMenu = NSMenu()
        appMenu.addItem(withTitle: t("退出 Skydiving", "Quit Skydiving"), action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q")
        appMenuItem.submenu = appMenu
        mainMenu.addItem(appMenuItem)

        let editMenuItem = NSMenuItem()
        let editMenu = NSMenu(title: t("编辑", "Edit"))
        editMenu.addItem(withTitle: t("撤销", "Undo"), action: Selector(("undo:")), keyEquivalent: "z")
        let redoItem = NSMenuItem(title: t("重做", "Redo"), action: Selector(("redo:")), keyEquivalent: "Z")
        redoItem.keyEquivalentModifierMask = [.command, .shift]
        editMenu.addItem(redoItem)
        editMenu.addItem(NSMenuItem.separator())
        editMenu.addItem(withTitle: t("剪切", "Cut"), action: #selector(NSText.cut(_:)), keyEquivalent: "x")
        editMenu.addItem(withTitle: t("复制", "Copy"), action: #selector(NSText.copy(_:)), keyEquivalent: "c")
        editMenu.addItem(withTitle: t("粘贴", "Paste"), action: #selector(NSText.paste(_:)), keyEquivalent: "v")
        editMenu.addItem(withTitle: t("全选", "Select All"), action: #selector(NSText.selectAll(_:)), keyEquivalent: "a")
        editMenu.items.forEach { $0.target = nil }
        editMenuItem.submenu = editMenu
        mainMenu.addItem(editMenuItem)

        let winMenuItem = NSMenuItem()
        let winMenu = NSMenu(title: t("窗口", "Window"))
        let closeItem = NSMenuItem(title: t("关闭窗口", "Close Window"), action: #selector(NSWindow.performClose(_:)), keyEquivalent: "w")
        closeItem.target = nil
        winMenu.addItem(closeItem)
        winMenuItem.submenu = winMenu
        mainMenu.addItem(winMenuItem)

        NSApp.mainMenu = mainMenu
    }

    private func rebuildMenu() {
        let menu = NSMenu()
        let line = NSMenuItem(title: currentStatusTitle(), action: nil, keyEquivalent: "")
        line.isEnabled = false
        self.statusLine = line
        menu.addItem(line)
        menu.addItem(NSMenuItem.separator())

        menu.addItem(withTitle: t("设置与密钥…", "Settings & API Key…"), action: #selector(openSettings), keyEquivalent: ",")
        let sItem = NSMenuItem(title: t("启动", "Start"), action: #selector(startService), keyEquivalent: "s")
        sItem.isEnabled = !isServiceRunning
        self.startMenuItem = sItem
        menu.addItem(sItem)
        let xItem = NSMenuItem(title: t("停止并回滚", "Stop & Rollback"), action: #selector(stopService), keyEquivalent: "x")
        xItem.isEnabled = isServiceRunning
        self.stopMenuItem = xItem
        menu.addItem(xItem)
        menu.addItem(withTitle: t("接管流量（管理员授权）…", "Enable Routing (Admin)…"), action: #selector(enableRoutingAdmin), keyEquivalent: "")
        menu.addItem(withTitle: t("生成本地 CA 证书", "Generate Local CA Cert"), action: #selector(generateLocalCA), keyEquivalent: "")
        menu.addItem(withTitle: t("检查更新", "Check for Updates"), action: #selector(checkUpdates), keyEquivalent: "u")
        menu.addItem(withTitle: t("环境体检", "Doctor"), action: #selector(runDoctor), keyEquivalent: "d")

        let langMenuItem = NSMenuItem(title: t("语言 / Language", "Language / 语言"), action: nil, keyEquivalent: "")
        let langSub = NSMenu()
        let zhItem = NSMenuItem(title: "中文", action: #selector(switchToZh), keyEquivalent: "")
        zhItem.state = (lang == "zh") ? .on : .off
        zhItem.target = self
        let enItem = NSMenuItem(title: "English", action: #selector(switchToEn), keyEquivalent: "")
        enItem.state = (lang == "en") ? .on : .off
        enItem.target = self
        langSub.addItem(zhItem)
        langSub.addItem(enItem)
        langMenuItem.submenu = langSub
        menu.addItem(langMenuItem)

        menu.addItem(withTitle: t("查看日志", "Open Log"), action: #selector(openLog), keyEquivalent: "l")
        menu.addItem(NSMenuItem.separator())
        menu.addItem(withTitle: t("退出", "Quit"), action: #selector(quitApp), keyEquivalent: "q")

        menu.items.forEach { if $0.action != nil { $0.target = self } }
        statusItem.menu = menu
    }

    func applicationWillTerminate(_ notification: Notification) {
        if let proc = serverProcess, proc.isRunning {
            proc.terminate()
        }
        logMessage("Skydiving menu bar exiting.")
    }

    private func showAlert(title: String, message: String) {
        logMessage("ALERT: \(title) — \(message)")
        DispatchQueue.main.async {
            NSApp.activate(ignoringOtherApps: true)
            let alert = NSAlert()
            alert.messageText = title
            alert.informativeText = message
            alert.alertStyle = .informational
            alert.addButton(withTitle: "OK")
            alert.runModal()
        }
    }

    @discardableResult
    private func runPython(_ args: [String], trackAsServer: Bool = false) -> Process? {
        guard let py = findPython3() else {
            showAlert(title: t("未找到 python3", "python3 Not Found"), message: t("请先安装 Python 3.11+。", "Please install Python 3.11+."))
            return nil
        }
        let task = Process()
        task.executableURL = URL(fileURLWithPath: py)
        task.arguments = ["-m", "skydiving"] + args
        task.currentDirectoryURL = URL(fileURLWithPath: rootDir)

        var env = ProcessInfo.processInfo.environment
        let prevPP = env["PYTHONPATH"] ?? ""
        env["PYTHONPATH"] = prevPP.isEmpty ? "\(rootDir)/src" : "\(rootDir)/src:\(prevPP)"
        let extraPath = "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"
        env["PATH"] = extraPath + ((env["PATH"] ?? "").isEmpty ? "" : ":\(env["PATH"]!)")
        task.environment = env

        let logFile = logDirURL().appendingPathComponent("menubar.log")
        if let handle = try? FileHandle(forWritingTo: logFile) {
            handle.seekToEndOfFile()
            task.standardOutput = handle
            task.standardError = handle
        }

        do {
            try task.run()
            logMessage("Started python3 \(args.joined(separator: " ")) (pid=\(task.processIdentifier))")
            if trackAsServer {
                self.serverProcess = task
            }
            return task
        } catch {
            statusLine.title = t("状态：启动失败", "Status: Launch failed")
            showAlert(title: t("启动失败", "Launch Failed"), message: error.localizedDescription)
            return nil
        }
    }

    @objc private func openSettings() {
        if settingsController == nil {
            settingsController = SettingsWindowController(appRoot: rootDir, lang: lang) { [weak self] msg in
                self?.statusLine.title = (self?.t("状态：", "Status: ") ?? "") + msg
            }
        } else {
            settingsController?.applyLanguage(lang)
        }
        settingsController?.show()
    }

    private func serviceLogURL() -> URL {
        return logDirURL().appendingPathComponent("service.log")
    }

    private func tailServiceLog(lines: Int = 12) -> String {
        guard let data = try? Data(contentsOf: serviceLogURL()),
              let text = String(data: data, encoding: .utf8) else {
            return ""
        }
        return text.split(separator: "\n", omittingEmptySubsequences: false).suffix(lines).joined(separator: "\n")
    }

    private func checkHealthz(port: Int = 8765) -> Bool {
        let (code, _, _) = runShell("/usr/bin/curl", ["-fsS", "--max-time", "1", "http://127.0.0.1:\(port)/healthz"])
        return code == 0
    }

    private func isHostsRouted() -> Bool {
        guard let hostsText = try? String(contentsOfFile: "/etc/hosts", encoding: .utf8) else { return false }
        return hostsText.contains("SKYDIVING MANAGED ROUTE")
    }

    private func currentStatusTitle() -> String {
        if !isServiceRunning {
            return isHostsRouted()
                ? t("状态：已停止（Hosts 残留接管块）", "Status: Stopped (hosts block present)")
                : t("状态：已停止", "Status: Stopped")
        }
        return isHostsRouted()
            ? t("状态：已接管流量 (127.0.0.1:8765)", "Status: Traffic routed (127.0.0.1:8765)")
            : t("状态：本地服务运行中（未接管流量）", "Status: Local proxy running (traffic not routed)")
    }

    private func setRunningUI(_ running: Bool, customTitle: String? = nil) {
        self.isServiceRunning = running
        self.statusLine.title = customTitle ?? currentStatusTitle()
        self.startMenuItem?.isEnabled = !running
        self.stopMenuItem?.isEnabled = running || isHostsRouted()
    }

    private func shellSingleQuote(_ s: String) -> String {
        return "'" + s.replacingOccurrences(of: "'", with: "'\\''") + "'"
    }

    private func runAdminShell(_ command: String) -> (Int32, String) {
        let escaped = command
            .replacingOccurrences(of: "\\", with: "\\\\")
            .replacingOccurrences(of: "\"", with: "\\\"")
        let appleScript = "do shell script \"\(escaped)\" with administrator privileges"
        let (code, outData, errData) = runShell("/usr/bin/osascript", ["-e", appleScript])
        let outStr = String(data: outData, encoding: .utf8) ?? ""
        let errStr = String(data: errData, encoding: .utf8) ?? ""
        return (code, (outStr + "\n" + errStr).trimmingCharacters(in: .whitespacesAndNewlines))
    }

    @objc private func enableRoutingAdmin() {
        guard let py = findPython3() else {
            showAlert(title: t("未找到 python3", "python3 Not Found"), message: t("请先安装 Python 3.9+。", "Please install Python 3.9+."))
            return
        }
        let paths = resolveUserConfigPaths(appRoot: rootDir)
        let cfgFlag = FileManager.default.fileExists(atPath: paths.configPath) ? "--config \(shellSingleQuote(paths.configPath)) " : ""
        let pyPath = shellSingleQuote(rootDir + "/src")
        let dataDir = URL(fileURLWithPath: paths.envPath).deletingLastPathComponent().path
        let pfAnchor = "com.apple/com.skydiving.local"
        let pfRule = "rdr on lo0 inet proto tcp from 127.0.0.1 to 127.0.0.1 port 443 -> 127.0.0.1 port 8443\nrdr on lo0 inet6 proto tcp from ::1 to ::1 port 443 -> ::1 port 8443\n"
        let cmd = "cd \(shellSingleQuote(dataDir)) && PYTHONPATH=\(pyPath) \(shellSingleQuote(py)) -m skydiving \(cfgFlag)routes apply --apply && printf %b \(shellSingleQuote(pfRule)) | /sbin/pfctl -a \(pfAnchor) -f - && (/sbin/pfctl -E >/dev/null 2>&1 || true) && (dscacheutil -flushcache || true) && (killall -HUP mDNSResponder || true)"
        logMessage("Requesting admin privileges to enable routing.")
        DispatchQueue.global(qos: .userInitiated).async {
            let (code, output) = self.runAdminShell(cmd)
            DispatchQueue.main.async {
                self.setRunningUI(self.isServiceRunning)
                if code == 0 {
                    logMessage("Routing enabled via admin authorization.")
                    self.showAlert(title: self.t("已接管流量", "Routing Enabled"), message: self.t("已写入 /etc/hosts 并刷新 DNS。停止时请点击「停止并回滚」。", "Updated /etc/hosts and flushed DNS. Use 'Stop & Rollback' to revert."))
                } else {
                    logMessage("Enable routing failed/cancelled (code=\(code)): \(output)")
                    self.showAlert(title: self.t("接管流量未完成", "Routing Not Enabled"), message: output.isEmpty ? self.t("已取消或授权失败。", "Cancelled or authorization failed.") : output)
                }
            }
        }
    }

    @objc private func generateLocalCA() {
        guard let py = findPython3() else {
            showAlert(title: t("未找到 python3", "python3 Not Found"), message: t("请先安装 Python 3.9+。", "Please install Python 3.9+."))
            return
        }
        let paths = resolveUserConfigPaths(appRoot: rootDir)
        var args = ["ca-init"]
        if FileManager.default.fileExists(atPath: paths.configPath) {
            args = ["--config", paths.configPath] + args
        }
        DispatchQueue.global(qos: .userInitiated).async {
            let task = Process()
            task.executableURL = URL(fileURLWithPath: py)
            task.arguments = ["-m", "skydiving"] + args
            task.currentDirectoryURL = URL(fileURLWithPath: self.rootDir)
            var env = ProcessInfo.processInfo.environment
            let existingPP = env["PYTHONPATH"] ?? ""
            env["PYTHONPATH"] = existingPP.isEmpty ? self.rootDir + "/src" : self.rootDir + "/src:" + existingPP
            env["SKYDIVING_ENV_FILE"] = paths.envPath
            task.environment = env
            let pipe = Pipe()
            task.standardOutput = pipe
            task.standardError = pipe
            do {
                try task.run()
                task.waitUntilExit()
                let data = pipe.fileHandleForReading.readDataToEndOfFile()
                let out = String(data: data, encoding: .utf8) ?? ""
                DispatchQueue.main.async {
                    if task.terminationStatus == 0 {
                        logMessage("Local CA ready (ca-init exit 0).")
                        self.showAlert(title: self.t("本地 CA 证书已就绪", "Local CA Ready"), message: out)
                    } else {
                        logMessage("Local CA generation failed: \(out)")
                        self.showAlert(title: self.t("生成 CA 证书失败", "CA Generation Failed"), message: out)
                    }
                }
            } catch {
                DispatchQueue.main.async {
                    self.showAlert(title: self.t("生成 CA 证书失败", "CA Generation Failed"), message: error.localizedDescription)
                }
            }
        }
    }

    @objc private func startService() {
        if let proc = serverProcess, proc.isRunning {
            DispatchQueue.global(qos: .userInitiated).async {
                let ok = self.checkHealthz()
                DispatchQueue.main.async {
                    if ok { self.setRunningUI(true) }
                }
            }
            return
        }
        guard let py = findPython3() else {
            setRunningUI(false, customTitle: t("状态：启动失败（未找到 python3）", "Status: Start failed (no python3)"))
            showAlert(title: t("未找到 python3", "python3 Not Found"), message: t("请先安装 Python 3.9+。", "Please install Python 3.9+."))
            return
        }

        let paths = resolveUserConfigPaths(appRoot: rootDir)
        statusLine.title = t("状态：正在启动…", "Status: Starting…")
        startMenuItem?.isEnabled = false
        stopMenuItem?.isEnabled = true

        // Prepare fresh service.log header so any error tail is unambiguous
        let svcLog = serviceLogURL()
        let header = "[\(ISO8601DateFormatter().string(from: Date()))] Starting skydiving serve\n"
        try? header.write(to: svcLog, atomically: true, encoding: .utf8)

        var args = ["-m", "skydiving"]
        if FileManager.default.fileExists(atPath: paths.configPath) {
            args += ["--config", paths.configPath]
        }
        args.append("serve")

        let task = Process()
        task.executableURL = URL(fileURLWithPath: py)
        task.arguments = args
        task.currentDirectoryURL = URL(fileURLWithPath: rootDir)

        var env = ProcessInfo.processInfo.environment
        let prevPP = env["PYTHONPATH"] ?? ""
        env["PYTHONPATH"] = prevPP.isEmpty ? "\(rootDir)/src" : "\(rootDir)/src:\(prevPP)"
        env["PYTHONUNBUFFERED"] = "1"
        env["SKYDIVING_ENV_FILE"] = paths.envPath
        let extraPath = "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"
        env["PATH"] = extraPath + ((env["PATH"] ?? "").isEmpty ? "" : ":\(env["PATH"]!)")
        task.environment = env

        if let fh = try? FileHandle(forWritingTo: svcLog) {
            fh.seekToEndOfFile()
            task.standardOutput = fh
            task.standardError = fh
        }

        do {
            try task.run()
            self.serverProcess = task
            logMessage("Started service pid=\(task.processIdentifier) py=\(py) args=\(args.joined(separator: " "))")
        } catch {
            setRunningUI(false, customTitle: t("状态：启动失败", "Status: Start failed"))
            showAlert(title: t("启动失败", "Start Failed"), message: error.localizedDescription)
            return
        }

        // Poll /healthz every 250ms for up to 8s (never hang forever!)
        DispatchQueue.global(qos: .userInitiated).async {
            for _ in 0..<32 {
                if self.checkHealthz() {
                    DispatchQueue.main.async {
                        self.setRunningUI(true)
                        logMessage("Service healthy on http://127.0.0.1:8765/healthz")
                    }
                    return
                }
                if !task.isRunning {
                    let tail = self.tailServiceLog(lines: 12)
                    DispatchQueue.main.async {
                        self.serverProcess = nil
                        self.setRunningUI(false, customTitle: self.t("状态：启动失败", "Status: Start failed"))
                        self.showAlert(
                            title: self.t("Skydiving 启动失败", "Skydiving Failed to Start"),
                            message: tail.isEmpty ? self.t("进程已退出，请查看 ~/Library/Logs/Skydiving/service.log。", "Process exited early. Check ~/Library/Logs/Skydiving/service.log.") : tail
                        )
                    }
                    return
                }
                Thread.sleep(forTimeInterval: 0.25)
            }
            let tail = self.tailServiceLog(lines: 12)
            DispatchQueue.main.async {
                self.setRunningUI(false, customTitle: self.t("状态：启动超时", "Status: Start timed out"))
                self.showAlert(
                    title: self.t("启动超时", "Start Timed Out"),
                    message: tail.isEmpty ? self.t("8 秒内未响应 /healthz，请查看 ~/Library/Logs/Skydiving/service.log。", "No /healthz response within 8s. Check ~/Library/Logs/Skydiving/service.log.") : tail
                )
            }
        }
    }

    @objc private func stopService() {
        statusLine.title = t("状态：正在停止…", "Status: Stopping…")
        if let proc = serverProcess, proc.isRunning {
            proc.terminate()
            let deadline = Date().addingTimeInterval(2.0)
            while proc.isRunning && Date() < deadline {
                Thread.sleep(forTimeInterval: 0.1)
            }
        }
        serverProcess = nil
        // Rollback hosts only if our managed marker is present (request admin auth)
        if isHostsRouted(), let py = findPython3() {
            let paths = resolveUserConfigPaths(appRoot: rootDir)
            let cfgFlag = FileManager.default.fileExists(atPath: paths.configPath) ? "--config \(shellSingleQuote(paths.configPath)) " : ""
            let pyPath = shellSingleQuote(rootDir + "/src")
            let dataDir = URL(fileURLWithPath: paths.envPath).deletingLastPathComponent().path
            let pfAnchor = "com.apple/com.skydiving.local"
            let cmd = "cd \(shellSingleQuote(dataDir)) && (/sbin/pfctl -a \(pfAnchor) -F nat >/dev/null 2>&1 || true) && PYTHONPATH=\(pyPath) \(shellSingleQuote(py)) -m skydiving \(cfgFlag)routes rollback --apply && (dscacheutil -flushcache || true) && (killall -HUP mDNSResponder || true)"
            let (code, output) = runAdminShell(cmd)
            if code != 0 {
                logMessage("Admin rollback failed/cancelled (code=\(code)): \(output)")
                showAlert(title: t("回滚 Hosts 失败", "Hosts Rollback Failed"), message: output)
            }
        }
        setRunningUI(false)
        logMessage("Service stopped.")
    }

    @objc private func runDoctor() {
        openSettings()
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.1) {
            let paths = resolveUserConfigPaths(appRoot: self.rootDir)
            self.runPython(["--config", paths.configPath, "doctor"])
        }
    }

    private func currentVersion() -> String {
        if let v = Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String, !v.isEmpty {
            return v
        }
        return "0.2.2"
    }

    private func parseSemver(_ s: String) -> (Int, Int, Int)? {
        let cleaned = s.trimmingCharacters(in: .whitespacesAndNewlines)
            .replacingOccurrences(of: "^v", with: "", options: .regularExpression)
            .split(separator: "-", maxSplits: 1).first.map(String.init) ?? ""
        let parts = cleaned.split(separator: ".").compactMap { Int($0) }
        guard parts.count >= 3 else { return nil }
        return (parts[0], parts[1], parts[2])
    }

    private func isNewer(_ latest: String, than current: String) -> Bool {
        guard let l = parseSemver(latest), let c = parseSemver(current) else { return false }
        return l > c
    }

    private func runShell(_ exe: String, _ args: [String]) -> (Int32, Data, Data) {
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: exe)
        proc.arguments = args
        let outP = Pipe()
        let errP = Pipe()
        proc.standardOutput = outP
        proc.standardError = errP
        do {
            try proc.run()
            let outData = outP.fileHandleForReading.readDataToEndOfFile()
            let errData = errP.fileHandleForReading.readDataToEndOfFile()
            proc.waitUntilExit()
            return (proc.terminationStatus, outData, errData)
        } catch {
            return (1, Data(), Data(error.localizedDescription.utf8))
        }
    }

    private func ensureProgressController() -> UpdateProgressWindowController {
        if let pc = updateProgressController {
            pc.applyLanguage(lang)
            return pc
        }
        let pc = UpdateProgressWindowController(lang: lang)
        self.updateProgressController = pc
        return pc
    }

    @objc private func checkUpdates() {
        let cur = currentVersion()
        statusLine.title = t("状态：正在检查更新…", "Status: Checking updates…")
        logMessage("Checking for updates (current=v\(cur))")

        let pc = ensureProgressController()
        pc.showIndeterminate(t("正在检查更新…", "Checking for updates…"))

        DispatchQueue.global(qos: .userInitiated).async {
            let url = "https://api.github.com/repos/wangdada8208/Skydiving/releases/latest"
            let (code, out, err) = self.runShell("/usr/bin/curl", [
                "-fsSL", "--max-time", "15",
                "-H", "Accept: application/vnd.github+json",
                "-H", "User-Agent: Skydiving/\(cur)",
                url
            ])

            DispatchQueue.main.async {
                pc.hide()
                guard code == 0,
                      let obj = try? JSONSerialization.jsonObject(with: out) as? [String: Any],
                      let tag = obj["tag_name"] as? String else {
                    let errMsg = String(data: err, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? "Unknown error"
                    self.statusLine.title = self.t("状态：检查更新失败", "Status: Update check failed")
                    self.showAlert(
                        title: self.t("检查更新失败", "Update Check Failed"),
                        message: self.t("无法获取 GitHub Release 信息：\n\(errMsg)", "Could not fetch GitHub Release info:\n\(errMsg)")
                    )
                    return
                }

                let releaseURL = (obj["html_url"] as? String) ?? "https://github.com/wangdada8208/Skydiving/releases"
                var macZipURL: String? = nil
                if let assets = obj["assets"] as? [[String: Any]] {
                    for a in assets {
                        if (a["name"] as? String) == "Skydiving-macOS.zip",
                           let dl = a["browser_download_url"] as? String {
                            macZipURL = dl
                            break
                        }
                    }
                }

                if !self.isNewer(tag, than: cur) {
                    self.statusLine.title = self.t("状态：已是最新 (v\(cur))", "Status: Up to date (v\(cur))")
                    self.showAlert(
                        title: self.t("已是最新版本", "You're Up to Date"),
                        message: self.t("当前版本 v\(cur) 已是最新（远端最新：\(tag)）。", "Current version v\(cur) is the latest (GitHub latest: \(tag)).")
                    )
                    return
                }

                self.statusLine.title = self.t("状态：发现新版本 \(tag)", "Status: Update available (\(tag))")
                NSApp.activate(ignoringOtherApps: true)
                let alert = NSAlert()
                alert.messageText = self.t("发现新版本 \(tag)", "Update Available: \(tag)")
                alert.informativeText = self.t(
                    "当前版本：v\(cur)\n最新版本：\(tag)\n\n点击「立即更新并重启」将自动下载并替换 Skydiving.app，您的配置与密钥（~/Library/Application Support/Skydiving/）将被完整保留。",
                    "Current: v\(cur)\nLatest: \(tag)\n\nUpdate & Restart will replace Skydiving.app while preserving your settings and API keys in ~/Library/Application Support/Skydiving/."
                )
                alert.alertStyle = .informational
                alert.addButton(withTitle: self.t("立即更新并重启", "Update & Restart"))
                alert.addButton(withTitle: self.t("打开 Release 页面", "Open Releases"))
                alert.addButton(withTitle: self.t("取消", "Cancel"))
                let resp = alert.runModal()
                if resp == .alertFirstButtonReturn {
                    guard let zipURL = macZipURL else {
                        if let u = URL(string: releaseURL) { NSWorkspace.shared.open(u) }
                        return
                    }
                    self.performMacAppUpdate(zipURL: zipURL, tag: tag)
                } else if resp == .alertSecondButtonReturn {
                    if let u = URL(string: releaseURL) { NSWorkspace.shared.open(u) }
                }
            }
        }
    }

    private func performMacAppUpdate(zipURL: String, tag: String) {
        let bundlePath = Bundle.main.bundlePath
        guard bundlePath.hasSuffix(".app") else {
            showAlert(
                title: t("无法自动替换", "Cannot Auto-Replace"),
                message: t("当前不是 .app 包运行环境，请通过命令行运行 skydiving update --apply。", "Not running from a .app bundle. Run: skydiving update --apply")
            )
            return
        }
        guard let url = URL(string: zipURL) else { return }

        let pc = ensureProgressController()
        pc.showDeterminate(t("正在下载 \(tag)（0%）…", "Downloading \(tag) (0%)…"), percent: 0)
        statusLine.title = t("状态：正在下载 \(tag)…", "Status: Downloading \(tag)…")
        logMessage("Downloading update \(tag) from \(zipURL)")

        let dl = AppUpdateDownloader(
            tag: tag,
            lang: lang,
            bundlePath: bundlePath,
            onProgress: { [weak self] pct, written, expected in
                guard let self = self else { return }
                let kbDone = written / 1024
                let label: String
                if expected > 0 {
                    let kbTotal = max(1, expected / 1024)
                    label = self.t("正在下载 \(tag)（\(Int(pct))% · \(kbDone) KB / \(kbTotal) KB）", "Downloading \(tag) (\(Int(pct))% · \(kbDone) KB / \(kbTotal) KB)")
                } else {
                    label = self.t("正在下载 \(tag)（\(kbDone) KB）…", "Downloading \(tag) (\(kbDone) KB)…")
                }
                DispatchQueue.main.async {
                    pc.showDeterminate(label, percent: pct)
                }
            },
            onExtracting: { [weak self] in
                guard let self = self else { return }
                DispatchQueue.main.async {
                    pc.showIndeterminate(self.t("正在解压校验…", "Verifying & extracting…"))
                }
            },
            onRestarting: { [weak self] in
                guard let self = self else { return }
                DispatchQueue.main.async {
                    pc.showIndeterminate(self.t("即将自动重启…", "Restarting…"))
                    logMessage("Spawned update swap helper for \(tag); terminating.")
                    DispatchQueue.main.asyncAfter(deadline: .now() + 0.3) {
                        NSApp.terminate(nil)
                    }
                }
            },
            onError: { [weak self] msg in
                guard let self = self else { return }
                DispatchQueue.main.async {
                    pc.hide()
                    self.statusLine.title = self.t("状态：更新失败", "Status: Update failed")
                    self.showAlert(title: self.t("更新失败", "Update Failed"), message: msg)
                }
            }
        )
        self.activeDownloader = dl
        dl.start(url: url)
    }

    @objc private func switchToZh() {
        lang = "zh"
        saveLanguage("zh")
        setupMainMenu()
        rebuildMenu()
        settingsController?.applyLanguage("zh")
    }

    @objc private func switchToEn() {
        lang = "en"
        saveLanguage("en")
        setupMainMenu()
        rebuildMenu()
        settingsController?.applyLanguage("en")
    }

    @objc private func openLog() {
        NSWorkspace.shared.open(logDirURL().appendingPathComponent("menubar.log"))
    }

    @objc private func quitApp() { NSApp.terminate(nil) }
}

final class UpdateProgressWindowController: NSObject {
    let window: NSWindow
    private var lang: String
    private let label = NSTextField(labelWithString: "")
    private let bar = NSProgressIndicator()

    init(lang: String) {
        self.lang = lang
        let rect = NSRect(x: 0, y: 0, width: 420, height: 120)
        self.window = NSWindow(
            contentRect: rect,
            styleMask: [.titled, .closable],
            backing: .buffered,
            defer: false
        )
        super.init()
        self.window.isReleasedWhenClosed = false
        self.window.center()
        self.window.level = .floating

        guard let content = window.contentView else { return }
        label.frame = NSRect(x: 24, y: 66, width: 372, height: 24)
        label.font = NSFont.systemFont(ofSize: 13)
        bar.frame = NSRect(x: 24, y: 34, width: 372, height: 20)
        bar.style = .bar
        bar.minValue = 0
        bar.maxValue = 100
        bar.isIndeterminate = true
        content.addSubview(label)
        content.addSubview(bar)
        applyLanguage(lang)
    }

    func applyLanguage(_ newLang: String) {
        self.lang = newLang
        window.title = (lang == "zh") ? "Skydiving 更新" : "Skydiving Update"
    }

    func showIndeterminate(_ text: String) {
        label.stringValue = text
        bar.isIndeterminate = true
        bar.startAnimation(nil)
        NSApp.activate(ignoringOtherApps: true)
        window.makeKeyAndOrderFront(nil)
    }

    func showDeterminate(_ text: String, percent: Double) {
        label.stringValue = text
        bar.stopAnimation(nil)
        bar.isIndeterminate = false
        bar.doubleValue = max(0, min(100, percent))
        NSApp.activate(ignoringOtherApps: true)
        window.makeKeyAndOrderFront(nil)
    }

    func hide() {
        bar.stopAnimation(nil)
        window.orderOut(nil)
    }
}

final class AppUpdateDownloader: NSObject, URLSessionDownloadDelegate {
    private let tag: String
    private let lang: String
    private let bundlePath: String
    private let onProgress: (Double, Int64, Int64) -> Void
    private let onExtracting: () -> Void
    private let onRestarting: () -> Void
    private let onError: (String) -> Void
    private var session: URLSession?

    init(
        tag: String,
        lang: String,
        bundlePath: String,
        onProgress: @escaping (Double, Int64, Int64) -> Void,
        onExtracting: @escaping () -> Void,
        onRestarting: @escaping () -> Void,
        onError: @escaping (String) -> Void
    ) {
        self.tag = tag
        self.lang = lang
        self.bundlePath = bundlePath
        self.onProgress = onProgress
        self.onExtracting = onExtracting
        self.onRestarting = onRestarting
        self.onError = onError
        super.init()
    }

    func start(url: URL) {
        let cfg = URLSessionConfiguration.default
        cfg.timeoutIntervalForRequest = 30
        cfg.timeoutIntervalForResource = 180
        let s = URLSession(configuration: cfg, delegate: self, delegateQueue: nil)
        self.session = s
        var req = URLRequest(url: url)
        req.setValue("Skydiving/updater", forHTTPHeaderField: "User-Agent")
        s.downloadTask(with: req).resume()
    }

    func urlSession(_ session: URLSession, downloadTask: URLSessionDownloadTask, didWriteData bytesWritten: Int64, totalBytesWritten: Int64, totalBytesExpectedToWrite: Int64) {
        let pct = totalBytesExpectedToWrite > 0 ? (Double(totalBytesWritten) * 100.0 / Double(totalBytesExpectedToWrite)) : 0
        onProgress(pct, totalBytesWritten, totalBytesExpectedToWrite)
    }

    func urlSession(_ session: URLSession, downloadTask: URLSessionDownloadTask, didFinishDownloadingTo location: URL) {
        onExtracting()
        let fm = FileManager.default
        let tmpDir = fm.temporaryDirectory.appendingPathComponent("skydiving_upd_\(UUID().uuidString)", isDirectory: true)
        do {
            try fm.createDirectory(at: tmpDir, withIntermediateDirectories: true)
            let zipURL = tmpDir.appendingPathComponent("Skydiving-macOS.zip")
            try fm.moveItem(at: location, to: zipURL)

            let extDir = tmpDir.appendingPathComponent("extracted", isDirectory: true)
            let proc = Process()
            proc.executableURL = URL(fileURLWithPath: "/usr/bin/ditto")
            proc.arguments = ["-x", "-k", zipURL.path, extDir.path]
            try proc.run()
            proc.waitUntilExit()

            let newApp = extDir.appendingPathComponent("Skydiving.app").path
            guard proc.terminationStatus == 0, fm.fileExists(atPath: newApp + "/Contents/MacOS/skydiving-menubar") else {
                onError(lang == "zh" ? "解压或校验 Skydiving.app 失败。" : "Failed to extract or verify Skydiving.app.")
                return
            }

            let pid = ProcessInfo.processInfo.processIdentifier
            let helper = tmpDir.appendingPathComponent("apply.sh")
            let sh = """
            #!/bin/sh
            while kill -0 \(pid) 2>/dev/null; do sleep 0.2; done
            rm -rf "\(bundlePath)"
            mv "\(newApp)" "\(bundlePath)"
            xattr -cr "\(bundlePath)" 2>/dev/null || true
            rm -rf "\(tmpDir.path)"
            open -n "\(bundlePath)"
            """
            try sh.write(to: helper, atomically: true, encoding: .utf8)
            try fm.setAttributes([.posixPermissions: 0o755], ofItemAtPath: helper.path)

            let applyProc = Process()
            applyProc.executableURL = URL(fileURLWithPath: "/bin/sh")
            applyProc.arguments = [helper.path]
            try applyProc.run()
            onRestarting()
        } catch {
            onError(error.localizedDescription)
        }
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
        if let err = error {
            onError(err.localizedDescription)
        }
    }
}

private let appRoot = resolveAppRoot()
private let app = NSApplication.shared
private let delegate = SkydivingMenuBarApp(rootDir: appRoot)
app.setActivationPolicy(.accessory)
app.delegate = delegate
app.run()
