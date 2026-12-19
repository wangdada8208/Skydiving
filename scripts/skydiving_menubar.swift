import AppKit
import Foundation

private let kProviders: [(name: String, baseURL: String, keyEnv: String)] = [
    ("custom", "https://api.example.com/v1", "CUSTOM_API_KEY"),
    ("openai", "https://api.openai.com/v1", "OPENAI_API_KEY"),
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
        "/opt/homebrew/bin/python3",
        "/usr/local/bin/python3",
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

final class SettingsWindowController: NSObject, NSWindowDelegate {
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

    private let popProvider = NSPopUpButton()
    private let txtBaseURL = NSTextField()
    private let txtPrimary = NSTextField()
    private let txtApiKey = NSSecureTextField()
    private let chkDual = NSButton(checkboxWithTitle: "", target: nil, action: nil)
    private let txtSecondary = NSTextField()

    private let btnSave = NSButton()
    private let btnDoctor = NSButton()
    private let btnRollback = NSButton()
    private let txtOutput = NSTextView()

    init(appRoot: String, lang: String, onStatusChange: @escaping (String) -> Void) {
        self.appRoot = appRoot
        self.lang = lang
        self.onStatusChange = onStatusChange

        let rect = NSRect(x: 0, y: 0, width: 540, height: 470)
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
        var y: CGFloat = 420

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
        cfg = load_config(cp if cp.is_file() else None)
        print(json.dumps(run_doctor(cfg), ensure_ascii=False, indent=2))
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
    private var serverProcess: Process?
    private var settingsController: SettingsWindowController?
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
        logMessage("Launching Skydiving menu bar (v0.1.3). rootDir=\(rootDir), lang=\(lang)")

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
    }

    private func rebuildMenu() {
        let menu = NSMenu()
        let line = NSMenuItem(title: t("状态：已就绪", "Status: Ready"), action: nil, keyEquivalent: "")
        line.isEnabled = false
        self.statusLine = line
        menu.addItem(line)
        menu.addItem(NSMenuItem.separator())

        menu.addItem(withTitle: t("设置与密钥…", "Settings & API Key…"), action: #selector(openSettings), keyEquivalent: ",")
        menu.addItem(withTitle: t("启动", "Start"), action: #selector(startService), keyEquivalent: "s")
        menu.addItem(withTitle: t("停止并回滚", "Stop & Rollback"), action: #selector(stopService), keyEquivalent: "x")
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

    @objc private func startService() {
        let paths = resolveUserConfigPaths(appRoot: rootDir)
        statusLine.title = t("状态：正在启动…", "Status: Starting…")
        runPython(["--config", paths.configPath, "up", "--apply"], trackAsServer: true)
    }

    @objc private func stopService() {
        let paths = resolveUserConfigPaths(appRoot: rootDir)
        statusLine.title = t("状态：正在停止…", "Status: Stopping…")
        runPython(["--config", paths.configPath, "down", "--apply"])
        if let proc = serverProcess, proc.isRunning {
            proc.terminate()
        }
        statusLine.title = t("状态：已停止", "Status: Stopped")
    }

    @objc private func runDoctor() {
        openSettings()
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.1) {
            let paths = resolveUserConfigPaths(appRoot: self.rootDir)
            self.runPython(["--config", paths.configPath, "doctor"])
        }
    }

    @objc private func checkUpdates() {
        statusLine.title = t("状态：正在检查更新…", "Status: Checking updates…")
        runPython(["update", "--apply"])
    }

    @objc private func switchToZh() {
        lang = "zh"
        saveLanguage("zh")
        rebuildMenu()
        settingsController?.applyLanguage("zh")
    }

    @objc private func switchToEn() {
        lang = "en"
        saveLanguage("en")
        rebuildMenu()
        settingsController?.applyLanguage("en")
    }

    @objc private func openLog() {
        NSWorkspace.shared.open(logDirURL().appendingPathComponent("menubar.log"))
    }

    @objc private func quitApp() { NSApp.terminate(nil) }
}

private let appRoot = resolveAppRoot()
private let app = NSApplication.shared
private let delegate = SkydivingMenuBarApp(rootDir: appRoot)
app.setActivationPolicy(.accessory)
app.delegate = delegate
app.run()
