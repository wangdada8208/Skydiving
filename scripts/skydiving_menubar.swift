import AppKit
import Foundation

private struct RuntimeStatusSnapshot {
    var httpPort: Int = 8765
    var splitTLSPort: Int = 8443
    var primaryHost: String = "chatgpt.com"
    var caCertPath: String = ""
    var leafCertPath: String = ""
    var stateDir: String = ""
    var pidFile: String = ""
    var primaryModel: String = ""
    var voiceMode: String = "auto"
    var voiceModel: String = ""
    var voiceConfigured: Bool = false
    var caExists: Bool = false
    var leafExists: Bool = false
    var caTrusted: Bool = false
    var hostsRouted: Bool = false
    var forwarderRunning: Bool = false
    var forwarderPortOpen: Bool = false
    var splitTLSOpen: Bool = false
    var serviceHealthy: Bool = false
}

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

private func shellSingleQuote(_ s: String) -> String {
    return "'" + s.replacingOccurrences(of: "'", with: "'\\''") + "'"
}

private var cachedPython3Path: String? = nil
private let pythonProbeLock = NSLock()

private func isPython311OrNewer(_ path: String, timeout: TimeInterval = 2.0) -> Bool {
    let fm = FileManager.default
    guard fm.isExecutableFile(atPath: path) else { return false }
    if path == "/usr/bin/python3" {
        let hasCLT = fm.isExecutableFile(atPath: "/Library/Developer/CommandLineTools/usr/bin/python3")
            || fm.isExecutableFile(atPath: "/Applications/Xcode.app/Contents/Developer/usr/bin/python3")
        if !hasCLT {
            return false
        }
    }
    let proc = Process()
    proc.executableURL = URL(fileURLWithPath: path)
    proc.arguments = ["-c", "import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)"]
    proc.standardInput = FileHandle.nullDevice
    proc.standardOutput = FileHandle.nullDevice
    proc.standardError = FileHandle.nullDevice

    let sem = DispatchSemaphore(value: 0)
    proc.terminationHandler = { _ in sem.signal() }
    do {
        try proc.run()
    } catch {
        return false
    }
    let waitResult = sem.wait(timeout: .now() + timeout)
    if waitResult == .timedOut {
        if proc.isRunning { proc.terminate() }
        return false
    }
    return proc.terminationStatus == 0
}

private func findPython3() -> String? {
    pythonProbeLock.lock()
    if let cached = cachedPython3Path, FileManager.default.isExecutableFile(atPath: cached) {
        pythonProbeLock.unlock()
        return cached
    }
    pythonProbeLock.unlock()

    let fm = FileManager.default
    let home = fm.homeDirectoryForCurrentUser.path
    var candidates: [String] = []
    var seen = Set<String>()

    func appendCandidate(_ p: String) {
        let trimmed = p.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, !seen.contains(trimmed) else { return }
        seen.insert(trimmed)
        candidates.append(trimmed)
    }

    // 1. PATH directories first
    let envPath = ProcessInfo.processInfo.environment["PATH"] ?? ""
    for dir in envPath.split(separator: ":").map(String.init) where !dir.isEmpty {
        for bin in ["python3.14", "python3.13", "python3.12", "python3.11", "python3"] {
            appendCandidate(dir + "/" + bin)
        }
    }

    // 2. Homebrew (Apple Silicon & Intel)
    for dir in ["/opt/homebrew/bin", "/usr/local/bin"] {
        for bin in ["python3.14", "python3.13", "python3.12", "python3.11", "python3"] {
            appendCandidate(dir + "/" + bin)
        }
    }

    // 3. Python.org Frameworks
    for ver in ["3.14", "3.13", "3.12", "3.11", "Current"] {
        appendCandidate("/Library/Frameworks/Python.framework/Versions/\(ver)/bin/python3")
    }

    // 4. pyenv
    appendCandidate("\(home)/.pyenv/shims/python3")
    let pyenvVersionsDir = "\(home)/.pyenv/versions"
    if let entries = try? fm.contentsOfDirectory(atPath: pyenvVersionsDir) {
        for entry in entries.sorted().reversed() {
            appendCandidate("\(pyenvVersionsDir)/\(entry)/bin/python3")
        }
    }

    // 5. uv
    appendCandidate("\(home)/.local/bin/python3")
    let uvPythonDir = "\(home)/.local/share/uv/python"
    if let entries = try? fm.contentsOfDirectory(atPath: uvPythonDir) {
        for entry in entries.sorted().reversed() {
            appendCandidate("\(uvPythonDir)/\(entry)/bin/python3")
        }
    }

    // 6. conda / mamba
    for condaPath in [
        "\(home)/miniconda3/bin/python3",
        "\(home)/anaconda3/bin/python3",
        "\(home)/miniforge3/bin/python3",
        "\(home)/mambaforge/bin/python3",
        "/opt/homebrew/Caskroom/miniconda/base/bin/python3",
    ] {
        appendCandidate(condaPath)
    }

    // 7. System python3 as last resort (only accepted if >= 3.11)
    appendCandidate("/usr/bin/python3")

    for path in candidates {
        if isPython311OrNewer(path) {
            pythonProbeLock.lock()
            cachedPython3Path = path
            pythonProbeLock.unlock()
            return path
        }
    }
    return nil
}

private func detectDefaultLanguage() -> String {
    let pref = Locale.preferredLanguages.first?.lowercased() ?? "en"
    return pref.hasPrefix("zh") ? "zh" : "en"
}

private func loadSharedCatalog(appRoot: String) -> [String: [String: String]] {
    let url = URL(fileURLWithPath: appRoot)
        .appendingPathComponent("src")
        .appendingPathComponent("skydiving")
        .appendingPathComponent("i18n")
        .appendingPathComponent("catalog.json")
    guard let data = try? Data(contentsOf: url),
          let root = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
        return [:]
    }
    var out: [String: [String: String]] = [:]
    for code in ["zh", "en"] {
        if let langObj = root[code] as? [String: Any],
           let trayObj = langObj["tray"] as? [String: Any] {
            var map: [String: String] = [:]
            for (k, v) in trayObj {
                if let s = v as? String {
                    map[k] = s
                }
            }
            out[code] = map
        }
    }
    return out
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

private func runPythonScriptJSON(
    appRoot: String,
    envPath: String,
    script: String,
    stdinPayload: [String: Any]? = nil
) -> (Int32, String) {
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
    env["SKYDIVING_ENV_FILE"] = envPath
    let extraPath = "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"
    let prevPath = env["PATH"] ?? ""
    env["PATH"] = prevPath.isEmpty ? extraPath : "\(extraPath):\(prevPath)"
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

final class SkydivingMenuBarApp: NSObject, NSApplicationDelegate, NSMenuDelegate {
    private var statusItem: NSStatusItem!
    private var statusLine: NSMenuItem!
    private var statusServiceLine: NSMenuItem!
    private var statusForwarderLine: NSMenuItem!
    private var statusCALine: NSMenuItem!
    private var statusHostsLine: NSMenuItem!
    private var statusModelsLine: NSMenuItem!
    private var primaryToggleItem: NSMenuItem!
    private var startMenuItem: NSMenuItem!
    private var stopMenuItem: NSMenuItem!

    private var isServiceRunning: Bool = false
    private var isRefreshingStatus: Bool = false
    private var isTerminatingAfterCleanup: Bool = false
    private var snapshot = RuntimeStatusSnapshot()
    private var serverProcess: Process?
    private var serverLogHandle: FileHandle?
    private var updateProgressController: UpdateProgressWindowController?
    private var activeDownloader: AppUpdateDownloader?
    private var lang: String
    private let rootDir: String
    private var catalog: [String: [String: String]]

    init(rootDir: String) {
        self.rootDir = rootDir
        self.lang = loadSavedLanguage()
        self.catalog = loadSharedCatalog(appRoot: rootDir)
        super.init()
    }

    private func t(_ zh: String, _ en: String) -> String {
        return lang == "zh" ? zh : en
    }

    private func tr(_ key: String, _ zh: String, _ en: String) -> String {
        if let val = catalog[lang]?[key], !val.isEmpty {
            return val
        }
        return t(zh, en)
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        logMessage("Launching Skydiving menu bar (v0.3.16). rootDir=\(rootDir), lang=\(lang)")

        let item = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
        self.statusItem = item
        updateStatusBarAppearance()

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
        refreshStatusAsync()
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

    private func makeInfoItem(_ title: String) -> NSMenuItem {
        let mi = NSMenuItem(title: title, action: nil, keyEquivalent: "")
        mi.isEnabled = false
        return mi
    }

    private func rebuildMenu() {
        let menu = NSMenu()
        menu.delegate = self

        // 1. Plain-language status summary
        let line = makeInfoItem(currentStatusTitle())
        self.statusLine = line
        menu.addItem(line)

        // 2. Active model summary
        self.statusModelsLine = makeInfoItem("")
        menu.addItem(statusModelsLine)

        // 3. Separator
        menu.addItem(NSMenuItem.separator())

        // 4. Primary context-aware Connect / Disconnect toggle
        let toggleItem = NSMenuItem(
            title: tr("connect_action", "连接并接管流量…", "Connect & Route Traffic…"),
            action: #selector(primaryToggleClicked),
            keyEquivalent: "s"
        )
        self.primaryToggleItem = toggleItem
        menu.addItem(toggleItem)

        // 5. Open Control Panel & Settings (Cmd+,)
        menu.addItem(withTitle: tr("open_control_panel_settings", "打开控制面板与设置…", "Open Control Panel & Settings…"), action: #selector(openControlPanel), keyEquivalent: ",")

        // 6. Run Health Check -> opens Web Control Panel #ops tab
        menu.addItem(withTitle: tr("run_health_check", "运行健康检查", "Run Health Check"), action: #selector(runDoctor), keyEquivalent: "d")

        // 7. Separator
        menu.addItem(NSMenuItem.separator())

        // 8. Nested Advanced submenu (telemetry, manual actions, updates, language, logs)
        let advMenuItem = NSMenuItem(title: tr("advanced", "高级", "Advanced"), action: nil, keyEquivalent: "")
        let advSub = NSMenu()

        self.statusServiceLine = makeInfoItem("")
        self.statusForwarderLine = makeInfoItem("")
        self.statusCALine = makeInfoItem("")
        self.statusHostsLine = makeInfoItem("")
        advSub.addItem(statusServiceLine)
        advSub.addItem(statusForwarderLine)
        advSub.addItem(statusCALine)
        advSub.addItem(statusHostsLine)
        advSub.addItem(NSMenuItem.separator())

        let sItem = NSMenuItem(title: t("仅启动本地服务", "Start Local Service Only"), action: #selector(startServiceClicked), keyEquivalent: "")
        sItem.isEnabled = !isServiceRunning
        sItem.target = self
        self.startMenuItem = sItem
        advSub.addItem(sItem)

        let xItem = NSMenuItem(title: t("停止并回滚", "Stop & Rollback"), action: #selector(stopService), keyEquivalent: "x")
        xItem.isEnabled = isServiceRunning || snapshot.hostsRouted || snapshot.forwarderRunning
        xItem.target = self
        self.stopMenuItem = xItem
        advSub.addItem(xItem)

        let caItem = NSMenuItem(title: t("生成并信任本地 CA 证书…", "Generate & Trust Local CA Cert…"), action: #selector(generateAndTrustCA), keyEquivalent: "")
        caItem.target = self
        advSub.addItem(caItem)

        advSub.addItem(NSMenuItem.separator())

        let updItem = NSMenuItem(title: tr("check_updates", "检查更新", "Check for Updates"), action: #selector(checkUpdates), keyEquivalent: "u")
        updItem.target = self
        advSub.addItem(updItem)

        let langMenuItem = NSMenuItem(title: tr("language_menu", "语言 / Language", "Language / 语言"), action: nil, keyEquivalent: "")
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
        advSub.addItem(langMenuItem)

        advSub.addItem(NSMenuItem.separator())

        let svcLogItem = NSMenuItem(title: t("查看服务日志", "Open Service Log"), action: #selector(openServiceLog), keyEquivalent: "")
        svcLogItem.target = self
        advSub.addItem(svcLogItem)

        let mbLogItem = NSMenuItem(title: t("查看菜单栏日志", "Open Menu Bar Log"), action: #selector(openLog), keyEquivalent: "l")
        mbLogItem.target = self
        advSub.addItem(mbLogItem)

        advMenuItem.submenu = advSub
        menu.addItem(advMenuItem)

        // 9. Separator
        menu.addItem(NSMenuItem.separator())

        // 10. Quit
        menu.addItem(withTitle: tr("quit", "退出", "Quit"), action: #selector(quitApp), keyEquivalent: "q")

        menu.items.forEach { if $0.action != nil { $0.target = self } }
        statusItem.menu = menu
        applySnapshotToUI()
    }

    func menuWillOpen(_ menu: NSMenu) {
        let savedLang = loadSavedLanguage()
        if savedLang != lang {
            lang = savedLang
            setupMainMenu()
            rebuildMenu()
        }
        snapshot.hostsRouted = isHostsRouted()
        applySnapshotToUI()
        refreshStatusAsync()
    }

    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        if isTerminatingAfterCleanup {
            return .terminateNow
        }
        let hasActiveRoutes = isHostsRouted()
            || snapshot.forwarderRunning
            || (!snapshot.pidFile.isEmpty && FileManager.default.fileExists(atPath: snapshot.pidFile))
            || FileManager.default.fileExists(atPath: "/etc/pf.anchors/com.skydiving.local")

        if !hasActiveRoutes {
            let port = snapshot.httpPort
            stopManagedServerProcessSync()
            stopExternalServeProcessesSync(port: port)
            return .terminateNow
        }

        NSApp.activate(ignoringOtherApps: true)
        let confirm = NSAlert()
        confirm.messageText = t("退出前恢复网络设置？", "Restore Network Settings Before Quitting?")
        confirm.informativeText = t(
            "Skydiving 当前正在接管网络流量。恢复网络设置需要输入一次管理员密码，以确保退出后 chatgpt.com 仍可正常访问。",
            "Skydiving is currently routing traffic. Restoring network settings requires your administrator password so chatgpt.com remains reachable after quitting."
        )
        confirm.alertStyle = .informational
        confirm.addButton(withTitle: t("恢复网络并退出", "Restore Network & Quit"))
        confirm.addButton(withTitle: t("取消", "Cancel"))
        confirm.addButton(withTitle: t("直接退出", "Quit Without Restoring"))
        let choice = confirm.runModal()
        if choice == .alertSecondButtonReturn {
            return .terminateCancel
        }
        if choice == .alertThirdButtonReturn {
            let port = snapshot.httpPort
            stopManagedServerProcessSync()
            stopExternalServeProcessesSync(port: port)
            isTerminatingAfterCleanup = true
            return .terminateNow
        }

        statusLine?.title = t("状态：正在恢复网络设置…", "Status: Restoring network settings…")
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            guard let self = self else {
                DispatchQueue.main.async { NSApp.reply(toApplicationShouldTerminate: true) }
                return
            }
            let snap = self.loadSnapshotFromPython() ?? self.snapshot
            self.stopAllServerProcessesSync(port: snap.httpPort)
            let (code, output) = self.runElevatedTeardownSync(snap: snap)
            DispatchQueue.main.async {
                if code == 0 {
                    self.isTerminatingAfterCleanup = true
                    self.setRunningUI(false)
                    NSApp.reply(toApplicationShouldTerminate: true)
                    return
                }
                logMessage("Quit teardown failed/cancelled (code=\(code)): \(output)")
                NSApp.activate(ignoringOtherApps: true)
                let alert = NSAlert()
                alert.messageText = self.t("网络设置尚未恢复", "Network Settings Not Restored")
                alert.informativeText = self.t(
                    "管理员授权已取消或清理未完成。若直接退出，可能导致 chatgpt.com 暂时无法访问；详细日志已写入菜单栏日志。",
                    "Administrator authorization was cancelled or cleanup did not finish. Quitting now may leave chatgpt.com unreachable. Full details were saved to the log."
                )
                alert.alertStyle = .warning
                alert.addButton(withTitle: self.t("取消退出", "Cancel Quit"))
                alert.addButton(withTitle: self.t("仍然退出", "Quit Anyway"))
                alert.addButton(withTitle: self.t("查看日志", "Open Log"))
                let resp = alert.runModal()
                if resp == .alertSecondButtonReturn {
                    self.isTerminatingAfterCleanup = true
                    NSApp.reply(toApplicationShouldTerminate: true)
                } else {
                    if resp == .alertThirdButtonReturn {
                        self.openLog()
                    }
                    self.refreshStatusAsync()
                    NSApp.reply(toApplicationShouldTerminate: false)
                }
            }
        }
        return .terminateLater
    }

    func applicationWillTerminate(_ notification: Notification) {
        stopManagedServerProcessSync()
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
            alert.addButton(withTitle: self.tr("ok", "确定", "OK"))
            alert.runModal()
        }
    }

    private func showErrorAlert(title: String, message: String, offerRollback: Bool = false) {
        logMessage("ERROR ALERT: \(title) — \(message)")
        DispatchQueue.main.async {
            NSApp.activate(ignoringOtherApps: true)
            let alert = NSAlert()
            alert.messageText = title
            alert.informativeText = message
            alert.alertStyle = .warning
            alert.addButton(withTitle: self.tr("ok", "确定", "OK"))
            alert.addButton(withTitle: self.tr("open_log", "查看日志", "Open Log"))
            if offerRollback {
                alert.addButton(withTitle: self.tr("rollback_routes", "回滚路由", "Rollback Routes"))
            }
            let resp = alert.runModal()
            if resp == .alertSecondButtonReturn {
                self.openServiceLog()
            } else if offerRollback && resp == .alertThirdButtonReturn {
                self.stopService()
            }
        }
    }

    private func serviceLogURL() -> URL {
        return logDirURL().appendingPathComponent("service.log")
    }

    private func forwarderLogURL() -> URL {
        return logDirURL().appendingPathComponent("forwarder.log")
    }

    private func tailServiceLog(lines: Int = 12) -> String {
        guard let data = try? Data(contentsOf: serviceLogURL()),
              let text = String(data: data, encoding: .utf8) else {
            return ""
        }
        return text.split(separator: "\n", omittingEmptySubsequences: false).suffix(lines).joined(separator: "\n")
    }

    private func checkHealthz(port: Int) -> Bool {
        let (code, _, _) = runShell("/usr/bin/curl", ["-fsS", "--max-time", "1", "http://127.0.0.1:\(port)/healthz"])
        return code == 0
    }

    private func isHostsRouted() -> Bool {
        guard let hostsText = try? String(contentsOfFile: "/etc/hosts", encoding: .utf8) else { return false }
        return hostsText.contains("SKYDIVING MANAGED ROUTE")
    }

    private func loadSnapshotFromPython() -> RuntimeStatusSnapshot? {
        let paths = resolveUserConfigPaths(appRoot: rootDir)
        let pyScript = """
        import json, sys
        from pathlib import Path
        from skydiving.config import load_config
        from skydiving.certs import verify_cert_system_trust
        from skydiving.forwarder import default_forwarder_pid_file, forwarder_status, probe_tcp_port
        req = json.loads(sys.stdin.read())
        cp = Path(req["config_path"])
        cfg = load_config(cp if cp.is_file() else None)
        host = (cfg.server.target_hosts[0] if cfg.server.target_hosts else "chatgpt.com").strip().lower()
        ca_p = Path(cfg.routing.ca_cert_path).expanduser().resolve()
        leaf_p = (ca_p.parent / f"{host}.pem").resolve()
        pid_p = default_forwarder_pid_file(cfg.routing.state_dir).resolve()
        fwd = forwarder_status(pid_file=pid_p, listen_port=443, target_port=cfg.server.split_tls_port)
        trust_target = leaf_p if leaf_p.is_file() else ca_p
        trust = verify_cert_system_trust(trust_target, host=host if trust_target == leaf_p else None, platform_name="darwin") if trust_target.is_file() else {"trusted": False}
        hosts_p = Path(cfg.routing.hosts_file)
        hosts_txt = hosts_p.read_text(encoding="utf-8", errors="replace") if hosts_p.is_file() else ""
        out = {
            "http_port": cfg.server.port,
            "split_tls_port": cfg.server.split_tls_port,
            "primary_host": host,
            "ca_cert_path": str(ca_p),
            "leaf_cert_path": str(leaf_p),
            "state_dir": str(Path(cfg.routing.state_dir).expanduser().resolve()),
            "pid_file": str(pid_p),
            "primary_model": cfg.dual_model.primary.model,
            "voice_mode": cfg.realtime.voice_mode,
            "voice_model": cfg.realtime.model,
            "voice_configured": bool(cfg.realtime.upstream_url.strip()),
            "ca_exists": ca_p.is_file(),
            "leaf_exists": leaf_p.is_file(),
            "ca_trusted": bool(trust.get("trusted") is True),
            "hosts_routed": "SKYDIVING MANAGED ROUTE" in hosts_txt,
            "forwarder_running": bool(fwd.get("running")),
            "forwarder_port_open": bool(fwd.get("port_open_v4")),
            "split_tls_open": probe_tcp_port("127.0.0.1", cfg.server.split_tls_port, timeout=0.4),
            "service_healthy": probe_tcp_port("127.0.0.1", cfg.server.port, timeout=0.4),
        }
        print(json.dumps(out, ensure_ascii=False))
        """
        let (code, out) = runPythonScriptJSON(
            appRoot: rootDir,
            envPath: paths.envPath,
            script: pyScript,
            stdinPayload: ["config_path": paths.configPath]
        )
        guard code == 0,
              let data = out.data(using: .utf8),
              let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            return nil
        }
        var snap = RuntimeStatusSnapshot()
        snap.httpPort = (obj["http_port"] as? Int) ?? 8765
        snap.splitTLSPort = (obj["split_tls_port"] as? Int) ?? 8443
        snap.primaryHost = (obj["primary_host"] as? String) ?? "chatgpt.com"
        snap.caCertPath = (obj["ca_cert_path"] as? String) ?? ""
        snap.leafCertPath = (obj["leaf_cert_path"] as? String) ?? ""
        snap.stateDir = (obj["state_dir"] as? String) ?? ""
        snap.pidFile = (obj["pid_file"] as? String) ?? ""
        snap.primaryModel = (obj["primary_model"] as? String) ?? ""
        snap.voiceMode = (obj["voice_mode"] as? String) ?? "auto"
        snap.voiceModel = (obj["voice_model"] as? String) ?? ""
        snap.voiceConfigured = (obj["voice_configured"] as? Bool) ?? false
        snap.caExists = (obj["ca_exists"] as? Bool) ?? false
        snap.leafExists = (obj["leaf_exists"] as? Bool) ?? false
        snap.caTrusted = (obj["ca_trusted"] as? Bool) ?? false
        snap.hostsRouted = (obj["hosts_routed"] as? Bool) ?? false
        snap.forwarderRunning = (obj["forwarder_running"] as? Bool) ?? false
        snap.forwarderPortOpen = (obj["forwarder_port_open"] as? Bool) ?? false
        snap.splitTLSOpen = (obj["split_tls_open"] as? Bool) ?? false
        snap.serviceHealthy = (obj["service_healthy"] as? Bool) ?? false
        return snap
    }

    private func refreshStatusAsync(completion: ((RuntimeStatusSnapshot) -> Void)? = nil) {
        if isRefreshingStatus && completion == nil { return }
        isRefreshingStatus = true
        DispatchQueue.global(qos: .utility).async { [weak self] in
            guard let self = self else { return }
            let loaded = self.loadSnapshotFromPython()
            let healthy: Bool
            if let s = loaded {
                healthy = s.serviceHealthy && self.checkHealthz(port: s.httpPort)
            } else {
                healthy = self.checkHealthz(port: self.snapshot.httpPort)
            }
            DispatchQueue.main.async {
                self.isRefreshingStatus = false
                if var s = loaded {
                    s.serviceHealthy = healthy
                    self.snapshot = s
                } else {
                    self.snapshot.serviceHealthy = healthy
                    self.snapshot.hostsRouted = self.isHostsRouted()
                }
                self.isServiceRunning = healthy
                self.applySnapshotToUI()
                completion?(self.snapshot)
            }
        }
    }

    private func currentStatusTitle() -> String {
        let readyAll = isServiceRunning && snapshot.splitTLSOpen && snapshot.forwarderPortOpen && snapshot.caTrusted && snapshot.hostsRouted
        if readyAll {
            return t("状态：已连接", "Status: Connected")
        }
        if isServiceRunning && snapshot.hostsRouted {
            return t("状态：已启动（配置尚未完整）", "Status: Running (Setup Incomplete)")
        }
        if isServiceRunning {
            return t("状态：本地服务运行中", "Status: Local Service Running")
        }
        if snapshot.hostsRouted || snapshot.forwarderRunning {
            return t("状态：已停止（网络接管仍开启）", "Status: Stopped (Routing Still Active)")
        }
        return t("状态：已停止", "Status: Stopped")
    }

    private func updateStatusBarAppearance() {
        guard let button = statusItem?.button else { return }
        let readyAll = isServiceRunning && snapshot.splitTLSOpen && snapshot.forwarderPortOpen && snapshot.caTrusted && snapshot.hostsRouted
        let routingStale = !isServiceRunning && (snapshot.hostsRouted || snapshot.forwarderRunning)
        let setupIncomplete = isServiceRunning && snapshot.hostsRouted && !readyAll

        let symbolName: String
        let titleText: String
        let tip: String

        if readyAll {
            symbolName = "airplane.circle.fill"
            titleText = " SD"
            tip = t("Skydiving — 已连接", "Skydiving — Connected")
        } else if routingStale {
            symbolName = "exclamationmark.triangle.fill"
            titleText = " SD!"
            tip = t("Skydiving — 服务已停止，网络接管仍开启", "Skydiving — Stopped (routing active)")
        } else if setupIncomplete {
            symbolName = "exclamationmark.triangle"
            titleText = " SD"
            tip = t("Skydiving — 接管配置尚未完整", "Skydiving — Setup incomplete")
        } else if isServiceRunning {
            symbolName = "airplane.circle"
            titleText = " SD"
            tip = t("Skydiving — 本地服务运行中", "Skydiving — Local service running")
        } else {
            symbolName = "airplane.circle"
            titleText = " SD"
            tip = t("Skydiving — 已停止", "Skydiving — Stopped")
        }

        if #available(macOS 11.0, *),
           let img = NSImage(systemSymbolName: symbolName, accessibilityDescription: tip) {
            img.isTemplate = true
            button.image = img
            button.imagePosition = .imageLeading
            button.title = titleText
        } else {
            button.title = titleText.trimmingCharacters(in: .whitespaces)
        }
        button.toolTip = tip
    }

    private func applySnapshotToUI() {
        statusLine?.title = currentStatusTitle()
        updateStatusBarAppearance()

        let svcState = isServiceRunning
            ? (snapshot.splitTLSOpen ? t("运行中", "On") : t("仅HTTP(8443未开)", "HTTP only"))
            : t("已停止", "Off")
        statusServiceLine?.title = t("服务 :\(snapshot.httpPort) / Split-TLS :\(snapshot.splitTLSPort)：\(svcState)", "Service :\(snapshot.httpPort) / TLS :\(snapshot.splitTLSPort): \(svcState)")

        let fwdState: String
        if snapshot.forwarderPortOpen && snapshot.forwarderRunning {
            fwdState = t("运行中 (127.0.0.1:443)", "Running (:443)")
        } else if snapshot.forwarderPortOpen {
            fwdState = t("端口已占用/外部转发", "Port 443 open")
        } else {
            fwdState = t("未启动", "Stopped")
        }
        statusForwarderLine?.title = t("443 转发：\(fwdState)", "Port 443 forward: \(fwdState)")

        let caState: String
        if !snapshot.caExists {
            caState = t("未生成", "Missing")
        } else if snapshot.caTrusted {
            caState = t("已信任", "Trusted")
        } else {
            caState = t("未信任", "Untrusted")
        }
        statusCALine?.title = t("CA 信任：\(caState)", "CA trust: \(caState)")

        let hState = snapshot.hostsRouted ? t("已启用 (\(snapshot.primaryHost))", "Active (\(snapshot.primaryHost))") : t("未启用", "Inactive")
        statusHostsLine?.title = t("Hosts 接管：\(hState)", "Hosts route: \(hState)")

        let pModel = snapshot.primaryModel.isEmpty ? "-" : snapshot.primaryModel
        let vText: String
        if snapshot.voiceMode == "off" {
            vText = t("已关闭", "off")
        } else if snapshot.voiceConfigured {
            vText = snapshot.voiceModel.isEmpty ? t("已配置", "configured") : snapshot.voiceModel
        } else {
            vText = t("未配置", "unset")
        }
        statusModelsLine?.title = t("模型：\(pModel) · 语音：\(vText)", "Model: \(pModel) · Voice: \(vText)")

        let canDisconnect = isServiceRunning || snapshot.hostsRouted || snapshot.forwarderRunning
        if canDisconnect {
            primaryToggleItem?.title = t("断开连接并恢复网络", "Disconnect & Restore Network")
        } else {
            primaryToggleItem?.title = t("连接并接管流量…", "Connect & Route Traffic…")
        }

        startMenuItem?.isEnabled = !isServiceRunning
        stopMenuItem?.isEnabled = canDisconnect
    }

    @objc private func primaryToggleClicked() {
        let canDisconnect = isServiceRunning || snapshot.hostsRouted || snapshot.forwarderRunning
        if canDisconnect {
            stopService()
        } else {
            enableRoutingAdmin()
        }
    }

    private func setRunningUI(_ running: Bool, customTitle: String? = nil) {
        self.isServiceRunning = running
        self.snapshot.serviceHealthy = running
        applySnapshotToUI()
        if let title = customTitle {
            self.statusLine?.title = title
        }
    }

    private func stripANSIEscapes(_ text: String) -> String {
        return text.replacingOccurrences(of: "\u{001B}\\[[0-9;]*[A-Za-z]", with: "", options: .regularExpression)
    }

    private func combineShellOutput(_ outData: Data, _ errData: Data) -> String {
        let outStr = stripANSIEscapes(String(data: outData, encoding: .utf8) ?? "")
            .trimmingCharacters(in: .whitespacesAndNewlines)
        let errStr = stripANSIEscapes(String(data: errData, encoding: .utf8) ?? "")
            .trimmingCharacters(in: .whitespacesAndNewlines)
        return [outStr, errStr].filter { !$0.isEmpty }.joined(separator: "\n")
    }

    private func runAdminShell(_ command: String) -> (Int32, String) {
        let escaped = command
            .replacingOccurrences(of: "\\", with: "\\\\")
            .replacingOccurrences(of: "\"", with: "\\\"")
        let appleScript = "do shell script \"\(escaped)\" with administrator privileges"
        let (code, outData, errData) = runShell("/usr/bin/osascript", ["-e", appleScript])
        return (code, combineShellOutput(outData, errData))
    }

    private func elevatedUserEnvExport() -> String {
        let uid = getuid()
        let gid = getgid()
        let realUser = shellSingleQuote(NSUserName())
        return "export SUDO_UID=\(uid) SUDO_GID=\(gid) SKYDIVING_REAL_USER=\(realUser)"
    }

    private func ownershipRepairShellSnippet(
        dataDir: String,
        stateDir: String,
        logDir: String,
        caCertPath: String
    ) -> String {
        let uid = getuid()
        let gid = getgid()
        var targets: [String] = []
        var seen = Set<String>()
        func addTarget(_ raw: String) {
            let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmed.isEmpty, trimmed != "/", !seen.contains(trimmed) else { return }
            seen.insert(trimmed)
            targets.append(shellSingleQuote(trimmed))
        }
        if Bundle.main.bundlePath.hasSuffix(".app") {
            addTarget(dataDir)
        } else {
            addTarget(dataDir + "/state")
            addTarget(dataDir + "/logs")
            addTarget(dataDir + "/certs")
        }
        addTarget(stateDir)
        addTarget(logDir)
        if !caCertPath.isEmpty {
            let caDir = URL(fileURLWithPath: caCertPath).deletingLastPathComponent().path
            addTarget(caDir)
        }
        guard !targets.isEmpty else { return "true" }
        let list = targets.joined(separator: " ")
        return "(for _d in \(list); do [ -e \"$_d\" ] && /usr/sbin/chown -R \(uid):\(gid) \"$_d\" 2>/dev/null || true; done)"
    }

    private func resolveUserLoginKeychain() -> String {
        let fallback = FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Library/Keychains/login.keychain-db").path
        let (code, outData, _) = runShell("/usr/bin/security", ["default-keychain", "-d", "user"])
        if code == 0, let raw = String(data: outData, encoding: .utf8) {
            let trimmed = raw
                .trimmingCharacters(in: .whitespacesAndNewlines)
                .trimmingCharacters(in: CharacterSet(charactersIn: "\""))
                .trimmingCharacters(in: .whitespacesAndNewlines)
            if !trimmed.isEmpty {
                return trimmed
            }
        }
        return fallback
    }

    private func verifyCATrust(snap: RuntimeStatusSnapshot) -> (Int32, String) {
        let targetVerify = snap.leafExists ? snap.leafCertPath : snap.caCertPath
        var verifyArgs = ["verify-cert", "-c", targetVerify]
        if snap.leafExists {
            verifyArgs += ["-p", "ssl", "-s", snap.primaryHost]
        }
        let (code, outData, errData) = runShell("/usr/bin/security", verifyArgs)
        return (code, combineShellOutput(outData, errData))
    }

    private func isInteractionDeniedError(_ text: String) -> Bool {
        let low = text.lowercased()
        return low.contains("no user interaction was possible")
            || low.contains("errauthorizationinteractionnotallowed")
            || low.contains("(-60007)")
    }

    private func manualTrustCommand(caCertPath: String) -> String {
        return "sudo /usr/bin/security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain \(shellSingleQuote(caCertPath))"
    }

    /// Trust the local Root CA in the current user's login keychain directly from this GUI app's
    /// Aqua session (NO osascript, NO -d admin flag). Running `security add-trusted-cert -d` inside
    /// `osascript ... with administrator privileges` fails on macOS with:
    /// `SecTrustSettingsSetTrustSettings: The authorization was denied since no user interaction was possible.`
    private func trustCAInteractively(snap: RuntimeStatusSnapshot) -> (trustCode: Int32, trustOut: String, verifyCode: Int32, verifyOut: String, keychain: String) {
        if Thread.isMainThread {
            NSApp.activate(ignoringOtherApps: true)
        } else {
            DispatchQueue.main.sync {
                NSApp.activate(ignoringOtherApps: true)
            }
        }
        let userKC = resolveUserLoginKeychain()
        logMessage("Importing local CA into user login keychain interactively: \(snap.caCertPath) -> \(userKC)")
        let (trustCode, trustOutData, trustErrData) = runShell(
            "/usr/bin/security",
            ["add-trusted-cert", "-r", "trustRoot", "-k", userKC, snap.caCertPath]
        )
        let trustOut = combineShellOutput(trustOutData, trustErrData)
        let (verifyCode, verifyOut) = verifyCATrust(snap: snap)
        logMessage("CA trust result: trustExit=\(trustCode), verifyExit=\(verifyCode), keychain=\(userKC), trustOut=\(trustOut), verifyOut=\(verifyOut)")
        return (trustCode, trustOut, verifyCode, verifyOut, userKC)
    }

    private func showTrustIncompleteAlert(
        trustCode: Int32,
        trustOut: String,
        verifyCode: Int32,
        verifyOut: String,
        caCertPath: String
    ) {
        let manualCmd = manualTrustCommand(caCertPath: caCertPath)
        let interactionDenied = isInteractionDeniedError(trustOut)
        var sections: [String] = [
            t("授权退出码：\(trustCode)\n校验退出码：\(verifyCode)", "Trust exit: \(trustCode)\nVerify exit: \(verifyCode)")
        ]
        if interactionDenied {
            sections.append(t(
                "当前环境无法弹出 macOS 钥匙串授权窗口（例如远程 SSH/后台会话）。请在「终端 (Terminal)」中手动运行以下命令完成系统信任：",
                "macOS could not display an interactive Keychain authorization prompt in this session. Run this command in Terminal to trust the CA:"
            ))
        }
        if !trustOut.isEmpty {
            sections.append(trustOut)
        }
        if !verifyOut.isEmpty {
            sections.append("---\n\(verifyOut)")
        }
        sections.append(t("终端手动信任命令：\n\(manualCmd)", "Terminal fallback command:\n\(manualCmd)"))
        let msg = sections.joined(separator: "\n\n")
        let title = t("信任 CA 证书未完成", "CA Trust Incomplete")
        logMessage("ALERT: \(title) — \(msg)")
        DispatchQueue.main.async {
            NSApp.activate(ignoringOtherApps: true)
            let alert = NSAlert()
            alert.messageText = title
            alert.informativeText = msg
            alert.alertStyle = .informational
            alert.addButton(withTitle: self.tr("ok", "确定", "OK"))
            alert.addButton(withTitle: self.t("复制终端命令", "Copy Terminal Command"))
            let resp = alert.runModal()
            if resp == .alertSecondButtonReturn {
                let pb = NSPasteboard.general
                pb.clearContents()
                pb.setString(manualCmd, forType: .string)
            }
        }
    }

    private func runCAInitAsUser() -> (Int32, String) {
        guard let py = findPython3() else {
            return (1, "python3 not found")
        }
        let paths = resolveUserConfigPaths(appRoot: rootDir)
        var args = ["-m", "skydiving"]
        if FileManager.default.fileExists(atPath: paths.configPath) {
            args += ["--config", paths.configPath]
        }
        args.append("ca-init")
        let task = Process()
        task.executableURL = URL(fileURLWithPath: py)
        task.arguments = args
        task.currentDirectoryURL = URL(fileURLWithPath: rootDir)
        var env = ProcessInfo.processInfo.environment
        let existingPP = env["PYTHONPATH"] ?? ""
        env["PYTHONPATH"] = existingPP.isEmpty ? "\(rootDir)/src" : "\(rootDir)/src:\(existingPP)"
        env["SKYDIVING_ENV_FILE"] = paths.envPath
        let extraPath = "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"
        let prevPath = env["PATH"] ?? ""
        env["PATH"] = prevPath.isEmpty ? extraPath : "\(extraPath):\(prevPath)"
        task.environment = env
        let pipe = Pipe()
        task.standardOutput = pipe
        task.standardError = pipe
        do {
            try task.run()
            let data = pipe.fileHandleForReading.readDataToEndOfFile()
            task.waitUntilExit()
            return (task.terminationStatus, String(data: data, encoding: .utf8) ?? "")
        } catch {
            return (1, error.localizedDescription)
        }
    }

    private func verifyTLSOverPort(port: Int, host: String, caPath: String) -> (Bool, String) {
        let paths = resolveUserConfigPaths(appRoot: rootDir)
        let pyScript = """
        import json, sys
        from pathlib import Path
        from skydiving.doctor import _probe_tls_healthz
        req = json.loads(sys.stdin.read())
        res = _probe_tls_healthz("127.0.0.1", int(req["port"]), req["host"], Path(req["ca_path"]), timeout=2.5)
        print(json.dumps(res, ensure_ascii=False))
        """
        let (code, out) = runPythonScriptJSON(
            appRoot: rootDir,
            envPath: paths.envPath,
            script: pyScript,
            stdinPayload: ["port": port, "host": host, "ca_path": caPath]
        )
        if code == 0,
           let data = out.data(using: .utf8),
           let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] {
            let ok = (obj["ok"] as? Bool) ?? false
            let err = (obj["error"] as? String) ?? ""
            return (ok, err)
        }
        return (false, out.trimmingCharacters(in: .whitespacesAndNewlines))
    }

    private func openControlPanelURL(port: Int, tab: String? = nil) {
        let base = "http://127.0.0.1:\(port)/ui"
        let suffix = "?lang=\(lang)" + (tab.map { "#\($0)" } ?? "")
        if let u = URL(string: base + suffix) {
            NSWorkspace.shared.open(u)
        }
    }

    private func openControlPanelWithTab(_ tab: String?) {
        let port = snapshot.httpPort
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            guard let self = self else { return }
            if self.checkHealthz(port: port) {
                DispatchQueue.main.async {
                    self.setRunningUI(true)
                    self.openControlPanelURL(port: port, tab: tab)
                }
                return
            }
            DispatchQueue.main.async {
                self.startService(thenOpenUI: true, targetTab: tab)
            }
        }
    }

    @objc private func openControlPanel() {
        openControlPanelWithTab(nil)
    }

    @objc private func generateAndTrustCA() {
        statusLine?.title = t("状态：正在生成并信任本地 CA…", "Status: Generating & trusting CA…")
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            guard let self = self else { return }
            let (initCode, initOut) = self.runCAInitAsUser()
            guard initCode == 0 else {
                logMessage("ca-init failed: \(initOut)")
                DispatchQueue.main.async {
                    self.applySnapshotToUI()
                    self.showErrorAlert(
                        title: self.t("生成本地证书失败", "Certificate Generation Failed"),
                        message: self.t("无法生成本地安全证书，请查看日志了解详情。", "Could not generate the local security certificate. Open the log for details.")
                    )
                }
                return
            }
            logMessage("Local CA & Apple-compliant leaf cert ready (ca-init exit 0).")
            guard let snap = self.loadSnapshotFromPython(), !snap.caCertPath.isEmpty else {
                DispatchQueue.main.async {
                    self.refreshStatusAsync()
                    self.showErrorAlert(
                        title: self.t("读取证书信息失败", "Failed Reading Certificate"),
                        message: self.t("本地证书已生成，但未能读取配置路径，请查看日志。", "The certificate was generated but configuration paths could not be loaded. Check the log.")
                    )
                }
                return
            }

            let (preCode, _) = self.verifyCATrust(snap: snap)
            if preCode == 0 {
                logMessage("Local CA & leaf cert already trusted by macOS Keychain.")
                DispatchQueue.main.async {
                    self.refreshStatusAsync()
                    self.showAlert(
                        title: self.t("本地证书已受信任", "Local Certificate Trusted"),
                        message: self.t(
                            "本地安全证书已就绪，并通过了 macOS 钥匙串信任校验。",
                            "The local security certificate is ready and trusted by macOS Keychain."
                        )
                    )
                }
                return
            }

            let res = self.trustCAInteractively(snap: snap)
            DispatchQueue.main.async {
                self.refreshStatusAsync()
                if res.trustCode == 0 && res.verifyCode == 0 {
                    self.showAlert(
                        title: self.t("本地证书已信任", "Local Certificate Trusted"),
                        message: self.t(
                            "已将本地安全证书导入当前用户钥匙串，并完成信任校验。",
                            "Imported the local security certificate into your login keychain and verified trust."
                        )
                    )
                } else {
                    self.showTrustIncompleteAlert(
                        trustCode: res.trustCode,
                        trustOut: res.trustOut,
                        verifyCode: res.verifyCode,
                        verifyOut: res.verifyOut,
                        caCertPath: snap.caCertPath
                    )
                }
            }
        }
    }

    @objc private func enableRoutingAdmin() {
        guard let py = findPython3() else {
            showAlert(title: t("未找到 python3", "python3 Not Found"), message: t("请先安装 Python 3.11+。", "Please install Python 3.11+."))
            return
        }
        statusLine?.title = t("状态：正在一键接管流量…", "Status: Enabling routing…")
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            guard let self = self else { return }
            // Step 1: Ensure CA + Apple-compliant leaf cert exist under normal user space BEFORE elevating.
            let (initCode, initOut) = self.runCAInitAsUser()
            guard initCode == 0 else {
                logMessage("Enable routing aborted: ca-init failed: \(initOut)")
                DispatchQueue.main.async {
                    self.applySnapshotToUI()
                    self.showAlert(title: self.t("准备 CA 证书失败", "CA Preparation Failed"), message: initOut)
                }
                return
            }
            guard let snap = self.loadSnapshotFromPython(), !snap.caCertPath.isEmpty else {
                DispatchQueue.main.async {
                    self.applySnapshotToUI()
                    self.showAlert(title: self.t("无法读取运行配置", "Config Load Failed"), message: initOut)
                }
                return
            }

            // Step 2: Ensure CA is trusted in macOS Keychain BEFORE elevating via osascript.
            // Invoking `security add-trusted-cert -d` inside `osascript ... with administrator privileges`
            // fails on macOS with `SecTrustSettingsSetTrustSettings: The authorization was denied since no user interaction was possible.`
            let (preTrustCode, _) = self.verifyCATrust(snap: snap)
            if preTrustCode != 0 {
                let trustRes = self.trustCAInteractively(snap: snap)
                if trustRes.trustCode != 0 || trustRes.verifyCode != 0 {
                    DispatchQueue.main.async {
                        self.refreshStatusAsync()
                        self.showTrustIncompleteAlert(
                            trustCode: trustRes.trustCode,
                            trustOut: trustRes.trustOut,
                            verifyCode: trustRes.verifyCode,
                            verifyOut: trustRes.verifyOut,
                            caCertPath: snap.caCertPath
                        )
                    }
                    return
                }
            }

            let paths = resolveUserConfigPaths(appRoot: self.rootDir)
            let cfgFlag = FileManager.default.fileExists(atPath: paths.configPath) ? "--config \(shellSingleQuote(paths.configPath)) " : ""
            let pyPath = shellSingleQuote(self.rootDir + "/src")
            let dataDir = URL(fileURLWithPath: paths.envPath).deletingLastPathComponent().path
            let fwdLog = self.forwarderLogURL().path
            let pidQuoted = shellSingleQuote(snap.pidFile)
            let fwdLogQuoted = shellSingleQuote(fwdLog)
            let envExport = self.elevatedUserEnvExport()
            let repairOwnership = self.ownershipRepairShellSnippet(
                dataDir: dataDir,
                stateDir: snap.stateDir,
                logDir: logDirURL().path,
                caCertPath: snap.caCertPath
            )

            // Step 3: Single admin prompt — repair any stale root-owned user dirs, apply /etc/hosts,
            // launch loopback TCP 443 -> splitTLSPort forwarder (100% reliable on macOS 13-27 Apple Silicon),
            // flush DNS, and restore user ownership on app-support/state/log directories.
            let cmd = [
                envExport,
                repairOwnership,
                "cd \(shellSingleQuote(dataDir))",
                "PYTHONPATH=\(pyPath) \(shellSingleQuote(py)) -m skydiving \(cfgFlag)routes apply --apply",
                "PYTHONPATH=\(pyPath) \(shellSingleQuote(py)) -m skydiving \(cfgFlag)forwarder start --listen-port 443 --target-port \(snap.splitTLSPort) --pid-file \(pidQuoted) --log-file \(fwdLogQuoted) --restart",
                "(dscacheutil -flushcache || true)",
                "(killall -HUP mDNSResponder || true)",
                repairOwnership,
            ].joined(separator: " && ")

            logMessage("Requesting admin privileges: hosts + loopback 443->\(snap.splitTLSPort) forwarder + flush DNS.")
            let (code, output) = self.runAdminShell(cmd)
            if code != 0 {
                logMessage("Enable routing failed/cancelled (code=\(code)): \(output)")
                DispatchQueue.main.async {
                    self.refreshStatusAsync()
                    self.showErrorAlert(
                        title: self.t("连接未完成", "Connection Not Enabled"),
                        message: self.t(
                            "管理员授权已取消或网络接管未完成。详细日志已记录，可点击下方按钮查看日志。",
                            "Administrator authorization was cancelled or routing setup did not finish. Open the log for technical details."
                        )
                    )
                }
                return
            }

            // Step 4: Ensure local service is running so we can verify real TLS handshake over 127.0.0.1:443.
            let finishVerify: () -> Void = {
                DispatchQueue.global(qos: .userInitiated).async {
                    let (trustCode, _) = self.verifyCATrust(snap: snap)
                    let (tls443Ok, tls443Err) = self.verifyTLSOverPort(port: 443, host: snap.primaryHost, caPath: snap.caCertPath)
                    let (tlsSplitOk, tlsSplitErr) = self.verifyTLSOverPort(port: snap.splitTLSPort, host: snap.primaryHost, caPath: snap.caCertPath)

                    let summaryZh = [
                        (trustCode == 0 ? "✅" : "❌") + " 本地 CA 系统信任（macOS 钥匙串）",
                        "✅ Hosts 已接管（\(snap.primaryHost) -> 127.0.0.1 / ::1）",
                        (tlsSplitOk ? "✅" : "❌") + " Split-TLS (:\(snap.splitTLSPort)) \(tlsSplitOk ? "TLS 握手正常" : tlsSplitErr)",
                        (tls443Ok ? "✅" : "❌") + " 443 回环转发 (127.0.0.1:443 -> :\(snap.splitTLSPort)) \(tls443Ok ? "TLS 握手实测通过" : tls443Err)",
                        "",
                        (trustCode == 0 && tls443Ok && tlsSplitOk)
                            ? "现在可以打开 ChatGPT / Skydive 测试连接。停止时请点击「停止并回滚」。"
                            : "仍有环节未通过，请打开控制面板「状态与运维 -> 一键实测全链路」或查看服务日志。",
                    ].joined(separator: "\n")

                    let summaryEn = [
                        (trustCode == 0 ? "✅" : "❌") + " Local CA trusted (macOS Keychain)",
                        "✅ Hosts routed (\(snap.primaryHost) -> 127.0.0.1 / ::1)",
                        (tlsSplitOk ? "✅" : "❌") + " Split-TLS (:\(snap.splitTLSPort)) \(tlsSplitOk ? "TLS OK" : tlsSplitErr)",
                        (tls443Ok ? "✅" : "❌") + " Port 443 forward (127.0.0.1:443 -> :\(snap.splitTLSPort)) \(tls443Ok ? "TLS OK" : tls443Err)",
                        "",
                        (trustCode == 0 && tls443Ok && tlsSplitOk)
                            ? "Ready to test ChatGPT / Skydive. Use 'Stop & Rollback' to revert."
                            : "Some checks failed. Open Control Panel -> Status & Ops -> E2E Check or inspect service.log.",
                    ].joined(separator: "\n")

                    logMessage("Routing verification: trust=\(trustCode) splitTLS=\(tlsSplitOk) tls443=\(tls443Ok)")
                    DispatchQueue.main.async {
                        self.refreshStatusAsync()
                        self.showAlert(
                            title: (trustCode == 0 && tls443Ok && tlsSplitOk)
                                ? self.t("接管流量已就绪", "Routing Enabled & Verified")
                                : self.t("接管已完成（部分检查待处理）", "Routing Enabled (Check Needed)"),
                            message: self.t(summaryZh, summaryEn)
                        )
                    }
                }
            }

            if self.checkHealthz(port: snap.httpPort) {
                finishVerify()
            } else {
                DispatchQueue.main.async {
                    self.startService(thenOpenUI: false, onHealthy: finishVerify)
                }
            }
        }
    }

    @objc private func startServiceClicked() {
        startService(thenOpenUI: false)
    }

    private func startService(thenOpenUI: Bool, targetTab: String? = nil, onHealthy: (() -> Void)? = nil) {
        let port = snapshot.httpPort
        if let proc = serverProcess, proc.isRunning {
            DispatchQueue.global(qos: .userInitiated).async { [weak self] in
                guard let self = self else { return }
                let ok = self.checkHealthz(port: port)
                DispatchQueue.main.async {
                    if ok {
                        self.setRunningUI(true)
                        if thenOpenUI { self.openControlPanelURL(port: port, tab: targetTab) }
                        onHealthy?()
                    } else {
                        logMessage("Existing serverProcess pid=\(proc.processIdentifier) is unhealthy; terminating and restarting.")
                        self.stopManagedServerProcessSync()
                        self.startService(thenOpenUI: thenOpenUI, targetTab: targetTab, onHealthy: onHealthy)
                    }
                }
            }
            return
        }
        guard let py = findPython3() else {
            setRunningUI(false, customTitle: t("状态：启动失败（未找到 python3）", "Status: Start failed (no python3)"))
            showAlert(title: t("未找到 python3", "python3 Not Found"), message: t("请先安装 Python 3.11+。", "Please install Python 3.11+."))
            return
        }

        let paths = resolveUserConfigPaths(appRoot: rootDir)
        statusLine?.title = t("状态：正在启动…", "Status: Starting…")
        startMenuItem?.isEnabled = false
        stopMenuItem?.isEnabled = true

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
        let prevPath = env["PATH"] ?? ""
        env["PATH"] = prevPath.isEmpty ? extraPath : "\(extraPath):\(prevPath)"
        task.environment = env

        let logHandle = try? FileHandle(forWritingTo: svcLog)
        if let fh = logHandle {
            fh.seekToEndOfFile()
            task.standardOutput = fh
            task.standardError = fh
            self.serverLogHandle = fh
        }
        task.terminationHandler = { [weak self] _ in
            DispatchQueue.main.async {
                try? logHandle?.close()
                if let strongSelf = self, strongSelf.serverLogHandle === logHandle {
                    strongSelf.serverLogHandle = nil
                }
            }
        }

        do {
            try task.run()
            self.serverProcess = task
            logMessage("Started service pid=\(task.processIdentifier) py=\(py) args=\(args.joined(separator: " "))")
        } catch {
            try? serverLogHandle?.close()
            serverLogHandle = nil
            setRunningUI(false, customTitle: t("状态：启动失败", "Status: Start failed"))
            showAlert(title: t("启动失败", "Start Failed"), message: error.localizedDescription)
            return
        }

        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            guard let self = self else { return }
            let targetPort = self.loadSnapshotFromPython()?.httpPort ?? port
            for _ in 0..<32 {
                if self.checkHealthz(port: targetPort) {
                    DispatchQueue.main.async {
                        self.snapshot.httpPort = targetPort
                        self.setRunningUI(true)
                        logMessage("Service healthy on http://127.0.0.1:\(targetPort)/healthz")
                        self.refreshStatusAsync()
                        if thenOpenUI { self.openControlPanelURL(port: targetPort, tab: targetTab) }
                        onHealthy?()
                    }
                    return
                }
                if !task.isRunning {
                    let tail = self.tailServiceLog(lines: 12)
                    logMessage("Service exited early during startup:\n\(tail)")
                    DispatchQueue.main.async {
                        self.serverProcess = nil
                        self.setRunningUI(false, customTitle: self.t("状态：启动失败", "Status: Start failed"))
                        self.showErrorAlert(
                            title: self.t("本地服务启动失败", "Local Service Failed to Start"),
                            message: self.t(
                                "本地控制服务未能正常启动（可能是端口被占用或配置存在错误）。请查看服务日志或尝试回滚路由。",
                                "The local Skydiving service exited unexpectedly (the port may be in use or the config has an error). Open the service log or roll back active routes."
                            ),
                            offerRollback: true
                        )
                    }
                    return
                }
                Thread.sleep(forTimeInterval: 0.25)
            }
            let tail = self.tailServiceLog(lines: 12)
            logMessage("Service startup timed out after 8s:\n\(tail)")
            if task.isRunning {
                let hungPid = task.processIdentifier
                task.terminate()
                let deadline = Date().addingTimeInterval(1.5)
                while task.isRunning && Date() < deadline {
                    Thread.sleep(forTimeInterval: 0.1)
                }
                if task.isRunning {
                    _ = self.runShell("/bin/kill", ["-9", "\(hungPid)"])
                }
            }
            DispatchQueue.main.async {
                if self.serverProcess === task {
                    self.serverProcess = nil
                }
                try? logHandle?.close()
                if self.serverLogHandle === logHandle {
                    self.serverLogHandle = nil
                }
                self.setRunningUI(false, customTitle: self.t("状态：启动超时", "Status: Start timed out"))
                self.showErrorAlert(
                    title: self.t("本地服务启动超时", "Local Service Timed Out"),
                    message: self.t(
                        "8 秒内未收到本地服务响应。请查看服务日志排查原因，或点击回滚路由恢复网络。",
                        "The local service did not respond within 8 seconds. Open the service log to inspect the error or roll back active routes."
                    ),
                    offerRollback: true
                )
            }
        }
    }

    private func stopManagedServerProcessSync() {
        if let proc = serverProcess, proc.isRunning {
            let pid = proc.processIdentifier
            proc.terminate()
            let deadline = Date().addingTimeInterval(2.5)
            while proc.isRunning && Date() < deadline {
                Thread.sleep(forTimeInterval: 0.1)
            }
            if proc.isRunning {
                _ = runShell("/bin/kill", ["-9", "\(pid)"])
            }
        }
        serverProcess = nil
        try? serverLogHandle?.close()
        serverLogHandle = nil
    }

    private func stopExternalServeProcessesSync(port: Int) {
        let myPid = ProcessInfo.processInfo.processIdentifier
        let (code, outData, _) = runShell("/usr/sbin/lsof", ["-nP", "-iTCP:\(port)", "-sTCP:LISTEN", "-t"])
        guard code == 0, let raw = String(data: outData, encoding: .utf8) else { return }
        let pids = Set(raw.split(whereSeparator: \.isNewline).compactMap { Int32($0.trimmingCharacters(in: .whitespaces)) })
        for pid in pids where pid > 1 && pid != myPid {
            let (psCode, psData, _) = runShell("/bin/ps", ["-p", "\(pid)", "-o", "command="])
            guard psCode == 0, let cmdline = String(data: psData, encoding: .utf8)?.lowercased() else { continue }
            guard cmdline.contains("skydiving") && !cmdline.contains("forwarder") else { continue }
            logMessage("Stopping external skydiving server pid=\(pid) on port \(port)")
            _ = runShell("/bin/kill", ["-TERM", "\(pid)"])
            let deadline = Date().addingTimeInterval(2.0)
            while Date() < deadline {
                let (chk, _, _) = runShell("/bin/kill", ["-0", "\(pid)"])
                if chk != 0 { break }
                Thread.sleep(forTimeInterval: 0.1)
            }
            let (stillAlive, _, _) = runShell("/bin/kill", ["-0", "\(pid)"])
            if stillAlive == 0 {
                _ = runShell("/bin/kill", ["-9", "\(pid)"])
            }
        }
    }

    private func stopAllServerProcessesSync(port: Int) {
        stopManagedServerProcessSync()
        stopExternalServeProcessesSync(port: port)
    }

    private func runElevatedTeardownSync(snap: RuntimeStatusSnapshot) -> (Int32, String) {
        let needAdmin = isHostsRouted()
            || snap.forwarderRunning
            || (!snap.pidFile.isEmpty && FileManager.default.fileExists(atPath: snap.pidFile))
            || FileManager.default.fileExists(atPath: "/etc/pf.anchors/com.skydiving.local")

        guard needAdmin else {
            return (0, "")
        }
        guard let py = findPython3() else {
            return (1, "python3 (3.11+) not found")
        }

        let paths = resolveUserConfigPaths(appRoot: rootDir)
        let cfgFlag = FileManager.default.fileExists(atPath: paths.configPath) ? "--config \(shellSingleQuote(paths.configPath)) " : ""
        let pyPath = shellSingleQuote(rootDir + "/src")
        let dataDir = URL(fileURLWithPath: paths.envPath).deletingLastPathComponent().path
        let pidArg = snap.pidFile.isEmpty ? "" : " --pid-file \(shellSingleQuote(snap.pidFile))"
        let envExport = elevatedUserEnvExport()
        let repairOwnership = ownershipRepairShellSnippet(
            dataDir: dataDir,
            stateDir: snap.stateDir,
            logDir: logDirURL().path,
            caCertPath: snap.caCertPath
        )
        let cmd = [
            envExport,
            repairOwnership,
            "cd \(shellSingleQuote(dataDir))",
            "(PYTHONPATH=\(pyPath) \(shellSingleQuote(py)) -m skydiving \(cfgFlag)forwarder stop\(pidArg) >/dev/null 2>&1 || true)",
            "(/sbin/pfctl -a com.apple/com.skydiving.local -F nat >/dev/null 2>&1 || true)",
            "(/sbin/pfctl -a com.skydiving.local -F all >/dev/null 2>&1 || true)",
            "PYTHONPATH=\(pyPath) \(shellSingleQuote(py)) -m skydiving \(cfgFlag)routes rollback --apply",
            "(dscacheutil -flushcache || true)",
            "(killall -HUP mDNSResponder || true)",
            repairOwnership,
        ].joined(separator: " && ")

        let (code, output) = runAdminShell(cmd)
        if code == 0 {
            logMessage("Forwarder stopped, legacy pf cleared, hosts rolled back, DNS flushed.")
        }
        return (code, output)
    }

    private func performElevatedRollbackAsync(completion: @escaping (Bool, String) -> Void) {
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            guard let self = self else {
                DispatchQueue.main.async { completion(false, "App unavailable") }
                return
            }
            let snap = self.loadSnapshotFromPython() ?? self.snapshot
            let (code, output) = self.runElevatedTeardownSync(snap: snap)
            DispatchQueue.main.async {
                self.refreshStatusAsync()
                completion(code == 0, output)
            }
        }
    }

    @objc private func stopService() {
        statusLine?.title = t("状态：正在停止并回滚…", "Status: Stopping & rolling back…")
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            guard let self = self else { return }
            let snap = self.loadSnapshotFromPython() ?? self.snapshot
            self.stopAllServerProcessesSync(port: snap.httpPort)
            let (code, output) = self.runElevatedTeardownSync(snap: snap)
            if code != 0 {
                logMessage("Admin rollback failed/cancelled (code=\(code)): \(output)")
                DispatchQueue.main.async {
                    self.showErrorAlert(
                        title: self.t("恢复网络未完成", "Network Restore Incomplete"),
                        message: self.t(
                            "管理员授权已取消或回滚未能完成。详细错误信息已保存至日志。",
                            "Administrator authorization was cancelled or rollback failed. Check the log for details."
                        )
                    )
                }
            }
            DispatchQueue.main.async {
                self.setRunningUI(false)
                self.refreshStatusAsync()
                logMessage("Service stopped.")
            }
        }
    }

    @objc private func runDoctor() {
        openControlPanelWithTab("ops")
    }

    private func currentVersion() -> String {
        if let v = Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String, !v.isEmpty {
            return v
        }
        return "0.3.16"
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
        statusLine?.title = t("状态：正在检查更新…", "Status: Checking updates…")
        logMessage("Checking for updates (current=v\(cur))")

        let pc = ensureProgressController()
        pc.showIndeterminate(t("正在检查更新…", "Checking for updates…"))

        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            guard let self = self else { return }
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
                    self.statusLine?.title = self.t("状态：检查更新失败", "Status: Update check failed")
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
                    self.statusLine?.title = self.t("状态：已是最新 (v\(cur))", "Status: Up to date (v\(cur))")
                    self.showAlert(
                        title: self.t("已是最新版本", "You're Up to Date"),
                        message: self.t("当前版本 v\(cur) 已是最新（远端最新：\(tag)）。", "Current version v\(cur) is the latest (GitHub latest: \(tag)).")
                    )
                    return
                }

                self.statusLine?.title = self.t("状态：发现新版本 \(tag)", "Status: Update available (\(tag))")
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
        statusLine?.title = t("状态：正在下载 \(tag)…", "Status: Downloading \(tag)…")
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
                    self.statusLine?.title = self.t("状态：更新失败", "Status: Update failed")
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
    }

    @objc private func switchToEn() {
        lang = "en"
        saveLanguage("en")
        setupMainMenu()
        rebuildMenu()
    }

    @objc private func openServiceLog() {
        let svcLog = serviceLogURL()
        if !FileManager.default.fileExists(atPath: svcLog.path) {
            try? "".write(to: svcLog, atomically: true, encoding: .utf8)
        }
        NSWorkspace.shared.open(svcLog)
    }

    @objc private func openLog() {
        let logFile = logDirURL().appendingPathComponent("menubar.log")
        if !FileManager.default.fileExists(atPath: logFile.path) {
            try? "".write(to: logFile, atomically: true, encoding: .utf8)
        }
        NSWorkspace.shared.open(logFile)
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
            let parentDir = URL(fileURLWithPath: bundlePath).deletingLastPathComponent().path
            let backupApp = bundlePath + ".bak.\(pid)"
            let swapHelper = tmpDir.appendingPathComponent("swap_bundle.sh")
            let swapScript = """
            #!/bin/sh
            set -eu
            BUNDLE=\(shellSingleQuote(bundlePath))
            NEW_APP=\(shellSingleQuote(newApp))
            BACKUP_APP=\(shellSingleQuote(backupApp))
            rm -rf "$BACKUP_APP"
            mv "$BUNDLE" "$BACKUP_APP"
            if ! mv "$NEW_APP" "$BUNDLE"; then
              mv "$BACKUP_APP" "$BUNDLE" 2>/dev/null || true
              exit 1
            fi
            xattr -cr "$BUNDLE" 2>/dev/null || true
            rm -rf "$BACKUP_APP"
            """
            try swapScript.write(to: swapHelper, atomically: true, encoding: .utf8)
            try fm.setAttributes([.posixPermissions: 0o755], ofItemAtPath: swapHelper.path)

            let helper = tmpDir.appendingPathComponent("apply.sh")
            let sh = """
            #!/bin/sh
            set -eu
            BUNDLE=\(shellSingleQuote(bundlePath))
            PARENT_DIR=\(shellSingleQuote(parentDir))
            SWAP_SCRIPT=\(shellSingleQuote(swapHelper.path))
            TMP_DIR=\(shellSingleQuote(tmpDir.path))
            while kill -0 \(pid) 2>/dev/null; do sleep 0.2; done
            if [ -w "$PARENT_DIR" ] && [ -w "$BUNDLE" ]; then
              /bin/sh "$SWAP_SCRIPT"
            else
              /usr/bin/osascript -e 'on run argv' -e 'do shell script "/bin/sh " & quoted form of (item 1 of argv) with administrator privileges' -e 'end run' "$SWAP_SCRIPT"
            fi
            rm -rf "$TMP_DIR"
            open -n "$BUNDLE"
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
