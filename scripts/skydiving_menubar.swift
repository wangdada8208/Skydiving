import AppKit
import Foundation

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

final class SkydivingMenuBarApp: NSObject, NSApplicationDelegate {
    private var statusItem: NSStatusItem!
    private var statusLine: NSMenuItem!
    private var serverProcess: Process?
    private let rootDir: String
    private let uiURL = URL(string: "http://127.0.0.1:8765/ui")!

    init(rootDir: String) {
        self.rootDir = rootDir
        super.init()
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        logMessage("Launching Skydiving menu bar. rootDir=\(rootDir), bundle=\(Bundle.main.bundlePath)")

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
            button.toolTip = "Skydiving Control Panel"
        }

        let menu = NSMenu()
        let line = NSMenuItem(title: "Skydiving: Ready", action: nil, keyEquivalent: "")
        line.isEnabled = false
        self.statusLine = line
        menu.addItem(line)
        menu.addItem(NSMenuItem.separator())

        menu.addItem(withTitle: "Open Control Panel (设置面板)", action: #selector(openPanel), keyEquivalent: "o")
        menu.addItem(withTitle: "Start Skydiving", action: #selector(startService), keyEquivalent: "s")
        menu.addItem(withTitle: "Stop & Rollback", action: #selector(stopService), keyEquivalent: "x")
        menu.addItem(withTitle: "Run Doctor", action: #selector(runDoctor), keyEquivalent: "d")
        menu.addItem(withTitle: "Check for Updates / 一键更新", action: #selector(checkUpdates), keyEquivalent: "u")
        menu.addItem(withTitle: "Open Log (menubar.log)", action: #selector(openLog), keyEquivalent: "l")
        menu.addItem(NSMenuItem.separator())
        menu.addItem(withTitle: "Quit", action: #selector(quitApp), keyEquivalent: "q")
        menu.items.forEach { if $0.action != nil { $0.target = self } }
        item.menu = menu

        if findPython3() == nil {
            statusLine.title = "Skydiving: python3 not found"
            showAlert(
                title: "Skydiving 未检测到 Python 3",
                message: "请安装 Python 3.11+（例如通过 Homebrew: brew install python），然后重新启动 Skydiving。\n日志路径：~/Library/Logs/Skydiving/menubar.log"
            )
            return
        }
        if !FileManager.default.fileExists(atPath: rootDir + "/src/skydiving") {
            statusLine.title = "Skydiving: missing src/"
            showAlert(
                title: "Skydiving 资源目录缺失",
                message: "未找到 \(rootDir)/src/skydiving。\n请确认从完整 DMG/ZIP 启动 Skydiving.app。"
            )
            return
        }
        logMessage("Status bar item initialized successfully.")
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
            alert.alertStyle = .warning
            alert.addButton(withTitle: "OK")
            alert.runModal()
        }
    }

    @discardableResult
    private func runPython(_ args: [String], trackAsServer: Bool = false) -> Process? {
        guard let py = findPython3() else {
            showAlert(title: "未找到 python3", message: "请先安装 Python 3.11+。")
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
            statusLine.title = "Skydiving: Launch failed"
            showAlert(title: "启动 Skydiving 失败", message: "\(error.localizedDescription)\n详见 ~/Library/Logs/Skydiving/menubar.log")
            return nil
        }
    }

    @objc private func openPanel() {
        if serverProcess == nil || serverProcess?.isRunning == false {
            statusLine.title = "Skydiving: Starting UI..."
            runPython(["ui", "--no-browser"], trackAsServer: true)
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.8) {
                NSWorkspace.shared.open(self.uiURL)
                self.statusLine.title = "Skydiving: UI Running"
            }
        } else {
            NSWorkspace.shared.open(uiURL)
        }
    }

    @objc private func startService() {
        statusLine.title = "Skydiving: Starting..."
        runPython(["ui"], trackAsServer: true)
    }

    @objc private func stopService() {
        statusLine.title = "Skydiving: Stopping..."
        runPython(["down", "--apply"])
        if let proc = serverProcess, proc.isRunning {
            proc.terminate()
        }
        statusLine.title = "Skydiving: Stopped"
    }

    @objc private func runDoctor() { runPython(["doctor"]) }
    @objc private func checkUpdates() { runPython(["update", "--apply"]) }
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
