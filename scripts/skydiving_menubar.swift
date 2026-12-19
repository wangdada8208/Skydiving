import AppKit
import Foundation

final class SkydivingMenuBarApp: NSObject, NSApplicationDelegate {
    private var statusItem: NSStatusItem!
    private let rootDir: String
    private let uiURL = URL(string: "http://127.0.0.1:8765/ui")!

    init(rootDir: String) {
        self.rootDir = rootDir
        super.init()
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        statusItem = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
        statusItem.button?.title = "SD"
        let menu = NSMenu()
        menu.addItem(withTitle: "Open Control Panel (设置面板)", action: #selector(openPanel), keyEquivalent: "o")
        menu.addItem(withTitle: "Start Skydiving", action: #selector(startService), keyEquivalent: "s")
        menu.addItem(withTitle: "Stop & Rollback", action: #selector(stopService), keyEquivalent: "x")
        menu.addItem(withTitle: "Run Doctor", action: #selector(runDoctor), keyEquivalent: "d")
        menu.addItem(withTitle: "Check for Updates / 一键更新", action: #selector(checkUpdates), keyEquivalent: "u")
        menu.addItem(NSMenuItem.separator())
        menu.addItem(withTitle: "Quit", action: #selector(quitApp), keyEquivalent: "q")
        menu.items.forEach { $0.target = self }
        statusItem.menu = menu
    }

    private func runPython(_ args: [String]) {
        let task = Process()
        task.executableURL = URL(fileURLWithPath: "/usr/bin/env")
        task.arguments = ["python3", "-m", "skydiving"] + args
        task.currentDirectoryURL = URL(fileURLWithPath: rootDir)
        var env = ProcessInfo.processInfo.environment
        env["PYTHONPATH"] = "\(rootDir)/src"
        task.environment = env
        try? task.run()
    }

    @objc private func openPanel() { NSWorkspace.shared.open(uiURL) }
    @objc private func startService() { runPython(["ui"]) }
    @objc private func stopService() { runPython(["down", "--apply"]) }
    @objc private func runDoctor() { runPython(["doctor"]) }
    @objc private func checkUpdates() { runPython(["update", "--apply"]) }
    @objc private func quitApp() { NSApp.terminate(nil) }
}

let rootDir = CommandLine.arguments.count > 1 ? CommandLine.arguments[1] : FileManager.default.currentDirectoryPath
let app = NSApplication.shared
app.setActivationPolicy(.accessory)
let delegate = SkydivingMenuBarApp(rootDir: rootDir)
app.delegate = delegate
app.run()
