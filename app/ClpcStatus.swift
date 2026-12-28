import Cocoa
import CoreFoundation
import Darwin

private let defaultRepo = "/Users/bob/Downloads/m4-unthrottle"
// post-update-check.sh --reinstall uses exit 4 when recoveryOS setup is required.
private let recoveryExitCode: Int32 = 4
private let recoveryCommand = #"bash "/Volumes/Macintosh HD - Data/Users/bob/Downloads/m4-unthrottle/scripts/recovery-setup.sh""#

private enum Check: String {
    case status = "--status-json"
    case full = ""
    case reinstall = "--reinstall"

    var timeout: TimeInterval? {
        switch self {
        case .status: return 4
        case .full: return 45
        case .reinstall: return nil
        }
    }
}

private struct CheckResult {
    let exitCode: Int32?
    let output: String
    let diagnostic: String

    var details: String {
        [output, diagnostic].filter { !$0.isEmpty }.joined(separator: "\n\n")
    }

    var status: [String: Any]? {
        let json = try? JSONSerialization.jsonObject(with: Data(output.utf8))
        return json as? [String: Any]
    }

    var summary: String {
        if let exitCode {
            return "Checker exited with code \(exitCode)."
        }
        return diagnostic
    }
}

private func runCheck(_ check: Check, in repo: URL) -> CheckResult {
    let script = repo.appendingPathComponent("scripts/post-update-check.sh")
    guard FileManager.default.isReadableFile(atPath: script.path) else {
        return CheckResult(exitCode: nil, output: "", diagnostic: "Checker unavailable at \(script.path)")
    }

    // Files keep output separate for JSON and let commands write without blocking on a pipe.
    let files = FileManager.default
    let capture = files.temporaryDirectory.appendingPathComponent("ClpcStatus-\(UUID())", isDirectory: true)
    do {
        try files.createDirectory(at: capture, withIntermediateDirectories: false,
                                  attributes: [.posixPermissions: 0o700])
        defer { try? files.removeItem(at: capture) }

        let outputURL = capture.appendingPathComponent("stdout")
        let errorURL = capture.appendingPathComponent("stderr")
        try Data().write(to: outputURL)
        let stdout = try FileHandle(forWritingTo: outputURL)
        defer { try? stdout.close() }
        var stderr = stdout
        if check == .status {
            try Data().write(to: errorURL)
            stderr = try FileHandle(forWritingTo: errorURL)
        }
        defer {
            if check == .status { try? stderr.close() }
        }

        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/bin/bash")
        process.arguments = [script.path] + (check == .full ? ["--check-only"] : [check.rawValue])
        process.currentDirectoryURL = repo
        var environment = ProcessInfo.processInfo.environment
        environment["M4_REPO"] = repo.path
        process.environment = environment
        process.standardInput = FileHandle.nullDevice
        process.standardOutput = stdout
        process.standardError = stderr
        let finished = DispatchSemaphore(value: 0)
        process.terminationHandler = { _ in finished.signal() }
        try process.run()

        if let timeout = check.timeout {
            if finished.wait(timeout: .now() + timeout) == .timedOut {
                if process.isRunning {
                    let pid = process.processIdentifier
                    // If Foundation gave the checker its own process group, stop its children too.
                    kill(getpgid(pid) == pid ? -pid : pid, SIGKILL)
                }
                return CheckResult(exitCode: nil, output: "", diagnostic: "Checker timed out.")
            }
        } else {
            finished.wait()
        }

        return try CheckResult(exitCode: process.terminationStatus, output: readOutput(outputURL),
                               diagnostic: check == .status ? readOutput(errorURL) : "")
    } catch {
        return CheckResult(exitCode: nil, output: "", diagnostic: error.localizedDescription)
    }
}

private func readOutput(_ url: URL) throws -> String {
    let file = try FileHandle(forReadingFrom: url)
    defer { try? file.close() }
    let limit = 128 * 1024
    let data = try file.read(upToCount: limit + 1) ?? Data()
    let output = String(decoding: data.prefix(limit), as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
    return data.count > limit ? output + "\n[Output truncated]" : output
}

@MainActor
private final class ClpcStatus: NSObject, NSApplicationDelegate, NSMenuDelegate {
    private let repo = URL(fileURLWithPath: ProcessInfo.processInfo.environment["M4_REPO"] ?? defaultRepo,
                           isDirectory: true).standardizedFileURL
    private let worker = DispatchQueue(label: "com.local.ClpcStatus.check", qos: .userInitiated)
    private let statusItem = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
    private let menu = NSMenu()
    private let header = NSMenuItem(title: "Checking unthrottle status…", action: nil, keyEquivalent: "")
    private var actions: [NSMenuItem] = []
    private var timer: Timer?
    private var refreshing = false
    private var runningAction = false

    func applicationDidFinishLaunching(_ notification: Notification) {
        header.isEnabled = false
        menu.autoenablesItems = false
        menu.delegate = self
        menu.addItem(header)
        menu.addItem(.separator())
        actions = [
            addItem("Check now", action: #selector(checkNow)),
            addItem("Full check (5 s bench)", action: #selector(fullCheck)),
            addItem("Reinstall fix…", action: #selector(reinstall)),
        ]
        menu.addItem(.separator())
        addItem("Open log folder", action: #selector(openLogs))
        addItem("Quit", action: #selector(quit), key: "q")
        statusItem.menu = menu
        updateStatus(ok: false, message: "checking…")

        timer = Timer.scheduledTimer(withTimeInterval: 30, repeats: true) { [weak self] _ in
            DispatchQueue.main.async { self?.refresh() }
        }
        refresh()
    }

    func menuWillOpen(_ menu: NSMenu) {
        refresh()
    }

    @discardableResult
    private func addItem(_ title: String, action: Selector, key: String = "") -> NSMenuItem {
        let item = NSMenuItem(title: title, action: action, keyEquivalent: key)
        item.target = self
        menu.addItem(item)
        return item
    }

    private func updateStatus(ok: Bool, message: String) {
        header.title = ok ? "active" : "inactive"
        statusItem.button?.title = ok ? "⚡︎" : "⚠︎"
        statusItem.button?.toolTip = ok ? "active" : "inactive — \(message)"
        statusItem.button?.setAccessibilityLabel(header.title)
    }

    private func displayStatus(_ result: CheckResult) {
        // An unhealthy result can still contain a valid status object.
        guard let status = result.status,
              let ok = status["ok"] as? NSNumber, CFGetTypeID(ok) == CFBooleanGetTypeID(),
              let message = status["message"] as? String else {
            let message = result.exitCode == nil ? result.summary : "Checker returned invalid status JSON."
            updateStatus(ok: false, message: message)
            return
        }

        updateStatus(ok: ok.boolValue, message: message)
    }

    private func refresh() {
        guard !refreshing, !runningAction else { return }
        refreshing = true
        worker.async { [repo] in
            let result = runCheck(.status, in: repo)
            DispatchQueue.main.async {
                self.refreshing = false
                if !self.runningAction { self.displayStatus(result) }
            }
        }
    }

    @objc private func checkNow() { refresh() }
    @objc private func fullCheck() { perform(.full) }
    @objc private func reinstall() { perform(.reinstall) }

    private func perform(_ check: Check) {
        guard !runningAction else { return }
        runningAction = true
        for item in actions { item.isEnabled = false }
        let title = check == .full ? "Full check" : "Reinstall fix"
        header.title = check == .full ? "Running full check…" : "Reinstalling fix…"

        worker.async { [repo] in
            let result = runCheck(check, in: repo)
            let needsRecovery = check == .reinstall && result.exitCode == recoveryExitCode
            DispatchQueue.main.async {
                self.showResult(result, title: title, needsRecovery: needsRecovery)
                self.runningAction = false
                for item in self.actions { item.isEnabled = true }
                self.refresh()
            }
        }
    }

    private func showResult(_ result: CheckResult, title: String, needsRecovery: Bool) {
        let needsRestart = result.exitCode == 5
        let alert = NSAlert()
        alert.alertStyle = result.exitCode == 0 ? .informational : .warning
        alert.messageText = needsRecovery ? "recoveryOS needed" : needsRestart ? "restart to finish" : title
        alert.informativeText = needsRecovery ? "In recoveryOS Terminal, run the command below."
            : needsRestart ? "The kext loads from the AuxKC after a restart." : result.summary
        let details = needsRecovery ? [recoveryCommand, result.details].joined(separator: "\n\n") : result.details
        if !details.isEmpty {
            let scroll = NSTextView.scrollableTextView()
            scroll.frame.size = NSSize(width: 525, height: 220)
            if let text = scroll.documentView as? NSTextView {
                text.font = .monospacedSystemFont(ofSize: 12, weight: .regular)
                text.isEditable = false
                text.isSelectable = true
                text.string = details
            }
            alert.accessoryView = scroll
        }
        alert.addButton(withTitle: "OK")
        NSApp.activate()
        alert.runModal()
    }

    @objc private func openLogs() {
        NSWorkspace.shared.open(repo.appendingPathComponent("results", isDirectory: true))
    }

    @objc private func quit() {
        NSApp.terminate(nil)
    }
}

MainActor.assumeIsolated {
    let app = NSApplication.shared
    app.setActivationPolicy(.accessory)
    let delegate = ClpcStatus()
    app.delegate = delegate
    withExtendedLifetime(delegate) { app.run() }
}
