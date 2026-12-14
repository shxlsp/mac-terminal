// MacTerminalApp.swift — Mac 安全命令通道菜单栏审批应用 v3
//
// 菜单栏常驻（LSUIElement，无 Dock 图标）。
// - 一键全启动：Tailscale app → tailscale serve HTTPS 转发 →
//   server.py，app 启动默认自动执行（设置可关）；主页三项状态
//   （Tailscale 连接 / serve 转发 / server.py）绿红点+说明。
// - 服务管理：app 启动自动拉起 server.py（端口探测防重复启动），
//   主页展示运行状态/pid/端口/模式/启动时间，可启动/停止/重启；
//   设置保存或外部改 config.json（文件监听防抖）自动重启服务；
//   app 退出默认不杀服务（设置可改）。
// - 主页双 tab：审批（待审批列表，轮询 ~/mac-terminal-confirm，
//   approve 写 <id>.ok / deny 写 <id>.deny，与 confirm.py 同机制）
//   + 指令日志（审计日志尾部分页，倒序，滚动懒加载每次 50 条）。
//   有待审批默认/自动切审批 tab，无审批默认日志 tab。
// - 右下角设置：授权模式/超时/config 路径/自启与退出行为，
//   保存写回 config.json 并自动重启服务。
// - 常驻审批弹窗：有待审批时右上角悬浮窗（NSPanel floating、
//   nonactivating 不抢焦点、所有桌面/全屏可见），批完/超时消失，
//   设置可开关（默认开）。
// macOS 13+，SwiftUI MenuBarExtra (.window style)。

import SwiftUI
import AppKit
import UserNotifications
import Darwin

// MARK: - Models

struct PendingItem: Identifiable, Equatable {
    let id: String
    var kind: String        // core / deletion / overwrite / directory_access
    var mode: String        // confirm / delay
    var argv: [String]
    var cwd: String
    var ts: Date?
    var detail: [String]
    var path: String?       // directory_access
    var reason: String?     // directory_access

    var kindLabel: String {
        switch kind {
        case "deletion": return "删除"
        case "overwrite": return "覆盖"
        case "directory_access": return "目录申请"
        default: return "核心操作"
        }
    }
    var title: String {
        if kind == "directory_access" { return path ?? "(未知目录)" }
        return argv.joined(separator: " ")
    }
}

struct AuditEntry: Identifiable, Equatable {
    let id: String          // byte offset of line start, unique per file
    var ts: Date?
    var decision: String
    var argv: [String]
    var cwd: String
    var exitCode: Int?
    var reason: String?
    var path: String?

    var title: String {
        if !argv.isEmpty { return argv.joined(separator: " ") }
        if let path { return path }
        return decision
    }
    var decisionColor: Color {
        switch decision {
        case "allow": return .green
        case "deny", "core_blocked": return .red
        case "core_pending": return .orange
        case "start": return .blue
        default: return .secondary
        }
    }
}

// MARK: - App state

final class AppState: ObservableObject {
    static func parseISO(_ s: String) -> Date? {
        let f = ISO8601DateFormatter()
        f.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        if let d = f.date(from: s) { return d }
        f.formatOptions = [.withInternetDateTime]
        return f.date(from: s)
    }

    // config / settings
    @Published var pending: [PendingItem] = []
    @Published var permissionMode: String = "standard"
    @Published var confirmTimeout: Int = 600
    @Published var deleteTimeout: Int = 600
    @Published var delaySeconds: Int = 5
    @Published var roots: [String] = []
    @Published var configExists: Bool = false
    @Published var saveMessage: String = ""
    @Published var servicePort: Int = 8931
    @Published var serviceBind: String = "127.0.0.1"
    @Published var auditLogPath: String = "~/mac-terminal-audit.log"

    @AppStorage("configPath") var configPath: String =
        NSHomeDirectory() + "/mac-terminal/config.json"
    @AppStorage("autoStartService") var autoStartService: Bool = true
    @AppStorage("autoStartBridge") var autoStartBridge: Bool = true
    @AppStorage("stopServiceOnQuit") var stopServiceOnQuit: Bool = false
    @AppStorage("showFloatingApproval") var showFloatingApproval: Bool = true

    // Right-top floating approval panel (created on first use).
    private lazy var approvalPanel = ApprovalPanelController(state: self)

    // bridge (Tailscale + serve) status
    @Published var tailscaleInstalled: Bool = false
    @Published var tailscaleRunning: Bool = false
    @Published var tailscaleConnected: Bool = false
    @Published var tailscaleDetail: String = "未探测"
    @Published var serveConfigured: Bool = false
    @Published var serveDetail: String = "未探测"
    @Published var bridgeInProgress: Bool = false
    @Published var bridgeMessage: String = ""
    private var pollTick: Int = 0

    var bridgeOK: Bool {
        tailscaleConnected && serveConfigured && serviceRunning
    }

    // service status
    @Published var serviceRunning: Bool = false
    @Published var servicePID: Int32? = nil
    @Published var serviceStartedAt: Date? = nil
    @Published var serviceMessage: String = ""
    private var serverProcess: Process?
    private var restartPending = false
    private var lastConfigHash: Int = 0
    private var configWatcher: DispatchSourceFileSystemObject?
    private var configWatchFD: Int32 = -1
    private var debounceWork: DispatchWorkItem?

    // audit log paging
    @Published var logEntries: [AuditEntry] = []   // newest first
    @Published var logHasMore: Bool = false
    private var logOldestOffset: UInt64 = 0        // start of oldest loaded
    private var logKnownSize: UInt64 = 0

    private var timer: Timer?
    private var knownIDs: Set<String> = []
    private var firstPoll = true

    var confirmDir: URL {
        FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("mac-terminal-confirm")
    }
    var configDir: URL {
        URL(fileURLWithPath: configPath).deletingLastPathComponent()
    }
    var serverLogURL: URL {
        FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("mac-terminal-server.log")
    }
    var pidFileURL: URL {
        FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("mac-terminal-server.pid")
    }
    var auditURL: URL {
        URL(fileURLWithPath: (auditLogPath as NSString)
            .expandingTildeInPath)
    }

    init() {
        loadConfig()
        poll()
        refreshLogTop()
        refreshServiceStatus()
        refreshBridgeStatus()
        if autoStartBridge {
            startBridge()
        } else if autoStartService && !serviceRunning {
            startService()
        }
        watchConfig()
        timer = Timer.scheduledTimer(withTimeInterval: 2.0,
                                     repeats: true) { [weak self] _ in
            guard let self else { return }
            self.poll()
            self.refreshServiceStatus()
            self.refreshLogTop()
            self.pollTick += 1
            if self.pollTick % 5 == 0 {   // CLI 探测每 10 秒
                self.refreshBridgeStatus()
            }
        }
        UNUserNotificationCenter.current()
            .requestAuthorization(options: [.alert, .sound]) { _, _ in }
    }

    // MARK: config

    func loadConfig() {
        let url = URL(fileURLWithPath: configPath)
        guard let data = try? Data(contentsOf: url),
              let obj = try? JSONSerialization.jsonObject(with: data),
              let dict = obj as? [String: Any] else {
            configExists = false
            return
        }
        configExists = true
        lastConfigHash = data.hashValue
        permissionMode = dict["permission_mode"] as? String ?? "standard"
        roots = dict["roots"] as? [String] ?? []
        servicePort = (dict["port"] as? NSNumber)?.intValue ?? 8931
        serviceBind = dict["bind"] as? String ?? "127.0.0.1"
        auditLogPath = dict["log_path"] as? String
            ?? "~/mac-terminal-audit.log"
        if let co = dict["core_ops"] as? [String: Any] {
            confirmTimeout = (co["confirm_timeout_seconds"] as? NSNumber)?.intValue ?? 600
            delaySeconds = (co["delay_seconds"] as? NSNumber)?.intValue ?? 5
        }
        if let del = dict["deletion"] as? [String: Any] {
            deleteTimeout = (del["confirm_timeout_seconds"] as? NSNumber)?.intValue ?? 600
        }
    }

    func saveConfig() {
        let url = URL(fileURLWithPath: configPath)
        guard let data = try? Data(contentsOf: url),
              let obj = try? JSONSerialization.jsonObject(with: data),
              var dict = obj as? [String: Any] else {
            saveMessage = "保存失败：读不到 config.json（检查路径）"
            return
        }
        dict["permission_mode"] = permissionMode
        var co = dict["core_ops"] as? [String: Any] ?? [:]
        co["confirm_timeout_seconds"] = confirmTimeout
        co["delay_seconds"] = delaySeconds
        dict["core_ops"] = co
        var del = dict["deletion"] as? [String: Any] ?? [:]
        del["confirm_timeout_seconds"] = deleteTimeout
        dict["deletion"] = del
        do {
            let out = try JSONSerialization.data(
                withJSONObject: dict,
                options: [.prettyPrinted, .sortedKeys,
                          .withoutEscapingSlashes])
            try out.write(to: url, options: [.atomic])
            lastConfigHash = out.hashValue
            saveMessage = "已保存，正在自动重启服务…"
            loadConfig()
            watchConfig()          // atomic write replaces inode
            restartService()
        } catch {
            saveMessage = "保存失败：\(error.localizedDescription)"
        }
    }

    /// Watch config.json for external edits; debounce 1s, ignore our
    /// own save (hash match), then reload + auto-restart service.
    func watchConfig() {
        configWatcher?.cancel()
        if configWatchFD >= 0 { close(configWatchFD) }
        let fd = open(configPath, O_EVTONLY)
        guard fd >= 0 else { return }
        configWatchFD = fd
        let src = DispatchSource.makeFileSystemObjectSource(
            fileDescriptor: fd,
            eventMask: [.write, .rename, .delete, .extend],
            queue: .main)
        src.setEventHandler { [weak self] in
            guard let self else { return }
            self.debounceWork?.cancel()
            let work = DispatchWorkItem { [weak self] in
                guard let self else { return }
                let url = URL(fileURLWithPath: self.configPath)
                guard let data = try? Data(contentsOf: url) else {
                    self.watchConfig()
                    return
                }
                if data.hashValue == self.lastConfigHash { return }
                self.loadConfig()
                self.watchConfig()  // inode may have been replaced
                self.serviceMessage = "检测到 config 变化，自动重启服务"
                self.restartService()
            }
            self.debounceWork = work
            DispatchQueue.main.asyncAfter(deadline: .now() + 1.0,
                                          execute: work)
        }
        src.resume()
        configWatcher = src
    }

    // MARK: bridge one-click start (Tailscale + serve + server.py)

    private var tailscaleAppURL: URL {
        URL(fileURLWithPath: "/Applications/Tailscale.app")
    }

    /// CLI inside the app bundle first (standalone install), then
    /// Homebrew / manual installs.
    private var tailscaleCLI: String? {
        let candidates = [
            "/Applications/Tailscale.app/Contents/MacOS/Tailscale",
            "/usr/local/bin/tailscale",
            "/opt/homebrew/bin/tailscale",
        ]
        return candidates.first {
            FileManager.default.isExecutableFile(atPath: $0)
        }
    }

    /// Run a CLI synchronously with timeout; returns (exit, output).
    /// Call from a background queue (may block up to `timeout`).
    private func runCLI(_ path: String, _ args: [String],
                        timeout: TimeInterval = 15)
        -> (Int32, String) {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: path)
        p.arguments = args
        let pipe = Pipe()
        p.standardOutput = pipe
        p.standardError = pipe
        do { try p.run() } catch { return (-1, "\(error)") }
        let deadline = Date().addingTimeInterval(timeout)
        while p.isRunning && Date() < deadline {
            Thread.sleep(forTimeInterval: 0.1)
        }
        if p.isRunning {
            p.terminate()
            return (-2, "命令超时（\(Int(timeout))s）")
        }
        let data = pipe.fileHandleForReading.readDataToEndOfFile()
        return (p.terminationStatus,
                String(data: data, encoding: .utf8) ?? "")
    }

    private func tailscaleAppRunning() -> Bool {
        NSWorkspace.shared.runningApplications.contains {
            $0.bundleIdentifier == "io.tailscale.ipn.macsys"
                || $0.bundleIdentifier == "io.tailscale.ipn.macos"
                || $0.localizedName == "Tailscale"
        }
    }

    /// (connected, detail) via CLI `status --json` BackendState,
    /// falling back to a utun 100.64.0.0/10 address in ifconfig.
    private func probeTailscale() -> (Bool, String) {
        if let cli = tailscaleCLI {
            let (code, out) = runCLI(cli, ["status", "--json"],
                                     timeout: 10)
            if code == 0,
               let data = out.data(using: .utf8),
               let obj = try? JSONSerialization.jsonObject(with: data),
               let dict = obj as? [String: Any] {
                let state = dict["BackendState"] as? String ?? ""
                if state == "Running" {
                    var ip = ""
                    if let selfInfo = dict["Self"] as? [String: Any],
                       let ips = selfInfo["TailscaleIPs"] as? [String],
                       let v4 = ips.first(where: { $0.contains(".") }) {
                        ip = " · \(v4)"
                    }
                    return (true, "已连接 tailnet\(ip)")
                }
                if state == "NeedsLogin" {
                    return (false, "未登录，请在 Tailscale app 登录")
                }
                if state == "Stopped" {
                    return (false, "已停止，请在 Tailscale app 连接")
                }
                return (false, "状态 \(state.isEmpty ? "未知" : state)")
            }
        }
        // Fallback: utun interface with a 100.64.0.0/10 address.
        let (_, out) = runCLI("/sbin/ifconfig", [], timeout: 5)
        for line in out.split(separator: "\n") {
            let parts = line.split(separator: " ")
            guard parts.count >= 2, parts[0] == "inet" else { continue }
            let octets = parts[1].split(separator: ".")
                .compactMap { Int($0) }
            if octets.count == 4, octets[0] == 100,
               (64...127).contains(octets[1]) {
                return (true, "已连接 tailnet · \(parts[1])")
            }
        }
        return (false, tailscaleAppRunning()
                ? "app 运行中，未连接 tailnet" : "app 未运行")
    }

    /// (configured, detail) via `serve status` text: a proxy line
    /// pointing at 127.0.0.1:<servicePort> (idempotent check).
    private func probeServe() -> (Bool, String) {
        guard let cli = tailscaleCLI else {
            return (false, "找不到 tailscale CLI")
        }
        let (code, out) = runCLI(cli, ["serve", "status"], timeout: 10)
        let target = "127.0.0.1:\(servicePort)"
        if code == 0 && (out.contains("proxy http://\(target)")
                         || out.contains("proxy https://\(target)")) {
            let https = out.split(separator: "\n")
                .first { $0.contains("https://") }
                .map { $0.trimmingCharacters(in: .whitespaces) }
            return (true, https.map { "\($0) → \(target)" }
                    ?? "HTTPS → \(target)")
        }
        return (false, "未配置转发到 \(target)")
    }

    func refreshBridgeStatus() {
        let installed = FileManager.default
            .fileExists(atPath: tailscaleAppURL.path)
            || tailscaleCLI != nil
        DispatchQueue.global(qos: .utility).async { [weak self] in
            guard let self else { return }
            let running = self.tailscaleAppRunning()
            let (connected, tsDetail) = installed
                ? self.probeTailscale()
                : (false, "未安装：tailscale.com/download/mac")
            let (serveOK, serveText) = installed
                ? self.probeServe()
                : (false, "未安装 Tailscale")
            DispatchQueue.main.async {
                self.tailscaleInstalled = installed
                self.tailscaleRunning = running
                self.tailscaleConnected = connected
                self.tailscaleDetail = tsDetail
                self.serveConfigured = serveOK
                self.serveDetail = serveText
            }
        }
    }

    private func setBridgeMessage(_ msg: String) {
        DispatchQueue.main.async { self.bridgeMessage = msg }
    }

    /// One-click: Tailscale app → wait connected → ensure serve →
    /// start server.py. Runs in background, step messages on UI.
    func startBridge() {
        guard !bridgeInProgress else { return }
        bridgeInProgress = true
        bridgeMessage = "一键全启动：检查 Tailscale…"
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            guard let self else { return }
            defer {
                DispatchQueue.main.async {
                    self.bridgeInProgress = false
                    self.refreshBridgeStatus()
                    self.refreshServiceStatus()
                }
            }
            // ① Tailscale app + connection
            let installed = FileManager.default
                .fileExists(atPath: self.tailscaleAppURL.path)
                || self.tailscaleCLI != nil
            guard installed else {
                self.setBridgeMessage(
                    "失败①：未安装 Tailscale，请到 "
                    + "tailscale.com/download/mac 下载安装后重试")
                return
            }
            if !self.tailscaleAppRunning(),
               FileManager.default.fileExists(
                   atPath: self.tailscaleAppURL.path) {
                self.setBridgeMessage("① 启动 Tailscale app…")
                let sem = DispatchSemaphore(value: 0)
                DispatchQueue.main.async {
                    NSWorkspace.shared.openApplication(
                        at: self.tailscaleAppURL,
                        configuration: NSWorkspace.OpenConfiguration()
                    ) { _, _ in sem.signal() }
                }
                _ = sem.wait(timeout: .now() + 15)
            }
            // Ask the daemon to connect (equivalent to clicking
            // Connect in the app); harmless if already connected.
            if let cli = self.tailscaleCLI {
                self.setBridgeMessage("① 连接 Tailscale（tailscale up）…")
                _ = self.runCLI(cli, ["up"], timeout: 20)
            }
            self.setBridgeMessage("① 等待 Tailscale 连接 tailnet…")
            var connected = false
            var detail = ""
            for _ in 0..<30 {          // up to ~60s
                (connected, detail) = self.probeTailscale()
                if connected { break }
                Thread.sleep(forTimeInterval: 2)
            }
            guard connected else {
                self.setBridgeMessage(
                    "失败①：Tailscale 未连接（\(detail)），"
                    + "请在 app 里登录/连接后重试")
                return
            }
            // ② serve HTTPS forwarding (idempotent)
            self.setBridgeMessage("② 检查 tailscale serve 转发…")
            let (serveOK, _) = self.probeServe()
            if !serveOK {
                guard let cli = self.tailscaleCLI else {
                    self.setBridgeMessage(
                        "失败②：找不到 tailscale CLI，无法配置 serve")
                    return
                }
                self.setBridgeMessage("② 配置 serve HTTPS 转发…")
                let (code, out) = self.runCLI(cli, [
                    "serve", "--bg", "--https=443",
                    "http://127.0.0.1:\(self.servicePort)",
                ], timeout: 30)
                let (nowOK, _) = self.probeServe()
                guard nowOK else {
                    let tail = out.split(separator: "\n").last
                        .map(String.init) ?? ""
                    self.setBridgeMessage(
                        "失败②：serve 配置未生效（exit \(code)）\(tail)")
                    return
                }
            }
            // ③ server.py
            self.setBridgeMessage("③ 启动 server.py…")
            DispatchQueue.main.sync { self.startService() }
            var up = false
            for _ in 0..<20 {          // up to ~10s
                if self.portOpen() { up = true; break }
                Thread.sleep(forTimeInterval: 0.5)
            }
            if up {
                self.setBridgeMessage("全启动完成：桥接就绪")
            } else {
                self.setBridgeMessage(
                    "失败③：server.py 未监听端口 \(self.servicePort)，"
                    + "看 ~/mac-terminal-server.log")
            }
        }
    }

    // MARK: service process management

    /// TCP connect probe; bind may be "tailscale" (resolved server
    /// side) — then probe loopback and the pid file instead.
    private func portOpen() -> Bool {
        let hosts = serviceBind == "tailscale"
            ? ["127.0.0.1"] : [serviceBind, "127.0.0.1"]
        for host in hosts where probe(host: host, port: servicePort) {
            return true
        }
        return false
    }

    private func probe(host: String, port: Int) -> Bool {
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { return false }
        defer { close(fd) }
        var tv = timeval(tv_sec: 0, tv_usec: 300_000)
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv,
                   socklen_t(MemoryLayout<timeval>.size))
        var addr = sockaddr_in()
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = in_port_t(UInt16(port).bigEndian)
        addr.sin_addr.s_addr = inet_addr(host)
        if addr.sin_addr.s_addr == INADDR_NONE { return false }
        let rc = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        return rc == 0
    }

    private func pidFromFile() -> Int32? {
        guard let s = try? String(contentsOf: pidFileURL,
                                  encoding: .utf8),
              let pid = Int32(s.trimmingCharacters(
                in: .whitespacesAndNewlines)),
              kill(pid, 0) == 0 else { return nil }
        return pid
    }

    /// PID listening on the service port (covers manually started
    /// server.py with no pid file). Uses lsof, read-only.
    private func pidListening() -> Int32? {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/sbin/lsof")
        p.arguments = ["-nP", "-iTCP:\(servicePort)",
                       "-sTCP:LISTEN", "-t"]
        let pipe = Pipe()
        p.standardOutput = pipe
        p.standardError = FileHandle.nullDevice
        guard (try? p.run()) != nil else { return nil }
        let data = pipe.fileHandleForReading.readDataToEndOfFile()
        p.waitUntilExit()
        let first = String(data: data, encoding: .utf8)?
            .split(separator: "\n").first
        return first.flatMap { Int32($0) }
    }

    func refreshServiceStatus() {
        if let proc = serverProcess, proc.isRunning {
            serviceRunning = true
            servicePID = proc.processIdentifier
            return
        }
        serverProcess = nil
        if portOpen() {
            serviceRunning = true
            servicePID = pidFromFile() ?? pidListening()
            if serviceStartedAt == nil {
                // External start: approximate from pid file mtime.
                if let attrs = try? FileManager.default
                    .attributesOfItem(atPath: pidFileURL.path),
                   let m = attrs[.modificationDate] as? Date {
                    serviceStartedAt = m
                }
            }
        } else {
            serviceRunning = false
            servicePID = nil
            serviceStartedAt = nil
            if restartPending {
                restartPending = false
                startService()
            }
        }
    }

    func startService() {
        refreshServiceStatus()
        if serviceRunning {
            serviceMessage = "服务已在运行，未重复启动"
            return
        }
        let serverPy = configDir.appendingPathComponent("server.py")
        guard FileManager.default.fileExists(atPath: serverPy.path) else {
            serviceMessage = "找不到 \(serverPy.path)"
            return
        }
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: "/usr/bin/env")
        proc.arguments = ["python3", serverPy.path,
                          "--config", configPath]
        proc.currentDirectoryURL = configDir
        // Append stdout/stderr to ~/mac-terminal-server.log
        if !FileManager.default.fileExists(atPath: serverLogURL.path) {
            FileManager.default.createFile(
                atPath: serverLogURL.path, contents: nil)
        }
        if let fh = try? FileHandle(forWritingTo: serverLogURL) {
            fh.seekToEndOfFile()
            proc.standardOutput = fh
            proc.standardError = fh
        }
        proc.terminationHandler = { [weak self] _ in
            DispatchQueue.main.async {
                self?.refreshServiceStatus()
            }
        }
        do {
            try proc.run()
            serverProcess = proc
            serviceRunning = true
            servicePID = proc.processIdentifier
            serviceStartedAt = Date()
            serviceMessage = "服务已启动"
            try? "\(proc.processIdentifier)\n".write(
                to: pidFileURL, atomically: true, encoding: .utf8)
        } catch {
            serviceMessage = "启动失败：\(error.localizedDescription)"
        }
    }

    func stopService() {
        if let proc = serverProcess, proc.isRunning {
            proc.terminate()          // SIGTERM
            serverProcess = nil
        } else if let pid = pidFromFile() ?? pidListening() {
            kill(pid, SIGTERM)
        } else {
            serviceMessage = "服务未运行"
            return
        }
        serviceMessage = "正在停止服务…"
        DispatchQueue.main.asyncAfter(deadline: .now() + 1.0) {
            [weak self] in self?.refreshServiceStatus()
        }
    }

    func restartService() {
        refreshServiceStatus()
        if serviceRunning {
            restartPending = true
            stopService()
            // Poll until port frees, then start (refresh handles it);
            // force after 5s if still up (SIGKILL own/external pid).
            DispatchQueue.main.asyncAfter(deadline: .now() + 5.0) {
                [weak self] in
                guard let self, self.restartPending else { return }
                if let pid = self.servicePID { kill(pid, SIGKILL) }
                self.restartPending = false
                self.serviceRunning = false
                self.startService()
            }
        } else {
            startService()
        }
    }

    func appWillQuit() {
        if stopServiceOnQuit { stopService() }
        // Default: leave service running after app quit.
    }

    // MARK: pending polling

    func poll() {
        let fm = FileManager.default
        var items: [PendingItem] = []
        if let files = try? fm.contentsOfDirectory(
            at: confirmDir, includingPropertiesForKeys: nil) {
            for f in files where f.pathExtension == "json" {
                guard let data = try? Data(contentsOf: f),
                      let obj = try? JSONSerialization.jsonObject(with: data),
                      let d = obj as? [String: Any],
                      let id = d["id"] as? String else { continue }
                var ts: Date? = nil
                if let s = d["ts"] as? String {
                    ts = Self.parseISO(s)
                }
                items.append(PendingItem(
                    id: id,
                    kind: d["kind"] as? String ?? "core",
                    mode: d["mode"] as? String ?? "confirm",
                    argv: d["argv"] as? [String] ?? [],
                    cwd: d["cwd"] as? String ?? "",
                    ts: ts,
                    detail: d["detail"] as? [String] ?? [],
                    path: d["path"] as? String,
                    reason: d["reason"] as? String))
            }
        }
        items.sort { ($0.ts ?? .distantPast) < ($1.ts ?? .distantPast) }
        let newIDs = Set(items.map(\.id))
        if !firstPoll {
            for item in items where !knownIDs.contains(item.id) {
                notify(item)
            }
        }
        firstPoll = false
        knownIDs = newIDs
        if items != pending { pending = items }
        updateFloatingPanel()
    }

    private func notify(_ item: PendingItem) {
        let content = UNMutableNotificationContent()
        content.title = "Mac Terminal 待审批：\(item.kindLabel)"
        content.body = item.kind == "directory_access"
            ? "\(item.path ?? "")\n理由：\(item.reason ?? "")"
            : item.title
        content.sound = .default
        let req = UNNotificationRequest(
            identifier: "pending-\(item.id)", content: content,
            trigger: nil)
        UNUserNotificationCenter.current().add(req)
    }

    func approve(_ item: PendingItem) { writeMarker(item, ext: "ok") }
    func deny(_ item: PendingItem) { writeMarker(item, ext: "deny") }

    private func writeMarker(_ item: PendingItem, ext: String) {
        let marker = confirmDir.appendingPathComponent("\(item.id).\(ext)")
        FileManager.default.createFile(atPath: marker.path, contents: nil)
        pending.removeAll { $0.id == item.id }
        knownIDs.remove(item.id)
        updateFloatingPanel()
    }

    func timeout(for item: PendingItem) -> Int {
        if item.mode == "delay" { return delaySeconds }
        return (item.kind == "deletion" || item.kind == "overwrite")
            ? deleteTimeout : confirmTimeout
    }

    /// Show/hide the right-top floating approval panel to match
    /// pending + the settings toggle. Safe to call on every poll.
    func updateFloatingPanel() {
        DispatchQueue.main.async { [weak self] in
            guard let self else { return }
            if self.showFloatingApproval && !self.pending.isEmpty {
                self.approvalPanel.show(count: self.pending.count)
            } else {
                self.approvalPanel.hide()
            }
        }
    }

    // MARK: audit log tail paging (50 per page, never load whole file)

    private func parseAuditLine(_ line: String,
                                offset: UInt64) -> AuditEntry? {
        guard let data = line.data(using: .utf8),
              let obj = try? JSONSerialization.jsonObject(with: data),
              let d = obj as? [String: Any] else { return nil }
        var ts: Date? = nil
        if let s = d["ts"] as? String {
            ts = Self.parseISO(s)
        }
        return AuditEntry(
            id: "\(offset)",
            ts: ts,
            decision: d["decision"] as? String ?? "?",
            argv: d["argv"] as? [String] ?? [],
            cwd: d["cwd"] as? String ?? "",
            exitCode: (d["exit_code"] as? NSNumber)?.intValue,
            reason: d["reason"] as? String,
            path: d["path"] as? String)
    }

    /// Read up to `count` lines ending at byte `end` (exclusive),
    /// scanning backwards in 64KB chunks (never loads whole file).
    /// Returns entries newest first and the byte offset where the
    /// oldest returned line starts (pass as `end` for next page).
    private func readAuditPage(end: UInt64, count: Int)
        -> (entries: [AuditEntry], oldestOffset: UInt64, hasMore: Bool)
    {
        guard end > 0,
              let fh = try? FileHandle(forReadingFrom: auditURL)
        else { return ([], 0, false) }
        defer { try? fh.close() }
        var buffer = Data()
        var pos = end
        let chunk: UInt64 = 65_536
        // Accumulate leftwards until buffer holds > count newlines
        // (so the oldest partial line can be dropped) or file start.
        while pos > 0 {
            let readSize = min(chunk, pos)
            pos -= readSize
            fh.seek(toFileOffset: pos)
            buffer = fh.readData(ofLength: Int(readSize)) + buffer
            let newlines = buffer.filter { $0 == 0x0A }.count
            if newlines > count { break }
        }
        // Split buffer into lines with absolute offsets. If pos > 0
        // the first segment is a partial line: drop it.
        var lines: [(offset: UInt64, text: String)] = []
        var start = buffer.startIndex
        var first = true
        for i in buffer.indices where buffer[i] == 0x0A {
            if !(first && pos > 0) {
                let offset = pos + UInt64(start - buffer.startIndex)
                if let s = String(data: buffer[start..<i],
                                  encoding: .utf8), !s.isEmpty {
                    lines.append((offset, s))
                }
            }
            first = false
            start = buffer.index(after: i)
        }
        // Trailing segment without newline = last line of file
        // (only when end == file size and writer omitted newline).
        if start < buffer.endIndex {
            let offset = pos + UInt64(start - buffer.startIndex)
            if let s = String(data: buffer[start..<buffer.endIndex],
                              encoding: .utf8), !s.isEmpty {
                lines.append((offset, s))
            }
        }
        let page = Array(lines.suffix(count))
        let entries = page.reversed().compactMap {
            parseAuditLine($0.text, offset: $0.offset)
        }
        let oldest = page.first?.offset ?? 0
        return (entries, oldest, oldest > 0)
    }

    private func auditFileSize() -> UInt64 {
        let attrs = try? FileManager.default
            .attributesOfItem(atPath: auditURL.path)
        return (attrs?[.size] as? NSNumber)?.uint64Value ?? 0
    }

    /// Initial load / new lines at top. Cheap stat each poll.
    func refreshLogTop() {
        let size = auditFileSize()
        if size == logKnownSize && !logEntries.isEmpty { return }
        if size < logKnownSize || logEntries.isEmpty {
            // Rotated/truncated or first load: newest page.
            let page = readAuditPage(end: size, count: 50)
            logEntries = page.entries
            logOldestOffset = page.oldestOffset
            logHasMore = page.hasMore
            logKnownSize = size
            return
        }
        // Grew: read only the new tail and prepend (cap 500 new
        // lines per refresh; older gap reachable via load-more
        // after a reset if it ever happens).
        let page = readAuditPage(end: size, count: 500)
        let known = Set(logEntries.map(\.id))
        let fresh = page.entries.filter { !known.contains($0.id) }
        if !fresh.isEmpty {
            logEntries = fresh + logEntries
        }
        logKnownSize = size
    }

    func loadMoreLog() {
        guard logHasMore, logOldestOffset > 0 else { return }
        let page = readAuditPage(end: logOldestOffset, count: 50)
        let known = Set(logEntries.map(\.id))
        logEntries += page.entries.filter { !known.contains($0.id) }
        logOldestOffset = page.oldestOffset
        logHasMore = page.hasMore
    }
}

// MARK: - Views

// MARK: - UI components

/// Rounded card container (semantic colors, adapts to light/dark).
private struct Card<Content: View>: View {
    var padding: CGFloat = 12
    @ViewBuilder var content: Content
    var body: some View {
        content
            .padding(padding)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(
                RoundedRectangle(cornerRadius: 10, style: .continuous)
                    .fill(Color(nsColor: .controlBackgroundColor)))
            .overlay(
                RoundedRectangle(cornerRadius: 10, style: .continuous)
                    .strokeBorder(Color(nsColor: .separatorColor)
                        .opacity(0.6), lineWidth: 1))
    }
}

/// Small capsule tag.
private struct Tag: View {
    let text: String
    var color: Color = .secondary
    var body: some View {
        Text(text)
            .font(.caption2).bold()
            .foregroundColor(color)
            .padding(.horizontal, 7).padding(.vertical, 2.5)
            .background(Capsule().fill(color.opacity(0.14)))
    }
}

private struct StatusDot: View {
    let ok: Bool
    var body: some View {
        ZStack {
            Circle().fill((ok ? Color.green : Color.red).opacity(0.18))
                .frame(width: 14, height: 14)
            Circle().fill(ok ? Color.green : Color.red)
                .frame(width: 7, height: 7)
        }
    }
}

private struct SectionHeader: View {
    let title: String
    let icon: String
    var body: some View {
        HStack(spacing: 5) {
            Image(systemName: icon)
                .font(.caption).foregroundColor(.secondary)
            Text(title)
                .font(.subheadline).bold()
            Spacer()
        }
    }
}

private struct EmptyState: View {
    let icon: String
    let title: String
    var subtitle: String = ""
    var body: some View {
        VStack(spacing: 8) {
            Image(systemName: icon)
                .font(.system(size: 34, weight: .light))
                .foregroundColor(.secondary.opacity(0.7))
            Text(title).font(.callout).foregroundColor(.secondary)
            if !subtitle.isEmpty {
                Text(subtitle)
                    .font(.caption).foregroundColor(.secondary)
                    .lineLimit(1).truncationMode(.middle)
            }
        }
        .frame(maxWidth: .infinity)
        .padding(.vertical, 36)
    }
}

// MARK: - Rows

struct PendingRow: View {
    @EnvironmentObject var state: AppState
    let item: PendingItem
    @State private var now = Date()
    private let tick = Timer.publish(every: 1, on: .main, in: .common)
        .autoconnect()

    private var remaining: Int? {
        guard let ts = item.ts else { return nil }
        return max(0, state.timeout(for: item)
                   - Int(now.timeIntervalSince(ts)))
    }
    private var kindColor: Color {
        switch item.kind {
        case "deletion", "overwrite": return .red
        case "directory_access": return .blue
        default: return .orange
        }
    }
    private var urgent: Bool {
        guard let r = remaining else { return false }
        return item.mode != "delay" && r <= 60
    }

    var body: some View {
        Card(padding: 12) {
            VStack(alignment: .leading, spacing: 8) {
                HStack(spacing: 6) {
                    Tag(text: item.kindLabel, color: kindColor)
                    if let r = remaining {
                        Label(
                            item.mode == "delay"
                                ? "\(r)s 后自动执行"
                                : "剩余 \(r / 60):\(String(format: "%02d", r % 60))",
                            systemImage: "timer")
                            .font(.caption)
                            .foregroundColor(urgent ? .red : .secondary)
                    }
                    Spacer()
                }
                Text(item.title)
                    .font(.system(.callout, design: .monospaced))
                    .textSelection(.enabled)
                    .fixedSize(horizontal: false, vertical: true)
                    .padding(.horizontal, 8).padding(.vertical, 6)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(
                        RoundedRectangle(cornerRadius: 6,
                                         style: .continuous)
                            .fill(Color(nsColor: .textBackgroundColor)
                                .opacity(0.7)))
                if item.kind == "directory_access",
                   let reason = item.reason, !reason.isEmpty {
                    Text("理由：\(reason)").font(.callout)
                        .fixedSize(horizontal: false, vertical: true)
                }
                if !item.cwd.isEmpty {
                    Label(item.cwd, systemImage: "folder")
                        .font(.caption).foregroundColor(.secondary)
                        .lineLimit(1).truncationMode(.middle)
                }
                ForEach(item.detail, id: \.self) { line in
                    Text(line).font(.caption)
                        .foregroundColor(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
                HStack(spacing: 8) {
                    Spacer()
                    Button(role: .destructive) {
                        state.deny(item)
                    } label: {
                        Label("拒绝", systemImage: "xmark")
                            .frame(minWidth: 64)
                    }
                    .buttonStyle(.bordered)
                    Button {
                        state.approve(item)
                    } label: {
                        Label(item.mode == "delay" ? "立即执行" : "批准",
                              systemImage: "checkmark")
                            .frame(minWidth: 64)
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(item.kind == "deletion" ? .red : .accentColor)
                    .keyboardShortcut(.defaultAction)
                }
            }
        }
        .onReceive(tick) { now = $0 }
    }
}

struct LogRow: View {
    let entry: AuditEntry
    @State private var hovering = false

    private static let tsFormatter: DateFormatter = {
        let f = DateFormatter()
        f.dateFormat = "yyyy-MM-dd HH:mm:ss"
        return f
    }()

    var body: some View {
        VStack(alignment: .leading, spacing: 3) {
            HStack(spacing: 6) {
                Tag(text: entry.decision, color: entry.decisionColor)
                if let ts = entry.ts {
                    Text(Self.tsFormatter.string(from: ts))
                        .font(.system(.caption2, design: .monospaced))
                        .foregroundColor(.secondary)
                }
                if let code = entry.exitCode {
                    Text("exit \(code)")
                        .font(.system(.caption2, design: .monospaced))
                        .foregroundColor(code == 0
                                         ? .secondary : .red)
                }
                Spacer()
            }
            Text(entry.title)
                .font(.system(.caption, design: .monospaced))
                .textSelection(.enabled)
                .fixedSize(horizontal: false, vertical: true)
            if !entry.cwd.isEmpty {
                Text(entry.cwd)
                    .font(.caption2).foregroundColor(.secondary)
                    .lineLimit(1).truncationMode(.middle)
            }
            if let reason = entry.reason, !reason.isEmpty {
                Text(reason).font(.caption2)
                    .foregroundColor(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
        .padding(.horizontal, 8).padding(.vertical, 7)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(
            RoundedRectangle(cornerRadius: 6, style: .continuous)
                .fill(hovering
                      ? Color(nsColor: .controlBackgroundColor)
                      : Color.clear))
        .onHover { hovering = $0 }
    }
}

// MARK: - Home

struct HomeView: View {
    @EnvironmentObject var state: AppState
    @Binding var showSettings: Bool
    @State private var tab: Int = 1   // 0 审批 / 1 日志

    var body: some View {
        VStack(spacing: 10) {
            statusCard
            Picker("", selection: $tab) {
                Text(state.pending.isEmpty
                     ? "审批" : "审批 · \(state.pending.count)")
                    .tag(0)
                Text("指令日志").tag(1)
            }
            .pickerStyle(.segmented)
            .labelsHidden()
            .controlSize(.large)

            if tab == 0 {
                approvalList
            } else {
                logList
            }

            Divider()
            HStack {
                Button {
                    state.appWillQuit()
                    NSApplication.shared.terminate(nil)
                } label: {
                    Label("退出", systemImage: "power")
                }
                .buttonStyle(.plain).font(.callout)
                .foregroundColor(.secondary)
                Spacer()
                Button {
                    state.loadConfig()
                    showSettings = true
                } label: {
                    Image(systemName: "gearshape")
                        .font(.body)
                }
                .buttonStyle(.plain)
                .foregroundColor(.secondary)
                .help("设置")
            }
        }
        .padding(12)
        .frame(width: 440)
        .onAppear {
            tab = state.pending.isEmpty ? 1 : 0
        }
        .onChange(of: state.pending.count) { count in
            if count > 0 { tab = 0 }
        }
    }

    private var statusCard: some View {
        Card {
            VStack(alignment: .leading, spacing: 8) {
                HStack(spacing: 6) {
                    Image(systemName: state.bridgeOK
                          ? "shield.checkered" : "shield.slash")
                        .foregroundColor(state.bridgeOK
                                         ? .green : .orange)
                    Text(state.bridgeOK ? "桥接就绪" : "桥接未就绪")
                        .font(.headline)
                    Spacer()
                    Tag(text: modeLabel, color: .accentColor)
                }
                Divider()
                statusRow(ok: state.tailscaleConnected,
                          title: "Tailscale",
                          detail: state.tailscaleDetail)
                statusRow(ok: state.serveConfigured,
                          title: "serve 转发",
                          detail: state.serveDetail)
                HStack(spacing: 8) {
                    StatusDot(ok: state.serviceRunning)
                    Text("server.py")
                        .font(.callout).bold()
                        .frame(width: 84, alignment: .leading)
                    Text(state.serviceRunning
                         ? "运行中 · pid \(state.servicePID.map(String.init) ?? "?") · 端口 \(state.servicePort)"
                         : "已停止 · 端口 \(state.servicePort)")
                        .font(.caption).foregroundColor(.secondary)
                        .lineLimit(1).truncationMode(.middle)
                    Spacer()
                    if state.serviceRunning {
                        Button("停止") { state.stopService() }
                            .controlSize(.small)
                        Button("重启") { state.restartService() }
                            .controlSize(.small)
                    } else {
                        Button("启动") { state.startService() }
                            .controlSize(.small)
                    }
                }
                if !statusDetail.isEmpty {
                    Text(statusDetail)
                        .font(.caption).foregroundColor(.secondary)
                        .lineLimit(2)
                }
                HStack(spacing: 8) {
                    Button {
                        state.startBridge()
                    } label: {
                        if state.bridgeInProgress {
                            HStack(spacing: 6) {
                                ProgressView().controlSize(.small)
                                Text("全启动中…")
                            }
                            .frame(minWidth: 110)
                        } else {
                            Label("一键全启动", systemImage: "bolt.fill")
                                .frame(minWidth: 110)
                        }
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.large)
                    .disabled(state.bridgeInProgress)
                    if !state.bridgeMessage.isEmpty {
                        Text(state.bridgeMessage)
                            .font(.caption).foregroundColor(.secondary)
                            .lineLimit(2)
                    }
                    Spacer()
                }
            }
        }
    }

    private func statusRow(ok: Bool, title: String,
                           detail: String) -> some View {
        HStack(spacing: 8) {
            StatusDot(ok: ok)
            Text(title)
                .font(.callout).bold()
                .frame(width: 84, alignment: .leading)
            Text(detail)
                .font(.caption).foregroundColor(.secondary)
                .lineLimit(1).truncationMode(.middle)
            Spacer()
        }
    }

    private var statusDetail: String {
        var parts: [String] = []
        if let since = state.serviceStartedAt, state.serviceRunning {
            let f = DateFormatter()
            f.dateFormat = "HH:mm:ss"
            parts.append("启动于 \(f.string(from: since))")
        }
        if !state.serviceMessage.isEmpty {
            parts.append(state.serviceMessage)
        }
        if !state.configExists {
            parts.append("读不到 config.json")
        }
        return parts.joined(separator: " · ")
    }

    private var modeLabel: String {
        switch state.permissionMode {
        case "strict": return "strict 全确认"
        case "relaxed": return "relaxed 弹窗延迟"
        default: return "standard 核心确认"
        }
    }

    @ViewBuilder
    private var approvalList: some View {
        if state.pending.isEmpty {
            EmptyState(icon: "checkmark.shield",
                       title: "暂无待审批",
                       subtitle: "核心操作与删除会在这里等你批准")
        } else {
            ScrollView {
                VStack(spacing: 10) {
                    ForEach(state.pending) { item in
                        PendingRow(item: item)
                    }
                }
                .padding(.vertical, 2)
            }
            .frame(maxHeight: 430)
        }
    }

    @ViewBuilder
    private var logList: some View {
        if state.logEntries.isEmpty {
            EmptyState(icon: "doc.text.magnifyingglass",
                       title: "暂无指令日志",
                       subtitle: state.auditLogPath)
        } else {
            ScrollView {
                LazyVStack(alignment: .leading, spacing: 2) {
                    ForEach(state.logEntries) { entry in
                        LogRow(entry: entry)
                    }
                    if state.logHasMore {
                        HStack(spacing: 6) {
                            Spacer()
                            ProgressView().controlSize(.small)
                            Text("加载更早…").font(.caption)
                                .foregroundColor(.secondary)
                            Spacer()
                        }
                        .padding(.vertical, 10)
                        .onAppear { state.loadMoreLog() }
                    }
                }
                .padding(.vertical, 2)
            }
            .frame(height: 430)
        }
    }
}

// MARK: - Settings

struct SettingsView: View {
    @EnvironmentObject var state: AppState
    @Binding var showSettings: Bool

    var body: some View {
        VStack(spacing: 10) {
            HStack {
                Button {
                    showSettings = false
                } label: {
                    Label("返回", systemImage: "chevron.left")
                }
                .buttonStyle(.plain)
                Spacer()
                Text("设置").font(.headline)
                Spacer()
                Color.clear.frame(width: 56, height: 1)
            }

            ScrollView {
                VStack(spacing: 10) {
                    Card {
                        VStack(alignment: .leading, spacing: 8) {
                            SectionHeader(title: "授权模式",
                                          icon: "lock.shield")
                            Picker("", selection: $state.permissionMode) {
                                Text("strict 全确认 — 全部命令都要批准")
                                    .tag("strict")
                                Text("standard 核心确认 — 核心批准，只读自动")
                                    .tag("standard")
                                Text("relaxed 弹窗延迟 — 提醒后自动执行")
                                    .tag("relaxed")
                            }
                            .pickerStyle(.radioGroup)
                            .labelsHidden()
                            Label("删除/覆盖在任何模式下永远强制确认，进废纸篓不真删。",
                                  systemImage: "trash")
                                .font(.caption)
                                .foregroundColor(.secondary)
                        }
                    }

                    Card {
                        VStack(alignment: .leading, spacing: 8) {
                            SectionHeader(title: "超时与延迟",
                                          icon: "timer")
                            numberRow("确认超时（秒）",
                                      value: $state.confirmTimeout)
                            numberRow("删除确认超时（秒）",
                                      value: $state.deleteTimeout)
                            numberRow("延迟模式等待（秒）",
                                      value: $state.delaySeconds)
                        }
                    }

                    Card {
                        VStack(alignment: .leading, spacing: 8) {
                            SectionHeader(title: "服务",
                                          icon: "server.rack")
                            Toggle("app 启动时一键全启动（Tailscale+serve+服务）",
                                   isOn: $state.autoStartBridge)
                            Toggle("app 启动时自动拉起服务",
                                   isOn: $state.autoStartService)
                            Toggle("app 退出时停止服务（默认不杀）",
                                   isOn: $state.stopServiceOnQuit)
                            Toggle("右上角常驻审批弹窗",
                                   isOn: $state.showFloatingApproval)
                                .onChange(of: state.showFloatingApproval) { _ in
                                    state.updateFloatingPanel()
                                }
                        }
                        .toggleStyle(.switch)
                        .controlSize(.small)
                    }

                    Card {
                        VStack(alignment: .leading, spacing: 8) {
                            SectionHeader(title: "路径",
                                          icon: "folder")
                            Text("config.json")
                                .font(.caption).foregroundColor(.secondary)
                            TextField("", text: $state.configPath)
                                .font(.system(.caption,
                                              design: .monospaced))
                                .textFieldStyle(.roundedBorder)
                            Button("重新读取") {
                                state.loadConfig()
                                state.watchConfig()
                                state.refreshServiceStatus()
                            }
                            .controlSize(.small)
                            Divider()
                            Text("常驻目录 roots（只读）")
                                .font(.caption).foregroundColor(.secondary)
                            if state.roots.isEmpty {
                                Text("（无）").font(.caption)
                                    .foregroundColor(.secondary)
                            } else {
                                ForEach(state.roots, id: \.self) { root in
                                    Label(root, systemImage: "folder.fill")
                                        .font(.system(.caption,
                                                      design: .monospaced))
                                        .lineLimit(1)
                                        .truncationMode(.middle)
                                }
                            }
                        }
                    }
                }
                .padding(.vertical, 2)
            }
            .frame(maxHeight: 520)

            HStack {
                if !state.saveMessage.isEmpty {
                    Text(state.saveMessage)
                        .font(.caption).foregroundColor(.secondary)
                        .lineLimit(2)
                }
                Spacer()
                Button {
                    state.saveConfig()
                } label: {
                    Label("保存并重启服务",
                          systemImage: "arrow.clockwise")
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.large)
            }
        }
        .padding(12)
        .frame(width: 440)
    }

    private func numberRow(_ title: String,
                           value: Binding<Int>) -> some View {
        HStack {
            Text(title).font(.callout)
            Spacer()
            TextField("", value: value, format: .number)
                .frame(width: 72)
                .multilineTextAlignment(.trailing)
                .textFieldStyle(.roundedBorder)
            Text("秒").font(.caption).foregroundColor(.secondary)
        }
    }
}

struct RootView: View {
    @EnvironmentObject var state: AppState
    @State private var showSettings = false

    var body: some View {
        if showSettings {
            SettingsView(showSettings: $showSettings)
        } else {
            HomeView(showSettings: $showSettings)
        }
    }
}

// MARK: - Floating approval panel (right-top, always on top)

/// SwiftUI content of the floating panel: header + pending list
/// (reuses PendingRow, so approve/deny/countdown match the menu).
struct FloatingApprovalView: View {
    @EnvironmentObject var state: AppState

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 6) {
                Image(systemName: "shield.fill")
                    .foregroundColor(.orange)
                Text("待审批 · \(state.pending.count)")
                    .font(.headline)
                Spacer()
                Text("处理后自动消失")
                    .font(.caption).foregroundColor(.secondary)
            }
            ScrollView {
                VStack(spacing: 8) {
                    ForEach(state.pending) { item in
                        PendingRow(item: item)
                    }
                }
            }
            .frame(maxHeight: 520)
        }
        .padding(12)
        .frame(width: 400)
        .background(
            RoundedRectangle(cornerRadius: 14, style: .continuous)
                .fill(.regularMaterial))
        .overlay(
            RoundedRectangle(cornerRadius: 14, style: .continuous)
                .strokeBorder(Color(nsColor: .separatorColor)
                    .opacity(0.7), lineWidth: 1))
    }
}

/// NSPanel host: floating level, nonactivating (never steals focus),
/// visible on all Spaces and over full-screen apps, anchored to the
/// top-right of the main screen's visible frame. Stays until every
/// pending item is approved/denied/timed out (poll drives hide()).
final class ApprovalPanelController {
    private unowned let state: AppState
    private var panel: NSPanel?
    private var lastCount = -1

    init(state: AppState) { self.state = state }

    func show(count: Int) {
        let panel = panel ?? makePanel()
        self.panel = panel
        if count != lastCount || !panel.isVisible {
            lastCount = count
            resizeAndPosition(panel)
        }
        panel.orderFrontRegardless()
    }

    func hide() {
        lastCount = -1
        panel?.orderOut(nil)
    }

    private func makePanel() -> NSPanel {
        let hosting = NSHostingView(
            rootView: FloatingApprovalView().environmentObject(state))
        let panel = NSPanel(
            contentRect: NSRect(x: 0, y: 0, width: 400, height: 200),
            styleMask: [.nonactivatingPanel, .borderless],
            backing: .buffered, defer: false)
        panel.contentView = hosting
        panel.isFloatingPanel = true
        panel.level = .floating
        panel.collectionBehavior = [.canJoinAllSpaces,
                                    .fullScreenAuxiliary,
                                    .stationary]
        panel.hidesOnDeactivate = false
        panel.becomesKeyOnlyIfNeeded = true
        panel.isOpaque = false
        panel.backgroundColor = .clear
        panel.hasShadow = true
        panel.isMovableByWindowBackground = false
        return panel
    }

    private func resizeAndPosition(_ panel: NSPanel) {
        guard let screen = NSScreen.main else { return }
        // Let SwiftUI settle, then fit height to content (capped).
        panel.contentView?.layoutSubtreeIfNeeded()
        let fitting = panel.contentView?.fittingSize
            ?? NSSize(width: 400, height: 200)
        let width: CGFloat = 400
        let height = min(max(fitting.height, 120), 600)
        let visible = screen.visibleFrame
        let margin: CGFloat = 12
        let origin = NSPoint(
            x: visible.maxX - width - margin,
            y: visible.maxY - height - margin)
        panel.setFrame(NSRect(origin: origin,
                              size: NSSize(width: width, height: height)),
                       display: true)
    }
}

@main
struct MacTerminalApp: App {
    @StateObject private var state = AppState()

    private static let menuIcon: NSImage? = {
        guard let path = Bundle.main.path(forResource: "icon",
                                          ofType: "png"),
              let img = NSImage(contentsOfFile: path) else { return nil }
        img.size = NSSize(width: 18, height: 18)
        return img
    }()

    var body: some Scene {
        MenuBarExtra {
            RootView().environmentObject(state)
        } label: {
            HStack(spacing: 2) {
                ZStack {
                    if let icon = Self.menuIcon {
                        Image(nsImage: icon)
                    } else {
                        Image(systemName: "shield.fill")
                    }
                    if !state.bridgeOK {
                        Image(systemName: "slash.circle")
                            .foregroundColor(.red)
                    }
                }
                if !state.pending.isEmpty {
                    Text("\(state.pending.count)")
                        .font(.caption).bold()
                }
            }
        }
        .menuBarExtraStyle(.window)
    }
}
