import AppKit
import Foundation
import WebKit

private let reopenNotificationName = Notification.Name("dev.shellkeep.reopenMainWindow")

struct WebAccessConfig {
    let port: Int
    let token: String
}

private func formatQuotaPct(_ val: Double) -> String {
    if !val.isFinite { return "0" }
    let v = max(0.0, min(100.0, val))
    if v <= 0.0 { return "0" }
    if v >= 100.0 { return "100" }
    if abs(v - v.rounded()) < 1e-5 {
        return String(Int(v.rounded()))
    }
    let clamped = min(99.99, max(0.01, v))
    return String(format: "%.2f", clamped)
}

struct StatusSummary {
    let connected: Bool
    let managed: Int
    let unmanaged: Int
    let bottleneckPct: Double?
    let activeAccountLabel: String
    let multiAgentTooltip: String
    /// 其他 CLI（非当前工具）的未纳管进程数：只放进悬停提示，不进菜单栏数字，口径与控制台顶部一致
    var otherUnmanaged: Int = 0
}

/// 弱引用消息代理，避免 WKUserContentController.add(_:name:) 造成的循环引用
final class WeakScriptMessageHandler: NSObject, WKScriptMessageHandler {
    weak var target: WKScriptMessageHandler?
    init(_ target: WKScriptMessageHandler) {
        self.target = target
    }
    func userContentController(_ userContentController: WKUserContentController, didReceive message: WKScriptMessage) {
        target?.userContentController(userContentController, didReceive: message)
    }
}

/// 带真实写入回执的原生剪贴板处理器：写入 NSPasteboard 并回读验证后再向 JS Promise 返回结果
@available(macOS 11.0, *)
final class CopyPasteboardReplyHandler: NSObject, WKScriptMessageHandlerWithReply {
    func userContentController(
        _ userContentController: WKUserContentController,
        didReceive message: WKScriptMessage,
        replyHandler: @escaping (Any?, String?) -> Void
    ) {
        guard let body = message.body as? [String: Any],
              let text = body["text"] as? String,
              !text.isEmpty
        else {
            replyHandler(["ok": false, "reason": "empty"], nil)
            return
        }
        let pb = NSPasteboard.general
        pb.clearContents()
        let wrote = pb.setString(text, forType: .string)
        let verified = wrote && (pb.string(forType: .string) == text)
        replyHandler(["ok": verified], nil)
    }
}

// BEGIN ShellKeepStatePaths（单元测试会单独编译这一段，与 core/state_paths.py 逐例比对）
/// 状态目录解析：与 Python 端 core/state_paths.py 的 resolve_default_state_root 规则完全一致，改动必须两边同步
enum ShellKeepStatePaths {
    static let envKeys = ["SHELLKEEP_STATE_DIR", "AGY_KEEP_STATE_DIR", "AGY_SWITCH_STATE_DIR"]

    private static func isDirectory(_ path: String) -> Bool {
        var isDir: ObjCBool = false
        return FileManager.default.fileExists(atPath: path, isDirectory: &isDir) && isDir.boolValue
    }

    private static func isPopulated(_ path: String) -> Bool {
        guard isDirectory(path) else { return false }
        var isDir: ObjCBool = false
        let hasConfig = FileManager.default.fileExists(atPath: path + "/ui_config.json", isDirectory: &isDir) && !isDir.boolValue
        return hasConfig || isDirectory(path + "/instances")
    }

    /// 按设备号 + inode 判断是否同一物理目录（兼容软链 agy-switch -> shellkeep 时不算冲突）
    private static func samePhysical(_ first: String, _ second: String) -> Bool {
        var firstStat = stat()
        var secondStat = stat()
        guard stat(first, &firstStat) == 0, stat(second, &secondStat) == 0 else { return false }
        return firstStat.st_dev == secondStat.st_dev && firstStat.st_ino == secondStat.st_ino
    }

    static func resolve(home: String, env: [String: String]) -> (path: String, warning: String) {
        for key in envKeys {
            let value = (env[key] ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
            if !value.isEmpty {
                return ((value as NSString).expandingTildeInPath, "")
            }
        }
        let newDir = home + "/.local/state/shellkeep"
        let oldDir = home + "/.local/state/agy-switch"
        if isPopulated(newDir) {
            if isPopulated(oldDir) && !samePhysical(newDir, oldDir) {
                return (newDir, "检测到新旧两个状态目录都有数据，当前使用 \(newDir)；旧目录 \(oldDir) 里的数据未合并也未删除，请核对后手动处理。")
            }
            return (newDir, "")
        }
        // 新目录不存在或只是误建的空目录：旧目录还在就继续用旧的，避免空目录遮蔽已有状态
        if FileManager.default.fileExists(atPath: oldDir) {
            return (oldDir, "")
        }
        return (newDir, "")
    }
}
// END ShellKeepStatePaths

final class AgyKeepBridge {
    private let configPath: URL
    private let resolvedStateDir: String
    private let hasExplicitStateDirEnv: Bool
    private var managedServerProcess: Process?
    private let serverLock = NSLock()
    private let cfgLock = NSLock()
    private var cachedConfigModDate: Date?
    private var cachedConfig = WebAccessConfig(port: 19527, token: "")
    private let badgeLock = NSLock()
    private var lastBadgeEtag: String = ""
    private var lastBadgeSummary: StatusSummary?
    private var badgePendingCompletions: [(StatusSummary) -> Void] = []
    private let httpSession: URLSession = {
        let conf = URLSessionConfiguration.ephemeral
        conf.urlCache = nil
        conf.requestCachePolicy = .reloadIgnoringLocalCacheData
        conf.timeoutIntervalForRequest = 3.5
        conf.httpMaximumConnectionsPerHost = 2
        return URLSession(configuration: conf)
    }()

    func invalidateSession() {
        httpSession.invalidateAndCancel()
    }

    init() {
        let env = ProcessInfo.processInfo.environment
        let resolved = ShellKeepStatePaths.resolve(
            home: FileManager.default.homeDirectoryForCurrentUser.path,
            env: env
        )
        if !resolved.warning.isEmpty {
            NSLog("[ShellKeep] 警告：%@", resolved.warning)
        }
        let absStateURL = URL(fileURLWithPath: resolved.path).standardizedFileURL
        self.resolvedStateDir = absStateURL.path
        self.hasExplicitStateDirEnv = ["SHELLKEEP_STATE_DIR", "AGY_KEEP_STATE_DIR", "AGY_SWITCH_STATE_DIR"]
            .contains { !(env[$0]?.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ?? true) }
        self.configPath = absStateURL.appendingPathComponent("ui_config.json")
    }

    func loadConfig() -> WebAccessConfig {
        cfgLock.lock()
        defer { cfgLock.unlock() }
        let attrs = try? FileManager.default.attributesOfItem(atPath: configPath.path)
        let modDate = attrs?[.modificationDate] as? Date
        if let modDate, let prev = cachedConfigModDate, modDate == prev, !cachedConfig.token.isEmpty {
            return cachedConfig
        }
        guard let data = try? Data(contentsOf: configPath),
              let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let wa = json["web_access"] as? [String: Any]
        else {
            return WebAccessConfig(port: 19527, token: "")
        }
        let next = WebAccessConfig(
            port: (wa["port"] as? Int) ?? 19527,
            token: (wa["token"] as? String) ?? ""
        )
        cachedConfigModDate = modDate
        cachedConfig = next
        return next
    }

    func consoleURL() -> URL? {
        let cfg = loadConfig()
        return URL(string: "http://127.0.0.1:\(cfg.port)/#token=\(cfg.token)")
    }

    func popoverURL() -> URL? {
        let cfg = loadConfig()
        return URL(string: "http://127.0.0.1:\(cfg.port)/popover#token=\(cfg.token)")
    }

    func ensureServerRunning(completion: @escaping (Bool) -> Void) {
        fetchStatus { [weak self] summary in
            if summary.connected {
                completion(true)
                return
            }
            guard let self else {
                completion(false)
                return
            }
            // 在后台队列拉起与自检本地服务，绝不在 AppKit 主线程同步执行文件检查或 waitUntilExit()
            DispatchQueue.global(qos: .userInitiated).async {
                self.launchLocalServer()
                DispatchQueue.global().asyncAfter(deadline: .now() + 1.0) {
                    self.fetchStatus { summary2 in
                        if summary2.connected {
                            completion(true)
                            return
                        }
                        DispatchQueue.global().asyncAfter(deadline: .now() + 1.2) {
                            self.fetchStatus { summary3 in
                                completion(summary3.connected)
                            }
                        }
                    }
                }
            }
        }
    }

    private func bundledRuntimeEntry() -> String? {
        guard let resURL = Bundle.main.resourceURL else { return nil }
        let entry = resURL.appendingPathComponent("runtime/agy_keep.py").path
        return FileManager.default.fileExists(atPath: entry) ? entry : nil
    }

    private func resolveAgyKeepBinary() -> String? {
        // 优先使用 App 包内自带的 runtime/agy_keep.py：
        // 1) 始终与当前 ShellKeep.app 版本严格一致；
        // 2) 位于 /Applications/ShellKeep.app 内，彻底避开 macOS 更新换签名后访问 ~/Desktop 触发 TCC 权限冻结导致黑屏！
        if let bundled = bundledRuntimeEntry() {
            let home = FileManager.default.homeDirectoryForCurrentUser.path
            // 仅用 lstat 判断 ~/.local/bin/shellkeep 目录项是否存在（绝不跟随软链访问 ~/Desktop 触发 TCC 弹窗或误覆写开发链接）
            var st = stat()
            let cmdEntryExists = lstat("\(home)/.local/bin/shellkeep", &st) == 0
            if !cmdEntryExists {
                let pyBin = resolvePython311Binary()
                let installProc = Process()
                installProc.executableURL = URL(fileURLWithPath: pyBin)
                installProc.arguments = ["-B", bundled, "install"]
                installProc.currentDirectoryURL = URL(fileURLWithPath: NSTemporaryDirectory(), isDirectory: true)
                var instEnv = ProcessInfo.processInfo.environment
                instEnv["PYTHONDONTWRITEBYTECODE"] = "1"
                if hasExplicitStateDirEnv {
                    instEnv["SHELLKEEP_STATE_DIR"] = resolvedStateDir
                }
                installProc.environment = instEnv
                installProc.standardOutput = FileHandle.nullDevice
                installProc.standardError = FileHandle.nullDevice
                do {
                    try installProc.run()
                    let deadline = Date().addingTimeInterval(3.0)
                    while installProc.isRunning && Date() < deadline {
                        Thread.sleep(forTimeInterval: 0.05)
                    }
                    if installProc.isRunning {
                        installProc.terminate()
                    }
                } catch {
                    // 忽略软链接安装异常，继续使用包内 runtime 启动服务
                }
            }
            return bundled
        }
        let home = FileManager.default.homeDirectoryForCurrentUser.path
        let candidates = [
            "\(home)/.local/bin/shellkeep",
            "\(home)/.local/bin/agy-keep",
            "/opt/homebrew/bin/shellkeep",
            "/opt/homebrew/bin/agy-keep",
            "/usr/local/bin/shellkeep",
            "/usr/local/bin/agy-keep",
        ]
        return candidates.first(where: { FileManager.default.isExecutableFile(atPath: $0) })
    }

    private func resolvePython311Binary() -> String {
        let candidates = [
            "/Library/Frameworks/Python.framework/Versions/3.13/bin/python3",
            "/Library/Frameworks/Python.framework/Versions/3.12/bin/python3",
            "/Library/Frameworks/Python.framework/Versions/3.11/bin/python3",
            "/opt/homebrew/bin/python3.13",
            "/opt/homebrew/bin/python3.12",
            "/opt/homebrew/bin/python3.11",
            "/opt/homebrew/bin/python3",
            "/usr/local/bin/python3",
            "/usr/bin/python3",
        ]
        return candidates.first(where: { FileManager.default.isExecutableFile(atPath: $0) }) ?? "/usr/bin/python3"
    }

    private func launchLocalServer() {
        serverLock.lock()
        defer { serverLock.unlock() }
        if let proc = managedServerProcess, proc.isRunning { return }
        guard let agyKeepBin = resolveAgyKeepBinary() else { return }

        let home = FileManager.default.homeDirectoryForCurrentUser
        let pyBin = resolvePython311Binary()
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: pyBin)
        let myPid = ProcessInfo.processInfo.processIdentifier
        proc.arguments = ["-B", agyKeepBin, "ui", "--no-open", "--parent-pid", "\(myPid)"]
        proc.currentDirectoryURL = URL(fileURLWithPath: NSTemporaryDirectory(), isDirectory: true)
        var env = ProcessInfo.processInfo.environment
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        if hasExplicitStateDirEnv {
            // 将相对状态目录统一解析为绝对路径传入子进程，避免切换到 NSTemporaryDirectory 后路径偏移
            env["SHELLKEEP_STATE_DIR"] = resolvedStateDir
        }
        let extraPath = "\(home.path)/.local/bin:/Library/Frameworks/Python.framework/Versions/3.13/bin:/Library/Frameworks/Python.framework/Versions/3.12/bin:/Library/Frameworks/Python.framework/Versions/3.11/bin:/opt/homebrew/bin:/usr/local/bin"
        env["PATH"] = "\(extraPath):\(env["PATH"] ?? "/usr/bin:/bin")"
        proc.environment = env
        proc.standardOutput = FileHandle.nullDevice
        proc.standardError = FileHandle.nullDevice
        do {
            try proc.run()
            self.managedServerProcess = proc
        } catch {
            self.managedServerProcess = nil
        }
    }

    var hasRunningManagedServer: Bool {
        serverLock.lock()
        defer { serverLock.unlock() }
        return managedServerProcess?.isRunning == true
    }

    func shutdownManagedServer(maxWaitSec: TimeInterval = 5.0) {
        serverLock.lock()
        defer { serverLock.unlock() }
        if let proc = managedServerProcess, proc.isRunning {
            proc.terminate()
            let deadline = Date().addingTimeInterval(maxWaitSec)
            while proc.isRunning && Date() < deadline {
                Thread.sleep(forTimeInterval: 0.05)
            }
            if proc.isRunning {
                kill(proc.processIdentifier, SIGKILL)
            }
        }
        managedServerProcess = nil
    }

    private func deliverBadgeSummary(_ summary: StatusSummary) {
        badgeLock.lock()
        let callbacks = badgePendingCompletions
        badgePendingCompletions.removeAll()
        badgeLock.unlock()
        DispatchQueue.main.async {
            for cb in callbacks {
                cb(summary)
            }
        }
    }

    func fetchStatus(completion: @escaping (StatusSummary) -> Void) {
        badgeLock.lock()
        let alreadyInFlight = !badgePendingCompletions.isEmpty
        badgePendingCompletions.append(completion)
        let currentEtag = lastBadgeEtag
        badgeLock.unlock()
        if alreadyInFlight {
            return
        }
        let cfg = loadConfig()
        guard let url = URL(string: "http://127.0.0.1:\(cfg.port)/api/badge") else {
            deliverBadgeSummary(StatusSummary(connected: false, managed: 0, unmanaged: 0, bottleneckPct: nil, activeAccountLabel: "", multiAgentTooltip: ""))
            return
        }
        var req = URLRequest(url: url, timeoutInterval: 3.5)
        req.setValue(cfg.token, forHTTPHeaderField: "X-AgyKeep-Token")
        if !currentEtag.isEmpty {
            req.setValue(currentEtag, forHTTPHeaderField: "If-None-Match")
        }
        httpSession.dataTask(with: req) { [weak self] data, resp, _ in
            guard let self else { return }
            let httpResp = resp as? HTTPURLResponse
            let code = httpResp?.statusCode ?? 0
            if code == 304 {
                self.badgeLock.lock()
                let prev = self.lastBadgeSummary
                self.badgeLock.unlock()
                if let prev {
                    self.deliverBadgeSummary(prev)
                    return
                }
            }
            if code == 404 {
                self.fetchLegacyStatusFallback(cfg: cfg) { summary in
                    self.deliverBadgeSummary(summary)
                }
                return
            }
            guard code == 200,
                  let data,
                  let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any]
            else {
                self.badgeLock.lock()
                self.lastBadgeEtag = ""
                self.badgeLock.unlock()
                self.deliverBadgeSummary(StatusSummary(connected: false, managed: 0, unmanaged: 0, bottleneckPct: nil, activeAccountLabel: "", multiAgentTooltip: ""))
                return
            }
            let managed = (json["managed"] as? Int) ?? 0
            let unmanaged = (json["unmanaged"] as? Int) ?? 0
            let otherUnmanaged = (json["other_unmanaged"] as? Int) ?? 0
            let bottleneckPct = (json["bottleneck_pct"] as? NSNumber)?.doubleValue
            let activeLabel = (json["active_account_label"] as? String) ?? ""
            let rawTip = ((json["multi_agent_tooltip"] as? String) ?? "")
                .trimmingCharacters(in: CharacterSet(charactersIn: " ·"))
            let summary = StatusSummary(
                connected: true,
                managed: managed,
                unmanaged: unmanaged,
                bottleneckPct: bottleneckPct,
                activeAccountLabel: activeLabel,
                multiAgentTooltip: rawTip,
                otherUnmanaged: otherUnmanaged
            )
            self.badgeLock.lock()
            if let etag = httpResp?.value(forHTTPHeaderField: "ETag"), !etag.isEmpty {
                self.lastBadgeEtag = etag
            }
            self.lastBadgeSummary = summary
            self.badgeLock.unlock()
            self.deliverBadgeSummary(summary)
        }.resume()
    }

    private func fetchLegacyStatusFallback(cfg: WebAccessConfig, completion: @escaping (StatusSummary) -> Void) {
        guard let url = URL(string: "http://127.0.0.1:\(cfg.port)/api/status") else {
            DispatchQueue.main.async {
                completion(StatusSummary(connected: false, managed: 0, unmanaged: 0, bottleneckPct: nil, activeAccountLabel: "", multiAgentTooltip: ""))
            }
            return
        }
        var req = URLRequest(url: url, timeoutInterval: 3.5)
        req.setValue(cfg.token, forHTTPHeaderField: "X-AgyKeep-Token")
        httpSession.dataTask(with: req) { data, resp, _ in
            let code = (resp as? HTTPURLResponse)?.statusCode ?? 0
            guard code == 200,
                  let data,
                  let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any]
            else {
                DispatchQueue.main.async {
                    completion(StatusSummary(connected: false, managed: 0, unmanaged: 0, bottleneckPct: nil, activeAccountLabel: "", multiAgentTooltip: ""))
                }
                return
            }
            let managed = (json["instances"] as? [[String: Any]])?.count ?? 0
            // 与控制台顶部胶囊同一口径：菜单栏数字只算当前工具（active_agent）的未纳管进程，
            // 其他工具的只进悬停提示，否则菜单栏显示 53、控制台显示 1，同一件事两个数
            let totalUnmanaged = (json["unmanaged"] as? [[String: Any]])?.count ?? 0
            let activeAgent = (json["active_agent"] as? String) ?? "agy"
            let unmanaged: Int = {
                if let agentsInfo = json["agents"] as? [String: [String: Any]],
                   let current = agentsInfo[activeAgent]?["unmanaged_count"] as? Int {
                    return current
                }
                let list = (json["unmanaged"] as? [[String: Any]]) ?? []
                return list.filter { (($0["agent"] as? String) ?? "agy") == activeAgent }.count
            }()
            let otherUnmanaged = max(0, totalUnmanaged - unmanaged)

            // 读取三端（AGY / Codex / Claude）汇总信息用于菜单栏悬停提示
            var agParts: [String] = []
            if let agents = json["agents"] as? [String: [String: Any]] {
                for (key, lbl) in [("agy", "AGY"), ("codex", "Codex"), ("claude", "Claude")] {
                    if let info = agents[key] {
                        let cnt = (info["accounts"] as? [[String: Any]])?.count ?? 0
                        if cnt > 0 {
                            if let rem = (info["min_remaining"] as? NSNumber)?.doubleValue {
                                agParts.append("\(lbl) \(formatQuotaPct(rem))%")
                            } else {
                                agParts.append("\(lbl) \(cnt)号")
                            }
                        }
                    }
                }
            }

            // 仅读取真正 active 账号的瓶颈（最低）剩余配额，不把耗尽窗口平均掩盖掉
            var bottleneckPct: Double? = nil
            var activeLabel = ""
            if let accounts = json["accounts"] as? [[String: Any]],
               let acc = accounts.first(where: { ($0["active"] as? Bool) == true }) {
                activeLabel = (acc["alias"] as? String).flatMap { $0.isEmpty ? nil : $0 }
                    ?? (acc["user"] as? String) ?? ""
                if let windows = acc["windows"] as? [[String: Any]] {
                    let vals = windows.compactMap { ($0["remaining"] as? NSNumber)?.doubleValue }
                    if let minVal = vals.min() {
                        bottleneckPct = minVal
                    }
                }
            }
            // 若 AGY 无激活账号/额度，自动回退到 Codex / Claude 的最低剩余配额，确保三端用户均可见实时 %
            if bottleneckPct == nil, let agents = json["agents"] as? [String: [String: Any]] {
                let rems = ["agy", "codex", "claude"].compactMap { key -> Double? in
                    guard let info = agents[key] else { return nil }
                    return (info["min_remaining"] as? NSNumber)?.doubleValue
                }
                if let fallbackMin = rems.min() {
                    bottleneckPct = fallbackMin
                }
            }
            DispatchQueue.main.async {
                completion(StatusSummary(
                    connected: true,
                    managed: managed,
                    unmanaged: unmanaged,
                    bottleneckPct: bottleneckPct,
                    activeAccountLabel: activeLabel,
                    multiAgentTooltip: agParts.joined(separator: " · "),
                    otherUnmanaged: otherUnmanaged
                ))
            }
        }.resume()
    }
}

// MARK: - 菜单栏快速 Popover 控制器（按需懒加载 WKWebView + 关闭即停轮询 + 20s 空闲彻底回收 WebContent/GPU 内存）
final class PopoverViewController: NSViewController, WKScriptMessageHandler, WKNavigationDelegate {
    private let bridge: AgyKeepBridge
    private var webView: WKWebView?
    private var hasLoadedOnce = false
    private var lastLoadedToken = ""
    private var idleTeardownWork: DispatchWorkItem?
    private var isOperationBusy = false
    private var isPopoverVisible = false
    private var pendingTeardown = false
    private var lifecycleGeneration: UInt64 = 0
    private var onClosePopover: () -> Void
    private var onOpenMainWindow: () -> Void
    private var onRefreshBadge: () -> Void

    init(
        bridge: AgyKeepBridge,
        onClosePopover: @escaping () -> Void,
        onOpenMainWindow: @escaping () -> Void,
        onRefreshBadge: @escaping () -> Void
    ) {
        self.bridge = bridge
        self.onClosePopover = onClosePopover
        self.onOpenMainWindow = onOpenMainWindow
        self.onRefreshBadge = onRefreshBadge
        super.init(nibName: nil, bundle: nil)
    }

    required init?(coder: NSCoder) { fatalError("not implemented") }

    deinit {
        teardownWebView(force: true)
    }

    override func loadView() {
        let container = NSView(frame: NSRect(x: 0, y: 0, width: 416, height: 580))
        container.wantsLayer = true
        self.view = container
    }

    private func ensureWebView() -> WKWebView {
        loadViewIfNeeded()
        if let existing = webView {
            return existing
        }
        let config = WKWebViewConfiguration()
        config.userContentController.add(WeakScriptMessageHandler(self), name: "agyKeep")
        if #available(macOS 11.0, *) {
            config.userContentController.addScriptMessageHandler(CopyPasteboardReplyHandler(), contentWorld: .page, name: "agyKeepCopy")
        }
        let wv = WKWebView(frame: view.bounds, configuration: config)
        wv.autoresizingMask = [.width, .height]
        wv.navigationDelegate = self
        view.addSubview(wv)
        self.webView = wv
        return wv
    }

    func handlePopoverWillShow() {
        isPopoverVisible = true
        pendingTeardown = false
        lifecycleGeneration &+= 1
        idleTeardownWork?.cancel()
        idleTeardownWork = nil
        reloadContent(forceFullReload: false)
    }

    func handlePopoverDidClose() {
        isPopoverVisible = false
        lifecycleGeneration &+= 1
        webView?.evaluateJavaScript("if (typeof window.__skSetVisible === 'function') window.__skSetVisible(false);", completionHandler: nil)
        idleTeardownWork?.cancel()
        let work = DispatchWorkItem { [weak self] in
            guard let self else { return }
            self.teardownWebView(force: false)
        }
        idleTeardownWork = work
        DispatchQueue.main.asyncAfter(deadline: .now() + 20.0, execute: work)
    }

    func teardownWebView(force: Bool = false) {
        idleTeardownWork?.cancel()
        idleTeardownWork = nil
        guard let wv = webView else {
            pendingTeardown = false
            return
        }
        if !force && isOperationBusy {
            pendingTeardown = true
            return
        }
        pendingTeardown = false
        wv.stopLoading()
        wv.navigationDelegate = nil
        wv.configuration.userContentController.removeScriptMessageHandler(forName: "agyKeep")
        if #available(macOS 11.0, *) {
            wv.configuration.userContentController.removeScriptMessageHandler(forName: "agyKeepCopy", contentWorld: .page)
        }
        wv.removeFromSuperview()
        self.webView = nil
        self.hasLoadedOnce = false
        self.lastLoadedToken = ""
    }

    func reloadContent(forceFullReload: Bool = false) {
        let gen = lifecycleGeneration
        let _ = ensureWebView()
        bridge.ensureServerRunning { [weak self] ok in
            guard let self, ok, self.isPopoverVisible, self.lifecycleGeneration == gen, let url = self.bridge.popoverURL() else { return }
            let wv = self.ensureWebView()
            let curToken = self.bridge.loadConfig().token
            let tokenChanged = !self.lastLoadedToken.isEmpty && self.lastLoadedToken != curToken
            if !self.hasLoadedOnce || forceFullReload || tokenChanged || wv.url == nil {
                self.hasLoadedOnce = true
                self.lastLoadedToken = curToken
                wv.load(URLRequest(url: url))
            } else {
                wv.evaluateJavaScript(
                    "if (typeof window.__skSetVisible === 'function') window.__skSetVisible(true); else if (typeof fetchStatus === 'function') fetchStatus(false);",
                    completionHandler: nil
                )
            }
        }
    }

    func webView(
        _ webView: WKWebView,
        decidePolicyFor navigationAction: WKNavigationAction,
        decisionHandler: @escaping (WKNavigationActionPolicy) -> Void
    ) {
        if let url = navigationAction.request.url,
           let host = url.host,
           host != "127.0.0.1" && host != "localhost" && host != "::1",
           navigationAction.navigationType == .linkActivated {
            NSWorkspace.shared.open(url)
            decisionHandler(.cancel)
            return
        }
        decisionHandler(.allow)
    }

    func userContentController(_ userContentController: WKUserContentController, didReceive message: WKScriptMessage) {
        guard let body = message.body as? [String: Any],
              let action = body["action"] as? String
        else { return }

        switch action {
        case "openWeb", "openAppWindow":
            onClosePopover()
            onOpenMainWindow()
        case "openBrowser":
            onClosePopover()
            if let url = bridge.consoleURL() {
                NSWorkspace.shared.open(url)
            }
        case "closePopover":
            onClosePopover()
        case "refreshBadge":
            onRefreshBadge()
        case "setBusy":
            isOperationBusy = (body["busy"] as? Bool) ?? false
            if !isOperationBusy && !isPopoverVisible && pendingTeardown {
                teardownWebView(force: false)
            }
        case "copy":
            if let text = body["text"] as? String, !text.isEmpty {
                NSPasteboard.general.clearContents()
                NSPasteboard.general.setString(text, forType: .string)
            }
        case "quit":
            NSApplication.shared.terminate(nil)
        default:
            break
        }
    }
}

/// 原生透明标题栏拖拽条：叠加在 WKWebView 顶部 36px，支持原生拖拽窗口与双击缩放
final class TitlebarDragView: NSView {
    override var mouseDownCanMoveWindow: Bool { true }

    override func mouseDown(with event: NSEvent) {
        if event.clickCount == 2 {
            window?.zoom(nil)
        } else {
            window?.performDrag(with: event)
        }
    }
}

// MARK: - 原生 macOS 完整桌面主窗口控制器
final class MainWindowController: NSWindowController, NSWindowDelegate, WKNavigationDelegate, WKUIDelegate, WKScriptMessageHandler {
    private let bridge: AgyKeepBridge
    private var webView: WKWebView?
    private var hasLoaded = false
    private var lastLoadedToken = ""
    var onWindowClosed: (() -> Void)?

    init(bridge: AgyKeepBridge) {
        self.bridge = bridge
        let screenFrame = NSScreen.main?.visibleFrame ?? NSRect(x: 0, y: 0, width: 1440, height: 900)
        let initW = min(1120, max(960, screenFrame.width - 48))
        let initH = min(780, max(660, screenFrame.height - 48))
        let win = NSWindow(
            contentRect: NSRect(x: 0, y: 0, width: initW, height: initH),
            styleMask: [.titled, .closable, .miniaturizable, .resizable, .fullSizeContentView],
            backing: .buffered,
            defer: false
        )
        win.title = "ShellKeep · 多平台 AI 终端会话托管"
        win.titleVisibility = .hidden
        win.titlebarAppearsTransparent = true
        win.minSize = NSSize(width: 920, height: 640)
        win.setFrameAutosaveName("AgyKeepMainWindowFrame")
        win.center()
        super.init(window: win)
        win.delegate = self
        setupWebView()
        let nc = NotificationCenter.default
        nc.addObserver(self, selector: #selector(handleAppFocusChange), name: NSApplication.didBecomeActiveNotification, object: nil)
        nc.addObserver(self, selector: #selector(handleAppFocusChange), name: NSApplication.didResignActiveNotification, object: nil)
        nc.addObserver(self, selector: #selector(handleAppFocusChange), name: NSApplication.didHideNotification, object: nil)
        nc.addObserver(self, selector: #selector(handleAppFocusChange), name: NSApplication.didUnhideNotification, object: nil)
    }

    required init?(coder: NSCoder) { fatalError("not implemented") }

    deinit {
        NotificationCenter.default.removeObserver(self)
        webView?.configuration.userContentController.removeScriptMessageHandler(forName: "agyKeepDesktop")
        if #available(macOS 11.0, *) {
            webView?.configuration.userContentController.removeScriptMessageHandler(forName: "agyKeepCopy", contentWorld: .page)
        }
    }

    private func setupWebView() {
        let config = WKWebViewConfiguration()
        config.userContentController.add(WeakScriptMessageHandler(self), name: "agyKeepDesktop")
        if #available(macOS 11.0, *) {
            config.userContentController.addScriptMessageHandler(CopyPasteboardReplyHandler(), contentWorld: .page, name: "agyKeepCopy")
        }
        config.applicationNameForUserAgent = "ShellKeepDesktop/0.3.5"
        let container = NSView(frame: window?.contentView?.bounds ?? NSRect(x: 0, y: 0, width: 1120, height: 780))
        container.autoresizingMask = [.width, .height]

        let wv = WKWebView(frame: container.bounds, configuration: config)
        wv.autoresizingMask = [.width, .height]
        wv.navigationDelegate = self
        wv.uiDelegate = self
        container.addSubview(wv)
        webView = wv

        // 顶部 36px 原生标题栏拖拽区（避开左侧 76px 系统红黄绿交通灯）
        let dragView = TitlebarDragView(frame: NSRect(x: 76, y: container.bounds.height - 36, width: container.bounds.width - 76, height: 36))
        dragView.autoresizingMask = [.width, .minYMargin]
        container.addSubview(dragView)

        window?.contentView = container
    }

    func showAndFocus() {
        NSApp.setActivationPolicy(.regular)
        showWindow(nil)
        window?.makeKeyAndOrderFront(nil)
        if #available(macOS 14.0, *) {
            NSApp.activate()
        } else {
            NSApp.activate(ignoringOtherApps: true)
        }
        loadConsole(force: !hasLoaded)
    }

    func loadConsole(force: Bool = false) {
        bridge.ensureServerRunning { [weak self] ok in
            guard let self, ok, let url = self.bridge.consoleURL(), let wv = self.webView else { return }
            let curToken = self.bridge.loadConfig().token
            let tokenChanged = !self.lastLoadedToken.isEmpty && self.lastLoadedToken != curToken
            if force || !self.hasLoaded || tokenChanged || wv.url == nil {
                self.hasLoaded = true
                self.lastLoadedToken = curToken
                wv.load(URLRequest(url: url))
            } else {
                wv.evaluateJavaScript("if (typeof fetchStatus === 'function') fetchStatus(false);", completionHandler: nil)
            }
        }
    }

    func softRefresh() {
        loadConsole(force: false)
    }

    private func syncWebWindowActiveState() {
        guard let wv = webView else { return }
        let isActive = NSApp.isActive && !NSApp.isHidden && (window?.isVisible == true) && !(window?.isMiniaturized ?? false) && (window?.isKeyWindow == true)
        wv.evaluateJavaScript("if (typeof window.__skSetWindowActive === 'function') window.__skSetWindowActive(\(isActive ? "true" : "false"));", completionHandler: nil)
    }

    @objc private func handleAppFocusChange() {
        syncWebWindowActiveState()
    }

    func windowDidBecomeKey(_ notification: Notification) {
        syncWebWindowActiveState()
    }

    func windowDidResignKey(_ notification: Notification) {
        syncWebWindowActiveState()
    }

    func windowDidMiniaturize(_ notification: Notification) {
        syncWebWindowActiveState()
    }

    func windowDidDeminiaturize(_ notification: Notification) {
        syncWebWindowActiveState()
    }

    func windowWillClose(_ notification: Notification) {
        NotificationCenter.default.removeObserver(self)
        if let wv = webView {
            wv.stopLoading()
            wv.navigationDelegate = nil
            wv.uiDelegate = nil
            wv.configuration.userContentController.removeScriptMessageHandler(forName: "agyKeepDesktop")
            if #available(macOS 11.0, *) {
                wv.configuration.userContentController.removeScriptMessageHandler(forName: "agyKeepCopy", contentWorld: .page)
            }
            wv.removeFromSuperview()
            webView = nil
        }
        onWindowClosed?()
    }

    func webView(
        _ webView: WKWebView,
        decidePolicyFor navigationAction: WKNavigationAction,
        decisionHandler: @escaping (WKNavigationActionPolicy) -> Void
    ) {
        if let url = navigationAction.request.url,
           let host = url.host,
           host != "127.0.0.1" && host != "localhost" && host != "::1",
           navigationAction.navigationType == .linkActivated {
            NSWorkspace.shared.open(url)
            decisionHandler(.cancel)
            return
        }
        decisionHandler(.allow)
    }

    // 支持页面内 target="_blank" 或 window.open 外链直接用默认浏览器打开
    func webView(
        _ webView: WKWebView,
        createWebViewWith configuration: WKWebViewConfiguration,
        for navigationAction: WKNavigationAction,
        windowFeatures: WKWindowFeatures
    ) -> WKWebView? {
        if let url = navigationAction.request.url {
            NSWorkspace.shared.open(url)
        }
        return nil
    }

    func userContentController(_ userContentController: WKUserContentController, didReceive message: WKScriptMessage) {
        guard let body = message.body as? [String: Any],
              let action = body["action"] as? String
        else { return }

        switch action {
        case "saveFile":
            guard let win = self.window else { return }
            let filename = (body["filename"] as? String) ?? "agy-keep-config.agykeep.json"
            let content = (body["content"] as? String) ?? "{}"
            let panel = NSSavePanel()
            panel.nameFieldStringValue = filename
            panel.canCreateDirectories = true
            panel.beginSheetModal(for: win) { resp in
                if resp == .OK, let dest = panel.url {
                    try? content.data(using: .utf8)?.write(to: dest, options: .atomic)
                }
            }
        case "ensureServer":
            bridge.ensureServerRunning { [weak self] ok in
                if ok {
                    self?.softRefresh()
                }
            }
        case "closeWindow":
            window?.performClose(nil)
        case "minimizeWindow":
            window?.miniaturize(nil)
        case "zoomWindow":
            window?.zoom(nil)
        case "copy":
            if let text = body["text"] as? String, !text.isEmpty {
                NSPasteboard.general.clearContents()
                NSPasteboard.general.setString(text, forType: .string)
            }
        default:
            break
        }
    }
}

// MARK: - 应用主代理（单实例保护 + Spotlight 重开唤醒 + 菜单栏常驻 + 原生桌面主窗口）
final class AppDelegate: NSObject, NSApplicationDelegate, NSPopoverDelegate {
    private var statusItem: NSStatusItem!
    private var popover: NSPopover!
    private var popoverVC: PopoverViewController!
    private var mainWindowController: MainWindowController?
    private let bridge = AgyKeepBridge()
    private var pollTimer: Timer?
    private var eventMonitor: Any?
    private var lastPopoverCloseTime: TimeInterval = 0

    func applicationDidFinishLaunching(_ notification: Notification) {
        // 单实例保护：若已有 AgyKeep 运行，通过分布式通知唤醒其主窗口并退出新实例
        let bundleId = Bundle.main.bundleIdentifier ?? "dev.shellkeep.menubar"
        let running = NSRunningApplication.runningApplications(withBundleIdentifier: bundleId)
        if running.count > 1 {
            DistributedNotificationCenter.default().post(name: reopenNotificationName, object: nil)
            NSApp.terminate(nil)
            return
        }

        DistributedNotificationCenter.default().addObserver(
            self,
            selector: #selector(openMainWindowAction),
            name: reopenNotificationName,
            object: nil
        )

        setupMainMenu()

        statusItem = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
        configureButton(StatusSummary(connected: false, managed: 0, unmanaged: 0, bottleneckPct: nil, activeAccountLabel: "", multiAgentTooltip: ""))
        if let btn = statusItem.button {
            btn.action = #selector(handleStatusBarClick(_:))
            btn.target = self
            btn.sendAction(on: [.leftMouseDown, .rightMouseDown])
        }

        popover = NSPopover()
        popover.contentSize = NSSize(width: 416, height: 580)
        popover.behavior = .transient
        popover.animates = true
        popover.delegate = self

        popoverVC = PopoverViewController(
            bridge: bridge,
            onClosePopover: { [weak self] in self?.popover.performClose(nil) },
            onOpenMainWindow: { [weak self] in self?.openMainWindow() },
            onRefreshBadge: { [weak self] in self?.refreshBadge() }
        )
        popover.contentViewController = popoverVC

        bridge.ensureServerRunning { [weak self] _ in
            self?.refreshBadge()
            if CommandLine.arguments.contains("--open-window") {
                self?.openMainWindow()
            }
        }

        startBadgeTimer()
        let wsNC = NSWorkspace.shared.notificationCenter
        for sleepNote in [NSWorkspace.screensDidSleepNotification, NSWorkspace.willSleepNotification, NSWorkspace.sessionDidResignActiveNotification] {
            wsNC.addObserver(self, selector: #selector(handleSystemSleep), name: sleepNote, object: nil)
        }
        for wakeNote in [NSWorkspace.screensDidWakeNotification, NSWorkspace.didWakeNotification, NSWorkspace.sessionDidBecomeActiveNotification] {
            wsNC.addObserver(self, selector: #selector(handleSystemWake), name: wakeNote, object: nil)
        }
    }

    private func startBadgeTimer() {
        if pollTimer != nil { return }
        let timer = Timer.scheduledTimer(withTimeInterval: 20.0, repeats: true) { [weak self] _ in
            self?.refreshBadge()
        }
        timer.tolerance = 5.0
        pollTimer = timer
    }

    @objc private func handleSystemSleep() {
        pollTimer?.invalidate()
        pollTimer = nil
        if !popover.isShown {
            popoverVC.teardownWebView(force: false)
        }
    }

    @objc private func handleSystemWake() {
        startBadgeTimer()
        DispatchQueue.main.asyncAfter(deadline: .now() + 1.0) { [weak self] in
            self?.refreshBadge()
        }
    }

    private func installPopoverGlobalEventMonitor() {
        guard eventMonitor == nil else { return }
        eventMonitor = NSEvent.addGlobalMonitorForEvents(matching: [.leftMouseDown, .rightMouseDown]) { [weak self] _ in
            if let pop = self?.popover, pop.isShown {
                pop.performClose(nil)
            }
        }
    }

    private func removePopoverGlobalEventMonitor() {
        if let monitor = eventMonitor {
            NSEvent.removeMonitor(monitor)
            eventMonitor = nil
        }
    }

    func popoverDidClose(_ notification: Notification) {
        lastPopoverCloseTime = Date.timeIntervalSinceReferenceDate
        removePopoverGlobalEventMonitor()
        popoverVC.handlePopoverDidClose()
    }

    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        openMainWindow()
        return true
    }

    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        pollTimer?.invalidate()
        if !bridge.hasRunningManagedServer {
            return .terminateNow
        }
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            self?.bridge.shutdownManagedServer(maxWaitSec: 5.0)
            DispatchQueue.main.async {
                NSApp.reply(toApplicationShouldTerminate: true)
            }
        }
        return .terminateLater
    }

    func applicationWillTerminate(_ notification: Notification) {
        DistributedNotificationCenter.default().removeObserver(self)
        NSWorkspace.shared.notificationCenter.removeObserver(self)
        pollTimer?.invalidate()
        if let monitor = eventMonitor {
            NSEvent.removeMonitor(monitor)
        }
        bridge.invalidateSession()
        bridge.shutdownManagedServer(maxWaitSec: 0.5)
    }

    private func setupMainMenu() {
        let mainMenu = NSMenu()

        let appMenuItem = NSMenuItem()
        let appMenu = NSMenu()
        appMenu.addItem(withTitle: "打开主窗口", action: #selector(openMainWindowAction), keyEquivalent: "0")
        appMenu.addItem(NSMenuItem.separator())
        appMenu.addItem(withTitle: "隐藏 ShellKeep", action: #selector(NSApplication.hide(_:)), keyEquivalent: "h")
        appMenu.addItem(NSMenuItem.separator())
        appMenu.addItem(withTitle: "退出 ShellKeep", action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q")
        appMenuItem.submenu = appMenu
        mainMenu.addItem(appMenuItem)

        let editMenuItem = NSMenuItem()
        let editMenu = NSMenu(title: "编辑")
        editMenu.addItem(withTitle: "撤销", action: Selector(("undo:")), keyEquivalent: "z")
        editMenu.addItem(withTitle: "重做", action: Selector(("redo:")), keyEquivalent: "Z")
        editMenu.addItem(NSMenuItem.separator())
        editMenu.addItem(withTitle: "剪切", action: #selector(NSText.cut(_:)), keyEquivalent: "x")
        editMenu.addItem(withTitle: "拷贝", action: #selector(NSText.copy(_:)), keyEquivalent: "c")
        editMenu.addItem(withTitle: "粘贴", action: #selector(NSText.paste(_:)), keyEquivalent: "v")
        editMenu.addItem(withTitle: "全选", action: #selector(NSText.selectAll(_:)), keyEquivalent: "a")
        editMenuItem.submenu = editMenu
        mainMenu.addItem(editMenuItem)

        let viewMenuItem = NSMenuItem()
        let viewMenu = NSMenu(title: "视图")
        viewMenu.addItem(withTitle: "刷新当前视图", action: #selector(reloadActiveViewAction), keyEquivalent: "r")
        viewMenu.addItem(withTitle: "在浏览器中打开", action: #selector(openInBrowserAction), keyEquivalent: "o")
        viewMenuItem.submenu = viewMenu
        mainMenu.addItem(viewMenuItem)

        let windowMenuItem = NSMenuItem()
        let windowMenu = NSMenu(title: "窗口")
        windowMenu.addItem(withTitle: "关闭窗口（保持菜单栏常驻）", action: #selector(NSWindow.performClose(_:)), keyEquivalent: "w")
        windowMenu.addItem(withTitle: "最小化", action: #selector(NSWindow.performMiniaturize(_:)), keyEquivalent: "m")
        windowMenuItem.submenu = windowMenu
        mainMenu.addItem(windowMenuItem)

        NSApp.mainMenu = mainMenu
    }

    private var cachedBrandImage: NSImage?
    private let menubarTitleAttrs: [NSAttributedString.Key: Any] = [
        .font: NSFont.monospacedDigitSystemFont(ofSize: 12.5, weight: .medium),
        .baselineOffset: 0.2,
    ]
    private var lastRenderedButtonKey: String = ""

    private func configureButton(_ summary: StatusSummary) {
        guard let btn = statusItem.button else { return }
        if btn.image == nil {
            if cachedBrandImage == nil {
                let brandIcon = NSImage(named: "MenubarTemplate")
                let img = brandIcon ?? NSImage(systemSymbolName: "bolt.horizontal.circle", accessibilityDescription: "ShellKeep")
                img?.isTemplate = true
                img?.size = NSSize(width: 17, height: 17)
                cachedBrandImage = img
            }
            if let img = cachedBrandImage {
                btn.image = img
                btn.imagePosition = .imageOnly
                btn.imageHugsTitle = false
            }
        }

        let otherTip = summary.otherUnmanaged > 0 ? " · 其他工具 \(summary.otherUnmanaged) 未纳管" : ""
        let multiTip = otherTip + (summary.multiAgentTooltip.isEmpty ? "" : " | \(summary.multiAgentTooltip)")
        let tipText: String
        if !summary.connected {
            tipText = "ShellKeep · 正在连接本地服务"
        } else if summary.unmanaged > 0 {
            let pctStr = summary.bottleneckPct.map { " · 最低 \(formatQuotaPct($0))%" } ?? ""
            tipText = "ShellKeep · \(summary.managed) 受管 · 当前 \(summary.unmanaged) 未纳管\(pctStr)\(multiTip)"
        } else if let pct = summary.bottleneckPct {
            tipText = "ShellKeep · \(summary.managed) 受管 · 最低 \(formatQuotaPct(pct))%\(multiTip)"
        } else {
            tipText = "ShellKeep · \(summary.managed) 受管\(multiTip)"
        }
        if tipText == lastRenderedButtonKey {
            return
        }
        lastRenderedButtonKey = tipText
        btn.title = ""
        btn.attributedTitle = NSAttributedString(string: "")
        btn.toolTip = tipText
    }

    private var lastAutoHealTime: TimeInterval = 0
    private var badgeFetchInFlight: Bool = false

    private func refreshBadge() {
        if badgeFetchInFlight { return }
        badgeFetchInFlight = true
        bridge.fetchStatus { [weak self] summary in
            guard let self else { return }
            self.badgeFetchInFlight = false
            self.configureButton(summary)
            // 自愈：若本地 19527 服务因外部重启/休眠断开，AgyKeep.app 自动重新拉起并刷新已开窗口
            if !summary.connected {
                let now = Date.timeIntervalSinceReferenceDate
                if now - self.lastAutoHealTime > 10.0 {
                    self.lastAutoHealTime = now
                    self.bridge.ensureServerRunning { [weak self] ok in
                        guard let self, ok else { return }
                        self.bridge.fetchStatus { s2 in self.configureButton(s2) }
                        self.mainWindowController?.softRefresh()
                        if self.popover.isShown {
                            self.popoverVC.reloadContent(forceFullReload: false)
                        }
                    }
                }
            }
        }
    }

    @objc private func openMainWindowAction() {
        openMainWindow()
    }

    @objc private func reloadActiveViewAction() {
        if popover.isShown {
            popoverVC.reloadContent(forceFullReload: false)
        } else {
            mainWindowController?.softRefresh()
        }
        refreshBadge()
    }

    @objc private func openInBrowserAction() {
        if let url = bridge.consoleURL() {
            NSWorkspace.shared.open(url)
        }
    }

    func openMainWindow() {
        if mainWindowController == nil {
            let wc = MainWindowController(bridge: bridge)
            wc.onWindowClosed = { [weak self] in
                // 释放主窗口与 WKWebView 内存，并自动切回轻量菜单栏常驻模式
                DispatchQueue.main.async {
                    self?.mainWindowController = nil
                    NSApp.setActivationPolicy(.accessory)
                }
            }
            mainWindowController = wc
        }
        mainWindowController?.showAndFocus()
    }

    @objc private func handleStatusBarClick(_ sender: AnyObject?) {
        guard let btn = statusItem.button, let event = NSApp.currentEvent else {
            togglePopover(sender)
            return
        }
        if event.type == .rightMouseDown || event.type == .rightMouseUp {
            if popover.isShown { popover.performClose(nil) }
            let menu = NSMenu()
            menu.addItem(withTitle: "打开 ShellKeep 主窗口", action: #selector(openMainWindowAction), keyEquivalent: "")
            menu.addItem(withTitle: "在浏览器中打开", action: #selector(openInBrowserAction), keyEquivalent: "")
            menu.addItem(withTitle: "立即刷新配额", action: #selector(reloadActiveViewAction), keyEquivalent: "")
            menu.addItem(NSMenuItem.separator())
            menu.addItem(withTitle: "退出 ShellKeep", action: #selector(NSApplication.terminate(_:)), keyEquivalent: "")
            menu.popUp(positioning: nil, at: NSPoint(x: 0, y: btn.bounds.height + 4), in: btn)
        } else {
            togglePopover(sender)
        }
    }

    private func togglePopover(_ sender: AnyObject?) {
        guard let btn = statusItem.button else { return }
        // 防双击抖动：若 .transient 刚在 180ms 内关闭则不再立即重开
        if Date.timeIntervalSinceReferenceDate - lastPopoverCloseTime < 0.18 {
            return
        }
        if popover.isShown {
            popover.performClose(sender)
        } else {
            installPopoverGlobalEventMonitor()
            popoverVC.handlePopoverWillShow()
            popover.show(relativeTo: btn.bounds, of: btn, preferredEdge: .minY)
            popover.contentViewController?.view.window?.makeKey()
            refreshBadge()
        }
    }
}

let app = NSApplication.shared
app.setActivationPolicy(.accessory)
let delegate = AppDelegate()
app.delegate = delegate
app.run()
