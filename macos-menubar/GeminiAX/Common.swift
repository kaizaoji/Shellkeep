// gemini-ax-driver 公共层：错误模型、JSON 输出、状态目录、串行锁、等待与副作用探针。
//
// 致谢：com.google.GeminiMacOS 的无障碍树定位经验参考了 AgyMate / GeminiDock（MIT 许可）的思路，
// 本目录为 ShellKeep 独立重写的实现，没有第三方依赖。

import AppKit
import ApplicationServices
import Foundation

let geminiBundleID = "com.google.GeminiMacOS"
let conversationPrefix = "sidebar.conversation."

/// 业务错误：统一转成 `{"ok": false, "code": ..., "error": ...}`，进程退出码仍为 0
struct DriverError: Error {
    let code: String
    let message: String

    init(_ code: String, _ message: String) {
        self.code = code
        self.message = message
    }

    static let userTyping = DriverError(
        "USER_TYPING",
        "检测到 Gemini.app 输入框内有未发送草稿或用户正在前台操作，已自动避让。"
    )
}

// MARK: - 输入输出

enum Output {
    private static let lock = NSLock()

    /// 看门狗线程与主线程可能同时想输出；拿到锁的一方写完直接退出进程，保证 stdout 只有一行
    static func finish(_ payload: [String: Any]) -> Never {
        lock.lock()
        let options: JSONSerialization.WritingOptions = [.sortedKeys, .withoutEscapingSlashes]
        var data = (try? JSONSerialization.data(withJSONObject: payload, options: options))
            ?? Data(#"{"ok":false,"code":"INTERNAL_ERROR","error":"结果无法编码为 JSON。"}"#.utf8)
        data.append(0x0A)
        FileHandle.standardOutput.write(data)
        exit(0)
    }
}

/// 从标准输入读取参数；提示词只走这里，不走命令行，避免被 ps 看到
func readInput() throws -> [String: Any] {
    // 直接在终端里运行时没有管道输入，按空对象处理，避免一直等键盘
    if isatty(STDIN_FILENO) != 0 { return [:] }
    let data = FileHandle.standardInput.readDataToEndOfFile()
    let maxInputBytes = 4 * 1024 * 1024
    guard data.count <= maxInputBytes else {
        throw DriverError("INVALID_INPUT", "输入内容过大。")
    }
    guard let text = String(data: data, encoding: .utf8) else {
        throw DriverError("INVALID_INPUT", "输入不是有效的 UTF-8 文本。")
    }
    if text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty { return [:] }
    guard let object = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] else {
        throw DriverError("INVALID_INPUT", "输入必须是一个 JSON 对象。")
    }
    return object
}

extension Dictionary where Key == String, Value == Any {
    func string(_ key: String) -> String { self[key] as? String ?? "" }
    func bool(_ key: String) -> Bool { self[key] as? Bool ?? false }
    func int(_ key: String) -> Int { (self[key] as? NSNumber)?.intValue ?? 0 }
    func strings(_ key: String) -> [String] { self[key] as? [String] ?? [] }
}

// MARK: - 状态目录与串行锁

/// 与 core/state_paths.py 的 resolve_default_state_root 同规则，改动须两边同步
enum DriverStatePaths {
    private static let envKeys = ["SHELLKEEP_STATE_DIR", "AGY_KEEP_STATE_DIR", "AGY_SWITCH_STATE_DIR"]

    private static func isDirectory(_ path: String) -> Bool {
        var isDir: ObjCBool = false
        return FileManager.default.fileExists(atPath: path, isDirectory: &isDir) && isDir.boolValue
    }

    static func root() -> String {
        let env = ProcessInfo.processInfo.environment
        for key in envKeys {
            let value = (env[key] ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
            if !value.isEmpty { return (value as NSString).expandingTildeInPath }
        }
        let home = FileManager.default.homeDirectoryForCurrentUser.path
        let current = home + "/.local/state/shellkeep"
        let legacy = home + "/.local/state/agy-switch"
        let populated = FileManager.default.fileExists(atPath: current + "/ui_config.json")
            || isDirectory(current + "/instances")
        if !populated && FileManager.default.fileExists(atPath: legacy) { return legacy }
        return current
    }
}

/// 跨进程串行锁：同一时刻只允许一个驱动进程操作 Gemini 的界面。进程退出时系统自动释放
enum DriverLock {
    static func acquire(timeout: TimeInterval = 15) throws {
        let directory = DriverStatePaths.root() + "/locks"
        do {
            try FileManager.default.createDirectory(
                atPath: directory,
                withIntermediateDirectories: true,
                attributes: [.posixPermissions: 0o700]
            )
        } catch {
            throw DriverError("LOCK_UNAVAILABLE", "无法创建锁目录，请检查 ShellKeep 状态目录的权限。")
        }
        _ = chmod(directory, 0o700)

        // O_CLOEXEC：避免 /usr/bin/open 子进程继承描述符后让锁迟迟不释放
        let descriptor = open(directory + "/gemini_ax.lock", O_CREAT | O_RDWR | O_CLOEXEC | O_NOFOLLOW, 0o600)
        guard descriptor >= 0 else {
            throw DriverError("LOCK_UNAVAILABLE", "无法打开锁文件，请检查 ShellKeep 状态目录的权限。")
        }
        let acquired = waitUntil(timeout: timeout, interval: 0.1) {
            flock(descriptor, LOCK_EX | LOCK_NB) == 0
        }
        guard acquired else {
            close(descriptor)
            throw DriverError("AX_LOCK_BUSY", "另一个 Gemini 操作仍在进行，等待 15 秒后仍未轮到，请稍后再试。")
        }
    }
}

// MARK: - 等待

/// 命令行短生命周期进程直接休眠，不跑 CFRunLoop（macOS 26 下 CLI 进程接入 NSWorkspace 后跑 CFRunLoopRunInMode 会卡在 mach_msg2_trap）
func pause(_ seconds: TimeInterval) {
    if seconds > 0 {
        Thread.sleep(forTimeInterval: seconds)
    }
}

@discardableResult
func waitUntil(timeout: TimeInterval, interval: TimeInterval = 0.08, _ condition: () -> Bool) -> Bool {
    let deadline = Date().addingTimeInterval(timeout)
    while true {
        if condition() { return true }
        if Date() >= deadline { return false }
        pause(interval)
    }
}

// MARK: - 用户避让与副作用探针

func frontmostApplication() -> NSRunningApplication? {
    NSWorkspace.shared.frontmostApplication
}

func isUserActivelyUsingGemini() -> Bool {
    let geminiActive = NSRunningApplication.runningApplications(withBundleIdentifier: geminiBundleID).contains(where: \.isActive)
        || frontmostApplication()?.bundleIdentifier == geminiBundleID
    guard geminiActive, let anyEvent = CGEventType(rawValue: ~0) else { return false }
    return CGEventSource.secondsSinceLastEventType(.combinedSessionState, eventType: anyEvent) < 3.0
}

/// 记录操作前的前台应用与剪贴板计数（只读），用来如实汇报本次操作有没有打扰用户
struct SideEffectProbe {
    private let frontmostPID = frontmostApplication()?.processIdentifier
    private let clipboardCount = NSPasteboard.general.changeCount

    func annotate(_ payload: [String: Any]) -> [String: Any] {
        var result = payload
        result["focus_preserved"] = frontmostPID == frontmostApplication()?.processIdentifier
        result["clipboard_preserved"] = clipboardCount == NSPasteboard.general.changeCount
        return result
    }
}
