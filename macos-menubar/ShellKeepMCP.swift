// shellkeep-mcp：本机 MCP 薄代理。把标准输入收到的 JSON-RPC 消息转给 ShellKeep 后台的 /mcp，再把结果写回。
// 独立二进制、只读状态目录，不访问桌面等受保护目录，因此由 Gemini.app 拉起时不会触发系统权限弹窗。

import AppKit
import Foundation

// MARK: - 配置

/// 与 core/state_paths.py 的 resolve_default_state_root 同规则，改动须两边同步
func resolveStateRoot() -> String {
    let env = ProcessInfo.processInfo.environment
    for key in ["SHELLKEEP_STATE_DIR", "AGY_KEEP_STATE_DIR", "AGY_SWITCH_STATE_DIR"] {
        let value = (env[key] ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        if !value.isEmpty { return (value as NSString).expandingTildeInPath }
    }
    let files = FileManager.default
    let home = files.homeDirectoryForCurrentUser.path
    let current = home + "/.local/state/shellkeep"
    let legacy = home + "/.local/state/agy-switch"
    let populated = files.fileExists(atPath: current + "/ui_config.json") || files.fileExists(atPath: current + "/instances")
    return !populated && files.fileExists(atPath: legacy) ? legacy : current
}

struct Endpoint {
    let port: Int
    let token: String

    /// 每条消息都重新读取：后台重启换端口、用户轮换令牌后无需重启客户端
    static func load() -> Endpoint {
        let root = resolveStateRoot()
        func object(_ name: String) -> [String: Any] {
            guard let data = FileManager.default.contents(atPath: root + "/" + name) else { return [:] }
            return (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] ?? [:]
        }
        func valid(_ port: Any?) -> Int? {
            (port as? NSNumber).map(\.intValue).flatMap { (1...65535).contains($0) ? $0 : nil }
        }
        let config = object("ui_config.json")
        let runtime = object("runtime_port")
        // 登记端口的进程已退出时该端口可能被别的程序占用，不能把令牌发过去
        let pid = (runtime["pid"] as? NSNumber)?.int32Value ?? 0
        let alive = pid > 1 && (kill(pid, 0) == 0 || errno == EPERM)
        let fromEnv = ProcessInfo.processInfo.environment["SHELLKEEP_UI_PORT"].flatMap { Int($0) }
        let port = valid(fromEnv.map { NSNumber(value: $0) })
            ?? (alive ? valid(runtime["port"]) : nil)
            ?? valid((config["web_access"] as? [String: Any])?["port"])
            ?? 19527
        let token = (config["ai_access"] as? [String: Any])?["ai_token"] as? String ?? ""
        return Endpoint(port: port, token: token)
    }
}

// MARK: - 帧读写

enum Framing { case line, contentLength }

struct FrameError: Error { let reason: String }

/// 同时支持逐行 JSON 与 Content-Length 帧，回包沿用对方的格式
struct FrameReader {
    private var buffer = Data()
    private let maxHeaderBytes = 16 * 1024
    private let maxBodyBytes = 4 * 1024 * 1024

    /// 读不到更多数据时返回 false
    private mutating func fill() -> Bool {
        var chunk = [UInt8](repeating: 0, count: 65536)
        while true {
            let count = read(STDIN_FILENO, &chunk, chunk.count)
            if count > 0 {
                buffer.append(contentsOf: chunk[0..<count])
                return true
            }
            if count < 0 && errno == EINTR { continue }
            return false
        }
    }

    private mutating func take(_ count: Int) -> Data {
        let piece = Data(buffer.prefix(count))
        buffer = Data(buffer.dropFirst(count))
        return piece
    }

    private mutating func readLine(limit: Int) throws -> Data? {
        var scanned = 0
        while true {
            if let offset = buffer.dropFirst(scanned).firstIndex(of: 0x0A) {
                return take(offset - buffer.startIndex + 1)
            }
            scanned = buffer.count
            if scanned > limit { throw FrameError(reason: "单行内容过长") }
            if !fill() { return buffer.isEmpty ? nil : take(buffer.count) }
        }
    }

    mutating func next() throws -> (body: Data, framing: Framing)? {
        while let line = try readLine(limit: maxBodyBytes) {
            let text = String(decoding: line.prefix(256), as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
            if text.isEmpty { continue }
            guard text.lowercased().hasPrefix("content-length:") else { return (line, .line) }

            let value = text.dropFirst("content-length:".count).trimmingCharacters(in: .whitespaces)
            guard let length = Int(value), (1...maxBodyBytes).contains(length) else {
                throw FrameError(reason: "Content-Length 无效")
            }
            var headerBytes = line.count
            while true {
                guard let header = try readLine(limit: maxHeaderBytes) else { throw FrameError(reason: "消息头不完整") }
                headerBytes += header.count
                if headerBytes > maxHeaderBytes { throw FrameError(reason: "消息头过长") }
                if header.allSatisfy({ $0 == 0x0D || $0 == 0x0A }) { break }
            }
            while buffer.count < length {
                if !fill() { throw FrameError(reason: "消息体不完整") }
            }
            return (take(length), .contentLength)
        }
        return nil
    }
}

func writeMessage(_ body: Data, _ framing: Framing) {
    var output = Data()
    switch framing {
    case .contentLength:
        output.append(Data("Content-Length: \(body.count)\r\n\r\n".utf8))
        output.append(body)
    case .line:
        output.append(body)
        output.append(0x0A)
    }
    FileHandle.standardOutput.write(output)
}

func logLine(_ message: String) {
    FileHandle.standardError.write(Data("[shellkeep-mcp] \(message)\n".utf8))
}

// MARK: - 转发

enum ForwardResult {
    case reply(status: Int, body: Data)
    /// 连接没有建立，消息肯定没有送出
    case unreachable
    /// 请求发出后中断或超时，可能已经执行，不能重试
    case interrupted
}

final class DaemonClient: NSObject, URLSessionTaskDelegate {
    private final class ResultBox: @unchecked Sendable { var value = ForwardResult.interrupted }

    private let clientName: String
    private lazy var session: URLSession = {
        let config = URLSessionConfiguration.ephemeral
        // 只连本机回环，必须绕开系统代理，否则令牌会经过代理
        config.connectionProxyDictionary = [:]
        config.requestCachePolicy = .reloadIgnoringLocalCacheData
        config.httpShouldSetCookies = false
        return URLSession(configuration: config, delegate: self, delegateQueue: nil)
    }()

    init(clientName: String) {
        self.clientName = clientName
    }

    func urlSession(
        _ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
        newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void
    ) {
        completionHandler(nil)
    }

    func forward(_ body: Data, timeout: TimeInterval) -> ForwardResult {
        let endpoint = Endpoint.load()
        guard let url = URL(string: "http://127.0.0.1:\(endpoint.port)/mcp") else { return .unreachable }
        var request = URLRequest(url: url, timeoutInterval: timeout)
        request.httpMethod = "POST"
        request.httpBody = body
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.setValue("Bearer \(endpoint.token)", forHTTPHeaderField: "Authorization")
        request.setValue(clientName, forHTTPHeaderField: "X-ShellKeep-MCP-Client")

        let box = ResultBox()
        let done = DispatchSemaphore(value: 0)
        session.dataTask(with: request) { data, response, error in
            if let http = response as? HTTPURLResponse, error == nil {
                box.value = .reply(status: http.statusCode, body: data ?? Data())
            } else if (error as? URLError)?.code == .cannotConnectToHost {
                box.value = .unreachable
            }
            done.signal()
        }.resume()
        done.wait()
        return box.value
    }
}

// MARK: - JSON-RPC

struct Proxy {
    let client: DaemonClient

    private static let offlineMessage = "ShellKeep 后台服务没有运行，请先打开 ShellKeep 菜单栏 App，再重试。"

    private func encode(_ object: Any) -> Data {
        (try? JSONSerialization.data(withJSONObject: object, options: [.withoutEscapingSlashes])) ?? Data("null".utf8)
    }

    private func failure(_ id: Any, _ code: Int, _ message: String) -> Data {
        encode(["jsonrpc": "2.0", "id": id, "error": ["code": code, "message": message] as [String: Any]] as [String: Any])
    }

    private func success(_ id: Any, _ result: [String: Any]) -> Data {
        encode(["jsonrpc": "2.0", "id": id, "result": result] as [String: Any])
    }

    /// 工具调用失败用 isError 结果返回，对话里的 AI 才能看到原因
    private func toolFailure(_ id: Any, code: String, _ message: String) -> Data {
        let detail = encode(["ok": false, "code": code, "error": message] as [String: Any])
        let content: [[String: Any]] = [["type": "text", "text": String(decoding: detail, as: UTF8.self)]]
        return success(id, ["content": content, "isError": true])
    }

    /// 处理一帧；全部是通知时返回 nil，不向对方写任何内容
    func handle(_ body: Data) -> Data? {
        guard let message = try? JSONSerialization.jsonObject(with: body, options: [.fragmentsAllowed]) else {
            return failure(NSNull(), -32700, "JSON 解析失败")
        }
        guard let batch = message as? [Any] else { return handleOne(message, raw: body) }
        if batch.isEmpty { return failure(NSNull(), -32600, "无效请求") }
        // 后台只接受单条消息，批量请求在这里拆开再合并
        let replies = batch.compactMap { handleOne($0, raw: encode([$0]).dropFirst().dropLast()) }
        if replies.isEmpty { return nil }
        return Data("[".utf8) + Data(replies.joined(separator: Data(",".utf8))) + Data("]".utf8)
    }

    private func handleOne(_ message: Any, raw: Data) -> Data? {
        guard let object = message as? [String: Any] else { return failure(NSNull(), -32600, "无效请求") }
        let method = object["method"] as? String ?? ""
        let id = object["id"]
        // 工具调用可能要排队并等待对方回答，后台单次最长约 90 秒
        let result = client.forward(Data(raw), timeout: method == "tools/call" ? 120 : 10)
        guard let id else { return nil }

        switch result {
        case .reply(let status, let body):
            return validated(body, status: status, id: id)
        case .unreachable:
            return offlineReply(method, id: id, params: object["params"] as? [String: Any] ?? [:])
        case .interrupted:
            let text = "ShellKeep 后台没有按时返回结果，操作可能已经执行，请先核对，不要直接重试。"
            return method == "tools/call" ? toolFailure(id, code: "SEND_RESULT_UNKNOWN", text) : failure(id, -32000, text)
        }
    }

    private func validated(_ body: Data, status: Int, id: Any) -> Data {
        guard let object = (try? JSONSerialization.jsonObject(with: body)) as? [String: Any] else {
            return failure(id, -32000, "ShellKeep 后台返回了无法识别的内容。")
        }
        if object["jsonrpc"] != nil {
            // 逐行格式里一条消息只能占一行
            return body.contains(0x0A) ? encode(object) : body
        }
        if status == 401 {
            return failure(id, -32001, "ShellKeep 访问令牌无效，请在 ShellKeep 中重新连接此客户端。")
        }
        return failure(id, -32000, object["error"] as? String ?? "ShellKeep 后台拒绝了这次请求。")
    }

    /// 后台未启动时仍完成握手，让客户端保持连接；启动后无需重连即可使用
    private func offlineReply(_ method: String, id: Any, params: [String: Any]) -> Data {
        switch method {
        case "initialize":
            let supported = ["2025-11-25", "2025-06-18", "2025-03-26"]
            let requested = params["protocolVersion"] as? String ?? ""
            return success(id, [
                "protocolVersion": supported.contains(requested) ? requested : "2025-06-18",
                "capabilities": ["tools": ["listChanged": false]],
                "serverInfo": ["name": "shellkeep", "version": "offline"],
                "instructions": Self.offlineMessage,
            ])
        case "ping":
            return success(id, [:])
        case "tools/call":
            return toolFailure(id, code: "DAEMON_UNAVAILABLE", Self.offlineMessage)
        default:
            return failure(id, -32000, Self.offlineMessage)
        }
    }
}

// MARK: - 入口

/// 是否由 Gemini.app（或包内的辅助进程）直接拉起
func launchedByGeminiApp() -> Bool {
    let parent = getppid()
    if NSRunningApplication(processIdentifier: parent)?.bundleIdentifier == "com.google.GeminiMacOS" { return true }
    var buffer = [UInt8](repeating: 0, count: 4096)
    let length = proc_pidpath(parent, &buffer, UInt32(buffer.count))
    guard length > 0 else { return false }
    let path = String(decoding: buffer.prefix(Int(length)), as: UTF8.self)
    return path.contains("/Gemini.app/Contents/")
}

/// Gemini 桌面端绑定本地 MCP 时只能填路径、带不了参数，所以未指定时看父进程；
/// 其他来源不能冒用它的名字，否则手动运行一次就会让界面误报「已连接」
func clientName(from arguments: [String]) -> String {
    var name = ""
    for (index, argument) in arguments.enumerated() {
        if argument == "--client", index + 1 < arguments.count { name = arguments[index + 1] }
        if argument.hasPrefix("--client=") { name = String(argument.dropFirst("--client=".count)) }
    }
    // 会写进请求头，只保留安全字符
    let safe = name.unicodeScalars.filter { $0.isASCII && ($0.properties.isAlphabetic || "0123456789_-.".unicodeScalars.contains($0)) }
    let trimmed = String(String.UnicodeScalarView(safe).prefix(64))
    if !trimmed.isEmpty { return trimmed }
    return launchedByGeminiApp() ? "gemini_desktop" : "shellkeep_cli"
}

func runProxy() -> Int32 {
    signal(SIGPIPE, SIG_IGN)
    let proxy = Proxy(client: DaemonClient(clientName: clientName(from: Array(CommandLine.arguments.dropFirst()))))
    var reader = FrameReader()
    do {
        while let frame = try reader.next() {
            if let reply = proxy.handle(frame.body) { writeMessage(reply, frame.framing) }
        }
        return 0
    } catch {
        // 帧边界已经无法确定，继续读只会错位
        logLine("收到无效数据，已断开：\((error as? FrameError)?.reason ?? "未知原因")")
        return 1
    }
}

exit(runProxy())
