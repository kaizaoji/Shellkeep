// gemini-ax-driver 入口：gemini-ax-driver <status|dispatch|poll_reply|delete>
// 参数走标准输入（JSON），结果以单行 JSON 写到标准输出，业务错误的退出码也是 0。

import ApplicationServices
import Foundation

@main
enum GeminiAXDriver {
    static func main() {
        signal(SIGPIPE, SIG_IGN)
        do {
            let command = CommandLine.arguments.dropFirst().first ?? ""
            guard ["status", "dispatch", "poll_reply", "delete"].contains(command) else {
                throw DriverError("UNKNOWN_COMMAND", "用法：gemini-ax-driver <status|dispatch|poll_reply|delete>")
            }
            let input = try readInput()
            // status 纯只读探测不争抢互斥锁，避免 UI 高频刷新与后台派发互相阻塞
            if command != "status" {
                try DriverLock.acquire()
            }
            startWatchdog(command: command, input: input)
            // 仅在需要操作无障碍树时设置全局 AX 超时；status 在未获权限时直接由 Status.run 先查 AXIsProcessTrusted，
            // 避免单次无权限探测额外多触发一次 tccd 校验请求
            if command != "status" {
                AXUIElementSetMessagingTimeout(AXUIElementCreateSystemWide(), 3)
            }

            let probe = SideEffectProbe()
            Output.finish(probe.annotate(perform(command, input)))
        } catch {
            Output.finish(describe(error))
        }
    }

    private static func perform(_ command: String, _ input: [String: Any]) -> [String: Any] {
        do {
            switch command {
            case "dispatch": return try PromptDispatch.run(input)
            case "poll_reply": return try PollReply.run(input)
            case "delete": return try DeleteConversations.run(input)
            default: return Status.run(input)
            }
        } catch {
            return describe(error)
        }
    }

    private static func describe(_ error: Error) -> [String: Any] {
        let known = error as? DriverError ?? DriverError("INTERNAL_ERROR", "操作 Gemini.app 时发生内部错误。")
        return ["ok": false, "code": known.code, "error": known.message]
    }

    /// 兜底上限：界面异常时也要按时退出并释放锁，不让后续请求一直排队
    private static func startWatchdog(command: String, input: [String: Any]) {
        let limit = 90 + 15 * (command == "delete" ? input.strings("conv_ids").count : 0)
        let sending = command == "dispatch"
        DispatchQueue.global().asyncAfter(deadline: .now() + .seconds(limit)) {
            Output.finish([
                "ok": false,
                "code": sending ? "SEND_RESULT_UNKNOWN" : "AX_TIMEOUT",
                "error": sending
                    ? "Gemini.app 长时间没有响应，无法确认消息是否送达，请先查看 Gemini.app，不要直接重发。"
                    : "Gemini.app 长时间没有响应，已停止本次操作。",
            ])
        }
    }
}
