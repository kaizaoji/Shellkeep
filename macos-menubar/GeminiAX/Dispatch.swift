// dispatch 子命令：新建对话、追问、打断后改问。只写输入框的无障碍值并按发送按钮，不碰键盘与剪贴板。

import ApplicationServices
import Foundation

enum PromptDispatch {
    static func run(_ input: [String: Any]) throws -> [String: Any] {
        let action = input.string("action")
        let conversation = input.string("conv_id")
        // 输入框只保留 \n，先统一换行，否则回读校验必然不一致
        let prompt = input.string("prompt").replacingOccurrences(of: "\r\n", with: "\n")
        guard ["new", "followup", "steer"].contains(action) else {
            throw DriverError("INVALID_INPUT", "action 只能是 new、followup 或 steer。")
        }
        guard !prompt.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            throw DriverError("INVALID_INPUT", "提示词不能为空。")
        }
        if action != "new" {
            guard conversation.hasPrefix(conversationPrefix), conversation.count > conversationPrefix.count else {
                throw DriverError("INVALID_INPUT", "会话编号无效。")
            }
        }

        if isUserActivelyUsingGemini() { throw DriverError.userTyping }
        let app = try GeminiApp.ready(launchIfNeeded: input.bool("launch_if_needed"))
        try app.ensureNotDisturbing()
        return action == "new"
            ? try startNew(app, prompt: prompt)
            : try continueConversation(app, id: conversation, prompt: prompt, interrupt: action == "steer")
    }

    // MARK: 新对话

    private static func startNew(_ app: GeminiApp, prompt: String) throws -> [String: Any] {
        try app.requireSidebar()
        // 新会话出现在顶部；发送前后都在顶部采集，避免滚动造成的假「新增」
        app.scrollSidebarToTop()
        let window = try app.requireWindow()
        let knownIDs = window.sidebarRows().map(\.id)

        let reusable = window.composer() != nil && window.selectedConversationID().isEmpty
            && window.activeStopButton() == nil && Transcript(window).isEmpty
        if !reusable { try openNewChat(app, window) }
        try app.ensureNotDisturbing()

        let baseline = try Transcript(app.requireWindow())
        try send(app, prompt: prompt) { current in
            // 空白新对话在侧栏里还没有行；选中了任何一行都说明已经不在新对话里
            current.selectedConversationID().isEmpty
        }

        // 只认「已选中的新行 + 正文里有本次提问」；证明不了就留给 poll_reply 核对，绝不凭数量猜
        let promptKey = String(prompt.prefix(Transcript.promptMatchLength))
        var newID = ""
        waitUntil(timeout: 2.5, interval: 0.12) {
            guard let window = app.window() else { return false }
            let selected = window.selectedConversationID()
            if selected.isEmpty || knownIDs.contains(selected) { return false }
            guard Transcript(window).contains(prompt: promptKey) else { return false }
            // 读正文期间用户可能切走，编号前后一致才算数
            guard app.window()?.selectedConversationID() == selected else { return false }
            newID = selected
            return true
        }
        var result: [String: Any] = [
            "ok": true,
            "action": "new",
            "created_new": true,
            "conv_id": newID,
            "pre_sidebar_ids": knownIDs,
            "baseline_turn_count": baseline.turnCount,
            "baseline_last_text": baseline.lastText,
        ]
        if newID.isEmpty { result["pending_conv_id"] = true }
        return result
    }

    private static func openNewChat(_ app: GeminiApp, _ window: GeminiWindow) throws {
        let names: Set<String> = ["new chat", "发起新对话", "新对话"]
        let matchNew: (AXNode) -> Bool = { node in
            guard node.role == "AXButton", !node.identifier.hasPrefix(conversationPrefix) else { return false }
            let id = node.identifier.lowercased().filter { $0.isLetter }
            return id.contains("newchat") || id.contains("newconversation") || node.isNamed(names)
        }
        let button = (window.sidebar.flatMap { axFind($0, maxDepth: 5, skipping: ["AXScrollArea", "AXMenu"], where: matchNew) }
            ?? axFind(window.element, maxDepth: 8, skipping: ["AXScrollArea", "AXMenu", "AXTextArea"], where: matchNew))?.element
        let targets = [button, app.menuBarItem(named: names)].compactMap { $0 }
        for target in targets where axPress(target) == .success {
            let blank = waitUntil(timeout: 4) {
                guard let current = app.window(), current.composer() != nil else { return false }
                return current.selectedConversationID().isEmpty && current.activeStopButton() == nil
                    && !Transcript(current).hasFinishedResponse
            }
            if blank {
                pause(0.15)
                return
            }
        }
        throw DriverError("NEW_CHAT_FAILED", "没能在 Gemini.app 中打开空白新对话，消息没有发送。")
    }

    /// 相比发送前新出现的会话
    static func freshRows(_ app: GeminiApp, knownIDs: [String]) -> [SidebarRow] {
        let known = Set(knownIDs)
        return (app.window()?.sidebarRows() ?? []).filter { !known.contains($0.id) }
    }

    // MARK: 追问与打断

    private static func continueConversation(
        _ app: GeminiApp, id: String, prompt: String, interrupt: Bool
    ) throws -> [String: Any] {
        let busy = DriverError("CONVERSATION_BUSY", "这个会话仍在生成回答，消息没有发送。")
        guard let row = try app.locateRow(id) else {
            throw DriverError("CONVERSATION_NOT_FOUND", "在 Gemini.app 侧栏里没有找到这个会话，可能已被删除。")
        }
        if row.isBusy && !interrupt { throw busy }
        try app.select(id)
        // 停止旧回答和发送都会作用于当前会话，动手前必须明确读到选中的就是目标
        guard try app.requireWindow().selectedConversationID() == id else {
            throw DriverError("SWITCH_FAILED", "没能确认已切换到目标会话，为避免发错对象，消息没有发送。")
        }
        // 每个会话可能各自留有草稿，切过去后要再查一次
        try app.ensureNotDisturbing()

        if let stop = try app.requireWindow().activeStopButton() {
            guard interrupt else { throw busy }
            axPress(stop)
            guard waitUntil(timeout: 4, interval: 0.1, { app.window().map { $0.activeStopButton() == nil } ?? false }) else {
                throw DriverError("STOP_TIMEOUT", "没能停下当前回答，新消息没有发送。")
            }
            pause(0.15)
        }

        try app.requireWindow().scrollTranscriptToEnd()
        let baseline = try Transcript(app.requireWindow())
        try send(app, prompt: prompt) { current in
            // 读不到选中状态也算不符，宁可不发
            current.selectedConversationID() == id
        }
        return [
            "ok": true,
            "action": interrupt ? "steer" : "followup",
            "created_new": false,
            "conv_id": id,
            "baseline_turn_count": baseline.turnCount,
            "baseline_last_text": baseline.lastText,
        ]
    }

    // MARK: 写入与发送

    private static func send(_ app: GeminiApp, prompt: String, targetIsCorrect: (GeminiWindow) -> Bool) throws {
        guard let area = try app.requireWindow().composer() else {
            throw DriverError("COMPOSER_UNAVAILABLE", "没有找到 Gemini.app 的输入框，消息没有发送。")
        }
        try app.ensureNotDisturbing()
        let written = axSet(area, kAXValueAttribute, prompt as CFString)
        pause(0.18)
        guard written, composerText(app) == prompt else {
            let note = withdrawNote(app, prompt: prompt)
            throw DriverError("INJECT_MISMATCH", "提示词没有完整写入 Gemini.app 输入框，消息没有发送。\(note)")
        }

        var found: AXUIElement?
        waitUntil(timeout: 2.5) {
            found = app.window()?.enabledSendButton()
            return found != nil
        }
        guard let button = found else {
            let note = withdrawNote(app, prompt: prompt)
            throw DriverError("SEND_UNAVAILABLE", "发送按钮不可用，消息没有发送。\(note)")
        }
        // 按下前最后核对一次：用户没有插手、内容没变、仍在目标会话
        if isUserActivelyUsingGemini() || composerText(app) != prompt {
            withdraw(app, prompt: prompt)
            throw DriverError.userTyping
        }
        guard try targetIsCorrect(app.requireWindow()) else {
            let note = withdrawNote(app, prompt: prompt)
            throw DriverError("TARGET_CHANGED", "发送前无法确认仍在目标会话，消息没有发送。\(note)")
        }

        let status = axPress(button)
        let accepted = waitUntil(timeout: 2.5) {
            guard let window = app.window() else { return false }
            if window.activeStopButton() != nil { return true }
            // 读取失败不代表输入框已清空，不能据此认定送达
            guard let text = composerText(app) else { return false }
            return text != prompt
        }
        if accepted { return }
        withdraw(app, prompt: prompt)
        if status == .success || status == .cannotComplete {
            throw DriverError("SEND_RESULT_UNKNOWN", "已按下发送，但没能确认是否送达，请先查看 Gemini.app，不要直接重发。")
        }
        throw DriverError("SEND_FAILED", "按下发送按钮失败，消息没有发送。")
    }

    /// 输入框原文；找不到输入框或读取失败时为 nil
    private static func composerText(_ app: GeminiApp) -> String? {
        guard let area = app.window()?.composer() else { return nil }
        return GeminiWindow.text(of: area)
    }

    private static func withdrawNote(_ app: GeminiApp, prompt: String) -> String {
        withdraw(app, prompt: prompt) ? "已撤回写入的内容。" : "输入框里的内容无法确认来源，没有清空，请自行查看。"
    }

    /// 撤回自己写入的内容，返回输入框里是否已不再有它。
    /// 只清除能证明是本次写入的部分；读不出来或对不上的一律保留，那可能是用户刚写的草稿
    @discardableResult
    private static func withdraw(_ app: GeminiApp, prompt: String) -> Bool {
        guard let window = app.window(), let area = window.composer(),
              let current = GeminiWindow.text(of: area) else { return false }
        if let range = current.range(of: prompt) {
            // 用户恰好同时输入时只移除提示词，保留用户的字
            return axSet(area, kAXValueAttribute, current.replacingCharacters(in: range, with: "") as CFString)
        }
        if window.draft()?.isEmpty == true { return true }

        // 输入框可能改写空白字符，忽略空白后再比较
        let injected = Transcript.compact(prompt)
        let remaining = Transcript.compact(current)
        // 用户正在输入时，几个字也可能碰巧是提示词的中间片段，此时只认开头一致
        let isOurs = injected.hasPrefix(remaining) || (!isUserActivelyUsingGemini() && injected.contains(remaining))
        guard isOurs else { return false }
        return axSet(area, kAXValueAttribute, "" as CFString)
    }
}
