// status / poll_reply / delete 三个子命令。

import AppKit
import ApplicationServices
import Foundation

// MARK: - status

enum Status {
    /// 只读：不启动应用、不展开侧栏、不切换会话；仅当显式传入 prompt_ax=true 时向系统登记并弹出官方辅助功能授权提示
    static func run(_ input: [String: Any] = [:]) -> [String: Any] {
        let url = GeminiApp.installedURL()
        let app = GeminiApp.running()
        let trusted: Bool
        if input.bool("prompt_ax") {
            let key = kAXTrustedCheckOptionPrompt.takeUnretainedValue() as String
            trusted = AXIsProcessTrustedWithOptions([key: true] as CFDictionary)
        } else {
            trusted = AXIsProcessTrusted()
        }
        if trusted {
            AXUIElementSetMessagingTimeout(AXUIElementCreateSystemWide(), 3)
        }
        let window = trusted ? app?.window() : nil
        let comp = window?.composer()
        let rows = window?.sidebarRows() ?? []
        return [
            "ok": true,
            "installed": url != nil,
            "app_path": url?.path ?? "",
            "version": url.flatMap { Bundle(url: $0)?.infoDictionary?["CFBundleShortVersionString"] as? String } ?? "",
            "running": app != nil,
            "pid": Int(app?.process.processIdentifier ?? 0),
            "ax_trusted": trusted,
            "window_count": trusted ? (app?.windows().count ?? 0) : 0,
            "window_ready": window != nil,
            "composer_ready": comp != nil,
            "user_active": trusted ? isUserActivelyUsingGemini() : false,
            "has_unsent_draft": !(window?.draft() ?? "").isEmpty,
            "selected_conv_id": rows.first(where: \.isSelected)?.id ?? "",
            "sidebar_conv_ids": rows.map(\.id),
        ]
    }
}

// MARK: - poll_reply

enum PollReply {
    static func run(_ input: [String: Any]) throws -> [String: Any] {
        let requestedID = input.string("conv_id")
        let baselineCount = input.int("baseline_turn_count")
        let baselineText = input.string("baseline_last_text")
        let prefix = input.string("prompt_prefix")
        let prompt = prefix.isEmpty ? String(input.string("prompt").prefix(Transcript.promptMatchLength)) : prefix

        func waiting(_ id: String, _ extra: [String: Any]) -> [String: Any] {
            let base: [String: Any] = [
                "ok": true, "conv_id": id, "generating": true, "has_new_turn": false,
                "reply_text": "", "turn_count": baselineCount, "prompt_matched": false,
            ]
            return base.merging(extra) { $1 }
        }

        if isUserActivelyUsingGemini() { return waiting(requestedID, ["deferred_user_active": true]) }
        let app = try GeminiApp.ready(launchIfNeeded: false)

        do {
            var id = requestedID
            if id.isEmpty {
                guard let known = input["pre_sidebar_ids"] as? [String] else {
                    throw DriverError("INVALID_INPUT", "缺少会话编号，也没有提供发送前的会话列表。")
                }
                guard !Transcript.compact(prompt).isEmpty else {
                    throw DriverError("INVALID_INPUT", "缺少提问内容，无法确认哪一个新会话属于本次提问。")
                }
                guard let claimed = try claim(app, knownIDs: known, prompt: prompt) else {
                    return waiting("", ["pending_conv_id": true])
                }
                id = claimed
            }
            // 有提问内容可核对时，才容许选中状态读不到
            try app.select(id, allowUnreadableSelection: !prompt.isEmpty)
            return try read(app, id: id, prompt: prompt, baselineCount: baselineCount, baselineText: baselineText)
        } catch let error as DriverError where error.code == DriverError.userTyping.code {
            // 用户留有草稿时不切走，下次再读
            return waiting(requestedID, ["deferred_user_active": true])
        }
    }

    /// 逐个打开新会话核对提问内容，只有一个候选也不例外：它可能是用户自己刚开的
    private static func claim(_ app: GeminiApp, knownIDs: [String], prompt: String) throws -> String? {
        try app.requireSidebar()
        app.scrollSidebarToTop()
        let fresh = PromptDispatch.freshRows(app, knownIDs: knownIDs)
        // 已打开的先看，多数情况下不必切换
        let ordered = fresh.filter { $0.isSelected } + fresh.filter { !$0.isSelected }
        for row in ordered.prefix(6) {
            if isUserActivelyUsingGemini() { throw DriverError.userTyping }
            try app.select(row.id)
            // 切换后正文稍晚才渲染；读到提问时仍须停在这一行
            let matched = waitUntil(timeout: 1.2, interval: 0.15) {
                guard let window = app.window(), Transcript(window).contains(prompt: prompt) else { return false }
                return app.window()?.selectedConversationID() == row.id
            }
            if matched { return row.id }
        }
        // 唯一的候选对不上，多半是本次会话还没出现在侧栏，继续等
        if fresh.count <= 1 { return nil }
        throw DriverError("AMBIGUOUS_CONVERSATION", "同时出现了多个新会话，无法确认哪一个是本次提问，请在 Gemini.app 中查看。")
    }

    private static func read(
        _ app: GeminiApp, id: String, prompt: String, baselineCount: Int, baselineText: String
    ) throws -> [String: Any] {
        try app.requireWindow().scrollTranscriptToEnd()
        // 先读生成状态再读正文：顺序反过来会把半截回答误报成已完成
        let window = try app.requireWindow()
        let generating = window.activeStopButton() != nil || window.row(id)?.isBusy == true
        let transcript = Transcript(window)
        // 读取期间用户可能切到别的会话；选中状态读不到时只能靠提问内容核对
        let selected = app.window()?.selectedConversationID() ?? ""
        let onTarget = selected == id || (selected.isEmpty && !prompt.isEmpty)
        let matchedReply = onTarget && !prompt.isEmpty ? transcript.reply(toPrompt: prompt) : nil
        var promptMatched = matchedReply != nil
        // 只有调用方没给提问内容时才取最后一轮
        var reply = matchedReply ?? (onTarget && prompt.isEmpty ? transcript.lastText : "")

        let compactReply = Transcript.compact(reply)
        let compactBaseline = Transcript.compact(baselineText)
        let changed = compactBaseline.isEmpty || !compactBaseline.hasSuffix(compactReply)
        let hasNewTurn = !compactReply.isEmpty && (transcript.turnCount > baselineCount || changed)
        if !compactReply.isEmpty && !hasNewTurn {
            // 重复发送同样的话时，先匹配到的是上一次的提问和旧回答，本轮气泡还没出现
            promptMatched = false
            reply = ""
        }
        return [
            "ok": true,
            "conv_id": id,
            "generating": generating,
            "has_new_turn": hasNewTurn,
            "reply_text": reply,
            "turn_count": transcript.turnCount,
            "prompt_matched": promptMatched,
        ]
    }
}

// MARK: - delete

enum DeleteConversations {
    /// 右键菜单里只认这两个名称（比较前已转小写）
    private static let menuDeleteNames: Set<String> = ["删除", "删除…", "删除...", "delete", "delete…", "delete..."]
    /// 按钮自身写明了删除
    private static let explicitConfirmNames: Set<String> = [
        "删除", "删除对话", "确认删除", "delete", "delete chat", "delete conversation",
    ]
    /// 通用按钮，只有弹窗的标题或正文写明删除时才能点
    private static let genericConfirmNames: Set<String> = ["确认", "确定", "confirm", "ok"]
    private static let cancelNames: Set<String> = ["取消", "cancel"]

    private enum Outcome {
        case deleted
        case missing
        case skipped(code: String, reason: String)
    }

    /// 白名单校验：只放行 `sidebar.conversation.<字母数字_->`，笔记本等其他行一律拒绝
    static func isDeletable(_ id: String) -> Bool {
        guard id.hasPrefix(conversationPrefix) else { return false }
        let suffix = id.dropFirst(conversationPrefix.count)
        return !suffix.isEmpty && suffix.unicodeScalars.allSatisfy {
            $0.isASCII && ($0.properties.isAlphabetic || ("0"..."9").contains($0) || $0 == "_" || $0 == "-")
        }
    }

    static func run(_ input: [String: Any]) throws -> [String: Any] {
        guard let raw = input["conv_ids"] as? [String], !raw.isEmpty else {
            throw DriverError("INVALID_INPUT", "conv_ids 必须是非空的会话编号数组。")
        }
        var seen = Set<String>()
        let ids = raw.filter { seen.insert($0).inserted }
        var deleted: [String] = []
        var missing: [String] = []
        var skipped: [[String: String]] = []
        var errors: [String: String] = [:]
        for id in ids where !isDeletable(id) { errors[id] = "不是普通会话编号，已拒绝删除。" }
        let allowed = ids.filter(isDeletable)

        if !allowed.isEmpty {
            if isUserActivelyUsingGemini() { throw DriverError.userTyping }
            let app = try GeminiApp.ready(launchIfNeeded: false)
            try app.requireSidebar()
            guard app.openDialog() == nil else {
                throw DriverError("DIALOG_OPEN", "Gemini.app 当前有弹窗未处理，已停止删除。")
            }
            // 侧栏列表可能晚于窗口出现；一行都没有时不能断定会话「已不存在」
            guard waitUntil(timeout: 2.5, { app.window().map { !$0.sidebarRows().isEmpty } ?? false }) else {
                throw DriverError("SIDEBAR_UNAVAILABLE", "读取不到 Gemini.app 侧栏里的会话，已停止删除。")
            }
            for id in allowed {
                do {
                    switch try delete(app, id: id) {
                    case .deleted: deleted.append(id)
                    case .missing: missing.append(id)
                    case .skipped(let code, let reason):
                        skipped.append(["conv_id": id, "code": code, "reason": reason])
                    }
                } catch let error as DriverError {
                    errors[id] = error.message
                }
            }
        }
        return ["ok": true, "deleted": deleted, "missing": missing, "skipped": skipped, "errors": errors]
    }

    private static func delete(_ app: GeminiApp, id: String) throws -> Outcome {
        let busy = Outcome.skipped(code: "CONVERSATION_BUSY", reason: "会话仍在生成回答，本次跳过。")
        let avoided = Outcome.skipped(code: DriverError.userTyping.code, reason: DriverError.userTyping.message)
        if isUserActivelyUsingGemini() { return avoided }
        guard let row = try app.locateRow(id) else { return .missing }
        if row.isBusy { return busy }
        if row.isSelected {
            let window = try app.requireWindow()
            if window.activeStopButton() != nil { return busy }
            // 删掉正打开的会话会连同未发送草稿一起丢失；读不出草稿时同样不删
            guard let draft = window.draft() else {
                throw DriverError("COMPOSER_UNREADABLE", "读取不到输入框内容，无法确认有没有未发送的草稿，没有删除。")
            }
            if !draft.isEmpty { return avoided }
        }

        // 点击前没有任何弹窗，之后出现的才可能是本次删除的确认框
        guard app.openDialog() == nil else {
            throw DriverError("DIALOG_OPEN", "Gemini.app 当前有弹窗未处理，没有删除。")
        }
        guard let item = openDeleteItem(app, row: row) else {
            throw DriverError("DELETE_MENU_UNAVAILABLE", "没能打开这个会话的菜单，或菜单里没有删除项。")
        }
        guard axPress(item) == .success else {
            throw DriverError("DELETE_FAILED", "点击删除项失败。")
        }
        try confirmIfAsked(app, id: id)
        guard waitUntil(timeout: 4, { app.window().map { $0.sidebar != nil && $0.row(id) == nil } ?? false }) else {
            throw DriverError("DELETE_UNCONFIRMED", "已点击删除，但会话仍在侧栏里。")
        }
        return .deleted
    }

    // MARK: 菜单

    private static func openDeleteItem(_ app: GeminiApp, row: SidebarRow) -> AXUIElement? {
        // 每个会话单元格自带编号相同的菜单，能直接读到就不必弹出来
        if let item = ownMenuItem(row) { return item }

        AXUIElementPerformAction(row.element, "AXScrollToVisible" as CFString)
        if let item = trigger(row.element, action: kAXShowMenuAction, app: app, row: row) { return item }

        if let cell = axElement(row.element, kAXParentAttribute),
           let more = axFind(cell, maxDepth: 4, skipping: ["AXMenu"], where: {
               guard ["AXButton", "AXMenuButton"].contains($0.role), !CFEqual($0.element, row.element) else { return false }
               return $0.identifier == "more_button" || $0.isNamed(["更多", "更多选项", "more", "more options"])
           }) {
            return trigger(more.element, action: kAXPressAction, app: app, row: row)
        }
        return nil
    }

    private static func deleteItem(in menu: AXUIElement) -> AXUIElement? {
        axFind(menu, maxDepth: 5, where: { $0.role == "AXMenuItem" && $0.isNamed(menuDeleteNames) })?.element
    }

    private static func ownMenuItem(_ row: SidebarRow) -> AXUIElement? {
        guard let cell = axElement(row.element, kAXParentAttribute) else { return nil }
        for element in axChildren(cell) + axChildren(row.element) {
            let node = AXNode(element)
            if node.role == "AXMenu", node.identifier == row.id, let item = deleteItem(in: element) { return item }
        }
        return nil
    }

    /// 刚弹出的菜单。跳过菜单栏（「编辑」菜单里也有「删除」），并且只认能证明属于目标会话的菜单
    private static func visibleMenuItem(_ app: GeminiApp, row: SidebarRow) -> AXUIElement? {
        for root in axChildren(app.element) {
            let menus = axFindAll(root, maxDepth: 16, skipping: ["AXMenuBar", "AXTextArea"], where: { $0.role == "AXMenu" })
            for menu in menus where belongs(menu, to: row) {
                if let item = deleteItem(in: menu.element) { return item }
            }
        }
        return nil
    }

    /// 菜单编号就是目标会话，或菜单挂在目标会话所在的单元格下
    private static func belongs(_ menu: AXNode, to row: SidebarRow) -> Bool {
        if menu.identifier == row.id { return true }
        if menu.identifier.hasPrefix(conversationPrefix) { return false }
        let cell = axElement(row.element, kAXParentAttribute)
        // 单元格取不到或就是整个列表时，不能拿它当归属依据
        let cellRole = cell.map { axString($0, kAXRoleAttribute) } ?? ""
        let cellIsRow = ["AXCell", "AXRow"].contains(cellRole)
        var current = menu.element
        for _ in 0..<4 {
            guard let parent = axElement(current, kAXParentAttribute) else { return false }
            if CFEqual(parent, row.element) { return true }
            if cellIsRow, let cell, CFEqual(parent, cell) { return true }
            current = parent
        }
        return false
    }

    private final class PendingAction: @unchecked Sendable {
        let element: AXUIElement
        let action: String
        init(_ element: AXUIElement, _ action: String) {
            self.element = element
            self.action = action
        }
    }

    private static func trigger(_ element: AXUIElement, action: String, app: GeminiApp, row: SidebarRow) -> AXUIElement? {
        // 已经开着的菜单不是本次触发的，不能拿来点
        guard visibleMenuItem(app, row: row) == nil else { return nil }
        // 菜单打开期间该调用会一直阻塞，放到后台线程，主线程负责找菜单项
        let pending = PendingAction(element, action)
        DispatchQueue.global(qos: .userInitiated).async {
            AXUIElementPerformAction(pending.element, pending.action as CFString)
        }
        var item: AXUIElement?
        waitUntil(timeout: 1.5, interval: 0.06) {
            item = ownMenuItem(row) ?? visibleMenuItem(app, row: row)
            return item != nil
        }
        return item
    }

    // MARK: 确认弹窗

    private static func confirmIfAsked(_ app: GeminiApp, id: String) throws {
        var found: AXUIElement?
        waitUntil(timeout: 2) {
            found = app.openDialog()
            return found != nil || app.window()?.row(id) == nil
        }
        guard let dialog = found else { return }

        // 弹窗先出现、文字和按钮后渲染
        var confirm: AXUIElement?
        waitUntil(timeout: 1) {
            confirm = confirmButton(in: dialog)
            return confirm != nil
        }
        if let confirm {
            let status = axPress(confirm)
            // 点击后弹窗立即销毁时会返回 cannotComplete，是否删掉由调用方核对侧栏
            if status == .success || status == .cannotComplete { return }
        }
        guard mentionsDeletion(dialog) else {
            throw DriverError("UNEXPECTED_DIALOG", "Gemini.app 弹出了与删除无关的窗口，没有点击任何按钮，请自行处理。")
        }
        if let cancel = button(in: dialog, named: cancelNames) { axPress(cancel) }
        throw DriverError("DELETE_FAILED", "没能点击确认删除按钮，会话没有删除。")
    }

    private static func confirmButton(in dialog: AXUIElement) -> AXUIElement? {
        if let explicit = button(in: dialog, named: explicitConfirmNames) { return explicit }
        return mentionsDeletion(dialog) ? button(in: dialog, named: genericConfirmNames) : nil
    }

    private static func button(in dialog: AXUIElement, named names: Set<String>) -> AXUIElement? {
        axFind(dialog, maxDepth: 10, where: { node in
            guard node.role == "AXButton" else { return false }
            let tag = node.identifier.lowercased().replacingOccurrences(of: "tab_stop_", with: "")
            return node.isNamed(names) || names.contains(tag)
        })?.element
    }

    /// 弹窗的标题、正文或按钮是否写明了删除
    private static func mentionsDeletion(_ dialog: AXUIElement) -> Bool {
        let hit = axFind(dialog, maxDepth: 10, where: { node in
            var texts: [String] = [node.title, node.label]
            if ["AXStaticText", "AXHeading", "AXTextArea"].contains(node.role) {
                texts.append(axString(node.element, kAXValueAttribute))
            }
            for text in texts {
                let lower = text.lowercased()
                if lower.contains("删除") || lower.contains("delete") { return true }
            }
            return false
        })
        return hit != nil
    }
}
