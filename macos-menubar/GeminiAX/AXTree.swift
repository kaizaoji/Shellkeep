// Gemini.app 无障碍树的读取与定位：窗口、侧栏、输入框、按钮、菜单栏。
// 定位标识（sidebar.conversation.* / send_button / stop_button 等）的经验来自 AgyMate / GeminiDock（MIT），在此致谢。

import AppKit
import ApplicationServices
import Foundation

// MARK: - 基础读写

func axValue(_ element: AXUIElement, _ name: String) -> AnyObject? {
    var value: AnyObject?
    return AXUIElementCopyAttributeValue(element, name as CFString, &value) == .success ? value : nil
}

func axString(_ element: AXUIElement, _ name: String) -> String {
    axValue(element, name) as? String ?? ""
}

func axBool(_ element: AXUIElement, _ name: String) -> Bool? {
    (axValue(element, name) as? NSNumber)?.boolValue
}

func axElement(_ element: AXUIElement, _ name: String) -> AXUIElement? {
    guard let value = axValue(element, name), CFGetTypeID(value) == AXUIElementGetTypeID() else { return nil }
    return (value as! AXUIElement)
}

func axChildren(_ element: AXUIElement) -> [AXUIElement] {
    axValue(element, kAXChildrenAttribute) as? [AXUIElement] ?? []
}

func axFrame(_ element: AXUIElement) -> CGRect {
    var origin = CGPoint.zero
    var size = CGSize.zero
    guard let position = axValue(element, kAXPositionAttribute),
          let extent = axValue(element, kAXSizeAttribute),
          CFGetTypeID(position) == AXValueGetTypeID(),
          CFGetTypeID(extent) == AXValueGetTypeID(),
          AXValueGetValue(position as! AXValue, .cgPoint, &origin),
          AXValueGetValue(extent as! AXValue, .cgSize, &size) else { return .zero }
    return CGRect(origin: origin, size: size)
}

@discardableResult
func axPress(_ element: AXUIElement) -> AXError {
    AXUIElementPerformAction(element, kAXPressAction as CFString)
}

@discardableResult
func axSet(_ element: AXUIElement, _ name: String, _ value: CFTypeRef) -> Bool {
    AXUIElementSetAttributeValue(element, name as CFString, value) == .success
}

private let nodeAttributes: CFArray = [
    kAXRoleAttribute, "AXIdentifier", kAXTitleAttribute, kAXDescriptionAttribute, kAXHelpAttribute,
] as CFArray

/// 一次跨进程调用取齐常用属性，长对话遍历时比逐个读取快得多
struct AXNode {
    let element: AXUIElement
    let role: String
    let identifier: String
    let title: String
    let label: String
    let help: String

    init(_ element: AXUIElement) {
        self.element = element
        var values: CFArray?
        let status = AXUIElementCopyMultipleAttributeValues(
            element, nodeAttributes, AXCopyMultipleAttributeOptions(rawValue: 0), &values
        )
        let list = status == .success ? (values as? [AnyObject] ?? []) : []
        // 不支持的属性会以错误值占位，转换成字符串失败即为空
        func text(_ index: Int) -> String { index < list.count ? (list[index] as? String ?? "") : "" }
        role = text(0)
        identifier = text(1)
        title = text(2)
        label = text(3)
        help = text(4)
    }

    /// 标题与描述的小写去空白形式，用于按钮和菜单项的精确匹配
    var names: [String] {
        [title, label].map { $0.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() }.filter { !$0.isEmpty }
    }

    func isNamed(_ candidates: Set<String>) -> Bool { names.contains(where: candidates.contains) }
}

func axFind(
    _ root: AXUIElement,
    maxDepth: Int,
    skipping skippedRoles: Set<String> = [],
    where matches: (AXNode) -> Bool
) -> AXNode? {
    let node = AXNode(root)
    if skippedRoles.contains(node.role) { return nil }
    if matches(node) { return node }
    guard maxDepth > 0 else { return nil }
    for child in axChildren(root) {
        if let hit = axFind(child, maxDepth: maxDepth - 1, skipping: skippedRoles, where: matches) { return hit }
    }
    return nil
}

/// 收集全部匹配节点；命中后不再深入该节点内部
func axFindAll(
    _ root: AXUIElement,
    maxDepth: Int,
    skipping skippedRoles: Set<String> = [],
    where matches: (AXNode) -> Bool
) -> [AXNode] {
    let node = AXNode(root)
    if skippedRoles.contains(node.role) { return [] }
    if matches(node) { return [node] }
    guard maxDepth > 0 else { return [] }
    return axChildren(root).flatMap {
        axFindAll($0, maxDepth: maxDepth - 1, skipping: skippedRoles, where: matches)
    }
}

// MARK: - 应用与窗口

struct SidebarRow {
    let id: String
    let label: String
    let element: AXUIElement

    var isBusy: Bool {
        let lower = label.lowercased()
        return ["进行中", "正在", "in progress", "running"].contains { lower.contains($0) }
    }

    /// 选中状态可能落在按钮本身，也可能落在外层的行或单元格上
    var isSelected: Bool {
        if axBool(element, kAXSelectedAttribute) == true { return true }
        if let value = axValue(element, kAXValueAttribute) {
            if (value as? NSNumber)?.boolValue == true || value as? String == "1" { return true }
        }
        var current = element
        for _ in 0..<3 {
            guard let parent = axElement(current, kAXParentAttribute) else { return false }
            let role = axString(parent, kAXRoleAttribute)
            if role == "AXOutline" || role == "AXScrollArea" { return false }
            if axBool(parent, kAXSelectedAttribute) == true { return true }
            current = parent
        }
        return false
    }
}

struct GeminiApp {
    let process: NSRunningApplication
    let element: AXUIElement

    private init(_ process: NSRunningApplication) {
        self.process = process
        element = AXUIElementCreateApplication(process.processIdentifier)
    }

    static func running() -> GeminiApp? {
        NSRunningApplication.runningApplications(withBundleIdentifier: geminiBundleID)
            .first { !$0.isTerminated }
            .map(GeminiApp.init)
    }

    static func installedURL() -> URL? {
        if let url = NSWorkspace.shared.urlForApplication(withBundleIdentifier: geminiBundleID) { return url }
        let fallback = "/Applications/Gemini.app"
        return FileManager.default.fileExists(atPath: fallback) ? URL(fileURLWithPath: fallback) : nil
    }

    /// 取得可操作的 Gemini：必要时后台启动，全程不激活、不抬升窗口
    static func ready(launchIfNeeded: Bool) throws -> GeminiApp {
        guard AXIsProcessTrusted() else {
            throw DriverError("AX_NOT_TRUSTED", "缺少辅助功能权限，请在「系统设置 → 隐私与安全性 → 辅助功能」中允许 ShellKeep。")
        }
        if let app = running() {
            if app.mainWindow() == nil { try app.openWindowInBackground() }
            return app
        }
        guard installedURL() != nil else {
            throw DriverError("GEMINI_NOT_INSTALLED", "没有找到 Gemini.app，请先安装。")
        }
        guard launchIfNeeded else {
            throw DriverError("GEMINI_NOT_RUNNING", "Gemini.app 没有运行。")
        }
        let opener = Process()
        opener.executableURL = URL(fileURLWithPath: "/usr/bin/open")
        opener.arguments = ["-g", "-j", "-b", geminiBundleID]
        opener.standardInput = FileHandle.nullDevice
        opener.standardOutput = FileHandle.nullDevice
        opener.standardError = FileHandle.nullDevice
        do {
            try opener.run()
        } catch {
            throw DriverError("LAUNCH_FAILED", "无法在后台启动 Gemini.app。")
        }
        waitUntil(timeout: 12, interval: 0.25) { running()?.mainWindow() != nil }
        guard let app = running() else {
            throw DriverError("LAUNCH_FAILED", "Gemini.app 后台启动超时。")
        }
        if app.mainWindow() == nil { try app.openWindowInBackground() }
        // 冷启动时窗口先出现、输入框后渲染
        waitUntil(timeout: 5, interval: 0.15) { app.window()?.composer() != nil }
        return app
    }

    func windows() -> [AXUIElement] {
        axValue(element, kAXWindowsAttribute) as? [AXUIElement] ?? []
    }

    /// 最小化或隐藏的窗口同样能读到，不需要恢复显示
    func mainWindow() -> AXUIElement? {
        let candidates = windows().filter {
            let node = AXNode($0)
            guard node.identifier != "open-panel",
                  axString($0, kAXSubroleAttribute) == kAXStandardWindowSubrole else { return false }
            let height = axFrame($0).height
            return height == 0 || height >= 200
        }
        return candidates.first { axString($0, kAXTitleAttribute).hasPrefix("Gemini") } ?? candidates.first
    }

    func window() -> GeminiWindow? { mainWindow().map(GeminiWindow.init) }

    func requireWindow() throws -> GeminiWindow {
        guard let window = window() else {
            throw DriverError("WINDOW_UNAVAILABLE", "读取不到 Gemini.app 的主窗口，请先打开它的窗口再试。")
        }
        return window
    }

    func menuBarItem(named names: Set<String>, inMenu menus: Set<String>? = nil) -> AXUIElement? {
        guard let bar = axElement(element, kAXMenuBarAttribute) else { return nil }
        for menu in axChildren(bar) {
            if let menus, !AXNode(menu).isNamed(menus) { continue }
            if let item = axFind(menu, maxDepth: 4, where: { $0.role == "AXMenuItem" && $0.isNamed(names) }) {
                return item.element
            }
        }
        return nil
    }

    private func openWindowInBackground() throws {
        let unavailable = DriverError("WINDOW_UNAVAILABLE", "Gemini.app 正在运行但没有打开窗口，且无法在后台新建，请手动打开窗口后再试。")
        // 用户正停在 Gemini 前台时不替他开窗
        guard frontmostApplication()?.bundleIdentifier != geminiBundleID,
              let item = menuBarItem(named: ["new window", "新建窗口"], inMenu: ["file", "文件"]),
              axPress(item) == .success,
              waitUntil(timeout: 4, interval: 0.12, { mainWindow() != nil }) else { throw unavailable }
    }

    /// 当前打开的弹窗：删除确认等。可能挂在主窗口内，也可能是独立窗口
    func openDialog() -> AXUIElement? {
        let dialogRoles: Set<String> = ["AXSheet", "AXDialog"]
        let dialogSubroles: Set<String> = [kAXDialogSubrole, kAXSystemDialogSubrole]
        for window in windows() {
            if dialogSubroles.contains(axString(window, kAXSubroleAttribute)) { return window }
            if let sheet = axFind(window, maxDepth: 4, skipping: ["AXOutline"], where: { dialogRoles.contains($0.role) }) {
                return sheet.element
            }
        }
        return nil
    }
}

// MARK: - 主窗口分区与控件

struct GeminiWindow {
    let element: AXUIElement
    let sidebar: AXUIElement?
    let content: AXUIElement

    init(_ window: AXUIElement) {
        element = window
        let split = axFind(window, maxDepth: 5, where: { $0.role == "AXSplitGroup" })
        // 子节点里夹着分割条，要剔除；右侧可能还有画布等附加栏，不能简单取最后一个当正文
        let panes = split.map { axChildren($0.element).filter { axString($0, kAXRoleAttribute) != "AXSplitter" } } ?? []
        let sidebarIndex = panes.firstIndex {
            axFind($0, maxDepth: 10, where: {
                $0.role == "AXOutline" || $0.identifier.hasPrefix(conversationPrefix)
            }) != nil
        }
        sidebar = sidebarIndex.map { panes[$0] }
        let others = panes.enumerated().filter { $0.offset != sidebarIndex }.map(\.element)
        content = others.first {
            axFind($0, maxDepth: 6, skipping: ["AXOutline"], where: { $0.role == "AXTextArea" }) != nil
        } ?? others.last ?? window
    }

    // MARK: 输入区

    /// 主聊天输入框：位于正文区顶部浅层子项（如 content/0/0），按子项逐个用 axFind 命中可写 AXTextArea 即停，绝不遍历长消息历史滚动区
    func composer() -> AXUIElement? {
        func isWritableComposer(_ node: AXNode) -> Bool {
            guard node.role == "AXTextArea" else { return false }
            var settable = DarwinBoolean(false)
            let status = AXUIElementIsAttributeSettable(node.element, kAXValueAttribute as CFString, &settable)
            return status == .success && settable.boolValue && axBool(node.element, kAXEnabledAttribute) != false
        }
        // 1) 优先跳过高度明显属于聊天记录列表的大滚动区，逐个直接子节点快速查找（命中即返，耗时 ~2ms）
        let topChildren = axChildren(content)
        for child in topChildren {
            if axString(child, kAXRoleAttribute) == "AXScrollArea" && axFrame(child).height > 260 {
                continue
            }
            if let hit = axFind(child, maxDepth: 4, skipping: ["AXOutline", "AXMenu"], where: isWritableComposer) {
                return hit.element
            }
        }
        // 2) 兜底：若窗口极矮或布局变化导致输入框所在滚动区也被跳过，允许在浅层（maxDepth: 3）检查全部子节点
        for child in topChildren {
            if let hit = axFind(child, maxDepth: 3, skipping: ["AXOutline", "AXMenu"], where: isWritableComposer) {
                return hit.element
            }
        }
        return axFind(content, maxDepth: 8, skipping: ["AXOutline", "AXMenu"], where: isWritableComposer)?.element
    }

    /// 输入框原文。读取失败返回 nil，不能和「确实为空」混为一谈，否则会覆盖用户的草稿
    static func text(of area: AXUIElement) -> String? {
        var value: AnyObject?
        let status = AXUIElementCopyAttributeValue(area, kAXValueAttribute as CFString, &value)
        if status == .noValue { return "" }
        guard status == .success else { return nil }
        if let text = value as? String { return text }
        return (value as? NSAttributedString)?.string
    }

    /// 输入框里用户真正写下的内容；占位提示不算。没有输入框时为空串，输入框读取失败时为 nil
    func draft() -> String? {
        guard let area = composer() else { return "" }
        guard let raw = Self.text(of: area) else { return nil }
        let ignorable = CharacterSet.whitespacesAndNewlines.union(CharacterSet(charactersIn: "\u{200B}\u{FEFF}\u{FFFC}"))
        let text = raw.trimmingCharacters(in: ignorable)
        if text.isEmpty { return "" }
        let placeholders = [
            axString(area, kAXPlaceholderValueAttribute), axString(area, kAXDescriptionAttribute),
            "问问 Gemini", "Ask Gemini", "分配任务", "接下来做什么", "What's next", "Assign a task",
        ].map { $0.trimmingCharacters(in: ignorable) }
        return placeholders.contains(text) ? "" : text
    }

    private func button(id: String, names: Set<String>) -> AXUIElement? {
        // 发送 / 停止按钮与聊天滚动区并列在正文区浅层，跳过 AXScrollArea 可避免空查时遍历几百轮历史消息
        let fastSkipped: Set<String> = ["AXOutline", "AXMenu", "AXTextArea", "AXScrollArea"]
        if let hit = axFind(content, maxDepth: 6, skipping: fastSkipped, where: { $0.identifier == id || ($0.role == "AXButton" && $0.isNamed(names)) }) {
            return hit.element
        }
        let fallbackSkipped: Set<String> = ["AXOutline", "AXMenu", "AXTextArea"]
        return axFind(content, maxDepth: 6, skipping: fallbackSkipped, where: {
            $0.identifier == id || ($0.role == "AXButton" && $0.isNamed(names))
        })?.element
    }

    func enabledSendButton() -> AXUIElement? {
        button(id: "send_button", names: ["发送", "发送消息", "send", "send message"])
            .flatMap { axBool($0, kAXEnabledAttribute) == true ? $0 : nil }
    }

    func activeStopButton() -> AXUIElement? {
        button(id: "stop_button", names: ["停止生成", "停止回答", "stop generating", "stop response"])
            .flatMap { axBool($0, kAXEnabledAttribute) != false ? $0 : nil }
    }

    // MARK: 侧栏

    func sidebarRows() -> [SidebarRow] {
        axFindAll(sidebar ?? element, maxDepth: 16, skipping: ["AXMenu", "AXScrollBar"], where: { $0.role == "AXButton" })
            .filter { $0.identifier.hasPrefix(conversationPrefix) }
            .map { SidebarRow(id: $0.identifier, label: $0.label, element: $0.element) }
    }

    func row(_ id: String) -> SidebarRow? {
        axFind(sidebar ?? element, maxDepth: 16, skipping: ["AXMenu", "AXScrollBar"], where: {
            $0.role == "AXButton" && $0.identifier == id
        }).map { SidebarRow(id: $0.identifier, label: $0.label, element: $0.element) }
    }

    func selectedConversationID() -> String { sidebarRows().first(where: \.isSelected)?.id ?? "" }

    func sidebarScrollBar() -> AXUIElement? {
        guard let sidebar,
              let area = axFind(sidebar, maxDepth: 6, where: { $0.role == "AXScrollArea" }) else { return nil }
        return axElement(area.element, kAXVerticalScrollBarAttribute)
    }
}

func scrollPosition(_ bar: AXUIElement) -> Double? {
    (axValue(bar, kAXValueAttribute) as? NSNumber)?.doubleValue
}

@discardableResult
func setScroll(_ bar: AXUIElement, to position: Double) -> Bool {
    axSet(bar, kAXValueAttribute, NSNumber(value: min(1, max(0, position))))
}

extension GeminiApp {
    /// 需要定位会话时才展开侧栏；读不到侧栏就报错，绝不拿空列表当「没有会话」
    func requireSidebar() throws {
        if try requireWindow().sidebar != nil { return }
        let toggle = try axFind(requireWindow().element, maxDepth: 12, skipping: ["AXTextArea"], where: {
            $0.identifier == "sidebar_toggle"
        })
        if let toggle {
            axPress(toggle.element)
            if waitUntil(timeout: 2.5, { window()?.sidebar != nil }) { return }
        }
        throw DriverError("SIDEBAR_UNAVAILABLE", "读取不到 Gemini.app 的会话侧栏，已停止操作。")
    }

    func scrollSidebarToTop() {
        guard let bar = window()?.sidebarScrollBar(), let position = scrollPosition(bar), position > 0.001 else { return }
        setScroll(bar, to: 0)
        pause(0.15)
    }

    /// 查找会话行；不在当前可见范围时分段滚动侧栏，找不到则还原滚动位置
    func locateRow(_ id: String) throws -> SidebarRow? {
        try requireSidebar()
        if let row = window()?.row(id) { return row }
        guard let bar = window()?.sidebarScrollBar(), let original = scrollPosition(bar) else { return nil }
        let step = 0.06
        for position in stride(from: 0.0, through: 1.0 + step, by: step) {
            guard let current = window()?.sidebarScrollBar(), setScroll(current, to: position) else { break }
            pause(0.12)
            if let row = window()?.row(id) { return row }
        }
        if let current = window()?.sidebarScrollBar() { setScroll(current, to: original) }
        return nil
    }

    /// 用户正在操作、留有草稿，或读不出有没有草稿时，一律不动界面
    func ensureNotDisturbing() throws {
        if isUserActivelyUsingGemini() { throw DriverError.userTyping }
        guard let draft = try requireWindow().draft() else {
            throw DriverError("COMPOSER_UNREADABLE", "读取不到 Gemini.app 输入框的内容，无法确认有没有未发送的草稿，已停止操作。")
        }
        if !draft.isEmpty { throw DriverError.userTyping }
    }

    /// 切到指定会话并确认已选中；输入框里有草稿时不切走。
    /// `allowUnreadableSelection` 只给「只读且另有提问内容可核对」的场景用，发送前绝不能放宽
    func select(_ id: String, allowUnreadableSelection: Bool = false) throws {
        guard let row = try locateRow(id) else {
            throw DriverError("CONVERSATION_NOT_FOUND", "在 Gemini.app 侧栏里没有找到这个会话，可能已被删除。")
        }
        if row.isSelected { return }
        try ensureNotDisturbing()

        let status = axPress(row.element)
        let selected = waitUntil(timeout: 3) {
            guard let window = window(), window.composer() != nil else { return false }
            return window.row(id)?.isSelected == true
        }
        if !selected {
            // 会话本就处于打开状态时按压会返回 -25205；没有别的行被选中只说明「可能」在目标会话
            let current = try requireWindow().selectedConversationID()
            let probablyOpen = status == .attributeUnsupported && current.isEmpty
            guard allowUnreadableSelection && probablyOpen else {
                throw DriverError("SWITCH_FAILED", "没能确认已切换到目标会话，为避免发错对象已停止操作。")
            }
        }
        // 选中状态先变、正文后渲染
        pause(0.2)
    }
}
