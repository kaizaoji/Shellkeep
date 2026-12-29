// 从主聊天区提取对话文本：按从上到下的顺序分轮，保留代码与段落原貌，不做任何按行去重。

import ApplicationServices
import Foundation

struct TextFragment {
    let text: String
    let frame: CGRect
    let group: Int
}

struct Transcript {
    /// 聊天区的一个直接子节点。不同布局下它可能是整轮对话，也可能只是一个段落
    private struct Group {
        var fragments: [TextFragment] = []
        var endsResponse = false
        var isBareText = false
    }

    private let groups: [Group]
    private let turns: [[TextFragment]]

    var turnCount: Int { turns.count }
    var lastText: String { turns.last.map(Self.render) ?? "" }
    var isEmpty: Bool { turns.isEmpty }
    /// 出现过「好 / 不好 / 重新生成」等回答操作按钮，说明这里已经有历史回答
    var hasFinishedResponse: Bool { groups.contains(where: \.endsResponse) }

    init(_ window: GeminiWindow) {
        let composer = window.composer()
        guard let area = Self.messageArea(window, composer: composer) else {
            groups = []
            turns = []
            return
        }
        let allNodes = Self.messageNodes(in: area)
        // 超长历史对话只解析底部最近 60 个直接消息节点，防止几百轮长对话每次轮询耗时数秒
        let recentNodes = allNodes.count > 60 ? Array(allNodes.suffix(60)) : allNodes
        var collected: [Group] = []
        for child in recentNodes {
            var group = Group()
            group.isBareText = Self.textRoles.contains(axString(child, kAXRoleAttribute))
            Self.collect(child, composer: composer, group: collected.count, depth: 0, into: &group)
            collected.append(group)
        }
        groups = collected
        turns = Self.splitTurns(collected)
    }

    // MARK: 定位聊天区

    private static let textRoles: Set<String> = ["AXStaticText", "AXHeading", "AXTextArea"]
    private static let skippedRoles: Set<String> = [
        "AXOutline", "AXMenu", "AXMenuButton", "AXPopUpButton", "AXScrollBar", "AXToolbar", "AXTextField", "AXImage",
    ]

    static func messageArea(_ window: GeminiWindow, composer: AXUIElement?) -> AXUIElement? {
        // 只取正文区浅层最外层滚动区（深度 1~4）：代码块自带的横向滚动区嵌在消息深层，浅层扫描既快又不会误中代码块
        let areas = axFindAll(window.content, maxDepth: 4, skipping: ["AXOutline", "AXMenu"], where: {
            $0.role == "AXScrollArea"
        }).map(\.element)
        func size(_ element: AXUIElement) -> CGFloat {
            let frame = axFrame(element)
            return frame.width * frame.height
        }
        let withoutComposer = areas.filter { area in
            guard let composer else { return true }
            return axFind(area, maxDepth: 4, where: { CFEqual($0.element, composer) }) == nil
        }
        if let best = withoutComposer.max(by: { size($0) < size($1) }) { return best }
        // 仅剩输入框自己的小滚动区时说明没有聊天内容；整页共用一个滚动区时则照常使用
        return areas.first { area in
            guard let composer else { return true }
            return axFrame(area).height > axFrame(composer).height + 120
        }
    }

    /// 穿过只有一个子节点的包装层，找到真正并列排布消息的那一层，并按视觉位置从上到下排序
    private static func messageNodes(in area: AXUIElement) -> [AXUIElement] {
        var nodes = axChildren(area).filter { axString($0, kAXRoleAttribute) != "AXScrollBar" }
        for _ in 0..<12 {
            guard nodes.count == 1, !textRoles.contains(axString(nodes[0], kAXRoleAttribute)) else { break }
            let inner = axChildren(nodes[0])
            if inner.isEmpty { break }
            nodes = inner
        }
        var positioned: [(offset: Int, top: CGFloat, element: AXUIElement)] = []
        positioned.reserveCapacity(nodes.count)
        for (idx, el) in nodes.enumerated() {
            positioned.append((offset: idx, top: axFrame(el).minY, element: el))
        }
        positioned.sort { lhs, rhs in
            lhs.top == rhs.top ? lhs.offset < rhs.offset : lhs.top < rhs.top
        }
        return positioned.map { $0.element }
    }

    // MARK: 收集文本

    private static func collect(
        _ element: AXUIElement, composer: AXUIElement?, group index: Int, depth: Int, into group: inout Group
    ) {
        if let composer, CFEqual(element, composer) { return }
        let node = AXNode(element)
        if skippedRoles.contains(node.role) { return }
        if node.role == "AXButton" {
            if isResponseAction(node) { group.endsResponse = true }
            return
        }
        let children = textRoles.contains(node.role) ? [] : axChildren(element)
        // 合并朗读的消息只在容器自身的描述里有文字，没有可遍历的子节点
        if textRoles.contains(node.role) || (children.isEmpty && ["AXGroup", "AXLink"].contains(node.role)) {
            let value = axValue(element, kAXValueAttribute) as? String ?? ""
            let text = [value, node.label, node.title].first { !isBlank($0) } ?? ""
            if !text.isEmpty && !isChrome(text) {
                group.fragments.append(TextFragment(text: text, frame: axFrame(element), group: index))
                return
            }
            if node.role != "AXHeading" { return }
        }
        guard depth < 30 else { return }
        for child in node.role == "AXHeading" ? axChildren(element) : children {
            collect(child, composer: composer, group: index, depth: depth + 1, into: &group)
        }
    }

    private static func isBlank(_ text: String) -> Bool {
        text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
    }

    private static func isChrome(_ text: String) -> Bool {
        let lower = text.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if ["复制", "复制代码", "copy", "copy code", "显示思路", "show thinking"].contains(lower) { return true }
        return lower.count <= 80 && ["gemini 可能会犯错", "gemini can make mistakes"].contains { lower.contains($0) }
    }

    /// 只认回答独有的操作；「复制」在提问气泡和代码块上也有，不能用来判断一轮回答结束
    private static func isResponseAction(_ node: AXNode) -> Bool {
        if node.isNamed(["好", "不好", "赞", "踩", "good response", "bad response", "重新生成", "regenerate", "重做", "redo"]) {
            return true
        }
        return node.identifier.lowercased().contains("thumb")
    }

    // MARK: 分轮

    private static func splitTurns(_ groups: [Group]) -> [[TextFragment]] {
        let closing = groups.filter(\.endsResponse)
        // 操作按钮和正文在同一个子节点里，或全部子节点都是容器：一个子节点就是一轮
        let oneGroupPerTurn = closing.isEmpty
            ? !groups.contains(where: \.isBareText)
            : closing.contains { !$0.fragments.isEmpty }
        if oneGroupPerTurn { return groups.map(\.fragments).filter { !$0.isEmpty } }

        // 扁平布局：段落直接并列，用回答末尾的操作按钮切分
        var turns: [[TextFragment]] = []
        var current: [TextFragment] = []
        for group in groups {
            current += group.fragments
            if group.endsResponse && !current.isEmpty {
                turns.append(current)
                current = []
            }
        }
        if !current.isEmpty { turns.append(current) }
        return turns
    }

    // MARK: 回答提取

    /// 紧随该提问气泡的那一条回答。气泡已在但还没有回答时返回空串；
    /// 找不到气泡时返回 nil，调用方不得改用 lastText，否则会把提问或旧回答当成新回复
    func reply(toPrompt prompt: String) -> String? {
        let fragments = groups.flatMap(\.fragments)
        guard let start = Self.replyStart(fragments, prompt: prompt, groups: groups) else { return nil }
        // 到这条回答的操作按钮为止，不把用户之后的追问和回答一起带走
        let bubble = fragments[start - 1].group
        var lastGroup = groups.count - 1
        for index in bubble..<groups.count where groups[index].endsResponse {
            lastGroup = index
            break
        }
        var answer: [TextFragment] = []
        for fragment in fragments[start...] where fragment.group <= lastGroup {
            answer.append(fragment)
        }
        return Self.render(answer)
    }

    /// 核对提问时使用的长度，与 core/gemini_app_bridge.py 的 PROMPT_PREFIX_CHARS 一致
    static let promptMatchLength = 400

    func contains(prompt: String) -> Bool {
        Self.replyStart(groups.flatMap(\.fragments), prompt: prompt, groups: groups) != nil
    }

    private static func replyStart(_ fragments: [TextFragment], prompt: String, groups: [Group]) -> Int? {
        let target = compact(prompt)
        guard !target.isEmpty else { return nil }
        let pieces = fragments.map { compact($0.text) }

        /// 从 index 开始连续拼接，返回提问气泡结束后的下标
        func matchEnd(from index: Int) -> Int? {
            var joined = ""
            for position in index..<pieces.count {
                joined += pieces[position]
                if joined == target { return position + 1 }
                if joined.hasPrefix(target) {
                    // 短提问必须完全一致，否则「你好」会误中以「你好」开头的回答
                    return target.count >= 40 ? position + 1 : nil
                }
                if !target.hasPrefix(joined) {
                    // 气泡被界面折叠时末尾是省略号
                    let visible = joined.hasSuffix("…") ? String(joined.dropLast()) : ""
                    return visible.count >= 24 && target.hasPrefix(visible) ? position + 1 : nil
                }
            }
            return nil
        }

        let matches = pieces.indices.compactMap { index in matchEnd(from: index).map { (start: index, end: $0) } }
        guard var match = matches.last else { return nil }
        // 两个完全相同的内容紧挨着：前一个是提问，后一个是原样复述的回答
        if match.end == fragments.count, let previous = matches.dropLast().last, previous.end == match.start {
            match = previous
        }
        // 传入的可能只是提问开头，同一气泡剩下的段落也要跳过；该节点同时含有回答时除外
        let bubble = fragments[match.end - 1].group
        var end = match.end
        if !groups[bubble].endsResponse, fragments.last?.group != bubble {
            while end < fragments.count, fragments[end].group == bubble { end += 1 }
        }
        return end
    }

    static func compact(_ text: String) -> String {
        let ignored = CharacterSet.whitespacesAndNewlines.union(CharacterSet(charactersIn: "\u{200B}\u{FEFF}"))
        return String(String.UnicodeScalarView(text.unicodeScalars.filter { !ignored.contains($0) }))
    }

    /// 拼接片段：同一行的直接相连，段落之间留空行，片段内部的换行和缩进原样保留
    private static func render(_ fragments: [TextFragment]) -> String {
        var output = ""
        var previous: TextFragment?
        for fragment in fragments {
            if let last = previous { output += separator(last, fragment) }
            output += fragment.text
            previous = fragment
        }
        return output.trimmingCharacters(in: .newlines)
    }

    private static func separator(_ first: TextFragment, _ second: TextFragment) -> String {
        guard first.frame.height > 0, second.frame.height > 0 else { return "\n" }
        let sameLine = abs(first.frame.midY - second.frame.midY) < min(first.frame.height, second.frame.height) / 2
        if sameLine {
            let left = first.text.last, right = second.text.first
            let isMarker = first.text.count <= 3
            let bothWords = left?.isASCII == true && right?.isASCII == true
                && (left?.isLetter == true || left?.isNumber == true)
                && (right?.isLetter == true || right?.isNumber == true)
            return isMarker || bothWords ? " " : ""
        }
        return second.frame.minY - first.frame.maxY > 10 ? "\n\n" : "\n"
    }
}

extension GeminiWindow {
    /// 长对话按需渲染，先滚到底部才能读到最新一轮
    func scrollTranscriptToEnd() {
        guard let area = Transcript.messageArea(self, composer: composer()),
              let bar = axElement(area, kAXVerticalScrollBarAttribute),
              let position = scrollPosition(bar), position < 0.999 else { return }
        setScroll(bar, to: 1)
        pause(0.15)
    }
}
