# agy-keep

**Keep your Antigravity CLI (`agy`) terminal sessions alive across account switches.**

`agy-keep` 是一个轻量、零外部依赖（仅使用 Python 3.11+ 标准库）的跨终端会话托管与无缝切号工具。当你同时开着多个 `agy` 终端（macOS 自带终端、iTerm2、Ghostty/ighostvt、agux、tmux）时，无需逐个抄写 `conversation_id`、手动退出再粘贴恢复。

## 核心特性

- **跨终端通用**：不依赖 AppleScript 或特定终端 API，所有 macOS 终端天然兼容。
- **同目录多开零串线**：退出前通过 `lsof` 精准读取每个 `agy` 进程锁定的 `presence/<uuid>.lock`，原位恢复各自对话并保留全部启动参数。
- **双模式自动适配**：
  - 检测到本机安装了 **Magpie** 时：自动展示全部账号的 5h / 7d 实时剩余额度、重置倒计时，并支持一键切号或 GUI 切换自动感知。
  - 未安装 Magpie 时（独立模式）：支持跨终端一键暂停 → 官方重新登录 / 升级 `agy` → 全部终端自动原位恢复，并调用官方 `agy usage` 查看当前账号额度。
- **内置本地 Web 控制台**：执行 `agy-keep ui` 启动仅监听 `127.0.0.1` 的本地仪表盘（带一次性随机访问令牌，防跨站访问）。

## 安全与合规边界

- 不代理或转发任何模型请求，所有请求 100% 由官方 `agy` 直连；
- 不修改或注入 `agy` 二进制；
- 不高频轮询私有接口刷额度；
- 状态文件与恢复快照仅存放在 `~/.local/state/agy-switch/`（目录 0700，文件 0600），不含任何凭据或聊天正文。

## 快速上手

```bash
# 1. 安装命令到 ~/.local/bin（agy-wrap、agy-keep、agy-switch）
./install.sh

# 2. 在任意终端以受管方式启动 agy
agy-wrap --dangerously-skip-permissions

# 3. 切号方式 A：默认 GUI 配合模式（暂停 -> Magpie 点新账号 -> 自动全恢复）
agy-keep

# 4. 切号方式 B：打开本地 Web 控制台一键可视化切号
agy-keep ui

# 5. 切号方式 C：终端按剩余额度选号直切
agy-keep --pick
```

## 运行测试

```bash
python3 -m unittest discover -s tests -v
```
