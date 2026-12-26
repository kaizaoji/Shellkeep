<div align="center">

<img src="brand/logo/symbol-ui.svg" alt="ShellKeep Logo" width="84" height="84" />

# ShellKeep

**换壳不换身 —— 切换账号，永不丢失终端上下文。**

*面向 **Antigravity (`agy` / Gemini 反重力)**、**Codex**、**Claude Code**、**Pi** 的零依赖 macOS 跨终端会话托管、原生切号与全终端跨项目 AI 直连总线（`ai_bus.v1`）。*

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Release](https://img.shields.io/github/v/release/kaizaoji/Shellkeep?color=3f6ee8&label=Release)](https://github.com/kaizaoji/Shellkeep/releases/latest)
[![Tests](https://img.shields.io/badge/Tests-109%20Passed-2e9549.svg)](#开发与测试)
[![macOS](https://img.shields.io/badge/macOS-13%2B-111827.svg)](#安装与使用)
[![Python](https://img.shields.io/badge/Python-3.11%2B%20纯标准库-3776AB.svg)](#安装与使用)
[![Website](https://img.shields.io/badge/Website-shellkeep.kaizaoji.com-2563eb.svg)](https://shellkeep.kaizaoji.com)

[English](README.md) · **简体中文** · [官方网站](https://shellkeep.kaizaoji.com) · [下载 macOS DMG](https://github.com/kaizaoji/Shellkeep/releases/latest) · [问题反馈](https://github.com/kaizaoji/Shellkeep/issues)

</div>

---

![ShellKeep 总览工作台](docs/screenshots/dashboard.png)

### 30 秒快速上手

```bash
# 方式一：前往 Releases 下载 ShellKeep-v0.3.6-macOS.dmg 拖入 Applications 启动
# 方式二：直接运行源码脚本（纯 Web 控制台，无需安装 DMG）
git clone https://github.com/kaizaoji/Shellkeep.git && cd Shellkeep
./install.sh && eval "$(shellkeep shell-init)" && shellkeep ui
```

---

## 为什么采用原生方式切号？（降低风控风险）

**核心原理：** ShellKeep 只做官方 CLI 本来就原生支持的操作——**优雅暂停进程 → 切换本地凭据 → 用官方恢复参数原位重启**（`--conversation`、`-i`、`codex resume`、`claude --resume`）。

| 维度 | 常见切号代理 / 补丁方案 | **ShellKeep（原生方式）** |
|---|---|---|
| **模型请求流量** | 走本地代理或第三方网关转发 | **100% 由官方 CLI 直连**，ShellKeep 不经手任何模型流量 |
| **CLI 程序本身** | 对官方二进制打补丁或内存注入 | **完全不修改官方原版程序**（`agy` / `codex` / `claude`） |
| **切号时机** | 请求进行中强行热替换 Token，易损坏会话或触发异常 | **先通过 `SIGUSR1` 让全部受管进程正常暂停**，确认 0 未纳管进程后再切凭据 |
| **额度刷新方式** | 多个账号高频并发扫接口 | **全局串行单账号错峰刷新**，支持按账号独立「自动刷新」开关，耗尽（`0%`）账号自动休眠至重置时间 |
| **上下文恢复** | 自行拼接历史或重放上下文 | 直接调用官方 **`--conversation` / `-i` / `resume`** 参数原位恢复 |

> **免责说明：** 坚持走官方原生 CLI 流程与单账号保守刷新，相比代理转发或补丁方案能显著降低风控风险，但无法承诺账号绝对安全。请始终遵守各平台服务条款。

---

## 支持平台一览

| 平台 | CLI 命令 | 跨终端托管与恢复 | 实时 5h/7d 额度 | 配合 Magpie | 本地 Keychain / API Key | 自动切号 |
|---|---|---|---|---|---|---|
| **Antigravity (`agy` / Gemini)** | `agy` | 原生支持（`presence/*.lock` + `-i` 续跑） | 支持（Gemini + Claude/GPT） | 支持 | 支持 | 支持 |
| **Codex** | `codex` | 原生支持（`codex resume <id>`） | 支持 | 支持 | 支持 | 支持 |
| **Claude Code** | `claude` | 原生支持（`claude --resume <id>`） | 支持 | 支持 | 支持 | 支持 |
| **Pi Coding Agent** | `pi` | 原生支持（`pi --session <id>`） | — | — | — | — |
| **GitHub Copilot** | — | — | 支持 | 支持 | 支持 | — |
| **Kimi** | — | — | — | — | API Key（Keychain） | — |
| **DeepSeek** | — | — | — | — | API Key（Keychain） | — |

---

## 界面预览

### AI 接入（MCP）、全终端跨项目 AI 直连总线（`ai_bus.v1`）与一键定位
内置零依赖 Stdio MCP 服务（`shellkeep mcp`）与内层透明伪终端总线（`WrapPtyBus`），顶栏常驻「AI 接入 + 一键暂停通信」胶囊与 2×2 模式配置弹窗。**Antigravity (`agy`)**、**Claude Code**、**Codex**、**Pi** 无论运行在 **macOS 自带 Terminal、iTerm2、iGhostVT、Ghostty、tmux、WezTerm 还是 Agux** 中，只要定位到目标会话（如 `#K32` / 项目名 / `Agux #12`），即可跨项目、跨终端直接发消息并闭环拿回答复：
- **四档可控权限 + 项目双向屏蔽胶囊**：提供「关闭 / 只读观测 / 仅同项目 / **跨项目全互通**」四档策略，支持一键点击项目胶囊双向屏蔽指定项目，以及首次发送暂扣并在点击「允许」后自动送出。
- **短门铃 + `0600` 信箱 + 双保险回复回传**：完整多行代码与中文（≤ 8 KB）存入本机 `0600` 信箱，终端仅写入单行零 Shell 元字符短门铃并两阶段自动触发回车；支持 `reply_terminal` 主动回传与四大 CLI 会话 JSONL 游标增量自动摘取（人类中途插话立即中止防串台）。
- **内核级防呆与防死循环熔断**：`libproc` 内核前台进程组校验（`pbi_pgid == e_tpgid`）100% 拦截普通 `bash/zsh/fish` 与 `vim/ssh/sudo`（`NOT_AGENT_FOREGROUND`）及未提交草稿（`USER_TYPING`）；服务端强制跳数熔断（`max_hops ≤ 6`、`max_total_msgs ≤ 10`）、`active_chain` 循环死锁检测（`CYCLE_DETECTED`）、顶栏/菜单栏持久化**一键急停**（`BUS_HALTED`），并与 **Agux** 对称双向联邦互通（`v1b.*`）。

![ShellKeep AI 接入（MCP）弹窗](docs/screenshots/ai-mcp.png)

> **使用提示 —— 一句话让跨项目、跨终端 AI 自动协同：**
> 1. 点击顶栏或右下角 **「AI 接入」**，选择 **「跨项目全互通」**，点击对应工具的 **「写入配置」** 并重启终端（无 MCP 的工具如 Pi 可直接运行 `shellkeep msg ask/read/reply/wait`）；
> 2. 直接对当前 AI 说：*「用 shellkeep 向 #K32（或 26gdyd 项目的 AGY）提问核对接口字段，并等它把结果回传给你」*。

### Web 控制台 · 混合账号池与自动切号策略
原生桌面窗口与浏览器 Web 端（`http://127.0.0.1:19527`）共享同一套玻璃态界面。支持将 Magpie 账号与本地 Keychain 独立槽位融合为统一混合池，提供官方一致的小数精度额度、持久化最近刷新时间、逐账号批量刷新进度、按账号独立「自动刷新」开关（`0%`/近零账号自动休眠待重置）、低额度自动切号（`≤5% / ≤10% / ≤20%`）与坏号凭据自动隔离：

![ShellKeep 账号管理与自动切号策略](docs/screenshots/accounts.png)

### macOS 顶部菜单栏下拉弹窗
常驻顶部菜单栏，实时显示受管终端数与当前最低剩余额度；点开即可切换平台、展开/折叠 5h/7d 额度子卡、一键切换备选/自动切号策略、按项目分组定位终端并查看实时分步进度：

<p align="center">
  <img src="docs/screenshots/popover.png" alt="ShellKeep 顶部菜单栏下拉弹窗" width="420" />
</p>

### 运行日志持久化、实时 AI 对话流与会话快捷恢复
每次切号、暂停、恢复、快照与跨项目 AI 总线对话（含跳数徽章、投递通道回执、完整答复与单线程停止开关）均在本地 `0600` 持久化落盘（`run_logs.json` / `bus_mailbox.json`）——多智能体跨端协作全程可追溯，电脑意外重启也能秒级找回全部对话：

![ShellKeep 运行日志与会话恢复](docs/screenshots/logs.png)

---

## 核心能力详解

- **Antigravity (`agy` / Gemini 反重力) 无损切号与项目分组托管**
  - 暂停前通过 `lsof` 精准读取每个终端的 `presence/<uuid>.lock` 会话 ID 与完整启动参数（`--model`、`--effort`、`--dangerously-skip-permissions` 等）。
  - 自动检测切号前正在「生成中」的终端：低额度自动切号在高于硬下限时礼貌延后等待空闲（最长 5 分钟），避免打断长任务；切号成功后仅对被中断的 `agy` 终端注入官方一次性 `-i` 续跑指令唤醒子智能体（`subagents / swarm`），闲置终端静默恢复。
  - 总览工作台采用类 Finder 折叠式项目分组与定宽项目下拉筛选器，支持三态分组勾选与 `Option+点击` 一键折叠/展开全部。
  - **按项目组织的会话记忆与意外断线一键恢复（`session_memory.json`）**：四道零空转捕获防线（`kqueue` 会话目录监听、后台 `refresh_cid` 同步、`SIGHUP` 关窗拦截、`SIGKILL`/系统重启僵死实例原子抢救）确保终端意外关闭后会话 ID 永不消失；支持单会话或整项目串行一键原位恢复至 **iGhostVT**（原生 `ighostvt-cli new --attach` 标签页挂载）、**iTerm2** 与系统 **Terminal**，内置置顶保护、位置提示词剥离与三方防重复拉起校验。
  - 内置瞬态对话锁退避重试（最长约 35 秒），并对凭据不可读/失效的坏号自动临时隔离、直接改选下一个健康备选账号，彻底杜绝反复重启死循环。
- **多 CLI 分池隔离与零感自动纳管（`shell-init`）**
  - `agy`、`codex`、`claude` 严格分池隔离，切换 AGY 账号绝不打断正在运行的 Codex 或 Claude 终端。
  - 在 `~/.zshrc` / `~/.bashrc` 加入 `eval "$(shellkeep shell-init)"` 后，日常直接输入 `agy` / `codex` / `claude` 即可透明纳管（非交互脚本自动透传）；更新 ShellKeep 后托管进程支持 `os.execv` 原地热重载。
- **纯本地多账号独立运行 + 可选 Magpie 混合池**
  - 不依赖 Magpie 即可在四大配额平台（**Antigravity / Codex / Claude Code / GitHub Copilot**）独立录入多个本地 Keychain 槽位、后台无损查额与直接切号，同时支持 Kimi / DeepSeek API Key 槽位。
  - 与 **Magpie** 共存时自动合并为统一混合池，来源徽章（`本地` / `Magpie`）清晰区分，切号自动路由。
  - 支持官方小数额度精度、持久化最近刷新时间、按账号独立「自动刷新」开关、`0%` 耗尽自动移出备选与待重置休眠（到点自动单次复核恢复）及 ETag/304 极低 CPU 轮询。
- **全终端跨项目 AI 直连总线（`ai_bus.v1`）、`shellkeep mcp` 与双编号一键定位**
  - 内置零依赖 Stdio MCP 服务（`shellkeep mcp`）与 CLI（`shellkeep terminals --all`、`shellkeep msg <ask|read|reply|wait>`）：提供 `ask_terminal`、`read_message`、`reply_terminal`、`wait_for_reply`、`whoami`、`list_terminals`、`resolve_target` 与 `send_to_terminal`。
  - 透明内层伪终端总线 `WrapPtyBus`（`0600` `/tmp/sk-<uid>/w_<pid>.sock`，检测到 Agux 环境严格跳过内层 `openpty()` 遵守原生门禁）在 **Terminal.app、iTerm2、iGhostVT、Ghostty、tmux、WezTerm、Cursor、VS Code** 上实现零抢焦点、零 TCC 弹窗两阶段门铃投递，并与 **Agux**（独立终端 / 项目空间 / 自由会话）通过 `0600` `ai-endpoints.json` + `v1b.*` 双向联邦合并目录。
  - 内核级前台 AI 身份校验（裸 `bash/zsh`、`vim`、`ssh` 100% 硬拦截 `NOT_AGENT_FOREGROUND`）、未发草稿保护（`USER_TYPING`）、服务端强制跳数与总预算熔断（`HOP_LIMIT_EXCEEDED` / `CYCLE_DETECTED`）、项目双向黑名单与顶栏/菜单栏**一键暂停全部通信**急停开关（`BUS_HALTED`）。
  - 全终端持久化 `#K` 短号 + 宿主原生编号（`iGhostVT #80`、`Agux #12`、`iTerm2 W1:T2`、`tmux S:W.P`），界面展示与复制恢复命令统一去 `-wrap` 干净直出，支持一键精准定位窗口/标签页/窗格与一键复制终端位置。
- **应用内一键自动更新**
  - 关于页直连 GitHub Releases 检查更新，发现新版本点击「下载并自动更新」即可自动下载 `.dmg`、静默替换 `/Applications/ShellKeep.app`、清理重复旧副本并自动重启。

---

## 工作原理

```text
  [1. 预检未纳管进程] ──▶ 发现未纳管窗口？──▶ 安全拦截 + macOS 通知 + 一键纳管
          │ (0 未纳管)
          ▼
  [2. SIGUSR1 优雅暂停] ──▶ 捕获全部受管终端会话 ID / 参数 / 「生成中」状态，写入快照
          │
          ▼
  [3. 切换账号凭据]     ──▶ Magpie 直切 / 本地 Keychain 槽位自动路由（对话锁自动重试）
          │
          ▼
  [4. SIGUSR2 原位恢复] ──▶ 各终端在原窗口原目录恢复同一对话；中断的 AGY 任务自动 -i 续跑
```

---

## 安装与使用

> **运行前提：** 面向 **macOS 13+**，需本机已安装 **Python 3.11+**（零第三方 Python 依赖）；**Magpie 为可选组件**，不安装亦可完整使用。

### 方式一：安装 macOS DMG 客户端（推荐）

1. 前往 [GitHub Releases](https://github.com/kaizaoji/Shellkeep/releases/latest)（或官网 [shellkeep.kaizaoji.com](https://shellkeep.kaizaoji.com)）下载 **`ShellKeep-v0.3.6-macOS.dmg`**；
2. 双击打开 DMG，将 `ShellKeep.app` 拖入 `Applications` 文件夹；
3. **首次打开提示**：由于开源构建未做 Apple 公证签名，首次打开请**右键点击 `ShellKeep.app` → 选择「打开」**（或在终端执行 `xattr -dr com.apple.quarantine /Applications/ShellKeep.app`）；
4. `ShellKeep.app` 内置了 ShellKeep 的 Python 源码运行时（调用本机已安装的 `python3`），首次启动会自动安装 `~/.local/bin/shellkeep` 并拉起本地 Web 服务（`127.0.0.1:19527`），同时提供桌面客户端、菜单栏弹窗与浏览器 Web 控制台。

### 方式二：直接运行源码脚本（纯 Web 控制台，无需安装 DMG）

```bash
git clone https://github.com/kaizaoji/Shellkeep.git
cd Shellkeep
./install.sh
eval "$(shellkeep shell-init)"   # 写入 ~/.zshrc 或 ~/.bashrc
shellkeep ui                     # 自动在浏览器打开 http://127.0.0.1:19527
```

### 从源码编译 macOS App 与 DMG

```bash
bash macos-menubar/build_app.sh            # 仅编译本地 .app
bash macos-menubar/build_app.sh --install  # 安装至 /Applications/ShellKeep.app
bash macos-menubar/build_app.sh --dmg      # 生成 dist/ShellKeep-v0.3.6-macOS.dmg
```

---

## 常用命令速查

| 命令 | 说明 |
|---|---|
| `shellkeep ui` | 启动本地 Web 控制台并在浏览器打开（`--no-open` 后台运行，`--lan` 局域网模式） |
| `shellkeep list` | 查看当前所有受管终端、会话 ID 与状态 |
| `shellkeep terminals [--all]` | 实时列出本机受管终端与 Agux 联邦会话（`#K` / `Agux #` 编号与空闲状态） |
| `shellkeep msg <ask\|read\|reply\|wait>` | 跨项目、跨终端向目标 AI 提问、读取 `0600` 信箱来信、回传答复或等待回复 |
| `shellkeep memory` | 按项目查看、置顶、备注或一键原位恢复已断开会话记忆（`list` / `restore` / `restore-project` / `pin` / `note` / `delete` / `prune`） |
| `shellkeep snapshot` | 手动刷新并输出全部受管终端的恢复命令快照 |
| `shellkeep shell-init` | 输出 zsh/bash 自动纳管函数（`agy` / `codex` / `claude` / `pi`） |
| `agy-wrap` / `codex-wrap` / `claude-wrap` | 手动以受管模式启动对应 CLI（启用 `shell-init` 后无需加 `-wrap`） |
| `python3 agy_keep.py uninstall` | 卸载 `~/.local/bin` 软链接（保留本地配置与运行日志） |

---

## ShellKeep 绝不会做什么

- **不代理、不拦截、不查看**任何大模型 API 请求与聊天正文；
- **不修改、不打补丁、不注入** `agy`、`codex`、`claude` 官方二进制；
- **不向任何外部服务器上传**凭据、会话记录或遥测数据；
- **不在存在未纳管进程时强行切号**（强制 `block` 策略，防止并发写坏 Keychain）；
- `~/.local/state/shellkeep/`（自动兼容旧目录 `~/.local/state/agy-switch/`，目录 `0700`，文件 `0600`）仅存会话 ID、恢复命令、界面偏好与 24h TTL 的本机 `0600` AI 总线信箱记录，所有账号凭据与 API Key 仅加密存于本机 macOS Keychain。

---

## 常见问题（FAQ）

- **Magpie 是什么？必须安装吗？**
  Magpie 是可选的多账号 CLI 辅助工具，用于读取实时 5h/7d 额度与直切账号。不安装 Magpie 时，ShellKeep 会自动以独立模式运行，支持 macOS Keychain 本地槽位与全品牌 API Key。
- **为什么首次打开提示「无法验证开发者」？**
  社区开源构建未做 Apple 商业公证，首次打开请右键 `ShellKeep.app` →「打开」，或在终端运行 `xattr -dr com.apple.quarantine /Applications/ShellKeep.app`。
- **卸载 ShellKeep 会删除我的对话历史或 CLI 配置吗？**
  不会。`python3 agy_keep.py uninstall` 仅清理 `~/.local/bin` 下的软链接，不会删除任何对话或账号数据。

---

## 开发与测试

```bash
python3 -m unittest discover -s tests -v
```

全部 109 项单元与端到端测试均在临时隔离状态目录（`STATE_ROOT`）下配合 `DummyProvider` 运行，绝不读写真实账号凭据或打扰运行中的真实终端。欢迎提交 Issue 与 Pull Request！

---

## 开源协议

本项目基于 **[MIT License](LICENSE)** 开源，可自由使用、修改、二次开发与分发。

<div align="center">
  <br />
  <a href="https://shellkeep.kaizaoji.com">shellkeep.kaizaoji.com</a> · <a href="https://github.com/kaizaoji/Shellkeep">GitHub</a> · <a href="README.md">English README</a>
</div>
