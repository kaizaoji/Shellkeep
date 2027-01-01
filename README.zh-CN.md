<div align="center">

<img src="brand/logo/symbol-ui.svg" alt="ShellKeep Logo" width="84" height="84" />

# ShellKeep

**换壳不换身 —— 切换账号，永不丢失终端上下文。**

*面向 **Antigravity (`agy` / Gemini 反重力)**、**Codex**、**Claude Code**、**Pi** 与**官方 `Gemini.app (#G1)` / Web / 移动端**的零依赖 macOS 跨终端会话托管、原生切号、**`Gemini.app ⇄ 全终端` 真·双向后台静默 AX 直通与算力借用**、全客户端零 TCC 一键 MCP 接入中心与跨项目 AI 直连总线（`ai_bus.v1`）。*

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Release](https://img.shields.io/github/v/release/kaizaoji/Shellkeep?color=3f6ee8&label=Release)](https://github.com/kaizaoji/Shellkeep/releases/latest)
[![Tests](https://img.shields.io/badge/Tests-130%20Passed-2e9549.svg)](#开发与测试)
[![macOS](https://img.shields.io/badge/macOS-13%2B-111827.svg)](#安装与使用)
[![Python](https://img.shields.io/badge/Python-3.11%2B%20纯标准库-3776AB.svg)](#安装与使用)
[![Website](https://img.shields.io/badge/Website-shellkeep.kaizaoji.com-2563eb.svg)](https://shellkeep.kaizaoji.com)

[English](README.md) · **简体中文** · [官方网站](https://shellkeep.kaizaoji.com) · [下载 macOS DMG](https://github.com/kaizaoji/Shellkeep/releases/latest) · [问题反馈](https://github.com/kaizaoji/Shellkeep/issues)

</div>

---

![ShellKeep 总览工作台](docs/screenshots/dashboard.png)

### 30 秒快速上手

```bash
# 方式一：前往 Releases 下载 ShellKeep-v0.5.5-macOS.dmg 拖入 Applications 启动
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

### 5 分页「AI 接入中心」：`Gemini.app (#G1)` 真·双向无感直通、唯一总开关与跨项目 AI 直连总线（`ai_bus.v1`）
v0.5.5 的 **「AI 接入中心」** 分为 5 页（`客户端接入` / `远程与桥接` / `项目权限` / `最近动态` / `高级与全局规则`），底层融合纯标准库 Stdio + 本机回环 Streamable HTTP MCP（`shellkeep mcp` / `POST /mcp`）、零弹窗原生 Mach-O 薄代理（`~/.local/bin/shellkeep-mcp`）、原生 Swift AX 后台静默驱动（`~/.local/bin/shellkeep-gemini-ax`）与透明内层伪终端总线（`WrapPtyBus`，内置 2D VT100/xterm 虚拟屏幕仿真器，实时同步终端尺寸与备用屏、彻底告别“需拖动窗口才能通信”的残留误判）。彻底打破跨项目墙、桌面沙盒墙与 `Gemini.app` 单向客端限制，让 **Antigravity (`agy`)**、**Claude Desktop**、**Claude Code**、**Codex**、**Pi**、**Gemini CLI**、**Cursor** 以及**官方 `Gemini.app (#G1)` / 网页端 / 手机端**与本机任意终端（**Terminal.app、iTerm2、iGhostVT、Ghostty、tmux、WezTerm、Agux**）100% 双向无人值守直通：
- **`Gemini.app (#G1)` 真·双向后台静默 AX 直连与算力借用**：
  - **反向主动通道（`#Kxx 终端 → /Applications/Gemini.app #G1`）**：原生 Swift Accessibility 驱动在后台静默操控 `Gemini.app`（**0 窗口激活、0 抢鼠标键盘焦点、0 剪贴板污染、0 `CGEvent` 按键模拟**）。任意终端里的 `agy` / `claude` / `codex` / `pi` 均可直接调用 `ask_terminal(target="#G1", ...)` 或专属 `ask_gemini_app(text="...", conv_action="new"|"followup"|"steer", conv_id="...")` 主动向 `Gemini.app` 求方案拍板、同会话连续追问，或在自身 CLI 额度吃紧时将子任务静音派发给 `Gemini.app` 并发执行（`>8KB` 超长回复自动落盘并通过 `read_message(offset, limit)` 分页读取）。
  - **默认拒绝型账本隔离清理（`gemini_app_gc`）**：`gemini_app_ledger.json` 仅对 ShellKeep 新建（`action=="new"` 且首轮 Prompt 指纹匹配）的临时会话标记 `owned_by_shellkeep=True`，后台精准清理受管临时会话，100% 保护用户私人历史对话。
  - **正向零弹窗原生二进制入口（`~/.local/bin/shellkeep-mcp`）**：独立编译签名的原生 Mach-O 实体二进制（非 `~/Desktop` 软链、零 TCC 目录授权弹窗、兼容 JSONL 与 `Content-Length` 双帧格式），可在 `Gemini.app → 自定义 → 关联应用 → 本地 MCP` 粘贴一次永久直连；「客户端接入」页动态展示 `Gemini.app (#G1)` 正反向双灯与一键后台 **「双向自检」** 回执，「高级与全局规则」页支持 `1 / 3 / 5 路` 并发上限与单次借用自动清理开关。
- **唯一总开关 + 三档权限**：一个「AI 通信总开关」加 `只读 / 仅同项目 / 全互通` 三档权限，统一管住所有入口。开启远程或桥接子通道时会一键原子同开总开关，通道启动失败则自动回滚到原状态。
- **默认 100% 无人值守直通**：已勾选白名单的项目 **0 弹窗、0 挂起，空闲终端毫秒级直达**。需要把关时可开启「首次发送需本机确认」，在「最近动态」行内直接允许或拒绝；120 秒无人处理自动结算为 `CONFIRM_TIMEOUT`，后台重启遗留的待确认消息也会自动结算，零死锁。
- **本机 7 大 AI 客户端零 TCC 一键自动打通与真实绿灯体检**：自动扫描并一键写入/修复免沙盒独立启动器（`~/.local/share/shellkeep/mcp_stdio_entry.py`，彻底消除 `~/Desktop` 软链触发的 macOS TCC 拦截），完整保留用户已有其他 MCP 服务与 Codex `[[array_table]]` 配置，ShellKeep 离线时自动降级连接 Agux（`127.0.0.1:18791/mcp`），区分「真实已连通 / 历史连通 / 等待重启 / 需要修复」绝不造假绿灯。
- **官方 Gemini 双通道直连（远程 HTTPS OAuth 2.1 + 纯本地 `.bridge/` 文件夹桥接）**：
  - **通道 A · 在线 HTTPS 连接器**：独立回环专用端口（与 19527 管理面物理隔离）+ `cloudflared --protocol http2` 临时/固定域名隧道 + 标准 OAuth 2.1（PKCE `S256` + RFC 7591 DCR）+ 5 分钟配对窗 + 本机 6 位配对码 + 本机二次点「允许」，可直接填进 `gemini.google.com/customize/connectors`「+ Custom」。
  - **通道 B · 纯本地免网 `.bridge/` 队列（协议 `bridge.v2`）**：监听共享目录（`inbox/outbox` + `status.json` + `LATEST_REPLY.md`），让挂载了本地文件夹的 Gemini Mac 桌面端无需公网隧道即可秒级双向会商。**迟到回复不丢**：即使首轮 `wait_sec` 超时返回 `REPLY_TIMEOUT`，目标终端稍后回复仍会自动原子覆盖 `outbox/<req_id>.json` 与 `LATEST_REPLY.md`；`if_busy="queue"` 可排队度过短暂忙碌或刚回完消息的过渡态。与 **Agux** 共用 `.consumer.lock`（POSIX `flock`）零冲突选主，读写两端 `O_NOFOLLOW` 防软链逃逸，崩溃残留标为 `SEND_RESULT_UNKNOWN` 绝不重复敲回车。
- **外部主体硬隔离与内核级防呆护栏**：远程与桥接通道默认 **0 项目白名单**（须在界面逐项勾选授权），访问未放行项目时返回 `EXTERNAL_PROJECT_NOT_ALLOWED`，并点名 `blocked_project`、附上可用的 `candidates` 供 AI 自行纠正；默认禁止向 `--dangerously-skip-permissions` 高危终端投递（`DANGER_TARGET_BLOCKED`），且绝不自动摘取 JSONL 日志；`libproc` 内核前台进程组校验 100% 拦截裸 `bash/zsh/fish` 与 `vim/ssh/sudo`（`NOT_AGENT_FOREGROUND`），搭配 6 跳/10 条熔断、等待环死锁检测与顶栏/菜单栏**一键急停**（`BUS_HALTED`）。

![ShellKeep AI 接入中心](docs/screenshots/ai-mcp.png)

> **使用提示 —— 10 秒打通本机全部 AI 客户端与 `Gemini.app (#G1)` 双向直连：**
> 1. 打开 **「AI 接入中心」→「客户端接入」**：点 **「一键全部打通」** 挂载 7 大本地客户端；在 `Gemini.app (#G1)` 卡片点 **「复制路径」**（`~/.local/bin/shellkeep-mcp`）粘贴进 `Gemini.app → 自定义 → 关联应用 → 本地 MCP`，首次为 `ShellKeep` 开启辅助功能后点 **「双向自检」**，即可验证零抢焦点双向收发与临时会话自动清理；
> 2. 切到 **「远程与桥接」** 页勾选允许访问的项目，按需开启 **「本地文件夹桥接」**（双保险免网兜底）或 **「远程 HTTPS 连接器」**（支持网页端 / 手机端 Gemini）。

### Web 控制台 · 混合账号池、自动切号与任务保护（v0.5.5）
原生桌面窗口与浏览器 Web 端（`http://127.0.0.1:19527`）共享同一套玻璃态界面。支持将 Magpie 账号与本地 Keychain 独立槽位融合为统一混合池，提供官方一致的小数精度额度、持久化最近刷新时间、逐账号批量刷新进度、按账号独立「自动刷新」开关（`0%`/近零账号自动休眠待重置）、低额度自动切号（`≤5% / ≤10% / ≤20%`）、坏号凭据自动隔离，以及 **v0.5.5 切号不中断任务保护**：
- **4 路信号精准识别正在进行的任务**：融合会话 SQLite（`steps.status IN (1,2)`）、摘要库、`transcript.jsonl` 与工具子进程，支持 mtime 缓存、跳过 0 字节 `-wal`、`IsDaemon=true` 常驻服务免误报、定时提醒不阻塞切号且恢复自动重建。
- **低谷择机与全入口默认防强断**：按消耗速率提前进入安全等待窗，优先等终端空闲或无发布/删除风险、无草稿的低谷窗口（并严格按平台串行化，杜绝与后台刷新并发冲突）；控制台、菜单栏弹窗、API 与命令行（`--wait` / `--force-immediate`）遇正在进行的任务默认推荐「等任务结束再切号」，绝不默默强断。
- **脱敏快照、回滚续跑与严格开工核对**：暂停前预写 `0600` 脱敏快照（不含命令原文与密钥），兼容旧终端首次切号热重载与切号失败回滚续跑，并在恢复后严格核验会话已收到本批次续跑指令且产生后续模型步骤，异常时推送桌面提醒。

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
- **多 CLI 分池隔离、`Claude / Codex` 免退出无缝热切与零感自动纳管（`shell-init`）**
  - `agy`、`codex`、`claude` 严格分池隔离，切换 AGY 账号绝不打断正在运行的 Codex 或 Claude 终端。
  - **按 CLI 底层机制差异化切号（`hot_switch_without_restart`）**：对齐 **Magpie** 行为，**Claude Code**（钥匙串 `-a $USER` 自动热加载）与 **Codex**（Magpie 本地网关 / `~/.codex/auth.json` 原子替换）切号时**零退出、零拦截未纳管/Agux 窗口，所有在线终端原地保持运行无缝热切**；仅会反向回写覆盖凭据的 **Antigravity (`agy`)** 严格执行「先暂停归零、后切凭据、再原位恢复」。
  - 在 `~/.zshrc` / `~/.bashrc` 加入 `eval "$(shellkeep shell-init)"` 后，日常直接输入 `agy` / `codex` / `claude` 即可透明纳管（非交互脚本自动透传）；更新 ShellKeep 后托管进程支持 `os.execv` 原地热重载。
- **纯本地多账号独立运行 + 可选 Magpie 混合池**
  - 不依赖 Magpie 即可在四大配额平台（**Antigravity / Codex / Claude Code / GitHub Copilot**）独立录入多个本地 Keychain 槽位、后台无损查额与直接切号，同时支持 Kimi / DeepSeek API Key 槽位。
  - 与 **Magpie** 共存时自动合并为统一混合池，来源徽章（`本地` / `Magpie`）清晰区分，切号自动路由。
  - 支持官方小数额度精度、持久化最近刷新时间、按账号独立「自动刷新」开关、`0%` 耗尽自动移出备选与待重置休眠（到点自动单次复核恢复）及 ETag/304 极低 CPU 轮询。
- **全终端跨项目 AI 直连总线（`ai_bus.v1`）、`shellkeep mcp` 与双编号一键定位**
  - 内置零依赖 Stdio MCP 服务（`shellkeep mcp`）、零弹窗原生 Mach-O 薄代理（`~/.local/bin/shellkeep-mcp`）与 CLI（`shellkeep terminals --all`、`shellkeep msg <ask|read|reply|wait>`）：提供 `ask_terminal`、`ask_gemini_app`、`gemini_app_gc`、`read_message`、`reply_terminal`、`wait_for_reply`、`whoami`、`list_terminals`、`resolve_target` 与 `send_to_terminal`。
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

1. 前往 [GitHub Releases](https://github.com/kaizaoji/Shellkeep/releases/latest)（或官网 [shellkeep.kaizaoji.com](https://shellkeep.kaizaoji.com)）下载 **`ShellKeep-v0.5.5-macOS.dmg`**；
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
bash macos-menubar/build_app.sh            # 编译本地 .app（含 gemini-ax-driver 与 shellkeep-mcp）
bash macos-menubar/build_app.sh --install  # 安装至 /Applications/ShellKeep.app 与 ~/.local/bin
bash macos-menubar/build_app.sh --dmg      # 生成 dist/ShellKeep-v0.5.5-macOS.dmg
```

---

## 常用命令速查

| 命令 | 说明 |
|---|---|
| `shellkeep ui` | 启动本地 Web 控制台并在浏览器打开（`--no-open` 后台运行，`--lan` 局域网模式） |
| `shellkeep list` | 查看当前所有受管终端、会话 ID 与状态 |
| `shellkeep terminals [--all]` | 实时列出本机受管终端与 Agux 联邦会话（`#K` / `Agux #` 编号与空闲状态） |
| `shellkeep msg <ask\|read\|reply\|wait>` | 跨项目、跨终端向目标 AI 提问、读取 `0600` 信箱来信、回传答复或等待回复 |
| `shellkeep mcp-clients [scan\|mount\|mount-all\|probe]` | 扫描、一键零 TCC 挂载/修复并自检本机 7 大 AI 客户端 |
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

全部 128 项单元与端到端测试均在临时隔离状态目录（`STATE_ROOT`）下配合 `DummyProvider` 运行，绝不读写真实账号凭据或打扰运行中的真实终端。欢迎提交 Issue 与 Pull Request！

---

## 开源协议

本项目基于 **[MIT License](LICENSE)** 开源，可自由使用、修改、二次开发与分发。

<div align="center">
  <br />
  <a href="https://shellkeep.kaizaoji.com">shellkeep.kaizaoji.com</a> · <a href="https://github.com/kaizaoji/Shellkeep">GitHub</a> · <a href="README.md">English README</a>
</div>
