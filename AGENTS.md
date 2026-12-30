# ShellKeep 项目规范（原名 agy-keep）

> 本文件是项目规范唯一来源；`CLAUDE.md` 只含一行 `@AGENTS.md`。全局规范见 `~/.ai-rules/AGENTS.md`。

## 项目定位
AI CLI（`agy` / `codex` / `claude`）跨终端会话托管与无缝切号工具：多个终端一键暂停 → 切号 / 升级 → 各自原位恢复对话。
- 版本：以 `core/__init__.py` 的 `__version__` 为准
- 依赖：仅 Python 3.11+ 标准库；菜单栏 App 仅用系统框架（AppKit / WebKit）。不引入第三方依赖。
- 已是 GitHub 仓库（`kaizaoji/Shellkeep`）；未经用户批准不要擅自提交或推送。
- 命名原则「外统一、内兼容」：对外一律叫 ShellKeep / `shellkeep`；旧命令、旧状态目录、旧环境变量继续可用；Keychain 槽位 `agy-keep.*.slot.*` 原样保留，不得改名（改名会丢失已存账号）。

## 目录结构
| 路径 | 职责 |
|---|---|
| `agy_keep.py` | 入口，按调用名分发：`agy-wrap`（托管 agy）、`agy-keep` / `agy-switch`（切号、list、snapshot、resume、ui、install） |
| `core/engine.py` | 托管引擎：SIGUSR1 暂停、SIGUSR2 恢复；`lsof` 读 `presence/<uuid>.lock` 取对话 ID；`switch.state.json` 版本号协调 |
| `core/state_paths.py` | 状态目录与 `SHELLKEEP_*` / `AGY_KEEP_*` 环境变量的唯一解析规则；Swift 端 `ShellKeepStatePaths` 是它的镜像，改动必须两边同步 |
| `scripts/migrate_to_shellkeep.py` | 一次性切流脚本：状态目录、项目目录、命令链接、各 CLI 配置原子迁到 shellkeep 命名，支持演练与回滚 |
| `core/config.py` | `ui_config.json`：恢复预设、切号策略、AI 接入档位（含 `all_agent_bus`、项目屏蔽名单、最大跳数）、账号备注、单终端覆写、Web 访问设置 |
| `core/pty_bus.py` | 透明内层伪终端总线 `WrapPtyBus`（`/tmp/sk-<uid>/w_<pid>.sock`，Agux 环境严格跳过内层 `openpty`）+ 多宿主原生终端驱动 + 内核 `tpgid` 前台 AI 校验 |
| `core/ai_bus.py` | `ai_bus.v1` 跨项目/跨终端直连总线引擎：短门铃 + `0600` 信箱、双保险回传（`reply_terminal` + JSONL 游标摘取）、等待环死锁与跳数熔断、一键急停、Agux `v1b.*` 双向联邦 |
| `core/ai_gateway.py` | AI 终端身份溯源（含 `codex app-server` 守护进程链识别）、外部主体隔离与项目白名单、空闲提示行分类器、目标解析与安全门禁 |
| `core/mcp_server.py` | 零依赖 Stdio / 回环 Streamable HTTP MCP 服务（`shellkeep mcp`）：暴露 `ask_terminal` / `ask_gemini_app` / `gemini_app_gc` / `read_message` / `reply_terminal` / `wait_for_reply` / `list_terminals` / `resolve_target` / `whoami` / `send_to_terminal` |
| `core/mcp_clients.py` | 全客户端自动发现与零 TCC 沙盒挂载（Antigravity / Claude Desktop / Claude Code / Codex / Pi / Gemini CLI / Cursor）及 `Gemini.app` 正反向只读状态聚合：生成 `~/.local/share/shellkeep/mcp_stdio_entry.py` 独立启动器、支持 Agux 离线降级与真实连通绿灯检测 |
| `core/gemini_app_bridge.py` | 本机 `/Applications/Gemini.app` 双向虚拟节点 `#G1` 引擎：后台静默 AX 派发与 3 轮稳定取回（支持 `new` / `followup` / `steer` 与 `>8KB` 超长回复分页）、零抢焦点/零剪贴板污染、默认拒绝型所有权账本 `gemini_app_ledger.json`（仅清理 ShellKeep 新建受管临时会话）与 `run_self_test()` |
| `core/gemini_channels.py` | 官方 Gemini 双通道引擎：通道 A 独立端口 OAuth 2.1 (PKCE + DCR + 6 位配对码) + `cloudflared` HTTPS MCP；通道 B 纯本地 `.bridge/` 目录队列（与 Agux 共用 `.consumer.lock` 零冲突选主） |
| `core/server.py` | 本地 Web 控制台 / HTTP API（默认 `127.0.0.1:19527`，主端口反代防线 + 回环 `/mcp` + `/api/ai/gemini-app` + 管理/AI/联邦三权分离） |
| `core/providers/` | 账号后端：`magpie.py`（多账号 + 额度 + 直切）、`native.py`（官方 `agy usage`，切号走暂停后手动重登） |
| `web/index.html` / `web/popover.html` | 控制台页面 / 菜单栏弹窗页面 |
| `macos-menubar/` | Swift 菜单栏 App（WKWebView 加载 popover，自动拉起 `agy-keep ui`）、`GeminiAX/`（6 模块原生 Swift AX 静默驱动 `gemini-ax-driver` → `~/.local/bin/shellkeep-gemini-ax`）与 `ShellKeepMCP.swift`（零 TCC 独立原生 Mach-O 本地 MCP 薄代理 `~/.local/bin/shellkeep-mcp`），`build_app.sh` 统一构建与分二进制独立签名 |
| `tests/test_agy_keep.py` | 单元 + HTTP API + wrap 暂停恢复端到端测试 |
| `brand/` | **正式品牌图标包**（寄居蟹，2026-12-07 定稿）：logo、App 图标 icns、网页图标、菜单栏模板图标；`build_brand.py` 统一生成，说明见 `brand/README.md` |
| `design-proposals/`、`docs/` | 设计方案（历次 Logo 提案 v2/v3、对比页）与操作指南；只作存档，正式图标以 `brand/` 为准 |

## 常用命令
```bash
python3 -m unittest discover -s tests -v   # 运行测试（改代码后必须通过）
./install.sh                               # 把 shellkeep、agy-wrap、codex-wrap、claude-wrap、agy-keep、agy-switch 6 个命令链接到 ~/.local/bin
shellkeep ui --no-open                     # 启动本地控制台（旧命令 agy-keep 等价）
python3 scripts/migrate_to_shellkeep.py --selftest   # 在临时目录演练切流与回滚，不碰真实数据
python3 scripts/migrate_to_shellkeep.py --dry-run    # 只核验和列计划；--execute / --rollback 须用户明确批准
bash macos-menubar/build_app.sh            # 构建菜单栏 App（会先删除旧的 AgyKeep.app 包）
python3 brand/build_brand.py               # 重新生成全套品牌图标（覆盖固定文件名，不堆积副本）
```
项目未配置 lint / 类型检查工具，不自行新增。

## 运行时路径
- 状态目录：默认 `~/.local/state/shellkeep/`，自动兼容旧的 `~/.local/state/agy-switch/`；目录 0700、文件 0600，只存会话 ID 与恢复命令，不存凭据和聊天内容。
  - 选择顺序：环境变量 → 有数据的新目录 → 已存在的旧目录 → 新目录。误建的空 `shellkeep/` 不会遮蔽旧数据；两处都有数据时用新目录并告警一次。
- 环境变量：新名 `SHELLKEEP_*` 优先，旧名 `AGY_KEEP_*` 兜底，适用于 `STATE_DIR`、`BIN_DIR`、`NO_WRAP`、`WRAPPED`、`WRAP_BIN`。
- 状态目录下的 `runtime_port`：控制台服务启动后记录实际监听端口和 PID（0600，单个文件，退出时只删自己写的那份），供 `shellkeep mcp` 自动发现临时 `--port`。
- 命令安装位置：`~/.local/bin`（可用 `SHELLKEEP_BIN_DIR` 覆盖）。
- 切流备份：`~/.local/state/shellkeep-migration-backup-<时间>/`，最多 4 份，达到上限时脚本停止新增并提示人工清理。
- 测试必须把 `engine.STATE_ROOT` 等指向临时目录，并同时覆盖 `SHELLKEEP_STATE_DIR` 与 `AGY_KEEP_STATE_DIR`，不得读写真实状态目录。

## 品牌图标约定
- 改图只改 `brand/build_brand.py` 或 `brand/` 下手绘的像素 SVG，然后重跑脚本；不要手工修改生成出的 PNG/ICO/ICNS。
- 16/32px 网页图标和 18/36px 菜单栏图标必须按像素网格绘制；Chrome 无头模式直接渲染小尺寸会输出空图，脚本已改成先大后小，并检查空图。
- `web/index.html`、`web/popover.html` 里的 favicon 和页脚 Logo 是 base64 内联（本地服务不提供静态文件），改图后要重新内联。
- 界面内（控制台、弹窗）用蓝色版 `brand/logo/symbol-ui.svg` 加 `.brand-mark-tile` 玻璃方块；珊瑚红只用于界面外（App 图标、标签页、菜单栏）。像素小图只给浏览器标签页用。
- `macos-menubar/build_app.sh` 从 `brand/` 复制 `AppIcon.icns` 与 `MenubarTemplate*.png` 进 App 包。

## 安全约定
- 默认只监听回环地址；局域网模式需显式开启（`--lan` 或 `web_access.mode=lan`）。
- 局域网模式下，非本机来源的请求一律拒绝高危接口（`LOCAL_ONLY_PATHS`：打开终端、升级 agy），只能在本机操作。`/api/status` 返回 `client_is_local`，页面据此给 `body` 加 `remote-client`，隐藏带 `.local-only` 的按钮。
- 定位终端（`/api/terminal/focus`）的 tty 一律经 `normalize_tty_path` 校验成 `/dev/ttyXXX`，不是 tty 名就拒绝，避免拼进 AppleScript。
- 含 `--dangerously-skip-permissions` 的预设强制标成高风险；野生进程策略强制为 `block`。
- 不代理或转发模型请求，不修改 `agy` 二进制，不高频轮询额度（手动刷新有 30 秒冷却）。

## AI 操作红线
- AI 不得自己执行切号 / 登录 / 换号：包括 `agy-keep <账号>`、`agy-keep --pick`、`POST /api/switch`、`magpie accounts switch`。测试一律用 `DummyProvider`。
- 不得对真实受管终端发送暂停 / 恢复信号，也不得执行 `agy update`，除非用户明确要求。
- `build_app.sh --install` 会覆盖 `~/Applications/AgyKeep.app`，执行前先确认。

## 界面与接口约定
- 切号 / 升级的进度是真实分步进度：前端生成 `progress_id` 随请求发出，请求进行中轮询 `GET /api/progress`；服务端在每步开始 / 结束时调 `_progress_mark`，结束时 `_progress_end` 把没跑完的步骤标为失败 / 跳过。新增步骤要同步改前后端的步骤列表。
- 切号顺序固定为「先准备、后暂停」：`NativeProvider.prepare_switch` 在终端仍工作时完成等锁、读目标凭据、保存原账号，并持有槽位锁；暂停后 `switch_account(prepared=...)` 只复核版本戳并写入。暂停期间禁止新增钥匙串读取、额度刷新或联网；切号窗口（`_switch_window`）内后台刷新必须让路。控制台与命令行入口同样遵守。`hot_switch_without_restart=True` 的工具（`claude` / `codex` 等，与 Magpie 一致不会反向写回旧凭据）直接免退出原地热切凭据、不拦截未纳管窗口且切完立即将 `switch.<agent>.state.json` 复位 `idle`；仅 `agy`（`hot_switch_without_restart=False`）走未纳管拦截与暂停恢复。
- AI 通信只有一个总开关 `/api/ai/master`，配三档权限（只读 / 仅同项目 / 全互通）；远程与桥接子通道开启时与总开关原子同开，失败自动回滚，不得再加第二个总开关。
- 首次发送确认（`require_first_send_confirm`）默认关闭，已放行项目直接投递；开启后消息暂扣，120 秒无人处理或后台重启都结算为 `CONFIRM_TIMEOUT`，不得留下无限等待。远程连接的 6 位配对码是连接授权，与此无关，必须保留。
- `.bridge/` 首轮超时写 `REPLY_TIMEOUT` 后仍继续监听，迟到回复原子覆盖 `outbox/<req_id>.json` 与 `LATEST_REPLY.md`；未放行项目一律返回 `EXTERNAL_PROJECT_NOT_ALLOWED`（带 `blocked_project` 与 `candidates`）。
- `Gemini.app (#G1)` 双向桥严格遵守「零抢焦点、零改剪贴板、零键盘 `CGEvent`、零直写运行中 CoreData SQLite、默认拒绝型账本 GC（仅删 `action=="new"` 且首轮 Prompt 匹配的受管临时会话）」；安装到 `~/.local/bin/shellkeep-mcp` 与 `shellkeep-gemini-ax` 必须是原子复制的实体二进制而非指向 `~/Desktop` 的软链，避免触发 TCC 目录授权弹窗。
- 菜单栏数字与控制台顶部胶囊同一口径：只算当前工具（`active_agent`）的未纳管进程，其他工具的只进悬停提示。
- 日志里的邮箱按「显示账号」开关脱敏（`maskEmailsInText`），复制和导出 TXT 同样遵守。
- `magpie accounts --json` 只返回 Magpie 缓存的上次读数；要真正重读额度得调 `magpie quota refresh <agy-cli|codex|claude> [账号]`（约 10 秒）。「刷新全部」对当前工具调它，单账号「刷新」走 `POST /api/accounts/refresh-quota`（只接受列表里已有的账号，每个账号 30 秒冷却）。
- Magpie 账号登录过期（返回里带 `lapsed`，但不影响读额度）时：服务端转成 `sign_in_expired` / `quota_read_at` / `relogin_command`，三处账号卡片显示「登录已过期」和额度停在的时间；未过期但额度超过 2 小时没更新时提示「可能不是最新」。
- 菜单栏 App 的窗口只加载一次页面，⌘R 只刷新数据。`/api/status` 带 `ui_version`（页面文件修改时间），两个页面发现它变了就自动重载（切号/升级中或正在输入时跳过）。
- 切号被拦截时：控制台弹窗标题变红并列出挡住的窗口，菜单栏弹窗出现常驻红色提示；两处都有「定位」按钮。

## 已知待处理问题（2026-12-08 复核）
- 菜单栏弹窗切号时只显示「正在执行…」，还没接 `/api/progress` 的分步进度。
- 重新安装菜单栏 App 后，菜单栏图标可能被系统隐藏（新签名被当成新 App），需要到「系统设置 → 菜单栏」打开。
- `~/.local/bin/agy-native` 是指向 magpie 项目的链接，不属于本项目，不要动。
- 2026-12-06 记录的 AppleScript 转义、切号前多查一次账号、导入合并覆盖默认预设、wrap 强制退出无 kill 兜底、TUN 地址排第一、局域网仍显示高危按钮，均已在 2026-12-08 前修复并有测试或代码核对。
