# ShellKeep

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Release](https://img.shields.io/badge/Release-v0.2.0-3f6ee8.svg)](https://github.com/kaizaoji/Shellkeep/releases/tag/v0.2.0)
[![macOS](https://img.shields.io/badge/macOS-13%2B-black.svg)](#安装与使用)
[![Python](https://img.shields.io/badge/Python-3.11%2B%20Stdlib%20Only-3776AB.svg)](#安装与使用)

**换壳不换身 —— 面向 Antigravity (`agy` / Gemini 反重力)、Codex、Claude Code 的跨终端会话托管与无缝切号工具。**

**Keep your AI CLI terminal sessions alive across account switches — with zero context loss.**

`ShellKeep`（v0.2.0，完全兼容 `agy-keep` 命令）是一款**零第三方依赖**（纯 Python 3.11+ 标准库 + 原生 Swift/AppKit 菜单栏应用）的 macOS 多平台 AI 终端会话管理器。当你同时在多个终端窗口（iTerm2、Ghostty、iGhostVT、Terminal、Warp、tmux 等）里运行多个 **Antigravity (`agy`)、Codex (`codex`)、Claude Code (`claude`)** 会话时，可以一键暂停 → 切换账号或升级 CLI → **全部终端原位无缝恢复上下文**，彻底告别手动退出、翻找会话 ID 和丢上下文的烦恼。

---

## 界面预览

### 1. 桌面主控台 / 总览工作台
一站式查看 **Antigravity (Gemini / Claude & GPT)、Codex、Claude Code、Copilot、Kimi** 多平台账号实时 5h/7d 额度与全部受管终端，支持一键暂停、重启、恢复、窗口精准定位与低额度自动切号：

![ShellKeep 总览工作台](docs/screenshots/dashboard.png)

### 2. Web 控制台 · 多账号备选池与智能切号策略
原生桌面窗口与浏览器 Web 端（`http://127.0.0.1:19527`）共享同一套玻璃态界面。支持 **Magpie + 本地独立槽位混合池** 统一展示、5h/7d 进度条对齐、低额度阈值（`≤5% / ≤10% / ≤20%`）自动切号与防风控错峰刷新：

![ShellKeep 账号管理与自动切号策略](docs/screenshots/accounts.png)

### 3. macOS 顶部菜单栏下拉弹窗
常驻顶部菜单栏，实时显示受管终端数与当前最低剩余额度；点开即可快速切换平台、展开/折叠账号 5h/7d 额度子卡、一键智能切号并查看实时分步进度：

<p align="center">
  <img src="docs/screenshots/popover.png" alt="ShellKeep 顶部菜单栏下拉弹窗" width="420" />
</p>

### 4. 运行日志持久化与会话 ID 快捷恢复
所有切号、暂停、恢复、快照与巡检操作均会持久化落盘（`run_logs.json`，`0600` 权限），并自动附带关联项目的**会话 ID 与一键复制恢复命令**——即使电脑意外重启，打开运行日志也能秒级找回全部对话：

![ShellKeep 运行日志与会话恢复](docs/screenshots/logs.png)

---

## 核心特性

### 1. Antigravity (`agy` / Gemini 反重力) 无缝切号与上下文恢复
- **跨终端原位恢复**：切号前通过 `lsof` 精准读取每个 `agy` 终端的 `presence/<uuid>.lock` 真实会话 ID 与原始启动参数（含 `--model`、`--effort`、`--dangerously-skip-permissions` 等），切完账号自动在原终端原目录恢复同一对话。
- **中断任务与子智能体自动续跑**：切号暂停前自动识别当时正在「生成中」的 `agy` 终端；切号成功后，仅对这些被中断的终端通过官方 `-i`（`--prompt-interactive`）参数自动续跑并唤醒被重启中断的子智能体（`subagents / swarm`），闲置终端静默恢复不白耗额度。
- **瞬态对话锁自动重试**：遇到 Antigravity 桌面端或终端刚退出时的 `in the middle of a turn` 锁，自动退避重试（最长约 35 秒），无需反复手动干预。

### 2. 全面支持 Codex、Claude Code 与六大平台
- 原生适配 **Antigravity (`agy`)**、**Codex (`codex`)**、**Claude Code (`claude`)** 三大交互式终端 CLI 的完整暂停/切号/恢复生命周期，按 CLI 分池隔离，切 AGY 账号绝不打断正在跑的 Codex / Claude 终端。
- 同步支持 **GitHub Copilot**、**Kimi**、**DeepSeek** 多品牌账号与 API Key 槽位管理。
- **零感自动纳管**：在 `~/.zshrc` / `~/.bashrc` 加入一行 `eval "$(shellkeep shell-init)"` 后，日常直接敲 `agy`、`codex`、`claude` 即可自动受管（无需再敲 `-wrap`，非交互脚本自动透传）；更新 ShellKeep 后托管进程还支持 `os.execv` 原地热重载。

### 3. 深度配合 Magpie，同时支持无 Magpie 独立运行
- **配合 Magpie（推荐）**：自动对接本机 `magpie`，实时同步 Antigravity / Codex / Claude 多账号 5h 与 7d 窗口额度、套餐等级（Pro / Ultra / Max / Plus，升级或降级后自动更新，也支持点击胶囊手动校准），支持一键直切与低额度自动切号。
- **独立模式 & 混合池**：未安装 Magpie 亦可独立运行，支持官方登录镜像到本机 macOS Keychain 槽位及全品牌 API Key 槽位；同时安装了 Magpie 与本地槽位时自动合并为**统一混合池**，来源徽章（`Magpie` / `本地`）清晰区分，切号按来源自动路由。

### 4. 防风控与安全合规边界
- **不代理、不改二进制**：不代理或转发任何模型请求，不修改官方 CLI 二进制，所有请求 100% 由官方 CLI 直连。
- **防封号保守巡检**：闲置备选账号每 15~30 分钟全局串行错峰单账号刷新（间隔随机 45~90 秒）；仅对存在活跃终端的当前 1 个账号采用贴近官方 IDE 频率的保守巡检（余量充足 10 分钟 / 接近阈值 5 分钟），绝不并发扫接口。
- **未纳管进程安全拦截**：切号前强制预检未受管进程（发现即拦截并弹出 macOS 系统通知点名拦路窗口，提供「定位」与「一键纳管」），防止多进程并发写 Keychain 导致凭据损坏。
- **本地加密与隐私脱敏**：状态文件仅存 `~/.local/state/agy-switch/`（目录 `0700`，文件 `0600`），不含凭据与聊天正文；凭据仅加密存本机 macOS Keychain；界面默认对邮箱、项目名、会话 ID 打码，支持一键显隐。

---

## 工作原理

```text
  [1. 预检未纳管进程] ──▶ 发现未纳管窗口？──▶ 安全拦截 + macOS 通知 + 一键纳管
          │ (0 未纳管)
          ▼
  [2. SIGUSR1 优雅暂停] ──▶ 捕获全部受管终端会话 ID / 参数 / 「生成中」状态，写入恢复快照
          │
          ▼
  [3. 切换账号凭据]     ──▶ Magpie 直切 / 本地 Keychain 槽位自动路由（遇对话锁自动退避重试）
          │
          ▼
  [4. SIGUSR2 原位恢复] ──▶ 各终端在原窗口原目录恢复同一对话，中断的 AGY 任务自动 -i 续跑子智能体
```

---

## 安装与使用

> **运行前提**：当前面向 **macOS 13+**，需本机已安装 **Python 3.11+**；**Magpie 为可选组件**，不安装亦可完整使用。

### 方式一：安装 macOS DMG 客户端（推荐，开箱即用）

1. 前往 [GitHub Releases](https://github.com/kaizaoji/Shellkeep/releases) 下载 **`ShellKeep-v0.2.0-macOS.dmg`**；
2. 双击打开 DMG，将 `ShellKeep.app` 拖入 `Applications` 文件夹并启动；
3. **内置运行时，自动启动 Web 服务**：首次打开 `ShellKeep.app` 会自动安装 `~/.local/bin/shellkeep`（及 `agy-wrap` / `codex-wrap` / `claude-wrap`）并在后台拉起本地服务（`127.0.0.1:19527`），同时提供 **顶部菜单栏弹窗 + 原生桌面窗口 + 浏览器 Web 控制台**。

### 方式二：直接运行源码脚本（纯 Web 控制台，无需安装 DMG）

如果你只想在浏览器里使用 Web 控制台，不需要安装桌面 App，直接运行脚本即可：

```bash
# 1. 克隆仓库并安装命令到 ~/.local/bin
git clone https://github.com/kaizaoji/Shellkeep.git
cd Shellkeep
./install.sh

# 2. （推荐）开启交互式终端自动纳管：加入 ~/.zshrc 或 ~/.bashrc
eval "$(shellkeep shell-init)"

# 3. 启动本地 Web 控制台（默认监听 127.0.0.1:19527 并自动在浏览器打开）
shellkeep ui
```

### 从源码构建 macOS App 与 DMG 安装包

```bash
# 仅编译本地 App
bash macos-menubar/build_app.sh

# 编译并安装到 ~/Applications/ShellKeep.app
bash macos-menubar/build_app.sh --install

# 编译并生成可分发的 DMG 安装包（输出至 dist/ShellKeep-v0.2.0-macOS.dmg）
bash macos-menubar/build_app.sh --dmg
```

---

## 常用命令速查

| 命令 | 说明 |
|---|---|
| `shellkeep ui` | 启动本地 Web 控制台并在浏览器打开（加 `--no-open` 仅后台运行，加 `--lan` 开启局域网访问） |
| `shellkeep list` | 查看当前所有受管终端、会话 ID 与状态 |
| `shellkeep snapshot` | 手动刷新并打印全部受管终端的恢复命令快照 |
| `shellkeep shell-init` | 输出 zsh/bash 自动纳管函数，加入 `~/.zshrc` 后直接敲 `agy` / `codex` / `claude` 即可受管 |
| `agy-wrap` / `codex-wrap` / `claude-wrap` | 手动以受管模式启动对应 CLI（启用 `shell-init` 后无需手动加 `-wrap`） |
| `python3 agy_keep.py uninstall` | 卸载 `~/.local/bin` 下的软链接（保留配置与会话记录） |

---

## 运行测试

```bash
python3 -m unittest discover -s tests -v
```

---

## 开源协议

本项目基于 **[MIT License](LICENSE)** 开源，欢迎自由使用、修改、二次开发与分发。
