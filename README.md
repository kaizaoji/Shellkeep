# ShellKeep

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![macOS](https://img.shields.io/badge/macOS-13%2B-black.svg)](#快速上手)
[![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB.svg)](#快速上手)

**换壳不换身 —— 多平台 AI CLI 跨终端会话托管与智能切号工具（完全兼容 `agy-keep` 命令）。**

**Keep your AI CLI terminal sessions alive across account switches.**

`ShellKeep`（v0.2.0）是一个轻量、零外部依赖（仅使用 Python 3.11+ 标准库）的跨终端会话托管与无缝切号工具，现已支持 **Antigravity (`agy`)、Codex (`codex`)、Claude Code (`claude`)、GitHub Copilot、Kimi、DeepSeek** 六大平台。当你同时开着多个终端（macOS Terminal、iTerm2、Ghostty、Warp、tmux 等）时，切号或升级无需手动退出再抄写会话 ID 恢复。

> **运行前提**：当前面向 **macOS**（依赖 macOS Keychain 加密存储槽位与终端窗口定位）；**Magpie 为可选组件**，不安装亦可完整使用独立模式与 API Key 槽位。

## 核心特性

- **多平台统一管理**：支持 Antigravity、Codex、Claude Code、GitHub Copilot、Kimi、DeepSeek；平台栏按账号自动显隐并支持单排折叠。
- **跨终端自动纳管**：在 `~/.zshrc` / `~/.bashrc` 加入一行 `eval "$(shellkeep shell-init)"`，日常直接输入 `agy` / `codex` / `claude` 即自动托管（脚本与非交互命令自动透传），切号/重启时托管引擎自动原地热重载。
- **同目录多开零串线**：切号前精准捕获每个受管终端的会话 ID 与启动参数，一键暂停 → 切号 → 原位恢复；支持对切号前正在「生成中」的 AGY 终端自动注入一次性 `-i` 续跑并唤醒子智能体。
- **低额度自动切号与防风控巡检**：支持低于设定阈值（如 ≤ 10% / ≤ 5%）自动切号，内置 5 分钟冷却、防乒乓校验、未纳管窗口拦截与 macOS 通知提醒、单账号串行错峰刷新。
- **混合账号池 & 双模式零耦合**：
  - 安装 **Magpie** 时自动合并 Magpie 与本地独立槽位为统一混合池，切号按账号来源自动路由；
  - 未安装 Magpie 时自动降级为独立模式，支持官方登录 / 本地导入 / 全品牌通用 API Key（仅加密存 macOS Keychain）。
- **运行日志持久化与快捷恢复**：自动落盘最近 200 条运行日志（含关联会话 ID 与一键复制恢复命令），电脑重启后亦可快速找回全部对话。
- **隐私打码保护**：账号邮箱、受管终端项目名与会话 ID 默认脱敏打码，支持一键全局切换与单条点击查看。

## 安全与合规边界

- 不代理或转发任何模型请求，所有请求 100% 由官方 CLI 直连；
- 不修改或注入任何官方 CLI 二进制；
- 状态文件与恢复快照仅存放在 `~/.local/state/agy-switch/`（目录 0700，文件 0600），不含任何凭据或聊天正文；API Key 与独立槽位凭据仅加密存于本机 macOS Keychain。

## 快速上手

### 方式一：下载 macOS 安装包（推荐，开箱即用）

1. 前往 [GitHub Releases](https://github.com/kaizaoji/Shellkeep/releases) 下载 `ShellKeep-v0.2.0-macOS.dmg`；
2. 双击打开 DMG，将 `ShellKeep.app` 拖入 `Applications` 文件夹并启动；
3. 首次启动会自动安装 `shellkeep` / `agy-wrap` / `codex-wrap` / `claude-wrap` 命令并拉起本地 Web 控制台（`http://127.0.0.1:19527`），既可在桌面原生窗口使用，也可一键在浏览器打开 Web 控制台。

### 方式二：直接运行源码脚本（仅需 Python 3.11+，无需安装 DMG）

```bash
# 1. 克隆仓库并安装命令到 ~/.local/bin
git clone https://github.com/kaizaoji/Shellkeep.git
cd Shellkeep
./install.sh

# 2. （推荐）开启交互式终端自动纳管：写入 ~/.zshrc 或 ~/.bashrc
eval "$(shellkeep shell-init)"

# 3. 直接启动本地 Web 控制台（默认监听 127.0.0.1:19527）
shellkeep ui

# 4. （可选）从源码编译 macOS 菜单栏 App 与 DMG 安装包
bash macos-menubar/build_app.sh --dmg
```

## 运行测试

```bash
python3 -m unittest discover -s tests -v
```

## 开源协议

本项目基于 [MIT License](LICENSE) 开源，可自由使用、修改与分发。
