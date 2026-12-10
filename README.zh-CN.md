<div align="center">

<img src="brand/logo/symbol-ui.svg" alt="ShellKeep Logo" width="84" height="84" />

# ShellKeep

**换壳不换身 —— 切换账号，永不丢失终端上下文。**

*面向 **Antigravity (`agy` / Gemini 反重力)**、**Codex**、**Claude Code** 的零依赖 macOS 跨终端会话托管与智能切号工具。*

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Release](https://img.shields.io/github/v/release/kaizaoji/Shellkeep?color=3f6ee8&label=Release)](https://github.com/kaizaoji/Shellkeep/releases/latest)
[![macOS](https://img.shields.io/badge/macOS-13%2B-111827.svg)](#安装与使用)
[![Python](https://img.shields.io/badge/Python-3.11%2B%20纯标准库-3776AB.svg)](#安装与使用)
[![Website](https://img.shields.io/badge/Website-shellkeep.kaizaoji.com-2563eb.svg)](https://shellkeep.kaizaoji.com)

[English](README.md) · **简体中文** · [官方网站](https://shellkeep.kaizaoji.com) · [下载 macOS DMG](https://github.com/kaizaoji/Shellkeep/releases/latest) · [问题反馈](https://github.com/kaizaoji/Shellkeep/issues)

</div>

---

## 为什么需要 ShellKeep？

当你同时在 iTerm2、Ghostty、iGhostVT、Terminal、Warp 或 tmux 里开着多个 **Antigravity (`agy`)、Codex、Claude Code** 终端时，一旦 5 小时额度耗尽或账号登录过期，传统方式只能逐个手动退出终端、抄写会话 ID、切完号再逐个敲恢复命令——不仅打断思路，正在执行的子智能体任务也会全部中断。

**ShellKeep** 把整套流程变成全自动闭环：**一键暂停 → 安全切号 → 原位无缝恢复上下文**，全程不代理模型流量、不修改任何官方 CLI 二进制。

| 使用场景 | 传统手动方式 | 使用 ShellKeep |
|---|---|---|
| **Antigravity 额度见底** | 逐个退出终端 → 切号 → 手工抄 `--conversation` 恢复 | 一键或自动低额度切号（`≤5% / ≤10% / ≤20%`），全部终端原位无缝恢复 |
| **切号时子智能体被中断** | 重启后停在 `>` 等待，子智能体全部停摆 | 暂停前自动识别「生成中」终端，切号后通过官方 `-i` 自动续跑并唤醒子智能体 |
| **多平台 CLI 同时运行** | 切号容易互相干扰或并发写坏凭据 | 严格按 CLI 分池隔离（`agy` / `codex` / `claude`），切 AGY 绝不打断 Codex/Claude |
| **Magpie + 本地槽位混用** | 工具割裂、切换方式不统一 | 自动融合为 **统一混合池**，来源徽章清晰区分、切号自动路由 |
| **电脑意外重启 / 断电** | 翻遍历史命令找回各个项目的会话 ID | 运行日志持久化落盘（`0600`），附带项目名、会话 ID 与一键复制恢复命令 |

---

## 支持平台一览

| 平台 | CLI 命令 | 跨终端托管与恢复 | 实时 5h/7d 额度 | 配合 Magpie | 本地 Keychain / API Key | 低额度自动切号 |
|---|---|---|---|---|---|---|
| **Antigravity (`agy` / Gemini)** | `agy` | 原生支持（`presence/*.lock` + `-i` 续跑） | 支持（Gemini + Claude/GPT） | 支持 | 支持 | 支持 |
| **Codex** | `codex` | 原生支持（`codex resume <id>`） | 支持 | 支持 | 支持 | 支持 |
| **Claude Code** | `claude` | 原生支持（`claude --resume <id>`） | 支持 | 支持 | 支持 | 支持 |
| **GitHub Copilot** | — | — | 支持 | 支持 | 支持 | — |
| **Kimi** | — | — | — | — | API Key（Keychain） | — |
| **DeepSeek** | — | — | — | — | API Key（Keychain） | — |

---

## 高清界面预览

### 1. 桌面主控台 · 总览工作台
左侧实时呈现多平台账号 5h/7d 分组额度子卡与智能切号推荐，右侧统一管控所有受管终端，支持一键暂停、重启、恢复、窗口精准定位（含 iGhostVT 标签页直达）：

![ShellKeep 总览工作台](docs/screenshots/dashboard.png)

### 2. Web 控制台 · 混合账号池与自动切号策略
原生桌面窗口与浏览器 Web 端（`http://127.0.0.1:19527`）共享同一套玻璃态界面。支持 Magpie 与本地独立槽位混合展示、5h/7d 严格对齐、低额度自动切号阈值与套餐胶囊在线校准：

![ShellKeep 账号管理与自动切号策略](docs/screenshots/accounts.png)

### 3. macOS 顶部菜单栏下拉弹窗
常驻 macOS 顶部菜单栏，实时显示受管终端数量与当前最低余量；点开即可切换平台、展开/折叠账号额度子卡、一键智能切号并查看实时分步进度：

<p align="center">
  <img src="docs/screenshots/popover.png" alt="ShellKeep 顶部菜单栏下拉弹窗" width="420" />
</p>

### 4. 运行日志持久化与会话 ID 快捷恢复
所有切号、暂停、恢复、快照与纳管记录均持久化保存（`run_logs.json`，`0600` 权限），支持按项目名或会话 ID 搜索，展开即可一键复制会话 ID 或 `cd <目录> && <恢复命令>`：

![ShellKeep 运行日志与会话恢复](docs/screenshots/logs.png)

---

## 核心能力详解

### 1. Antigravity (`agy` / Gemini 反重力) 无缝切号与上下文恢复
- **精准会话捕获**：暂停前通过 `lsof` 读取 `presence/<uuid>.lock` 真实会话 ID，完整保留 `--model`、`--effort`、`--dangerously-skip-permissions` 等启动参数与原工作目录。
- **中断任务与子智能体自动续跑**：自动检测切号前正在「生成中」的 `agy` 终端，切号成功后仅对这些中断终端注入官方一次性 `-i`（`--prompt-interactive`）续跑指令，自动唤醒被重启中断的 `subagents / swarm`；闲置终端静默恢复不消耗新号额度。
- **瞬态对话锁自动重试**：切号时若遇到 Antigravity 刚退出或桌面端正在收尾的 `in the middle of a turn` 锁，自动退避重试（最长约 35 秒），显著提升切号一次成功率。

### 2. 原生支持 Codex、Claude Code 与零感自动纳管
- 完整支持 **Codex** 与 **Claude Code** 的跨终端暂停、切号、原位恢复与权限预设，按 CLI 分池隔离、互不干扰。
- 在 `~/.zshrc` / `~/.bashrc` 加入一行 `eval "$(shellkeep shell-init)"` 后，日常直接输入 `agy`、`codex`、`claude` 即可自动纳管（无需加 `-wrap`，非交互脚本自动透传）；更新 ShellKeep 后托管进程还支持通过 `os.execv` 原地热重载。

### 3. 深度配合 Magpie，同时支持无 Magpie 独立运行
- **配合 Magpie（推荐）**：自动对接本机 `magpie`，读取 Antigravity / Codex / Claude 多账号 5h/7d 实时额度与套餐等级（账号升级 Ultra / Max 或降级 Free 后自动同步，也可点击胶囊手动校准），实现一键直切与低额度自动切号。
- **独立模式 & 混合池**：未安装 Magpie 亦可独立运行，支持将官方登录态镜像至本机 macOS Keychain 槽位及全品牌 API Key 槽位；同时存在 Magpie 与本地槽位时自动合并为统一混合池，切号按来源自动路由。

### 4. 防封号保守巡检与安全合规设计
- **防风控巡检节奏**：闲置备选账号每 15~30 分钟全局串行单账号错峰刷新（随机间隔 45~90 秒）；仅对存在运行中终端的当前 1 个活跃账号采用贴近官方 IDE 频率的保守巡检（余量充足 10 分钟 / 接近阈值 5 分钟），绝不并发扫接口。
- **野生进程强安全拦截**：切号前强制预检未受管 CLI 进程（含 1.2 秒复检防误拦），发现即拦截并弹出 macOS 系统横幅通知点名拦路窗口，提供「定位」与「一键纳管」。
- **内置在线检查更新**：关于页直连 GitHub Releases 检查新版本，发现新版本可一键下载 `.dmg` 并自动挂载打开。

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

> **运行前提**：面向 **macOS 13+**，需本机已安装 **Python 3.11+**（零第三方 Python 依赖）；**Magpie 为可选组件**，不安装亦可完整使用。

### 方式一：安装 macOS DMG 客户端（推荐，开箱即用）

1. 前往 [GitHub Releases](https://github.com/kaizaoji/Shellkeep/releases/latest)（或访问官网 [shellkeep.kaizaoji.com](https://shellkeep.kaizaoji.com)）下载 **`ShellKeep-v0.2.2-macOS.dmg`**；
2. 双击打开 DMG，将 `ShellKeep.app` 拖入 `Applications` 文件夹并启动；
3. **内置零依赖运行时**：首次打开会自动安装 `~/.local/bin/shellkeep`（及 `agy-wrap` / `codex-wrap` / `claude-wrap`）并在后台拉起本地服务（`127.0.0.1:19527`），同时提供 **顶部菜单栏弹窗 + 原生桌面窗口 + 浏览器 Web 控制台**。

### 方式二：直接运行源码脚本（纯 Web 控制台，无需安装 DMG）

```bash
# 1. 克隆仓库并安装命令到 ~/.local/bin
git clone https://github.com/kaizaoji/Shellkeep.git
cd Shellkeep
./install.sh

# 2. （推荐）开启交互式终端自动纳管：写入 ~/.zshrc 或 ~/.bashrc
eval "$(shellkeep shell-init)"

# 3. 启动本地 Web 控制台（默认监听 127.0.0.1:19527 并自动在浏览器打开）
shellkeep ui
```

### 从源码构建 macOS App 与 DMG 安装包

```bash
# 仅编译本地 .app
bash macos-menubar/build_app.sh

# 编译并安装到 ~/Applications/ShellKeep.app
bash macos-menubar/build_app.sh --install

# 编译并生成可分发 DMG 安装包（输出至 dist/ShellKeep-v0.2.2-macOS.dmg）
bash macos-menubar/build_app.sh --dmg
```

---

## 常用命令速查

| 命令 | 说明 |
|---|---|
| `shellkeep ui` | 启动本地 Web 控制台并在浏览器打开（`--no-open` 仅后台运行，`--lan` 开启局域网模式） |
| `shellkeep list` | 查看当前所有受管终端、会话 ID 与状态 |
| `shellkeep snapshot` | 手动刷新并输出全部受管终端的恢复命令快照 |
| `shellkeep shell-init` | 输出 zsh/bash 自动纳管函数，加入 `~/.zshrc` 后直接敲 `agy` / `codex` / `claude` 即可受管 |
| `agy-wrap` / `codex-wrap` / `claude-wrap` | 手动以受管模式启动对应 CLI（启用 `shell-init` 后无需加 `-wrap`） |
| `python3 agy_keep.py uninstall` | 卸载 `~/.local/bin` 下的软链接（保留本地配置与运行日志） |

---

## 安全与隐私承诺

- **零流量中转**：不代理、不转发任何模型 API 请求；不修改或注入官方 CLI 二进制。
- **默认仅回环监听**：本地服务默认只监听 `127.0.0.1:19527`，所有 API 经 `X-AgyKeep-Token` 鉴权；局域网模式下高危接口（拉起终端、升级 CLI）强制锁定仅允许本机调用。
- **严格文件权限**：状态元数据与持久化日志仅存于 `~/.local/state/agy-switch/`（目录 `0700`，文件 `0600`），不含明文凭据与聊天正文；凭据与 API Key 仅加密存于本机 macOS Keychain。
- **默认隐私脱敏**：账号邮箱、项目名与会话 ID 默认打码，复制与导出日志同步遵守隐私开关。

---

## 运行测试

```bash
python3 -m unittest discover -s tests -v
```

---

## 开源协议

本项目基于 **[MIT License](LICENSE)** 开源，可自由使用、修改与分发。

<div align="center">
  <br />
  <a href="https://shellkeep.kaizaoji.com">shellkeep.kaizaoji.com</a> · <a href="https://github.com/kaizaoji/Shellkeep">GitHub</a> · <a href="README.md">English README</a>
</div>
