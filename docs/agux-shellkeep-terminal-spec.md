# Agux × ShellKeep 终端编号、会话纳管与一键定位对接规格（v1）

> 对接背景：用户在 Agux（含 `Agux.app` 与 `Agux Test.app`）「指挥台 → 独立终端」中运行 `Claude`、`Codex`、`Pi`、`AGY` 时，希望在 **ShellKeep** 中像 `iGhostVT #69` 一样看到**一致的 Agux 原生终端短编号（如 `Agux #12`）**、支持**一键精准跳转定位到对应 Agux 终端标签页**，并避免父进程环境变量污染阻断会话托管。
>
> **ShellKeep 侧已完成预接入**（零轮询开销、基于文件 mtime 缓存与 `0600` 权限校验），Agux 侧只需按本规格落地以下 **4 项改动** 即可全自动打通。

---

## 一、Agux 侧需配合的 4 项改动

### 1. 导出终端短编号与 TTY 只读映射表：`terminal-surfaces.json`（核心）

因 Agux Socket 默认运行在 `AGUX_SOCKET_MODE=aguxOnly`（外部 `ShellKeep.app` 无子进程私有的 `AGUX_SOCKET_CAPABILITY`，直连会被拒绝），请 Agux 在终端 surface 创建、关闭、重命名、切换 TTY 或焦点变化时，以**同目录临时文件 + `rename` 原子写（权限 `0600`）**输出映射文件：

- **正式版路径**：`~/.agux/term/terminal-surfaces.json`
- **测试/开发版路径**：`~/.agux-test/term/terminal-surfaces.json`

#### JSON Schema（`agux.terminal_surfaces.v1`）
```json
{
  "schema": "agux.terminal_surfaces.v1",
  "updated_at": 1798171200.123,
  "app_pid": 47953,
  "bundle_id": "com.agux.app.test",
  "app_path": "/Applications/Agux.app",
  "cli_path": "/Applications/Agux.app/Contents/Resources/bin/agux",
  "socket_path": "/tmp/agux-debug-com-agux-app-test.sock",
  "cap_file": "/Users/macgpt/.agux-test/term/shellkeep-focus.cap",
  "focus_url_scheme": "agux-dev",
  "supports_focus_url": false,
  "surfaces": [
    {
      "short_id": "12",
      "tty": "/dev/ttys047",
      "title": "Codex · 946",
      "surface_title": "Agux-946",
      "cwd": "/private/tmp/Agux-946",
      "workspace_id": "4AB5B856-CB09-4C92-93FC-541286C1C4C3",
      "workspace_ref": "workspace:1008210028",
      "pane_ref": "pane:1008210029",
      "surface_id": "C94D9186-3AE0-488D-A235-97090D9FCB59",
      "surface_ref": "surface:1008210029",
      "window_ref": "window:1008210000",
      "standalone": true
    }
  ]
}
```

#### 短编号（`short_id`）与 UI 对齐约定
1. **单调简短**：每个终端 surface 分配人可读的递增正整数字符串（如 `"1"`, `"2"`, ..., `"12"`，应用生命周期内不回收复用，与 `iGhostVT #69` 体验一致）。
2. **注入子进程环境**：Agux 在派生终端 PTY 时同步注入环境变量 **`AGUX_TERMINAL_ID=<short_id>`**（ShellKeep 的 `*-wrap` 启动时已原生读取 `AGUX_TERMINAL_ID`！）。
3. **Agux 侧边栏 UI 可视化**：建议在 Agux 左侧「独立终端」列表每行标题旁（或右侧状态区）以弱化等宽徽标展示 `#12`，确保用户在 Agux 侧边栏与 ShellKeep 控制台看到的编号 **100% 一致**（`Agux #12`）。

---

### 2. 提供本机同 UID 一键聚焦目标终端标签页通道（二选一，ShellKeep 均已支持）

当用户在 ShellKeep 点击某个 `Agux #12` 终端的「定位」按钮时，ShellKeep 按以下优先级自动调用：

- **方式 A（推荐，复用现有 `agux` CLI）**：
  - Agux 启动时将当前实例的 Socket 聚焦凭据写入 `0600` 私有文件 `~/.agux(-test)/term/shellkeep-focus.cap`（内容即单行 capability token，并在 `terminal-surfaces.json` 的 `cap_file` 字段填入该路径；若支持最小权限，该 token 仅允许 `select-workspace` / `focus-panel` / `focus-window` / `tree`）。
  - ShellKeep 校验 `cap_file` 为当前 UID 所有、非软链且权限为 `0600` 后，自动携带 `AGUX_SOCKET_PATH` 与 `AGUX_SOCKET_CAPABILITY` 执行：
    1. `<cli_path> select-workspace --workspace <workspace_ref>`
    2. `<cli_path> focus-panel --panel <surface_ref> --workspace <workspace_ref>`
    3. `open -a <app_path>` 将对应 `Agux.app` / `Agux Test.app` 窗口前置激活。
- **方式 B（URL Scheme 备选）**：
  - 在 `terminal-surfaces.json` 中设 `"supports_focus_url": true` 与 `"focus_url_scheme": "agux"`（或 `"agux-dev"`），并处理 `<scheme>://focus?workspace=<workspace_id>&surface=<surface_id>` 自动选中对应独立终端并前置窗口。

---

### 3. 派生独立终端 PTY 前净化外层继承的 `SHELLKEEP_*` 环境变量（必做，约 5 行代码）

- **实测问题**：当开发者从受管终端（如 `iGhostVT` 里的 `agy-wrap #K44`）启动 `Agux DEV` 时，`Agux` 主进程会继承外层的 `SHELLKEEP_WRAPPED=1`、`AGY_KEEP_WRAPPED=1`、`SHELLKEEP_KEEP_ID=K44`、`SHELLKEEP_TTY=/dev/ttys019`、`LC_TERMINAL=iGhostVT` 等变量，并原样传给 Agux 内所有新建终端，导致终端内的自动纳管误判以及宿主身份混淆。
- **修复要求**：Agux 在 spawn 任何终端子进程（`/usr/bin/login` 或直接 shell）前，统一剔除以下外层继承变量：
  ```text
  SHELLKEEP_WRAPPED
  AGY_KEEP_WRAPPED
  SHELLKEEP_NO_WRAP
  AGY_KEEP_NO_WRAP
  SHELLKEEP_KEEP_ID
  SHELLKEEP_WRAP_ID
  SHELLKEEP_AGENT
  SHELLKEEP_PROJECT
  SHELLKEEP_CWD
  SHELLKEEP_TTY
  SHELLKEEP_TERMINAL_APP
  LC_TERMINAL
  ITERM_SESSION_ID
  TERM_SESSION_ID
  ```

---

### 4. 「独立终端」交互式会话默认委托 `shellkeep <agent>-wrap` 托管启动（必做，实现与受管终端完全一致体验）

- **现状根因**：Agux「独立终端」通过 `zsh -lc` 非交互登录 Shell 直接调用内置 `agux-codex-wrapper` / `agux-claude-wrapper` / `agux-pi-wrapper` / `Resources/bin/agy`，绕过了用户 `~/.zshrc` 中的 `eval "$(shellkeep shell-init)"`，导致 Agux 内打开的 `Codex`、`Claude`、`Pi`、`AGY` 全部落入 ShellKeep 底部的「未纳管窗口」（无法分配 `#K` 托管编号、无法暂停/原位恢复，且在切号时会作为野生进程触发拦截）。
- **对接协议（ShellKeep 已原生支持 `SHELLKEEP_WRAP_BIN` 透传）**：
  在 `agux-codex-wrapper`、`agux-claude-wrapper`、`agux-pi-wrapper`、`Resources/bin/agy` 最终 `exec "$REAL_<CLI>" ...` 之前，当满足以下全部条件时，委托 `shellkeep` 托管启动：
  1. 当前为交互式独立终端（`[ -t 0 ] && [ -t 1 ]`）；
  2. **非**团队编排成员 / 隔离沙箱 / 无头单次调用（即无 `agux_claude_managed_role`、无 `AGUX_MANAGED_SANDBOX_PROFILE`、`AGUX_CLAUDE_HEADLESS != 1`，且参数不含 `-p` / `--print` / `exec` / `app-server`）；
  3. 用户未显式禁用（`[ -z "${SHELLKEEP_NO_WRAP:-}" ] && [ -z "${AGY_KEEP_NO_WRAP:-}" ]`），且本机存在可执行的 `shellkeep`（优先 `"$HOME/.local/bin/shellkeep"` 或 `command -v shellkeep`）。
- **标准调用示例（以 `agux-codex-wrapper` 为例，`claude-wrap` / `pi-wrap` / `agy-wrap` 同理）**：
  ```bash
  _sk_bin="${HOME}/.local/bin/shellkeep"
  [[ -x "$_sk_bin" ]] || _sk_bin="$(command -v shellkeep 2>/dev/null || true)"
  if [[ -n "$_sk_bin" && -t 0 && -t 1 && -z "${SHELLKEEP_NO_WRAP:-}" && -z "${AGY_KEEP_NO_WRAP:-}" && -z "${SHELLKEEP_WRAPPED:-}" ]]; then
      SHELLKEEP_WRAP_BIN="$REAL_CODEX" exec "$_sk_bin" codex-wrap \
          "${agux_codex_native_computer_use_args[@]}" \
          "${agux_codex_computer_use_args[@]}" \
          "${agux_codex_notice_args[@]}" \
          "${agux_codex_session_args[@]}"
  fi
  ```
  - ShellKeep 的 `run_wrap_loop` 会读取 `SHELLKEEP_WRAP_BIN` 直接拉起 Agux 解析好的真实二进制，自动在子进程环境中剔除 `SHELLKEEP_WRAP_BIN`，并 100% 透传 Agux 注入的 `--settings`、Computer Use MCP、Hooks 与 Pi Extension 参数。
  - 落地后，Agux 独立终端打开即自动进入 ShellKeep 顶部「**受管终端**」分组（获得 `#K` 编号 + `Agux #12` 标签定位 + 闲置/思考波形 + 一键切号无损暂停与原位恢复）。

---

## 二、ShellKeep 侧已同步落地的兼容能力

1. **跨 `login(root)` 父进程链识别**：已修复 `/usr/bin/login`（`euid=0`）导致的 `KERN_PROC_UID` 断链问题，Agux 内所有终端现已精准识别为 `Agux`（不再误显示为 `Terminal`）。
2. **`Agux Test.app` 客户端配置白名单**：已放行 `~/.agux-test/term/` 与 `~/.agux-test/hooks/`，不再将 `Agux Test.app` 内的日常 `Claude` 终端误判为自动化测试沙箱隐藏。
3. **跨 TTY 自动纠偏纳管**：`shellkeep shell-init` 已校验 `SHELLKEEP_TTY == 当前 tty`，即使外层残留 `SHELLKEEP_WRAPPED=1` 也能在新 PTY 中正常自动纳管。
4. **`Pi` 终端适配器**：已新增 `PiAdapter`（`shellkeep pi-wrap`），完整识别并展示 Agux / iGhostVT 中的交互式 `Pi` 终端。
5. **`terminal-surfaces.json` 与一键定位预接入**：Agux 按本规格写出文件后，无需升级 ShellKeep，控制台与菜单栏即刻自动显示 `Agux #12` 并支持一键精准跳转标签页。
