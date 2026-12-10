<div align="center">

<img src="brand/logo/symbol-ui.svg" alt="ShellKeep Logo" width="84" height="84" />

# ShellKeep

**Switch accounts, never lose your terminal context.**

*A zero-dependency macOS session manager & smart account switcher for **Antigravity (`agy` / Gemini)**, **Codex**, and **Claude Code**.*

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Release](https://img.shields.io/github/v/release/kaizaoji/Shellkeep?color=3f6ee8&label=Release)](https://github.com/kaizaoji/Shellkeep/releases/latest)
[![macOS](https://img.shields.io/badge/macOS-13%2B-111827.svg)](#installation)
[![Python](https://img.shields.io/badge/Python-3.11%2B%20Stdlib%20Only-3776AB.svg)](#installation)
[![Website](https://img.shields.io/badge/Website-shellkeep.kaizaoji.com-2563eb.svg)](https://shellkeep.kaizaoji.com)

**English** · [简体中文](README.zh-CN.md) · [Website](https://shellkeep.kaizaoji.com) · [Download macOS DMG](https://github.com/kaizaoji/Shellkeep/releases/latest) · [Issues](https://github.com/kaizaoji/Shellkeep/issues)

</div>

---

## Why ShellKeep?

When running multiple AI CLI sessions across iTerm2, Ghostty, iGhostVT, Terminal, Warp, or tmux, hitting a 5-hour quota limit or expired login normally forces you to manually exit every terminal, copy conversation UUIDs, switch accounts, and painstakingly resume each session.

**ShellKeep** automates the entire lifecycle — **Pause → Switch → Resume in-place** — without proxying model traffic or patching any official CLI binary.

| Scenario | Without ShellKeep | With ShellKeep |
|---|---|---|
| **Quota hits 0% mid-task** | Manually exit every window, switch credentials, re-type `--conversation` IDs | One-click or automatic low-quota switch (`≤5% / ≤10% / ≤20%`) with in-place context restore |
| **Interrupted AGY subagents** | Terminal sits idle at `>` after restart; subagents stay dead until manually prompted | Detects `generating` terminals before pause and injects official `-i` continuation to revive subagents |
| **Multiple CLIs running together** | Switching one tool risks disrupting or corrupting others | Strict per-CLI isolation (`agy` / `codex` / `claude`) — switching AGY never interrupts Codex or Claude |
| **Magpie + Local accounts** | Fragmented tools and manual credential juggling | Unified **Hybrid Pool** merging Magpie accounts and local macOS Keychain slots with auto-routed switching |
| **Unexpected Mac reboot** | Hunting through history for lost conversation UUIDs | Persistent `run_logs.json` (`0600`) records every project, session ID, and one-click resume command |

---

## Supported Platforms

| Platform | CLI Command | Session Wrap & Restore | Live 5h/7d Quota | Magpie Sync | Local Keychain / API Key | Auto-Switch |
|---|---|---|---|---|---|---|
| **Antigravity (`agy` / Gemini)** | `agy` | Native (`presence/*.lock` + `-i` resume) | Yes (Gemini + Claude/GPT) | Yes | Yes | Yes |
| **Codex** | `codex` | Native (`codex resume <id>`) | Yes | Yes | Yes | Yes |
| **Claude Code** | `claude` | Native (`claude --resume <id>`) | Yes | Yes | Yes | Yes |
| **GitHub Copilot** | — | — | Yes | Yes | Yes | — |
| **Kimi** | — | — | — | — | API Key (Keychain) | — |
| **DeepSeek** | — | — | — | — | API Key (Keychain) | — |

---

## Visual Tour

### Desktop Dashboard & Session Orchestrator
Monitor multi-platform 5h/7d quotas and all managed terminals side-by-side. Pause, restart, resume, locate exact terminal tabs, or trigger smart account switching with a single click.

![ShellKeep Dashboard](docs/screenshots/dashboard.png)

### Web Console & Hybrid Account Pool
Both the native macOS desktop window and the browser Web console (`http://127.0.0.1:19527`) share the same glassmorphic UI. Manage Magpie accounts and local Keychain slots together, configure low-quota auto-switching, and calibrate plans inline.

![ShellKeep Account Management](docs/screenshots/accounts.png)

### macOS Menubar Popover
Always one click away in your macOS menu bar — showing live managed terminal counts, bottleneck remaining quota, collapsible account cards, and real-time step-by-step switch progress.

<p align="center">
  <img src="docs/screenshots/popover.png" alt="ShellKeep Menubar Popover" width="420" />
</p>

### Persistent Run Logs & One-Click Session Recovery
Every switch, pause, resume, snapshot, and adoption event is persisted locally (`0600`) along with project names, conversation IDs, and one-click `cd <dir> && <resume_cmd>` recovery buttons.

![ShellKeep Persistent Run Logs](docs/screenshots/logs.png)

---

## Key Capabilities

- **Zero-Context-Loss Antigravity (`agy`) Switching**
  - Captures active `presence/<uuid>.lock` session IDs and full launch flags (`--model`, `--effort`, `--dangerously-skip-permissions`, etc.) before pausing.
  - Automatically detects terminals in `generating` state right before pause and uses `agy`'s official one-shot `-i` (`--prompt-interactive`) flag after a successful switch to resume interrupted tasks and revive subagents (`subagents / swarm`), while leaving idle terminals untouched.
  - Built-in exponential retry (~35s) for transient `in the middle of a turn` locks when `agy` or the Antigravity app is finishing a turn.
- **Native Zero-Friction Wrapping (`shell-init`)**
  - Add one line (`eval "$(shellkeep shell-init)"`) to `~/.zshrc` or `~/.bashrc` and simply type `agy`, `codex`, or `claude` as usual — interactive sessions are wrapped transparently while non-interactive scripts pass straight through.
  - Wrapper processes automatically self-reload in-place (`os.execv`) on resume whenever ShellKeep is updated, keeping your original PID, terminal tab, and session intact.
- **Deep Magpie Integration + Standalone Hybrid Pool**
  - Pairs seamlessly with **Magpie** for live multi-account 5h/7d quota tracking, plan auto-sync (upgrades/downgrades automatically reflect on refresh), and direct account switching.
  - Works completely standalone without Magpie via native macOS Keychain account slots and API Key slots; when both are present, ShellKeep unifies them into a single Hybrid Pool with clear source badges (`Magpie` / `Local`) and automatic switch routing.
- **Anti-Ban Conservative Polling & Hard Safety Guardrails**
  - Idle backup accounts refresh serially one-at-a-time every 15–30 minutes with 45–90s random staggering. Only the single active account with running terminals uses conservative IDE-like monitoring (10 min healthy / 5 min near threshold).
  - Pre-switch unmanaged process guard strictly blocks switching if a stray CLI process is detected, sends a native macOS notification naming the blocking window, and offers one-click **Locate** & **Adopt**.
  - Built-in GitHub Releases update checker & one-click `.dmg` downloader in the **About** page.

---

## Architecture & Switch Flow

```text
  [1. Unmanaged Pre-Check] ──▶ Stray CLI found? ──▶ Block + macOS Alert + One-Click Adopt
            │ (0 unmanaged)
            ▼
  [2. SIGUSR1 Graceful Pause] ──▶ Capture conversation ID, argv & generating state → snapshot
            │
            ▼
  [3. Credential Switch]      ──▶ Auto-route Magpie / Keychain slot (auto-retry mid-turn lock)
            │
            ▼
  [4. SIGUSR2 In-Place Wake]  ──▶ Resume all terminals in original tabs; auto -i continue active AGY tasks
```

---

## Installation

> **Requirements**: macOS 13+ and Python 3.11+ (zero third-party Python packages). **Magpie is optional.**

### Option 1: macOS DMG Installer (Recommended — Out of the Box)

1. Download **`ShellKeep-v0.2.0-macOS.dmg`** from [GitHub Releases](https://github.com/kaizaoji/Shellkeep/releases/latest) (or via [shellkeep.kaizaoji.com](https://shellkeep.kaizaoji.com)).
2. Open the DMG and drag `ShellKeep.app` into `Applications`.
3. Launch `ShellKeep.app` — it bundles the zero-dependency Python runtime, automatically installs `~/.local/bin/shellkeep` (`agy-wrap` / `codex-wrap` / `claude-wrap`), and starts the local Web server (`http://127.0.0.1:19527`) powering both the native desktop app and browser Web console.

### Option 2: Run from Source (Web Console Only, No DMG Needed)

```bash
# 1. Clone and install CLI commands to ~/.local/bin
git clone https://github.com/kaizaoji/Shellkeep.git
cd Shellkeep
./install.sh

# 2. (Recommended) Enable transparent wrapping in ~/.zshrc or ~/.bashrc
eval "$(shellkeep shell-init)"

# 3. Start the local Web console (listens on 127.0.0.1:19527)
shellkeep ui
```

### Build macOS App & DMG from Source

```bash
# Build local .app bundle
bash macos-menubar/build_app.sh

# Build and install to ~/Applications/ShellKeep.app
bash macos-menubar/build_app.sh --install

# Build redistributable DMG (dist/ShellKeep-v0.2.0-macOS.dmg)
bash macos-menubar/build_app.sh --dmg
```

---

## CLI Reference

| Command | Description |
|---|---|
| `shellkeep ui` | Start local Web console & open in browser (`--no-open` for headless, `--lan` for LAN mode) |
| `shellkeep list` | List all managed terminal instances, conversation IDs, and states |
| `shellkeep snapshot` | Write & print recovery commands for all managed terminals |
| `shellkeep shell-init` | Print zsh/bash auto-wrap functions (`agy`, `codex`, `claude`) |
| `agy-wrap` / `codex-wrap` / `claude-wrap` | Explicitly launch a managed CLI session (optional once `shell-init` is enabled) |
| `python3 agy_keep.py uninstall` | Remove symlinks from `~/.local/bin` (preserves user config & logs) |

---

## Security & Privacy

- **Zero Traffic Interception**: Never proxies or forwards model requests; never patches or injects into official CLI binaries.
- **Local-First Loopback Server**: Binds strictly to `127.0.0.1:19527` by default with `X-AgyKeep-Token` authentication. In optional LAN mode, high-risk endpoints (launching terminals, upgrading CLI) remain strictly locked to loopback clients.
- **Strict File Permissions**: State metadata & persistent logs live in `~/.local/state/agy-switch/` (`0700` dir, `0600` files) with zero plaintext credentials or chat content. Credentials & API keys are stored exclusively in macOS Keychain.
- **Built-In Privacy Masking**: Emails, project names, and conversation IDs are masked by default across UI, logs, copy, and TXT exports.

---

## Development & Testing

```bash
python3 -m unittest discover -s tests -v
```

All tests run in isolated temporary state directories with `DummyProvider` and never touch real user credentials or live terminal sessions.

---

## License

Released under the **[MIT License](LICENSE)** — free for personal and commercial use, modification, and redistribution.

<div align="center">
  <br />
  <a href="https://shellkeep.kaizaoji.com">shellkeep.kaizaoji.com</a> · <a href="https://github.com/kaizaoji/Shellkeep">GitHub</a> · <a href="README.zh-CN.md">简体中文文档</a>
</div>
