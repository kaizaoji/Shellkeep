<div align="center">

<img src="brand/logo/symbol-ui.svg" alt="ShellKeep Logo" width="84" height="84" />

# ShellKeep

**Switch accounts, never lose your terminal context.**

*A zero-dependency macOS session manager & native account switcher for **Antigravity (`agy` / Gemini)**, **Codex**, and **Claude Code**.*

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Release](https://img.shields.io/github/v/release/kaizaoji/Shellkeep?color=3f6ee8&label=Release)](https://github.com/kaizaoji/Shellkeep/releases/latest)
[![Tests](https://img.shields.io/badge/Tests-79%20Passed-2e9549.svg)](#development--testing)
[![macOS](https://img.shields.io/badge/macOS-13%2B-111827.svg)](#installation)
[![Python](https://img.shields.io/badge/Python-3.11%2B%20Stdlib%20Only-3776AB.svg)](#installation)
[![Website](https://img.shields.io/badge/Website-shellkeep.kaizaoji.com-2563eb.svg)](https://shellkeep.kaizaoji.com)

**English** · [简体中文](README.zh-CN.md) · [Website](https://shellkeep.kaizaoji.com) · [Download macOS DMG](https://github.com/kaizaoji/Shellkeep/releases/latest) · [Issues](https://github.com/kaizaoji/Shellkeep/issues)

</div>

---

![ShellKeep Dashboard](docs/screenshots/dashboard.png)

### 30-Second Quick Start

```bash
# Option A: Download ShellKeep-v0.3.4-macOS.dmg from Releases & drag to Applications
# Option B: Run directly from source (Web console only, no DMG needed)
git clone https://github.com/kaizaoji/Shellkeep.git && cd Shellkeep
./install.sh && eval "$(shellkeep shell-init)" && shellkeep ui
```

---

## Why Native Switching? (Minimizing Risk)

**Core principle:** ShellKeep only performs operations that official CLIs already support natively — **gracefully pausing processes → switching local credentials → resuming with official CLI flags** (`--conversation`, `-i`, `codex resume`, `claude --resume`).

| Dimension | Typical Proxy / Patch Switchers | **ShellKeep (Native Approach)** |
|---|---|---|
| **Model Traffic** | Intercepts & forwards API traffic through a local proxy or gateway | **Direct official CLI connection** — ShellKeep never touches model traffic |
| **CLI Binary** | Patches, wraps internals, or injects into official binaries | **100% untouched official binaries** (`agy` / `codex` / `claude`) |
| **Switch Timing** | Hot-swaps tokens mid-request, risking corrupted sessions or flags | **Graceful `SIGUSR1` pause first**, verifies 0 unmanaged processes, then switches |
| **Quota Checks** | Concurrently sweeps all accounts on aggressive timers | **Serial single-account staggered checks** with per-account `Auto Refresh` switches & automatic hibernation for exhausted (`0%`) accounts until reset |
| **Context Recovery** | Reconstructs or replays synthetic prompts | Uses official **`--conversation` / `-i` / `resume`** flags natively |

> **Disclaimer:** Using native CLI flows and conservative single-account polling significantly reduces risk compared to API proxies or binary patches, but cannot guarantee account immunity. Please always respect each provider's Terms of Service.

---

## Supported Platforms

| Platform | CLI Command | Session Wrap & Restore | Live 5h/7d Quota | Magpie Integration | Local Keychain / API Key | Auto-Switch |
|---|---|---|---|---|---|---|
| **Antigravity (`agy` / Gemini)** | `agy` | Native (`presence/*.lock` + `-i` resume) | Yes (Gemini + Claude/GPT) | Yes | Yes | Yes |
| **Codex** | `codex` | Native (`codex resume <id>`) | Yes | Yes | Yes | Yes |
| **Claude Code** | `claude` | Native (`claude --resume <id>`) | Yes | Yes | Yes | Yes |
| **GitHub Copilot** | — | — | Yes | Yes | Yes | — |
| **Kimi** | — | — | — | — | API Key (Keychain) | — |
| **DeepSeek** | — | — | — | — | API Key (Keychain) | — |

---

## Visual Tour

### AI Integration (MCP) & One-Click Terminal Locate
Built-in zero-dependency Stdio MCP server (`shellkeep mcp`) with a dedicated bottom-right **AI Access** button & modal. Let **Antigravity (`agy`)**, **Claude Code**, and **Codex** query live project terminals (dual IDs `#K1` + `iGhostVT #80` / `iTerm2 W1:T2` / `tmux S:W.P`, task notes, and accurate `idle / thinking / running_tool` states) with default current-project isolation, optional same-project guarded forwarding (fail-closed idle check, first-send confirmation, zero access to switching/login/screens), and one-click **Locate Window** + **Copy Terminal Location** across all major macOS terminals.

![ShellKeep AI Access (MCP)](docs/screenshots/ai-mcp.png)

> **Tip — Teaching AI agents to use ShellKeep MCP automatically:**
> 1. Click **AI Access** in the bottom-right footer, choose **Read-Only** or **Same-Project Send**, click **Write Config** for Antigravity / Claude Code / Codex, and restart the CLI.
> 2. In chat, simply say *"Use shellkeep to list terminals in this project and see which one is idle"* or *"Use shellkeep to send a message to Claude (note T4) in this project"*.
> 3. For automatic protection across all repos, click **Copy Rule** in the AI Access modal and paste it into your global `AGENTS.md` / `CLAUDE.md`.

### Web Console & Hybrid Account Pool
Both the native macOS desktop window and browser Web console (`http://127.0.0.1:19527`) share the same glassmorphic UI. Manage Magpie accounts and local Keychain slots in one unified Hybrid Pool with official decimal quota precision, live per-account batch refresh progress, independent **Auto Refresh** switches (auto-pausing `0%` / near-zero accounts until reset), low-quota auto-switching (`≤5% / ≤10% / ≤20%`), and inline plan calibration.

![ShellKeep Account Management](docs/screenshots/accounts.png)

### macOS Menubar Popover
Always one click away in your menu bar — showing live managed terminal counts, bottleneck remaining quota, collapsible 5h/7d quota sub-cards, quick backup/auto-switch toggles, project-grouped terminal controls, and real-time step-by-step switch progress.

<p align="center">
  <img src="docs/screenshots/popover.png" alt="ShellKeep Menubar Popover" width="420" />
</p>

### Persistent Run Logs & One-Click Session Recovery
Every switch, pause, resume, snapshot, and adoption event is persisted locally (`run_logs.json`, `0600`) with project names, conversation IDs, and one-click `cd <dir> && <resume_cmd>` recovery buttons — so even after an unexpected reboot, every conversation is recoverable in seconds.

![ShellKeep Persistent Run Logs](docs/screenshots/logs.png)

---

## Key Capabilities

- **Zero-Context-Loss Antigravity (`agy`) Switching & Finder-Style Project Grouping**
  - Captures active `presence/<uuid>.lock` session IDs and full launch flags (`--model`, `--effort`, `--dangerously-skip-permissions`, etc.) before pausing.
  - Detects terminals in `generating` state before pause: during low-quota auto-switching, politely defers switching (up to 5 minutes while above the hard floor) so active generations aren't interrupted mid-stream; after switching, injects `agy`'s official one-shot `-i` (`--prompt-interactive`) flag to resume interrupted tasks and revive subagents (`subagents / swarm`), while leaving idle terminals quiet.
  - Organizes managed terminals into Finder-style collapsible project groups with 3-state group checkboxes, `Option+Click` collapse/expand all, and a compact project filter dropdown.
  - **Project-Scoped Session Memory & Crash / Window-Close Recovery (`session_memory.json`)**: 4-layer zero-idle-CPU CID capture (`kqueue` session directory events, background `refresh_cid` sync, `SIGHUP` window-close trap, and atomic `SIGKILL`/reboot dead-instance salvage) ensures closed or crashed terminals never lose their conversation IDs. Recover single conversations or batch-restore an entire project natively into **iGhostVT** (`ighostvt-cli new --cwd ... --attach`), **iTerm2**, or **macOS Terminal** with pin protection, prompt-stripping security, and 3-way anti-duplicate lock verification.
  - Built-in exponential retry (~35s) for transient `in the middle of a turn` locks, plus automatic quarantine for targets with broken/unreadable credentials (skips bad accounts & fails over to the next healthy backup instead of looping).
- **Per-CLI Isolation & Transparent Wrapping (`shell-init`)**
  - Strict isolation across `agy`, `codex`, and `claude` — switching AGY never interrupts running Codex or Claude terminals.
  - Add `eval "$(shellkeep shell-init)"` to `~/.zshrc` or `~/.bashrc` and type `agy` / `codex` / `claude` as usual (non-interactive scripts pass straight through). Wrapper processes automatically self-reload in-place (`os.execv`) on resume when ShellKeep updates.
- **Standalone Local Multi-Account Pool + Optional Magpie Hybrid Pool**
  - Works completely standalone without Magpie across all 4 quota platforms (**Antigravity**, **Codex**, **Claude Code**, **GitHub Copilot**) via isolated macOS Keychain slots, non-destructive background quota refresh for inactive slots, and API Key slots for Kimi / DeepSeek.
  - When **Magpie** is installed, ShellKeep merges Magpie accounts and local slots into one unified Hybrid Pool with clear source badges (`Magpie` / `Local`) and automatic routing.
  - Supports official decimal quota precision, persisted last-refresh timestamps, per-account **Auto Refresh** switches, automatic `0%` backup exclusion & reset hibernation (auto-rechecks once when reset arrives), and ultra-low-CPU ETag/304 status caching.
- **AI Integration (`shellkeep mcp`) & All-Terminal Dual IDs / One-Click Locate**
  - Built-in zero-dependency Stdio MCP server (`shellkeep mcp`) and CLI (`shellkeep terminals --json`): exposes `whoami`, `list_terminals` (defaulting to current project isolation), `resolve_target` (60s single-use ref), and `send_to_terminal` (same-project only, fail-closed idle whitelist, blocks `/` & `!` prefixes, first-send confirmation, summary+SHA-256 audit, never exposes switching/login/screens).
  - Dedicated bottom-right **AI Access** status pill & modal with one-click MCP config merge for **Antigravity**, **Claude Code**, and **Codex** (never overwrites existing MCP servers).
  - Universal dual terminal numbering (`#K1/#K2...` persistent IDs + native `iGhostVT #80` / `iTerm2 W1:T2` / `tmux S:W.P`) across **iGhostVT, Ghostty, iTerm2, Terminal, tmux, Agux, Warp, Cursor, and VS Code** with zero-TCC background detection, one-click **Locate Window/Tab/Pane**, and one-click **Copy Terminal Location** (with semantic address for AI).
  - Multi-signal activity state machine (`idle / thinking / generating / running_tool / paused / stop_failed`) combining 4KB tail-seek session parsing and active tool subprocess detection.
- **One-Click In-App Auto-Update**
  - Checks GitHub Releases from the About page, downloads the latest `.dmg`, silently replaces `/Applications/ShellKeep.app`, cleans up duplicate copies, and relaunches automatically.

---

## How It Works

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

> **Requirements:** macOS 13+ with **Python 3.11+** installed locally (zero third-party Python packages). **Magpie is optional.**

### Option 1: macOS DMG App (Recommended)

1. Download **`ShellKeep-v0.3.4-macOS.dmg`** from [GitHub Releases](https://github.com/kaizaoji/Shellkeep/releases/latest) (or [shellkeep.kaizaoji.com](https://shellkeep.kaizaoji.com)).
2. Open the DMG and drag `ShellKeep.app` into `Applications`.
3. **First-launch Gatekeeper note:** Because this open-source build is not Apple-notarized, right-click `ShellKeep.app` → **Open** on first launch (or run `xattr -dr com.apple.quarantine /Applications/ShellKeep.app`).
4. `ShellKeep.app` bundles ShellKeep's Python source runtime (calling your local `python3`), automatically installs `~/.local/bin/shellkeep`, and starts the local Web server (`127.0.0.1:19527`) powering both the desktop app and browser Web console.

### Option 2: Run from Source (Web Console Only, No DMG Needed)

```bash
git clone https://github.com/kaizaoji/Shellkeep.git
cd Shellkeep
./install.sh
eval "$(shellkeep shell-init)"   # Add to ~/.zshrc or ~/.bashrc
shellkeep ui                     # Opens http://127.0.0.1:19527 in your browser
```

### Build macOS App & DMG from Source

```bash
bash macos-menubar/build_app.sh            # Build local .app
bash macos-menubar/build_app.sh --install  # Install to /Applications/ShellKeep.app
bash macos-menubar/build_app.sh --dmg      # Build dist/ShellKeep-v0.3.4-macOS.dmg
```

---

## CLI Reference

| Command | Description |
|---|---|
| `shellkeep ui` | Start local Web console & open in browser (`--no-open` headless, `--lan` LAN mode) |
| `shellkeep list` | List all managed terminal instances, conversation IDs, and states |
| `shellkeep memory` | List, pin, edit notes, or restore project-grouped disconnected sessions (`list`, `restore`, `restore-project`, `pin`, `note`, `delete`, `prune`) |
| `shellkeep snapshot` | Write & print recovery commands for all managed terminals |
| `shellkeep shell-init` | Output zsh/bash auto-wrap functions (`agy`, `codex`, `claude`) |
| `agy-wrap` / `codex-wrap` / `claude-wrap` | Explicitly launch a managed CLI session (optional once `shell-init` is enabled) |
| `python3 agy_keep.py uninstall` | Remove symlinks from `~/.local/bin` (preserves config & logs) |

---

## What ShellKeep Does NOT Do

- Does **not** proxy, intercept, or inspect any LLM API traffic.
- Does **not** modify, patch, or inject code into `agy`, `codex`, or `claude` binaries.
- Does **not** upload credentials, chat history, or telemetry to any external server.
- Does **not** switch Keychain credentials while an unmanaged process of the same CLI is still running (strict `block` policy prevents credential corruption).
- State files in `~/.local/state/agy-switch/` (`0700` dir, `0600` files) store only session IDs, resume commands, and UI preferences; all secrets stay in macOS Keychain.

---

## FAQ

- **What is Magpie? Do I have to install it?**
  Magpie is an optional multi-account CLI helper that reads live 5h/7d quotas and switches accounts directly. Without Magpie, ShellKeep automatically works in Standalone mode using macOS Keychain slots and API Key slots.
- **Why does macOS say the app cannot be verified on first launch?**
  Open-source community builds are unsigned. Right-click `ShellKeep.app` → **Open**, or run `xattr -dr com.apple.quarantine /Applications/ShellKeep.app`.
- **Will uninstalling ShellKeep delete my conversations or CLI settings?**
  No. `python3 agy_keep.py uninstall` only removes command symlinks in `~/.local/bin` and never touches your CLI conversations or accounts.

---

## Development & Testing

```bash
python3 -m unittest discover -s tests -v
```

All 79 unit & end-to-end tests run against isolated temporary state directories (`STATE_ROOT`) with `DummyProvider` and never touch real credentials or live terminal sessions. PRs and issue reports are welcome!

---

## License

Released under the **[MIT License](LICENSE)** — free for personal and commercial use, modification, and redistribution.

<div align="center">
  <br />
  <a href="https://shellkeep.kaizaoji.com">shellkeep.kaizaoji.com</a> · <a href="https://github.com/kaizaoji/Shellkeep">GitHub</a> · <a href="README.zh-CN.md">简体中文文档</a>
</div>
