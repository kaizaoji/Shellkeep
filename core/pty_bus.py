"""全终端透明内层 PTY 总线（WrapPtyBus）与多宿主原生终端驱动（纯 Python 3.11+ 标准库）。

核心铁律：
1. 禁双层 PTY 铁律：检测到 Agux 终端（`terminal_app == "agux"` 或任一 `AGUX_*` 表面变量）时，
   `should_use_inner_pty()` 强制返回 False，子进程直接挂在 Agux 原生 PTY 上，遵守 `AguxTerminalInjectionGate`。
2. 物理级与内核级双重防误灌：
   - `WrapPtySession` 内层 PTY 仅运行目标 AI 子进程本身（无外层登录 bash/zsh），且写入门铃与回车前
     分两阶段核验 `tcgetpgrp(master_fd)` 前台进程组、人类输入静默时间与空闲提示符白名单；
   - 原生宿主驱动（`iGhostVT` / `tmux` / `iTerm2` / `Terminal.app` / `WezTerm`）写入前和发回车前
     均通过内核 `pbi_pgid == e_tpgid` 严格校验该 TTY 当前前台确为已识别 AI Agent（绝不灌入裸 bash/zsh/vim/ssh）。
3. 短路径私有 Unix Socket：置于 `0700` `/tmp/sk-<uid>/w_<wrap_pid>.sock`（< 48 字节，避开 macOS 104 字节 `sun_path` 上限），
   配对 `0600` `STATE_ROOT/bus/<wrap_pid>.key` 256-bit 随机密钥双向鉴权。
"""

from __future__ import annotations

import codecs
import errno
import fcntl
import hmac
import json
import os
from pathlib import Path
import pty
import re
import secrets
import select
import shutil
import socket
import stat
import struct
import subprocess
import sys
import termios
import threading
import time
import tty
from typing import Any, Callable
import unicodedata
import urllib.parse

from . import _darwin_proc
from .adapters import AGENT_ORDER, get_adapter, list_adapters

_OSC7_HOSTNAME = socket.gethostname()


def _sanitize_osc_title_text(title: str) -> str:
    """统一过滤 C0 (`0x00–0x1F`)、DEL (`0x7F`) 与全段 C1 控制字符 (`0x80–0x9F`，含 CSI U+009B 与 ST U+009C)。"""
    return "".join(ch for ch in str(title or "") if ord(ch) >= 0x20 and ord(ch) != 0x7F and not (0x80 <= ord(ch) <= 0x9F)).strip()


def _format_osc_title_and_cwd(title: str, cwd: str | None = None) -> str:
    """组装标准 `OSC 7`（当前工作目录）+ `OSC 0`（标签主标题），并统一过滤 C0/DEL/C1 控制字符。"""
    clean_title = _sanitize_osc_title_text(title)
    seq = ""
    raw_cwd = str(cwd or "").strip()
    if raw_cwd and os.path.isabs(raw_cwd):
        norm_cwd = os.path.normpath(raw_cwd)
        encoded_path = urllib.parse.quote(norm_cwd, safe="/._~-")
        seq += f"\033]7;file://{_OSC7_HOSTNAME}{encoded_path}\007"
    seq += f"\033]0;{clean_title}\007"
    return seq

# 两阶段门铃提交间隔：需越过 Codex v0.180+ / Ratatui 的非括号粘贴爆发回车抑制窗口（~250ms），确保 \r 100% 触发提交而非换行
_PRE_ENTER_SETTLE_SEC = 0.38
# 写完门铃后若前台短暂被短命子命令（如 agy 瞬间拉起 sh）占用，在确认 AI 子进程存活前提下最多等待复查 3 秒再决定放弃回车
_POST_WRITE_FG_WAIT_SEC = 3.0
_POST_WRITE_FG_POLL_SEC = 0.15


_AGUX_ENV_MARKERS = (
    "AGUX_TERMINAL_ID",
    "AGUX_SURFACE_ID",
    "AGUX_PANEL_ID",
    "AGUX_WORKSPACE_ID",
    "AGUX_BUNDLE_ID",
    "AGUX_SESSION_ID",
    "AGUX_TAB_ID",
)

# 一旦这些交互式程序占据 TTY 前台进程组（且非受识别的 AI CLI），严禁任何自动写入
_FOREGROUND_BLOCKER_COMMS = frozenset({
    "zsh", "-zsh", "bash", "-bash", "fish", "-fish", "sh", "-sh", "csh", "-csh", "tcsh", "-tcsh",
    "ksh", "-ksh", "dash", "nu", "elvish", "xonsh",
    "vim", "nvim", "vi", "view", "nano", "emacs", "hx", "helix", "micro",
    "ssh", "scp", "sftp", "mosh", "mosh-client", "telnet",
    "sudo", "su", "login", "passwd", "gpg", "pinentry",
    "less", "more", "man", "most", "top", "htop", "btop",
    "lldb", "gdb", "pdb", "sqlite3", "psql", "mysql", "redis-cli",
})

# 终端自动上报的控制序列（焦点进出、光标位置应答、设备属性应答、SGR 鼠标移动、OSC 应答、
# Kitty 键盘协议状态查询应答 CSI ? <flags> u、DECRPM 模式查询应答 CSI ? <mode>;<state>$y），不算人类敲键；
# 注意真实 Kitty 按键序列无问号（如 CSI 97 u / CSI 13;5 u），绝不会被本正则放行
_AUTO_TERM_INPUT_RE = re.compile(
    rb"^(?:\x1b\[[IO]|\x1b\[\?[0-9;]*[cRn]|\x1b\[\?[0-9]+u|\x1b\[\?[0-9]+;[0-4]\$y|\x1b\[[0-9;]*R|\x1b\[<[0-9;]*[Mm]|\x1b\][0-9]+;[^\x07\x1b]*(?:\x07|\x1b\\))+$"
)

_TTY_PATH_RE = re.compile(r"^(?:/dev/)?(tty[A-Za-z0-9]{1,16})$")


def normalize_tty(raw: str | None) -> str:
    m = _TTY_PATH_RE.match(str(raw or "").strip())
    return f"/dev/{m.group(1)}" if m else ""


def should_use_inner_pty(terminal_app: str | None, env: dict[str, str] | None = None) -> bool:
    """判定当前 `*-wrap` 是否应启用内层透明 PTY 总线。
    铁律：Agux 终端（含 `Agux.app` 与 `Agux Test.app`）一律返回 False，绝不建立双层 PTY。"""
    src = os.environ if env is None else env
    if str(src.get("SHELLKEEP_DISABLE_PTY_BUS") or "").strip().lower() in ("1", "true", "yes", "on"):
        return False
    if str(terminal_app or "").strip().lower() == "agux":
        return False
    for key in _AGUX_ENV_MARKERS:
        if src.get(key):
            return False
    if "agux" in str(src.get("__CFBundleIdentifier") or "").strip().lower():
        return False
    try:
        return bool(sys.stdin.isatty() and sys.stdout.isatty())
    except Exception:
        return False


def _ensure_short_socket_dir() -> Path | None:
    """创建并严格校验 `/tmp/sk-<uid>`（0700、当前 UID 所有、非软链），保证 Unix Socket 路径远小于 104 字节。"""
    uid = os.getuid()
    sock_dir = Path(f"/tmp/sk-{uid}")
    try:
        if not sock_dir.exists():
            sock_dir.mkdir(mode=0o700, exist_ok=True)
        st = os.lstat(sock_dir)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode) or st.st_uid != uid:
            return None
        if (st.st_mode & 0o077) != 0:
            os.chmod(sock_dir, 0o700)
            st = os.lstat(sock_dir)
            if (st.st_mode & 0o077) != 0:
                return None
        return sock_dir
    except OSError:
        return None


class VirtualTerminalScreen:
    """VT100/xterm 2D 逻辑屏幕仿真器（纯标准库，默认跟踪外层真实窗口 rows × cols）：
    支持主/备用屏幕缓冲（1049/1047/47）、滚动区（DECSTBM）、延迟换行（xenl）、
    3 字节字符集转义（ESC ( B 等）、DCS/APC/OSC 串、宽字符与零宽组合符，
    以及 Ink / BubbleTea / Ratatui / Claude / AGY 常用全部 CSI/ESC 光标与擦除指令。"""

    VT_VERSION = 3
    _STR_ESC_PREFIXES = ("P", "_", "^", "X")
    _THREE_BYTE_ESC_PREFIXES = ("(", ")", "*", "+", "-", ".", "/", "#", "%", " ")
    _STR_ESC_OSC_END_RE = re.compile(r"[\x07\x1b\x9c\x18\x1a]")
    _STR_ESC_ST_END_RE = re.compile(r"[\x1b\x9c\x18\x1a]")

    def __init__(
        self,
        rows: int = 48,
        cols: int = 160,
        *,
        max_rows: int | None = None,
        max_cols: int | None = None,
    ) -> None:
        eff_rows = rows if max_rows is None else max_rows
        eff_cols = cols if max_cols is None else max_cols
        self.rows = max(4, min(200, int(eff_rows or 48)))
        self.cols = max(20, min(500, int(eff_cols or 160)))
        self.max_rows = self.rows
        self.max_cols = self.cols
        self._decoder = codecs.getincrementaldecoder("utf-8")("replace")
        self._main_grid: list[list[str]] = self._blank_grid(self.rows, self.cols)
        self._alt_grid: list[list[str]] = self._blank_grid(self.rows, self.cols)
        self._in_alt = False
        self._row = 0
        self._col = 0
        self._pending_wrap = False
        self._autowrap = True
        self._scroll_top = 0
        self._scroll_bottom = self.rows - 1
        self._lnm = False
        self._saved_main: tuple[int, int, bool] = (0, 0, False)
        self._saved_alt: tuple[int, int, bool] = (0, 0, False)
        self._last_ch = ""
        self._esc_buf = ""
        self._str_esc_mode = ""
        self._str_esc_saw_esc = False
        self._lock = threading.Lock()

    def is_in_escape_sequence(self) -> bool:
        """返回终端输出流当前是否正处于未结束的转义序列（ESC/CSI/OSC/DCS 等）或半截多字节 UTF-8 字符中间。"""
        with self._lock:
            has_partial_utf8 = bool(self._decoder.getstate()[0])
            return bool(self._esc_buf or self._str_esc_mode or self._str_esc_saw_esc or has_partial_utf8)

    @staticmethod
    def _blank_row(cols: int) -> list[str]:
        return [" "] * cols

    @classmethod
    def _blank_grid(cls, rows: int, cols: int) -> list[list[str]]:
        return [cls._blank_row(cols) for _ in range(rows)]

    @property
    def _grid(self) -> list[list[str]]:
        return self._alt_grid if self._in_alt else self._main_grid

    def _resize_grid(self, grid: list[list[str]], new_rows: int, new_cols: int, cur_row: int) -> tuple[list[list[str]], int]:
        out: list[list[str]] = []
        for row in grid:
            if len(row) >= new_cols:
                trimmed = row[:new_cols]
                if new_cols > 0 and trimmed[-1] != "" and unicodedata.east_asian_width(trimmed[-1]) in ("W", "F"):
                    # 宽字符恰好在右边界被截断：清空残余半格
                    if len(row) > new_cols and row[new_cols] == "":
                        trimmed[-1] = " "
                out.append(trimmed)
            else:
                out.append(row + [" "] * (new_cols - len(row)))
        adj_row = cur_row
        if len(out) < new_rows:
            out.extend(self._blank_row(new_cols) for _ in range(new_rows - len(out)))
        elif len(out) > new_rows:
            if adj_row >= new_rows:
                drop_top = min(len(out) - new_rows, adj_row - (new_rows - 1))
                if drop_top > 0:
                    del out[:drop_top]
                    adj_row -= drop_top
            if len(out) > new_rows:
                del out[new_rows:]
        return out, max(0, min(new_rows - 1, adj_row))

    def resize(self, rows: int, cols: int) -> None:
        new_rows = max(4, min(200, int(rows or self.rows)))
        new_cols = max(20, min(500, int(cols or self.cols)))
        with self._lock:
            if new_rows == self.rows and new_cols == self.cols:
                return
            if self._in_alt:
                self._alt_grid, self._row = self._resize_grid(self._alt_grid, new_rows, new_cols, self._row)
                self._main_grid, sm_r = self._resize_grid(self._main_grid, new_rows, new_cols, self._saved_main[0])
                self._saved_main = (sm_r, min(new_cols - 1, self._saved_main[1]), False)
            else:
                self._main_grid, self._row = self._resize_grid(self._main_grid, new_rows, new_cols, self._row)
                self._alt_grid, sa_r = self._resize_grid(self._alt_grid, new_rows, new_cols, self._saved_alt[0])
                self._saved_alt = (sa_r, min(new_cols - 1, self._saved_alt[1]), False)
            self.rows = self.max_rows = new_rows
            self.cols = self.max_cols = new_cols
            self._col = max(0, min(new_cols - 1, self._col))
            self._pending_wrap = False
            self._scroll_top = 0
            self._scroll_bottom = new_rows - 1

    def _clear_grid(self, grid: list[list[str]]) -> None:
        cols = self.cols
        for idx in range(len(grid)):
            grid[idx] = [" "] * cols

    def _scroll_up(self, count: int, top: int | None = None, bottom: int | None = None) -> None:
        t = self._scroll_top if top is None else max(0, top)
        b = self._scroll_bottom if bottom is None else min(self.rows - 1, bottom)
        if t > b:
            return
        span = b - t + 1
        n = min(span, max(1, count))
        grid = self._grid
        del grid[t : t + n]
        for _ in range(n):
            grid.insert(b - n + 1, self._blank_row(self.cols))

    def _scroll_down(self, count: int, top: int | None = None, bottom: int | None = None) -> None:
        t = self._scroll_top if top is None else max(0, top)
        b = self._scroll_bottom if bottom is None else min(self.rows - 1, bottom)
        if t > b:
            return
        span = b - t + 1
        n = min(span, max(1, count))
        grid = self._grid
        del grid[b - n + 1 : b + 1]
        for _ in range(n):
            grid.insert(t, self._blank_row(self.cols))

    def _linefeed(self) -> None:
        self._pending_wrap = False
        if self._row == self._scroll_bottom:
            self._scroll_up(1)
        elif self._row < self.rows - 1:
            self._row += 1

    def _reverse_index(self) -> None:
        self._pending_wrap = False
        if self._row == self._scroll_top:
            self._scroll_down(1)
        elif self._row > 0:
            self._row -= 1

    def _save_cursor(self) -> None:
        state = (self._row, self._col, self._pending_wrap)
        if self._in_alt:
            self._saved_alt = state
        else:
            self._saved_main = state

    def _restore_cursor(self) -> None:
        r, c, pw = self._saved_alt if self._in_alt else self._saved_main
        self._row = max(0, min(self.rows - 1, r))
        self._col = max(0, min(self.cols - 1, c))
        self._pending_wrap = bool(pw)

    def _reset_full(self) -> None:
        self._in_alt = False
        self._clear_grid(self._main_grid)
        self._clear_grid(self._alt_grid)
        self._row = 0
        self._col = 0
        self._pending_wrap = False
        self._autowrap = True
        self._scroll_top = 0
        self._scroll_bottom = self.rows - 1
        self._lnm = False
        self._saved_main = (0, 0, False)
        self._saved_alt = (0, 0, False)
        self._last_ch = ""
        self._esc_buf = ""
        self._str_esc_mode = ""
        self._str_esc_saw_esc = False

    def _clear_cell_overlap(self, line: list[str], col: int) -> None:
        if col < 0 or col >= self.cols:
            return
        if line[col] == "" and col > 0:
            line[col - 1] = " "
            line[col] = " "
        elif col + 1 < self.cols and line[col + 1] == "":
            line[col] = " "
            line[col + 1] = " "

    def _put_char(self, ch: str) -> None:
        cat = unicodedata.category(ch)
        if cat in ("Mn", "Me", "Cf") or ("\ufe00" <= ch <= "\ufe0f") or ch == "\u200d":
            # 零宽组合符 / 变体选择符 / ZWJ：不推进列位置，避免 Emoji（如 🤖 / ⏵⏵）导致整行错位
            return
        ch_w = 2 if unicodedata.east_asian_width(ch) in ("W", "F") else 1
        if not self._autowrap:
            # DECAWM 关闭（CSI ?7l）：绝不触发换行；末列仅剩 1 格放不下宽字符时保持原格与末列光标不变（与 tmux 一致）
            self._pending_wrap = False
            if ch_w == 2 and self._col == self.cols - 1:
                return
            line = self._grid[self._row]
            self._clear_cell_overlap(line, self._col)
            if ch_w == 2 and self._col + 1 < self.cols:
                self._clear_cell_overlap(line, self._col + 1)
            line[self._col] = ch
            if ch_w == 2 and self._col + 1 < self.cols:
                line[self._col + 1] = ""
            self._last_ch = ch
            self._col = (self.cols - 1) if (self._col + ch_w >= self.cols) else (self._col + ch_w)
            return
        if self._pending_wrap:
            self._col = 0
            self._linefeed()
            self._pending_wrap = False
        if ch_w == 2 and self._col == self.cols - 1:
            line_cur = self._grid[self._row]
            self._clear_cell_overlap(line_cur, self._col)
            line_cur[self._col] = " "
            self._col = 0
            self._linefeed()
        line = self._grid[self._row]
        self._clear_cell_overlap(line, self._col)
        if ch_w == 2 and self._col + 1 < self.cols:
            self._clear_cell_overlap(line, self._col + 1)
        line[self._col] = ch
        if ch_w == 2 and self._col + 1 < self.cols:
            line[self._col + 1] = ""
        self._last_ch = ch
        if self._col + ch_w >= self.cols:
            self._col = self.cols - 1
            self._pending_wrap = True
        else:
            self._col += ch_w

    def feed(self, raw_bytes: bytes) -> None:
        if not raw_bytes:
            return
        text = self._decoder.decode(raw_bytes, final=False)
        if not text:
            return
        with self._lock:
            if self._esc_buf:
                text = self._esc_buf + text
                self._esc_buf = ""
            i = 0
            n = len(text)
            while i < n:
                if self._str_esc_mode:
                    if self._str_esc_mode == "csi_overflow":
                        # 超长未闭合 CSI：流式丢弃直至收到 CSI 终结字节 (@-~) 或 CAN/SUB/ESC
                        j = i
                        while j < n and not ("\x40" <= text[j] <= "\x7e") and text[j] not in ("\x18", "\x1a", "\x1b"):
                            j += 1
                        if j >= n:
                            break
                        self._str_esc_mode = ""
                        if text[j] == "\x1b":
                            i = j
                        else:
                            i = j + 1
                        continue
                    # 流式丢弃任意长度/分片到达的 OSC / DCS / APC / PM / SOS 正文直到终止符（不缓存正文、不漏字）
                    if self._str_esc_saw_esc:
                        self._str_esc_saw_esc = False
                        if text[i] == "\\":
                            self._str_esc_mode = ""
                            i += 1
                            continue
                        # 紧跟在 ESC 后不是 \：结束未闭合串序列，把该 ESC 与当前字符交回主解析器
                        self._str_esc_mode = ""
                        text = "\x1b" + text[i:]
                        i = 0
                        n = len(text)
                        continue
                    end_re = self._STR_ESC_OSC_END_RE if self._str_esc_mode == "osc" else self._STR_ESC_ST_END_RE
                    m_end = end_re.search(text, i)
                    if m_end is None:
                        break
                    pos = m_end.start()
                    hit = text[pos]
                    if hit == "\x1b":
                        if pos + 1 < n:
                            if text[pos + 1] == "\\":
                                self._str_esc_mode = ""
                                i = pos + 2
                                continue
                            self._str_esc_mode = ""
                            i = pos
                            continue
                        self._str_esc_saw_esc = True
                        break
                    self._str_esc_mode = ""
                    i = pos + 1
                    continue
                ch = text[i]
                if ch == "\x1b":
                    if i + 1 >= n:
                        self._esc_buf = text[i:]
                        break
                    nxt = text[i + 1]
                    if nxt == "[":
                        # CSI: ESC [ params intermediates final(@-~)
                        j = i + 2
                        while j < n and not ("\x40" <= text[j] <= "\x7e"):
                            j += 1
                        if j >= n:
                            if n - i < 128:
                                self._esc_buf = text[i:]
                                break
                            # 超长未闭合 CSI：丢弃过长参数但保持未闭合转义态，直至终结字节到达
                            self._str_esc_mode = "csi_overflow"
                            break
                        params_s = text[i + 2 : j]
                        cmd = text[j]
                        self._apply_csi(params_s, cmd)
                        i = j + 1
                        continue
                    if nxt == "]":
                        # OSC: ESC ] ... BEL / ST（流式丢弃，不设长度上限）
                        self._str_esc_mode = "osc"
                        i += 2
                        continue
                    if nxt in self._STR_ESC_PREFIXES:
                        # DCS / APC / PM / SOS: ESC <P|_|^|X> ... ST（流式丢弃，不设长度上限）
                        self._str_esc_mode = "st"
                        i += 2
                        continue
                    if nxt in self._THREE_BYTE_ESC_PREFIXES:
                        # 3 字节转义（如 ESC ( B / ESC ) 0 / ESC # 8），避免把第 3 字节漏写到输入框
                        if i + 2 >= n:
                            self._esc_buf = text[i:]
                            break
                        i += 3
                        continue
                    # 2 字节转义指令
                    if nxt == "7":
                        self._save_cursor()
                    elif nxt == "8":
                        self._restore_cursor()
                    elif nxt == "D":
                        self._linefeed()
                    elif nxt == "E":
                        self._col = 0
                        self._linefeed()
                    elif nxt == "M":
                        self._reverse_index()
                    elif nxt == "c":
                        self._reset_full()
                    i += 2
                    continue
                if ch == "\r":
                    self._col = 0
                    self._pending_wrap = False
                elif ch in ("\n", "\x0b", "\x0c"):
                    if self._lnm:
                        self._col = 0
                    self._linefeed()
                elif ch == "\x08":
                    if self._pending_wrap:
                        self._pending_wrap = False
                    else:
                        self._col = max(0, self._col - 1)
                elif ch == "\t":
                    self._pending_wrap = False
                    self._col = min(self.cols - 1, ((self._col // 8) + 1) * 8)
                elif ch >= " " and ch != "\x7f":
                    self._put_char(ch)
                i += 1

    def _apply_csi(self, params_s: str, cmd: str) -> None:
        private = ""
        rest = params_s
        if rest and rest[0] in ("?", ">", "="):
            private = rest[0]
            rest = rest[1:]
        # 去掉末尾中间字节（如 `CSI 2 q` / `CSI 0 SP q`）
        clean_p = rest.rstrip(" !\"#$%&'()*+,-./")
        nums: list[int] = []
        if clean_p:
            for part in clean_p.split(";"):
                sub = part.split(":", 1)[0]
                nums.append(int(sub) if sub.isdigit() else 0)
        n0 = nums[0] if nums else 0

        if private == "?":
            if cmd in ("h", "l"):
                enable = cmd == "h"
                for mode in nums:
                    if mode == 1049:
                        if enable:
                            if not self._in_alt:
                                self._save_cursor()
                            self._in_alt = True
                            self._clear_grid(self._alt_grid)
                            self._row = 0
                            self._col = 0
                            self._pending_wrap = False
                            self._scroll_top = 0
                            self._scroll_bottom = self.rows - 1
                        else:
                            self._in_alt = False
                            self._scroll_top = 0
                            self._scroll_bottom = self.rows - 1
                            self._restore_cursor()
                    elif mode == 1047:
                        if enable:
                            self._in_alt = True
                            self._clear_grid(self._alt_grid)
                        else:
                            self._clear_grid(self._alt_grid)
                            self._in_alt = False
                        self._scroll_top = 0
                        self._scroll_bottom = self.rows - 1
                    elif mode == 47:
                        self._in_alt = enable
                        self._scroll_top = 0
                        self._scroll_bottom = self.rows - 1
                    elif mode == 1048:
                        if enable:
                            self._save_cursor()
                        else:
                            self._restore_cursor()
                    elif mode == 7:
                        self._autowrap = enable
            return
        if private:
            return

        if cmd == "K":
            # EL: 0=cursor to end, 1=start to cursor, 2=entire line
            self._pending_wrap = False
            line = self._grid[self._row]
            if n0 == 0:
                if self._col < self.cols:
                    self._clear_cell_overlap(line, self._col)
                    for k in range(self._col, self.cols):
                        line[k] = " "
            elif n0 == 1:
                end_c = min(self._col, self.cols - 1)
                self._clear_cell_overlap(line, end_c)
                for k in range(0, end_c + 1):
                    line[k] = " "
            elif n0 == 2:
                self._grid[self._row] = self._blank_row(self.cols)
        elif cmd == "J":
            self._pending_wrap = False
            grid = self._grid
            if n0 in (2, 3):
                self._clear_grid(grid)
            elif n0 == 0:
                line = grid[self._row]
                if self._col < self.cols:
                    self._clear_cell_overlap(line, self._col)
                    for k in range(self._col, self.cols):
                        line[k] = " "
                for r_i in range(self._row + 1, self.rows):
                    grid[r_i] = self._blank_row(self.cols)
            elif n0 == 1:
                for r_i in range(0, self._row):
                    grid[r_i] = self._blank_row(self.cols)
                line = grid[self._row]
                end_c = min(self._col, self.cols - 1)
                self._clear_cell_overlap(line, end_c)
                for k in range(0, end_c + 1):
                    line[k] = " "
        elif cmd == "X":
            # ECH: erase n chars from cursor without moving cursor
            self._pending_wrap = False
            cnt = max(1, n0)
            line = self._grid[self._row]
            end_c = min(self.cols, self._col + cnt)
            if self._col < self.cols:
                self._clear_cell_overlap(line, self._col)
            if end_c - 1 < self.cols and end_c > self._col:
                self._clear_cell_overlap(line, end_c - 1)
            for k in range(self._col, end_c):
                line[k] = " "
        elif cmd == "P":
            # DCH: delete n chars at cursor, shifting remainder left
            self._pending_wrap = False
            cnt = max(1, n0)
            line = self._grid[self._row]
            self._clear_cell_overlap(line, self._col)
            cut = min(self.cols, self._col + cnt)
            if cut < self.cols:
                self._clear_cell_overlap(line, cut)
            del line[self._col : cut]
            line.extend([" "] * (self.cols - len(line)))
        elif cmd == "@":
            # ICH: insert n blank chars at cursor, shifting remainder right
            self._pending_wrap = False
            cnt = min(self.cols - self._col, max(1, n0))
            if cnt > 0:
                line = self._grid[self._row]
                self._clear_cell_overlap(line, self._col)
                line[self._col : self._col] = [" "] * cnt
                del line[self.cols :]
                if self.cols > 0 and line[-1] != "" and unicodedata.east_asian_width(line[-1]) in ("W", "F"):
                    line[-1] = " "
        elif cmd == "L":
            # IL: insert n blank lines at cursor inside scroll region（VT102/xterm 光标列归左边界）
            self._pending_wrap = False
            if self._scroll_top <= self._row <= self._scroll_bottom:
                self._col = 0
                self._scroll_down(max(1, n0), top=self._row, bottom=self._scroll_bottom)
        elif cmd == "M":
            # DL: delete n lines at cursor inside scroll region（VT102/xterm 光标列归左边界）
            self._pending_wrap = False
            if self._scroll_top <= self._row <= self._scroll_bottom:
                self._col = 0
                self._scroll_up(max(1, n0), top=self._row, bottom=self._scroll_bottom)
        elif cmd == "S":
            # SU: scroll up
            self._scroll_up(max(1, n0))
        elif cmd == "T":
            # SD: scroll down
            self._scroll_down(max(1, n0))
        elif cmd == "A":
            self._pending_wrap = False
            min_r = self._scroll_top if self._row >= self._scroll_top else 0
            self._row = max(min_r, self._row - max(1, n0))
        elif cmd == "B":
            self._pending_wrap = False
            max_r = self._scroll_bottom if self._row <= self._scroll_bottom else self.rows - 1
            self._row = min(max_r, self._row + max(1, n0))
        elif cmd == "C":
            self._pending_wrap = False
            self._col = min(self.cols - 1, self._col + max(1, n0))
        elif cmd == "D":
            self._pending_wrap = False
            self._col = max(0, self._col - max(1, n0))
        elif cmd == "E":
            # CNL: cursor next line, col 0
            self._pending_wrap = False
            self._col = 0
            self._row = min(self.rows - 1, self._row + max(1, n0))
        elif cmd == "F":
            # CPL: cursor previous line, col 0
            self._pending_wrap = False
            self._col = 0
            self._row = max(0, self._row - max(1, n0))
        elif cmd in ("G", "`"):
            self._pending_wrap = False
            self._col = min(self.cols - 1, max(0, (n0 or 1) - 1))
        elif cmd == "d":
            self._pending_wrap = False
            self._row = min(self.rows - 1, max(0, (n0 or 1) - 1))
        elif cmd in ("H", "f"):
            self._pending_wrap = False
            r_target = max(0, (nums[0] if nums and nums[0] > 0 else 1) - 1)
            c_target = max(0, (nums[1] if len(nums) > 1 and nums[1] > 0 else 1) - 1)
            self._row = min(self.rows - 1, r_target)
            self._col = min(self.cols - 1, c_target)
        elif cmd == "r":
            # DECSTBM: set top/bottom scroll region
            self._pending_wrap = False
            top = max(0, (nums[0] if nums and nums[0] > 0 else 1) - 1)
            bot = min(self.rows - 1, (nums[1] if len(nums) > 1 and nums[1] > 0 else self.rows) - 1)
            if top < bot:
                self._scroll_top = top
                self._scroll_bottom = bot
            else:
                self._scroll_top = 0
                self._scroll_bottom = self.rows - 1
            self._row = 0
            self._col = 0
        elif cmd == "b":
            # REP: repeat preceding graphic character
            if self._last_ch:
                rep_n = min(self.cols * 2, max(1, n0))
                ch_rep = self._last_ch
                for _ in range(rep_n):
                    self._put_char(ch_rep)
        elif cmd == "s":
            self._save_cursor()
        elif cmd == "u":
            self._restore_cursor()
        elif cmd in ("h", "l"):
            if 20 in nums:
                self._lnm = cmd == "h"

    def snapshot(self, tail_lines: int = 24) -> str:
        with self._lock:
            lines = ["".join(r).rstrip() for r in self._grid]
        while lines and not lines[-1]:
            lines.pop()
        return "\n".join(lines[-max(1, tail_lines) :])


def verify_tty_agent_foreground(
    tty_path: str,
    expected_child_pid: int = 0,
    expected_agent: str = "",
) -> tuple[bool, str]:
    """内核级前台身份核验：确认目标 TTY 当前前台进程组确为已识别 AI Agent，绝非裸 bash/zsh/vim/ssh/sudo。"""
    norm = normalize_tty(tty_path)
    if not norm:
        return False, "缺少有效的目标终端 TTY，拒绝写入。"
    tty_short = norm[5:]
    rows = _darwin_proc.list_tty_processes_fast(tty_short)
    if rows is None:
        # 回退 ps 采样
        rows = []
        try:
            proc = subprocess.run(
                ["ps", "-ww", "-o", "pid=,ppid=,pgid=,tpgid=,stat=,comm=,args=", "-t", tty_short],
                capture_output=True,
                text=True,
                timeout=2.0,
                check=False,
            )
            for ln in proc.stdout.splitlines():
                parts = ln.strip().split(None, 6)
                if len(parts) < 6 or not (parts[0].isdigit() and parts[1].isdigit() and parts[2].isdigit()):
                    continue
                tpg_s = parts[3]
                tpg_v = int(tpg_s) if tpg_s.lstrip("-").isdigit() else 0
                if "Z" in parts[4]:
                    continue
                rows.append(
                    {
                        "pid": int(parts[0]),
                        "ppid": int(parts[1]),
                        "pgid": int(parts[2]),
                        "tpgid": max(0, tpg_v),
                        "tty": tty_short,
                        "comm": parts[5],
                        "short_comm": os.path.basename(parts[5]),
                        "args": parts[6] if len(parts) > 6 else parts[5],
                    }
                )
        except (OSError, subprocess.SubprocessError):
            return False, "无法读取目标终端进程表，按 fail-closed 拒绝写入。"

    if not rows:
        return False, "目标终端上没有任何活跃进程，拒绝写入。"

    tpgid = 0
    for r in rows:
        if int(r.get("tpgid") or 0) > 0:
            tpgid = int(r["tpgid"])
            break
    if tpgid <= 0:
        return False, "无法确认目标终端当前的前台进程组（tpgid=0），拒绝写入。"

    fg_rows = [r for r in rows if int(r.get("pgid") or 0) == tpgid]
    if not fg_rows:
        return False, "目标终端前台进程组不在当前用户可见范围内（可能正运行 sudo/login/root 程序），拒绝写入。"

    if expected_agent:
        try:
            adapters = [get_adapter(expected_agent)]
        except Exception as exc:
            return False, f"加载目标平台适配器失败（{expected_agent}）：{exc}"
    else:
        adapters = []
        for ag_key in AGENT_ORDER:
            try:
                adapters.append(get_adapter(ag_key))
            except Exception:
                continue
        if not adapters:
            return False, "无法加载任何 AI 适配器，按 fail-closed 拒绝写入。"
    agent_Matched = False
    expected_in_fg = False
    blockers_found: list[str] = []

    for r in fg_rows:
        pid_r = int(r["pid"])
        comm_s = str(r.get("comm") or "")
        short_base = os.path.basename(str(r.get("short_comm") or comm_s)).lower()
        base_c = os.path.basename(comm_s).lower()
        args_s = str(r.get("args") or "")
        is_cli = False
        for ad in adapters:
            if expected_agent and ad.agent_id != expected_agent:
                continue
            if ad.matches_process(comm_s, args_s) or (short_base != base_c and ad.matches_process(short_base, args_s)):
                is_cli = True
                break
        if is_cli:
            agent_Matched = True
            if expected_child_pid <= 1 or pid_r == expected_child_pid:
                expected_in_fg = True
            continue
        if base_c in _FOREGROUND_BLOCKER_COMMS or short_base in _FOREGROUND_BLOCKER_COMMS:
            b_name = short_base or base_c
            if b_name not in blockers_found:
                blockers_found.append(b_name)

    # 铁律：只要前台进程组内混有任一普通 Shell（bash/zsh/fish）或交互式阻断程序（vim/ssh/sudo/less），一律硬拦截！
    if blockers_found:
        return False, f"目标终端前台存在普通命令行或交互程序（{','.join(blockers_found)}），已硬拦截防止误执行命令。"
    if not agent_Matched:
        fg_names = ",".join(sorted({os.path.basename(str(x.get("short_comm") or x.get("comm") or "")) for x in fg_rows}))
        return False, f"目标终端前台不是受支持的 AI 会话（当前前台：{fg_names or '未知'}），已安全拦截。"
    if expected_child_pid > 1 and not expected_in_fg:
        # 检查 expected_child_pid 是否属于当前前台进程组的祖先/同组
        by_pid = {int(x["pid"]): x for x in rows}
        exp_row = by_pid.get(int(expected_child_pid))
        if exp_row is None or int(exp_row.get("pgid") or 0) != tpgid:
            return False, "目标 AI 进程当前不在终端前台，拒绝写入。"
    return True, "ok"


def _is_state_root_halted(state_root: Path) -> bool:
    """内层 PTY 侧独立读取 `ai_bus_halt.json`（fail-closed：文件损坏或不可解析一律按急停处理）。"""
    path = state_root / "ai_bus_halt.json"
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return False
    except OSError:
        return True
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid():
        return True
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return True
    if not isinstance(doc, dict) or not isinstance(doc.get("halted"), bool):
        return True
    return bool(doc["halted"])


def _write_all_nonblocking_counted(
    fd: int,
    data: bytes,
    timeout_sec: float = 1.5,
    *,
    deadline_mono: float | None = None,
) -> tuple[bool, int]:
    """在绝对截止时间内通过 select + 非阻塞切片写完字节流；超时或 select 迟返超过截止时间时立即中止不写。"""
    view = memoryview(data)
    sent = 0
    total = len(data)
    deadline = float(deadline_mono) if deadline_mono is not None else (time.monotonic() + max(0.0, float(timeout_sec)))
    while sent < total:
        left = deadline - time.monotonic()
        if left <= 0:
            return False, sent
        try:
            _, wlist, _ = select.select([], [fd], [], min(0.05, left))
        except (OSError, ValueError):
            return False, sent
        if not wlist:
            continue
        # select 返回后二次复核绝对截止时间，杜绝高负载延迟返回后超时迟写
        if time.monotonic() >= deadline:
            return False, sent
        # 每次切片 <= 256B，先强制确认 fd 处于 O_NONBLOCK（失败立即 fail-closed 退出），写前再次复核绝对截止时间
        chunk = view[sent : min(total, sent + 256)]
        orig_flags: int | None = None
        try:
            fl = fcntl.fcntl(fd, fcntl.F_GETFL)
            if not (fl & os.O_NONBLOCK):
                fcntl.fcntl(fd, fcntl.F_SETFL, fl | os.O_NONBLOCK)
                orig_flags = fl
        except OSError:
            return False, sent
        try:
            if time.monotonic() >= deadline:
                return False, sent
            n = os.write(fd, chunk)
            if n <= 0:
                return False, sent
            sent += n
        except BlockingIOError:
            continue
        except InterruptedError:
            continue
        except OSError:
            return False, sent
        finally:
            if orig_flags is not None:
                try:
                    fcntl.fcntl(fd, fcntl.F_SETFL, orig_flags)
                except OSError:
                    pass
    return True, sent


def _write_all_nonblocking(
    fd: int,
    data: bytes,
    timeout_sec: float = 1.5,
    *,
    deadline_mono: float | None = None,
) -> bool:
    ok, _ = _write_all_nonblocking_counted(fd, data, timeout_sec=timeout_sec, deadline_mono=deadline_mono)
    return ok


class OscTitleRewriter:
    """零额外写入的流式 OSC 0 / OSC 2 标题原地改写器。

    直接串接在子进程 PTY 输出 → 外层终端 stdout 转发通路上：
    - 仅改写 7-bit OSC 0 (`ESC ] 0 ; ... BEL|ST`) 与 OSC 2 (`ESC ] 2 ; ... BEL|ST`)；
    - 完整保留原 OSC 编号 (0/2) 与原终止符 (BEL 或 ST)，将标题体原地替换为受管标题（含 `#K` 编号）；
    - 其余所有序列（CSI、OSC 7/8/10/11/52/133、UTF-8 多字节字符）零修改原样透传；
    - 完整支持任意跨 `os.read` 边界截断（含单字节拆分），独立跟踪每条序列编号与前缀/正文超时策略。
    """

    _S_NORMAL = 0
    _S_ESC = 1
    _S_OSC_OPEN = 2
    _S_OSC_SEMI = 3
    _S_OSC_BODY = 4
    _S_OSC_BODY_ESC = 5

    def __init__(self, managed_title: str = "", *, max_body_bytes: int = 2048) -> None:
        self._max_body_bytes = max(64, int(max_body_bytes))
        self._title_bytes: bytes = _sanitize_osc_title_text(managed_title).encode("utf-8", errors="ignore")
        self._state: int = self._S_NORMAL
        self._open_seq: bytes = b""
        self._buf = bytearray()
        self._seq_id: int = 0
        self.rewrite_count: int = 0

    def set_title(self, managed_title: str) -> None:
        self._title_bytes = _sanitize_osc_title_text(managed_title).encode("utf-8", errors="ignore")

    def has_pending(self) -> bool:
        return bool(self._buf)

    def pending_seq_id(self) -> int:
        return self._seq_id if self._buf else 0

    def pending_kind(self) -> str:
        if not self._buf:
            return ""
        if self._state in (self._S_OSC_BODY, self._S_OSC_BODY_ESC):
            return "osc_body"
        return "prefix"

    def flush(self) -> bytes:
        if not self._buf:
            self._state = self._S_NORMAL
            self._open_seq = b""
            return b""
        out = bytes(self._buf)
        self._buf.clear()
        self._state = self._S_NORMAL
        self._open_seq = b""
        return out

    def process(self, chunk: bytes) -> bytes:
        if not chunk:
            return b""
        title_bytes = self._title_bytes
        if not title_bytes:
            if self._buf:
                return self.flush() + chunk
            return chunk
        # 快速路径：常态且本块不含 ESC，零拷贝直接返回
        if self._state == self._S_NORMAL and 0x1B not in chunk:
            return chunk

        out = bytearray()
        n = len(chunk)
        i = 0
        while i < n:
            st = self._state
            if st == self._S_NORMAL:
                esc_pos = chunk.find(b"\x1b", i)
                if esc_pos < 0:
                    out.extend(chunk[i:])
                    break
                if esc_pos > i:
                    out.extend(chunk[i:esc_pos])
                self._buf.append(0x1B)
                self._state = self._S_ESC
                self._seq_id += 1
                i = esc_pos + 1
                continue

            b = chunk[i]
            i += 1

            if st == self._S_ESC:
                if b == 0x5D:  # ']'
                    self._buf.append(b)
                    self._state = self._S_OSC_OPEN
                elif b == 0x1B:
                    out.extend(self._buf)
                    self._buf[:] = b"\x1b"
                    self._seq_id += 1
                else:
                    out.extend(self._buf)
                    out.append(b)
                    self._buf.clear()
                    self._state = self._S_NORMAL
                continue

            if st == self._S_OSC_OPEN:
                if b in (0x30, 0x32):  # '0' or '2'
                    self._buf.append(b)
                    self._state = self._S_OSC_SEMI
                elif b == 0x1B:
                    out.extend(self._buf)
                    self._buf[:] = b"\x1b"
                    self._state = self._S_ESC
                    self._seq_id += 1
                else:
                    out.extend(self._buf)
                    out.append(b)
                    self._buf.clear()
                    self._state = self._S_NORMAL
                continue

            if st == self._S_OSC_SEMI:
                if b == 0x3B:  # ';'
                    self._buf.append(b)
                    self._open_seq = bytes(self._buf)  # b"\x1b]0;" or b"\x1b]2;"
                    self._state = self._S_OSC_BODY
                elif b == 0x1B:
                    out.extend(self._buf)
                    self._buf[:] = b"\x1b"
                    self._state = self._S_ESC
                    self._seq_id += 1
                else:
                    # 例如 OSC 20 / OSC 22 等多位数 OSC：立即原样放行
                    out.extend(self._buf)
                    out.append(b)
                    self._buf.clear()
                    self._state = self._S_NORMAL
                continue

            if st == self._S_OSC_BODY:
                if b == 0x07:  # BEL 终止符
                    out.extend(self._open_seq)
                    out.extend(title_bytes)
                    out.append(0x07)
                    self._buf.clear()
                    self._open_seq = b""
                    self._state = self._S_NORMAL
                    self.rewrite_count += 1
                elif b == 0x1B:
                    self._buf.append(b)
                    self._state = self._S_OSC_BODY_ESC
                elif b in (0x18, 0x1A):  # CAN / SUB 中止控制串
                    out.extend(self._buf)
                    out.append(b)
                    self._buf.clear()
                    self._open_seq = b""
                    self._state = self._S_NORMAL
                else:
                    self._buf.append(b)
                    if (len(self._buf) - len(self._open_seq)) > self._max_body_bytes:
                        out.extend(self._buf)
                        self._buf.clear()
                        self._open_seq = b""
                        self._state = self._S_NORMAL
                continue

            if st == self._S_OSC_BODY_ESC:
                if b == 0x5C:  # '\\' -> ST (ESC \) 终止符
                    out.extend(self._open_seq)
                    out.extend(title_bytes)
                    out.extend(b"\x1b\\")
                    self._buf.clear()
                    self._open_seq = b""
                    self._state = self._S_NORMAL
                    self.rewrite_count += 1
                else:
                    out.extend(self._buf[:-1])
                    self._buf[:] = b"\x1b"
                    self._open_seq = b""
                    self._state = self._S_ESC
                    self._seq_id += 1
                    i -= 1
                continue

        return bytes(out)


class WrapPtySession:
    """`*-wrap` 进程内的透明内层 PTY 代理 + 短路径 `0600` Unix Socket 服务。"""

    def __init__(
        self,
        *,
        wrap_pid: int,
        started_at_ms: int,
        agent: str,
        state_root: Path,
        outer_stdin_fd: int = 0,
        outer_stdout_fd: int = 1,
        on_outer_tty_closed: Callable[[], None] | None = None,
        managed_title: str = "",
    ) -> None:
        self.wrap_pid = int(wrap_pid)
        self.started_at_ms = int(started_at_ms)
        self.agent = str(agent)
        self.state_root = state_root
        self.outer_stdin_fd = outer_stdin_fd
        self.outer_stdout_fd = outer_stdout_fd
        self._on_outer_tty_closed = on_outer_tty_closed
        self._outer_was_tty: bool = False
        self._outer_tty_closed_fired: bool = False
        self._title_rewriter = OscTitleRewriter(managed_title)

        self.master_fd: int = -1
        self.slave_fd: int = -1
        self.inner_tty: str = ""
        self.socket_path: str = ""
        self.key_file: Path | None = None
        self._auth_token: str = secrets.token_hex(32)
        self.screen = VirtualTerminalScreen()
        self._pending_winsize: tuple[int, int] | None = None
        self.last_human_input_mono: float = 0.0
        self.last_human_input_wall: float = 0.0
        self._opened_mono: float = time.monotonic()
        self.child_started_at_wall: float = 0.0
        self._unsubmitted_inject_mono: float = 0.0
        self.last_output_mono: float = 0.0
        self.output_seq: int = 0
        self._redraw_in_progress: bool = False
        self._last_redraw_mono: float = 0.0
        self._redraw_hold_ms: int = 200
        self._redraw_cooldown_sec: float = 60.0
        self._redraw_min_human_idle_sec: float = 15.0
        self._redraw_min_screen_quiet_sec: float = 10.0
        self._post_write_fg_wait_sec: float = _POST_WRITE_FG_WAIT_SEC
        self._post_write_fg_poll_sec: float = _POST_WRITE_FG_POLL_SEC
        self._on_redraw_during_hold: Callable[[], None] | None = None
        self._on_redraw_before_clear_flag: Callable[[], None] | None = None
        self.child_pid: int = 0
        self.child_pgid: int = 0
        self.paused: bool = False

        self._srv_sock: socket.socket | None = None
        self._wake_r: int = -1
        self._wake_w: int = -1
        self._stop_flag = False
        self._thread: threading.Thread | None = None
        self._inject_lock = threading.Lock()
        self._title_lock = threading.Lock()
        self._pending_title_req: dict[str, Any] | None = None
        self._title_min_quiet_sec: float = 0.5
        self._saved_attrs: list[Any] | None = None

    def open_for_child(self, saved_tty_attrs: list[Any] | None) -> tuple[int, str, str]:
        """分配内层 `pty.openpty()`、切外层 raw 模式并启动独立 I/O 线程。返回 `(slave_fd, inner_tty, socket_path)`。"""
        self._saved_attrs = saved_tty_attrs
        try:
            self._outer_was_tty = bool(os.isatty(self.outer_stdin_fd))
        except OSError:
            self._outer_was_tty = False
        self._outer_tty_closed_fired = False
        master_fd, slave_fd = pty.openpty()
        self.master_fd = master_fd
        self.slave_fd = slave_fd
        self.inner_tty = os.ttyname(slave_fd)
        os.set_blocking(master_fd, False)
        self.sync_winsize(immediate=True)

        # 建立短路径 0600 Unix Socket + STATE_ROOT/bus/<wrap_pid>.key
        sock_dir = _ensure_short_socket_dir()
        bus_key_dir = self.state_root / "bus"
        try:
            bus_key_dir.mkdir(parents=True, exist_ok=True)
            os.chmod(bus_key_dir, 0o700)
        except OSError:
            pass
        if sock_dir is not None:
            cand_sock = sock_dir / f"w_{self.wrap_pid}.sock"
            try:
                cand_sock.unlink(missing_ok=True)
            except OSError:
                pass
            srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                old_umask = os.umask(0o177)
                try:
                    srv.bind(str(cand_sock))
                finally:
                    os.umask(old_umask)
                os.chmod(cand_sock, 0o600)
                srv.listen(8)
                srv.setblocking(False)
                key_p = bus_key_dir / f"{self.wrap_pid}.key"
                fd_k = os.open(str(key_p), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                try:
                    os.write(fd_k, (self._auth_token + "\n").encode("ascii"))
                finally:
                    os.close(fd_k)
                self._srv_sock = srv
                self.socket_path = str(cand_sock)
                self.key_file = key_p
            except OSError:
                try:
                    srv.close()
                except OSError:
                    pass
                try:
                    cand_sock.unlink(missing_ok=True)
                except OSError:
                    pass

        self._wake_r, self._wake_w = os.pipe()
        os.set_blocking(self._wake_r, False)
        os.set_blocking(self._wake_w, False)

        if saved_tty_attrs is not None:
            try:
                tty.setraw(self.outer_stdin_fd, when=termios.TCSANOW)
            except termios.error:
                pass

        self._stop_flag = False
        self._opened_mono = time.monotonic()
        self._thread = threading.Thread(target=self._io_loop, name=f"sk-pty-{self.wrap_pid}", daemon=True)
        self._thread.start()
        return slave_fd, self.inner_tty, self.socket_path

    def attach_child(self, child_pid: int) -> None:
        """父进程 Popen 完成后绑定子进程 PID 并关闭父进程持有的 slave_fd。"""
        self.child_pid = int(child_pid)
        self.child_started_at_wall = time.time()
        self._unsubmitted_inject_mono = 0.0
        try:
            self.child_pgid = os.getpgid(child_pid)
        except OSError:
            self.child_pgid = int(child_pid)
        if self.slave_fd >= 0:
            try:
                os.close(self.slave_fd)
            except OSError:
                pass
            self.slave_fd = -1

    def sync_winsize(self, *, immediate: bool = False) -> None:
        if self.master_fd < 0:
            return
        if self._redraw_in_progress and not immediate:
            return
        try:
            packed = fcntl.ioctl(self.outer_stdin_fd, termios.TIOCGWINSZ, b"\x00" * 8)
            fcntl.ioctl(self.master_fd, termios.TIOCSWINSZ, packed)
            ws_rows, ws_cols = struct.unpack("HHHH", packed)[:2]
            if ws_rows > 0 and ws_cols > 0:
                if immediate:
                    self.screen.resize(ws_rows, ws_cols)
                else:
                    # 信号处理函数内不抢锁：原子记录新尺寸并唤醒 I/O 线程同步
                    self._pending_winsize = (ws_rows, ws_cols)
                    self._wake()
        except OSError:
            pass

    def _apply_pending_winsize(self) -> None:
        pws = self._pending_winsize
        if pws is not None:
            self._pending_winsize = None
            self.screen.resize(pws[0], pws[1])

    def _wake(self) -> None:
        if self._wake_w >= 0:
            try:
                os.write(self._wake_w, b"w")
            except OSError:
                pass

    def _flush_pending_title(self, *, master_was_ready: bool) -> None:
        """仅在 I/O 线程内串行写出 OSC 7 + OSC 0，共享单一绝对截止时间，严防超时迟写或破坏转义序列。"""
        with self._title_lock:
            req_item = self._pending_title_req
            if req_item is None or req_item.get("state") != "queued":
                return
            self._pending_title_req = None
            if time.monotonic() >= float(req_item["deadline"]):
                req_item["state"] = "cancelled"
                req_item["res"].update({"ok": False, "code": "TIMEOUT", "error": "标题写入请求已过期，已丢弃。"})
                req_item["done"].set()
                return
            req_item["state"] = "running"

        payload: bytes = req_item["payload"]
        min_quiet: float = float(req_item["min_quiet"])
        deadline_mono: float = float(req_item["deadline"])
        done_evt: threading.Event = req_item["done"]
        res_box: dict[str, Any] = req_item["res"]
        try:
            if self._stop_flag or self.paused or self.master_fd < 0:
                res_box.update({"ok": False, "code": "TARGET_BUSY", "error": "目标终端已暂停或未在运行。"})
                return
            if master_was_ready:
                res_box.update({"ok": False, "code": "SCREEN_ACTIVE", "error": "终端刚刚有输出，已避让防止破坏转义序列。"})
                return
            # 写前零阻塞探测 master_fd 是否有未读输出字节，严防插入半截转义序列或 UTF-8 字符
            try:
                r_chk, _, _ = select.select([self.master_fd], [], [], 0.0)
            except (OSError, ValueError):
                r_chk = [self.master_fd]
            if r_chk:
                res_box.update({"ok": False, "code": "SCREEN_ACTIVE", "error": "内层 PTY 有待读输出，已避让。"})
                return
            if self.screen.is_in_escape_sequence():
                res_box.update({"ok": False, "code": "SCREEN_ACTIVE", "error": "终端输出流正处于未闭合转义序列或半字符中，已避让。"})
                return
            now_m = time.monotonic()
            out_base = self.last_output_mono if self.last_output_mono > 0 else self._opened_mono
            quiet_age = max(0.0, now_m - out_base)
            if min_quiet > 0.0 and quiet_age < min_quiet:
                res_box.update({"ok": False, "code": "SCREEN_ACTIVE", "screen_quiet_sec": round(quiet_age, 3), "error": "终端正在输出，已避让。"})
                return
            if time.monotonic() >= deadline_mono:
                res_box.update({"ok": False, "code": "TIMEOUT", "error": "标题写入请求在写前已过期，已丢弃。"})
                return
            if _write_all_nonblocking(self.outer_stdout_fd, payload, deadline_mono=deadline_mono):
                res_box.update({"ok": True, "channel": "wrap_pty_bus"})
            else:
                res_box.update({"ok": False, "code": "TIMEOUT", "error": "写入外层终端标题超时或失败。"})
        finally:
            with self._title_lock:
                req_item["state"] = "done"
            done_evt.set()

    def _cancel_pending_title(self, code: str = "TARGET_BUSY", error: str = "目标终端已停止或暂停。") -> None:
        with self._title_lock:
            req_item = self._pending_title_req
            self._pending_title_req = None
            if req_item is not None and req_item.get("state") == "queued":
                req_item["state"] = "cancelled"
                req_item["res"].update({"ok": False, "code": code, "error": error})
                req_item["done"].set()

    def set_managed_title(self, title: str) -> None:
        """更新转发流中 OSC 0/2 标题原地改写使用的受管标题。"""
        self._title_rewriter.set_title(title)

    def _confirm_outer_tty_closed(self) -> bool:
        """仅凭当前进程外层 TTY FD 核验是否已关闭或被内核 `revoke(2)` 撤销。
        绝不单凭 `??`（无控制终端/devname 失败）误判仍持有有效 PTY FD 的正常进程。"""
        if not self._outer_was_tty:
            return False
        try:
            if not os.isatty(self.outer_stdin_fd):
                return True
        except OSError:
            return True
        # 零字节写探测：macOS 外层 PTY 主端关闭（即使 SIGHUP 未送达）或 revoke(2) 均立即返回 EIO/ENXIO/EBADF，且不向画面输出任何字节
        try:
            os.write(self.outer_stdout_fd, b"")
        except OSError as exc:
            if exc.errno in (errno.EIO, errno.ENXIO, errno.EBADF):
                return True
        return False

    def _notify_outer_tty_closed_if_confirmed(self) -> None:
        if self._outer_tty_closed_fired or self._stop_flag:
            return
        if not self._confirm_outer_tty_closed():
            return
        self._outer_tty_closed_fired = True
        cb = self._on_outer_tty_closed
        if cb is not None:
            try:
                cb()
            except Exception:
                pass

    def _io_loop(self) -> None:
        stdin_open = True
        pending_in = bytearray()
        pending_osc_seq_id = 0
        pending_osc_since = 0.0
        try:
            while not self._stop_flag and self.master_fd >= 0:
                self._apply_pending_winsize()
                rlist: list[Any] = [self.master_fd]
                wlist: list[Any] = []
                if self._wake_r >= 0:
                    rlist.append(self._wake_r)
                if stdin_open and not self.paused and len(pending_in) < 65536:
                    rlist.append(self.outer_stdin_fd)
                if pending_in and self.master_fd >= 0:
                    wlist.append(self.master_fd)
                if self._srv_sock is not None:
                    rlist.append(self._srv_sock)
                p_kind = self._title_rewriter.pending_kind()
                if p_kind and pending_osc_since > 0.0:
                    p_limit_sel = 1.5 if p_kind == "osc_body" else 0.08
                    rem_sel = max(0.0, p_limit_sel - (time.monotonic() - pending_osc_since))
                    sel_timeout = min(0.05 if p_kind == "prefix" else 0.15, rem_sel)
                else:
                    sel_timeout = 0.5
                try:
                    ready_r, ready_w, _ = select.select(rlist, wlist, [], sel_timeout)
                except (OSError, ValueError):
                    if self._stop_flag or self.master_fd < 0:
                        break
                    self._notify_outer_tty_closed_if_confirmed()
                    time.sleep(0.05)
                    continue

                if self._wake_r in ready_r:
                    try:
                        os.read(self._wake_r, 256)
                    except OSError:
                        pass
                    self._apply_pending_winsize()
                    if self._stop_flag:
                        break

                # 无论本轮是否有新字节可读，只要已缓存未闭合序列达到对应期限即刻原样冲刷，防持续慢速输出无限拉长缓存窗口
                if self._title_rewriter.has_pending() and pending_osc_since > 0.0:
                    p_limit = 1.5 if self._title_rewriter.pending_kind() == "osc_body" else 0.08
                    if (time.monotonic() - pending_osc_since) >= p_limit:
                        flushed = self._title_rewriter.flush()
                        pending_osc_seq_id = 0
                        pending_osc_since = 0.0
                        if flushed and not _write_all_nonblocking(self.outer_stdout_fd, flushed, timeout_sec=1.5):
                            self._notify_outer_tty_closed_if_confirmed()

                master_ready = self.master_fd in ready_r
                if master_ready:
                    try:
                        chunk = os.read(self.master_fd, 16384)
                    except BlockingIOError:
                        chunk = b""
                    except OSError as exc:
                        if exc.errno in (errno.EIO, errno.EBADF):
                            break
                        chunk = b""
                    if not chunk:
                        if self.master_fd < 0:
                            break
                    else:
                        self.last_output_mono = time.monotonic()
                        self.output_seq += 1
                        self.screen.feed(chunk)
                        out_chunk = self._title_rewriter.process(chunk)
                        cur_seq_id = self._title_rewriter.pending_seq_id()
                        if cur_seq_id > 0:
                            if cur_seq_id != pending_osc_seq_id or pending_osc_since <= 0.0:
                                pending_osc_seq_id = cur_seq_id
                                pending_osc_since = time.monotonic()
                        else:
                            pending_osc_seq_id = 0
                            pending_osc_since = 0.0
                        if out_chunk and not _write_all_nonblocking(self.outer_stdout_fd, out_chunk, timeout_sec=1.5):
                            self._notify_outer_tty_closed_if_confirmed()

                if self._pending_title_req is not None:
                    self._flush_pending_title(master_was_ready=master_ready)

                if stdin_open and self.outer_stdin_fd in ready_r:
                    try:
                        in_bytes = os.read(self.outer_stdin_fd, 4096)
                    except OSError as exc:
                        if exc.errno in (errno.EINTR, errno.EAGAIN, errno.EWOULDBLOCK):
                            in_bytes = None
                        else:
                            in_bytes = b""
                    if in_bytes is None:
                        pass
                    elif not in_bytes:
                        stdin_open = False
                        self._notify_outer_tty_closed_if_confirmed()
                    else:
                        if not _AUTO_TERM_INPUT_RE.match(in_bytes):
                            self.last_human_input_mono = time.monotonic()
                            self.last_human_input_wall = time.time()
                        pending_in.extend(in_bytes)
                elif not ready_r and self._outer_was_tty and not self._outer_tty_closed_fired and (not stdin_open or len(pending_in) >= 65536):
                    self._notify_outer_tty_closed_if_confirmed()

                if pending_in and (self.master_fd in ready_w or self.master_fd >= 0):
                    if self._inject_lock.acquire(blocking=False):
                        try:
                            if self.master_fd >= 0 and pending_in:
                                try:
                                    n_w = os.write(self.master_fd, pending_in)
                                    if n_w > 0:
                                        del pending_in[:n_w]
                                except (BlockingIOError, InterruptedError):
                                    pass
                                except OSError:
                                    pending_in.clear()
                        finally:
                            self._inject_lock.release()

                if self._srv_sock is not None and self._srv_sock in ready_r:
                    try:
                        conn, _ = self._srv_sock.accept()
                    except OSError:
                        conn = None
                    if conn is not None:
                        threading.Thread(target=self._handle_bus_client, args=(conn,), daemon=True).start()
        finally:
            rem_osc = self._title_rewriter.flush()
            if rem_osc:
                _write_all_nonblocking(self.outer_stdout_fd, rem_osc, timeout_sec=0.2)
            self._cancel_pending_title()

    def _check_foreground_inside(self) -> tuple[bool, int, str]:
        if self.master_fd < 0 or self.child_pid <= 1 or self.paused:
            return False, 0, "目标终端当前已暂停或未在运行。"
        try:
            os.kill(self.child_pid, 0)
        except OSError:
            return False, 0, "目标终端内的 AI 子进程已退出。"
        fg_pgid = 0
        try:
            fg_pgid = os.tcgetpgrp(self.master_fd)
        except OSError:
            fg_pgid = 0
        if self.inner_tty:
            ok_fg, reason_fg = verify_tty_agent_foreground(self.inner_tty, expected_child_pid=self.child_pid, expected_agent=self.agent)
            if not ok_fg:
                return False, fg_pgid, reason_fg
        elif fg_pgid > 0 and self.child_pgid > 0 and fg_pgid != self.child_pgid:
            return False, fg_pgid, "目标终端内层前台进程组已切换为子程序，拒绝写入。"
        return True, fg_pgid, "ok"

    def _handle_bus_client(self, conn: socket.socket) -> None:
        try:
            conn.settimeout(2.5)
            buf = b""
            while b"\n" not in buf and len(buf) < 65536:
                chunk = conn.recv(8192)
                if not chunk:
                    break
                buf += chunk
            line = buf.split(b"\n", 1)[0].strip()
            if not line:
                return
            req = json.loads(line.decode("utf-8", errors="replace"))
            if not isinstance(req, dict):
                return
            tok = str(req.get("token") or "")
            if not tok or not hmac.compare_digest(tok, self._auth_token):
                resp = {"ok": False, "code": "AUTH_FAILED", "error": "总线密钥不匹配"}
                conn.sendall((json.dumps(resp, ensure_ascii=False) + "\n").encode("utf-8"))
                return

            op = str(req.get("op") or "inspect")
            if op == "inspect":
                ok_fg, fg_pgid, fg_reason = self._check_foreground_inside()
                now_m = time.monotonic()
                human_age = (now_m - self.last_human_input_mono) if self.last_human_input_mono > 0 else 999999.0
                out_base = self.last_output_mono if self.last_output_mono > 0 else self._opened_mono
                quiet_age = max(0.0, now_m - out_base)
                resp = {
                    "ok": True,
                    "vt_version": VirtualTerminalScreen.VT_VERSION,
                    "supports_redraw": True,
                    "rows": self.screen.rows,
                    "cols": self.screen.cols,
                    "wrap_pid": self.wrap_pid,
                    "started_at_ms": self.started_at_ms,
                    "child_pid": self.child_pid,
                    "inner_tty": self.inner_tty,
                    "fg_pgid": fg_pgid,
                    "is_agent_foreground": ok_fg,
                    "fg_reason": fg_reason,
                    "paused": self.paused,
                    "has_human_input": bool(self.last_human_input_mono > 0.0),
                    "last_human_input_mono": round(self.last_human_input_mono, 6),
                    "last_human_input_ts": round(self.last_human_input_wall, 3) if self.last_human_input_wall > 0.0 else None,
                    "child_started_at_ts": round(self.child_started_at_wall, 3) if self.child_started_at_wall > 0.0 else None,
                    "inspect_wall_ts": round(time.time(), 3),
                    "has_unsubmitted_inject": bool(self._unsubmitted_inject_mono > 0.0),
                    "human_idle_sec": round(human_age, 3),
                    "screen_quiet_sec": round(quiet_age, 3),
                    "output_seq": self.output_seq,
                    "screen": self.screen.snapshot(24),
                }
                conn.sendall((json.dumps(resp, ensure_ascii=False) + "\n").encode("utf-8"))
                return

            if op == "redraw":
                with self._inject_lock:
                    if _is_state_root_halted(self.state_root):
                        conn.sendall((json.dumps({"ok": False, "code": "BUS_HALTED", "error": "重画前检测到全局急停已开启，已取消。"}) + "\n").encode("utf-8"))
                        return
                    if self._stop_flag or self.paused or self.master_fd < 0:
                        conn.sendall((json.dumps({"ok": False, "code": "TARGET_BUSY", "error": "目标终端已暂停或未在运行，无法重画。"}) + "\n").encode("utf-8"))
                        return
                    ok_fg, _, fg_reason = self._check_foreground_inside()
                    if not ok_fg:
                        conn.sendall((json.dumps({"ok": False, "code": "NOT_AGENT_FOREGROUND", "error": fg_reason}) + "\n").encode("utf-8"))
                        return
                    exp_cpid_rd = req.get("expected_child_pid")
                    if isinstance(exp_cpid_rd, int) and not isinstance(exp_cpid_rd, bool) and exp_cpid_rd > 1 and self.child_pid != exp_cpid_rd:
                        conn.sendall((json.dumps({"ok": False, "code": "STALE_ENDPOINT", "error": "重画前检测到目标子进程已更换，已取消。"}) + "\n").encode("utf-8"))
                        return
                    now_r = time.monotonic()
                    if self._last_redraw_mono > 0 and (now_r - self._last_redraw_mono) < self._redraw_cooldown_sec:
                        conn.sendall((json.dumps({"ok": False, "code": "REDRAW_COOLDOWN", "error": "该终端刚刚触发过自动重画，仍在 60 秒冷却期内。"}) + "\n").encode("utf-8"))
                        return
                    human_before = self.last_human_input_mono
                    exp_h_rd = req.get("expected_human_input_mono")
                    if isinstance(exp_h_rd, (int, float)) and not isinstance(exp_h_rd, bool):
                        if abs(human_before - float(exp_h_rd)) > 1e-4:
                            conn.sendall((json.dumps({"ok": False, "code": "USER_TYPING", "error": "重画前检测到用户有新的按键或粘贴输入，已安全避让。"}) + "\n").encode("utf-8"))
                            return
                    human_age = (now_r - human_before) if human_before > 0 else 999999.0
                    if human_age < self._redraw_min_human_idle_sec:
                        conn.sendall((json.dumps({"ok": False, "code": "USER_TYPING", "error": "用户近期有按键输入，跳过自动重画。"}) + "\n").encode("utf-8"))
                        return
                    out_base = self.last_output_mono if self.last_output_mono > 0 else self._opened_mono
                    quiet_age = max(0.0, now_r - out_base)
                    if quiet_age < self._redraw_min_screen_quiet_sec:
                        conn.sendall((json.dumps({"ok": False, "code": "SCREEN_ACTIVE", "error": "画面刚刚有变动不足 10 秒，暂不自动重画。"}) + "\n").encode("utf-8"))
                        return
                    try:
                        orig_packed = fcntl.ioctl(self.master_fd, termios.TIOCGWINSZ, b"\x00" * 8)
                    except OSError as exc:
                        conn.sendall((json.dumps({"ok": False, "code": "DELIVERY_FAILED", "error": f"读取内层窗口尺寸失败：{exc}"}) + "\n").encode("utf-8"))
                        return
                    ws_rows, ws_cols, ws_xp, ws_yp = struct.unpack("HHHH", orig_packed)
                    if ws_rows < 4 or ws_cols < 10:
                        conn.sendall((json.dumps({"ok": False, "code": "INVALID_WINSIZE", "error": f"终端尺寸异常（{ws_rows}x{ws_cols}），拒绝自动重画。"}) + "\n").encode("utf-8"))
                        return
                    tmp_cols = (ws_cols - 1) if ws_cols > 20 else (ws_cols + 1)
                    tmp_packed = struct.pack("HHHH", ws_rows, tmp_cols, ws_xp, ws_yp)
                    hold_ms = max(20, int(self._redraw_hold_ms))
                    self._last_redraw_mono = now_r
                    seq_before = self.output_seq
                    aborted = ""
                    # 仅抖动内层 PTY 尺寸并保持 200ms：绝不写入按键、绝不改外层窗口、绝不调用 self.screen.resize()
                    self._redraw_in_progress = True
                    try:
                        fcntl.ioctl(self.master_fd, termios.TIOCSWINSZ, tmp_packed)
                        hook_dh = self._on_redraw_during_hold
                        if hook_dh is not None:
                            hook_dh()
                        deadline_hold = time.monotonic() + (hold_ms / 1000.0)
                        while True:
                            if self._stop_flag or self.paused or self.master_fd < 0:
                                aborted = "stopped"
                                break
                            if self.last_human_input_mono != human_before:
                                aborted = "user_typing"
                                break
                            if _is_state_root_halted(self.state_root):
                                aborted = "bus_halted"
                                break
                            rem = deadline_hold - time.monotonic()
                            if rem <= 0:
                                break
                            time.sleep(min(0.02, rem))
                    finally:
                        try:
                            try:
                                restore_packed = fcntl.ioctl(self.outer_stdin_fd, termios.TIOCGWINSZ, b"\x00" * 8)
                            except OSError:
                                restore_packed = orig_packed
                            if self.master_fd >= 0:
                                try:
                                    fcntl.ioctl(self.master_fd, termios.TIOCSWINSZ, restore_packed)
                                except OSError:
                                    pass
                            hook_bc = self._on_redraw_before_clear_flag
                            if hook_bc is not None:
                                hook_bc()
                        finally:
                            # 先清标志再无条件补调一次 sync_winsize()：
                            # 即使外层 SIGWINCH 恰好落在读 outer_stdin_fd 与清标志之间被跳过，
                            # 也会在此处重新读取外层尺寸并通过 _pending_winsize 交由 I/O 线程安全同步
                            self._redraw_in_progress = False
                            self.sync_winsize()
                    if aborted == "user_typing":
                        conn.sendall((json.dumps({"ok": False, "code": "USER_TYPING", "error": "自动重画期间检测到用户敲键，已立即还原尺寸并中止。"}) + "\n").encode("utf-8"))
                        return
                    if aborted == "bus_halted":
                        conn.sendall((json.dumps({"ok": False, "code": "BUS_HALTED", "error": "自动重画期间触发全局急停，已立即还原尺寸并中止。"}) + "\n").encode("utf-8"))
                        return
                    if aborted:
                        conn.sendall((json.dumps({"ok": False, "code": "TARGET_BUSY", "error": "目标终端在重画期间暂停或退出，已还原尺寸。"}) + "\n").encode("utf-8"))
                        return
                    resp_rd = {
                        "ok": True,
                        "redrawn": True,
                        "rows": ws_rows,
                        "cols": ws_cols,
                        "tmp_cols": tmp_cols,
                        "hold_ms": hold_ms,
                        "output_seq_before": seq_before,
                        "output_seq_after": self.output_seq,
                    }
                    conn.sendall((json.dumps(resp_rd, ensure_ascii=False) + "\n").encode("utf-8"))
                    return

            if op == "inject_doorbell":
                doorbell = str(req.get("doorbell") or "").replace("\r", " ").replace("\n", " ").strip()
                if not doorbell:
                    conn.sendall((json.dumps({"ok": False, "code": "EMPTY_TEXT", "error": "门铃为空"}) + "\n").encode("utf-8"))
                    return
                text_written = False
                with self._inject_lock:
                    if _is_state_root_halted(self.state_root):
                        conn.sendall((json.dumps({"ok": False, "code": "BUS_HALTED", "error": "写门铃前检测到全局急停已开启，已停止写入。"}) + "\n").encode("utf-8"))
                        return
                    ok_fg, fg_pgid, fg_reason = self._check_foreground_inside()
                    if not ok_fg:
                        conn.sendall((json.dumps({"ok": False, "code": "NOT_AGENT_FOREGROUND", "error": fg_reason}) + "\n").encode("utf-8"))
                        return
                    exp_cpid_inj = req.get("expected_child_pid")
                    if isinstance(exp_cpid_inj, int) and not isinstance(exp_cpid_inj, bool) and exp_cpid_inj > 1 and self.child_pid != exp_cpid_inj:
                        conn.sendall((json.dumps({"ok": False, "code": "STALE_ENDPOINT", "error": "投递前检测到目标子进程已更换，已取消。"}) + "\n").encode("utf-8"))
                        return
                    human_before = self.last_human_input_mono
                    exp_h_inj = req.get("expected_human_input_mono")
                    if isinstance(exp_h_inj, (int, float)) and not isinstance(exp_h_inj, bool):
                        if abs(human_before - float(exp_h_inj)) > 1e-4:
                            conn.sendall((json.dumps({"ok": False, "code": "USER_TYPING", "error": "投递前检测到用户有新的键盘或粘贴输入，已安全避让。"}) + "\n").encode("utf-8"))
                            return
                    if human_before > 0 and (time.monotonic() - human_before) < 1.2:
                        conn.sendall((json.dumps({"ok": False, "code": "USER_TYPING", "error": "检测到用户刚刚正在敲击键盘，已安全避让。"}) + "\n").encode("utf-8"))
                        return
                    ok_wr, written_n = _write_all_nonblocking_counted(self.master_fd, doorbell.encode("utf-8"), timeout_sec=1.2)
                    if written_n > 0:
                        text_written = True
                        self._unsubmitted_inject_mono = time.monotonic()
                    if not ok_wr:
                        conn.sendall((json.dumps({"ok": False, "code": "DELIVERY_FAILED", "text_written": text_written, "error": "写入内层 PTY 失败"}) + "\n").encode("utf-8"))
                        return
                    # 两阶段提交：等待 380ms 越过 Codex/Ratatui 粘贴爆发回车抑制窗口并让各 TUI 稳定消费输入缓冲；
                    # 若前台仅短暂出现短命子命令（AI 子进程仍存活），在 ~3 秒内反复复查，恢复 AI 前台即补发一次回车；
                    # 遇急停、用户敲键、终端暂停或 AI 已退出（裸 Shell）立即中止绝不补发回车。
                    time.sleep(_PRE_ENTER_SETTLE_SEC)
                    fg_wait_deadline = time.monotonic() + max(0.0, float(self._post_write_fg_wait_sec))
                    fg_poll = max(0.02, float(self._post_write_fg_poll_sec))
                    fg_waited = False
                    while True:
                        if _is_state_root_halted(self.state_root):
                            conn.sendall((json.dumps({"ok": False, "code": "BUS_HALTED", "text_written": True, "fg_waited": fg_waited, "error": "补发回车前检测到全局急停已开启，已停止提交。"}) + "\n").encode("utf-8"))
                            return
                        if self.last_human_input_mono != human_before:
                            conn.sendall((json.dumps({"ok": False, "code": "USER_TYPING", "text_written": True, "fg_waited": fg_waited, "error": "投递期间检测到用户敲键，已停止自动提交回车。"}) + "\n").encode("utf-8"))
                            return
                        if self._stop_flag or self.paused or self.master_fd < 0:
                            conn.sendall((json.dumps({"ok": False, "code": "TARGET_BUSY", "text_written": True, "fg_waited": fg_waited, "error": "补发回车前目标终端已暂停或退出，已停止提交。"}) + "\n").encode("utf-8"))
                            return
                        ok_fg2, _, fg_reason2 = self._check_foreground_inside()
                        if ok_fg2:
                            break
                        child_alive = False
                        if self.child_pid > 1:
                            try:
                                os.kill(self.child_pid, 0)
                                child_alive = True
                            except OSError:
                                child_alive = False
                        rem_fg = fg_wait_deadline - time.monotonic()
                        if not child_alive or rem_fg <= 0:
                            conn.sendall((json.dumps({"ok": False, "code": "NOT_AGENT_FOREGROUND", "text_written": True, "fg_waited": True, "error": f"写门铃后前台发生变化（{fg_reason2}），已停止补发回车。"}) + "\n").encode("utf-8"))
                            return
                        fg_waited = True
                        time.sleep(min(fg_poll, rem_fg))
                    if _is_state_root_halted(self.state_root):
                        conn.sendall((json.dumps({"ok": False, "code": "BUS_HALTED", "text_written": True, "fg_waited": fg_waited, "error": "补发回车前检测到全局急停已开启，已停止提交。"}) + "\n").encode("utf-8"))
                        return
                    if self.last_human_input_mono != human_before:
                        conn.sendall((json.dumps({"ok": False, "code": "USER_TYPING", "text_written": True, "fg_waited": fg_waited, "error": "投递期间检测到用户敲键，已停止自动提交回车。"}) + "\n").encode("utf-8"))
                        return
                    if not _write_all_nonblocking(self.master_fd, b"\r", timeout_sec=0.8):
                        conn.sendall((json.dumps({"ok": False, "code": "DELIVERY_FAILED", "text_written": True, "fg_waited": fg_waited, "error": "发送提交回车失败"}) + "\n").encode("utf-8"))
                        return
                    self._unsubmitted_inject_mono = 0.0
                conn.sendall((json.dumps({"ok": True, "submitted": True, "fg_waited": fg_waited, "channel": "wrap_pty_bus"}) + "\n").encode("utf-8"))
                return

            if op == "submit_enter":
                min_idle = max(1.2, float(req.get("min_human_idle_sec") or 1.2))
                exp_seq = req.get("expected_output_seq")
                with self._inject_lock:
                    if _is_state_root_halted(self.state_root):
                        conn.sendall((json.dumps({"ok": False, "code": "BUS_HALTED", "error": "补发回车前检测到全局急停已开启，已停止提交。"}) + "\n").encode("utf-8"))
                        return
                    if self._stop_flag or self.paused or self.master_fd < 0:
                        conn.sendall((json.dumps({"ok": False, "code": "TARGET_BUSY", "error": "目标终端已暂停或未在运行，无法补发回车。"}) + "\n").encode("utf-8"))
                        return
                    ok_fg, _, fg_reason = self._check_foreground_inside()
                    if not ok_fg:
                        conn.sendall((json.dumps({"ok": False, "code": "NOT_AGENT_FOREGROUND", "error": fg_reason}) + "\n").encode("utf-8"))
                        return
                    exp_cpid_rd = req.get("expected_child_pid")
                    if isinstance(exp_cpid_rd, int) and not isinstance(exp_cpid_rd, bool) and exp_cpid_rd > 1 and self.child_pid != exp_cpid_rd:
                        conn.sendall((json.dumps({"ok": False, "code": "STALE_ENDPOINT", "error": "重画前检测到目标子进程已更换，已取消。"}) + "\n").encode("utf-8"))
                        return
                    human_age = (time.monotonic() - self.last_human_input_mono) if self.last_human_input_mono > 0 else 999999.0
                    if human_age < min_idle:
                        conn.sendall((json.dumps({"ok": False, "code": "USER_TYPING", "error": "写入门铃后检测到用户敲过键，拒绝自动补发回车。"}) + "\n").encode("utf-8"))
                        return
                    if isinstance(exp_seq, int) and self.output_seq != exp_seq:
                        conn.sendall((json.dumps({"ok": False, "code": "TARGET_BUSY", "error": "补发回车前目标画面发生变化，已停止提交。"}) + "\n").encode("utf-8"))
                        return
                    if not _write_all_nonblocking(self.master_fd, b"\r", timeout_sec=0.8):
                        conn.sendall((json.dumps({"ok": False, "code": "DELIVERY_FAILED", "error": "发送提交回车失败"}) + "\n").encode("utf-8"))
                        return
                    self._unsubmitted_inject_mono = 0.0
                conn.sendall((json.dumps({"ok": True, "submitted": True, "enter_only": True, "channel": "wrap_pty_bus"}) + "\n").encode("utf-8"))
                return

            if op == "set_title":
                if self._stop_flag or self.paused or self.master_fd < 0:
                    conn.sendall((json.dumps({"ok": False, "code": "TARGET_BUSY", "error": "目标终端已暂停或未在运行。"}) + "\n").encode("utf-8"))
                    return
                title_s = str(req.get("title") or "").strip()
                if not title_s:
                    conn.sendall((json.dumps({"ok": False, "code": "EMPTY_TITLE", "error": "标题为空"}) + "\n").encode("utf-8"))
                    return
                # 无论当前终端是否正在输出，先刷新内联改写目标标题：下一次子进程改标题即自动生效
                self._title_rewriter.set_title(title_s)
                cwd_s = str(req.get("cwd") or "").strip()
                force_title = bool(req.get("force"))
                min_quiet = 0.0 if force_title else max(0.0, float(self._title_min_quiet_sec))
                now_m = time.monotonic()
                out_base = self.last_output_mono if self.last_output_mono > 0 else self._opened_mono
                quiet_age = max(0.0, now_m - out_base)
                if min_quiet > 0.0 and quiet_age < min_quiet:
                    conn.sendall((json.dumps({"ok": False, "code": "SCREEN_ACTIVE", "screen_quiet_sec": round(quiet_age, 3), "error": "终端正在输出，稍后重试标题同步。"}) + "\n").encode("utf-8"))
                    return
                if self.screen.is_in_escape_sequence():
                    conn.sendall((json.dumps({"ok": False, "code": "SCREEN_ACTIVE", "error": "终端输出流正处于未闭合转义序列中，已避让。"}) + "\n").encode("utf-8"))
                    return
                payload = _format_osc_title_and_cwd(title_s, cwd=cwd_s).encode("utf-8", errors="ignore")
                done_evt = threading.Event()
                res_box: dict[str, Any] = {"ok": False, "code": "TIMEOUT", "error": "等待 I/O 线程写入标题超时。"}
                deadline_mono = time.monotonic() + 0.35
                req_item: dict[str, Any] = {
                    "payload": payload,
                    "min_quiet": min_quiet,
                    "deadline": deadline_mono,
                    "state": "queued",
                    "done": done_evt,
                    "res": res_box,
                }
                prev_req = None
                with self._title_lock:
                    if self._stop_flag or self.paused or self.master_fd < 0:
                        conn.sendall((json.dumps({"ok": False, "code": "TARGET_BUSY", "error": "目标终端已暂停或未在运行。"}) + "\n").encode("utf-8"))
                        return
                    prev_req = self._pending_title_req
                    self._pending_title_req = req_item
                if prev_req is not None and prev_req.get("state") == "queued":
                    prev_req["state"] = "cancelled"
                    prev_req["res"].update({"ok": False, "code": "SUPERSEDED", "error": "被更新的标题请求替代。"})
                    prev_req["done"].set()
                self._wake()
                if not done_evt.wait(timeout=0.35):
                    # 仍在排队则立即撤回防迟写；若已被 I/O 线程取出执行则阻塞等待其共享绝对截止时间收尾，保证应答与实际写出严格一致
                    wait_running = False
                    with self._title_lock:
                        if req_item["state"] == "queued":
                            if self._pending_title_req is req_item:
                                self._pending_title_req = None
                            req_item["state"] = "cancelled"
                        elif req_item["state"] == "running":
                            wait_running = True
                    if wait_running:
                        # 非阻塞写出严格受 deadline_mono 约束，此处等待共享绝对截止时间收尾（外加微小调度余量）
                        done_evt.wait(timeout=max(0.05, (deadline_mono - time.monotonic()) + 0.15))
                conn.sendall((json.dumps(res_box, ensure_ascii=False) + "\n").encode("utf-8"))
                return

            conn.sendall((json.dumps({"ok": False, "code": "UNKNOWN_OP", "error": f"未知操作 {op}"}) + "\n").encode("utf-8"))
        except Exception as exc:
            try:
                err_payload: dict[str, Any] = {"ok": False, "code": "DELIVERY_FAILED", "error": str(exc)}
                if locals().get("text_written"):
                    err_payload["text_written"] = True
                conn.sendall((json.dumps(err_payload) + "\n").encode("utf-8"))
            except Exception:
                pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def stop_and_restore(self) -> None:
        """幂等关闭内层 PTY、注销私有 Socket/Key，并无条件恢复外层终端 termios 属性。"""
        self._stop_flag = True
        self.paused = True
        self._wake()
        srv = self._srv_sock
        self._srv_sock = None
        if srv is not None:
            try:
                srv.close()
            except OSError:
                pass
        if self.socket_path:
            try:
                Path(self.socket_path).unlink(missing_ok=True)
            except OSError:
                pass
            self.socket_path = ""
        if self.key_file is not None:
            try:
                self.key_file.unlink(missing_ok=True)
            except OSError:
                pass
            self.key_file = None
        if self.slave_fd >= 0:
            try:
                os.close(self.slave_fd)
            except OSError:
                pass
            self.slave_fd = -1
        if self._thread is not None and self._thread.is_alive() and threading.current_thread() is not self._thread:
            self._thread.join(timeout=0.35)
        self._thread = None
        mfd = self.master_fd
        self.master_fd = -1
        if mfd >= 0:
            # 限时排空内层 PTY 残余末尾输出（如 TUI 退出光标/颜色复位序列），避免吞尾行
            drain_deadline = time.monotonic() + 0.12
            while time.monotonic() < drain_deadline:
                try:
                    r_d, _, _ = select.select([mfd], [], [], 0.02)
                    if not r_d:
                        break
                    tail_b = os.read(mfd, 16384)
                    if not tail_b:
                        break
                    self.screen.feed(tail_b)
                    _write_all_nonblocking(self.outer_stdout_fd, tail_b, timeout_sec=0.3)
                except OSError:
                    break
            try:
                os.close(mfd)
            except OSError:
                pass
        for fd_p in (self._wake_r, self._wake_w):
            if fd_p >= 0:
                try:
                    os.close(fd_p)
                except OSError:
                    pass
        self._wake_r = -1
        self._wake_w = -1
        if self._saved_attrs is not None:
            try:
                if sys.stdin.isatty():
                    termios.tcsetattr(self.outer_stdin_fd, termios.TCSADRAIN, self._saved_attrs)
            except termios.error:
                pass


def _read_wrap_bus_key(state_root: Path, wrap_pid: int) -> str:
    key_p = state_root / "bus" / f"{int(wrap_pid)}.key"
    try:
        st = os.lstat(key_p)
        if not stat.S_ISREG(st.st_mode) or stat.S_ISLNK(st.st_mode) or st.st_uid != os.getuid() or (st.st_mode & 0o077) != 0:
            return ""
        return key_p.read_text(encoding="ascii", errors="ignore").strip()
    except OSError:
        return ""


def call_wrap_pty_bus(
    socket_path: str,
    state_root: Path,
    wrap_pid: int,
    op: str,
    extra: dict[str, Any] | None = None,
    timeout: float = 2.5,
) -> dict[str, Any] | None:
    """守护进程调用指定 `*-wrap` 内层 PTY 总线的客户端封装；不可用时返回 None 以便平滑回退原生驱动。"""
    sp = str(socket_path or "").strip()
    if not sp:
        cand = Path(f"/tmp/sk-{os.getuid()}/w_{int(wrap_pid)}.sock")
        if cand.exists():
            sp = str(cand)
    if not sp:
        return None
    try:
        st = os.lstat(sp)
        if not stat.S_ISSOCK(st.st_mode) or st.st_uid != os.getuid():
            return None
    except OSError:
        return None
    token = _read_wrap_bus_key(state_root, wrap_pid)
    if not token:
        return None
    payload = {"op": op, "token": token, **(extra or {})}
    cli = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    cli.settimeout(timeout)
    try:
        cli.connect(sp)
        cli.sendall((json.dumps(payload, ensure_ascii=False) + "\n").encode("utf-8"))
        buf = b""
        while b"\n" not in buf and len(buf) < 131072:
            chunk = cli.recv(16384)
            if not chunk:
                break
            buf += chunk
        line = buf.split(b"\n", 1)[0].strip()
        if not line:
            return None
        parsed = json.loads(line.decode("utf-8", errors="replace"))
        return parsed if isinstance(parsed, dict) else None
    except (OSError, ValueError):
        return None
    finally:
        try:
            cli.close()
        except OSError:
            pass


# ---------- 多宿主原生终端驱动（供存量未重启老会话与无内层 PTY 场景使用，全程不调用 activate 抢焦点） ----------

_ITERM2_CAPTURE_SCRIPT = """
on run argv
  set targetTty to item 1 of argv
  tell application "iTerm2"
    if not running then error "APP_NOT_RUNNING"
    set hitCount to 0
    set outText to ""
    repeat with w in windows
      repeat with t in tabs of w
        repeat with s in sessions of t
          try
            if (tty of s as text) is targetTty then
              set hitCount to hitCount + 1
              set outText to (contents of s as text)
            end if
          end try
        end repeat
      end repeat
    end repeat
    if hitCount is 0 then error "TTY_NOT_FOUND"
    if hitCount > 1 then error "TTY_AMBIGUOUS"
    return outText
  end tell
end run
"""

_ITERM2_WRITE_SCRIPT = """
on run argv
  set targetTty to item 1 of argv
  set modeFlag to item 2 of argv
  set msgText to item 3 of argv
  tell application "iTerm2"
    if not running then error "APP_NOT_RUNNING"
    set matchedSession to missing value
    set hitCount to 0
    repeat with w in windows
      repeat with t in tabs of w
        repeat with s in sessions of t
          try
            if (tty of s as text) is targetTty then
              set hitCount to hitCount + 1
              set matchedSession to s
            end if
          end try
        end repeat
      end repeat
    end repeat
    if hitCount is not 1 then error "TTY_NOT_UNIQUE"
    if modeFlag is "text_no_nl" then
      tell matchedSession to write text msgText newline NO
    else
      tell matchedSession to write text ""
    end if
    return "OK"
  end tell
end run
"""

_TERMINAL_CAPTURE_SCRIPT = """
on run argv
  set targetTty to item 1 of argv
  tell application "Terminal"
    if not running then error "APP_NOT_RUNNING"
    set hitCount to 0
    set outText to ""
    repeat with w in windows
      repeat with t in tabs of w
        try
          if (tty of t as text) is targetTty then
            set hitCount to hitCount + 1
            set outText to (contents of t as text)
          end if
        end try
      end repeat
    end repeat
    if hitCount is 0 then error "TTY_NOT_FOUND"
    if hitCount > 1 then error "TTY_AMBIGUOUS"
    return outText
  end tell
end run
"""

_TERMINAL_WRITE_SCRIPT = """
on run argv
  set targetTty to item 1 of argv
  set msgText to item 2 of argv
  tell application "Terminal"
    if not running then error "APP_NOT_RUNNING"
    set matchedTab to missing value
    set hitCount to 0
    repeat with w in windows
      repeat with t in tabs of w
        try
          if (tty of t as text) is targetTty then
            set hitCount to hitCount + 1
            set matchedTab to t
          end if
        end try
      end repeat
    end repeat
    if hitCount is not 1 or matchedTab is missing value then error "TTY_NOT_UNIQUE"
    do script msgText in matchedTab
    return "OK"
  end tell
end run
"""


def _run_osascript_stdin(script: str, args: list[str], timeout: float = 3.5) -> tuple[bool, str, str]:
    """通过 stdin 传入固定 AppleScript 代码、`argv` 传参，100% 杜绝字符串拼接注入且不抢窗口焦点。"""
    try:
        proc = subprocess.run(
            ["osascript", "-", *args],
            input=script,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return False, "", str(exc)
    if proc.returncode != 0:
        return False, "", (proc.stderr or proc.stdout or "").strip()
    return True, proc.stdout, ""


def host_capture_screen(
    app: str,
    tty_path: str,
    *,
    ighostvt_cli: str | None = None,
    ighostvt_sid: str = "",
    tmux_pane: str = "",
    full: bool = False,
) -> tuple[str | None, str]:
    """多宿主统一读屏（供空闲提示符正面核验）：返回 `(screen_text_or_None, err_reason)`。"""
    norm_tty = normalize_tty(tty_path)
    app_low = str(app or "").strip().lower()

    if app_low == "ighostvt":
        if not ighostvt_cli or not re.fullmatch(r"\d{1,8}", ighostvt_sid or ""):
            return None, "缺少精确的 iGhostVT 会话编号"
        try:
            cmd = [ighostvt_cli, "capture", ighostvt_sid]
            if full:
                cmd.append("--full")
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=3.0, check=False)
            if proc.returncode == 0:
                return proc.stdout, ""
            return None, (proc.stderr or "读取 iGhostVT 画面失败").strip()
        except (OSError, subprocess.SubprocessError) as exc:
            return None, str(exc)

    if app_low == "tmux":
        tmux_bin = shutil.which("tmux")
        if not tmux_bin or not re.fullmatch(r"%\d{1,8}", tmux_pane or ""):
            return None, "缺少有效的 tmux 窗格编号"
        try:
            meta = subprocess.run(
                [tmux_bin, "display-message", "-p", "-t", tmux_pane, "#{pane_tty}\t#{pane_in_mode}\t#{pane_synchronized}\t#{pane_dead}"],
                capture_output=True,
                text=True,
                timeout=2.5,
                check=False,
            )
            if meta.returncode != 0:
                return None, "未找到目标 tmux 窗格"
            parts = meta.stdout.strip().split("\t")
            if len(parts) < 4:
                return None, "无法校验 tmux 窗格状态"
            if norm_tty and normalize_tty(parts[0]) != norm_tty:
                return None, "tmux 窗格 TTY 与目标终端不一致"
            if parts[1] != "0":
                return None, "目标 tmux 窗格处于复制/滚动模式（copy-mode），拒绝注入"
            if parts[2] != "0":
                return None, "目标 tmux 窗格开启了同步群发（synchronize-panes），拒绝注入"
            if parts[3] != "0":
                return None, "目标 tmux 窗格进程已退出"
            cap = subprocess.run([tmux_bin, "capture-pane", "-p", "-t", tmux_pane], capture_output=True, text=True, timeout=2.5, check=False)
            return (cap.stdout, "") if cap.returncode == 0 else (None, "tmux 抓屏失败")
        except (OSError, subprocess.SubprocessError) as exc:
            return None, str(exc)

    if app_low in ("iterm2", "iterm"):
        if not norm_tty:
            return None, "缺少有效的 iTerm2 TTY"
        ok, out, err = _run_osascript_stdin(_ITERM2_CAPTURE_SCRIPT, [norm_tty])
        return (out, "") if ok else (None, f"读取 iTerm2 画面失败：{err}")

    if app_low == "terminal":
        if not norm_tty:
            return None, "缺少有效的 Terminal.app TTY"
        ok, out, err = _run_osascript_stdin(_TERMINAL_CAPTURE_SCRIPT, [norm_tty])
        return (out, "") if ok else (None, f"读取 Terminal.app 画面失败：{err}")

    if app_low == "wezterm":
        wez_bin = shutil.which("wezterm")
        if not wez_bin or not norm_tty:
            return None, "未找到 wezterm CLI 或缺少 TTY"
        pane_id = _resolve_wezterm_pane(wez_bin, norm_tty)
        if not pane_id:
            return None, "在 WezTerm 中未找到唯一匹配该 TTY 的窗格"
        try:
            cap = subprocess.run([wez_bin, "cli", "get-text", "--pane-id", pane_id], capture_output=True, text=True, timeout=2.5, check=False)
            return (cap.stdout, "") if cap.returncode == 0 else (None, "读取 WezTerm 画面失败")
        except (OSError, subprocess.SubprocessError) as exc:
            return None, str(exc)

    return None, f"终端宿主 {app or '未知'} 尚未接入内层 PTY 总线，请重启该受管终端后即可跨全终端通信。"


def _resolve_wezterm_pane(wez_bin: str, norm_tty: str) -> str:
    try:
        proc = subprocess.run([wez_bin, "cli", "list", "--format", "json"], capture_output=True, text=True, timeout=2.5, check=False)
        if proc.returncode != 0:
            return ""
        items = json.loads(proc.stdout or "[]")
        hits = [str(x.get("pane_id")) for x in items if isinstance(x, dict) and normalize_tty(str(x.get("tty_name") or "")) == norm_tty and x.get("pane_id") is not None]
        return hits[0] if len(hits) == 1 else ""
    except Exception:
        return ""


def host_deliver_doorbell(
    app: str,
    tty_path: str,
    doorbell: str,
    *,
    expected_child_pid: int = 0,
    expected_agent: str = "",
    pre_enter_check: Callable[[], tuple[bool, str]] | None = None,
    ighostvt_cli: str | None = None,
    ighostvt_sid: str = "",
    tmux_pane: str = "",
) -> tuple[bool, str, str]:
    """原生宿主两阶段门铃投递：
    1) 写前内核前台核验；2) 写入无换行单行门铃；3) 120ms 后复核熔断/前台状态；4) 独立发送回车。
    返回 `(ok, channel_name, err_message)`。"""
    norm_tty = normalize_tty(tty_path)
    clean_doorbell = doorbell.replace("\r", " ").replace("\n", " ").strip()
    if not clean_doorbell:
        return False, "", "门铃内容为空"

    ok_fg, fg_err = verify_tty_agent_foreground(norm_tty, expected_child_pid=expected_child_pid, expected_agent=expected_agent)
    if not ok_fg:
        return False, "", fg_err

    def _recheck_before_enter() -> tuple[bool, str]:
        deadline = time.monotonic() + _POST_WRITE_FG_WAIT_SEC
        while True:
            if pre_enter_check is not None:
                ok_p, err_p = pre_enter_check()
                if not ok_p:
                    return False, err_p
            ok_f2, err_f2 = verify_tty_agent_foreground(norm_tty, expected_child_pid=expected_child_pid, expected_agent=expected_agent)
            if ok_f2:
                return True, ""
            child_alive = False
            if expected_child_pid > 1:
                try:
                    os.kill(int(expected_child_pid), 0)
                    child_alive = True
                except OSError:
                    child_alive = False
            rem = deadline - time.monotonic()
            if not child_alive or rem <= 0:
                return False, f"写门铃后前台发生变化（{err_f2}），已停止补发回车。"
            time.sleep(min(_POST_WRITE_FG_POLL_SEC, rem))

    app_low = str(app or "").strip().lower()

    if app_low == "ighostvt":
        if not ighostvt_cli or not re.fullmatch(r"\d{1,8}", ighostvt_sid or ""):
            return False, "ighostvt", "缺少精确的 iGhostVT 会话编号"
        wrote = False
        try:
            p1 = subprocess.run([ighostvt_cli, "send", ighostvt_sid, "text", clean_doorbell], capture_output=True, text=True, timeout=3.5, check=False)
            if p1.returncode != 0:
                return False, "ighostvt", (p1.stderr or "写入 iGhostVT 门铃失败").strip()
            wrote = True
            time.sleep(_PRE_ENTER_SETTLE_SEC)
            ok_e, err_e = _recheck_before_enter()
            if not ok_e:
                return False, "ighostvt", err_e
            p2 = subprocess.run([ighostvt_cli, "send", ighostvt_sid, "key", "Enter"], capture_output=True, text=True, timeout=3.0, check=False)
            return (p2.returncode == 0, "ighostvt", "" if p2.returncode == 0 else "发送 iGhostVT 回车失败")
        except (OSError, subprocess.SubprocessError) as exc:
            return False, "ighostvt", (f"写门铃后发送 iGhostVT 回车异常：{exc}" if wrote else str(exc))

    if app_low == "tmux":
        tmux_bin = shutil.which("tmux")
        if not tmux_bin or not re.fullmatch(r"%\d{1,8}", tmux_pane or ""):
            return False, "tmux", "缺少有效的 tmux 窗格编号"
        wrote = False
        try:
            p1 = subprocess.run([tmux_bin, "send-keys", "-t", tmux_pane, "-l", "--", clean_doorbell], capture_output=True, text=True, timeout=3.0, check=False)
            if p1.returncode != 0:
                return False, "tmux", "写入 tmux 门铃失败"
            wrote = True
            time.sleep(_PRE_ENTER_SETTLE_SEC)
            ok_e, err_e = _recheck_before_enter()
            if not ok_e:
                return False, "tmux", err_e
            p2 = subprocess.run([tmux_bin, "send-keys", "-t", tmux_pane, "Enter"], capture_output=True, text=True, timeout=3.0, check=False)
            return (p2.returncode == 0, "tmux", "" if p2.returncode == 0 else "发送 tmux 回车失败")
        except (OSError, subprocess.SubprocessError) as exc:
            return False, "tmux", (f"写门铃后发送 tmux 回车异常：{exc}" if wrote else str(exc))

    if app_low in ("iterm2", "iterm"):
        ok1, _, err1 = _run_osascript_stdin(_ITERM2_WRITE_SCRIPT, [norm_tty, "text_no_nl", clean_doorbell])
        if not ok1:
            return False, "iterm2", f"写入 iTerm2 失败：{err1}"
        time.sleep(_PRE_ENTER_SETTLE_SEC)
        ok_e, err_e = _recheck_before_enter()
        if not ok_e:
            return False, "iterm2", err_e
        ok2, _, err2 = _run_osascript_stdin(_ITERM2_WRITE_SCRIPT, [norm_tty, "enter_only", ""])
        return (ok2, "iterm2", "" if ok2 else f"发送 iTerm2 回车失败：{err2}")

    if app_low == "terminal":
        # 安全铁律：Terminal.app 的 AppleScript `do script` 无法分离文本与回车提交，存在单步盲提交风险；
        # 仅允许已接入 WrapPtyBus 内层 PTY 的 Terminal.app 会话自动投递，存量老会话拒绝裸 `do script` 回退。
        return False, "terminal_app", "Terminal.app 存量未重启会话不支持两阶段安全提交，请在该终端无损重启会话以启用内层 PTY 总线。"

    if app_low == "wezterm":
        wez_bin = shutil.which("wezterm")
        pane_id = _resolve_wezterm_pane(wez_bin, norm_tty) if wez_bin else ""
        if not wez_bin or not pane_id:
            return False, "wezterm", "未找到唯一匹配的 WezTerm 窗格"
        wrote = False
        try:
            p1 = subprocess.run([wez_bin, "cli", "send-text", "--pane-id", pane_id, "--no-paste"], input=clean_doorbell, capture_output=True, text=True, timeout=3.0, check=False)
            if p1.returncode != 0:
                return False, "wezterm", "写入 WezTerm 门铃失败"
            wrote = True
            time.sleep(_PRE_ENTER_SETTLE_SEC)
            ok_e, err_e = _recheck_before_enter()
            if not ok_e:
                return False, "wezterm", err_e
            p2 = subprocess.run([wez_bin, "cli", "send-text", "--pane-id", pane_id, "--no-paste"], input="\r", capture_output=True, text=True, timeout=3.0, check=False)
            return (p2.returncode == 0, "wezterm", "" if p2.returncode == 0 else "发送 WezTerm 回车失败")
        except (OSError, subprocess.SubprocessError) as exc:
            return False, "wezterm", (f"写门铃后发送 WezTerm 回车异常：{exc}" if wrote else str(exc))

    return False, app_low or "unknown", f"终端宿主 {app} 暂不支持无内层 PTY 原生注入"


def has_live_send_driver(inst: dict[str, Any], state_root: Path) -> bool:
    """动态判定某个受管终端实例当前是否具备受保护发送通道（WrapPtyBus 优先，次选原生宿主驱动）。"""
    if str(inst.get("state") or "") != "running":
        return False
    wrap_pid = int(inst.get("wrap_pid") or 0)
    sock_p = str(inst.get("pty_bus_socket") or "").strip()
    if not sock_p and wrap_pid > 1:
        cand = Path(f"/tmp/sk-{os.getuid()}/w_{wrap_pid}.sock")
        if cand.exists():
            sock_p = str(cand)
    if sock_p:
        try:
            st = os.lstat(sock_p)
            if stat.S_ISSOCK(st.st_mode) and st.st_uid == os.getuid() and _read_wrap_bus_key(state_root, wrap_pid):
                return True
        except OSError:
            pass
    app_low = str(inst.get("app") or "").strip().lower()
    if app_low in ("ighostvt", "iterm2", "iterm", "tmux"):
        return bool(normalize_tty(str(inst.get("tty") or "")))
    if app_low == "wezterm":
        return bool(shutil.which("wezterm") and normalize_tty(str(inst.get("tty") or "")))
    return False
