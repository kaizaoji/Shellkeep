"""AI 统一网关：MCP / CLI / HTTP 三个入口共用的唯一裁决点（纯标准库）。

职责：识别调用方是哪个受管终端、列出可见终端、把语义目标解析成一次性 target_ref、
在层层门禁（模式、身份、项目隔离、内容、限频、首次确认、正面空闲探针）全部通过后，
才通过 `ighostvt-cli send` 往目标终端写入一句带防伪头的话。

安全原则：
- 失败即拒绝（fail-closed）：任何无法正面确认的状态一律不发；
- 不返回屏幕内容和聊天内容；审计只存摘要（≤60 字）与 SHA-256；
- 默认忙碌即拒绝；只有显式 `if_busy="queue"` 才有界排队，且每次重试都重新过一遍权限与急停门禁；
- 首次确认只有一个开关（`require_first_send_confirm`，默认关），待确认消息 120 秒无人处理自动结算为失败。
"""

from __future__ import annotations

from collections import OrderedDict, deque
import hashlib
import json
import math
import os
from pathlib import Path
import re
import secrets
import shlex
import shutil
import subprocess
import tempfile
import threading
import time
import tomllib
from typing import Any, Callable, Sequence
import unicodedata

from . import ai_bus, config as ui_config, engine, gemini_app_bridge, pty_bus
from .adapters import STALLED_ACTIVITY_SEC, get_adapter, normalize_agent_id, parse_strict_agent_id


TARGET_REF_TTL_SEC = 60.0
CONFIRM_TTL_SEC = 120.0
MAX_PENDING_CONFIRMS = 32
CONFIRM_TIMEOUT_DETAIL = "等待用户确认超过 2 分钟无人处理，已自动取消，消息未送出。"
# 用户点「允许」后目标恰好在忙时，最多再等这么久；确认接口是同步的，不能让页面一直转圈
CONFIRM_DELIVER_QUEUE_SEC = 8.0
# if_busy="queue" 的轮询间隔、等待上限，以及「刚回复完、提示符还没重绘」这类短暂未知态的判定窗口
QUEUE_POLL_SEC = 0.4
QUEUE_POLL_AGUX_SEC = 1.5
QUEUE_WAIT_MIN_SEC = 15.0
QUEUE_WAIT_MAX_SEC = 60.0
QUEUE_UNKNOWN_IDLE_SEC = 45.0
# 未知态只是短暂过渡才值得等，累计等待上限远小于正常忙碌
QUEUE_UNKNOWN_MAX_SEC = 15.0
QUEUE_RECENT_BUS_SEC = 30.0
# 持久自动排队后台排班退避序列（秒）：空闲空队列时完全休眠 0 CPU，忙时按 2→3→5→8→10s 探测且 0 写盘
QUEUE_BACKOFF_SCHEDULE: tuple[float, ...] = (2.0, 3.0, 5.0, 8.0, 10.0)
# 排队期间对短暂异常（短暂前台切到 bash、切号中子进程刚退出、会话号暂未读到）的宽限时长（秒）；超限再判失败
QUEUE_TRANSIENT_GRACE_SEC = 60.0
# Gemini.app 回答长文常要一两分钟，提问方可一次等更久；其他终端单次仍最多等 20 秒
GEMINI_WAIT_MAX_SEC = 180.0
MAX_TEXT_BYTES = 4096
SOURCE_RATE_PER_MIN = 3
TARGET_COOLDOWN_SEC = 2.0
PROBE_INTERVAL_SEC = 0.3
PROBE_TAIL_LINES = 12
AUDIT_FILE_MAX_LINES = 500
# 发送者进程链命中的 wrap 进程，其系统启动时间与实例登记的 started_at_ms 允许的误差（防 PID 复用冒名）
WRAP_START_TOLERANCE_MS = 5000
# 会话日志 / 活动状态里表示「正在忙」的取值，命中一律拒发
BUSY_ACTIVITIES = ("generating", "thinking", "running_tool", "paused")
# 回合结束后至少静默这么久才认定「只剩后台任务」，避开新一轮刚开始的瞬间
BACKGROUND_ONLY_IDLE_SEC = 3.0
_SCREEN_RECONCILE_LOCK = threading.Lock()
_SCREEN_RECONCILE_CACHE: dict[tuple[int, int, str], tuple[float, str]] = {}


def is_background_only_activity(agent: str, detail: dict[str, Any] | None) -> bool:
    """前台回合已明确结束、只剩先前转入后台的命令行任务在跑：切号会中断任务所以算忙，收消息不会，可以放行。
    严格区分后台任务与前台工具（凡 kind!='background_task'、status!=2、idx>=max_done_planner_idx、存在挂起/未知状态步骤、
    或在最后一次完成回答后已有新回合步骤，一律按忙处理）。放行后仍须通过画面稳定空闲、草稿、审批与用户按键检查。"""
    if normalize_agent_id(agent or "") != "agy" or not isinstance(detail, dict):
        return False
    inflight, front = detail.get("inflight"), detail.get("foreground")
    tasks = inflight.get("tasks") if isinstance(inflight, dict) else None
    if not isinstance(inflight, dict) or not isinstance(front, dict) or not isinstance(tasks, list) or not tasks:
        return False
    if (
        inflight.get("generating") is not False
        or inflight.get("uncertain") is not False
        or inflight.get("subagents")
        or inflight.get("pending_steps")
        or inflight.get("has_post_done_activity") is not False
    ):
        return False
    max_done = inflight.get("max_done_planner_idx")
    if not isinstance(max_done, int) or isinstance(max_done, bool) or max_done <= 0:
        return False
    for t in tasks:
        if not isinstance(t, dict):
            return False
        if t.get("kind") != "background_task":
            return False
        st_v = t.get("step_status")
        idx_v = t.get("step_idx")
        if not isinstance(st_v, int) or isinstance(st_v, bool) or st_v != 2:
            return False
        if not isinstance(idx_v, int) or isinstance(idx_v, bool) or idx_v <= 0 or idx_v >= max_done:
            return False
    idle = front.get("idle_seconds")
    return bool(
        front.get("activity") == "idle"
        and front.get("turn_finished") is True
        and front.get("signal") == "agy_planner_done"
        and isinstance(idle, (int, float))
        and not isinstance(idle, bool)
        and float(idle) >= BACKGROUND_ONLY_IDLE_SEC
    )


def is_instance_activity_sendable(inst: dict[str, Any]) -> bool:
    """单一真源：判断实例当前 activity 是否允许发送（与发送门禁严格对齐）。
    unknown / stalled_background / generating / thinking / running_tool / paused 一律返回 False。"""
    if str(inst.get("owner_bus") or "") == "agux" and not int(inst.get("wrap_pid") or 0):
        agux_act = str(inst.get("activity") or "idle").strip().lower()
        return agux_act == "idle"
    if "activity" not in inst:
        return True
    act_s = str(inst.get("activity") or "unknown")
    if act_s in ("stalled_background", "suspected_stalled", "paused", "unknown"):
        return False
    if inst.get("suspected_stalled") is True:
        return False
    if inst.get("background_only") is True:
        return True
    return act_s == "idle" and inst.get("turn_finished") is not False


def classify_target_activity_block(
    act_detail: dict[str, Any] | None,
    *,
    legacy_busy_code: bool = False,
) -> tuple[str, str] | None:
    """统一裁决目标会话活动状态是否阻塞投递：
    - 返回 None 表示活动状态机放行（后续仍须通过实时屏幕空闲提示行白名单门禁）；
    - stalled_background 或未收尾/忙碌持续无输出 >= STALLED_ACTIVITY_SEC(300s) -> TARGET_STALLED（切勿轮询等待）；
    - unknown（非无日志初态）-> UNKNOWN_STATE（绝不误报 TARGET_BUSY）；
    - 短期正常执行中 -> TARGET_BUSY（旧版同项目直发兼容为 BUSY）。"""
    detail = act_detail or {}
    act_name = str(detail.get("activity") or "unknown")
    sig = str(detail.get("signal") or "")
    tf = detail.get("turn_finished")
    raw_idle = detail.get("idle_seconds")
    idle_sec = float(raw_idle) if isinstance(raw_idle, (int, float)) and not isinstance(raw_idle, bool) else None
    mins = max(1, int((idle_sec or STALLED_ACTIVITY_SEC) // 60))

    if act_name == "stalled_background":
        hint = str(detail.get("hint") or "").strip()
        msg = (
            f"目标终端后台任务已挂起约 {mins} 分钟（前台虽停在输入框，但后台会话锁未释放），切勿继续轮询重试；"
            f"{hint or '请在目标终端按一次回车或执行 --resume 重启会话恢复。'}"
        )
        return "TARGET_STALLED", msg

    if act_name == "suspected_stalled":
        hint = str(detail.get("hint") or "").strip()
        code = "BUSY" if legacy_busy_code else "TARGET_BUSY"
        return code, hint or f"目标终端画面已静默约 {mins} 分钟且仍显示转圈（疑似停滞），未自动按键或打断，请到终端看一眼；消息可排队等待。"

    if idle_sec is not None and idle_sec >= STALLED_ACTIVITY_SEC:
        if tf is False or act_name in ("running_tool", "thinking", "generating"):
            return (
                "TARGET_STALLED",
                f"目标终端已超过 {mins} 分钟无新输出或后台任务挂死（状态：{act_name}），切勿继续轮询等待；需人工在目标终端回车确认或重启会话恢复。",
            )
        if act_name == "unknown":
            return (
                "UNKNOWN_STATE",
                f"目标终端状态未知且已静默 {mins} 分钟，无法正面确认处于安全空闲态，拒绝发送。",
            )

    if act_name == "unknown":
        if sig in ("no_conversation", "mtime") and tf is not False:
            return None
        return "UNKNOWN_STATE", "无法从会话记录确认目标已结束上一轮（状态 unknown），拒绝发送。"

    if act_name in BUSY_ACTIVITIES or tf is False:
        code = "BUSY" if legacy_busy_code else "TARGET_BUSY"
        return code, "目标还在处理上一轮任务（思考/生成/执行工具），请稍后再试。"

    if act_name != "idle":
        return "UNKNOWN_STATE", f"无法正面确认目标处于空闲状态（当前状态：{act_name}），拒绝发送。"
    return None

_ANSI_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[@-Z\\-_]")
# 除换行外的全部 C0 控制字符、DEL 与 C1 控制字符（含 ESC）
_CTRL_RE = re.compile(r"[\x00-\x09\x0b-\x1f\x7f-\x9f]")
_BARE_LOCATOR_RE = re.compile(r"^(?:#?\d{1,8}|#?K\d{1,9}|(?:/dev/)?tty[A-Za-z0-9]{1,16}|%\d{1,8})$", re.IGNORECASE)

# 各 CLI 输入框为空时的提示行（去 ANSI 后整行匹配）。Claude / Codex 空输入框会显示灰色占位提示，
# 去色后与真实输入无法区分，所以只把已知占位文案列入白名单，其余一律视为有草稿或未知。
DEFAULT_IDLE_PROMPTS: dict[str, tuple[str, ...]] = {
    "agy": (
        r"^(?:[│┃|]\s*[>❯›]\s*[│┃|]|[>❯›]\s*)$",
        r"^(?:[│┃|]\s*[>❯›]\s*(?:Auto\s+mode:\s*edits\s*&\s*safe\s+commands\s+auto-approved|Plan\s+mode:\s*read-only\s+planning|Default\s+mode:\s*ask\s+before\s+edits|Ask\s+mode:\s*ask\s+before\s+edits)\s*\(shift\s*\+\s*tab\s+to\s+cycle\)\s*[│┃|]|[>❯›]\s*(?:Auto\s+mode:\s*edits\s*&\s*safe\s+commands\s+auto-approved|Plan\s+mode:\s*read-only\s+planning|Default\s+mode:\s*ask\s+before\s+edits|Ask\s+mode:\s*ask\s+before\s+edits)\s*\(shift\s*\+\s*tab\s+to\s+cycle\)\s*)$",
    ),
    "claude": (
        r"^[│┃|]?\s*[>❯]\s*[│┃|]?$",
        r'^[│┃|]?\s*[>❯]\s*Try "[^"]{1,120}"\s*[│┃|]?$',
    ),
    "codex": (
        r"^[›>]\s*$",
        r"^›\s*(?:Ask Codex|Explain this codebase|Summarize recent commits|"
        r"Implement \{feature\}|Find and fix a bug in @filename|Write tests for @filename|"
        r"Improve documentation in @filename|Run /review on my current changes|"
        r"Use /skills to list available skills)[^\n]{0,80}$",
    ),
    "pi": (
        r"^[│┃|]?\s*[>❯›]\s*[│┃|]?$",
        r"^[│┃|]?\s*[>❯›]\s*(?:Type a message|Ask Pi)[^\n│┃|]{0,120}\s*[│┃|]?$",
    ),
}
# 「这一行是输入提示行」的通用形状（用于在没匹配白名单时判断是不是用户正在输入）
_PROMPT_LINE_RE = re.compile(r"^[│┃|]?\s*[>❯›]\s?(?P<rest>.*?)\s*[│┃|]?$")
_BORDER_CHARS = set("─━═-╭╮╰╯┌┐└┘│┃|▔▁ ")
_CTX_BORDER_RE = re.compile(r"^[─━═-]{4,}\s*ctx\s+\d{1,3}%\s*[─━═-]*$", re.IGNORECASE)
_CODEX_STATUS_HEAD_RE = re.compile(r"^(?:GPT-|o[134]-|codex-|claude-|gemini-)[^\n]{1,64}\s+·\s+[^\n]{1,48}\s+·\s+(?:~|/)", re.IGNORECASE)
# 仅匹配完整未截断的 Pi 底栏统计行（行首为可选 token/cache/cost 项，紧跟完整的 X%/YM 或 ?/YM 上下文占比）；
# 极窄窗口把上下文占比截断成 ... 时宁可判 UNKNOWN_STATE，绝不把正文/忙碌/审批界面误放行
_PI_COST_FOOTER_RE = re.compile(
    r"^(?:(?:[↑↓]|R|W)\d[^\s]*\s+|CH\d+(?:\.\d+)?%\s+|\$\d+\.\d+(?:\s+\(sub\))?\s+)*"
    r"(?:\d+(?:\.\d+)?%|\?)/(?:\d+(?:\.\d+)?[KMG]|0)(?:\s+\(auto\))?(?:\s+•\s+xp)?(?:\s+|$)",
    re.IGNORECASE,
)
_PI_CWD_FOOTER_RE = re.compile(r"^(?:~(?=$|[\s/•…]|\.\.\.)|/(?=$|[^\s]))[^\n]{0,200}$")
_PI_OVERFLOW_BORDER_RE = re.compile(r"^[─━═-]{2,}\s*[↑↓]\s*\d+\s+more\s*[─━═-]*$", re.IGNORECASE)
_PI_BUSY_LINE_RE = re.compile(
    r"(?:^[⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏]\s+\S|^\s*(?:Working|Thinking|Compacting|Retrying)\.{3}|\besc\s+to\s+(?:interrupt|cancel)\b|\bctrl\+c\s+to\s+(?:cancel|interrupt)\b)",
    re.IGNORECASE,
)
# 明确识别的底部状态栏 / 快捷键提示行：只有这些（以及空行、纯边框线）允许在向上找提示行时跳过
_FOOTER_LINE_RES: tuple[re.Pattern[str], ...] = tuple(
    re.compile(p, re.IGNORECASE)
    for p in (
        r"\?\s*for shortcuts\b",
        r"\bshift\s*\+\s*tab\b.*\bto cycle\b",
        r"^(?:⏵⏵|⏸|⇢)?\s*(?:auto(?:\s+mode|-accept edits)?|accept edits|bypass permissions|plan mode)\s+on\b",
        r"^\d{1,3}%\s+context left\b",
        r"\b\d{1,3}%\s+context left\s*$",
        r"^⏎\s+send\b",
        r"^(?:ctrl|⌃)\s*\+?\s*[a-z]\s+(?:newline|transcript|quit|exit)\b",
        r"^context left until auto-compact:\s*\d{1,3}%$",
        r"\$\d+\.\d+\s+session\b.*\|",
        r"耗时\s+(?:\d+\s*小时)?(?:\d+\s*分)?\d+(?:\.\d+)?\s*(?:秒|s)\b.*(?:\||│)\s*(?:上下文|ctx)\s+\d{1,3}%",
        r"(?:Gemini\s+\w+|Claude\s+\w+|GPT-[\d.]+|Opus\s+[\d.]+).*?·\s*(?:low|medium|high|xhigh|max)\s*·.*?\d{1,3}%\(\d+[hd]\)",
        r"^(?:GPT-|o[134]-|codex-|claude-|gemini-)[^\n]{1,64}\s+·\s+[^\n]{1,48}\s+·\s+(?:~|/)[^\n]+$",
        r"\$\d+\.\d+.*\b\d+(?:\.\d+)?%/\d+(?:\.\d+)?[KMG]\b",
        # Claude Code 后台 shell/任务状态底栏（主对话已空闲、仅提示按 ↓ 管理后台任务）
        r"·\s*\d+\s+(?:background\s+)?(?:shell|bash|task|agent|local\s+agent)s?\s*·\s*[↓↑]?\s*to\s+(?:manage|view)\b",
    )
)
# AGY 主对话空闲但存在后台任务/子智能体时，渲染在 `>` 输入框下方的托盘条目（仅在底栏无 `esc to cancel` 时放行）
_AGY_BG_TRAY_RES: tuple[re.Pattern[str], ...] = tuple(
    re.compile(p, re.IGNORECASE)
    for p in (
        r"^[●○•◐◓◑◒⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏]\s*(?:\[\d{2}:\d{2}:\d{2}\]\s+|Agent\(|Task\b|Subagent\b)",
        r"^[↓↑+…]\s*\d+\s+more\b",
    )
)
# 后台任务托盘块结构校验：条目行、翻页行、以及绝不能在托盘块中误放行的交互选择菜单标记
_AGY_TRAY_ITEM_RE = re.compile(
    r"^[●○•◐◓◑◒⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏]\s*(?:\[\d{2}:\d{2}:\d{2}\]\s+|Agent\(|Task\b|Subagent\b|.+\b(?:running|waiting|pending|background|subagent|done|completed|failed)\b)",
    re.IGNORECASE,
)
_AGY_TRAY_MORE_RE = re.compile(r"^(?:[↓↑+…]|\.{3})\s*\d+\s+more\b", re.IGNORECASE)
_AGY_TRAY_MENU_RE = re.compile(
    r"(?:↑/↓\s*navigate|use\s+arrow\s+keys|tab\s+amend|ctrl\+r\s+review|enter\s+to\s+select|select\s+an?\s+\w+|esc\s+dismiss|^\s*(?:[>❯›]\s*)?\d+[.)]\s+\S|\[\d+\]\s+\S)",
    re.IGNORECASE,
)
# 严格交互选择菜单正则（用于输入框上方邻近区，绝不把历史正文里的普通 Markdown 编号列表 `1. xxx` / `2. xxx` 或行内参考文献 `参考 [1] Python [2] Swift` 误判为菜单）
_STRICT_MENU_HINT_RE = re.compile(
    r"(?:↑/↓\s*navigate|use\s+arrow\s+keys|tab\s+amend|ctrl\+r\s+review|enter\s+to\s+select|select\s+an?\s+\w+|esc\s+dismiss)",
    re.IGNORECASE,
)
# 行首即为成组方括号选项（如 `[1] Yes  [2] No` 或 `[1] Good [2] Fine`，排除 `参考 [1] Python [2] Swift` 类正文引用）
_HORIZONTAL_BRACKET_MENU_RE = re.compile(r"^\[\d+\]\s+\S+.*\[\d+\]\s+\S+")
# 单行纵向方括号选项（如 `│ [1] Yes │` 剥离制表符后为 `[1] Yes`）
_VERTICAL_BRACKET_OPT_RE = re.compile(r"^\[(\d+)\]\s+(\S.*?)(?:\s*[│┃|].*)?$")
_BOX_FRAMED_BRACKET_OPT_RE = re.compile(r"^[\s|\u2500-\u257f]*[|\u2500-\u257f][\s|\u2500-\u257f]*\[\d+\]\s+\S")
_CURSORED_NUMBERED_OPT_RE = re.compile(r"^[>❯›]\s*\d+[.)]\s+\S")
_PLAIN_NUMBERED_OPT_RE = re.compile(r"^\d+[.)]\s+\S")
_BOX_PREFIXED_CURSOR_OPT_RE = re.compile(r"^[\s|\u2500-\u257f]*[|\u2500-\u257f][\s|\u2500-\u257f]*[>❯›]\s*\d+[.)]\s+\S")
# 统一剥离行首全段 Unicode 制表符（U+2500–U+257F 含单双线/圆角/横竖混合）及 ASCII 竖线 `|`，绝不剥离 Markdown 列表符 `-` / `*`
_BOX_GLYPH_PREFIX_RE = re.compile(r"^[\s|\u2500-\u257f]+")
# 明确表示主对话正在主动运行/生成中的取消提示：命中绝不判 IDLE（在剥离制表符前缀后严格校验底栏形态，防误伤正文）
_ACTIVE_BUSY_FOOTER_RE = re.compile(
    r"(?:^esc\s+to\s+cancel(?=$|\s*(?:[·|•(\u2500-\u257f]|\?\s*for\s+shortcuts\b|auto\b|plan\b|agent\b|accept\b|gemini\b|claude\b|gpt-))|\besc\s+to\s+interrupt\b)",
    re.IGNORECASE,
)


def _strip_box_glyph_prefix(line: str) -> str:
    return _BOX_GLYPH_PREFIX_RE.sub("", str(line or "")).strip()


def _matches_active_busy_footer(line: str) -> bool:
    norm = _strip_box_glyph_prefix(line)
    return bool(norm and _ACTIVE_BUSY_FOOTER_RE.search(norm))


# 严格真实 Unicode TUI ctx 底边框：禁止混入 ASCII `-`，百分比严格限定 0–100%，左右均为真实制表横线
_STRICT_UNICODE_CTX_BORDER_RE = re.compile(r"^[─━═]{8,}\s*ctx\s+(?:100|\d{1,2})%\s*[─━═]+$", re.IGNORECASE)


def _is_agy_redraw_box_border(stripped: str) -> bool:
    """专用于自动重画空输入框校验的真实 TUI 横边框判定：
    要求纯 Unicode 制表横线（─━═ 字符数 >= 8，绝不接受 ASCII `-` 混用或非法百分比）。"""
    if not stripped:
        return False
    h_cnt = sum(1 for ch in stripped if ch in "─━═")
    if h_cnt < 8:
        return False
    if set(stripped) <= set("─━═╭╮╰╯┌┐└┘├┤┬┴┼ "):
        return True
    return bool(_STRICT_UNICODE_CTX_BORDER_RE.fullmatch(stripped))
# AGY 按过一次 Esc 后的被动底栏提示（绝不再按 Esc，仅作底栏识别；搭配孤立转圈残影时仍由残影检查拦截触发重画）
_AGY_REWIND_HINT_RE = re.compile(r"^press\s+esc\s+again\s+to\s+rewind$", re.IGNORECASE)
# 主对话转圈/进度行（如 `⣻ Process observation...` / `⣷ Generating...` / `⢿ Running command...`）
_ACTIVE_SPINNER_LINE_RE = re.compile(r"^[⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏◐◓◑◒⣾⣽⣻⢿⡿⣟⣯⣷✳✶✽✢]\s+\S")
# AGY 紧贴空输入框上方的孤立转圈残影（如按 Esc 后残留的单独一行 `⣻`）：命中不直判 IDLE，交给无按键重画清理
_ORPHAN_SPINNER_ABOVE_PROMPT_RE = re.compile(r"^[⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏◐◓◑◒⣾⣽⣻⢿⡿⣟⣯⣷](?:\s.*)?$")
# 前台真正在生成中且静默超过 15 分钟（900s）无任何新记录和输出 -> 标为「疑似停滞」并仅发系统通知，绝不自动按 Esc（K132 K100-1645）
SPINNER_STALLED_SEC = 900.0
# USER_TYPING 持续超过 10 分钟（600s）且一直无按键、画面静止、本轮已结束 -> 仅通知不自动发送不按键（K132 K100-1820/1835）
FALSE_USER_TYPING_SEC = 600.0
# 输入框里确实有字（真实草稿）的命中规则集合：绝不叫「误判」，标为「有未发送内容」且仅在有消息排队时通知一次（K132 K100-1835 第二轮）
_REAL_DRAFT_USER_TYPING_RULES = frozenset({
    "prompt_line_with_text",
    "in_box_continuation_line",
    "spinner_prompt_line_with_text",
    "spinner_in_box_continuation",
    "pi_non_empty_box",
    "pi_overflow_top_border",
    "pi_overflow_bottom_border",
})
_USER_TYPING_TRACK_LOCK = threading.Lock()
_USER_TYPING_SINCE: dict[tuple[int, int], tuple[float, int | None, str]] = {}
_LAST_SUBMITTED_TS_LOCK = threading.Lock()
_LAST_SUBMITTED_TS_CACHE: dict[tuple[str, str], tuple[float, float | None]] = {}


def _parse_iso_unix_ts(raw: Any) -> float | None:
    s = str(raw or "").strip()
    if not s:
        return None
    try:
        from datetime import datetime, timezone

        if s.endswith("Z"):
            s = s[:-1] + "+00:00"
        dt = datetime.fromisoformat(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        ts = dt.timestamp()
        return float(ts) if ts > 0 else None
    except Exception:
        return None


def _read_claude_last_submitted_user_ts(cid: str) -> float | None:
    try:
        from .adapters.base import read_jsonl_tail

        adapter = get_adapter("claude")
        fp = adapter._resolve_session_path(cid) if hasattr(adapter, "_resolve_session_path") else None
        if fp is None or not fp.is_file():
            return None
        events = read_jsonl_tail(fp, max_bytes=262144)
        for ev in reversed(events):
            if not isinstance(ev, dict) or str(ev.get("type") or "") != "user":
                continue
            if ev.get("isCompactSummary") or ev.get("isMeta"):
                continue
            msg = ev.get("message") if isinstance(ev.get("message"), dict) else {}
            content = msg.get("content")
            if isinstance(content, str):
                s_strip = content.lstrip()
                if not s_strip or s_strip.startswith((
                    "This session is being continued from a previous conversation",
                    "<task-notification>",
                    "<local-command-stdout>",
                    "<local-command-caveat>",
                    "<command-name>/",
                )):
                    continue
            elif isinstance(content, list):
                has_non_tool_result = any(
                    not (isinstance(b, dict) and str(b.get("type") or "") == "tool_result")
                    for b in content
                )
                if not has_non_tool_result:
                    continue
            else:
                continue
            ts = _parse_iso_unix_ts(ev.get("timestamp"))
            if ts is not None:
                return ts
    except Exception:
        return None
    return None


def _read_codex_last_submitted_user_ts(cid: str) -> float | None:
    try:
        from .adapters.base import read_jsonl_tail

        adapter = get_adapter("codex")
        fp = adapter._resolve_session_path(cid) if hasattr(adapter, "_resolve_session_path") else None
        if fp is None or not fp.is_file():
            return None
        events = read_jsonl_tail(fp, max_bytes=262144)
        for ev in reversed(events):
            if not isinstance(ev, dict):
                continue
            et = str(ev.get("type") or "")
            pl = ev.get("payload") if isinstance(ev.get("payload"), dict) else {}
            pt = str(pl.get("type") or "")
            if (et == "event_msg" and pt == "user_message") or (
                et == "response_item" and pt == "message" and str(pl.get("role") or "") == "user"
            ):
                ts = _parse_iso_unix_ts(ev.get("timestamp"))
                if ts is not None:
                    return ts
    except Exception:
        return None
    return None


def _get_last_submitted_user_ts(agent: str, cid: str | None) -> float | None:
    """带 2 秒只读缓存地读取当前会话最近一条已提交用户消息的 Unix 时间戳（K132 K100-1835 第三轮）。"""
    ag = normalize_agent_id(agent)
    c = str(cid or "").strip()
    if not c:
        return None
    ck = (ag, c)
    now_m = time.monotonic()
    with _LAST_SUBMITTED_TS_LOCK:
        hit = _LAST_SUBMITTED_TS_CACHE.get(ck)
        if hit is not None and (now_m - hit[0]) < 2.0:
            return hit[1]
    ts: float | None = None
    try:
        if ag == "agy":
            from .adapters import agy as agy_adapter

            ts = agy_adapter.read_agy_last_submitted_user_ts(c)
        elif ag == "claude":
            ts = _read_claude_last_submitted_user_ts(c)
        elif ag == "codex":
            ts = _read_codex_last_submitted_user_ts(c)
    except Exception:
        ts = None
    with _LAST_SUBMITTED_TS_LOCK:
        if len(_LAST_SUBMITTED_TS_CACHE) > 128:
            _LAST_SUBMITTED_TS_CACHE.clear()
        _LAST_SUBMITTED_TS_CACHE[ck] = (now_m, ts)
    return ts


def compute_no_draft_possible(
    inst: dict[str, Any] | None,
    insp: dict[str, Any] | None,
    *,
    live_cid: str | None = None,
    require_live_cid: bool = False,
    has_unsubmitted_doorbell: bool = False,
    now_wall: float | None = None,
) -> bool:
    """基于物理按键时间判定当前空输入框是否绝无人工草稿（K132 K100-1835 第三轮 + 18:46 旧外壳兼容）：
    1. 最近一次人工输入时刻 <= 最近一条已提交用户消息时刻 + 0.5 秒；
    2. 或本次托管启动后从未有人工输入，且当前会话已有已提交消息；
    3. 任一数据缺失、非有限数值、时钟异常/跳变、会话编号或子进程 PID 对不上、存在未提交总线注入/门铃、
       子进程启动晚于最近提交且启动后有人工输入，一律 fail-closed 返回 False。"""
    def _finite_float(val: Any) -> float | None:
        if not isinstance(val, (int, float)) or isinstance(val, bool):
            return None
        f = float(val)
        return f if math.isfinite(f) else None

    if not isinstance(inst, dict) or not isinstance(insp, dict) or not insp.get("ok"):
        return False
    if insp.get("paused") or insp.get("is_agent_foreground") is not True:
        return False
    if insp.get("has_unsubmitted_inject") or has_unsubmitted_doorbell:
        return False
    # 核对 wrap_pid / child_pid / started_at_ms 一致性（若两侧均有值）
    i_wpid = int(inst.get("wrap_pid") or 0)
    r_wpid = int(insp.get("wrap_pid") or 0)
    if i_wpid > 1 and r_wpid > 1 and i_wpid != r_wpid:
        return False
    i_cpid = int(inst.get("child_pid") or 0)
    r_cpid = int(insp.get("child_pid") or 0)
    if i_cpid > 1 and r_cpid > 1 and i_cpid != r_cpid:
        return False
    i_sms = int(inst.get("started_at_ms") or 0)
    r_sms = int(insp.get("started_at_ms") or 0)
    if i_sms > 0 and r_sms > 0 and i_sms != r_sms:
        return False

    inst_cid = str(inst.get("last_conversation_id") or "").strip()
    live_cid_s = str(live_cid or "").strip()
    if require_live_cid and not live_cid_s:
        return False
    if inst_cid and live_cid_s and inst_cid != live_cid_s:
        return False
    cid = live_cid_s or inst_cid
    if not cid:
        return False

    ag = normalize_agent_id(inst.get("agent") or "agy")
    last_sub_ts = _finite_float(_get_last_submitted_user_ts(ag, cid))
    if last_sub_ts is None or last_sub_ts <= 0.0:
        return False

    now_ts = _finite_float(now_wall) if now_wall is not None else _finite_float(time.time())
    if now_ts is None or now_ts <= 0.0:
        return False
    insp_wall_raw = insp.get("inspect_wall_ts")
    if insp_wall_raw is not None:
        insp_wall = _finite_float(insp_wall_raw)
        if insp_wall is None or insp_wall <= 0.0 or insp_wall > now_ts + 1.0 or (now_ts - insp_wall) > 2.0:
            return False
        ref_now = insp_wall
    else:
        ref_now = now_ts
    if last_sub_ts > ref_now + 1.0:
        return False

    c_start_raw = insp.get("child_started_at_ts")
    if c_start_raw is not None:
        c_start_f = _finite_float(c_start_raw)
        if c_start_f is None or c_start_f <= 0.0:
            return False
        child_start_ts = c_start_f
    elif i_sms > 0:
        child_start_ts = float(i_sms) / 1000.0
    elif r_sms > 0:
        child_start_ts = float(r_sms) / 1000.0
    else:
        return False
    if not math.isfinite(child_start_ts) or child_start_ts <= 0.0 or child_start_ts > ref_now + 1.0:
        return False

    h_idle_raw = insp.get("human_idle_sec")
    h_idle_f = _finite_float(h_idle_raw)
    if h_idle_raw is not None and (h_idle_f is None or h_idle_f < 0.0):
        return False
    has_explicit_flag = "has_human_input" in insp and isinstance(insp.get("has_human_input"), bool)
    if has_explicit_flag:
        has_human = bool(insp.get("has_human_input"))
    else:
        if h_idle_f is None:
            return False
        if h_idle_f >= 999000.0:
            # 兼容未重启旧外壳：仅当进程存活不足 10 天时 999999.0 才唯一表示外壳启动后从未有过人工输入
            if (ref_now - child_start_ts) >= 900000.0:
                return False
            has_human = False
        else:
            has_human = True

    if not has_human:
        return True

    if h_idle_f is None or h_idle_f < 0.0:
        return False
    derived_human_ts = ref_now - h_idle_f
    rec_human_raw = insp.get("last_human_input_ts")
    if rec_human_raw is not None:
        rec_human_ts = _finite_float(rec_human_raw)
        if rec_human_ts is None or rec_human_ts <= 0.0 or abs(derived_human_ts - rec_human_ts) > 1.0:
            return False
        human_ts = max(derived_human_ts, rec_human_ts)
    else:
        human_ts = derived_human_ts

    if not math.isfinite(human_ts) or human_ts <= 0.0 or human_ts > ref_now + 1.0:
        return False
    if child_start_ts > last_sub_ts and human_ts >= child_start_ts - 0.5:
        return False
    return bool(human_ts <= last_sub_ts + 0.5)


def _is_agy_prompt_top_boundary(stripped: str) -> bool:
    """AGY 真实输入框上边界（统一供候选空框与外层草稿复查调用）：
    1. 纯 Unicode 非 ctx 横边框（`─━═` 字符数 >= 8）；
    2. 或真机 K97 场景中顶替上边框的转圈行（`_ORPHAN_SPINNER_ABOVE_PROMPT_RE`）。"""
    if not stripped:
        return False
    if _is_agy_redraw_box_border(stripped) and not _STRICT_UNICODE_CTX_BORDER_RE.fullmatch(stripped):
        return True
    return bool(_ORPHAN_SPINNER_ABOVE_PROMPT_RE.match(_strip_box_glyph_prefix(stripped)))


def _locate_framed_input_box(
    lines: list[str],
    prompt_idx: int,
    *,
    agent: str = "agy",
    allow_spinner_top: bool = False,
) -> dict[str, Any]:
    """四入口共用的唯一边框输入框定位函数（消除第二套判断，K132 K100-1820）：
    1. 向上跳过空行找上边界（纯 Unicode 非 ctx 横边框 >=8 个 `─━═`；AGY 在 allow_spinner_top=True 时也兼容 K97 顶替上边框的转圈行）；
    2. 向下找底边框（AGY 优先最靠下的严格 Unicode `ctx 0-100%` 底边框，防草稿内横线提前封口；否则取首条真实 Unicode 底边框）；
    3. `trusted` 仅当同时具备纯 Unicode 非 ctx 上边框与真实 Unicode 底边框时为 True（杜绝 `-`/`│` 单字符伪边框绕过）。"""
    res: dict[str, Any] = {
        "found": False,
        "trusted": False,
        "top_idx": -1,
        "top_kind": "",
        "top_width": 0,
        "bot_idx": -1,
        "bot_width": 0,
        "has_strict_ctx_bot": False,
    }
    if prompt_idx < 0 or prompt_idx >= len(lines):
        return res
    top_idx = -1
    top_kind = ""
    top_width = 0
    for k_up in range(prompt_idx - 1, -1, -1):
        st_u = lines[k_up].strip()
        if not st_u:
            continue
        if _is_agy_redraw_box_border(st_u) and not _STRICT_UNICODE_CTX_BORDER_RE.fullmatch(st_u):
            top_idx = k_up
            top_kind = "border"
            top_width = len(st_u)
        elif allow_spinner_top and agent == "agy" and _ORPHAN_SPINNER_ABOVE_PROMPT_RE.match(_strip_box_glyph_prefix(st_u)):
            top_idx = k_up
            top_kind = "spinner"
            top_width = 0
        break

    ctx_bot = -1
    first_bot = -1
    non_empty_seen = 0
    for k_dn in range(prompt_idx + 1, len(lines)):
        st_d = lines[k_dn].strip()
        if not st_d:
            continue
        if _is_agy_redraw_box_border(st_d):
            if first_bot < 0:
                first_bot = k_dn
            if _STRICT_UNICODE_CTX_BORDER_RE.fullmatch(st_d):
                ctx_bot = k_dn
            if agent != "agy":
                break
        else:
            non_empty_seen += 1
            if agent != "agy" and non_empty_seen >= 8:
                break

    bot_idx = ctx_bot if (agent == "agy" and ctx_bot >= 0) else first_bot
    bot_width = len(lines[bot_idx].strip()) if bot_idx >= 0 else 0
    has_strict_ctx_bot = bool(ctx_bot >= 0 and bot_idx == ctx_bot)
    border_width_mismatch = bool(top_kind == "border" and bot_idx >= 0 and abs(top_width - bot_width) > 2)
    trusted = bool(top_kind == "border" and bot_idx >= 0 and not border_width_mismatch)
    found = bool(trusted or (top_kind == "spinner" and has_strict_ctx_bot))
    res.update({
        "found": found,
        "trusted": trusted,
        "border_width_mismatch": border_width_mismatch,
        "top_idx": top_idx,
        "top_kind": top_kind,
        "top_width": top_width,
        "bot_idx": bot_idx,
        "bot_width": bot_width,
        "has_strict_ctx_bot": has_strict_ctx_bot,
    })
    return res


def _has_enclosing_draft_above_agy_prompt(
    lines: list[str],
    prompt_idx: int,
    patterns: list[re.Pattern[str]],
    *,
    box_info: dict[str, Any] | None = None,
) -> bool:
    """在完整快照 `lines` 中从 `prompt_idx - 1` 直接向上复查候选空 `>` 提示行（仅在 `no_draft_possible=False` 时启用）：
    1. 外层草稿的上边线必须与当前底边框同宽（允许差 2）；AGY 60 列回合分隔线在 80/101/140 列窗口下宽度不同，不再误判；
    2. 绝不因中途遇到粘贴的伪 `ctx XX%` 底边提前终止回溯，绝不因出现 `○ Thought` 等会话标记放行；
    3. K97 转圈行顶替上边框的场景仍完整拦截。"""
    _ = patterns
    if prompt_idx <= 0 or prompt_idx >= len(lines):
        return False
    info = box_info if box_info is not None else _locate_framed_input_box(lines, prompt_idx, agent="agy", allow_spinner_top=True)
    cur_bot_width = int(info.get("bot_width") or 0)

    for k_prev in range(prompt_idx - 1, -1, -1):
        st_prev = lines[k_prev].strip()
        if not st_prev:
            continue
        if _PROMPT_LINE_RE.match(st_prev) is not None:
            for k_pt in range(k_prev - 1, -1, -1):
                st_pt = lines[k_pt].strip()
                if not st_pt:
                    continue
                if _is_agy_redraw_box_border(st_pt) and not _STRICT_UNICODE_CTX_BORDER_RE.fullmatch(st_pt):
                    if cur_bot_width > 0 and abs(len(st_pt) - cur_bot_width) > 2:
                        break
                    return True
                if _ORPHAN_SPINNER_ABOVE_PROMPT_RE.match(_strip_box_glyph_prefix(st_pt)):
                    return True
                break
    return False


def _has_strict_interactive_menu_above(lines: list[str], top_idx: int, max_non_empty: int = 6) -> bool:
    """检查输入框上边界 `top_idx` 正上方是否存在真实交互选择菜单（K132 K100-1715）：
    1. 在邻近 `max_non_empty` 行非空行内：
       - 命中明确导航提示（_STRICT_MENU_HINT_RE）或行首横向按键组（`[1] Yes  [2] No`，排除 `参考 [1] Python [2] Swift`）-> True；
       - 命中带制表符前缀的光标选项（`────│ > 1. Yes`）或带边框纵向方括号选项组（`│ [1] Yes │` + `│ [2] No │`）-> True；
       - 命中裸选择光标编号项（`> 1. Yes`）且相邻 ±2 非空行内存在其他编号选项（`2. No`）-> True；
    2. 长选项组延续追踪（防 5–10+ 项选择菜单把顶部 `> 1. Yes` 或标题顶出 4/6 行窗口）：
       - 若邻近窗口顶部落在连续编号项或纵向方括号选项组内，沿同一连续选项组继续向上追溯至组首（含组首上方 1 行标题），
         仅当组内/组首确存在选择光标、制表符边框或导航提示时才判 True；普通任意长度 Markdown 编号列表始终返回 False。"""
    if top_idx <= 0:
        return False
    above: list[tuple[str, str]] = []
    scan_k = top_idx - 1
    while scan_k >= 0 and len(above) < max_non_empty:
        raw = lines[scan_k]
        st = raw.strip()
        scan_k -= 1
        if not st or _is_border_line(st):
            continue
        above.append((raw, _strip_box_glyph_prefix(st)))
    if not above:
        return False

    def _is_option_like(raw_l: str, in_l: str) -> bool:
        return bool(
            _PLAIN_NUMBERED_OPT_RE.match(in_l)
            or _CURSORED_NUMBERED_OPT_RE.match(in_l)
            or _BOX_PREFIXED_CURSOR_OPT_RE.match(raw_l)
            or _VERTICAL_BRACKET_OPT_RE.match(in_l)
        )

    # 若窗口最上方仍处在连续编号/方括号选项组中，沿同一连续组向上延展最多 24 行 + 1 行组标题
    if _is_option_like(above[-1][0], above[-1][1]):
        ext_limit = 24
        while scan_k >= 0 and ext_limit > 0:
            raw = lines[scan_k]
            st = raw.strip()
            scan_k -= 1
            if not st or _is_border_line(st):
                continue
            in_l = _strip_box_glyph_prefix(st)
            if _is_option_like(raw, in_l):
                above.append((raw, in_l))
                ext_limit -= 1
                continue
            # 带上紧贴组首上方的 1 行提示/标题行后停止
            above.append((raw, in_l))
            break

    framed_bracket_nums: set[int] = set()
    for idx_a, (raw_ln, in_ln) in enumerate(above):
        if _STRICT_MENU_HINT_RE.search(in_ln):
            return True
        if _HORIZONTAL_BRACKET_MENU_RE.match(in_ln):
            return True
        if _BOX_PREFIXED_CURSOR_OPT_RE.match(raw_ln):
            return True
        if _BOX_FRAMED_BRACKET_OPT_RE.match(raw_ln):
            m_vb = _VERTICAL_BRACKET_OPT_RE.match(in_ln)
            if m_vb:
                framed_bracket_nums.add(int(m_vb.group(1)))
                if len(framed_bracket_nums) >= 2:
                    return True
        if _CURSORED_NUMBERED_OPT_RE.match(in_ln):
            for off in (-2, -1, 1, 2):
                nb = idx_a + off
                if 0 <= nb < len(above):
                    nb_in = above[nb][1]
                    if _PLAIN_NUMBERED_OPT_RE.match(nb_in) or _CURSORED_NUMBERED_OPT_RE.match(nb_in):
                        return True
    return False


def _find_trusted_input_box_top(lines: list[str], p_idx: int, *, agent: str = "agy") -> int:
    """复用唯一边框输入框定位函数 `_locate_framed_input_box`，确认 `p_idx` 位于可信 Unicode 上下边框输入框内。"""
    info = _locate_framed_input_box(lines, p_idx, agent=agent, allow_spinner_top=False)
    return int(info["top_idx"]) if info.get("trusted") else -1


def _has_enclosing_draft_in_framed_box(
    lines: list[str],
    prompt_idx: int,
    *,
    box_info: dict[str, Any] | None = None,
) -> bool:
    """适用于 Claude / Codex 等双横线边框输入框（复用统一底边框宽度判据，K132 K100-1820）：
    1. 先确认下方存在真实 Unicode 底边框（记录底边框宽度 `bot_width`）；
    2. 向上扫描直到遇到与底边框同宽（允许差 2）的真实 Unicode 上边框：
       - 若中间夹杂任意非空文本或粘贴的短横线（如 101 列框内粘贴 40 列 `─×40`），继续向上追至同宽上边框并判为 True；
       - 若紧上方即是同宽上边框（零非空夹杂），立即返回 False（不受上方 60 列历史分隔线影响）。"""
    if prompt_idx <= 0 or prompt_idx >= len(lines):
        return False
    bot_idx = -1
    bot_width = 0
    if box_info is not None and int(box_info.get("bot_idx", -1)) >= 0:
        # 确认 prompt_idx 与 bot_idx 之间仅允许空行（证明处于底边框直接上方）
        only_blanks = all(not lines[k].strip() for k in range(prompt_idx + 1, int(box_info["bot_idx"])))
        if only_blanks:
            bot_idx = int(box_info["bot_idx"])
            bot_width = int(box_info.get("bot_width") or 0)
    if bot_idx < 0:
        for k_dn in range(prompt_idx + 1, len(lines)):
            st_d = lines[k_dn].strip()
            if not st_d:
                continue
            if _is_agy_redraw_box_border(st_d):
                bot_idx = k_dn
                bot_width = len(st_d)
            break
    if bot_idx < 0:
        return False
    saw_non_empty = False
    saw_earlier_prompt = False
    top_idx = -1
    for k_up in range(prompt_idx - 1, -1, -1):
        st_u = lines[k_up].strip()
        if not st_u:
            continue
        if _is_agy_redraw_box_border(st_u) and (bot_width <= 0 or abs(len(st_u) - bot_width) <= 2):
            if saw_non_empty:
                return True
            top_idx = k_up
            break
        saw_non_empty = True
        if _PROMPT_LINE_RE.match(st_u) is not None:
            saw_earlier_prompt = True
    if top_idx < 0:
        # 若超长草稿把上边框顶出 24 行快照但上方仍见未闭合的前置提示行，同样拦截
        return saw_earlier_prompt
    # Codex v3 P1-4 / K132 K100-1835 第三轮：no_draft_possible=False 时，若紧上方虽有同宽横线，
    # 但其上方仍存在「同宽边框 + 带字的提示行」，仍按外层草稿拦截
    for k_prev in range(top_idx - 1, -1, -1):
        st_prev = lines[k_prev].strip()
        if not st_prev:
            continue
        m_prev = _PROMPT_LINE_RE.match(st_prev)
        if m_prev is not None and m_prev.group("rest").strip():
            for k_pt in range(k_prev - 1, -1, -1):
                st_pt = lines[k_pt].strip()
                if not st_pt:
                    continue
                if _is_agy_redraw_box_border(st_pt) and (bot_width <= 0 or abs(len(st_pt) - bot_width) <= 2):
                    return True
                break
    return False


def _is_agy_input_box_empty_for_redraw(
    screen: str,
    idle_prompts: dict[str, tuple[str, ...]] | None = None,
    *,
    allow_cancel_footer: bool = False,
    no_draft_possible: bool = False,
) -> bool:
    """严格核实 AGY 画面适合无按键自动重画（共用 `_locate_framed_input_box` 与分区硬否决，K132 K100-1620/1715/1820/1835）。"""
    table = dict(DEFAULT_IDLE_PROMPTS)
    table.update(idle_prompts if idle_prompts is not None else _load_idle_prompt_overrides())
    patterns = [re.compile(p) for p in table.get("agy", ())]
    lines = [ln.rstrip(" ") for ln in strip_ansi(screen).replace("\r", "").split("\n")]
    while lines and not lines[-1].strip():
        lines.pop()
    if not lines:
        return False

    full_text = "\n".join(lines)
    if _is_agy_feedback_survey_screen(full_text, full_screen=True):
        return False

    # 1) 在末 18 行内调用唯一输入框定位函数，找最靠下的带真实 TUI 上边界的输入提示行（绝不回退到上方历史空框）
    window = lines[-18:]
    n_win = len(window)
    win_offset = len(lines) - n_win
    for j in range(n_win - 1, -1, -1):
        st_j = window[j].strip()
        if not st_j:
            continue
        is_empty_prompt = any(p.match(st_j) for p in patterns)
        m_p = _PROMPT_LINE_RE.match(st_j)
        is_draft_prompt = bool(not is_empty_prompt and m_p is not None)
        if not is_empty_prompt and not is_draft_prompt:
            continue

        full_prompt_idx = win_offset + j
        box_info = _locate_framed_input_box(lines, full_prompt_idx, agent="agy", allow_spinner_top=True)
        # 一旦命中带真实上边框（即使暂无下边框，或 no_draft_possible=False 时顶边与底边宽度不符）
        # 或转圈+真实 ctx 底边框的最靠下提示行，绝不再向上回退寻找历史空框！
        if box_info["top_kind"] == "border":
            if is_draft_prompt or int(box_info["bot_idx"]) < 0:
                return False
            if not no_draft_possible and box_info.get("border_width_mismatch"):
                return False
        elif not box_info["found"]:
            continue
        elif is_draft_prompt:
            return False

        full_box_top = int(box_info["top_idx"]) if box_info["top_kind"] == "border" else full_prompt_idx
        full_box_bot = int(box_info["bot_idx"])

        # 严格校验框内除空提示行 full_prompt_idx 外零其他非空行（拦截一切多行草稿与草稿内横线）
        box_start = (full_box_top + 1) if box_info["top_kind"] == "border" else full_prompt_idx
        for k_in in range(box_start, full_box_bot):
            if k_in == full_prompt_idx:
                continue
            if lines[k_in].strip():
                return False
        # 仅在 no_draft_possible=False 时检查候选空框上方是否存在同宽未封口外层草稿
        if not no_draft_possible and _has_enclosing_draft_above_agy_prompt(
            lines,
            full_prompt_idx,
            patterns,
            box_info=box_info,
        ):
            return False

        # 2) 分区硬否决：输入框及其下方托盘/底栏区（零历史正文区域）严格拦截审批、菜单、新草稿与活跃取消提示
        box_and_below = lines[full_box_top:]
        below_lines = lines[full_box_bot + 1 :]
        low_below = "\n".join(box_and_below).lower()
        if any(marker in low_below for marker in _APPROVAL_MARKERS):
            return False
        for raw_ln in below_lines:
            st_below = raw_ln.strip()
            in_norm = _strip_box_glyph_prefix(raw_ln)
            if not in_norm:
                continue
            if _AGY_TRAY_MENU_RE.search(in_norm):
                return False
            # 若旧空框下方出现了新的未提交草稿提示行（如 `> hello`），严禁回退重画旧空框
            m_below_p = _PROMPT_LINE_RE.match(st_below)
            if m_below_p and m_below_p.group("rest").strip() and not any(p.match(st_below) for p in patterns):
                return False
            if not allow_cancel_footer and _matches_active_busy_footer(raw_ln):
                return False
        # 框上邻近 6 行非空区仅拦截严格交互菜单（不误杀历史正文的普通 Markdown 1./2. 编号列表）
        if _has_strict_interactive_menu_above(lines, full_box_top, max_non_empty=6):
            return False
        return True
    return False


def detect_screen_spinner_busy(
    screen: str,
    agent: str,
    idle_prompts: dict[str, tuple[str, ...]] | None = None,
    *,
    no_draft_possible: bool = False,
) -> str:
    """识别「有转圈行 + esc to cancel/interrupt + 空输入框」的主对话忙碌画面（兼容含后台任务托盘的 K97 结构）。"""
    return detect_screen_spinner_busy_with_reason(
        screen,
        agent,
        idle_prompts,
        no_draft_possible=no_draft_possible,
    )[0]


def detect_screen_spinner_busy_with_reason(
    screen: str,
    agent: str,
    idle_prompts: dict[str, tuple[str, ...]] | None = None,
    *,
    no_draft_possible: bool = False,
) -> tuple[str, str]:
    """与 detect_screen_spinner_busy 相同，同时返回命中的规则名（供疑似误判诊断使用）。"""
    ag = normalize_agent_id(agent)
    table = dict(DEFAULT_IDLE_PROMPTS)
    table.update(idle_prompts if idle_prompts is not None else _load_idle_prompt_overrides())
    patterns = [re.compile(p) for p in table.get(ag, ())]
    lines = [ln.rstrip(" ") for ln in strip_ansi(screen).replace("\r", "").split("\n")]
    while lines and not lines[-1].strip():
        lines.pop()
    window = lines[-18:]
    if not window:
        return "", ""
    if ag == "agy" and _is_agy_feedback_survey_screen("\n".join(window)):
        return "", "agy_feedback_survey"

    # 1) 底栏必须存在 esc to cancel / esc to interrupt（统一剥离制表符前缀）
    cancel_idx = -1
    for i in range(len(window) - 1, max(-1, len(window) - 5), -1):
        if _matches_active_busy_footer(window[i]):
            cancel_idx = i
            break
    if cancel_idx < 1:
        return "", ""

    # 2) 在底栏上方寻找输入提示行（允许跳过底部边框与后台任务托盘块，但遇托盘区审批/菜单立即拦截；
    #    跨过真实 Unicode 底边框进入输入框内部后，绝不把框内 `-`/`│`/`---` 单字符草稿当边框跳过）
    prompt_idx = -1
    prompt_state = ""
    crossed_real_bottom_border = False
    for j in range(cancel_idx - 1, -1, -1):
        raw_j = window[j]
        st_j = raw_j.strip()
        if not st_j:
            continue
        if _is_agy_redraw_box_border(st_j):
            crossed_real_bottom_border = True
            continue
        if not crossed_real_bottom_border and _is_border_line(st_j):
            continue
        in_j = _strip_box_glyph_prefix(st_j)
        if any(marker in in_j.lower() for marker in _APPROVAL_MARKERS):
            return "AWAITING_APPROVAL", "spinner_tray_approval"
        if _AGY_TRAY_MENU_RE.search(in_j):
            near_ctx = "\n".join(window[max(0, j - 3) : cancel_idx]).lower()
            if any(marker in near_ctx for marker in _APPROVAL_MARKERS):
                return "AWAITING_APPROVAL", "spinner_tray_menu_approval"
            return "", "spinner_tray_menu"
        if any(p.match(st_j) for p in patterns):
            prompt_idx = j
            prompt_state = "EMPTY"
            break
        m_p = _PROMPT_LINE_RE.match(st_j)
        if m_p and m_p.group("rest").strip():
            prompt_idx = j
            prompt_state = "USER_TYPING"
            break
        if _is_footer_line(st_j, agent=ag, allow_agy_bg_tray=True) or _AGY_TRAY_ITEM_RE.match(in_j) or _AGY_TRAY_MORE_RE.match(in_j):
            continue
        if raw_j[:1].isspace() and not _ACTIVE_SPINNER_LINE_RE.match(in_j) and not crossed_real_bottom_border:
            # 托盘条目的缩进续行
            continue
        if crossed_real_bottom_border:
            # 框内遇到非空草稿续行（含 `-` / `│` / `---`）：若上方紧邻提示符行则判为 USER_TYPING
            for k_p in range(j - 1, max(-1, j - 8), -1):
                st_p = window[k_p].strip()
                if not st_p:
                    continue
                if _is_agy_redraw_box_border(st_p):
                    break
                if any(p.match(st_p) for p in patterns) or _PROMPT_LINE_RE.match(st_p):
                    return "USER_TYPING", "spinner_in_box_continuation"
            if raw_j[:1].isspace() and not _ACTIVE_SPINNER_LINE_RE.match(in_j):
                continue
            break
        break

    win_offset = len(lines) - len(window)
    if prompt_idx < 1:
        # 若窗口底部存在可信 Unicode 边框输入框（例如框下有残影打断了 Step 2 回溯），
        # 只在该可信输入框及下方检查审批标记，绝不越过上边框把历史审批讨论误判为 AWAITING_APPROVAL
        trusted_top = -1
        for k_box in range(cancel_idx - 1, -1, -1):
            st_b = window[k_box].strip()
            if st_b and (any(p.match(st_b) for p in patterns) or _PROMPT_LINE_RE.match(st_b)):
                tb = _find_trusted_input_box_top(lines, win_offset + k_box, agent=ag)
                if tb >= 0:
                    trusted_top = tb
                    break
        approval_scope = lines[trusted_top:] if trusted_top >= 0 else window[-8:]
        if any(marker in "\n".join(approval_scope).lower() for marker in _APPROVAL_MARKERS):
            return "AWAITING_APPROVAL", "spinner_fallback_approval"
        return "", ""
    if prompt_state == "USER_TYPING":
        if _CURSORED_NUMBERED_OPT_RE.match(window[prompt_idx].strip()):
            near_ctx = "\n".join(window[max(0, prompt_idx - 3) : cancel_idx]).lower()
            if any(marker in near_ctx for marker in _APPROVAL_MARKERS):
                return "AWAITING_APPROVAL", "spinner_cursored_approval_opt"
        return "USER_TYPING", "spinner_prompt_line_with_text"
    full_prompt_idx = win_offset + prompt_idx
    box_info = _locate_framed_input_box(lines, full_prompt_idx, agent=ag, allow_spinner_top=(ag == "agy"))
    if not no_draft_possible:
        if box_info.get("border_width_mismatch"):
            return "USER_TYPING", "spinner_mismatched_box_border_width"
        if ag == "agy":
            if _has_enclosing_draft_above_agy_prompt(
                lines,
                full_prompt_idx,
                patterns,
                box_info=box_info,
            ):
                return "USER_TYPING", "spinner_enclosing_draft_above_agy"
        elif _has_enclosing_draft_in_framed_box(lines, full_prompt_idx, box_info=box_info):
            return "USER_TYPING", "spinner_enclosing_draft_in_framed_box"
    if any(marker in "\n".join(window[prompt_idx:]).lower() for marker in _APPROVAL_MARKERS):
        return "AWAITING_APPROVAL", "spinner_below_prompt_approval"

    # 3) 检查空输入框下方到第一条真实边框之间是否夹杂草稿续行（含框内 `-` / `│` / `---`）
    has_real_bot = any(_is_agy_redraw_box_border(window[k_chk].strip()) for k_chk in range(prompt_idx + 1, cancel_idx))
    for k_d in range(prompt_idx + 1, cancel_idx):
        st_d = window[k_d].strip()
        if not st_d:
            continue
        if _is_agy_redraw_box_border(st_d) if has_real_bot else _is_border_line(st_d):
            break
        in_d = _strip_box_glyph_prefix(st_d)
        if _AGY_TRAY_MENU_RE.search(in_d):
            return "", "spinner_below_prompt_menu"
        if _is_footer_line(st_d, agent=ag, allow_agy_bg_tray=True) or _AGY_TRAY_ITEM_RE.match(in_d) or _AGY_TRAY_MORE_RE.match(in_d):
            break
        return "USER_TYPING", "spinner_box_continuation_below_prompt"

    # 4) 检查空输入框正上方（最多回溯 6 行非空行，跳过边框）是否存在活跃转圈行；
    #    仅拦截严格交互菜单（传完整 lines 以便追踪超出 6 行的连续选择菜单，且不误杀历史正文普通 1./2. 列表）
    if _has_strict_interactive_menu_above(lines, full_prompt_idx, max_non_empty=6):
        return "", "spinner_strict_menu_above"
    non_empty_seen = 0
    saw_spinner = False
    for k_s in range(prompt_idx - 1, -1, -1):
        st_s = window[k_s].strip()
        if not st_s or _is_border_line(st_s):
            continue
        in_s = _strip_box_glyph_prefix(st_s)
        if _ACTIVE_SPINNER_LINE_RE.match(in_s):
            saw_spinner = True
        non_empty_seen += 1
        if non_empty_seen >= 6:
            break
    return ("BUSY", "spinner_active_above_empty_prompt") if saw_spinner else ("", "")


def _strip_agy_bg_tray_block(
    lines: list[str],
    patterns: list[re.Pattern[str]],
) -> tuple[str | None, list[str] | None]:
    """按结构识别 AGY 空闲输入框下方的后台任务/子代理托盘块（夹在输入框下边线与底部分隔线之间的整块）。
    - 块内若含审批、菜单、满意度调查或活跃忙碌词，直接返回明确拦截结论（绝不放行）；
    - 确认为纯后台任务/子代理托盘区（含 ↑/↓ N more 与条目折行）时，返回削去托盘区后的尾部行供主逻辑判 IDLE/USER_TYPING；
    - 不符合该结构时返回 (None, None) 交给原有逻辑处理。"""
    window = lines[-18:]
    if len(window) < 4:
        return None, None
    idx = len(window) - 1
    saw_idle_shortcuts = False
    while idx >= 0:
        s = window[idx].strip()
        if not s:
            idx -= 1
            continue
        inner = _strip_box_glyph_prefix(s)
        if _matches_active_busy_footer(s):
            return "UNKNOWN_STATE", None
        if re.search(r"\?\s*for shortcuts\b", inner, re.IGNORECASE):
            saw_idle_shortcuts = True
            idx -= 1
            continue
        if _is_footer_line(s, agent="agy", allow_agy_bg_tray=False):
            idx -= 1
            continue
        break
    if not saw_idle_shortcuts or idx < 2 or not _is_border_line(window[idx].strip()):
        return None, None

    b_bot = idx
    b_top = -1
    for k in range(b_bot - 1, max(-1, b_bot - 12), -1):
        if _is_border_line(window[k].strip()):
            b_top = k
            break
    if b_top < 1 or (b_bot - b_top) < 2:
        return None, None

    # 确认 b_top 上方同输入框内（最多回溯 6 行非空内容，遇真实上边框即止）存在输入提示行（兼容多行/单字符草稿）
    has_prompt_above = False
    checked_p = 0
    for p_idx in range(b_top - 1, -1, -1):
        prompt_s = window[p_idx].strip()
        if not prompt_s:
            continue
        if _is_agy_redraw_box_border(prompt_s):
            break
        if any(p.match(prompt_s) for p in patterns) or _PROMPT_LINE_RE.match(prompt_s):
            has_prompt_above = True
            break
        checked_p += 1
        if checked_p >= 6:
            break
    if not has_prompt_above:
        return None, None

    tray_raw = [ln for ln in window[b_top + 1 : b_bot] if ln.strip()]
    if not tray_raw:
        return None, None
    tray_joined = "\n".join(tray_raw)
    tray_low = tray_joined.lower()
    if any(marker in tray_low for marker in _APPROVAL_MARKERS):
        return "AWAITING_APPROVAL", None
    if _is_agy_feedback_survey_screen(tray_joined):
        return "UNKNOWN_STATE", None

    saw_item = False
    for raw_ln in tray_raw:
        st_ln = raw_ln.strip()
        in_ln = _strip_box_glyph_prefix(st_ln)
        if _matches_active_busy_footer(st_ln) or _AGY_TRAY_MENU_RE.search(in_ln):
            return "UNKNOWN_STATE", None
        if _AGY_TRAY_ITEM_RE.match(in_ln):
            saw_item = True
            continue
        if _AGY_TRAY_MORE_RE.match(in_ln):
            continue
        # 允许任务长命令折行后的缩进续行（仅在已出现任务条目之后，且不能像新的输入提示行）
        if saw_item and raw_ln[:1].isspace() and not _PROMPT_LINE_RE.match(st_ln):
            continue
        return None, None

    if not saw_item:
        return None, None
    # 保留输入框自身的底边框 b_top，仅裁去其下方的后台任务托盘区与底栏，保证下游可信输入框与框内草稿判定完整
    return None, window[: b_top + 1]


def _is_border_line(stripped: str) -> bool:
    return bool(stripped) and (set(stripped) <= _BORDER_CHARS or bool(_CTX_BORDER_RE.fullmatch(stripped)))


def _is_footer_line(stripped: str, *, agent: str = "", allow_agy_bg_tray: bool = False) -> bool:
    if _matches_active_busy_footer(stripped):
        return False
    inner = _strip_box_glyph_prefix(stripped)
    if agent == "agy" and _AGY_REWIND_HINT_RE.match(inner):
        return True
    if any(p.search(inner) for p in _FOOTER_LINE_RES):
        return True
    if allow_agy_bg_tray and agent == "agy":
        return any(p.match(inner) for p in _AGY_BG_TRAY_RES)
    return False


_APPROVAL_MARKERS = (
    "do you want to", "do you want me to", "would you like to run", "allow this", "allow once",
    "always allow", "(y/n)", "[y/n]", "y/n", "yes, and don't ask again",
    "press enter to confirm", "permission required", "grant requested permission", "允许此", "允许执行", "是否允许", "是否继续执行", "确认执行",
)


def _is_agy_feedback_survey_screen(screen: str, *, full_screen: bool = False) -> bool:
    """严格识别 agy 满意度调查弹窗（ProactiveFeedbackModel）：
    `How's the CLI experience so far? Help us improve: [1] Good [2] Fine [3] Bad [0] Skip`。
    full_screen=True 时扫描整个快照（供自动重画全窗硬否决使用）。"""
    if not screen:
        return False
    lines = [ln.rstrip(" ") for ln in strip_ansi(screen).replace("\r", "").split("\n")]
    while lines and not lines[-1].strip():
        lines.pop()
    tail = lines if full_screen else lines[-PROBE_TAIL_LINES:]
    if not tail:
        return False
    norm = re.sub(r"\s+", " ", "\n".join(tail).lower())
    if "how's the cli experience so far" in norm and ("help us improve" in norm or ("[0]" in norm and "skip" in norm)):
        return True
    if all(tok in norm for tok in ("[1] good", "[2] fine", "[3] bad", "[0] skip")):
        return True
    return False


def parse_terminal_locator(raw: str) -> dict[str, str]:
    """解析多格式终端定位串：
    - 结构化串：`shellkeep:project=26agux;agent=agy;keep=K44`
    - 控制台复制位置全文：`[AGY · 26agux] 编号 #K44 · iGhostVT #78 · TTY /dev/ttys019 ...`
    - 简写定位符：`#K32`、`K32`、`Agux #12`、`F3`、`/dev/ttys011`、`agux:free:conv_xxx`。"""
    s = str(raw or "").strip()
    if not s:
        return {}
    out: dict[str, str] = {}
    m_struct = re.search(r"shellkeep:([^\s]+)", s)
    if m_struct:
        for kv in m_struct.group(1).split(";"):
            k, _, v = kv.partition("=")
            k_c, v_c = k.strip().lower(), v.strip()
            if k_c in ("project", "agent", "keep", "keep_id", "tty", "endpoint_id", "agux"):
                out["keep_id" if k_c == "keep" else k_c] = v_c
    # 支持单行精确地址，以及 Agux 右键复制的两行格式（第 1 行为名称/标签，第 2 行为 agux:... 地址）
    for raw_ln in s.splitlines():
        ln = raw_ln.strip()
        if ln.startswith(("agux:", "shellkeep:wrap:")):
            out["endpoint_id"] = ln.split()[0]
            return out
    m_keep = re.search(r"(?:^|[\s#])(K\d{1,9})(?:\b|$)", s, re.IGNORECASE)
    if m_keep:
        out.setdefault("keep_id", m_keep.group(1).upper())
    m_tty = re.search(r"(?:/dev/)?(tty[A-Za-z0-9]{1,16})\b", s)
    if m_tty:
        out.setdefault("tty", f"/dev/{m_tty.group(1)}")
    m_agux = re.search(r"\bAgux\s*#?([A-Za-z0-9._-]{1,12})\b", s, re.IGNORECASE)
    if m_agux:
        out.setdefault("agux_short_id", m_agux.group(1))
    m_head = re.search(r"\[([A-Za-z0-9_-]+)\s*·\s*([^\]]+)\]", s)
    if m_head:
        ag_p = parse_strict_agent_id(m_head.group(1).strip())
        if ag_p:
            out.setdefault("agent", ag_p)
        out.setdefault("project", m_head.group(2).strip())
    if not out and re.fullmatch(r"#?[A-Za-z]?\d{1,8}", s):
        tok = s.lstrip("#")
        if tok.upper().startswith("K"):
            out["keep_id"] = tok.upper()
        else:
            out["short_id"] = tok
    return out


def _strict_agent(raw: str) -> str:
    """严格解析工具名；虚拟终端 Gemini.app 不在适配器表里，单独识别，避免被当成其他工具。"""
    if gemini_app_bridge.is_gemini_alias(raw):
        return gemini_app_bridge.AGENT_ID
    return parse_strict_agent_id(raw) or ""


def _inst_agent(inst: dict[str, Any]) -> str:
    """终端条目的工具名；Gemini.app 不能走 normalize_agent_id，否则会被归成 agy。"""
    if gemini_app_bridge.is_gemini_node(inst):
        return gemini_app_bridge.AGENT_ID
    return normalize_agent_id(inst.get("agent") or "agy")


class GatewayError(Exception):
    def __init__(self, code: str, message: str, **extra: Any) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.extra = extra


def _fail(code: str, message: str, **extra: Any) -> dict[str, Any]:
    return {"ok": False, "code": code, "error": message, **extra}


def strip_ansi(text: str) -> str:
    return _ANSI_RE.sub("", text or "")


def _strip_format_chars(text: str) -> str:
    """剥离全部 Unicode Cf 格式字符：零宽字符、BOM、双向控制符、\u2060-\u206f 等不可见字符。"""
    return "".join(ch for ch in text if unicodedata.category(ch) != "Cf")


def sanitize_send_text(text: str) -> str:
    """剥离除 \\n 外全部 C0 控制字符、ESC、DEL、C1 与全部不可见格式字符（Cf）；统一换行（含 U+2028/2029）。"""
    norm = str(text or "").replace("\r\n", "\n").replace("\r", "\n").replace("\u2028", "\n").replace("\u2029", "\n")
    return _strip_format_chars(_CTRL_RE.sub("", norm))


def clean_display_text(text: Any, limit: int = 80) -> str:
    """项目名 / 备注等展示文本：去掉控制字符与不可见格式字符、压缩空白并限长。"""
    raw = _strip_format_chars(_CTRL_RE.sub(" ", str(text or "")).replace("\n", " "))
    return re.sub(r"\s+", " ", raw).strip()[:limit]


def _load_idle_prompt_overrides() -> dict[str, tuple[str, ...]]:
    """测试 / 隔离实测可用环境变量覆盖白名单：SHELLKEEP_AI_IDLE_PROMPTS='{"agy": ["^\\\\$ $"]}'。"""
    raw = os.environ.get("SHELLKEEP_AI_IDLE_PROMPTS") or ""
    if not raw:
        return {}
    try:
        data = json.loads(raw)
    except ValueError:
        return {}
    out: dict[str, tuple[str, ...]] = {}
    if isinstance(data, dict):
        for k, v in data.items():
            if isinstance(v, list):
                pats = tuple(str(x) for x in v if isinstance(x, str) and x)
                if pats:
                    out[normalize_agent_id(k)] = pats
    return out


def classify_prompt_screen(
    screen: str,
    agent: str,
    idle_prompts: dict[str, tuple[str, ...]] | None = None,
    *,
    no_draft_possible: bool = False,
) -> str:
    """根据去 ANSI 后末 12 行判断目标输入框状态：IDLE / USER_TYPING / AWAITING_APPROVAL / UNKNOWN_STATE。
    只有正面匹配到空输入提示行才算 IDLE。"""
    return classify_prompt_screen_with_reason(
        screen,
        agent,
        idle_prompts,
        no_draft_possible=no_draft_possible,
    )[0]


def classify_prompt_screen_with_reason(
    screen: str,
    agent: str,
    idle_prompts: dict[str, tuple[str, ...]] | None = None,
    *,
    no_draft_possible: bool = False,
) -> tuple[str, str]:
    """与 classify_prompt_screen 相同，同时返回命中的规则名（供 10 分钟「疑似误判」诊断与全路径审计）。"""
    ag = normalize_agent_id(agent)
    table = dict(DEFAULT_IDLE_PROMPTS)
    table.update(idle_prompts if idle_prompts is not None else _load_idle_prompt_overrides())
    patterns = [re.compile(p) for p in table.get(ag, ())]
    lines = [ln.rstrip(" ") for ln in strip_ansi(screen).replace("\r", "").split("\n")]
    while lines and not lines[-1].strip():
        lines.pop()
    tail = lines[-PROBE_TAIL_LINES:]
    tail_offset = len(lines) - len(tail)
    if not tail:
        return "UNKNOWN_STATE", "empty_screen"
    low_tail = "\n".join(tail[-6:]).lower()
    has_tail_approval = any(marker in low_tail for marker in _APPROVAL_MARKERS)
    if ag == "pi" and has_tail_approval:
        return "AWAITING_APPROVAL", "pi_tail_approval"
    if ag == "agy":
        tray_verdict, stripped_tail = _strip_agy_bg_tray_block(lines, patterns)
        if tray_verdict is not None:
            return tray_verdict, "agy_bg_tray_block"
        if stripped_tail is not None:
            tail = stripped_tail
            tail_offset = max(0, len(lines) - 18)
    # Codex 在 80 列窄窗口（如 macOS 默认 Terminal.app）下，底部 `GPT-... · cwd · 会话标题` 状态栏会折成 2 行并紧邻 `? for shortcuts`：
    # 精确削去该底部状态块后再检查其正上方的输入提示行，既兼容窄窗折行又绝不越过正文
    if ag == "codex" and len(tail) >= 3:
        shortcut_idx = -1
        for k_s in range(len(tail) - 1, max(-1, len(tail) - 4), -1):
            if re.search(r"\?\s*for shortcuts\b", tail[k_s], re.IGNORECASE):
                shortcut_idx = k_s
                break
        if shortcut_idx >= 1:
            for k_h in range(max(0, shortcut_idx - 2), shortcut_idx + 1):
                if _CODEX_STATUS_HEAD_RE.match(tail[k_h].strip()):
                    tail = tail[:k_h]
                    break
    # Pi 原生 TUI 输入框为无 `>` 前缀的双横线框（底栏为 cwd 行 + token/cost/ctx 状态栏，支持多宽度与无 $cost 新会话）：
    # 严防误放行：上边线须为纯边框线（自然拦住嵌入式 Working...），其正上方无忙碌加载行，下边线与底栏间零夹杂行；
    # 框内全空判定 IDLE，有草稿或边框出现 ↑/↓ N more 溢出判定 USER_TYPING
    if ag == "pi":
        idx_p = len(tail) - 1
        saw_pi_stats = False
        saw_pi_cwd = False
        while idx_p >= 0:
            s_p = tail[idx_p].strip()
            if not s_p:
                idx_p -= 1
                continue
            if _matches_active_busy_footer(s_p) or _PI_BUSY_LINE_RE.search(s_p):
                return "UNKNOWN_STATE", "pi_busy_footer"
            if not saw_pi_stats and (_PI_COST_FOOTER_RE.search(s_p) or _is_footer_line(s_p)):
                if _PI_COST_FOOTER_RE.search(s_p):
                    saw_pi_stats = True
                idx_p -= 1
                continue
            if saw_pi_stats and not saw_pi_cwd and _PI_CWD_FOOTER_RE.match(s_p):
                saw_pi_cwd = True
                idx_p -= 1
                continue
            break
        if saw_pi_stats and idx_p >= 0:
            bot_s = tail[idx_p].strip()
            if _PI_OVERFLOW_BORDER_RE.match(bot_s):
                return "USER_TYPING", "pi_overflow_bottom_border"
            if idx_p >= 2 and _is_border_line(bot_s) and len(bot_s) >= 10:
                b_bot = idx_p
                b_top = -1
                overflow_top = False
                for k_up in range(b_bot - 1, max(-1, b_bot - 7), -1):
                    up_s = tail[k_up].strip()
                    if _is_border_line(up_s) and len(up_s) >= 10 and abs(len(up_s) - len(bot_s)) <= 2:
                        b_top = k_up
                        break
                    if _PI_OVERFLOW_BORDER_RE.match(up_s):
                        b_top = k_up
                        overflow_top = True
                        break
                if b_top >= 0 and (b_bot - b_top) >= 2:
                    # 检查上边线正上方最多 6 行非空内容：与四入口统一菜单检查窗口（豁免普通 Markdown 1./2. 列表）
                    if _has_strict_interactive_menu_above(lines, tail_offset + b_top, max_non_empty=6):
                        return "UNKNOWN_STATE", "pi_strict_menu_above"
                    above_checked = 0
                    for k_ab in range(b_top - 1, -1, -1):
                        ab_s = tail[k_ab].strip()
                        if not ab_s:
                            continue
                        if _matches_active_busy_footer(ab_s) or _PI_BUSY_LINE_RE.search(ab_s):
                            return "UNKNOWN_STATE", "pi_busy_above_box"
                        above_checked += 1
                        if above_checked >= 4:
                            break
                    if overflow_top:
                        return "USER_TYPING", "pi_overflow_top_border"
                    box_inner = [ln.strip() for ln in tail[b_top + 1 : b_bot]]
                    non_empty_inner = [x for x in box_inner if x]
                    if not non_empty_inner:
                        return "IDLE", "pi_empty_box"
                    if len(non_empty_inner) == 1 and any(pat.match(non_empty_inner[0]) for pat in patterns):
                        return "IDLE", "pi_empty_placeholder"
                    return "USER_TYPING", "pi_non_empty_box"
    # 从下往上找输入提示行：只允许跳过空行、纯边框线和已明确识别的底部状态栏 / 快捷键提示；
    # 一旦跨过真实 Unicode 底边框进入框内，绝不把框内 `-`/`│`/`---` 单字符草稿当作边框跳过；
    # 遇到任何其他文字（模型正在思考、草稿续行、普通输出、esc to cancel / esc to interrupt）立即停止，判为无法确认，绝不越过正文去命中上方历史里的 >
    saw_agy_idle_shortcuts = False
    crossed_real_bottom_border = False
    for idx_t in range(len(tail) - 1, -1, -1):
        line = tail[idx_t]
        stripped = line.strip()
        if not stripped:
            continue
        if _is_agy_redraw_box_border(stripped):
            if crossed_real_bottom_border:
                # Codex v4 P1-2：已跨过真实底边框进入框内后，框内粘贴的横线（如 `  ────────────`）绝不当底边框跳过；
                # 若上方同框内存在提示符行，直接拦截为 in_box_continuation_line
                for k_p in range(idx_t - 1, max(-1, idx_t - 8), -1):
                    st_p = tail[k_p].strip()
                    if not st_p:
                        continue
                    if _is_agy_redraw_box_border(st_p):
                        break
                    if any(p.match(st_p) for p in patterns) or _PROMPT_LINE_RE.match(st_p):
                        return "USER_TYPING", "in_box_continuation_line"
            crossed_real_bottom_border = True
            continue
        if not crossed_real_bottom_border and _is_border_line(stripped):
            continue
        inner_chk = _strip_box_glyph_prefix(stripped)
        if _matches_active_busy_footer(stripped):
            return ("AWAITING_APPROVAL", "tail_approval_with_busy_footer") if has_tail_approval else ("UNKNOWN_STATE", "active_busy_footer")
        if any(p.match(stripped) for p in patterns):
            full_idx = tail_offset + idx_t
            box_info = _locate_framed_input_box(lines, full_idx, agent=ag, allow_spinner_top=(ag == "agy"))
            if not no_draft_possible and box_info.get("border_width_mismatch"):
                return "USER_TYPING", "mismatched_box_border_width"
            top_b = int(box_info["top_idx"]) if (box_info.get("trusted") or (no_draft_possible and box_info.get("top_kind") == "border" and int(box_info.get("bot_idx", -1)) >= 0)) else -1
            if top_b >= 0:
                if any(marker in "\n".join(lines[top_b:]).lower() for marker in _APPROVAL_MARKERS):
                    return "AWAITING_APPROVAL", "approval_in_or_below_box"
                if _has_strict_interactive_menu_above(lines, top_b, max_non_empty=6):
                    return "UNKNOWN_STATE", "strict_menu_above_box"
            elif has_tail_approval:
                return "AWAITING_APPROVAL", "unbordered_tail_approval"
            if ag == "agy":
                if not no_draft_possible and _has_enclosing_draft_above_agy_prompt(
                    lines,
                    full_idx,
                    patterns,
                    box_info=box_info,
                ):
                    return "USER_TYPING", "enclosing_draft_above_agy_prompt"
                # 若紧贴空输入框正上方仍残留孤立转圈字符（如按 Esc 后残留单行 `⣻`），不直判 IDLE，交给无按键重画清理
                checked_ab = 0
                for k_ab in range(idx_t - 1, -1, -1):
                    ab_s = tail[k_ab].strip()
                    if not ab_s or _is_border_line(ab_s):
                        continue
                    if _ORPHAN_SPINNER_ABOVE_PROMPT_RE.match(ab_s):
                        return "UNKNOWN_STATE", "orphan_spinner_above_prompt"
                    checked_ab += 1
                    if checked_ab >= 2:
                        break
            elif not no_draft_possible and _has_enclosing_draft_in_framed_box(lines, full_idx, box_info=box_info):
                return "USER_TYPING", "enclosing_draft_in_framed_box"
            return "IDLE", "empty_prompt"
        m_prompt = _PROMPT_LINE_RE.match(stripped)
        if m_prompt and m_prompt.group("rest").strip():
            top_b = _find_trusted_input_box_top(lines, tail_offset + idx_t, agent=ag)
            if has_tail_approval and (top_b < 0 or _CURSORED_NUMBERED_OPT_RE.match(stripped)):
                return "AWAITING_APPROVAL", "cursored_or_unbordered_approval"
            return "USER_TYPING", "prompt_line_with_text"
        if not crossed_real_bottom_border:
            if ag == "agy" and re.search(r"\?\s*for shortcuts\b", inner_chk, re.IGNORECASE):
                saw_agy_idle_shortcuts = True
            if _is_footer_line(stripped, agent=ag, allow_agy_bg_tray=saw_agy_idle_shortcuts):
                continue
        if crossed_real_bottom_border:
            # 框内遇到非空草稿续行（含单字符 `-` / `│` / `---`）：若上方同框内存在提示符行，明确返回 USER_TYPING
            for k_p in range(idx_t - 1, max(-1, idx_t - 8), -1):
                st_p = tail[k_p].strip()
                if not st_p:
                    continue
                if _is_agy_redraw_box_border(st_p):
                    break
                if any(p.match(st_p) for p in patterns) or _PROMPT_LINE_RE.match(st_p):
                    return "USER_TYPING", "in_box_continuation_line"
            return ("AWAITING_APPROVAL", "tail_approval_after_border") if has_tail_approval else ("UNKNOWN_STATE", "unrecognized_in_box_line")
        return ("AWAITING_APPROVAL", "tail_approval_unrecognized_line") if has_tail_approval else ("UNKNOWN_STATE", "unrecognized_tail_line")
    return ("AWAITING_APPROVAL", "tail_approval_no_prompt") if has_tail_approval else ("UNKNOWN_STATE", "no_prompt_found")


_LEGACY_ADAPTER_INIT_ERR_RE = re.compile(
    r"(?:agent|claude|codex|agy|copilot|kimi|deepseek|pi)adapter\.__init__\(\)\s+got\s+an\s+unexpected\s+keyword\s+argument\b",
    re.IGNORECASE,
)
_LEGACY_CORE_IMPORT_ERR_RE = re.compile(
    r"cannot\s+import\s+name\s+['\"][^'\"]+['\"]\s+from\s+['\"]core(?:\.[^'\"]+)?['\"]",
    re.IGNORECASE,
)


def _is_legacy_wrap_compat_error(err_text: Any) -> bool:
    """仅严格识别老版本 *-wrap 进程与磁盘新版 core 模块不兼容的特征错误，绝不误伤普通运行期异常。"""
    text = str(err_text or "")
    if not text:
        return False
    return bool(_LEGACY_ADAPTER_INIT_ERR_RE.search(text) or _LEGACY_CORE_IMPORT_ERR_RE.search(text))


_LEGACY_WRAP_MISMATCH_MSG = (
    "目标终端的托管包装进程版本较旧，与当前新版本参数不兼容，暂时无法经由内层总线读取画面或投递；"
    "请在空闲时执行一次「暂停 → 恢复」触发热重载，或重开一次该终端后重试。"
)


def extract_prompt_input_text(
    screen: str,
    agent: str,
    idle_prompts: dict[str, tuple[str, ...]] | None = None,
    *,
    no_draft_possible: bool = False,
) -> tuple[str, list[str]]:
    """严格提取当前 CLI 输入框内的文本行（供后台服务核对是否为自身残留门铃，绝不越过正文或审批/忙碌画面）。
    返回 `(state, lines)`：`state` 为 `'EMPTY'` | `'TEXT'` | `'BLOCKED'`。"""
    ag = normalize_agent_id(agent)
    table = dict(DEFAULT_IDLE_PROMPTS)
    table.update(idle_prompts if idle_prompts is not None else _load_idle_prompt_overrides())
    patterns = [re.compile(p) for p in table.get(ag, ())]
    lines = [ln.rstrip(" ") for ln in strip_ansi(screen).replace("\r", "").split("\n")]
    while lines and not lines[-1].strip():
        lines.pop()
    tail = lines[-PROBE_TAIL_LINES:]
    tail_offset = len(lines) - len(tail)
    if not tail:
        return "BLOCKED", []
    low_tail = "\n".join(tail[-6:]).lower()
    has_tail_approval = any(marker in low_tail for marker in _APPROVAL_MARKERS)
    if ag == "pi" and has_tail_approval:
        return "BLOCKED", []
    if ag == "agy":
        if _is_agy_feedback_survey_screen(screen):
            return "BLOCKED", []
        tray_verdict, stripped_tail = _strip_agy_bg_tray_block(lines, patterns)
        if tray_verdict is not None:
            return "BLOCKED", []
        if stripped_tail is not None:
            tail = stripped_tail
            tail_offset = max(0, len(lines) - 18)
    if ag == "codex" and len(tail) >= 3:
        shortcut_idx = -1
        for k_s in range(len(tail) - 1, max(-1, len(tail) - 4), -1):
            if re.search(r"\?\s*for shortcuts\b", tail[k_s], re.IGNORECASE):
                shortcut_idx = k_s
                break
        if shortcut_idx >= 1:
            for k_h in range(max(0, shortcut_idx - 2), shortcut_idx + 1):
                if _CODEX_STATUS_HEAD_RE.match(tail[k_h].strip()):
                    tail = tail[:k_h]
                    break
    if ag == "pi":
        idx_p = len(tail) - 1
        saw_pi_stats = False
        saw_pi_cwd = False
        while idx_p >= 0:
            s_p = tail[idx_p].strip()
            if not s_p:
                idx_p -= 1
                continue
            if _matches_active_busy_footer(s_p) or _PI_BUSY_LINE_RE.search(s_p):
                return "BLOCKED", []
            if not saw_pi_stats and (_PI_COST_FOOTER_RE.search(s_p) or _is_footer_line(s_p)):
                if _PI_COST_FOOTER_RE.search(s_p):
                    saw_pi_stats = True
                idx_p -= 1
                continue
            if saw_pi_stats and not saw_pi_cwd and _PI_CWD_FOOTER_RE.match(s_p):
                saw_pi_cwd = True
                idx_p -= 1
                continue
            break
        if not saw_pi_stats or idx_p < 2:
            return "BLOCKED", []
        bot_s = tail[idx_p].strip()
        if not (_is_border_line(bot_s) and len(bot_s) >= 10):
            return "BLOCKED", []
        b_top = -1
        for k_up in range(idx_p - 1, max(-1, idx_p - 7), -1):
            up_s = tail[k_up].strip()
            if _is_border_line(up_s) and len(up_s) >= 10 and abs(len(up_s) - len(bot_s)) <= 2:
                b_top = k_up
                break
        if b_top < 0 or (idx_p - b_top) < 2:
            return "BLOCKED", []
        if _has_strict_interactive_menu_above(lines, tail_offset + b_top, max_non_empty=6):
            return "BLOCKED", []
        above_checked = 0
        for k_ab in range(b_top - 1, -1, -1):
            ab_s = tail[k_ab].strip()
            if not ab_s:
                continue
            if _matches_active_busy_footer(ab_s) or _PI_BUSY_LINE_RE.search(ab_s):
                return "BLOCKED", []
            above_checked += 1
            if above_checked >= 4:
                break
        box_lines = [ln.strip() for ln in tail[b_top + 1 : idx_p] if ln.strip()]
        if not box_lines or (len(box_lines) == 1 and any(pat.match(box_lines[0]) for pat in patterns)):
            return "EMPTY", []
        return "TEXT", box_lines

    # AGY / Claude / Codex：自底向上跳过已识别底栏和底部边框，再在输入框区域内向上定位提示符行（最多 6 行折行）
    # 一旦跨过真实 Unicode 底边框进入框内，绝不把框内 `-`/`│`/`---` 单字符草稿当作边框跳过
    idx = len(tail) - 1
    saw_agy_idle_shortcuts = False
    crossed_real_bottom_border = False
    while idx >= 0:
        s = tail[idx].strip()
        if not s:
            idx -= 1
            continue
        if not crossed_real_bottom_border and _is_agy_redraw_box_border(s):
            crossed_real_bottom_border = True
            idx -= 1
            continue
        if crossed_real_bottom_border:
            break
        inner_chk = _strip_box_glyph_prefix(s)
        if _matches_active_busy_footer(s):
            return "BLOCKED", []
        if ag == "agy" and re.search(r"\?\s*for shortcuts\b", inner_chk, re.IGNORECASE):
            saw_agy_idle_shortcuts = True
        if _is_footer_line(s, agent=ag, allow_agy_bg_tray=saw_agy_idle_shortcuts) or _is_border_line(s):
            idx -= 1
            continue
        break
    if idx < 0:
        return "BLOCKED", []

    box_rev: list[str] = []
    prompt_found = False
    prompt_k = -1
    for k in range(idx, max(-1, idx - 6), -1):
        raw_ln = tail[k]
        st_ln = raw_ln.strip()
        if not st_ln:
            break
        if _is_agy_redraw_box_border(st_ln) if crossed_real_bottom_border else _is_border_line(st_ln):
            if crossed_real_bottom_border:
                # 框内粘贴横线（如 `  ────────────`）：若上方同框内仍有提示符行，说明框内非空，拒绝按空框放行
                has_prompt_above = False
                for k_ab in range(k - 1, max(-1, k - 8), -1):
                    st_ab = tail[k_ab].strip()
                    if not st_ab:
                        continue
                    if _is_agy_redraw_box_border(st_ab):
                        break
                    if any(p.match(st_ab) for p in patterns) or _PROMPT_LINE_RE.match(st_ab):
                        has_prompt_above = True
                        break
                if has_prompt_above:
                    return "BLOCKED", []
            break
        inner_chk = _strip_box_glyph_prefix(st_ln)
        if _matches_active_busy_footer(st_ln):
            return "BLOCKED", []
        if any(p.match(st_ln) for p in patterns) and not box_rev:
            full_k = tail_offset + k
            box_info = _locate_framed_input_box(lines, full_k, agent=ag, allow_spinner_top=(ag == "agy"))
            if not no_draft_possible and box_info.get("border_width_mismatch"):
                return "BLOCKED", []
            top_b = int(box_info["top_idx"]) if (box_info.get("trusted") or (no_draft_possible and box_info.get("top_kind") == "border" and int(box_info.get("bot_idx", -1)) >= 0)) else -1
            if top_b >= 0:
                if any(marker in "\n".join(lines[top_b:]).lower() for marker in _APPROVAL_MARKERS):
                    return "BLOCKED", []
                if _has_strict_interactive_menu_above(lines, top_b, max_non_empty=6):
                    return "BLOCKED", []
            elif has_tail_approval:
                return "BLOCKED", []
            if not no_draft_possible:
                if ag == "agy":
                    if _has_enclosing_draft_above_agy_prompt(
                        lines,
                        full_k,
                        patterns,
                        box_info=box_info,
                    ):
                        return "BLOCKED", []
                elif _has_enclosing_draft_in_framed_box(lines, full_k, box_info=box_info):
                    return "BLOCKED", []
            return "EMPTY", []
        m_p = _PROMPT_LINE_RE.match(st_ln)
        if m_p:
            first_seg = m_p.group("rest").replace("\xa0", " ").strip()
            box_rev.append(first_seg)
            prompt_found = True
            prompt_k = k
            break
        if _AGY_TRAY_MENU_RE.search(inner_chk):
            return "BLOCKED", []
        box_rev.append((st_ln if not inner_chk else inner_chk).replace("\xa0", " ").strip())
    if not prompt_found:
        return "BLOCKED", []
    top_b = _find_trusted_input_box_top(lines, tail_offset + prompt_k, agent=ag)
    if top_b >= 0:
        if any(marker in "\n".join(lines[top_b:]).lower() for marker in _APPROVAL_MARKERS):
            return "BLOCKED", []
        if has_tail_approval and _CURSORED_NUMBERED_OPT_RE.match(tail[prompt_k].strip()):
            return "BLOCKED", []
        if _has_strict_interactive_menu_above(lines, top_b, max_non_empty=6):
            return "BLOCKED", []
    elif has_tail_approval:
        return "BLOCKED", []
    box_lines = [seg for seg in reversed(box_rev) if seg]
    return ("EMPTY", []) if not box_lines else ("TEXT", box_lines)


def _doorbell_exact_wrap_match(
    expected: str,
    box_lines: list[str],
    *,
    allow_trailing_period: bool = False,
) -> bool:
    """逐字符精确核对输入框内折行文本是否与已写入的门铃完全一致（仅允许终端按列宽折行，多/少/改 1 字即返回 False）。
    当 `allow_trailing_period=True` 时，也识别旧版包装进程兜底写过一次句号后末尾多出单个 `。` 的情况。"""
    exp_base = str(expected or "").replace("\xa0", " ").strip()
    if not exp_base or not box_lines:
        return False
    candidates = [exp_base, f"{exp_base}。"] if allow_trailing_period else [exp_base]
    for exp in candidates:
        pos = 0
        total = len(exp)
        ok = True
        for idx, raw_ln in enumerate(box_lines):
            seg = str(raw_ln or "").replace("\xa0", " ").strip()
            if not seg:
                ok = False
                break
            if idx > 0 and pos < total and exp[pos] == " " and not seg.startswith(" "):
                pos += 1
            if not exp.startswith(seg, pos):
                ok = False
                break
            pos += len(seg)
        if ok and pos == total:
            return True
    return False


def _is_post_write_enter_error(code: str, error: Any, raw_resp: dict[str, Any] | None = None) -> bool:
    """判断本次失败是否发生在「门铃文字已写入目标输入框、但回车尚未提交」之后。"""
    if isinstance(raw_resp, dict) and raw_resp.get("text_written") is True:
        return True
    err_s = str(error or "")
    if not err_s:
        return False
    return any(
        marker in err_s
        for marker in (
            "写门铃后",
            "补发回车前",
            "投递期间检测到用户敲键",
            "发送提交回车失败",
            "发送 iGhostVT 回车失败",
            "发送 tmux 回车失败",
            "发送 iTerm2 回车失败",
            "发送 WezTerm 回车失败",
        )
    )


def _short_agent(agent: str) -> str:
    try:
        return get_adapter(agent).short_label
    except Exception:
        return str(agent or "")


def _proc_parent(pid: int, graph: dict[int, tuple[int, str, int]] | None) -> int:
    if graph and pid in graph:
        return int(graph[pid][0])
    try:
        from . import _darwin_proc

        if _darwin_proc.DARWIN_FAST_PROC_AVAILABLE:
            info = _darwin_proc.read_pid_bsdinfo(pid)
            if info is not None:
                return int(info[0])
    except Exception:
        pass
    try:
        proc = subprocess.run(["ps", "-o", "ppid=", "-p", str(pid)], capture_output=True, text=True, timeout=1.5, check=False)
        val = proc.stdout.strip()
        return int(val) if val.isdigit() else 0
    except (OSError, subprocess.SubprocessError):
        return 0


def ancestor_chain(pid: int, graph: dict[int, tuple[int, str, int]] | None = None, max_depth: int = 48) -> list[int]:
    chain: list[int] = []
    cur = int(pid or 0)
    seen: set[int] = set()
    while cur > 1 and cur not in seen and len(chain) < max_depth:
        seen.add(cur)
        chain.append(cur)
        cur = _proc_parent(cur, graph)
    return chain


def _kernel_tty_of_pid(pid: int) -> str:
    """从内核或 ps 读取对端进程的真实控制终端（绝不信任调用方自报的环境变量）。"""
    if pid <= 1:
        return ""
    try:
        from . import _darwin_proc

        if _darwin_proc.DARWIN_FAST_PROC_AVAILABLE:
            info = _darwin_proc.read_pid_bsdinfo(pid)
            if info is not None and info[3]:
                return pty_bus.normalize_tty(str(info[3]))
    except Exception:
        pass
    try:
        proc = subprocess.run(["ps", "-o", "tty=", "-p", str(pid)], capture_output=True, text=True, timeout=1.5, check=False)
        raw = proc.stdout.strip()
        if raw and raw != "??":
            return pty_bus.normalize_tty(raw)
    except (OSError, subprocess.SubprocessError):
        pass
    return ""


def _process_start_ms(pid: int) -> int:
    try:
        from . import _darwin_proc

        if _darwin_proc.DARWIN_FAST_PROC_AVAILABLE:
            info = _darwin_proc.read_pid_bsdinfo(pid)
            if info is not None and info[4] > 0:
                return int(info[4]) * 1000
    except Exception:
        pass
    return 0


def _norm_darwin_tmp_path(p: str) -> str:
    norm = engine._canon_path_str(str(p or ""))
    if norm == "/tmp":
        return "/private/tmp"
    if norm.startswith("/tmp/"):
        return "/private" + norm
    return norm


EXTERNAL_PRINCIPAL_KINDS: tuple[str, ...] = ("local_mcp_client", "remote_oauth_mcp", "folder_bridge")
STRICT_EXTERNAL_PRINCIPAL_KINDS: tuple[str, ...] = ("remote_oauth_mcp", "folder_bridge")

_LOCAL_GUI_CLIENT_MARKERS: tuple[tuple[str, str, str], ...] = (
    ("claude.app", "claude_desktop", "Claude Desktop"),
    ("cursor.app", "cursor", "Cursor"),
    ("antigravity.app", "antigravity_desktop", "Antigravity Desktop"),
    ("gemini.app", "gemini_desktop", "Gemini Desktop"),
    ("windsurf.app", "windsurf", "Windsurf"),
    ("zed.app", "zed", "Zed"),
)

_CLIENT_SEEN_LOCK = threading.RLock()
_CLIENT_SEEN_PATH: str = ""
_CLIENT_SEEN_CACHE: dict[str, dict[str, Any]] | None = None


def _client_seen_file() -> Path:
    return engine.STATE_ROOT / "mcp_clients_seen.json"


def normalize_mcp_client_key(raw: str) -> str:
    low = str(raw or "").strip().lower()
    if not low:
        return ""
    if "claude-desktop" in low or "claude desktop" in low or low == "claude_desktop" or "claude-ai" in low:
        return "claude_desktop"
    if "claude-code" in low or "claude code" in low or low == "claude":
        return "claude_code"
    if "antigravity" in low or low == "agy":
        return "antigravity"
    if "codex" in low:
        return "codex"
    if "gemini-cli" in low or "gemini cli" in low:
        return "gemini_cli"
    # 本机 Gemini.app 要先于通用的 gemini 判断，否则会和官网远程连接器混为一谈
    if re.sub(r"[\s-]+", "_", low) in ("gemini_desktop", "gemini_app", "gemini.app", "com.google.geminimacos"):
        return "gemini_desktop"
    if "gemini" in low:
        return "gemini_remote"
    if "cursor" in low:
        return "cursor"
    if low == "pi" or "pi-coding-agent" in low or low.startswith("pi-"):
        return "pi"
    return re.sub(r"[^a-z0-9_-]+", "_", low)[:40]


def load_clients_seen() -> dict[str, dict[str, Any]]:
    global _CLIENT_SEEN_CACHE, _CLIENT_SEEN_PATH
    with _CLIENT_SEEN_LOCK:
        path = _client_seen_file()
        p_str = str(path)
        loaded = engine._read_private_owner_file(path, max_bytes=262144)
        _CLIENT_SEEN_PATH = p_str
        if loaded is None:
            _CLIENT_SEEN_CACHE = {}
            return {}
        try:
            doc = json.loads(loaded[1])
            if isinstance(doc, dict):
                _CLIENT_SEEN_CACHE = {str(k): dict(v) for k, v in doc.items() if isinstance(v, dict)}
                return {k: dict(v) for k, v in _CLIENT_SEEN_CACHE.items()}
        except ValueError:
            pass
        _CLIENT_SEEN_CACHE = {}
        return {}


def record_client_seen(
    client_key: str,
    *,
    client_name: str = "",
    transport: str = "stdio",
    pid: int = 0,
    offline: bool = False,
) -> None:
    """记录真实客户端连上 ShellKeep 的最近活跃时间（供 UI 真实绿灯判断，绝不把自检探针记为客户端已连通）。"""
    global _CLIENT_SEEN_CACHE, _CLIENT_SEEN_PATH
    ck = normalize_mcp_client_key(client_key)
    if not ck or offline or ck == "shellkeep_probe":
        return
    now = round(time.time(), 3)
    with _CLIENT_SEEN_LOCK:
        path = _client_seen_file()
        p_str = str(path)
        cur = load_clients_seen() if (_CLIENT_SEEN_CACHE is None or _CLIENT_SEEN_PATH != p_str) else dict(_CLIENT_SEEN_CACHE)
        prev = cur.get(ck) if isinstance(cur.get(ck), dict) else {}
        if prev and (now - float(prev.get("last_seen_at") or 0.0)) < 15.0 and prev.get("transport") == transport:
            return
        cur[ck] = {
            "client_key": ck,
            "client_name": clean_display_text(client_name or prev.get("client_name") or ck, 48),
            "transport": str(transport or "stdio")[:24],
            "last_seen_at": now,
            "first_seen_at": float(prev.get("first_seen_at") or now),
            "last_pid": int(pid or 0),
        }
        try:
            engine.ensure_state_dirs()
            engine.write_private_json(path, cur)
            _CLIENT_SEEN_PATH = p_str
            _CLIENT_SEEN_CACHE = cur
        except OSError:
            pass


def make_external_principal(
    *,
    kind: str,
    principal_id: str,
    display_label: str,
    allowed_projects: list[str] | None = None,
    transport: str = "",
    grant_id: str = "",
    client_key: str = "",
) -> dict[str, Any]:
    """构造一等受控外部调用方身份（绝不伪装成受管终端 wrap_pid，也绝不把未知客户端标成 AGY）。"""
    eff_kind = kind if kind in EXTERNAL_PRINCIPAL_KINDS else "folder_bridge"
    pid_clean = re.sub(r"[^0-9A-Za-z._:-]", "_", str(principal_id or "ext"))[:64] or "ext"
    ep = f"ext:{eff_kind}:{pid_clean}"
    lbl = clean_display_text(display_label or pid_clean, 48)
    out: dict[str, Any] = {
        "known": True,
        "verified": True,
        "is_external": True,
        "principal_kind": eff_kind,
        "wrap_chain_verified": False,
        "env_mismatch": False,
        "project_mismatch": False,
        "caller_pid": 0,
        "wrap_pid": 0,
        "started_at_ms": 0,
        "wrap_id": ep,
        "endpoint_id": ep,
        "owner_bus": "external",
        "keep_id": "",
        "short_id": lbl[:20],
        "agent": eff_kind,
        "display_label": lbl,
        "project_key": f"ext:{eff_kind}",
        "project_display": lbl,
        "worktree_branch": "",
        "cwd": "",
        "tty": "",
        "inner_tty": "",
        "terminal_label": lbl,
        "transport": str(transport or eff_kind),
        "grant_id": str(grant_id or ""),
        "client_key": normalize_mcp_client_key(client_key or lbl),
    }
    if allowed_projects is not None:
        out["allowed_projects"] = [str(x).strip() for x in allowed_projects if str(x).strip()]
    return out


def _detect_local_gui_mcp_client(
    caller_pid: int,
    graph: dict[int, tuple[int, str, int]] | None,
) -> tuple[str, str] | None:
    """沿内核父进程链检查调用方是否由本机已知桌面 AI 应用（Claude.app / Cursor.app 等）拉起。
    仅校验内核可执行文件路径中的 `/<Name>.app/Contents/` 路径段，绝不用命令行参数子串判断（防 argv 伪造）。"""
    if caller_pid <= 1:
        return None
    for pid_a in ancestor_chain(caller_pid, graph)[1:]:
        exec_path = ""
        try:
            from . import _darwin_proc

            if _darwin_proc.DARWIN_FAST_PROC_AVAILABLE:
                fast = _darwin_proc.read_pid_cmdline_fast(pid_a)
                if fast and fast[0]:
                    exec_path = str(fast[0])
        except Exception:
            exec_path = ""
        if not exec_path:
            comm_raw = str((graph or {}).get(pid_a, (0, "", 0))[1] or "")
            if comm_raw.startswith("/"):
                exec_path = comm_raw
        exec_low = exec_path.lower()
        if ".app/contents/" not in exec_low:
            continue
        for marker, ckey, cname in _LOCAL_GUI_CLIENT_MARKERS:
            if f"/{marker}/contents/" in exec_low:
                return ckey, cname
    return None


def _is_codex_app_server_pid(pid: int) -> bool:
    if pid <= 1:
        return False
    try:
        from . import _darwin_proc

        if _darwin_proc.DARWIN_FAST_PROC_AVAILABLE:
            res = _darwin_proc.read_pid_cmdline_fast(pid)
            if res is not None:
                joined = f"{res[0]} {res[1]}".lower()
                return "codex" in joined and "app-server" in joined
    except Exception:
        pass
    try:
        proc = subprocess.run(["ps", "-ww", "-o", "args=", "-p", str(pid)], capture_output=True, text=True, timeout=1.5, check=False)
        low = proc.stdout.strip().lower()
        return "codex" in low and "app-server" in low
    except (OSError, subprocess.SubprocessError):
        return False


class AiGateway:
    """网关状态都在内存里：重启守护进程后 target_ref、确认记录、限频计数全部作废（偏安全）。"""

    def __init__(self, service: Any = None) -> None:
        self.service = service
        self._lock = threading.RLock()
        self._audit_lock = threading.Lock()
        self._target_refs: OrderedDict[str, dict[str, Any]] = OrderedDict()
        # 确认记录绑定：(来源端点, 目标端点, 目标子进程 PID, 子进程启动时间, 会话 ID)；子进程或会话更替后自动失效
        self._confirmed_pairs: set[tuple[str, str, int, int, str]] = set()
        self._pending: OrderedDict[str, dict[str, Any]] = OrderedDict()
        # 仍有人负责的待确认消息编号：总线据此识别「没有确认单的孤儿」。独立小锁，总线持锁时也能安全读取
        self._live_confirm_ids: set[str] = set()
        self._live_confirm_lock = threading.Lock()
        # 来源分钟额度：元素为 (单调时刻, 预留令牌)；失败时按令牌归还
        self._src_rate: dict[str, deque[tuple[float, str]]] = {}
        self._target_last: dict[str, float] = {}
        self._target_inflight: set[str] = set()
        # 自动重画状态（按 wrap_pid:started_at_ms 索引）：记录 60s 冷却与 10 分钟 2 次失败熔断锁（「画面未刷新」标记）
        self._redraw_state: dict[str, dict[str, Any]] = {}
        # 15 分钟真挂住生成中通知去重键（自然恢复后自动清除，绝不自动按 Esc）
        self._stalled_notified_keys: set[str] = set()
        # 10 分钟 USER_TYPING 疑似误判通知去重键（自然恢复后自动清除，绝不自动发送、绝不按键）
        self._false_typing_notified_keys: set[str] = set()
        self._unsent_draft_notified_keys: set[str] = set()
        self._audit: deque[dict[str, Any]] = deque(maxlen=200)
        self.last_flash: dict[str, Any] | None = None
        self.rev = 0
        # 离线只读降级（MCP 守护进程不在时）：零写入、全部 can_send=False
        self.offline = False
        self.bus = ai_bus.AiBusEngine(self)
        # 持久自动排队后台排班状态（纯内存，不因重试写盘；未提交残留门铃直接落盘到 bus_mailbox.json 消息记录上）
        self.queue_poll_schedule: tuple[float, ...] = QUEUE_BACKOFF_SCHEDULE
        self.queue_transient_grace_sec: float = QUEUE_TRANSIENT_GRACE_SEC
        self.unsubmitted_stuck_sec: float = 60.0
        self.auto_start_queue_dispatcher: bool = True
        self._queue_runtime: dict[str, dict[str, Any]] = {}
        self._last_write_flags: dict[int, dict[str, Any]] = {}
        self._local_deliver_ctx: dict[int, dict[str, Any]] = {}
        self._enter_unknown_mem: set[str] = set()
        self._queue_wake_gen: int = 0
        self._queue_stop_event = threading.Event()
        self._queue_thread: threading.Thread | None = None
        self._queue_thread_lock = threading.Lock()
        # Gemini.app 桥；测试可直接赋值注入，未注入且使用假终端列表时不暴露 #G1，避免单测操作到真实应用
        self.gemini_app_bridge: Any = None
        # 以下钩子供测试替换；默认走真实实现
        self.clock: Callable[[], float] = time.time
        self.mono: Callable[[], float] = time.monotonic
        self.sleep: Callable[[float], None] = time.sleep
        self.notify_fn: Callable[[str, str], None] = self._notify_desktop
        self.instances_loader: Callable[[], list[dict[str, Any]]] | None = None
        self.config_loader: Callable[[], dict[str, Any]] = lambda: ui_config.load_ui_config(readonly=True)
        self.proc_graph_loader: Callable[[], dict[int, tuple[int, str, int]]] = engine._snapshot_proc_graph
        self.cwd_reader: Callable[[int], str] = lambda pid: engine._detect_pid_cwd_cached(pid, ttl=2.0)
        self.proc_start_reader: Callable[[int], int] = _process_start_ms
        self.pid_alive: Callable[[int], bool] = engine.is_pid_alive
        self.sid_details_loader: Callable[[], dict[str, dict[str, Any]]] = lambda: engine.resolve_ighostvt_sid_details(ttl_sec=0.0)["details"]
        self.capture_fn: Callable[[str], str | None] = self._capture_real
        self.send_fn: Callable[[str, str], bool] = self._send_real
        self.tool_children_fn: Callable[[int], bool] = lambda pid: engine.has_active_tool_children(pid)
        self.cid_reader: Callable[[dict[str, Any]], str] = self._live_cid
        self.activity_reader: Callable[[dict[str, Any], str], dict[str, Any]] = self._live_activity
        self.inflight_reader: Callable[[dict[str, Any], str], dict[str, Any]] = self._live_inflight
        self.idle_prompts: dict[str, tuple[str, ...]] | None = None

    # ---------- 基础 ----------
    def _bump(self) -> None:
        self.rev += 1
        svc = self.service
        if svc is not None and hasattr(svc, "_bump_state_rev"):
            try:
                svc._bump_state_rev()
            except Exception:
                pass

    def _notify_desktop(self, title: str, message: str) -> None:
        svc = self.service
        if svc is not None and hasattr(svc, "_notify_desktop"):
            try:
                svc._notify_desktop(title, message)
            except Exception:
                pass

    @staticmethod
    def _unsubmitted_target_key(target_inst: dict[str, Any]) -> str:
        wpid = int(target_inst.get("wrap_pid") or 0)
        if wpid > 1:
            return f"wrap:{wpid}:{int(target_inst.get('started_at_ms') or 0)}"
        return str(target_inst.get("endpoint_id") or target_inst.get("keep_id") or "")

    def _register_unsubmitted_doorbell(
        self,
        *,
        target_inst: dict[str, Any],
        msg_id: str,
        doorbell: str,
        channel: str,
        code: str,
        error: str,
        written_wall: float | None = None,
        legacy_period_attempted: bool = False,
        enter_result_unknown: bool = False,
        baseline_cid: str | None = None,
        baseline_child_pid: int | None = None,
        baseline_child_start: int | None = None,
        baseline_epoch: str | None = None,
        accepted_pair: tuple[str, str, int, int, str] | None = None,
        caller_snapshot: dict[str, Any] | None = None,
        commit_ctx: dict[str, Any] | None = None,
        wake: bool = True,
    ) -> dict[str, Any]:
        tkey = self._unsubmitted_target_key(target_inst)
        now_w = float(written_wall) if isinstance(written_wall, (int, float)) and written_wall > 0 else float(self.clock())
        # 严格优先采信写前实时基线，绝不回退到可能陈旧的 accepted_pair/last_conversation_id（Codex v5 P1-2）
        live_exp_cid = str(baseline_cid) if baseline_cid is not None else str(self.cid_reader(target_inst) or "")
        cpid_u = int(baseline_child_pid) if isinstance(baseline_child_pid, int) and baseline_child_pid > 0 else int(target_inst.get("child_pid") or 0)
        cstart_u = (
            int(baseline_child_start)
            if isinstance(baseline_child_start, int) and baseline_child_start > 0
            else (int(self.proc_start_reader(cpid_u) or 0) if cpid_u > 1 else 0)
        )
        epoch_u = (
            str(baseline_epoch)
            if baseline_epoch is not None
            else str(target_inst.get("conversation_epoch") or self.bus.make_conversation_epoch(target_inst) or "")
        )
        meta: dict[str, Any] = {
            "target_key": tkey,
            "msg_id": str(msg_id or ""),
            "doorbell": str(doorbell or "").replace("\r", " ").replace("\n", " ").strip(),
            "channel": str(channel or ""),
            "initial_code": str(code or ""),
            "initial_error": str(error or ""),
            "written_wall": round(now_w, 3),
            "keep_id": str(target_inst.get("keep_id") or target_inst.get("short_id") or ""),
            "agent": normalize_agent_id(target_inst.get("agent") or "agy"),
            "project": str(target_inst.get("project") or target_inst.get("project_display") or ""),
            "wrap_pid": int(target_inst.get("wrap_pid") or 0),
            "started_at_ms": int(target_inst.get("started_at_ms") or 0),
            "endpoint_id": str(target_inst.get("endpoint_id") or ""),
            "expected_cid": live_exp_cid,
            "expected_child_pid": cpid_u,
            "expected_child_start": cstart_u,
            "expected_epoch": epoch_u,
            "accepted_pair": list(accepted_pair) if accepted_pair else [],
            "caller_snapshot": dict(caller_snapshot) if isinstance(caller_snapshot, dict) else {},
            "legacy_period_attempted": bool(legacy_period_attempted),
            "enter_result_unknown": bool(enter_result_unknown),
            "stuck_notified": False,
            "stuck_reason": "",
            "cleared": False,
            "commit_ctx": {
                k: v for k, v in (commit_ctx or {}).items()
                if k in ("thread_id", "hop", "max_hops", "caller_pub", "target_pub", "reason", "cursor")
            } if isinstance(commit_ctx, dict) else {},
        }
        if enter_result_unknown and msg_id:
            with self._lock:
                self._enter_unknown_mem.add(str(msg_id))
        self.bus.set_unsubmitted_doorbell(str(msg_id or ""), meta)
        self._bump()
        if wake:
            self._wake_queue_dispatcher()
        return meta

    def unsubmitted_doorbells_public(self) -> list[dict[str, Any]]:
        now_w = float(self.clock())
        recs = self.bus.list_unsubmitted_doorbell_records()
        out: list[dict[str, Any]] = []
        for rec in recs:
            it = rec.get("unsubmitted_doorbell") or {}
            w_ts = float(it.get("written_wall") or rec.get("created_at") or now_w)
            elapsed = max(0, int(round(now_w - w_ts)))
            out.append({
                "msg_id": str(rec.get("msg_id") or it.get("msg_id") or ""),
                "keep_id": str(it.get("keep_id") or (rec.get("target") or {}).get("short_id") or ""),
                "agent": str(it.get("agent") or (rec.get("target") or {}).get("agent") or ""),
                "project": str(it.get("project") or (rec.get("target") or {}).get("project") or ""),
                "elapsed_sec": elapsed,
                "stuck": bool(it.get("stuck_notified")),
                "reason": str(it.get("stuck_reason") or it.get("initial_error") or ""),
                "written_wall": w_ts,
            })
        return out

    def _submit_enter_only_for_target(
        self,
        target_inst: dict[str, Any],
        *,
        min_human_idle_sec: float,
        expected_output_seq: int | None = None,
        msg_id: str = "",
        legacy_period_already_attempted: bool = False,
        allow_legacy_period: bool = True,
    ) -> tuple[bool, str, str, str, bool]:
        """仅经内层 PTY 总线提交残留门铃（不走宿主通道，彻底杜绝多标签串窗）：
        1) 优先调用新 wrap 的 `submit_enter`（带 `min_human_idle_sec` 与 `expected_output_seq` 防 TOCTOU）；
        2) 仅当明确收到 `UNKNOWN_OP`（尚未重启的老版 wrap）且允许走旧版兜底并成功落盘防重标记后，
           一次性通过其已有 `inject_doorbell` 写入单个句号 `。` 由其自补回车；
           若 `submit_enter` 超时返回 `None` 绝不降级重发，避免重复提交；
           若防重标记落盘失败或句号写入后仍未提交成功，绝不重试，直接告警。
        返回 `(ok, channel, code, error, used_legacy_period)`。"""
        wpid = int(target_inst.get("wrap_pid") or 0)
        sock_p = str(target_inst.get("pty_bus_socket") or "")
        if wpid <= 1 or not sock_p:
            return (
                False,
                str(target_inst.get("app") or "").strip().lower(),
                "AUTO_SUBMIT_UNAVAILABLE",
                "该终端未接入内层 PTY 总线，后台无法自动补发回车，请到目标终端检查后手动按回车或清空。",
                False,
            )
        extra_se: dict[str, Any] = {"min_human_idle_sec": max(1.2, float(min_human_idle_sec))}
        if isinstance(expected_output_seq, int):
            extra_se["expected_output_seq"] = expected_output_seq
        se = pty_bus.call_wrap_pty_bus(
            sock_p,
            engine.STATE_ROOT,
            wpid,
            "submit_enter",
            extra_se,
            timeout=3.0,
        )
        if se is not None and se.get("ok"):
            return True, "wrap_pty_bus", "", "", False
        if se is None:
            # 响应超时无法确认回车是否已执行，绝不降级或再次发送以免双提交；同时做内存锁定 + 严格落盘（Codex v3 P1-3）
            persist_note = ""
            if msg_id:
                with self._lock:
                    self._enter_unknown_mem.add(msg_id)
                if not self.bus.update_unsubmitted_doorbell(msg_id, enter_result_unknown=True, strict_persist=True):
                    persist_note = "（注意：防重状态写盘失败，本进程内已锁定不再重试，请勿立即重启服务并先到目标终端确认。）"
            return False, "wrap_pty_bus", "SEND_RESULT_UNKNOWN", f"补发回车响应超时，无法确认是否已提交，为防重复不再自动按键。{persist_note}", False
        se_code = str(se.get("code") or "DELIVERY_FAILED")
        if se_code != "UNKNOWN_OP":
            return False, "wrap_pty_bus", se_code, str(se.get("error") or "补发回车失败"), False

        # 老版包装进程不支持 submit_enter（明确返回 UNKNOWN_OP）：
        # 严格单次复用已有内层 inject_doorbell 写一个句号“。”由旧包装自行补回车，且必须先成功落盘防重标记再写！
        if not allow_legacy_period or not msg_id:
            return (
                False,
                "wrap_pty_bus",
                "UNKNOWN_OP",
                "旧版包装进程不支持 submit_enter，转交后台残留恢复器持久化后再执行单次句号提交。",
                False,
            )
        if legacy_period_already_attempted:
            return (
                False,
                "wrap_pty_bus",
                "LEGACY_PERIOD_EXHAUSTED",
                "此前已尝试通过旧版包装进程补写句号提交仍未成功，按防重原则不再重试，请手动按回车或清空输入框。",
                True,
            )
        # 写句号前先严格落盘标记；落盘失败绝不写句号，确保崩溃重启后仍满足“最多写一次”
        if not self.bus.update_unsubmitted_doorbell(msg_id, legacy_period_attempted=True, strict_persist=True):
            return (
                False,
                "wrap_pty_bus_period",
                "LEGACY_PERIOD_FAILED",
                "写入旧版句号前落盘防重标记失败，为防重复已停止自动提交，请手动按回车或清空输入框。",
                True,
            )
        inj_p = pty_bus.call_wrap_pty_bus(
            sock_p,
            engine.STATE_ROOT,
            wpid,
            "inject_doorbell",
            {"doorbell": "。"},
            timeout=7.5,
        )
        if inj_p is not None and inj_p.get("ok"):
            return True, "wrap_pty_bus_period", "", "", True
        err_p = str((inj_p or {}).get("error") or "旧版包装进程补写句号提交失败")
        return False, "wrap_pty_bus_period", "LEGACY_PERIOD_FAILED", f"旧版包装进程补写句号后仍未提交成功（{err_p}），不再重试。", True

    def _try_recover_unsubmitted_doorbell(self, rec: dict[str, Any], live_inst: dict[str, Any] | None) -> dict[str, Any]:
        """后台服务侧安全恢复单条持久化残留门铃：先持 _target_inflight 互斥锁再复读最新状态，
        五重硬门禁全过才提交，提交/清空均与清除残留标记单次原子落盘，彻底消除崩溃窗口与双投。"""
        msg_id = str(rec.get("msg_id") or "")
        u_hint = rec.get("unsubmitted_doorbell") if isinstance(rec.get("unsubmitted_doorbell"), dict) else None
        if not msg_id or not u_hint or u_hint.get("cleared"):
            return {"outcome": "none"}

        wpid_lock = int((live_inst or {}).get("wrap_pid") or u_hint.get("wrap_pid") or 0)
        started_lock = int((live_inst or {}).get("started_at_ms") or u_hint.get("started_at_ms") or 0)
        tgt_lock_key = f"bus:{wpid_lock}:{started_lock}" if wpid_lock > 1 else f"bus_unsub:{u_hint.get('endpoint_id') or msg_id}"
        with self._lock:
            if tgt_lock_key in self._target_inflight:
                return {"outcome": "waiting_lock", "reason": "目标终端正在进行另一笔投递。"}
            self._target_inflight.add(tgt_lock_key)

        try:
            latest_rec = self.bus.get_message(msg_id)
            if latest_rec is None:
                return {"outcome": "none"}
            u_meta = latest_rec.get("unsubmitted_doorbell") if isinstance(latest_rec.get("unsubmitted_doorbell"), dict) else None
            if not u_meta or u_meta.get("cleared"):
                return {"outcome": "none"}

            # 已读：用户或目标终端已消费，原子转 processing/delivered 并清残留，绝不让队列重投
            if latest_rec.get("read_at"):
                if str(latest_rec.get("status") or "") in ("queued", "delivering", "registered"):
                    self.bus.update_delivery_state(
                        msg_id,
                        status="processing",
                        channel=str(u_meta.get("channel") or "wrap_pty_bus"),
                        clear_unsubmitted=True,
                    )
                else:
                    self.bus.clear_unsubmitted_doorbell(msg_id)
                with self._lock:
                    self._queue_runtime.pop(msg_id, None)
                self._bump()
                return {"outcome": "already_read"}

            if live_inst is None:
                if not ai_bus.is_settled_record(latest_rec):
                    self.bus.update_delivery_state(
                        msg_id,
                        status="failed",
                        error_code="STALE_TARGET",
                        error_detail="等待恢复残留门铃期间目标终端已退出。",
                        clear_unsubmitted=True,
                    )
                else:
                    self.bus.clear_unsubmitted_doorbell(msg_id)
                with self._lock:
                    self._queue_runtime.pop(msg_id, None)
                self._bump()
                return {"outcome": "target_gone"}

            wpid = int(live_inst.get("wrap_pid") or 0)
            started_ms = int(live_inst.get("started_at_ms") or 0)
            if u_meta.get("started_at_ms") and started_ms and int(u_meta["started_at_ms"]) != started_ms:
                if not ai_bus.is_settled_record(latest_rec):
                    self.bus.update_delivery_state(
                        msg_id,
                        status="failed",
                        error_code="STALE_ENDPOINT",
                        error_detail="目标终端已被新实例替换，停止自动提交旧残留门铃。",
                        clear_unsubmitted=True,
                    )
                else:
                    self.bus.clear_unsubmitted_doorbell(msg_id)
                with self._lock:
                    self._queue_runtime.pop(msg_id, None)
                self._bump()
                return {"outcome": "target_gone"}

            already_settled = ai_bus.is_settled_record(latest_rec)
            # 队列已超时过期：结算为 QUEUE_EXPIRED，绝不自动提交过期消息
            q_meta = latest_rec.get("queue") if isinstance(latest_rec.get("queue"), dict) else {}
            exp_at = float(q_meta.get("expires_at") or 0.0)
            if not already_settled and exp_at > 0.0 and float(self.clock()) >= exp_at:
                self.bus.update_delivery_state(
                    msg_id,
                    status="failed",
                    error_code="QUEUE_EXPIRED",
                    error_detail="残留门铃在等待恢复期间已超时过期，已停止自动提交。",
                )
                with self._lock:
                    self._queue_runtime.pop(msg_id, None)
                already_settled = True

            if self.bus.is_halted():
                return {"outcome": "halted", "reason": "全部 AI 通信已暂停（急停），未自动提交残留门铃。"}

            ag = normalize_agent_id(live_inst.get("agent") or "agy")
            sock_p = str(live_inst.get("pty_bus_socket") or "")
            if wpid <= 1 or not sock_p:
                return {
                    "outcome": "cannot_auto_submit",
                    "code": "AUTO_SUBMIT_UNAVAILABLE",
                    "reason": "该终端未接入内层 PTY 总线，后台无法自动补发回车，请到目标终端检查后手动按回车或清空。",
                }

            insp = pty_bus.call_wrap_pty_bus(sock_p, engine.STATE_ROOT, wpid, "inspect", timeout=1.5)
            if insp is None or not insp.get("ok"):
                return {"outcome": "inspect_failed", "reason": "暂时无法读取目标终端画面。"}

            scr_pty = str(insp.get("screen") or "")
            no_draft_recov = compute_no_draft_possible(live_inst, insp)
            box_state, box_lines = extract_prompt_input_text(
                scr_pty,
                ag,
                self.idle_prompts,
                no_draft_possible=no_draft_recov,
            )
            if box_state == "EMPTY":
                # 输入框已空（用户手动提交或清空）：单次原子结算 SEND_RESULT_UNKNOWN 并清残留，消除崩溃重投窗口
                if not already_settled:
                    self.bus.update_delivery_state(
                        msg_id,
                        status="failed",
                        channel=str(u_meta.get("channel") or "wrap_pty_bus"),
                        error_code="SEND_RESULT_UNKNOWN",
                        error_detail="残留门铃已从目标输入框消失（可能已被手动提交或清空），为避免重复发送不再重投。",
                        clear_unsubmitted=True,
                    )
                    with self._lock:
                        self._queue_runtime.pop(msg_id, None)
                else:
                    self.bus.clear_unsubmitted_doorbell(msg_id)
                self._bump()
                return {"outcome": "already_cleared"}

            # 已经结算的消息绝不再自动提交回车，仅在上面监控输入框清空后撤销界面告警
            if already_settled:
                return {"outcome": "settled_monitoring", "reason": str(u_meta.get("stuck_reason") or latest_rec.get("error_detail") or "")}

            # 若此前 submit_enter 超时无法确认结果，严禁后续巡检再次补发回车（Codex P1-5 / v3 P1-3）
            with self._lock:
                mem_unknown = msg_id in self._enter_unknown_mem
            if u_meta.get("enter_result_unknown") or mem_unknown:
                return {
                    "outcome": "cannot_auto_submit",
                    "code": "SEND_RESULT_UNKNOWN",
                    "reason": "此前补发回车响应超时无法确认是否已生效，按防重原则不再自动按键，请手动核对。",
                }

            access = self._access()
            if access["mode"] not in ("same_project_send", "all_agent_bus"):
                return {"outcome": "disabled", "reason": "AI 发送权限已关闭，未自动提交残留门铃。"}

            # 复核同会话、同子进程、同会话纪元与项目/权限策略（绝不空基线放行，不回退旧缓存；Codex v4 P1-2）
            exp_cpid = int(u_meta.get("expected_child_pid") or 0)
            exp_cstart = int(u_meta.get("expected_child_start") or 0)
            live_cpid = int(live_inst.get("child_pid") or 0)
            if exp_cpid > 1 and (live_cpid != exp_cpid or not self.pid_alive(exp_cpid) or (exp_cstart > 0 and int(self.proc_start_reader(exp_cpid) or 0) != exp_cstart)):
                self.bus.update_delivery_state(
                    msg_id,
                    status="failed",
                    error_code="STALE_ENDPOINT",
                    error_detail="目标 AI 子进程已更换或退出，停止自动提交残留门铃。",
                    clear_unsubmitted=True,
                )
                with self._lock:
                    self._queue_runtime.pop(msg_id, None)
                return {"outcome": "target_gone"}
            exp_epoch = str(u_meta.get("expected_epoch") or "")
            live_epoch = str(live_inst.get("conversation_epoch") or self.bus.make_conversation_epoch(live_inst) or "")
            if exp_epoch != live_epoch:
                self.bus.update_delivery_state(
                    msg_id,
                    status="failed",
                    error_code="STALE_ENDPOINT",
                    error_detail="目标终端会话纪元已变化，停止自动提交残留门铃。",
                    clear_unsubmitted=True,
                )
                with self._lock:
                    self._queue_runtime.pop(msg_id, None)
                return {"outcome": "target_gone"}
            exp_cid = str(u_meta.get("expected_cid") or "")
            live_cid = str(self.cid_reader(live_inst) or "")
            if exp_cid:
                if not live_cid:
                    return {"outcome": "waiting_screen", "reason": "暂时无法读取目标当前会话编号，按安全原则暂不自动按回车。"}
                if live_cid != exp_cid:
                    self.bus.update_delivery_state(
                        msg_id,
                        status="failed",
                        error_code="STALE_ENDPOINT",
                        error_detail="目标终端已切换对话，停止自动提交残留门铃。",
                        clear_unsubmitted=True,
                    )
                    with self._lock:
                        self._queue_runtime.pop(msg_id, None)
                    return {"outcome": "target_gone"}
            else:
                if live_cid:
                    self.bus.update_delivery_state(
                        msg_id,
                        status="failed",
                        error_code="STALE_ENDPOINT",
                        error_detail="目标终端已开启新会话，停止自动提交旧残留门铃。",
                        clear_unsubmitted=True,
                    )
                    with self._lock:
                        self._queue_runtime.pop(msg_id, None)
                    return {"outcome": "target_gone"}
                if ag in ("agy", "claude", "codex"):
                    return {"outcome": "waiting_screen", "reason": "缺少可校验的实时会话编号基线，按安全原则暂不自动按回车。"}
            caller_snap = u_meta.get("caller_snapshot") if isinstance(u_meta.get("caller_snapshot"), dict) else {}
            if caller_snap:
                try:
                    self._enforce_target_policy(caller_snap, live_inst, access, self._raw_instances())
                except GatewayError as exc:
                    self.bus.update_delivery_state(
                        msg_id,
                        status="failed",
                        error_code=exc.code,
                        error_detail=exc.message,
                        clear_unsubmitted=True,
                    )
                    with self._lock:
                        self._queue_runtime.pop(msg_id, None)
                    return {"outcome": "disabled", "reason": exc.message}

            if str(live_inst.get("state") or "") == "bare_shell" or insp.get("paused") or not insp.get("is_agent_foreground"):
                return {"outcome": "waiting_fg", "reason": str(insp.get("fg_reason") or "目标前台不是 AI 会话。")}

            elapsed = max(0.0, float(self.clock()) - float(u_meta.get("written_wall") or self.clock()))
            human_idle_raw = insp.get("human_idle_sec")
            if not isinstance(human_idle_raw, (int, float)):
                return {"outcome": "blocked_human", "reason": "无法确认写入门铃后是否有人敲键，按安全原则不自动按回车。"}
            min_required_idle = elapsed + 0.3
            if float(human_idle_raw) < min_required_idle:
                return {"outcome": "blocked_human", "reason": "写入门铃后检测到用户敲过键，拒绝自动按回车。"}

            if box_state != "TEXT":
                return {"outcome": "waiting_screen", "reason": "目标画面处于审批、忙碌或无法确认状态，暂不自动按回车。"}
            allow_period = bool(u_meta.get("legacy_period_attempted"))
            if not _doorbell_exact_wrap_match(str(u_meta.get("doorbell") or ""), box_lines, allow_trailing_period=allow_period):
                return {"outcome": "blocked_modified", "reason": "目标输入框内容已与原门铃不一致（可能被手动修改），拒绝自动按回车。"}

            exp_seq = insp.get("output_seq") if isinstance(insp.get("output_seq"), int) else None
            ok_ent, ch_ent, code_ent, err_ent, _used_period = self._submit_enter_only_for_target(
                live_inst,
                min_human_idle_sec=min_required_idle,
                expected_output_seq=exp_seq,
                msg_id=msg_id,
                legacy_period_already_attempted=allow_period,
                allow_legacy_period=True,
            )
            if not ok_ent:
                if code_ent in ("AUTO_SUBMIT_UNAVAILABLE", "LEGACY_PERIOD_FAILED", "LEGACY_PERIOD_EXHAUSTED", "SEND_RESULT_UNKNOWN"):
                    return {"outcome": "cannot_auto_submit", "code": code_ent, "reason": err_ent}
                return {"outcome": "submit_failed", "code": code_ent, "reason": err_ent}

            # 仍在 _target_inflight 锁内，单次原子提交 delivered 并清除 unsubmitted_doorbell，消除重启重投窗口（Codex P1-3）
            ctx = u_meta.get("commit_ctx") if isinstance(u_meta.get("commit_ctx"), dict) else {}
            self._commit_delivered_message(
                msg_id=msg_id,
                thread_id=str(ctx.get("thread_id") or latest_rec.get("thread_id") or ""),
                hop=int(ctx.get("hop") or latest_rec.get("hop") or 1),
                max_hops=int(ctx.get("max_hops") or latest_rec.get("max_hops") or ai_bus.DEFAULT_MAX_HOPS),
                caller_pub=dict(ctx.get("caller_pub") or latest_rec.get("sender") or {}),
                target_inst=live_inst,
                target_pub=dict(ctx.get("target_pub") or latest_rec.get("target") or {}),
                clean_body=str(latest_rec.get("body") or ""),
                reason=str(ctx.get("reason") or ""),
                result={"channel": ch_ent, "cursor": ctx.get("cursor"), "reply_text": "", "reply_source": ""},
                access=access,
                clear_unsubmitted=True,
            )
            with self._lock:
                self._queue_runtime.pop(msg_id, None)
            self._bump()
            self._log("ok", "已自动提交残留门铃", f"#{u_meta.get('keep_id') or wpid}｜#{msg_id}（{ch_ent} · 未重复写入正文）")
            return {"outcome": "submitted", "channel": ch_ent, "meta": u_meta, "rec": latest_rec}
        finally:
            with self._lock:
                self._target_inflight.discard(tgt_lock_key)

    def _notify_unsubmitted_stuck(self, msg_id: str, reason: str) -> None:
        rec = self.bus.get_message(msg_id)
        if rec is None or not isinstance(rec.get("unsubmitted_doorbell"), dict):
            return
        u_meta = dict(rec["unsubmitted_doorbell"])
        keep_lbl = str(u_meta.get("keep_id") or u_meta.get("wrap_pid") or "目标终端")
        detail = (
            f"门铃文字已写入 #{keep_lbl} 输入框但未能自动提交回车（{reason}），"
            f"终端可能被残留文字阻塞；请到 #{keep_lbl} 核对后按回车或清空输入框。"
        )
        # 单次原子落盘：同步标记 stuck_notified=True 与结算 UNSUBMITTED_DOORBELL_STUCK，消除崩溃漏结算窗口（Codex v3 P2-1）
        should_notify, settled_changed = self.bus.mark_unsubmitted_stuck(
            msg_id,
            reason=reason,
            detail=detail,
            channel=str(u_meta.get("channel") or "wrap_pty_bus"),
        )
        if settled_changed:
            with self._lock:
                self._queue_runtime.pop(msg_id, None)
        if should_notify:
            self._log("warn", f"#{keep_lbl} 门铃未提交卡住", f"#{msg_id}：{detail}")
            try:
                self.notify_fn("ShellKeep：终端门铃未提交", f"#{keep_lbl} 输入框有未提交门铃已卡住，请检查后按回车或清空。")
            except Exception:
                pass
        if should_notify or settled_changed:
            target_ep = str(u_meta.get("endpoint_id") or (rec.get("target") or {}).get("endpoint_id") or "")
            if target_ep:
                for q_rec in self.bus.list_queued_records():
                    q_mid = str(q_rec.get("msg_id") or "")
                    q_ep = str((q_rec.get("queue") or {}).get("target_endpoint_id") or (q_rec.get("target") or {}).get("endpoint_id") or "")
                    if q_ep == target_ep and q_mid != msg_id:
                        self.bus.update_delivery_state(
                            q_mid,
                            status="failed",
                            error_code="UNSUBMITTED_DOORBELL_STUCK",
                            error_detail=f"目标 #{keep_lbl} 输入框存在未提交的残留门铃（#{msg_id}）未能自动恢复，为避免静默等到过期已中止排队：{reason}",
                        )
                        with self._lock:
                            self._queue_runtime.pop(q_mid, None)
            self._bump()

    def _handle_unsubmitted_doorbells_tick(self) -> float | None:
        """巡检所有持久化残留门铃：满足安全门禁立即提交；句号兜底失败或超过 1 分钟未恢复立即告警并结算回执。"""
        unsub_recs = self.bus.list_unsubmitted_doorbell_records()
        if not unsub_recs:
            return None
        insts = self._raw_instances()
        by_key = {self._unsubmitted_target_key(i): i for i in insts}
        by_ep = {str(i.get("endpoint_id") or ""): i for i in insts if i.get("endpoint_id")}
        now_w = float(self.clock())
        stuck_limit = max(0.05, float(getattr(self, "unsubmitted_stuck_sec", 60.0)))
        next_wake: float | None = None

        for rec in unsub_recs:
            msg_id = str(rec.get("msg_id") or "")
            u_meta = rec.get("unsubmitted_doorbell") if isinstance(rec.get("unsubmitted_doorbell"), dict) else {}
            tkey = str(u_meta.get("target_key") or "")
            ep = str(u_meta.get("endpoint_id") or (rec.get("target") or {}).get("endpoint_id") or "")
            live_inst = by_key.get(tkey) or (by_ep.get(ep) if ep else None)
            res = self._try_recover_unsubmitted_doorbell(rec, live_inst)
            outcome = str(res.get("outcome") or "")
            if outcome in ("submitted", "none", "target_gone", "already_read", "already_cleared"):
                continue
            if outcome == "settled_monitoring":
                next_wake = 10.0 if next_wake is None else min(next_wake, 10.0)
                continue

            elapsed = max(0.0, now_w - float(u_meta.get("written_wall") or now_w))
            reason_s = str(res.get("reason") or u_meta.get("initial_error") or "残留门铃尚未提交")
            # 旧版句号兜底失败、回车超时无法确认（不再重试）或超过 1 分钟未恢复 -> 立刻告警
            immediate_alert = outcome == "cannot_auto_submit" and str(res.get("code") or "") in (
                "LEGACY_PERIOD_FAILED", "LEGACY_PERIOD_EXHAUSTED", "SEND_RESULT_UNKNOWN",
            )
            if immediate_alert or elapsed >= stuck_limit:
                self._notify_unsubmitted_stuck(msg_id, reason_s)
                next_wake = 10.0 if next_wake is None else min(next_wake, 10.0)
            else:
                wait_s = min(2.0, max(0.2, stuck_limit - elapsed))
                next_wake = wait_s if next_wake is None else min(next_wake, wait_s)
        return next_wake

    def _config(self) -> dict[str, Any]:
        try:
            return self.config_loader() or {}
        except Exception:
            return {}

    def _access(self) -> dict[str, Any]:
        return ui_config.normalize_ai_access(self._config().get("ai_access"))

    @staticmethod
    def _capture_real(sid: str) -> str | None:
        cli = engine.resolve_ighostvt_cli_bin()
        if not cli or not re.fullmatch(r"\d{1,8}", sid or ""):
            return None
        try:
            proc = subprocess.run([cli, "capture", sid], capture_output=True, text=True, timeout=3, check=False)
        except (OSError, subprocess.SubprocessError):
            return None
        return proc.stdout if proc.returncode == 0 else None

    @staticmethod
    def _send_real(sid: str, payload: str) -> bool:
        cli = engine.resolve_ighostvt_cli_bin()
        if not cli or not re.fullmatch(r"\d{1,8}", sid or ""):
            return False
        try:
            proc = subprocess.run(
                [cli, "send", sid, "text", payload, "key", "Enter"],
                capture_output=True,
                text=True,
                timeout=4,
                check=False,
            )
        except (OSError, subprocess.SubprocessError):
            return False
        return proc.returncode == 0

    @staticmethod
    def _live_cid(inst: dict[str, Any]) -> str:
        """实时读取目标会话 ID：不走 12 秒缓存，按实例启动时间戳过滤历史旧会话文件，读不到返回空串。"""
        cpid = int(inst.get("child_pid") or 0)
        if cpid <= 1:
            return ""
        started_sec = float(inst.get("started_at_ms") or 0) / 1000.0
        try:
            cid = engine.detect_conversation_id(
                cpid,
                inst.get("argv") or [],
                agent=normalize_agent_id(inst.get("agent") or "agy"),
                cwd=inst.get("cwd"),
                started_after=started_sec,
            )
        except Exception:
            cid = None
        return str(cid or "")

    @staticmethod
    def _live_activity(inst: dict[str, Any], cid: str) -> dict[str, Any]:
        ag = normalize_agent_id(inst.get("agent") or "agy")
        try:
            return get_adapter(ag).detect_activity_detail(
                cid or None,
                child_pid=None,
                state=str(inst.get("state") or "running"),
                bypass_cache=True,
            )
        except Exception:
            return {"activity": "unknown", "idle_seconds": None, "turn_finished": None, "signal": "error"}

    @staticmethod
    def _live_inflight(inst: dict[str, Any], cid: str) -> dict[str, Any]:
        ag = normalize_agent_id(inst.get("agent") or "agy")
        cpid = int(inst.get("child_pid") or 0)
        if not cid:
            return {"blocking_busy": True, "uncertain": True, "reasons": ["no_conversation"]}
        try:
            info = get_adapter(ag).inspect_inflight_work(
                cid,
                child_pid=cpid if cpid > 1 else None,
                state=str(inst.get("state") or "running"),
                bypass_cache=True,
            )
            if isinstance(info, dict):
                return info
        except Exception:
            pass
        return {"blocking_busy": True, "uncertain": True, "reasons": ["inflight_probe_error"]}

    def _agent_has_idle_prompts(self, agent: str) -> bool:
        table = dict(DEFAULT_IDLE_PROMPTS)
        table.update(self.idle_prompts if self.idle_prompts is not None else _load_idle_prompt_overrides())
        return bool(table.get(normalize_agent_id(agent)))

    def get_gemini_app_bridge(self) -> Any:
        """取 Gemini.app 桥，首次使用时创建；离线降级或单测未注入时返回 None。"""
        if self.offline:
            return None
        with self._lock:
            if self.gemini_app_bridge is None and (self.instances_loader is None or os.environ.get(gemini_app_bridge.DRIVER_ENV)):
                self.gemini_app_bridge = gemini_app_bridge.GeminiAppBridge(self)
            return self.gemini_app_bridge

    def _gemini_app_node(self, access: dict[str, Any], halted: bool) -> dict[str, Any] | None:
        if access["mode"] == "off":
            return None
        bridge = self.get_gemini_app_bridge()
        if bridge is None:
            return None
        try:
            return bridge.terminal_node(access, halted)
        except Exception as exc:
            # 虚拟终端探测出错不能拖垮真实终端列表
            self._log("warn", "读取 Gemini.app 状态失败", f"{type(exc).__name__}: {exc}"[:200])
            return None

    # ---------- 终端快照 ----------
    def _raw_instances(self) -> list[dict[str, Any]]:
        if self.instances_loader is not None:
            return [dict(x) for x in self.instances_loader()]
        return engine.load_live_instances(cleanup_stale=False, refresh_cid=False, agent=None)

    def snapshot_terminals(self, *, with_activity: bool = True) -> list[dict[str, Any]]:
        insts = self._raw_instances()
        enrich_terminal_identities(insts, readonly=self.offline)
        cfg = self._config()
        access = ui_config.normalize_ai_access(cfg.get("ai_access"))
        for inst in insts:
            # 实例文件还没记下会话 ID 时实时补读一次，备注和活动状态才能对上
            if not inst.get("last_conversation_id") and int(inst.get("child_pid") or 0) > 1:
                try:
                    fresh = self.cid_reader(inst)
                except Exception:
                    fresh = ""
                if fresh:
                    inst["last_conversation_id"] = fresh
            try:
                ov = ui_config.get_override_for_session(cfg, inst.get("last_conversation_id"), inst.get("cwd"))
            except Exception:
                ov = {}
            inst["note"] = clean_display_text(ov.get("note") or inst.get("note") or "", 60)
        if with_activity:
            graph = engine._LAST_PROC_GRAPH or None
            custom_reader = self.activity_reader != self._live_activity
            allow_host_probe = self.instances_loader is None
            for inst in insts:
                if custom_reader:
                    cid_i = str(inst.get("last_conversation_id") or "")
                    detail_i = self.activity_reader(inst, cid_i) or {}
                    inst["activity"] = detail_i.get("activity") or "unknown"
                    inst["idle_seconds"] = detail_i.get("idle_seconds")
                    inst["turn_finished"] = detail_i.get("turn_finished")
                    inst["activity_signal"] = detail_i.get("signal") or ""
                    if detail_i.get("hint"):
                        inst["activity_hint"] = str(detail_i["hint"])
                else:
                    attach_activity(
                        inst,
                        proc_graph=graph,
                        reconcile_screen=True,
                        allow_host_probe=allow_host_probe,
                        idle_prompts=self.idle_prompts,
                    )
        if self.instances_loader is None or os.environ.get("AGUX_AI_ENDPOINTS_FILE"):
            insts = self.bus.merge_with_agux_endpoints(insts)
        else:
            for inst in insts:
                inst.setdefault("endpoint_id", self.bus.make_shellkeep_endpoint_id(inst))
                inst.setdefault("owner_bus", "agux" if str(inst.get("app") or "").strip().lower() == "agux" else "shellkeep")
                inst.setdefault("node_kind", "agux_terminal" if inst["owner_bus"] == "agux" else "external_terminal")
                inst.setdefault("conversation_epoch", self.bus.make_conversation_epoch(inst))
        halted = self.bus.is_halted()
        blocked_set = {str(x).strip().lower() for x in (access.get("blocked_projects") or []) if str(x).strip()}
        legacy_mock_send = self.send_fn != self._send_real
        for inst in insts:
            caps = inst.get("capabilities") or engine.get_terminal_capabilities(inst.get("app"))
            if inst.get("owner_bus") == "agux" and inst.get("_agux_transport"):
                has_drv = True
            elif legacy_mock_send and access["mode"] == "same_project_send":
                has_drv = caps.get("send") == "guarded"
            else:
                has_drv = pty_bus.has_live_send_driver(inst, engine.STATE_ROOT) or (caps.get("send") == "guarded")
            inst["has_live_driver"] = has_drv
            p_key_l = str(inst.get("project_key") or "").lower()
            p_disp_l = str(inst.get("project_display") or "").lower()
            is_blocked = bool(blocked_set and (p_key_l in blocked_set or p_disp_l in blocked_set))
            inst["project_blocked"] = is_blocked
            inst["can_send"] = bool(
                not self.offline
                and not halted
                and not is_blocked
                and has_drv
                and inst.get("state") == "running"
                and is_instance_activity_sendable(inst)
                and access["mode"] in ("same_project_send", "all_agent_bus")
                and (inst.get("owner_bus") == "agux" or self._agent_has_idle_prompts(inst.get("agent") or "agy"))
            )
        if not self.offline and self.instances_loader is None:
            self.bus.export_shellkeep_endpoints(insts)
        # 放在导出之后：#G1 只在 ShellKeep 内寻址，不写进给 Agux 的联邦目录
        gemini_node = self._gemini_app_node(access, halted)
        if gemini_node is not None:
            insts.append(gemini_node)
        return insts

    # ---------- 调用方身份 ----------
    def _live_project(self, live_cwd: str, insts: list[dict[str, Any]]) -> dict[str, Any]:
        """实时 cwd 归属：对全部已知项目根做全局最长前缀匹配（不偏向调用方自己的项目），
        非 TCC 目录再用文件系统规则复核一次（识别未受管的嵌套独立项目）。"""
        known = [i for i in insts if i.get("project_key") and i.get("project_root") and i.get("project_key") != "project_unknown"]
        hit = engine.match_project_by_known_roots(live_cwd, known)
        if not engine.is_tcc_protected_user_path(live_cwd):
            fs_id = engine.normalize_project_identity(live_cwd)
            if not fs_id.get("project_unknown") and (hit is None or fs_id.get("project_key") != hit.get("project_key")):
                # 文件系统判出的项目根比已知根更深（嵌套独立项目）时以它为准
                fs_root = engine._canon_path_str(str(fs_id.get("project_root") or ""))
                hit_root = engine._canon_path_str(str((hit or {}).get("project_root") or ""))
                if hit is None or len(fs_root) >= len(hit_root):
                    return fs_id
        if hit is not None:
            return hit
        return engine.normalize_project_identity(live_cwd, allow_fs=not engine.is_tcc_protected_user_path(live_cwd))

    def resolve_caller_identity(
        self,
        caller_pid: int | None = None,
        caller_env: dict[str, str] | None = None,
        instances: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        """优先沿 caller_pid 的父进程链找所属 wrap（子智能体继承了父终端的环境变量也骗不过进程树），
        命中后再核对 wrap 进程的系统启动时间（防 PID 复用冒名）；只有进程链命中且实时 cwd 仍在 wrap 的项目内才算 verified。
        发送授权以已验证 wrap 的项目身份为准，实时 cwd 落到其他项目或无法归属时一律降为未验证。"""
        insts = instances if instances is not None else self.snapshot_terminals(with_activity=False)
        by_pid = {int(i.get("wrap_pid") or 0): i for i in insts if int(i.get("wrap_pid") or 0) > 1}
        env = {
            k: str(v)
            for k, v in (caller_env or {}).items()
            if isinstance(k, str) and (k.startswith("SHELLKEEP_") or k.startswith("AGUX_"))
        }
        env_wrap = env.get("SHELLKEEP_WRAP_ID", "")
        matched: dict[str, Any] | None = None
        verified = False
        wrap_chain_verified = False
        env_mismatch = False
        pid_reused = False
        if caller_pid and int(caller_pid) > 1:
            graph = None
            try:
                graph = self.proc_graph_loader()
            except Exception:
                graph = None
            for pid_a in ancestor_chain(int(caller_pid), graph):
                if pid_a not in by_pid:
                    continue
                cand = by_pid[pid_a]
                inst_ms = int(cand.get("started_at_ms") or 0)
                try:
                    sys_ms = int(self.proc_start_reader(pid_a) or 0)
                except Exception:
                    sys_ms = 0
                if inst_ms > 0 and sys_ms > 0 and (sys_ms - inst_ms) > WRAP_START_TOLERANCE_MS:
                    # 仅内核启动时间明显晚于登记时间才可能是 PID 复用；若 cmdline 确认仍是 ShellKeep wrap 则放行
                    if not engine.is_live_shellkeep_wrap_pid(pid_a, expected_child_pid=int(cand.get("child_pid") or 0)):
                        pid_reused = True
                        continue
                matched = cand
                verified = True
                wrap_chain_verified = True
                break
            if matched is not None and env_wrap:
                env_mismatch = env_wrap != f"{matched.get('wrap_pid')}:{matched.get('started_at_ms')}"
            # Codex v0.180+ 通过后台共享 `codex app-server --managed-daemon` 为每个工作目录拉起独立的 `shellkeep mcp` 子进程：
            # 当内核父进程链正面确认祖先是 `codex app-server`，且对端内核实时 cwd 在当前受管 Codex 实例中唯一匹配时，认证为该 Codex 终端
            if matched is None:
                chain_anc = ancestor_chain(int(caller_pid), graph)
                if any(_is_codex_app_server_pid(pa) for pa in chain_anc[1:]):
                    try:
                        app_srv_cwd = _norm_darwin_tmp_path(self.cwd_reader(int(caller_pid)) or "")
                    except Exception:
                        app_srv_cwd = ""
                    if app_srv_cwd:
                        codex_hits = [
                            i
                            for i in insts
                            if normalize_agent_id(i.get("agent") or "") == "codex"
                            and i.get("state") == "running"
                            and _norm_darwin_tmp_path(str(i.get("cwd") or "")) == app_srv_cwd
                        ]
                        if len(codex_hits) == 1:
                            matched = codex_hits[0]
                            verified = True
                            wrap_chain_verified = True
        if matched is None and env_wrap:
            pid_s, _, ms_s = env_wrap.partition(":")
            cand = by_pid.get(int(pid_s)) if pid_s.isdigit() else None
            if cand is not None and str(cand.get("started_at_ms") or "") == ms_s:
                matched = cand
        # 支持未套 wrap 的 Agux 内部终端：仅当对端 caller_pid 的真实内核控制终端（TTY）命中实例时才标记 verified，绝不轻信环境变量自报
        if matched is None:
            real_caller_tty = _kernel_tty_of_pid(int(caller_pid)) if (caller_pid and int(caller_pid) > 1) else ""
            if real_caller_tty:
                matched = next(
                    (
                        i for i in insts
                        if pty_bus.normalize_tty(str(i.get("tty") or "")) == real_caller_tty
                        or pty_bus.normalize_tty(str(i.get("inner_tty") or "")) == real_caller_tty
                    ),
                    None,
                )
                if matched is not None:
                    verified = True
                    wrap_chain_verified = True
            if matched is None:
                # 仅作只读 whoami 展示线索（verified 保持 False，无法发送/偷看/代答任何消息）
                env_surf = env.get("AGUX_SURFACE_ID") or ""
                env_tty = pty_bus.normalize_tty(env.get("SHELLKEEP_TTY") or "")
                if env_surf:
                    matched = next((i for i in insts if str(i.get("surface_id") or "") == env_surf), None)
                if matched is None and env_tty:
                    matched = next(
                        (i for i in insts if pty_bus.normalize_tty(str(i.get("tty") or "")) == env_tty or pty_bus.normalize_tty(str(i.get("inner_tty") or "")) == env_tty),
                        None,
                    )
        if matched is None:
            # 受管终端未命中时，检查内核祖先进程是否属于本机已安装桌面 AI 客户端（如 Claude.app / Cursor.app）
            # 绝不对已命中受管终端但项目不匹配的调用方降级为外部身份
            if caller_pid and int(caller_pid) > 1:
                try:
                    g_gui = self.proc_graph_loader()
                except Exception:
                    g_gui = None
                gui_hit = _detect_local_gui_mcp_client(int(caller_pid), g_gui)
                if gui_hit is not None:
                    ckey, cname = gui_hit
                    record_client_seen(ckey, client_name=cname, transport="stdio", pid=int(caller_pid), offline=self.offline)
                    ext_p = make_external_principal(
                        kind="local_mcp_client",
                        principal_id=ckey,
                        display_label=cname,
                        transport="stdio",
                        client_key=ckey,
                    )
                    ext_p["caller_pid"] = int(caller_pid)
                    return ext_p
            return {"known": False, "verified": False, "caller_pid": caller_pid or 0, "pid_reused": pid_reused}
        wrap_key = str(matched.get("project_key") or "") or "project_unknown"
        project = {
            "project_key": wrap_key,
            "project_display": matched.get("project_display") or "",
            "worktree_branch": matched.get("worktree_branch") or "",
        }
        live_cwd = ""
        project_mismatch = False
        live_project_display = ""
        if caller_pid and verified and int(matched.get("wrap_pid") or 0) > 1:
            try:
                live_cwd = self.cwd_reader(int(caller_pid)) or ""
            except Exception:
                live_cwd = ""
            if not live_cwd:
                # 读不到调用方实时 cwd：无法正面确认项目归属，降为未知项目（发送会被拒）
                project["project_key"] = "project_unknown"
            elif wrap_key != "project_unknown":
                live_proj = self._live_project(live_cwd, insts)
                live_key = str(live_proj.get("project_key") or "project_unknown")
                if live_key != wrap_key:
                    verified = False
                    project_mismatch = True
                    live_project_display = clean_display_text(live_proj.get("project_display") or "")
                elif live_proj.get("worktree_branch"):
                    project["worktree_branch"] = live_proj.get("worktree_branch")
        ep_id = str(matched.get("endpoint_id") or self.bus.make_shellkeep_endpoint_id(matched))
        short_id = str(matched.get("keep_id") or matched.get("agux_short_id") or matched.get("terminal_id") or "")
        wpid_m = int(matched.get("wrap_pid") or 0)
        wrap_id_s = f"{wpid_m}:{matched.get('started_at_ms')}" if wpid_m > 1 else ep_id
        return {
            "known": True,
            "verified": verified,
            "wrap_chain_verified": wrap_chain_verified,
            "env_mismatch": env_mismatch,
            "project_mismatch": project_mismatch,
            "live_project_display": live_project_display,
            "caller_pid": int(caller_pid or 0),
            "wrap_pid": wpid_m,
            "started_at_ms": int(matched.get("started_at_ms") or 0),
            "wrap_id": wrap_id_s,
            "endpoint_id": ep_id,
            "owner_bus": str(matched.get("owner_bus") or "shellkeep"),
            "keep_id": str(matched.get("keep_id") or ""),
            "short_id": short_id,
            "agent": normalize_agent_id(matched.get("agent") or "agy"),
            "project_key": project["project_key"],
            "project_display": clean_display_text(project["project_display"]),
            "worktree_branch": clean_display_text(project["worktree_branch"]),
            "cwd": live_cwd or str(matched.get("cwd") or ""),
            "tty": str(matched.get("tty") or ""),
            "inner_tty": str(matched.get("inner_tty") or ""),
            "terminal_label": str(matched.get("terminal_label") or ""),
            "_agux_transport": matched.get("_agux_transport"),
        }

    @staticmethod
    def _is_external_caller(caller: dict[str, Any] | None) -> bool:
        c = caller or {}
        return bool(c.get("is_external") or str(c.get("principal_kind") or "") in EXTERNAL_PRINCIPAL_KINDS)

    @staticmethod
    def _is_strict_external_caller(caller: dict[str, Any] | None) -> bool:
        c = caller or {}
        if str(c.get("principal_kind") or "") in STRICT_EXTERNAL_PRINCIPAL_KINDS:
            return True
        # Gemini.app 虽在本机，但背后是云端对话，与文件夹桥接同样只能接触已放行的项目
        return bool(c.get("principal_kind") == "local_mcp_client" and c.get("client_key") == "gemini_desktop")

    @staticmethod
    def _is_danger_target_inst(inst: dict[str, Any]) -> bool:
        if str(inst.get("effective_risk") or "").lower() == "danger":
            return True
        cmd = str(inst.get("resume_command") or "")
        if "--dangerously-skip-permissions" in cmd:
            return True
        argv = inst.get("argv")
        if isinstance(argv, list) and any(str(a) == "--dangerously-skip-permissions" for a in argv):
            return True
        return False

    def _effective_external_allowed_projects(self, caller: dict[str, Any], access: dict[str, Any]) -> set[str]:
        cfg_allow = {str(x).strip().lower() for x in (access.get("external_allowed_projects") or []) if str(x).strip()}
        if "allowed_projects" in caller and isinstance(caller.get("allowed_projects"), list):
            caller_allow = {str(x).strip().lower() for x in caller["allowed_projects"] if str(x).strip()}
            if not cfg_allow:
                return set()
            return cfg_allow & caller_allow
        return cfg_allow

    def _project_visible_for_caller(self, inst: dict[str, Any], caller: dict[str, Any], access: dict[str, Any]) -> bool:
        pk_l = str(inst.get("project_key") or "").lower()
        pd_l = str(inst.get("project_display") or "").lower()
        blocked_set = {str(x).strip().lower() for x in (access.get("blocked_projects") or []) if str(x).strip()}
        if blocked_set and (pk_l in blocked_set or pd_l in blocked_set):
            return False
        if self._is_strict_external_caller(caller):
            allowed = self._effective_external_allowed_projects(caller, access)
            if not allowed:
                return False
            return bool(pk_l in allowed or pd_l in allowed)
        return True

    def revoke_external_grants(self, *, principal_kind: str = "", grant_id: str = "") -> int:
        """撤销外部授权时同步清掉关联的已确认通信对与待审批暂扣消息。"""
        removed = 0
        with self._lock:
            for pair in list(self._confirmed_pairs):
                src_ep = str(pair[0] or "")
                if (principal_kind and src_ep.startswith(f"ext:{principal_kind}:")) or (not principal_kind and src_ep.startswith("ext:")):
                    self._confirmed_pairs.discard(pair)
                    removed += 1
            for cid, item in list(self._pending.items()):
                c_obj = item.get("caller") or {}
                c_kind = str(c_obj.get("principal_kind") or "")
                c_grant = str(c_obj.get("grant_id") or "")
                match_k = (not principal_kind and c_kind in EXTERNAL_PRINCIPAL_KINDS) or (principal_kind and c_kind == principal_kind)
                match_g = (not grant_id) or (c_grant == grant_id)
                if match_k and match_g:
                    self._pending.pop(cid, None)
                    self._settle_confirm_locked(item, "GRANT_REVOKED", "外部客户端授权已撤销，消息未送出。")
                    removed += 1
        if removed:
            self._bump()
        self.bus.flush_settlements()
        return removed

    @staticmethod
    def public_caller(caller: dict[str, Any]) -> dict[str, Any]:
        if not caller.get("known"):
            return {"known": False, "verified": False}
        out = {
            "known": True,
            "verified": bool(caller.get("verified")),
            "principal_kind": str(caller.get("principal_kind") or "managed_terminal"),
            "keep_id": caller.get("keep_id"),
            "agent": caller.get("agent"),
            "project": caller.get("project_display"),
            "project_key": caller.get("project_key"),
            "worktree_branch": caller.get("worktree_branch"),
            "terminal": caller.get("terminal_label"),
            "tty": caller.get("tty"),
        }
        if caller.get("display_label"):
            out["label"] = caller.get("display_label")
        if caller.get("project_mismatch"):
            out["project_mismatch"] = True
            out["live_project"] = caller.get("live_project_display") or ""
        return out

    def is_screen_unrefreshed(self, inst: dict[str, Any]) -> bool:
        """两次自动重画仍未恢复时在列表与状态里标为「画面未刷新」（自然恢复 IDLE 后自动清除）。"""
        wpid = int(inst.get("wrap_pid") or 0)
        if wpid <= 1:
            return False
        redraw_key = f"{wpid}:{inst.get('started_at_ms')}"
        with self._lock:
            st = self._redraw_state.get(redraw_key)
            return bool(st and st.get("locked"))

    def enrich_ui_flags(self, inst: dict[str, Any]) -> None:
        """补充网关侧实时观测标签：两次重画未恢复的「画面未刷新」、以及真挂住 15 分钟的系统通知（绝不自动按 Esc）。"""
        if self.is_screen_unrefreshed(inst):
            inst["screen_unrefreshed"] = True
            if not inst.get("activity_hint"):
                inst["activity_hint"] = "画面未刷新（两次自动重画后仍未恢复），消息已保留排队等待，请看一眼目标终端。"
        else:
            inst.pop("screen_unrefreshed", None)
        wpid = int(inst.get("wrap_pid") or 0)
        skey = f"{wpid}:{inst.get('started_at_ms')}" if wpid > 1 else str(inst.get("endpoint_id") or "")
        if inst.get("suspected_stalled") and skey:
            should_alert = False
            with self._lock:
                if skey not in self._stalled_notified_keys:
                    self._stalled_notified_keys.add(skey)
                    should_alert = True
            if should_alert:
                keep_lbl = str(inst.get("keep_id") or inst.get("short_id") or wpid)
                hint_s = str(inst.get("activity_hint") or "前台生成中已静默超过 15 分钟，请看一眼目标终端。")
                self._log("warn", f"#{keep_lbl} 疑似停滞（15m+）", hint_s)
                try:
                    self.notify_fn(f"ShellKeep：#{keep_lbl} 疑似停滞", hint_s)
                except Exception:
                    pass
        elif skey:
            with self._lock:
                self._stalled_notified_keys.discard(skey)
        if inst.get("suspected_false_user_typing") and skey:
            should_alert_ft = False
            with self._lock:
                if skey not in self._false_typing_notified_keys:
                    self._false_typing_notified_keys.add(skey)
                    should_alert_ft = True
            if should_alert_ft:
                keep_lbl = str(inst.get("keep_id") or inst.get("short_id") or wpid)
                rule_lbl = str(inst.get("false_user_typing_rule") or "USER_TYPING")
                hint_ft = "输入框看起来是空的，但无法确认，消息先排队。请看一眼这个终端"
                self._log("warn", f"#{keep_lbl} 可能误判", hint_ft)
                self._record_audit({
                    "event": "suspected_false_user_typing",
                    "keep_id": keep_lbl,
                    "false_user_typing_rule": rule_lbl,
                    "false_user_typing_sec": inst.get("false_user_typing_sec"),
                })
                try:
                    self.notify_fn(f"ShellKeep：#{keep_lbl} 可能误判", hint_ft)
                except Exception:
                    pass
        elif skey:
            with self._lock:
                self._false_typing_notified_keys.discard(skey)
        if inst.get("has_unsent_draft") and skey:
            has_q = self._has_queued_message_for(inst)
            if has_q:
                should_alert_ud = False
                with self._lock:
                    if skey not in self._unsent_draft_notified_keys:
                        self._unsent_draft_notified_keys.add(skey)
                        should_alert_ud = True
                if should_alert_ud:
                    keep_lbl = str(inst.get("keep_id") or inst.get("short_id") or wpid)
                    rule_lbl = str(inst.get("false_user_typing_rule") or "USER_TYPING")
                    hint_ud = "输入框里有未发送的内容，消息先排队"
                    self._log("warn", f"#{keep_lbl} 有未发送内容", hint_ud)
                    self._record_audit({
                        "event": "has_unsent_draft_queued",
                        "keep_id": keep_lbl,
                        "false_user_typing_rule": rule_lbl,
                        "false_user_typing_sec": inst.get("false_user_typing_sec"),
                    })
                    try:
                        self.notify_fn(f"ShellKeep：#{keep_lbl} 有未发送内容", hint_ud)
                    except Exception:
                        pass
        elif skey:
            with self._lock:
                self._unsent_draft_notified_keys.discard(skey)

    def _has_unsubmitted_doorbell_for(self, inst: dict[str, Any]) -> bool:
        """检查目标终端当前是否存在网关记录的未提交残留门铃（新旧 wrap 均生效，阻断 no_draft_possible）。"""
        ep = str(inst.get("endpoint_id") or "").strip()
        tkey = self._unsubmitted_target_key(inst)
        try:
            u_recs = self.bus.list_unsubmitted_doorbell_records()
        except Exception:
            # 查询异常时严格 fail-closed，保守视作可能存在未提交残留门铃以禁用草稿豁免
            return True
        for u_rec in u_recs:
            u_meta = u_rec.get("unsubmitted_doorbell") if isinstance(u_rec.get("unsubmitted_doorbell"), dict) else {}
            if tkey and str(u_meta.get("target_key") or "") == tkey:
                return True
            u_ep = str(u_meta.get("endpoint_id") or (u_rec.get("target") or {}).get("endpoint_id") or "").strip()
            if ep and u_ep and u_ep == ep:
                return True
        return False

    def _has_queued_message_for(self, inst: dict[str, Any]) -> bool:
        """检查目标终端当前是否存在排队等待中的总线消息（用于「有未发送内容」仅在有消息排队时通知一次）。"""
        ep = str(inst.get("endpoint_id") or "").strip()
        keep_id = str(inst.get("keep_id") or "").strip().lstrip("#").upper()
        wpid = int(inst.get("wrap_pid") or 0)
        try:
            q_recs = self.bus.list_queued_records()
        except Exception:
            return False
        for q_rec in q_recs:
            q_meta = q_rec.get("queue") if isinstance(q_rec.get("queue"), dict) else {}
            t_meta = q_rec.get("target") if isinstance(q_rec.get("target"), dict) else {}
            q_ep = str(q_meta.get("target_endpoint_id") or t_meta.get("endpoint_id") or "").strip()
            if ep and q_ep and q_ep == ep:
                return True
            q_kid = str(t_meta.get("keep_id") or "").strip().lstrip("#").upper()
            if keep_id and q_kid and q_kid == keep_id:
                return True
            q_wpid = int(t_meta.get("wrap_pid") or 0)
            if wpid > 1 and q_wpid > 1 and q_wpid == wpid:
                return True
        return False

    def public_terminal(self, inst: dict[str, Any], caller: dict[str, Any] | None = None) -> dict[str, Any]:
        """给 AI 看的终端条目：只有定位信息与状态，不含屏幕、聊天、会话 ID。
        can_send 按「当前调用方 + 目标 + 当前权限模式」共同计算。"""
        caller = caller or {}
        access = self._access()
        mode = access["mode"]
        c_ep = str(caller.get("endpoint_id") or "")
        i_ep = str(inst.get("endpoint_id") or "")
        is_ext = self._is_external_caller(caller)
        is_strict_ext = self._is_strict_external_caller(caller)
        is_gemini = gemini_app_bridge.is_gemini_node(inst)
        is_self = bool(
            caller.get("known")
            and not is_ext
            and (
                (int(inst.get("wrap_pid") or 0) > 1 and int(inst.get("wrap_pid") or 0) == int(caller.get("wrap_pid") or 0))
                or (c_ep and i_ep and c_ep == i_ep)
            )
        ) or bool(is_gemini and self._is_self_inst(inst, caller))
        tgt_key = str(inst.get("project_key") or "")
        same = bool(caller.get("known") and not is_ext and tgt_key and tgt_key == caller.get("project_key"))
        blocked_set = {str(x).strip().lower() for x in (access.get("blocked_projects") or []) if str(x).strip()}
        caller_blocked = bool(
            not is_ext
            and blocked_set
            and (
                str(caller.get("project_key") or "").lower() in blocked_set
                or str(caller.get("project_display") or "").lower() in blocked_set
            )
        )
        caller_ok = bool(
            caller.get("known")
            and (
                caller.get("verified")
                or (mode == "all_agent_bus" and caller.get("wrap_chain_verified"))
            )
            and not caller_blocked
        )
        proj_visible = self._project_visible_for_caller(inst, caller, access)
        danger_blocked = bool(is_strict_ext and self._is_danger_target_inst(inst) and not access.get("external_allow_danger_targets"))
        if is_ext:
            scope_ok = bool(mode == "all_agent_bus" and proj_visible and not danger_blocked)
        else:
            scope_ok = True if mode == "all_agent_bus" else same
        is_window_closed = bool(inst.get("window_closed") or str(inst.get("state") or "") == "window_closed")
        can_send = bool(
            inst.get("can_send")
            and not is_window_closed
            and is_instance_activity_sendable(inst)
            and not self.offline
            and caller_ok
            and not is_self
            and scope_ok
            and tgt_key != "project_unknown"
        )
        raw_inst_ag = str(inst.get("agent") or "").strip().lower()
        pub_ag = "shell" if (raw_inst_ag in ("shell", "zsh", "bash", "fish", "none") or str(inst.get("state") or "") == "bare_shell") else _inst_agent(inst)
        out = {
            "endpoint_id": i_ep or self.bus.make_shellkeep_endpoint_id(inst),
            "owner_bus": str(inst.get("owner_bus") or "shellkeep"),
            "node_kind": str(inst.get("node_kind") or "external_terminal"),
            "keep_id": inst.get("keep_id") or "",
            "short_id": str(inst.get("keep_id") or inst.get("agux_short_id") or inst.get("terminal_id") or ""),
            "agent": pub_ag,
            "project": clean_display_text(inst.get("project_display") or ""),
            "project_key": tgt_key,
            "worktree_branch": clean_display_text(inst.get("worktree_branch") or ""),
            "terminal": inst.get("terminal_label") or "",
            "tty": inst.get("tty") or "",
            "state": "window_closed" if is_window_closed else (inst.get("state") or ""),
            "window_closed": is_window_closed,
            "activity": "window_closed" if is_window_closed else (inst.get("activity") or "unknown"),
            "idle_seconds": inst.get("idle_seconds"),
            "note": clean_display_text(inst.get("note") or "", 60),
            "can_send": can_send,
            "tag": "self" if is_self else ("same_project" if same else "other_project"),
        }
        if danger_blocked:
            out["danger_blocked_for_external"] = True
        if inst.get("activity_hint"):
            out["activity_hint"] = str(inst["activity_hint"])
        if inst.get("suspected_stalled"):
            out["suspected_stalled"] = True
            if isinstance(inst.get("stalled_quiet_sec"), (int, float)):
                out["stalled_quiet_sec"] = int(inst["stalled_quiet_sec"])
        if inst.get("suspected_false_user_typing"):
            out["suspected_false_user_typing"] = True
            out["false_user_typing_rule"] = str(inst.get("false_user_typing_rule") or "")
            if isinstance(inst.get("false_user_typing_sec"), (int, float)):
                out["false_user_typing_sec"] = int(inst["false_user_typing_sec"])
        if inst.get("has_unsent_draft"):
            out["has_unsent_draft"] = True
            out["false_user_typing_rule"] = str(inst.get("false_user_typing_rule") or "")
            if isinstance(inst.get("false_user_typing_sec"), (int, float)):
                out["false_user_typing_sec"] = int(inst["false_user_typing_sec"])
        if inst.get("screen_unrefreshed") or self.is_screen_unrefreshed(inst):
            out["screen_unrefreshed"] = True
            out.setdefault("activity_hint", "画面未刷新（两次自动重画后仍未恢复），消息已保留排队等待，请看一眼目标终端。")
        if inst.get("agux_short_id"):
            out["agux_short_id"] = str(inst["agux_short_id"])
        if is_gemini:
            out["aliases"] = list(inst.get("aliases") or [])
        return out

    def whoami(self, caller: dict[str, Any]) -> dict[str, Any]:
        access = self._access()
        if access["mode"] == "off":
            return _fail("AI_ACCESS_DISABLED", "ShellKeep 的 AI 接入已关闭，请让用户在控制台「设置 → AI 接入」中开启。")
        return {
            "ok": True,
            "mode": access["mode"],
            "bus_halted": self.bus.is_halted(),
            "caller": self.public_caller(caller),
        }

    def list_terminals(
        self,
        caller: dict[str, Any],
        scope: str = "current_project",
        project: str = "",
        agent: str = "",
        instances: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        access = self._access()
        if access["mode"] == "off":
            return _fail("AI_ACCESS_DISABLED", "ShellKeep 的 AI 接入已关闭，请让用户在控制台「设置 → AI 接入」中开启。")
        ag_filter = ""
        if str(agent or "").strip():
            ag_filter = _strict_agent(agent)
            if not ag_filter:
                return _fail("INVALID_AGENT", "agent 只能是 agy / claude / codex 等已知工具名。")
        insts = instances if instances is not None else self.snapshot_terminals()
        is_ext = self._is_external_caller(caller)
        is_strict_ext = self._is_strict_external_caller(caller)
        # 外部客户端没有「当前终端项目」，自动默认 scope=all（并严格按授权项目白名单过滤，不泄露未授权项目）
        want_all = True if is_ext else (str(scope or "") == "all")
        items: list[dict[str, Any]] = []
        other = 0
        blocked_hidden = 0
        blocked_set = {str(x).strip().lower() for x in (access.get("blocked_projects") or []) if str(x).strip()}
        proj_filter = str(project or "").strip().lower()
        for inst in insts:
            if (
                str(inst.get("state") or "") == "bare_shell"
                or str(inst.get("activity") or "") == "not_agent"
                or str(inst.get("agent") or "").strip().lower() in ("shell", "zsh", "bash", "fish", "none")
            ):
                continue
            same = bool(caller.get("known") and not is_ext and inst.get("project_key") == caller.get("project_key"))
            if not self._project_visible_for_caller(inst, caller, access):
                if not is_strict_ext and not same and blocked_set:
                    blocked_hidden += 1
                continue
            if not want_all and not same:
                # #G1 不是用户的另一个项目，不计入「其他项目」数量
                other += 0 if gemini_app_bridge.is_gemini_node(inst) else 1
                continue
            if ag_filter and _inst_agent(inst) != ag_filter:
                continue
            if proj_filter and proj_filter not in (
                str(inst.get("project_display") or "").lower(),
                str(inst.get("project_key") or "").lower(),
            ):
                continue
            items.append(self.public_terminal(inst, caller))
        res: dict[str, Any] = {
            "ok": True,
            "mode": access["mode"],
            "bus_halted": self.bus.is_halted(),
            "scope": "all" if want_all else "current_project",
            "caller": self.public_caller(caller),
            "terminals": items,
            "other_projects_count": other,
        }
        if blocked_hidden:
            res["blocked_projects_count"] = blocked_hidden
        if is_strict_ext and not self._effective_external_allowed_projects(caller, access):
            res["hint"] = "当前尚未在 ShellKeep「AI 接入中心 → 远程与桥接」勾选允许访问的项目，请先勾选项目后再重试。"
            res["recently_disconnected_count"] = 0
            return res
        try:
            from . import session_memory as _sm

            if want_all or caller.get("known"):
                p_filter = "" if want_all else str(caller.get("project_key") or "")
                mem_view = _sm.build_memory_view(
                    live_instances=[i for i in insts if not gemini_app_bridge.is_gemini_node(i)],
                    project_filter=p_filter,
                    agent_filter=ag_filter,
                    limit=20,
                )
                ext_allowed_set = self._effective_external_allowed_projects(caller, access) if is_strict_ext else None
                filtered_projs = []
                for p_obj in (mem_view.get("projects") or []):
                    pk_m = str(p_obj.get("project_key") or "").lower()
                    pd_m = str(p_obj.get("project_display") or "").lower()
                    if blocked_set and (pk_m in blocked_set or pd_m in blocked_set):
                        continue
                    if ext_allowed_set is not None and pk_m not in ext_allowed_set and pd_m not in ext_allowed_set:
                        continue
                    filtered_projs.append(p_obj)
                disc_count = sum(int(p.get("recoverable_count") or 0) for p in filtered_projs)
                res["recently_disconnected_count"] = disc_count
                if disc_count > 0:
                    now_ts = time.time()
                    disc_preview: list[dict[str, Any]] = []
                    for p_obj in filtered_projs:
                        for m_it in (p_obj.get("items") or [])[:5]:
                            ended_t = float(m_it.get("ended_at") or m_it.get("last_seen_at") or 0.0)
                            disc_preview.append({
                                "memory_ref": m_it.get("memory_id"),
                                "project": p_obj.get("project_display"),
                                "agent": m_it.get("agent"),
                                "note": m_it.get("note") or "",
                                "end_reason": m_it.get("end_reason"),
                                "is_unexpected": bool(m_it.get("is_unexpected")),
                                "ended_ago_seconds": max(0, int(now_ts - ended_t)) if ended_t > 0 else None,
                            })
                            if len(disc_preview) >= 5:
                                break
                        if len(disc_preview) >= 5:
                            break
                    res["disconnected_sessions"] = disc_preview
            else:
                res["recently_disconnected_count"] = 0
        except Exception:
            res["recently_disconnected_count"] = 0
        if not caller.get("known") and not want_all:
            res["hint"] = "无法确认你属于哪个受管终端，当前项目列表为空；可用 scope=all 查看全部（只读）。"
        return res

    # ---------- 目标解析 ----------
    def _is_self_inst(self, inst: dict[str, Any], caller: dict[str, Any]) -> bool:
        if not caller.get("known"):
            return False
        if gemini_app_bridge.is_gemini_node(inst) and caller.get("client_key") == "gemini_desktop":
            # Gemini.app 作为提问方时，#G1 就是它自己
            return True
        i_wp = int(inst.get("wrap_pid") or 0)
        c_wp = int(caller.get("wrap_pid") or 0)
        if i_wp > 1 and c_wp > 1 and i_wp == c_wp:
            return True
        i_ep = str(inst.get("endpoint_id") or "")
        c_ep = str(caller.get("endpoint_id") or "")
        return bool(i_ep and c_ep and i_ep == c_ep)

    def _candidates(self, insts: list[dict[str, Any]], project: str, agent: str, note_contains: str, caller: dict[str, Any]) -> list[dict[str, Any]]:
        proj_l = str(project or "").strip().lower()
        note_l = str(note_contains or "").strip().lower()
        out = []
        for inst in insts:
            if self._is_self_inst(inst, caller):
                continue
            if proj_l and proj_l not in (str(inst.get("project_display") or "").lower(), str(inst.get("project_key") or "").lower()):
                continue
            if agent and _inst_agent(inst) != agent:
                continue
            if note_l and note_l not in str(inst.get("note") or "").lower():
                continue
            out.append(inst)
        return out

    def _match_by_locator(
        self,
        insts: list[dict[str, Any]],
        locator: str,
        endpoint_id: str,
        project: str,
        agent: str,
        note_contains: str,
        caller: dict[str, Any],
    ) -> list[dict[str, Any]]:
        if gemini_app_bridge.is_gemini_alias(endpoint_id or locator):
            gemini_hits = [i for i in insts if gemini_app_bridge.is_gemini_node(i) and not self._is_self_inst(i, caller)]
            if gemini_hits:
                return gemini_hits
            # 没有 #G1 时继续按普通编号查找：Agux 终端也可能恰好叫 G1
        parsed = parse_terminal_locator(endpoint_id or locator)
        ep_q = str(endpoint_id or parsed.get("endpoint_id") or "").strip()
        keep_q = str(parsed.get("keep_id") or "").strip().upper()
        agux_q = str(parsed.get("agux_short_id") or parsed.get("short_id") or "").strip().lstrip("#")
        tty_q = pty_bus.normalize_tty(str(parsed.get("tty") or ""))
        proj_q = str(project or parsed.get("project") or "").strip().lower()
        ag_raw = str(agent or parsed.get("agent") or "").strip()
        ag_q = _strict_agent(ag_raw) if ag_raw else ""
        note_q = str(note_contains or "").strip().lower()
        if not any((ep_q, keep_q, agux_q, tty_q, proj_q)):
            return []
        out: list[dict[str, Any]] = []
        for inst in insts:
            if self._is_self_inst(inst, caller):
                continue
            if ep_q and str(inst.get("endpoint_id") or "") != ep_q:
                continue
            if keep_q and str(inst.get("keep_id") or "").upper() != keep_q:
                continue
            if agux_q and agux_q not in (
                str(inst.get("agux_short_id") or ""),
                str(inst.get("terminal_id") or ""),
                str(inst.get("keep_id") or ""),
            ):
                continue
            if tty_q and tty_q not in (
                pty_bus.normalize_tty(str(inst.get("tty") or "")),
                pty_bus.normalize_tty(str(inst.get("inner_tty") or "")),
            ):
                continue
            if proj_q and proj_q not in (str(inst.get("project_display") or "").lower(), str(inst.get("project_key") or "").lower()):
                continue
            if ag_q and _inst_agent(inst) != ag_q:
                continue
            if note_q and note_q not in str(inst.get("note") or "").lower():
                continue
            out.append(inst)
        return out

    def _same_project_suggestions(self, insts: list[dict[str, Any]], caller: dict[str, Any], agent: str = "") -> list[dict[str, Any]]:
        if not caller.get("known"):
            return []
        ag = parse_strict_agent_id(agent) or "" if agent else ""
        return [
            self.public_terminal(i, caller)
            for i in insts
            if i.get("project_key") == caller.get("project_key")
            and not self._is_self_inst(i, caller)
            and (not ag or normalize_agent_id(i.get("agent") or "agy") == ag)
        ][:8]

    def _readonly_candidates(self, insts: list[dict[str, Any]], caller: dict[str, Any]) -> list[dict[str, Any]]:
        access = self._access()
        visible = [i for i in insts if not self._is_self_inst(i, caller) and self._project_visible_for_caller(i, caller, access)]
        if self._is_external_caller(caller):
            return [self.public_terminal(i, caller) for i in visible][:8]
        return self._same_project_suggestions(visible, caller) or [
            self.public_terminal(i, caller) for i in visible
        ][:8]

    def _find_historical_keep_successors(
        self,
        locator: str,
        insts: list[dict[str, Any]],
        caller: dict[str, Any],
    ) -> tuple[str, list[dict[str, Any]]]:
        """当按旧 `#K70` 寻址未命中活跃终端时，检索会话记忆，找出同一会话或同一宿主窗口的继任终端（绝不静默自动投递）。"""
        parsed = parse_terminal_locator(locator)
        old_keep = str(parsed.get("keep_id") or "").strip().upper()
        if not old_keep:
            return "", []
        try:
            from . import session_memory as _sm

            doc = _sm.load_session_memory(readonly=True)
        except Exception:
            return old_keep, []
        hist_hits: list[dict[str, Any]] = []
        for p_obj in (doc.get("projects") or {}).values():
            if not isinstance(p_obj, dict):
                continue
            for sess in (p_obj.get("sessions") or {}).values():
                if not isinstance(sess, dict):
                    continue
                if str(sess.get("last_keep_id") or "").strip().upper() == old_keep:
                    hist_hits.append(sess)
        if not hist_hits:
            return old_keep, []
        hist_hits.sort(key=lambda s: float(s.get("last_seen_at") or 0.0), reverse=True)
        access = self._access()
        out: list[dict[str, Any]] = []
        seen_eps: set[str] = set()
        for sess in hist_hits[:4]:
            s_cid = str(sess.get("conversation_id") or "").strip()
            s_lbl = str(sess.get("last_terminal_label") or "").strip().lower()
            s_tty = pty_bus.normalize_tty(str(sess.get("last_tty") or ""))
            s_pk = str(sess.get("project_key") or "").strip().lower()
            for inst in insts:
                if self._is_self_inst(inst, caller) or not self._project_visible_for_caller(inst, caller, access):
                    continue
                ep = str(inst.get("endpoint_id") or self.bus.make_shellkeep_endpoint_id(inst))
                if ep in seen_eps:
                    continue
                i_cid = str(inst.get("last_conversation_id") or "").strip()
                i_lbl = str(inst.get("terminal_label") or "").strip().lower()
                i_tty = pty_bus.normalize_tty(str(inst.get("tty") or ""))
                i_pk = str(inst.get("project_key") or "").strip().lower()
                confidence = ""
                reason = ""
                if s_cid and i_cid and s_cid == i_cid:
                    confidence = "same_session"
                    reason = f"同一会话已恢复为 #{inst.get('keep_id') or ''}"
                elif (s_lbl and i_lbl and s_lbl == i_lbl) or (s_tty and i_tty and s_tty == i_tty and s_pk == i_pk):
                    confidence = "same_window"
                    reason = f"同一终端窗口（{inst.get('terminal_label') or inst.get('tty')}）当前编号为 #{inst.get('keep_id') or ''}（可能是重启后的继任会话）"
                if confidence:
                    seen_eps.add(ep)
                    pub = self.public_terminal(inst, caller)
                    pub["match_confidence"] = confidence
                    pub["match_reason"] = reason
                    out.append(pub)
        return old_keep, out[:5]

    def _issue_target_binding(self, target: dict[str, Any], caller: dict[str, Any]) -> tuple[str, dict[str, Any]]:
        now = self.mono()
        child_pid = int(target.get("child_pid") or 0)
        try:
            child_start = int(self.proc_start_reader(child_pid) or 0) if child_pid > 1 else 0
        except Exception:
            child_start = 0
        try:
            live_cid = str(self.cid_reader(target) or "") if child_pid > 1 else str(target.get("last_conversation_id") or "")
        except Exception:
            live_cid = ""
        ref = "tr_" + secrets.token_urlsafe(18)
        binding = {
            "endpoint_id": str(target.get("endpoint_id") or self.bus.make_shellkeep_endpoint_id(target)),
            "owner_bus": str(target.get("owner_bus") or "shellkeep"),
            "node_kind": str(target.get("node_kind") or "external_terminal"),
            "conversation_epoch": str(target.get("conversation_epoch") or self.bus.make_conversation_epoch(target)),
            "wrap_pid": int(target.get("wrap_pid") or 0),
            "started_at_ms": int(target.get("started_at_ms") or 0),
            "child_pid": child_pid,
            "child_start_ms": child_start,
            "tty": str(target.get("tty") or ""),
            "conversation_id": live_cid,
            "project_key": str(target.get("project_key") or ""),
            "project_display": clean_display_text(target.get("project_display") or ""),
            "agent": _inst_agent(target),
            "keep_id": str(target.get("keep_id") or ""),
            "short_id": str(target.get("keep_id") or target.get("agux_short_id") or target.get("terminal_id") or ""),
            "terminal_id": str(target.get("terminal_id") or ""),
            "issued_to": str(caller.get("wrap_id") or ""),
            "issued_at": now,
            "expires_at": now + TARGET_REF_TTL_SEC,
            "in_flight": False,
        }
        with self._lock:
            self._prune_refs_locked(now)
            self._target_refs[ref] = binding
            while len(self._target_refs) > 256:
                self._target_refs.popitem(last=False)
        return ref, binding

    def resolve_target(
        self,
        project: str = "",
        agent: str = "",
        note_contains: str = "",
        caller: dict[str, Any] | None = None,
        instances: list[dict[str, Any]] | None = None,
        *,
        locator: str = "",
        endpoint_id: str = "",
    ) -> dict[str, Any]:
        caller = caller or {"known": False}
        access = self._access()
        if access["mode"] == "off":
            return _fail("AI_ACCESS_DISABLED", "ShellKeep 的 AI 接入已关闭。")
        if self.bus.is_halted():
            return _fail("BUS_HALTED", "全部 AI 通信当前已被用户暂停（急停状态）。")
        loc_s = str(locator or "").strip()
        ep_s = str(endpoint_id or "").strip()
        proj_s = str(project or "").strip()
        ag_s = str(agent or "").strip()
        use_locator = bool(loc_s or ep_s)
        ag = ""
        if not use_locator:
            if not proj_s or not ag_s:
                return _fail("INVALID_TARGET_SPEC", "必须同时给出目标项目名（project）和工具（agent），或传入 locator（如 #K32 / 复制位置全文）。")
            parsed_ag = _strict_agent(ag_s)
            if not parsed_ag:
                return _fail("INVALID_AGENT", "agent 只能是 agy / claude / codex / pi 等已知工具名。")
            ag = parsed_ag
            if _BARE_LOCATOR_RE.match(proj_s):
                return _fail("INVALID_TARGET_SPEC", "project 参数不接受裸编号 / TTY；若按编号或复制位置寻址，请传 locator 参数（如 locator='#K32'）。")
        elif ag_s:
            parsed_ag = _strict_agent(ag_s)
            if not parsed_ag:
                return _fail("INVALID_AGENT", "agent 只能是 agy / claude / codex / pi 等已知工具名。")
            ag = parsed_ag

        insts = instances if instances is not None else self.snapshot_terminals()
        allow_wrap_cd = access["mode"] == "all_agent_bus" and bool(caller.get("wrap_chain_verified"))
        if caller.get("project_mismatch") and not allow_wrap_cd:
            return _fail(
                "PROJECT_MISMATCH",
                "你当前所在目录属于另一个项目，与所在受管终端的项目不一致，拒绝签发发送凭证。",
                candidates=self._readonly_candidates(insts, caller),
            )
        if not caller.get("known") or not (caller.get("verified") or allow_wrap_cd):
            return _fail(
                "UNKNOWN_CALLER",
                "无法通过进程链确认你属于哪个受管终端，只能只读查看，不签发发送凭证。",
                candidates=self._readonly_candidates(insts, caller),
            )
        if use_locator:
            cands = self._match_by_locator(insts, loc_s, ep_s, proj_s, ag, note_contains, caller)
        else:
            cands = self._candidates(insts, proj_s, ag, note_contains, caller)
        hits = cands
        cands = [i for i in hits if self._project_visible_for_caller(i, caller, access)]
        if not cands:
            not_allowed = self._external_project_error(hits, insts, caller, access)
            if not_allowed is not None:
                return _fail(not_allowed.code, not_allowed.message, **not_allowed.extra)
            if use_locator:
                old_k, succs = self._find_historical_keep_successors(loc_s, insts, caller)
                if succs:
                    top_k = succs[0].get("keep_id") or succs[0].get("short_id") or ""
                    return _fail(
                        "TARGET_MOVED",
                        f"旧编号 #{old_k} 已退出或重启；检测到原会话/原窗口当前继任终端为 #{top_k}（{succs[0].get('match_reason') or ''}），请核对后显式使用新编号。",
                        previous_keep_id=old_k,
                        candidates=succs,
                    )
            return _fail("NOT_FOUND", "没有找到匹配的终端。", candidates=self._readonly_candidates(insts, caller))
        if len(cands) > 1:
            return _fail(
                "AMBIGUOUS",
                "匹配到多个终端，请加上 locator（如 #K32）或 note_contains（备注关键词）缩小范围。",
                candidates=[self.public_terminal(i, caller) for i in cands],
            )
        target = cands[0]
        if not caller.get("wrap_id"):
            return _fail("UNKNOWN_CALLER", "调用方身份不完整，拒绝签发发送凭证。")
        ref, binding = self._issue_target_binding(target, caller)
        return {
            "ok": True,
            "target_ref": ref,
            "expires_in_sec": int(TARGET_REF_TTL_SEC),
            "target": self.public_terminal(target, caller),
            "cross_project": bool(binding["project_key"] != caller.get("project_key")),
        }

    def _external_project_error(
        self,
        hits: list[dict[str, Any]],
        insts: list[dict[str, Any]],
        caller: dict[str, Any],
        access: dict[str, Any],
    ) -> GatewayError | None:
        """严格外部主体命中了终端、但项目没勾选白名单：明确说出是哪个项目，方便对方自纠或请用户勾选。
        用户主动屏蔽的项目不在此列，仍按「没找到」处理，不透露其存在。"""
        if not self._is_strict_external_caller(caller):
            return None
        blocked_set = {str(x).strip().lower() for x in (access.get("blocked_projects") or []) if str(x).strip()}
        for inst in hits:
            names = {str(inst.get("project_key") or "").lower(), str(inst.get("project_display") or "").lower()}
            if names & blocked_set or self._project_visible_for_caller(inst, caller, access):
                continue
            project = clean_display_text(inst.get("project_display") or "") or "未知项目"
            return GatewayError(
                "EXTERNAL_PROJECT_NOT_ALLOWED",
                f"目标终端所属项目「{project}」未在「远程与桥接 → 放行项目」白名单中勾选授权，已拦截。"
                "请改用 candidates 里已放行的终端，或请用户在 ShellKeep 勾选该项目后重试。",
                blocked_project=project,
                candidates=self._readonly_candidates(insts, caller),
            )
        return None

    def _prune_refs_locked(self, now: float) -> None:
        for key in [k for k, v in self._target_refs.items() if v.get("expires_at", 0) < now and not v.get("in_flight")]:
            self._target_refs.pop(key, None)

    # ---------- 首次确认 ----------
    @staticmethod
    def _need_confirm(cfg: dict[str, Any]) -> bool:
        """首次发送是否需要用户确认的唯一判断点：本机终端、文件夹桥接、远程连接器共用同一个开关。"""
        return bool(cfg.get("require_first_send_confirm", False))

    def live_confirm_msg_ids(self) -> set[str]:
        with self._live_confirm_lock:
            return set(self._live_confirm_ids)

    def _track_confirm(self, msg_id: str) -> None:
        with self._live_confirm_lock:
            self._live_confirm_ids.add(msg_id)

    def _untrack_confirm(self, msg_id: str) -> None:
        """不再有确认单负责这条消息；若它又被重新挂起（批准时目标会话已更替），则继续保留。"""
        with self._lock:
            if any(str((v.get("held_request") or {}).get("msg_id") or "") == msg_id for v in self._pending.values()):
                return
            with self._live_confirm_lock:
                self._live_confirm_ids.discard(msg_id)

    def _settle_confirm_locked(self, item: dict[str, Any], code: str, detail: str) -> None:
        """确认单已从 _pending 移除：同步结算对应消息并唤醒等待方。调用方释放锁后须 flush_settlements()。"""
        msg_id = str((item.get("held_request") or {}).get("msg_id") or "")
        if msg_id:
            self.bus.fail_held_message(msg_id, code, detail)
            self._untrack_confirm(msg_id)

    def sweep_confirms(self) -> int:
        """结算所有到期、失去意义或没有确认单的待确认消息。
        由定时器、状态读取、收发消息、等待回复共同触发，保证不会有消息永远停在待确认。"""
        if self.offline:
            return 0
        now = self.mono()
        settled = 0
        with self._lock:
            for cid, item in list(self._pending.items()):
                if item["expires_at"] <= now:
                    self._pending.pop(cid, None)
                    self._settle_confirm_locked(item, "CONFIRM_TIMEOUT", CONFIRM_TIMEOUT_DETAIL)
                    settled += 1
                    continue
                msg_id = str(item["held_request"]["msg_id"])
                rec = self.bus.get_message(msg_id)
                if rec is None or rec.get("status") != "held_confirm":
                    # 消息已被别的途径结算（如用户停止了整段对话），确认单不再有意义
                    self._pending.pop(cid, None)
                    self._untrack_confirm(msg_id)
                    settled += 1
        settled += self.bus.settle_orphan_holds()
        if settled:
            self._bump()
        self.bus.flush_settlements()
        return settled

    def _schedule_confirm_sweep(self) -> None:
        """每张确认单配一个到期巡检，即使没有任何页面或请求触发也会按时结算。"""
        root = str(engine.STATE_ROOT)

        def _run() -> None:
            # 状态目录已切换（测试收尾或重新初始化）时直接放弃，避免写到别的目录
            if str(engine.STATE_ROOT) == root:
                self.sweep_confirms()

        timer = threading.Timer(CONFIRM_TTL_SEC + 0.05, _run)
        timer.daemon = True
        timer.start()

    @staticmethod
    def _party_label(party: dict[str, Any]) -> str:
        if party.get("is_external") or str(party.get("principal_kind") or "") in EXTERNAL_PRINCIPAL_KINDS:
            return str(party.get("label") or party.get("display_label") or party.get("project") or "外部 AI")
        return f"{party.get('project')}/{party.get('agent')} #{party.get('keep_id')}"

    def pending_confirms_public(self, *, include_bodies: bool = True) -> list[dict[str, Any]]:
        """旧方法名，等同 list_pending_confirms。"""
        return self.list_pending_confirms(include_bodies=include_bodies)

    def list_pending_confirms(self, *, include_bodies: bool = True) -> list[dict[str, Any]]:
        self.sweep_confirms()
        now = self.mono()
        with self._lock:
            out: list[dict[str, Any]] = []
            for cid, item in self._pending.items():
                held = item.get("held_request") if isinstance(item.get("held_request"), dict) else {}
                raw_txt = str(held.get("text") or "")
                raw_bytes = len(raw_txt.encode("utf-8"))
                flat = re.sub(r"\s+", " ", raw_txt.strip()) if raw_txt else ""
                truncated = bool(len(flat) > 140 or ("\n" in raw_txt.strip()))
                summary = (flat[:140] + ("…" if len(flat) > 140 else "")) if (include_bodies and raw_txt) else (
                    f"（本机私密请求 · {raw_bytes} 字节）" if raw_txt else ""
                )
                remaining = max(0, int(item["expires_at"] - now))
                out.append({
                    "confirm_id": cid,
                    "thread_id": str(held.get("thread_id") or ""),
                    "from_label": self._party_label(item["caller"]),
                    "to_label": self._party_label(item["target"]),
                    "project": str(item["target"].get("project") or ""),
                    "agent": str(item["target"].get("agent") or ""),
                    "keep_id": str(item["target"].get("keep_id") or ""),
                    "summary": summary,
                    "expires_at": item["expires_at_wall"],
                    "remaining_sec": remaining,
                    "caller": dict(item["caller"]),
                    "target": dict(item["target"]),
                    "message_summary": summary,
                    "message_full": raw_txt[:4096] if (include_bodies and raw_txt) else "",
                    "message_truncated": truncated if include_bodies else False,
                    "message_bytes": raw_bytes,
                    "msg_id": str(held.get("msg_id") or ""),
                    "principal_kind": str((item.get("caller") or {}).get("principal_kind") or "managed_terminal"),
                    "created_at": item["created_at"],
                    "expires_in": remaining,
                })
            return out

    def release_pending_confirms(self) -> int:
        """首次确认开关由开拨到关：当前挂起的消息全部放行并投递，返回处理条数。"""
        with self._lock:
            confirm_ids = list(self._pending.keys())
        # 逐条短等：这是保存设置时的同步动作，不能因为某个目标在忙而长时间卡住
        return sum(1 for cid in confirm_ids if self.confirm(cid, "allow", max_queue_sec=1.0).get("ok"))

    def reset_send_grants(self, code: str, detail: str) -> int:
        """发送权限整体失效（关闭总开关、改为只读、更换令牌）：作废引用与已确认通信对，并结算全部挂起消息。"""
        with self._lock:
            self._target_refs.clear()
            self._confirmed_pairs.clear()
            items = list(self._pending.values())
            self._pending.clear()
            for item in items:
                self._settle_confirm_locked(item, code, detail)
        self._bump()
        self.bus.flush_settlements()
        return len(items)

    def confirm(self, confirm_id: str, decision: str, *, max_queue_sec: float = CONFIRM_DELIVER_QUEUE_SEC) -> dict[str, Any]:
        allow = str(decision or "") == "allow"
        if allow:
            if self.bus.is_halted():
                return _fail("BUS_HALTED", "当前处于全部 AI 通信暂停（急停）状态，请先恢复通信再批准。")
            if self._access()["mode"] not in ("same_project_send", "all_agent_bus"):
                return _fail("SEND_DISABLED", "当前 AI 接入模式未开启发送权限，该旧确认请求已作废。")
        self.sweep_confirms()
        with self._lock:
            item = self._pending.pop(str(confirm_id or ""), None)
            if item is None:
                return _fail("CONFIRM_NOT_FOUND", "这条确认请求不存在或已过期。")
            if allow:
                self._confirmed_pairs.add(tuple(item["pair"]))  # type: ignore[arg-type]
            else:
                self._settle_confirm_locked(item, "CONFIRM_DENIED", "用户拒绝了本次发送确认，消息未送出。")
        self._bump()
        self.bus.flush_settlements()
        held = item["held_request"]
        msg_id = str(held["msg_id"])
        auto_result: dict[str, Any] | None = None
        if allow:
            # 投递期间消息仍登记为「有人负责」，巡检不会把它误判成孤儿；结束后再撤销登记
            try:
                auto_result = self.ask_terminal(
                    target=str(held.get("endpoint_id") or ""),
                    text=str(held.get("text") or ""),
                    expect_reply=bool(held.get("expect_reply", True)),
                    wait_sec=0,
                    reason=str(held.get("reason") or ""),
                    caller=held.get("caller"),
                    if_busy=str(held.get("if_busy") or "reject"),
                    queue_wait_sec=max_queue_sec,
                    conv_id=str(held.get("conv_id") or ""),
                    conv_action=str(held.get("conv_action") or "new"),
                    auto_gc=bool(held.get("auto_gc")),
                    _existing_msg_id=msg_id,
                )
                if not auto_result.get("ok") and auto_result.get("code") != "CONFIRM_REQUIRED":
                    # 在投递门禁之前就失败（目标已关闭、项目被屏蔽等）时消息还停在待确认，这里补上结算
                    self.bus.fail_held_message(msg_id, str(auto_result.get("code") or "DELIVERY_FAILED"), str(auto_result.get("error") or "批准后投递失败"))
            finally:
                self._untrack_confirm(msg_id)
                self.sweep_confirms()
        c_lbl = self._party_label(item["caller"])
        t_lbl = self._party_label(item["target"])
        if allow:
            if auto_result is not None and not auto_result.get("ok"):
                msg = (
                    f"已允许 {c_lbl} 向 {t_lbl} 通信，但暂扣消息自动投递未成功："
                    f"{auto_result.get('error') or auto_result.get('code')}。"
                )
            elif auto_result and auto_result.get("queued"):
                msg = f"已允许 {c_lbl} 在本会话内向 {t_lbl} 发送消息，目标当前忙碌，被暂扣的消息已排队，空闲后会自动送出。"
            else:
                msg = (
                    f"已允许 {c_lbl} 在本会话内向 {t_lbl} 发送消息"
                    + ("，被暂扣的消息已自动送出。" if (auto_result and auto_result.get("ok")) else "。")
                )
        else:
            msg = "已拒绝这次发送请求。"
        self._log("info" if allow else "warn", "AI 发送确认", msg)
        out: dict[str, Any] = {"ok": True, "allowed": allow, "message": msg, "msg_id": msg_id}
        if auto_result is not None:
            out["auto_delivery"] = auto_result
        return out

    # ---------- 发送 ----------
    def send_to_terminal(
        self,
        target_ref: str,
        expected_project: str,
        expected_agent: str,
        text: str,
        reason: str = "",
        dry_run: bool = False,
        caller: dict[str, Any] | None = None,
        instances: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        try:
            return self._send_impl(target_ref, expected_project, expected_agent, text, reason, dry_run, caller or {"known": False}, instances)
        except GatewayError as exc:
            return _fail(exc.code, exc.message, **exc.extra)

    def _check_caller_for_send(self, caller: dict[str, Any]) -> None:
        if caller.get("project_mismatch"):
            raise GatewayError("PROJECT_MISMATCH", "你当前所在目录属于另一个项目，与所在受管终端的项目不一致，拒绝发送。")
        if not caller.get("known") or not caller.get("verified") or not caller.get("wrap_id"):
            raise GatewayError("UNKNOWN_CALLER", "无法通过进程链确认你属于哪个受管终端，拒绝发送。请在 ShellKeep 托管的终端里运行。")
        if not caller.get("project_key") or caller.get("project_key") == "project_unknown":
            raise GatewayError("PROJECT_UNKNOWN", "无法确认你所在的项目，拒绝发送。")

    def _build_payload(self, caller_pub: dict[str, Any], target_pub: dict[str, Any], clean: str, audit_id: str) -> str:
        header = (
            f"[ShellKeep 转发｜来自 {caller_pub['project']}/{caller_pub['agent']} → "
            f"目标 {target_pub['project']}/{target_pub['agent']}｜#{audit_id}] "
        )
        # 正文换行压缩成可见符号，避免中途换行被目标 CLI 当成回车提前提交
        body = re.sub(r"\n+", " ⏎ ", clean.strip())
        return header + body

    def _claim_ref(self, ref: str, now: float) -> dict[str, Any]:
        """原子占用 target_ref：同一引用同一时刻只允许一个请求持有（防并发复用）。"""
        with self._lock:
            self._prune_refs_locked(now)
            binding = self._target_refs.get(ref)
            if not binding:
                return {}
            if binding.get("in_flight"):
                return {"_busy": True}
            binding["in_flight"] = True
            return dict(binding)

    def _release_ref(self, ref: str, consumed: bool) -> None:
        with self._lock:
            if consumed:
                self._target_refs.pop(ref, None)
            elif ref in self._target_refs:
                self._target_refs[ref]["in_flight"] = False

    def _send_impl(
        self,
        target_ref: str,
        expected_project: str,
        expected_agent: str,
        text: str,
        reason: str,
        dry_run: bool,
        caller: dict[str, Any],
        instances: list[dict[str, Any]] | None,
    ) -> dict[str, Any]:
        access = self._access()
        if access["mode"] == "off":
            raise GatewayError("AI_ACCESS_DISABLED", "ShellKeep 的 AI 接入已关闭。")
        if self.bus.is_halted():
            raise GatewayError("BUS_HALTED", "全部 AI 通信当前已被用户暂停（急停状态）。")
        if access["mode"] not in ("same_project_send", "all_agent_bus"):
            raise GatewayError("SEND_DISABLED", "当前是「只读观测」模式，不允许发送；需要用户在设置里改成「跨项目全互通」或「同项目受保护发送」。")
        if self.offline:
            raise GatewayError("DAEMON_UNAVAILABLE", "ShellKeep 后台服务没有运行，无法发送。")
        # 在「跨项目全互通」且非单测 mock send_fn 时，直接升级走新一代 ai_bus.v1 短门铃 + 信箱投递通道
        if access["mode"] == "all_agent_bus" and self.send_fn == self._send_real:
            return self.ask_terminal(
                target_ref=target_ref,
                expected_project=expected_project,
                expected_agent=expected_agent,
                text=text,
                reason=reason,
                dry_run=dry_run,
                expect_reply=False,
                wait_sec=0,
                caller=caller,
                instances=instances,
            )
        self._check_caller_for_send(caller)
        exp_ag = parse_strict_agent_id(expected_agent) if str(expected_agent or "").strip() else ""
        if exp_ag is None:
            raise GatewayError("INVALID_AGENT", "expected_agent 只能是 agy / claude / codex 等已知工具名。")

        # 内容门禁（清洗后再判空与前缀）
        clean = sanitize_send_text(text)
        if not clean.strip():
            raise GatewayError("EMPTY_TEXT", "发送内容为空。")
        if len(clean.encode("utf-8")) > MAX_TEXT_BYTES:
            raise GatewayError("TEXT_TOO_LONG", f"内容超过 {MAX_TEXT_BYTES} 字节，请精简后再发。")
        if clean.lstrip().startswith(("/", "!")):
            raise GatewayError("COMMAND_PREFIX_BLOCKED", "不允许以 / 或 ! 开头（会被目标当成斜杠命令或 Shell 命令执行）。")

        ref = str(target_ref or "")
        now = self.mono()
        insts = instances if instances is not None else self.snapshot_terminals()
        suggestions = self._same_project_suggestions(insts, caller, expected_agent)
        binding = self._claim_ref(ref, now)
        if not binding:
            raise GatewayError("STALE_TARGET", "target_ref 不存在、已用过或已超过 60 秒，请重新 resolve_target。", candidates=suggestions)
        if binding.get("_busy"):
            raise GatewayError("STALE_TARGET", "这个 target_ref 正在被另一次发送使用，请重新 resolve_target。", candidates=suggestions)
        consumed = False
        src_token = ""
        src_key = str(caller.get("wrap_id") or "")
        tgt_key = f"{binding['wrap_pid']}:{binding['started_at_ms']}"
        target_held = False
        try:
            def _deny(code: str, message: str, consume: bool = True, **extra: Any) -> GatewayError:
                nonlocal consumed
                if consume and not dry_run:
                    consumed = True
                return GatewayError(code, message, **extra)

            if not binding.get("issued_to") or binding["issued_to"] != caller.get("wrap_id"):
                raise _deny("MISMATCH", "这个 target_ref 不是签发给你的，拒绝使用。", candidates=suggestions)
            if binding["wrap_pid"] == int(caller.get("wrap_pid") or 0):
                raise _deny("SELF_TARGET", "目标就是你自己所在的终端，不能给自己发送。")
            exp_proj = str(expected_project or "").strip().lower()
            if (
                not exp_ag
                or not exp_proj
                or exp_ag != binding["agent"]
                or exp_proj not in (binding["project_display"].lower(), binding["project_key"].lower())
            ):
                raise _deny("MISMATCH", "expected_project / expected_agent 与 target_ref 指向的终端不一致，拒绝发送。", candidates=suggestions)
            live = self._check_target_alive(binding, insts, suggestions, _deny)
            if binding["project_key"] == "project_unknown" or not binding["project_key"]:
                raise _deny("PROJECT_UNKNOWN", "无法确认目标终端所属项目，拒绝发送。", candidates=suggestions)
            if binding["project_key"] != caller.get("project_key"):
                raise _deny(
                    "CROSS_PROJECT_DENIED",
                    "目标属于其他项目，当前版本不允许跨项目发送。请停下来告诉用户，并推荐同项目内的正确终端。",
                    candidates=suggestions,
                )

            caller_pub = {
                "project": clean_display_text(caller.get("project_display") or ""),
                "agent": caller.get("agent"),
                "keep_id": caller.get("keep_id"),
            }
            target_pub = {"project": binding["project_display"], "agent": binding["agent"], "keep_id": binding["keep_id"]}
            audit_id = secrets.token_hex(3)
            payload = self._build_payload(caller_pub, target_pub, clean, audit_id)
            if len(payload.encode("utf-8")) > MAX_TEXT_BYTES:
                raise GatewayError("TEXT_TOO_LONG", f"加上转发头和换行标记后超过 {MAX_TEXT_BYTES} 字节，请精简后再发。")

            # 与 ask_terminal 用同一种通信对，任一入口批准过的会话在另一入口同样有效
            sender_party = self._caller_party(caller)
            target_party = self._target_party(live)
            pair = (
                sender_party["endpoint_id"],
                target_party["endpoint_id"],
                int(binding.get("child_pid") or 0),
                int(binding.get("child_start_ms") or 0),
                str(binding.get("conversation_id") or live.get("last_conversation_id") or ""),
            )
            binding["confirm_pair"] = pair
            with self._lock:
                need_confirm = self._need_confirm(access) and pair not in self._confirmed_pairs
            if need_confirm and not dry_run:
                envelope, env_err = self.bus.prepare_causal_envelope(
                    sender_ep=sender_party["endpoint_id"],
                    target_ep=target_party["endpoint_id"],
                    max_hops_cfg=int(access.get("max_hops") or ai_bus.DEFAULT_MAX_HOPS),
                )
                if envelope is None:
                    err_d = env_err or {"code": "HOP_LIMIT_EXCEEDED", "error": "超过跳数限制"}
                    raise GatewayError(str(err_d["code"]), str(err_d["error"]))
                raise self._hold_for_confirm(
                    pair=pair,
                    caller=caller,
                    sender_party=sender_party,
                    target_party=target_party,
                    text=clean,
                    expect_reply=False,
                    reason=reason,
                    envelope=envelope,
                )

            # 同一临界区内：来源分钟额度预留 + 目标冷却 + 目标串行占用（dry_run 只检查不预留）
            mono_now = self.mono()
            with self._lock:
                hist = self._src_rate.setdefault(src_key, deque())
                while hist and mono_now - hist[0][0] > 60.0:
                    hist.popleft()
                if len(hist) >= SOURCE_RATE_PER_MIN:
                    raise GatewayError("RATE_LIMITED", f"每个来源每分钟最多发送 {SOURCE_RATE_PER_MIN} 条，请稍后再试（不会自动重试）。")
                if tgt_key in self._target_inflight:
                    raise GatewayError("RATE_LIMITED", "同一目标正在接收另一条消息，请稍后再试（不会自动重试）。")
                last = self._target_last.get(tgt_key)
                if last is not None and mono_now - last < TARGET_COOLDOWN_SEC:
                    raise GatewayError("RATE_LIMITED", "同一目标 2 秒内只能收一条，请稍后再试（不会自动重试）。")
                if not dry_run:
                    src_token = secrets.token_hex(6)
                    hist.append((mono_now, src_token))
                    self._target_inflight.add(tgt_key)
                    target_held = True

            # 正面空闲白名单门禁（不可覆盖；探针在锁外执行）
            sid, probe_screen = self._verify_idle(live, binding)
            if dry_run:
                return {
                    "ok": True,
                    "dry_run": True,
                    "would_send": True,
                    "confirm_required": bool(need_confirm),
                    "target": target_pub,
                    "message": "预检通过：目标当前空闲，可以发送（未写入终端，target_ref 未消耗）。",
                }

            # 注入前最后一次全量复核
            self._final_recheck(ref, binding, sid, probe_screen, suggestions, _deny)
            consumed = True
            ok_sent = self.send_fn(sid, payload)
            sent_at = self.mono()
            digest = hashlib.sha256(clean.encode("utf-8")).hexdigest()
            summary = re.sub(r"\s+", " ", clean.strip())[:60]
            record = {
                "audit_id": audit_id,
                "at": self.clock(),
                "from": f"{caller_pub['project']}/{caller_pub['agent']}#{caller_pub['keep_id']}",
                "to": f"{target_pub['project']}/{target_pub['agent']}#{target_pub['keep_id']}",
                "summary": summary,
                "sha256": digest,
                "reason": clean_display_text(reason, 60),
                "result": "sent" if ok_sent else "send_failed",
            }
            self._record_audit(record)
            if not ok_sent:
                raise GatewayError("SEND_FAILED", "写入目标终端失败（不会自动重试）。", audit_id=audit_id)
            with self._lock:
                self._target_last[tgt_key] = sent_at
                src_token = ""  # 成功：额度正式消费，不再归还
                if access["flash_on_send"]:
                    self.last_flash = {"wrap_pid": binding["wrap_pid"], "keep_id": binding["keep_id"], "at": self.clock(), "audit_id": audit_id}
            self._bump()
            self._log("ok", "AI 已转发消息", f"{record['from']} → {record['to']}｜#{audit_id}｜{summary}")
            return {"ok": True, "sent": True, "audit_id": audit_id, "target": target_pub, "message": "已发送到目标终端。"}
        finally:
            with self._lock:
                if src_token:
                    hist_f = self._src_rate.get(src_key)
                    if hist_f is not None:
                        for item in list(hist_f):
                            if item[1] == src_token:
                                hist_f.remove(item)
                                break
                if target_held:
                    self._target_inflight.discard(tgt_key)
            self._release_ref(ref, consumed)

    def _caller_party(self, caller: dict[str, Any]) -> dict[str, Any]:
        """总线消息记录里的发送方信息。"""
        is_ext = self._is_external_caller(caller)
        short_id = str(caller.get("short_id") or caller.get("keep_id") or "")
        label = str(caller.get("display_label") or "")
        kind = str(caller.get("principal_kind") or ("agux_federated" if caller.get("_federated_bus") else "managed_terminal"))
        return {
            "endpoint_id": str(caller.get("endpoint_id") or caller.get("wrap_id") or ""),
            "owner_bus": str(caller.get("owner_bus") or ("external" if is_ext else "shellkeep")),
            "principal_kind": kind,
            "label": label,
            "grant_id": str(caller.get("grant_id") or ""),
            "project": clean_display_text(caller.get("project_display") or label or ""),
            "project_key": str(caller.get("project_key") or ""),
            "agent": str(caller.get("agent") or kind) if is_ext else normalize_agent_id(caller.get("agent") or "agy"),
            "keep_id": str(caller.get("keep_id") or short_id),
            "short_id": short_id,
            "wrap_pid": int(caller.get("wrap_pid") or 0),
            "started_at_ms": int(caller.get("started_at_ms") or 0),
            "tty": str(caller.get("tty") or ""),
            "inner_tty": str(caller.get("inner_tty") or ""),
            "terminal": str(caller.get("terminal_label") or label or ""),
            "_agux_transport": caller.get("_agux_transport"),
        }

    def _target_party(self, inst: dict[str, Any]) -> dict[str, Any]:
        """总线消息记录里的接收方信息。"""
        short_id = str(inst.get("keep_id") or inst.get("agux_short_id") or inst.get("terminal_id") or "")
        return {
            "endpoint_id": str(inst.get("endpoint_id") or self.bus.make_shellkeep_endpoint_id(inst)),
            "owner_bus": str(inst.get("owner_bus") or "shellkeep"),
            "node_kind": str(inst.get("node_kind") or "external_terminal"),
            "project": clean_display_text(inst.get("project_display") or ""),
            "project_key": str(inst.get("project_key") or ""),
            "agent": _inst_agent(inst),
            "keep_id": str(inst.get("keep_id") or short_id),
            "short_id": short_id,
            "wrap_pid": int(inst.get("wrap_pid") or 0),
            "started_at_ms": int(inst.get("started_at_ms") or 0),
            "tty": str(inst.get("tty") or ""),
            "inner_tty": str(inst.get("inner_tty") or ""),
            "terminal": str(inst.get("terminal_label") or ""),
            "_agux_transport": inst.get("_agux_transport"),
        }

    def _hold_for_confirm(
        self,
        *,
        pair: tuple[str, str, int, int, str],
        caller: dict[str, Any],
        sender_party: dict[str, Any],
        target_party: dict[str, Any],
        text: str,
        expect_reply: bool,
        reason: str,
        envelope: dict[str, Any],
        msg_id: str = "",
        already_registered: bool = False,
        idempotency_key: str = "",
        allow_auto_extract: bool = True,
        if_busy: str = "reject",
        gemini_args: dict[str, Any] | None = None,
    ) -> GatewayError:
        """把消息以 held_confirm 存入信箱并开一张确认单，返回应抛给调用方的 CONFIRM_REQUIRED。
        消息登记与确认单在同一临界区内完成，保证两者始终一一对应。"""
        # 摘要含正文、是否要回复与幂等键：只有完全相同的请求才复用确认单，后续新消息不能替换用户正在审阅的内容
        conv_args = dict(gemini_args or {})
        held_sha = hashlib.sha256(
            json.dumps([text, bool(expect_reply), idempotency_key, conv_args], ensure_ascii=False, sort_keys=True).encode("utf-8")
        ).hexdigest()
        sender_pub = {k: v for k, v in sender_party.items() if not k.startswith("_")}
        target_pub = {k: v for k, v in target_party.items() if not k.startswith("_")}
        # 先结算已到期的同内容确认单，避免复用一张马上失效的单子
        self.sweep_confirms()
        with self._lock:
            hit = next(((k, v) for k, v in self._pending.items() if v["pair"] == pair and v["held_sha"] == held_sha), None)
            if hit is not None and not already_registered:
                confirm_id, msg_id = hit[0], str(hit[1]["held_request"]["msg_id"])
            else:
                confirm_id = "cf_" + secrets.token_urlsafe(9)
                msg_id = msg_id or ("m_" + secrets.token_hex(6))
                self._track_confirm(msg_id)
                if not already_registered:
                    self.bus.register_message(
                        msg_id=msg_id,
                        thread_id=envelope["thread_id"],
                        hop=envelope["hop"],
                        max_hops=envelope["max_hops"],
                        reply_to=envelope["reply_to"],
                        active_chain=envelope["active_chain"],
                        sender=sender_pub,
                        target=target_pub,
                        body=text,
                        expect_reply=expect_reply,
                        idempotency_key=idempotency_key,
                        status="held_confirm",
                        min_total_msgs=int(envelope.get("thread_total_msgs") or 0),
                        allow_auto_extract=allow_auto_extract,
                        conv_id=str(conv_args.get("conv_id") or ""),
                    )
                created = self.clock()
                self._pending[confirm_id] = {
                    "pair": pair,
                    "held_sha": held_sha,
                    "caller": sender_pub,
                    "target": target_pub,
                    "created_at": created,
                    "expires_at": self.mono() + CONFIRM_TTL_SEC,
                    "expires_at_wall": round(created + CONFIRM_TTL_SEC, 3),
                    "held_request": {
                        "msg_id": msg_id,
                        "thread_id": envelope["thread_id"],
                        "endpoint_id": target_pub["endpoint_id"],
                        "text": text,
                        "expect_reply": bool(expect_reply),
                        "reason": reason,
                        "caller": caller,
                        "if_busy": if_busy,
                        **conv_args,
                    },
                }
                while len(self._pending) > MAX_PENDING_CONFIRMS:
                    _, evicted = self._pending.popitem(last=False)
                    self._settle_confirm_locked(evicted, "CONFIRM_TIMEOUT", "待确认的请求太多，最早的这条已自动取消，消息未送出。")
        if hit is None or already_registered:
            self._schedule_confirm_sweep()
        self._bump()
        self.bus.flush_settlements()
        self._log("warn", "AI 发送待确认", f"{self._party_label(sender_pub)} → {self._party_label(target_pub)}")
        return GatewayError(
            "CONFIRM_REQUIRED",
            "首次向该终端发送需要用户确认：请用户在 ShellKeep 控制台或菜单栏点击「允许」，消息会自动送出，无需重发；2 分钟内无人处理将自动取消。",
            confirm_id=confirm_id,
            msg_id=msg_id,
        )

    def _check_target_alive(
        self,
        binding: dict[str, Any],
        insts: list[dict[str, Any]],
        suggestions: list[dict[str, Any]],
        deny: Callable[..., GatewayError],
    ) -> dict[str, Any]:
        """目标仍是签发时那一个：wrap 指纹、TTY、项目、工具、子进程 PID 与启动时间、实时会话 ID 全部一致。"""
        live = next((i for i in insts if int(i.get("wrap_pid") or 0) == binding["wrap_pid"]), None)
        if (
            live is None
            or int(live.get("started_at_ms") or 0) != binding["started_at_ms"]
            or str(live.get("tty") or "") != binding["tty"]
            or str(live.get("project_key") or "") != binding["project_key"]
            or normalize_agent_id(live.get("agent") or "agy") != binding["agent"]
        ):
            raise deny("STALE_TARGET", "目标终端已关闭、重启或换了项目，请重新 list_terminals / resolve_target。", candidates=suggestions)
        cpid = int(live.get("child_pid") or 0)
        if cpid != int(binding.get("child_pid") or 0):
            raise deny("STALE_TARGET", "目标终端里的 AI 进程已经重启，请重新 resolve_target。", candidates=suggestions)
        if cpid > 1 and int(binding.get("child_start_ms") or 0) > 0:
            try:
                cur_start = int(self.proc_start_reader(cpid) or 0)
            except Exception:
                cur_start = 0
            if cur_start != int(binding["child_start_ms"]):
                raise deny("STALE_TARGET", "目标终端里的 AI 进程已经重启，请重新 resolve_target。", candidates=suggestions)
        try:
            live_cid = str(self.cid_reader(live) or "")
        except Exception:
            live_cid = ""
        if live_cid != str(binding.get("conversation_id") or ""):
            raise deny("STALE_TARGET", "目标终端里的对话已经换了（或无法确认），请重新 resolve_target。", candidates=suggestions)
        return live

    def _final_recheck(
        self,
        ref: str,
        binding: dict[str, Any],
        sid: str,
        probe_screen: str,
        suggestions: list[dict[str, Any]],
        deny: Callable[..., GatewayError],
    ) -> None:
        """实际写入前最后一次复核：模式仍允许发送、引用未过期、目标仍存活运行、指纹与会话未变、SID 未漂移、屏幕未变。"""
        if self._access()["mode"] != "same_project_send":
            raise GatewayError("SEND_DISABLED", "发送前一刻 AI 接入模式已被修改，已取消。")
        if self.mono() - float(binding.get("issued_at") or 0.0) > TARGET_REF_TTL_SEC:
            raise deny("STALE_TARGET", "target_ref 已超过 60 秒，请重新 resolve_target。", candidates=suggestions)
        fresh = self._raw_instances()
        enrich_terminal_identities(fresh, sid_map={}, tmux_map={}, readonly=True)
        live = next((i for i in fresh if int(i.get("wrap_pid") or 0) == binding["wrap_pid"]), None)
        if live is None or str(live.get("state") or "") != "running":
            raise deny("STALE_TARGET", "目标终端在发送前一刻已关闭或不在运行状态，已取消。", candidates=suggestions)
        cpid = int(live.get("child_pid") or 0)
        if cpid <= 1 or not self.pid_alive(cpid):
            raise deny("STALE_TARGET", "目标终端里的 AI 进程已退出，已取消。", candidates=suggestions)
        # 刷新后的实例可能缺少服务端补全的字段，用签发时的值补齐后再做同一套指纹核对
        merged = {**live, "project_key": live.get("project_key") or binding["project_key"]}
        self._check_target_alive(binding, [merged], suggestions, deny)
        detail = (self.sid_details_loader() or {}).get(engine_tty(binding["tty"])) or {}
        if str(detail.get("sid") or "") != sid or not detail.get("exact") or detail.get("state") != "attached":
            raise deny("STALE_TARGET", "目标终端编号在发送前发生了变化或无法唯一确认，已取消。", candidates=suggestions)
        final_screen = self.capture_fn(sid)
        if self.bus.is_halted():
            raise GatewayError("BUS_HALTED", "发送前一刻 AI 通信已被用户急停，已取消。")
        cur_acc_post = self._access()
        if cur_acc_post["mode"] != "same_project_send":
            raise GatewayError("SEND_DISABLED", "发送前一刻 AI 接入模式已被修改，已取消。")
        with self._lock:
            if self._need_confirm(cur_acc_post) and binding.get("confirm_pair") not in self._confirmed_pairs:
                raise GatewayError("CONFIRM_REQUIRED", "发送前一刻开启了首次发送确认，已取消。")
        if final_screen is None or strip_ansi(final_screen) != strip_ansi(probe_screen):
            raise GatewayError("BUSY", "发送前一刻目标画面发生了变化，已取消（不会自动重试）。")

    def _verify_idle(self, live: dict[str, Any], binding: dict[str, Any]) -> tuple[str, str]:
        """正面空闲判定：宿主能力 → 运行态 → 子进程存活 → 工具子进程 → 会话活动状态机 → 精确 SID → 双点屏幕探针。"""
        caps = engine.get_terminal_capabilities(live.get("app"))
        if caps.get("send") != "guarded":
            raise GatewayError("SEND_UNSUPPORTED", "目标终端所在的应用暂不支持受保护发送（目前只支持 iGhostVT）。")
        if str(live.get("state") or "") != "running":
            raise GatewayError("BUSY", "目标终端当前不在运行状态（可能已暂停或正在恢复）。")
        if not self._agent_has_idle_prompts(binding["agent"]):
            raise GatewayError("SEND_UNSUPPORTED", "目标工具没有可识别的空闲提示符，暂不支持受保护发送。")
        cpid = int(live.get("child_pid") or 0)
        if cpid <= 1 or not self.pid_alive(cpid):
            raise GatewayError("UNKNOWN_STATE", "无法确认目标终端里的 AI 进程仍在运行，拒绝发送。")
        cid = str(binding.get("conversation_id") or "")
        detail = dict(self.activity_reader(live, cid) or {})
        background_only = is_background_only_activity(binding["agent"], detail)
        if background_only:
            detail = dict(detail["foreground"])
        turn_done_long_ago = background_only or bool(
            detail.get("turn_finished") is True
            and isinstance(detail.get("idle_seconds"), (int, float))
            and float(detail["idle_seconds"]) >= 15.0
        )
        if not turn_done_long_ago and self.tool_children_fn(cpid):
            raise GatewayError("BUSY", "目标正在执行工具命令，请稍后再试。")
        if not cid and "signal" not in detail and str(detail.get("activity") or "unknown") == "unknown" and detail.get("turn_finished") is not False:
            detail["signal"] = "no_conversation"
        act_block = classify_target_activity_block(detail, legacy_busy_code=True)
        if act_block is not None:
            raise GatewayError(act_block[0], act_block[1])
        details = self.sid_details_loader() or {}
        sid_detail = details.get(engine_tty(binding["tty"])) or {}
        sid = str(sid_detail.get("sid") or "")
        if not sid:
            raise GatewayError("UNKNOWN_STATE", "无法确认目标终端的 iGhostVT 编号，拒绝发送。")
        if sid_detail.get("state") != "attached":
            raise GatewayError("UNKNOWN_STATE", "目标 iGhostVT 会话没有挂在窗口上（detached），拒绝发送。")
        if not sid_detail.get("exact"):
            raise GatewayError("AMBIGUOUS_SID", "目标终端的 iGhostVT 编号只能推测、无法唯一确认（同目录多个会话或目录不符），拒绝发送。")
        if binding.get("terminal_id") and binding["terminal_id"] != sid:
            raise GatewayError("STALE_TARGET", "目标终端的 iGhostVT 编号已变化，请重新 resolve_target。")
        t0 = self.capture_fn(sid)
        self.sleep(PROBE_INTERVAL_SEC)
        t1 = self.capture_fn(sid)
        if t0 is None or t1 is None:
            raise GatewayError("UNKNOWN_STATE", "读取目标终端画面失败，拒绝发送。")
        if strip_ansi(t0) != strip_ansi(t1):
            raise GatewayError("BUSY", "目标终端画面仍在变化（正在输出），请稍后再试。")
        verdict = classify_prompt_screen(t1, binding["agent"], self.idle_prompts)
        if verdict == "IDLE":
            return sid, t1
        messages = {
            "USER_TYPING": "目标输入框里有未提交的内容（用户可能正在输入），拒绝发送。",
            "AWAITING_APPROVAL": "目标正在等待用户确认操作，拒绝发送。",
            "UNKNOWN_STATE": "无法正面确认目标处于空闲输入状态，拒绝发送。",
        }
        raise GatewayError(verdict, messages.get(verdict, messages["UNKNOWN_STATE"]))

    # ---------- ai_bus.v1 跨终端、跨项目双向沟通总线 ----------
    def read_message(
        self,
        msg_id: str,
        caller: dict[str, Any] | None = None,
        *,
        offset: int = 0,
        limit: int = ai_bus.READ_PAGE_DEFAULT_CHARS,
        reply_token: str = "",
    ) -> dict[str, Any]:
        access = self._access()
        if access["mode"] == "off":
            return _fail("AI_ACCESS_DISABLED", "ShellKeep 的 AI 接入已关闭。")
        return self.bus.read_message(msg_id, caller or {"known": False}, offset=offset, limit=limit, reply_token=reply_token)

    def reply_terminal(
        self,
        msg_id: str,
        text: str,
        final: bool = True,
        caller: dict[str, Any] | None = None,
        reply_token: str = "",
    ) -> dict[str, Any]:
        access = self._access()
        if access["mode"] == "off":
            return _fail("AI_ACCESS_DISABLED", "ShellKeep 的 AI 接入已关闭。")
        return self.bus.record_reply(msg_id, text, caller or {"known": False}, final=bool(final), reply_token=reply_token)

    def ask_gemini_app(
        self,
        text: str,
        *,
        conv_id: str = "",
        conv_action: str = "new",
        wait_sec: int | float = 90,
        auto_gc: bool = False,
        if_busy: str = "queue",
        queue_wait_sec: float | None = None,
        caller: dict[str, Any] | None = None,
        instances: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        """向本机 Gemini.app（#G1）提问的便捷入口，门禁与 ask_terminal 完全相同。"""
        return self.ask_terminal(
            target=gemini_app_bridge.ENDPOINT_ID,
            text=text,
            wait_sec=wait_sec,
            if_busy=if_busy,
            queue_wait_sec=queue_wait_sec,
            conv_id=conv_id,
            conv_action=conv_action,
            auto_gc=auto_gc,
            caller=caller,
            instances=instances,
        )

    def gemini_app_gc(
        self,
        *,
        dry_run: bool = True,
        keep_recent: int = 5,
        conv_ids: list[str] | None = None,
        caller: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """AI 调用的临时对话清理：会真正删除内容，因此与发送同样要求已验证的本机身份、发送权限且未急停。"""
        access = self._access()
        who = caller or {"known": False}
        if access["mode"] == "off":
            return _fail("AI_ACCESS_DISABLED", "ShellKeep 的 AI 接入已关闭。")
        if self.bus.is_halted():
            return _fail("BUS_HALTED", "全部 AI 通信当前已被用户暂停（急停状态）。")
        if self._is_strict_external_caller(who) or not (who.get("verified") or who.get("wrap_chain_verified")):
            return _fail("UNKNOWN_CALLER", "只有本机受管终端里的 AI 才能查看或清理 Gemini.app 临时对话。")
        if not dry_run and access["mode"] != "all_agent_bus":
            return _fail("SEND_DISABLED", "清理 Gemini.app 临时对话需要开启「跨项目全互通」模式。")
        bridge = self.get_gemini_app_bridge()
        if bridge is None:
            return _fail("GEMINI_NOT_AVAILABLE", "当前无法连接 Gemini.app。")
        return bridge.gc_conversations(dry_run=dry_run, keep_recent=keep_recent, conv_ids=conv_ids)

    def wait_for_reply(
        self,
        msg_id: str,
        wait_sec: int | float = 15,
        caller: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        access = self._access()
        if access["mode"] == "off":
            return _fail("AI_ACCESS_DISABLED", "ShellKeep 的 AI 接入已关闭。")
        return self.bus.wait_for_reply(msg_id, caller or {"known": False}, wait_sec=float(wait_sec or 0.0))

    def ask_terminal(
        self,
        *,
        target: str = "",
        target_ref: str = "",
        project: str = "",
        agent: str = "",
        note_contains: str = "",
        expected_project: str = "",
        expected_agent: str = "",
        text: str = "",
        reason: str = "",
        expect_reply: bool = True,
        wait_sec: int | float = 15,
        dry_run: bool = False,
        idempotency_key: str = "",
        caller: dict[str, Any] | None = None,
        instances: list[dict[str, Any]] | None = None,
        if_busy: str = "reject",
        queue_wait_sec: float | None = None,
        cancel_event: threading.Event | None = None,
        on_queued: Callable[[dict[str, Any]], None] | None = None,
        conv_id: str = "",
        conv_action: str = "new",
        auto_gc: bool = False,
        _existing_msg_id: str = "",
        _incoming_envelope: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """新一代 `ai_bus.v1` 跨项目、跨终端提问与通信入口：
        支持直接传 `target="#K32"` / 复制位置串 / `(project, agent)` 或 `target_ref`，
        投递单行短门铃 + `0600` 信箱，并可选在 `wait_sec`（≤20s）内直接闭环拿回对方答复。
        `if_busy="queue"`：目标正忙或短暂未知时在 `queue_wait_sec`（默认按 wait_sec 取 15–60 秒）内平稳排队；
        进入排队时回调一次 `on_queued`，`cancel_event` 置位则放弃排队。
        `conv_id` / `conv_action` / `auto_gc` 只对 `#G1`（本机 Gemini.app）有效，其他终端忽略。"""
        if queue_wait_sec is None:
            queue_wait_sec = max(float(wait_sec or 0.0), QUEUE_WAIT_MIN_SEC)
        self.sweep_confirms()
        try:
            return self._ask_impl(
                target=target,
                target_ref=target_ref,
                project=project,
                agent=agent,
                note_contains=note_contains,
                expected_project=expected_project,
                expected_agent=expected_agent,
                text=text,
                reason=reason,
                expect_reply=expect_reply,
                wait_sec=wait_sec,
                dry_run=dry_run,
                idempotency_key=idempotency_key,
                caller=caller or {"known": False},
                instances=instances,
                queue_busy=str(if_busy or "").strip().lower() == "queue",
                queue_wait_sec=max(0.0, min(QUEUE_WAIT_MAX_SEC, float(queue_wait_sec))),
                cancel_event=cancel_event,
                on_queued=on_queued,
                gemini_args={
                    "conv_id": str(conv_id or "").strip(),
                    "conv_action": str(conv_action or "new").strip().lower(),
                    "auto_gc": bool(auto_gc),
                },
                existing_msg_id=_existing_msg_id,
                incoming_envelope=_incoming_envelope,
            )
        except GatewayError as exc:
            return _fail(exc.code, exc.message, **exc.extra)

    def _ask_impl(
        self,
        *,
        target: str,
        target_ref: str,
        project: str,
        agent: str,
        note_contains: str,
        expected_project: str,
        expected_agent: str,
        text: str,
        reason: str,
        expect_reply: bool,
        wait_sec: int | float,
        dry_run: bool,
        idempotency_key: str,
        caller: dict[str, Any],
        instances: list[dict[str, Any]] | None,
        queue_busy: bool,
        queue_wait_sec: float,
        cancel_event: threading.Event | None,
        on_queued: Callable[[dict[str, Any]], None] | None,
        gemini_args: dict[str, Any],
        existing_msg_id: str,
        incoming_envelope: dict[str, Any] | None,
    ) -> dict[str, Any]:
        # 门禁 1（受理时）：急停与权限档位检查
        if self.bus.is_halted():
            raise GatewayError("BUS_HALTED", "全部 AI 通信当前已被用户一键暂停（急停状态）。")
        access = self._access()
        mode = access["mode"]
        if mode == "off":
            raise GatewayError("AI_ACCESS_DISABLED", "ShellKeep 的 AI 接入已关闭，请在设置中开启。")
        if mode not in ("same_project_send", "all_agent_bus"):
            raise GatewayError("SEND_DISABLED", "当前为「只读观测」模式，不允许向其他终端发送消息。")
        if self.offline:
            raise GatewayError("DAEMON_UNAVAILABLE", "ShellKeep 后台服务没有运行，无法发送。")

        # 先验证调用方身份，再查按调用方隔离的幂等键（杜绝未认证或无关调用方凭 idempotency_key 窥探他人回复）
        is_federated = bool(caller.get("_federated_bus"))
        is_ext = self._is_external_caller(caller)
        is_strict_ext = self._is_strict_external_caller(caller)
        if not is_federated and not is_ext:
            allow_wrap_cd = mode == "all_agent_bus" and bool(caller.get("wrap_chain_verified"))
            if caller.get("project_mismatch") and not allow_wrap_cd:
                raise GatewayError("PROJECT_MISMATCH", "你当前所在目录属于另一个项目，与所在受管终端的项目不一致，拒绝发送。")
            if not caller.get("known") or not (caller.get("verified") or allow_wrap_cd) or not caller.get("wrap_id"):
                raise GatewayError("UNKNOWN_CALLER", "无法通过进程链确认你属于哪个受管终端，拒绝发送。请在 ShellKeep 或 Agux 受管会话中运行，或在 AI 接入中心完成客户端接入。")
            if not caller.get("project_key") or caller.get("project_key") == "project_unknown":
                raise GatewayError("PROJECT_UNKNOWN", "无法确认你所在的项目，拒绝发送。")
        elif is_ext:
            if not caller.get("known") or not caller.get("verified") or not caller.get("endpoint_id"):
                raise GatewayError("UNKNOWN_CALLER", "外部客户端身份未通过认证，拒绝发送。")
            if mode != "all_agent_bus":
                raise GatewayError("CROSS_PROJECT_DENIED", "外部客户端与桌面端通信需要开启「跨项目全互通」模式。")

        caller_ep_for_idem = str(caller.get("endpoint_id") or caller.get("wrap_id") or "")
        idem_k = str(idempotency_key or "").strip()
        if idem_k and not dry_run:
            prev_rec = self.bus.lookup_idempotent(idem_k, owner_ep=caller_ep_for_idem)
            if prev_rec is not None and prev_rec.get("status") == "failed":
                prev_code = str(prev_rec.get("error_code") or "DELIVERY_FAILED")
                if prev_code in ai_bus.RETRYABLE_UNDELIVERED_CODES:
                    # 上次确定没有写入终端（目标在忙、急停等），同一幂等键允许重新发起
                    prev_rec = None
                else:
                    return _fail(
                        prev_code,
                        str(prev_rec.get("error_detail") or "上一次发送失败。"),
                        idempotent_replay=True,
                        status="failed",
                        msg_id=prev_rec["msg_id"],
                        thread_id=prev_rec["thread_id"],
                    )
            if prev_rec is not None:
                st_prev = str(prev_rec.get("status") or "")
                return {
                    "ok": True,
                    "idempotent_replay": True,
                    "queued": st_prev == "queued",
                    "delivered": st_prev in ("delivered", "processing", "replied"),
                    "status": st_prev,
                    "msg_id": prev_rec["msg_id"],
                    "thread_id": prev_rec["thread_id"],
                    "hop": prev_rec["hop"],
                    "reply_text": prev_rec.get("reply_text") or "",
                    **({"message": "消息已排队，会自动送达，不要重发。"} if st_prev == "queued" else {}),
                    **({"conv_id": prev_rec["conv_id"]} if prev_rec.get("conv_id") else {}),
                }

        clean = sanitize_send_text(text)
        if not clean.strip():
            raise GatewayError("EMPTY_TEXT", "发送内容为空。")
        if len(clean.encode("utf-8")) > ai_bus.MAX_BUS_BODY_BYTES:
            raise GatewayError("TEXT_TOO_LONG", f"内容超过 {ai_bus.MAX_BUS_BODY_BYTES} 字节，请精简后再发。")
        if clean.lstrip().startswith(("/", "!")):
            raise GatewayError("COMMAND_PREFIX_BLOCKED", "不允许以 / 或 ! 开头（防止触发目标斜杠命令或 Shell 逃逸）。")

        insts = instances if instances is not None else self.snapshot_terminals()

        # 解析目标终端（支持一次性 target_ref，也支持一步传入 target/locator 或 project+agent）
        consumed_ref = False
        claimed_ref = ""
        target_inst: dict[str, Any] | None = None
        if str(target_ref or "").strip():
            claimed_ref = str(target_ref).strip()
            binding = self._claim_ref(claimed_ref, self.mono())
            if not binding or binding.get("_busy"):
                raise GatewayError("STALE_TARGET", "target_ref 不存在、已用过或已超过 60 秒，请重新解析目标。")
            if not is_federated and binding.get("issued_to") != caller.get("wrap_id"):
                self._release_ref(claimed_ref, True)
                raise GatewayError("MISMATCH", "这个 target_ref 不是签发给你的，拒绝使用。")
            if expected_agent:
                exp_ag = _strict_agent(expected_agent)
                if not exp_ag or exp_ag != binding.get("agent"):
                    self._release_ref(claimed_ref, True)
                    raise GatewayError("MISMATCH", "expected_agent 与目标终端不一致。")
            if expected_project:
                ep_l = expected_project.strip().lower()
                if ep_l not in (str(binding.get("project_display") or "").lower(), str(binding.get("project_key") or "").lower()):
                    self._release_ref(claimed_ref, True)
                    raise GatewayError("MISMATCH", "expected_project 与目标终端不一致。")
            target_inst = next(
                (
                    i for i in insts
                    if (int(binding.get("wrap_pid") or 0) > 1 and int(i.get("wrap_pid") or 0) == int(binding["wrap_pid"]))
                    or (binding.get("endpoint_id") and str(i.get("endpoint_id") or "") == str(binding["endpoint_id"]))
                ),
                None,
            )
            if target_inst is None:
                self._release_ref(claimed_ref, True)
                raise GatewayError("STALE_TARGET", "目标终端已关闭或重启，请重新 list_terminals。")
        else:
            t_loc = str(target or "").strip()
            if t_loc:
                cands = self._match_by_locator(insts, t_loc, "", project, agent, note_contains, caller)
                if not cands and project and agent:
                    ag_strict = _strict_agent(agent)
                    cands = self._candidates(insts, project, ag_strict, note_contains, caller)
            elif project and agent:
                ag_strict = _strict_agent(agent)
                if not ag_strict:
                    raise GatewayError("INVALID_AGENT", "agent 只能是 agy / claude / codex / pi 等已知工具名。")
                cands = self._candidates(insts, project, ag_strict, note_contains, caller)
            else:
                raise GatewayError("INVALID_TARGET_SPEC", "请传入 target（如 '#K32' 或复制位置串），或同时传入 project 与 agent。")
            # 严格外部来源只在已放行项目内选目标；命中的全部未放行时明确指出是哪个项目
            if is_strict_ext and cands:
                hits = cands
                cands = [i for i in hits if self._project_visible_for_caller(i, caller, access)]
                if not cands:
                    not_allowed = self._external_project_error(hits, insts, caller, access)
                    if not_allowed is not None:
                        raise not_allowed
            if not cands:
                if t_loc:
                    old_k, succs = self._find_historical_keep_successors(t_loc, insts, caller)
                    if succs:
                        top_k = succs[0].get("keep_id") or succs[0].get("short_id") or ""
                        raise GatewayError(
                            "TARGET_MOVED",
                            f"旧编号 #{old_k} 已退出或重启；检测到原会话/原窗口当前继任终端为 #{top_k}（{succs[0].get('match_reason') or ''}），请核对后改用新编号重新发起。",
                            previous_keep_id=old_k,
                            candidates=succs,
                        )
                raise GatewayError("NOT_FOUND", "没有找到匹配的目标终端，请先调用 list_terminals(scope='all') 核对。", candidates=self._readonly_candidates(insts, caller))
            if len(cands) > 1:
                raise GatewayError(
                    "AMBIGUOUS",
                    "匹配到多个目标终端，请传入具体编号（如 target='#K32'）或备注关键词。",
                    candidates=[self.public_terminal(i, caller) for i in cands],
                )
            target_inst = cands[0]

        try:
            if self._is_self_inst(target_inst, caller):
                consumed_ref = True
                raise GatewayError("SELF_TARGET", "目标就是你自己所在的终端，不能给自己发送。")
            if str(target_inst.get("state") or "") == "bare_shell" or str(target_inst.get("agent") or "").lower() in ("shell", "zsh", "bash", "fish", "none"):
                consumed_ref = True
                raise GatewayError("NOT_AGENT_FOREGROUND", "目标终端当前是普通命令行（裸 Shell），已硬拦截防止误执行命令。")
            is_gemini = gemini_app_bridge.is_gemini_node(target_inst)
            if is_gemini:
                conv_problem = gemini_app_bridge.GeminiAppBridge.check_conversation_args(gemini_args["conv_id"], gemini_args["conv_action"])
                if conv_problem:
                    raise GatewayError("INVALID_ARGUMENT", conv_problem)

            try:
                self._enforce_target_policy(caller, target_inst, access, insts)
            except GatewayError:
                consumed_ref = True
                raise
            is_cross_project = bool(is_ext or str(target_inst.get("project_key") or "") != str(caller.get("project_key") or ""))

            caller_pub = self._caller_party(caller)
            target_pub = self._target_party(target_inst)
            sender_ep = caller_pub["endpoint_id"]
            target_ep = target_pub["endpoint_id"]
            principal_kind = caller_pub["principal_kind"]
            sender_display_lbl = caller_pub["label"]

            # 因果信封、等待环死锁检测与跳数预算
            causal_ctx = incoming_envelope
            if causal_ctx is None and is_strict_ext and caller.get("client_key") == "gemini_desktop":
                # Gemini.app 正在处理别人的提问时又反过来找终端：沿用那条提问的因果链，否则跳数每轮归一，互问永远停不下来
                causal_ctx = self.bus.open_inbound_envelope(gemini_app_bridge.ENDPOINT_ID)
            env_fields, env_err = self.bus.prepare_causal_envelope(
                sender_ep=sender_ep,
                target_ep=target_ep,
                max_hops_cfg=int(access.get("max_hops") or ai_bus.DEFAULT_MAX_HOPS),
                incoming_envelope=causal_ctx,
            )
            if env_err is not None or env_fields is None:
                consumed_ref = True
                err_d = env_err or {"code": "HOP_LIMIT_EXCEEDED", "error": "超过跳数限制"}
                raise GatewayError(str(err_d["code"]), str(err_d["error"]), **{k: v for k, v in err_d.items() if k not in ("ok", "code", "error")})
            if existing_msg_id:
                # 批准后投递：沿用挂起时登记的线程与跳数；等待批准期间已被停止或结算的不再投递
                held_rec = self.bus.get_message(existing_msg_id)
                if held_rec is None or held_rec.get("status") != "held_confirm":
                    raise GatewayError(
                        str((held_rec or {}).get("error_code") or "MESSAGE_NOT_FOUND"),
                        str((held_rec or {}).get("error_detail") or "这条待确认消息已失效，请重新发送。"),
                        msg_id=existing_msg_id,
                    )
                env_fields = {**env_fields, **{k: held_rec[k] for k in ("thread_id", "hop", "max_hops", "reply_to", "active_chain")}}

            # 双桶限流（本机与联邦发送方统一执行，防高频轰炸）
            if not existing_msg_id:
                rate_err = self.bus.check_rate_and_backoff(sender_ep, target_ep, dry_run=dry_run, skip_pair_backoff=queue_busy)
                if rate_err is not None:
                    raise GatewayError(str(rate_err["code"]), str(rate_err["error"]))

            # 首次确认开关（默认关）：打开时暂扣消息，用户点击「允许」后自动送出；Agux 内部联邦消息已由 Agux 侧把关
            cpid_t = int(target_inst.get("child_pid") or 0)
            cstart_t = int(self.proc_start_reader(cpid_t) or 0) if cpid_t > 1 else 0
            cid_t = str(self.cid_reader(target_inst) or target_inst.get("last_conversation_id") or "")
            pair = (sender_ep, target_ep, cpid_t, cstart_t, cid_t)
            with self._lock:
                need_confirm = self._need_confirm(access) and (is_ext or not is_federated) and pair not in self._confirmed_pairs

            if dry_run:
                return {
                    "ok": True,
                    "dry_run": True,
                    "would_send": True,
                    "confirm_required": bool(need_confirm),
                    "cross_project": is_cross_project,
                    "target": {k: v for k, v in target_pub.items() if not k.startswith("_")},
                    "hop": env_fields["hop"],
                    "max_hops": env_fields["max_hops"],
                    "message": "预检通过：可以向目标发起总线通信。",
                }

            msg_id = str(existing_msg_id or (incoming_envelope or {}).get("msg_id") or ("m_" + secrets.token_hex(6)))
            if need_confirm:
                consumed_ref = True
                raise self._hold_for_confirm(
                    pair=pair,
                    caller=caller,
                    sender_party=caller_pub,
                    target_party=target_pub,
                    text=clean,
                    expect_reply=expect_reply,
                    reason=reason,
                    envelope=env_fields,
                    msg_id=msg_id,
                    already_registered=bool(existing_msg_id),
                    idempotency_key=idem_k,
                    allow_auto_extract=not is_strict_ext and not is_gemini,
                    if_busy="queue" if queue_busy else "reject",
                    gemini_args=gemini_args if is_gemini else None,
                )

            if is_gemini:
                # 随目标条目一路带到投递层，排队重试时不会丢失对话参数
                target_inst = {**target_inst, "_gemini_request": {**gemini_args, "caller_label": self._party_label(caller_pub), "expect_reply": expect_reply}}
            pre_cursor = self._pre_send_cursor(target_inst, target_pub, allow_extract=not is_strict_ext)
            if not existing_msg_id:
                try:
                    self.bus.register_message(
                        msg_id=msg_id,
                        thread_id=env_fields["thread_id"],
                        hop=env_fields["hop"],
                        max_hops=env_fields["max_hops"],
                        reply_to=env_fields["reply_to"],
                        active_chain=env_fields["active_chain"],
                        sender={k: v for k, v in caller_pub.items() if not k.startswith("_")},
                        target={k: v for k, v in target_pub.items() if not k.startswith("_")},
                        body=clean,
                        expect_reply=expect_reply,
                        cursor=pre_cursor,
                        idempotency_key=idem_k,
                        status="delivering",
                        min_total_msgs=int(env_fields.get("thread_total_msgs") or 0),
                        allow_auto_extract=not is_strict_ext and not is_gemini,
                        conv_id=gemini_args["conv_id"] if is_gemini else "",
                    )
                except ValueError as budget_exc:
                    if "THREAD_BUDGET_EXCEEDED" in str(budget_exc):
                        raise GatewayError(
                            "THREAD_BUDGET_EXCEEDED",
                            f"同一对话链累计消息数已达上限（{ai_bus.MAX_THREAD_TOTAL_MSGS} 条），已自动熔断。",
                            thread_id=env_fields["thread_id"],
                        ) from budget_exc
                    raise
            else:
                self.bus.update_delivery_state(msg_id, status="delivering", cursor=pre_cursor)

            doorbell = ai_bus.build_doorbell(
                msg_id=msg_id,
                sender_project=caller_pub["project"],
                sender_agent=caller_pub["agent"],
                sender_short_id=caller_pub["short_id"],
                hop=env_fields["hop"],
                max_hops=env_fields["max_hops"],
                expect_reply=expect_reply,
                sender_label=sender_display_lbl if is_ext else "",
            )

            # 门禁 2（写门铃前）：再次核验急停状态
            if self.bus.is_halted():
                self.bus.update_delivery_state(msg_id, status="failed", error_code="BUS_HALTED", error_detail="写门铃前触发急停")
                raise GatewayError("BUS_HALTED", "投递前 AI 通信已被用户急停。")

            consumed_ref = True
            agux_payload = {
                "schema": ai_bus.BUS_SCHEMA,
                "msg_id": msg_id,
                "thread_id": env_fields["thread_id"],
                "hop": env_fields["hop"],
                "max_hops": env_fields["max_hops"],
                "thread_total_msgs": env_fields.get("thread_total_msgs", env_fields["hop"]),
                "reply_to": env_fields["reply_to"],
                "active_chain": env_fields["active_chain"],
                "expect_reply": bool(expect_reply),
                "target_endpoint_id": target_ep,
                "conversation_epoch": str(target_inst.get("conversation_epoch") or ""),
                "sender": {k: v for k, v in caller_pub.items() if not k.startswith("_")},
                "origin_principal": {
                    "kind": principal_kind,
                    "principal_id": sender_ep,
                    "display_label": sender_display_lbl or caller_pub["project"],
                    "confirmed": True,
                },
                "text": clean,
                "doorbell": doorbell,
            }
            target_inst, result = self._deliver_or_enqueue(
                msg_id=msg_id,
                caller=caller,
                caller_pub=caller_pub,
                target_inst=target_inst,
                target_pub=target_pub,
                doorbell=doorbell,
                agux_payload=agux_payload,
                env_fields=env_fields,
                reason=reason,
                allow_auto_extract=not is_strict_ext and not is_gemini,
                is_gemini=is_gemini,
                queue_busy=queue_busy,
                queue_wait_sec=queue_wait_sec,
                cancel_event=cancel_event,
                on_queued=on_queued,
                accepted_pair=pair,
            )
            if result.get("queued"):
                return {
                    "ok": True,
                    "queued": True,
                    "sent": False,
                    "delivered": False,
                    "replied": False,
                    "status": "queued",
                    "msg_id": msg_id,
                    "thread_id": env_fields["thread_id"],
                    "hop": env_fields["hop"],
                    "max_hops": env_fields["max_hops"],
                    "cross_project": is_cross_project,
                    "target": {k: v for k, v in target_pub.items() if not k.startswith("_")},
                    "queue_position": int(result.get("queue_position") or 1),
                    "expires_at": float(result.get("expires_at") or 0.0),
                    "code": str(result.get("code") or "TARGET_BUSY"),
                    "message": "目标当前忙碌，消息已排队，会自动送达，不要重发。",
                    "hint": f'消息已排队（队位 #{int(result.get("queue_position") or 1)}），会自动送达，不要重发；可调用 wait_for_reply(msg_id="{msg_id}", wait_sec=15) 查询投递与回复状态。',
                }
            channel_used = result["channel"]
            if not result["ok"]:
                if result["code"] in ("BUSY", "TARGET_BUSY"):
                    self.bus.note_pair_busy(sender_ep, target_ep)
                self.bus.update_delivery_state(
                    msg_id,
                    status="failed",
                    channel=channel_used,
                    error_code=result["code"],
                    error_detail=result["error"],
                )
                raise GatewayError(result["code"], result["error"], msg_id=msg_id)
            direct_reply = result["reply_text"]
            direct_source = result["reply_source"]
            audit_id = self._commit_delivered_message(
                msg_id=msg_id,
                thread_id=env_fields["thread_id"],
                hop=env_fields["hop"],
                max_hops=env_fields["max_hops"],
                caller_pub=caller_pub,
                target_inst=target_inst,
                target_pub=target_pub,
                clean_body=clean,
                reason=reason,
                result=result,
                access=access,
            )

            base_resp: dict[str, Any] = {
                "ok": True,
                "sent": True,
                "delivered": True,
                "audit_id": audit_id,
                "msg_id": msg_id,
                "thread_id": env_fields["thread_id"],
                "hop": env_fields["hop"],
                "max_hops": env_fields["max_hops"],
                "channel": channel_used,
                "cross_project": is_cross_project,
                "target": {k: v for k, v in target_pub.items() if not k.startswith("_")},
            }
            if is_gemini:
                return self._finish_gemini_ask(base_resp, result, caller, expect_reply=expect_reply, wait_sec=float(wait_sec or 0.0))
            if direct_reply:
                base_resp["status"] = "replied"
                base_resp["replied"] = True
                base_resp["reply_text"] = sanitize_send_text(direct_reply)
                base_resp["reply_source"] = direct_source
                base_resp["message"] = "已送达并直接收到对方回复。"
                return base_resp

            eff_wait = max(0.0, min(20.0, float(wait_sec or 0.0))) if expect_reply else 0.0
            if expect_reply and eff_wait > 0:
                w_res = self.bus.wait_for_reply(msg_id, caller, wait_sec=eff_wait)
                if w_res.get("ok") and w_res.get("replied"):
                    base_resp["status"] = "replied"
                    base_resp["replied"] = True
                    base_resp["reply_text"] = w_res.get("reply_text") or ""
                    base_resp["reply_source"] = w_res.get("reply_source") or "explicit_reply"
                    base_resp["message"] = "对方已完成处理并回传答复。"
                    return base_resp
                base_resp["status"] = str(w_res.get("status") or "delivered")
                base_resp["replied"] = False
                base_resp["hint"] = w_res.get("hint") or f'对方仍在思考处理中，可继续调用 wait_for_reply(msg_id="{msg_id}", wait_sec=15) 获取回复。'
                base_resp["message"] = "门铃已送达并触发执行，对方正在处理中。"
                return base_resp

            base_resp["status"] = "delivered"
            base_resp["replied"] = False
            base_resp["message"] = "已投递到目标终端。"
            return base_resp
        finally:
            if claimed_ref:
                self._release_ref(claimed_ref, consumed_ref)

    def _finish_gemini_ask(
        self,
        base_resp: dict[str, Any],
        result: dict[str, Any],
        caller: dict[str, Any],
        *,
        expect_reply: bool,
        wait_sec: float,
    ) -> dict[str, Any]:
        """#G1 已收到提问后的等待与返回；总带上 conv_id，方便提问方下一轮继续追问。"""
        msg_id = base_resp["msg_id"]
        resp = {
            **base_resp,
            "status": "delivered",
            "replied": False,
            "conv_id": result.get("conv_id") or "",
            "focus_preserved": bool(result.get("focus_preserved")),
            "clipboard_preserved": bool(result.get("clipboard_preserved")),
            "message": "已发送到 Gemini.app。",
        }
        if not expect_reply or wait_sec <= 0:
            return resp
        # 总线单次等待上限 20 秒，这里分段续等
        deadline = time.monotonic() + min(GEMINI_WAIT_MAX_SEC, wait_sec)
        while True:
            waited = self.bus.wait_for_reply(msg_id, caller, wait_sec=max(0.0, deadline - time.monotonic()))
            if not waited.get("ok") or waited.get("replied") or time.monotonic() >= deadline:
                break
        resp["conv_id"] = waited.get("conv_id") or resp["conv_id"]
        if not waited.get("ok"):
            return {**resp, "ok": False, "status": str(waited.get("status") or "failed"), "code": waited.get("code"), "error": waited.get("error"), "message": waited.get("error")}
        if waited.get("replied"):
            resp.update(status="replied", replied=True, reply_text=waited.get("reply_text") or "", reply_source=waited.get("reply_source") or "", message="Gemini.app 已回复。")
            if waited.get("reply_page_hint"):
                resp["reply_page_hint"] = waited["reply_page_hint"]
            return resp
        resp.update(status=str(waited.get("status") or "delivered"), hint=waited.get("hint") or "", message="Gemini.app 还在回答，可稍后用 wait_for_reply 取回结果。")
        return resp

    def _deliver_to_gemini_app(self, target_inst: dict[str, Any], agux_payload: dict[str, Any]) -> dict[str, Any]:
        """把消息派发给本机 Gemini.app；返回字段与 _deliver_once 其他通道一致，另带对话编号。"""
        bridge = self.get_gemini_app_bridge()
        if bridge is None:
            return {"ok": False, "code": "GEMINI_NOT_AVAILABLE", "error": "当前无法连接 Gemini.app。"}
        request = target_inst.get("_gemini_request") or {}
        msg_id = str(agux_payload["msg_id"])
        rec = self.bus.get_message(msg_id) or {}
        sent = bridge.dispatch_message(
            msg_id=msg_id,
            text=str(agux_payload["text"]),
            conv_id=str(request.get("conv_id") or ""),
            action=str(request.get("conv_action") or "new"),
            auto_gc=bool(request.get("auto_gc")),
            caller_label=str(request.get("caller_label") or ""),
            reply_token=str(rec.get("reply_token") or ""),
            expect_reply=bool(request.get("expect_reply", True)),
        )
        if sent["ok"] and sent.get("conv_id"):
            self.bus.set_message_conversation(msg_id, str(sent["conv_id"]))
        return {k: v for k, v in sent.items() if k != "task"}

    def _enforce_target_policy(
        self,
        caller: dict[str, Any],
        target_inst: dict[str, Any],
        access: dict[str, Any],
        insts: list[dict[str, Any]],
    ) -> None:
        """目标终端的权限门禁：项目归属、双向屏蔽、外部白名单、高危终端、跨项目范围。受理时与排队期间每次重试都执行。"""
        proj_key = str(target_inst.get("project_key") or "")
        proj_disp = clean_display_text(target_inst.get("project_display") or "")
        if not proj_key or proj_key == "project_unknown":
            raise GatewayError("PROJECT_UNKNOWN", "无法确认目标终端所属项目，拒绝发送。")
        # 项目黑名单双向生效：屏蔽项目既不发也不收
        blocked_set = {str(x).strip().lower() for x in (access.get("blocked_projects") or []) if str(x).strip()}
        if blocked_set & {str(caller.get("project_key") or "").lower(), str(caller.get("project_display") or "").lower()}:
            raise GatewayError("PROJECT_BLOCKED", "你所在的项目已被用户设为禁止 AI 跨终端通信。")
        if blocked_set & {proj_key.lower(), proj_disp.lower()}:
            raise GatewayError("PROJECT_BLOCKED", "目标项目已被用户加入 AI 通信屏蔽名单，拒绝发送。")
        if self._is_strict_external_caller(caller):
            not_allowed = self._external_project_error([target_inst], insts, caller, access)
            if not_allowed is not None:
                raise not_allowed
            if self._is_danger_target_inst(target_inst) and not access.get("external_allow_danger_targets"):
                raise GatewayError(
                    "DANGER_TARGET_BLOCKED",
                    "目标终端运行在高危免审批模式（--dangerously-skip-permissions），默认禁止远程/文件夹通道直接投递；如确需放行，请在「AI 接入中心 → 高级与全局规则」中手动开启。",
                )
        is_ext = self._is_external_caller(caller)
        if is_ext and access["mode"] != "all_agent_bus":
            raise GatewayError("CROSS_PROJECT_DENIED", "外部客户端与桌面端通信需要开启「跨项目全互通」模式。")
        if access["mode"] == "same_project_send" and proj_key != str(caller.get("project_key") or ""):
            raise GatewayError(
                "CROSS_PROJECT_DENIED",
                "当前处于「仅同项目」模式，跨项目直连未放开。请让用户在 ShellKeep 顶栏/设置中切换为「跨项目全互通」。",
                candidates=self._same_project_suggestions(insts, caller, target_inst.get("agent") or ""),
            )

    def _pre_send_cursor(self, target_inst: dict[str, Any], target_pub: dict[str, Any], *, allow_extract: bool) -> dict[str, Any] | None:
        """发送前的会话日志游标，供自动摘取回复兜底；远程 HTTPS 与文件夹通道禁止自动摘取，只接受显式 reply_terminal。"""
        if target_pub["owner_bus"] != "shellkeep" or not allow_extract or gemini_app_bridge.is_gemini_node(target_inst):
            return None
        live_cid_strict = str(self.cid_reader(target_inst) or "")
        cid = live_cid_strict or str(target_inst.get("last_conversation_id") or "")
        return ai_bus.snapshot_session_cursor(target_pub["agent"], cid, str(target_inst.get("cwd") or ""))

    def _deliver_once(
        self,
        target_inst: dict[str, Any],
        doorbell: str,
        agux_payload: dict[str, Any],
        *,
        caller: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """投递一次，返回统一结果；Agux 内部目标走联邦总线，其余写本机终端门铃。"""
        base = {"ok": False, "channel": "", "code": "", "error": "", "reply_text": "", "reply_source": "", "text_written": False}
        if gemini_app_bridge.is_gemini_node(target_inst):
            return {**base, "channel": "gemini_ax", **self._deliver_to_gemini_app(target_inst, agux_payload)}
        if str(target_inst.get("owner_bus") or "shellkeep") != "agux":
            tid_cur = threading.get_ident()
            with self._lock:
                self._last_write_flags.pop(tid_cur, None)
                self._local_deliver_ctx[tid_cur] = {
                    "caller": caller,
                    "msg_id": str(agux_payload.get("msg_id") or ""),
                }
            try:
                ok, channel, code, error = self._deliver_bus_doorbell_local(target_inst, doorbell)
            finally:
                with self._lock:
                    self._local_deliver_ctx.pop(tid_cur, None)
            with self._lock:
                wmeta = self._last_write_flags.pop(tid_cur, None) or {}
            text_written = (not ok) and (bool(wmeta.get("text_written")) or _is_post_write_enter_error(code, error))
            return {
                **base,
                "ok": ok,
                "channel": channel,
                "code": code,
                "error": error,
                "text_written": text_written,
                "written_wall": float(wmeta.get("written_wall") or 0.0),
                "legacy_period_attempted": bool(wmeta.get("legacy_period_attempted")),
                "enter_result_unknown": bool(wmeta.get("enter_result_unknown")),
                "baseline_cid": wmeta.get("baseline_cid"),
                "baseline_child_pid": wmeta.get("baseline_child_pid"),
                "baseline_child_start": wmeta.get("baseline_child_start"),
                "baseline_epoch": wmeta.get("baseline_epoch"),
            }
        transport = target_inst.get("_agux_transport")
        if not isinstance(transport, dict):
            return {
                **base,
                "code": "SEND_UNSUPPORTED",
                "error": "目标位于 Agux 内部，当前尚未检测到 Agux 导出的 ai-endpoints.json / shellkeep-bus.cap（v1b.*）总线凭据。",
            }
        res = ai_bus.call_agux_bus(transport, "send", agux_payload, timeout=12.0)
        channel = str(res.get("channel") or "agux_bus")
        if not res.get("ok"):
            return {**base, "channel": channel, "code": str(res.get("code") or "DELIVERY_FAILED"), "error": str(res.get("error") or "Agux 拒绝投递")}
        return {
            **base,
            "ok": True,
            "channel": channel,
            "reply_text": str(res.get("reply_text") or "").strip(),
            "reply_source": str(res.get("reply_source") or "agux_direct"),
        }

    def _is_queueable_block(self, code: str, target_inst: dict[str, Any], error: str = "") -> bool:
        """这次受阻是否值得排队等：
        - 正常忙碌、用户输入中、等待权限审批（排到过期绝不自动按键）；
        - 短暂切到 bash/子命令（NOT_AGENT_FOREGROUND，且不是永久裸 Shell）或切号中子进程刚退出（STALE_ENDPOINT）；
        - 短暂未知态或可自动重画的残影窗口（满意度调查弹窗与自动重画连续失败熔断锁绝不入队）。"""
        if code in ("TARGET_BUSY", "BUSY", "USER_TYPING", "AWAITING_APPROVAL"):
            return True
        if code == "NOT_AGENT_FOREGROUND":
            return str(target_inst.get("state") or "") != "bare_shell" and str(target_inst.get("agent") or "").lower() not in ("shell", "zsh", "bash", "fish", "none")
        if code == "STALE_ENDPOINT":
            # 切号暂停/恢复瞬间子进程刚退出，允许进入排队走 60s 宽限期
            return str(target_inst.get("state") or "") in ("pausing", "paused", "resuming", "running")
        if code != "UNKNOWN_STATE":
            return False
        err_s = str(error or "")
        # K132（K100-1620 补充要求 ③）：满意度调查弹窗与后台锁挂死不排队；
        # 其余任何残影或状态不明（无草稿/审批/调查弹窗）一律进入排队等待恢复，绝不直接丢回给发送方！
        if "满意度调查" in err_s:
            return False
        if str(target_inst.get("owner_bus") or "") == "agux":
            detail: dict[str, Any] = target_inst
        else:
            cid = str(self.cid_reader(target_inst) or target_inst.get("last_conversation_id") or "")
            detail = dict(self.activity_reader(target_inst, cid) or {})
        if str(detail.get("activity") or "") == "stalled_background":
            return False
        return True

    @staticmethod
    def _caller_queue_snapshot(caller: dict[str, Any]) -> dict[str, Any]:
        """持久排队保存的最小调用方身份快照：不含任何密钥、令牌或正文。"""
        snap: dict[str, Any] = {
            "known": bool(caller.get("known")),
            "verified": bool(caller.get("verified")),
            "wrap_chain_verified": bool(caller.get("wrap_chain_verified")),
            "is_external": bool(caller.get("is_external")),
            "project": str(caller.get("project") or ""),
            "project_key": str(caller.get("project_key") or ""),
            "project_display": str(caller.get("project_display") or caller.get("project") or ""),
            "agent": str(caller.get("agent") or ""),
            "keep_id": str(caller.get("keep_id") or ""),
            "wrap_pid": int(caller.get("wrap_pid") or 0),
            "started_at_ms": int(caller.get("started_at_ms") or 0),
            "wrap_id": str(caller.get("wrap_id") or ""),
            "endpoint_id": str(caller.get("endpoint_id") or ""),
            "principal_kind": str(caller.get("principal_kind") or ""),
            "client_key": str(caller.get("client_key") or ""),
            "client_label": str(caller.get("client_label") or ""),
            "label": str(caller.get("label") or ""),
            "owner_bus": str(caller.get("owner_bus") or ""),
            "_federated_bus": bool(caller.get("_federated_bus")),
        }
        if isinstance(caller.get("allowed_projects"), list):
            snap["allowed_projects"] = [str(x) for x in caller["allowed_projects"]]
        return snap

    def _commit_delivered_message(
        self,
        *,
        msg_id: str,
        thread_id: str,
        hop: int,
        max_hops: int,
        caller_pub: dict[str, Any],
        target_inst: dict[str, Any],
        target_pub: dict[str, Any],
        clean_body: str,
        reason: str,
        result: dict[str, Any],
        access: dict[str, Any],
        clear_unsubmitted: bool = False,
    ) -> str:
        """统一提交已送达的门铃记录（直投与后台排队投递共用），确保审计、状态更新与终态回调口径一致。"""
        sender_ep = str(caller_pub.get("endpoint_id") or "")
        channel_used = str(result.get("channel") or "")
        direct_reply = str(result.get("reply_text") or "")
        direct_source = str(result.get("reply_source") or "")
        self.bus.note_delivery_committed(sender_ep)
        self.bus.update_delivery_state(
            msg_id,
            status="replied" if direct_reply else "delivered",
            channel=channel_used,
            direct_reply_text=direct_reply,
            direct_reply_source=direct_source,
            cursor=result.get("cursor"),
            clear_unsubmitted=clear_unsubmitted,
        )
        audit_id = msg_id[-6:]
        summary_s = re.sub(r"\s+", " ", clean_body.strip())[:60]
        self._record_audit({
            "audit_id": audit_id,
            "msg_id": msg_id,
            "thread_id": thread_id,
            "hop": hop,
            "channel": channel_used,
            "at": self.clock(),
            "from": f"{caller_pub.get('project')}/{caller_pub.get('agent')}#{caller_pub.get('short_id')}",
            "to": f"{target_pub.get('project')}/{target_pub.get('agent')}#{target_pub.get('short_id')}",
            "summary": summary_s,
            "sha256": hashlib.sha256(clean_body.encode("utf-8")).hexdigest(),
            "reason": clean_display_text(reason, 60),
            "result": "sent",
        })
        with self._lock:
            if access.get("flash_on_send"):
                self.last_flash = {
                    "wrap_pid": int(target_inst.get("wrap_pid") or 0),
                    "keep_id": str(target_pub.get("keep_id") or ""),
                    "at": self.clock(),
                    "audit_id": audit_id,
                    "msg_id": msg_id,
                }
        self._bump()
        body_bytes = len(clean_body.encode("utf-8"))
        self._log(
            "ok",
            "AI 总线已投递门铃",
            f"{caller_pub.get('project')}/{caller_pub.get('agent')}#{caller_pub.get('short_id')} → "
            f"{target_pub.get('project')}/{target_pub.get('agent')}#{target_pub.get('short_id')}｜#{msg_id}（{channel_used} · {body_bytes} 字节 · 第 {hop}/{max_hops} 跳）",
        )
        return audit_id

    def queue_runtime_info(self, msg_id: str) -> dict[str, Any]:
        with self._lock:
            return dict(self._queue_runtime.get(msg_id) or {})

    def _deliver_or_enqueue(
        self,
        *,
        msg_id: str,
        caller: dict[str, Any],
        caller_pub: dict[str, Any],
        target_inst: dict[str, Any],
        target_pub: dict[str, Any],
        doorbell: str,
        agux_payload: dict[str, Any],
        env_fields: dict[str, Any],
        reason: str,
        allow_auto_extract: bool,
        is_gemini: bool,
        queue_busy: bool,
        queue_wait_sec: float,
        cancel_event: threading.Event | None,
        on_queued: Callable[[dict[str, Any]], None] | None,
        accepted_pair: tuple[str, str, int, int, str],
    ) -> tuple[dict[str, Any], dict[str, Any]]:
        """即时首投；if_busy='queue' 遇可自愈阻塞时写入 bus_mailbox.json 持久排队（不复制敏感正文）并唤醒后台排班器。
        对刚回完消息 0.4s 内的短暂 UNKNOWN_STATE 先做一次短重尝，减少无谓排队。"""
        def _handle_text_written(cur_inst: dict[str, Any], cur_res: dict[str, Any], cur_cursor: dict[str, Any] | None) -> tuple[dict[str, Any], dict[str, Any]]:
            # 门铃文字已写入目标输入框但尚未提交回车：统一入口登记残留恢复器，首次与短重试共用，绝不漏登或重写正文（Codex v4 P1-1）
            commit_ctx = {
                "thread_id": env_fields["thread_id"],
                "hop": env_fields["hop"],
                "max_hops": env_fields["max_hops"],
                "caller_pub": caller_pub,
                "target_pub": target_pub,
                "clean_body": str(agux_payload.get("text") or ""),
                "reason": reason,
                "cursor": cur_cursor,
                "access": self._access(),
            }
            self._register_unsubmitted_doorbell(
                target_inst=cur_inst,
                msg_id=msg_id,
                doorbell=doorbell,
                channel=str(cur_res.get("channel") or "wrap_pty_bus"),
                code=str(cur_res.get("code") or "NOT_AGENT_FOREGROUND"),
                error=str(cur_res.get("error") or "门铃文字已写入但未提交回车"),
                written_wall=float(cur_res.get("written_wall") or 0.0) or None,
                legacy_period_attempted=bool(cur_res.get("legacy_period_attempted")),
                enter_result_unknown=bool(cur_res.get("enter_result_unknown")),
                baseline_cid=cur_res.get("baseline_cid"),
                baseline_child_pid=cur_res.get("baseline_child_pid"),
                baseline_child_start=cur_res.get("baseline_child_start"),
                baseline_epoch=cur_res.get("baseline_epoch"),
                accepted_pair=accepted_pair,
                caller_snapshot=self._caller_queue_snapshot(caller),
                commit_ctx=commit_ctx,
                wake=not queue_busy,
            )
            if not queue_busy:
                return cur_inst, cur_res
            now_wall = self.clock()
            ttl_sec = max(ai_bus.QUEUE_TTL_MIN_SEC, min(ai_bus.QUEUE_TTL_MAX_SEC, float(ai_bus.QUEUE_TTL_DEFAULT_SEC)))
            expires_at = round(now_wall + ttl_sec, 3)
            queue_meta = {
                "enqueued_at": round(now_wall, 3),
                "expires_at": expires_at,
                "ttl_sec": ttl_sec,
                "accepted_pair": list(accepted_pair),
                "target_wrap_pid": int(cur_inst.get("wrap_pid") or 0),
                "target_started_at_ms": int(cur_inst.get("started_at_ms") or 0),
                "target_owner_bus": str(target_pub.get("owner_bus") or "shellkeep"),
                "target_endpoint_id": str(target_pub.get("endpoint_id") or ""),
                "target_conversation_epoch": str(cur_inst.get("conversation_epoch") or ""),
                "caller_snapshot": self._caller_queue_snapshot(caller),
                "doorbell": doorbell,
                "reason": clean_display_text(reason, 60),
                "allow_auto_extract": bool(allow_auto_extract),
                "origin_principal": dict(agux_payload.get("origin_principal") or {}),
                "thread_total_msgs": int(env_fields.get("thread_total_msgs") or env_fields["hop"]),
                "unsubmitted_residual": True,
            }
            ok_enq, pos_or_code, err_enq = self.bus.enqueue_message(
                msg_id,
                queue_meta=queue_meta,
                channel=str(cur_res.get("channel") or "wrap_pty_bus"),
            )
            if not ok_enq:
                if str(pos_or_code or "") == "ALREADY_DELIVERED":
                    return cur_inst, {**cur_res, "ok": True, "queued": False, "code": "", "error": ""}
                raise GatewayError(str(pos_or_code or "QUEUE_FULL"), err_enq or "排队已满，消息未送出。", msg_id=msg_id)
            self._wake_queue_dispatcher()
            return cur_inst, {
                **cur_res,
                "ok": True,
                "queued": True,
                "queue_position": int(pos_or_code),
                "expires_at": expires_at,
                "code": "UNSUBMITTED_DOORBELL_PENDING",
            }

        cursor = self._pre_send_cursor(target_inst, target_pub, allow_extract=allow_auto_extract)
        result = {**self._deliver_once(target_inst, doorbell, agux_payload, caller=caller), "cursor": cursor}
        if result["ok"]:
            return target_inst, result
        if result.get("text_written"):
            return _handle_text_written(target_inst, result, cursor)
        if not queue_busy:
            return target_inst, result
        if not self._is_queueable_block(result["code"], target_inst, result.get("error") or ""):
            return target_inst, result

        # 刚结束一轮、提示符正在重绘（UNKNOWN_STATE）：短等 0.4s 立即复测一次，避免无谓入队
        if result["code"] == "UNKNOWN_STATE":
            if cancel_event is not None and cancel_event.wait(QUEUE_POLL_SEC):
                return target_inst, {**result, "code": "QUEUE_CANCELLED", "error": "排队已取消，消息未送出。"}
            if cancel_event is None:
                self.sleep(QUEUE_POLL_SEC)
            try:
                target_inst = self._revalidate_queued(msg_id, caller, target_inst, accepted_pair)
            except GatewayError as exc:
                return target_inst, {**result, "code": exc.code, "error": exc.message}
            cursor2 = self._pre_send_cursor(target_inst, target_pub, allow_extract=allow_auto_extract)
            result = {**self._deliver_once(target_inst, doorbell, agux_payload, caller=caller), "cursor": cursor2}
            if result["ok"]:
                return target_inst, result
            if result.get("text_written"):
                return _handle_text_written(target_inst, result, cursor2)
            if not self._is_queueable_block(result["code"], target_inst, result.get("error") or ""):
                return target_inst, result

        if cancel_event is not None and cancel_event.is_set():
            return target_inst, {**result, "code": "QUEUE_CANCELLED", "error": "排队已取消，消息未送出。"}

        # 进入持久自动排队（默认 TTL 1800s / 30 分钟，夹在 [60, 7200]s；不复制敏感正文，仅引用信箱 rec["body"]）
        now_wall = self.clock()
        ttl_sec = max(ai_bus.QUEUE_TTL_MIN_SEC, min(ai_bus.QUEUE_TTL_MAX_SEC, float(ai_bus.QUEUE_TTL_DEFAULT_SEC)))
        expires_at = round(now_wall + ttl_sec, 3)
        queue_meta: dict[str, Any] = {
            "enqueued_at": round(now_wall, 3),
            "expires_at": expires_at,
            "ttl_sec": ttl_sec,
            "accepted_pair": list(accepted_pair),
            "target_wrap_pid": int(target_inst.get("wrap_pid") or 0),
            "target_started_at_ms": int(target_inst.get("started_at_ms") or 0),
            "target_owner_bus": str(target_pub.get("owner_bus") or "shellkeep"),
            "target_endpoint_id": str(target_pub.get("endpoint_id") or ""),
            "target_conversation_epoch": str(target_inst.get("conversation_epoch") or ""),
            "caller_snapshot": self._caller_queue_snapshot(caller),
            "doorbell": doorbell,
            "reason": clean_display_text(reason, 60),
            "allow_auto_extract": bool(allow_auto_extract),
            "origin_principal": dict(agux_payload.get("origin_principal") or {}),
            "thread_total_msgs": int(env_fields.get("thread_total_msgs") or env_fields["hop"]),
        }
        if is_gemini and isinstance(target_inst.get("_gemini_request"), dict):
            queue_meta["gemini_request"] = dict(target_inst["_gemini_request"])

        ok_enq, pos_or_code, err_enq = self.bus.enqueue_message(
            msg_id,
            queue_meta=queue_meta,
            channel=str(result.get("channel") or ""),
        )
        if not ok_enq:
            if str(pos_or_code or "") == "ALREADY_DELIVERED":
                return target_inst, {**result, "ok": True, "queued": False, "code": "", "error": ""}
            raise GatewayError(str(pos_or_code or "QUEUE_FULL"), err_enq or "排队已满，消息未送出。", msg_id=msg_id)
        q_pos = int(pos_or_code)
        first_delay = float(self.queue_poll_schedule[0]) if self.queue_poll_schedule else 2.0
        with self._lock:
            self._queue_runtime[msg_id] = {
                "attempts": 0,
                "next_try_mono": self.mono() + first_delay,
                "last_block_code": str(result.get("code") or "TARGET_BUSY"),
                "last_block_error": str(result.get("error") or ""),
            }
        if on_queued is not None:
            try:
                on_queued({
                    "msg_id": msg_id,
                    "code": result["code"],
                    "error": result["error"],
                    "queue_position": q_pos,
                    "expires_at": expires_at,
                    "queue_wait_sec": ttl_sec,
                })
            except Exception as exc:
                self._log("warn", "AI 排队状态回调异常", str(exc)[:200])
        self._wake_queue_dispatcher()
        return target_inst, {
            **result,
            "ok": True,
            "queued": True,
            "queue_position": q_pos,
            "expires_at": expires_at,
        }

    # ---------- 持久排队后台排班器（阶段 A 零写盘预检 + 阶段 B 二次身份核验与原子防重提交） ----------
    def start_queue_dispatcher(self) -> None:
        if self.offline:
            return
        with self._queue_thread_lock:
            if self._queue_thread is not None and self._queue_thread.is_alive():
                return
            self._queue_stop_event.clear()
            t = threading.Thread(target=self._queue_dispatcher_loop, name="sk-ai-queue-dispatcher", daemon=True)
            self._queue_thread = t
            t.start()

    def stop_queue_dispatcher(self, join_timeout: float = 2.0) -> None:
        self._queue_stop_event.set()
        with self.bus._cond:
            self.bus._cond.notify_all()
        with self._queue_thread_lock:
            t = self._queue_thread
            self._queue_thread = None
        if t is not None and t.is_alive() and t is not threading.current_thread():
            t.join(timeout=max(0.1, join_timeout))

    def _wake_queue_dispatcher(self) -> None:
        if self.auto_start_queue_dispatcher and not self.offline:
            self.start_queue_dispatcher()
        with self.bus._cond:
            self._queue_wake_gen += 1
            self.bus._cond.notify_all()

    def _queue_dispatcher_loop(self) -> None:
        while not self._queue_stop_event.is_set():
            with self.bus._cond:
                gen_before = self._queue_wake_gen
            try:
                delay = self.process_queue_once(force=False)
            except Exception as exc:
                self._log("warn", "AI 自动排队排班器异常", str(exc)[:200])
                delay = 2.0
            if self._queue_stop_event.is_set():
                break
            with self.bus._cond:
                if self._queue_stop_event.is_set():
                    break
                if self._queue_wake_gen != gen_before:
                    continue
                # 队列与残留表均为空时 delay is None -> 休眠等待唤醒，0 CPU、0 写盘且绝不丢唤醒
                self.bus._cond.wait(timeout=delay)

    def _revalidate_queued_record(
        self,
        rec: dict[str, Any],
        *,
        allow_transient: bool = True,
    ) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
        """按最新配置与运行实例复核排队记录：权限、屏蔽名单、目标存活、同进程同会话（K132 a）。
        allow_transient=True 时，切号期间短暂读不到 cid 返回可宽限异常（持续 60s 再判失败），绝不提前杀单。"""
        q_meta = rec.get("queue") if isinstance(rec.get("queue"), dict) else {}
        caller = dict(q_meta.get("caller_snapshot") or {})
        raw_pair = list(q_meta.get("accepted_pair") or [])
        if len(raw_pair) != 5:
            raise GatewayError("STALE_ENDPOINT", "排队记录缺少目标会话指纹，未送出。")
        accepted_pair = (str(raw_pair[0]), str(raw_pair[1]), int(raw_pair[2]), int(raw_pair[3]), str(raw_pair[4]))
        access = self._access()
        if access["mode"] not in ("same_project_send", "all_agent_bus"):
            raise GatewayError("SEND_DISABLED", "排队期间发送权限已关闭，消息未送出。")
        msg_id = str(rec.get("msg_id") or "")
        latest_rec = self.bus.get_message(msg_id)
        if latest_rec is None or ai_bus.is_settled_record(latest_rec):
            raise GatewayError(
                str((latest_rec or {}).get("error_code") or "MESSAGE_NOT_FOUND"),
                str((latest_rec or {}).get("error_detail") or "排队中的消息已失效，未送出。"),
            )
        target_ep = str(q_meta.get("target_endpoint_id") or (rec.get("target") or {}).get("endpoint_id") or "")
        wrap_pid = int(q_meta.get("target_wrap_pid") or 0)
        started_at_ms = int(q_meta.get("target_started_at_ms") or 0)
        owner_bus = str(q_meta.get("target_owner_bus") or (rec.get("target") or {}).get("owner_bus") or "shellkeep")
        insts = self._raw_instances()
        live: dict[str, Any] | None = None
        if wrap_pid > 1 and owner_bus == "shellkeep":
            live = next((i for i in insts if int(i.get("wrap_pid") or 0) == wrap_pid), None)
            if live is None:
                raise GatewayError("STALE_TARGET", "排队期间目标终端已关闭或重启，消息未送出，请重新选择目标。")
            if started_at_ms and int(live.get("started_at_ms") or 0) != started_at_ms:
                raise GatewayError("STALE_ENDPOINT", "排队期间目标终端已被另一个实例替换，消息未送出，请重新选择目标。")
            self._check_queued_identity(caller, live, access, accepted_pair, allow_transient=allow_transient)
        elif target_ep:
            live = next((i for i in insts if str(i.get("endpoint_id") or "") == target_ep), None)
            if live is None:
                raise GatewayError("STALE_TARGET", "排队期间目标终端已离线，消息未送出，请重新选择目标。")
            old_epoch = str(q_meta.get("target_conversation_epoch") or "")
            new_epoch = str(live.get("conversation_epoch") or "")
            if old_epoch and new_epoch and new_epoch != old_epoch:
                raise GatewayError("STALE_ENDPOINT", "排队期间目标会话已切换，消息未送出，请重新选择目标。")
        if live is None:
            raise GatewayError("STALE_TARGET", "排队期间无法定位目标终端，消息未送出。")
        fresh = dict(live)
        if isinstance(q_meta.get("gemini_request"), dict):
            fresh["_gemini_request"] = dict(q_meta["gemini_request"])
        self._enforce_target_policy(caller, fresh, access, insts)
        return fresh, caller, access

    def _probe_queued_target_ready(self, target_inst: dict[str, Any]) -> tuple[str, str, str]:
        """阶段 A 只读轻预检（复用 _evaluate_local_target_for_delivery 单一真源，含宿主核验与自动重画，0 写门铃、0 写盘）。
        返回 ('ready'|'busy'|'transient'|'fail', code, error)。"""
        if gemini_app_bridge.is_gemini_node(target_inst):
            return "ready", "", ""
        if str(target_inst.get("owner_bus") or "shellkeep") == "agux":
            if str(target_inst.get("activity") or "") in BUSY_ACTIVITIES:
                return "busy", "TARGET_BUSY", "目标终端仍在忙碌中。"
            return "ready", "", ""
        # 若测试覆写了 _deliver_bus_doorbell_local，交由阶段 B 调 _deliver_once 裁决
        if getattr(self._deliver_bus_doorbell_local, "__func__", None) is not AiGateway._deliver_bus_doorbell_local:
            return "ready", "", ""

        ev = self._evaluate_local_target_for_delivery(target_inst, allow_redraw=True)
        if ev.get("ready"):
            return "ready", "", ""
        code = str(ev.get("code") or "UNKNOWN_STATE")
        err = str(ev.get("error") or "")
        # 短暂可恢复异常（短暂前台执行 bash、切号中子进程刚退出）：走 60s 宽限期，不立即杀单
        if code in ("NOT_AGENT_FOREGROUND", "STALE_ENDPOINT"):
            if str(target_inst.get("state") or "") == "bare_shell":
                return "fail", code, err
            return "transient", code, err
        # 等待审批：持续排到 TTL 过期，期间绝不自动按键
        if code == "AWAITING_APPROVAL":
            return "busy", code, err
        if self._is_queueable_block(code, target_inst, err):
            return "busy", code, err
        return "fail", code, err

    def _schedule_queue_backoff(self, msg_id: str, code: str, error: str, *, clear_transient: bool = True) -> float:
        sched = self.queue_poll_schedule or QUEUE_BACKOFF_SCHEDULE
        with self._lock:
            rt = self._queue_runtime.get(msg_id)
            if rt is None:
                rt = {"attempts": 0}
                self._queue_runtime[msg_id] = rt
            idx = min(int(rt.get("attempts") or 0), len(sched) - 1)
            delay = float(sched[idx])
            rt["attempts"] = int(rt.get("attempts") or 0) + 1
            rt["next_try_mono"] = self.mono() + delay
            rt["last_block_code"] = str(code or "TARGET_BUSY")
            rt["last_block_error"] = str(error or "")
            if clear_transient:
                rt.pop("transient_since_mono", None)
        return delay

    def _handle_queue_transient(self, msg_id: str, code: str, error: str) -> tuple[bool, float]:
        """短暂状态宽限计时（纯内存 0 写盘）：未满 60s 返回 (False, delay) 继续等；超过 60s 返回 (True, 0.0) 结算失败。"""
        now_m = float(self.mono())
        grace = float(getattr(self, "queue_transient_grace_sec", QUEUE_TRANSIENT_GRACE_SEC))
        with self._lock:
            rt = self._queue_runtime.setdefault(msg_id, {"attempts": 0})
            since = rt.get("transient_since_mono")
            if not isinstance(since, (int, float)):
                rt["transient_since_mono"] = now_m
                since = now_m
            elapsed = now_m - float(since)
        if elapsed >= grace:
            return True, 0.0
        delay = self._schedule_queue_backoff(msg_id, code, error, clear_transient=False)
        return False, min(delay, max(0.05, grace - elapsed))

    def process_queue_once(self, *, force: bool = False) -> float | None:
        """执行一轮持久排队扫描（严格按目标 FIFO、忙时 0 写盘、空闲后二次核验身份并原子防重提交）。
        同时巡检后台残留未提交门铃并执行安全仅补回车或 1 分钟卡死告警；返回距下次唤醒的秒数。"""
        unsub_wake = self._handle_unsubmitted_doorbells_tick()
        queued_list = self.bus.list_queued_records()
        if not queued_list:
            with self._lock:
                self._queue_runtime.clear()
            return unsub_wake

        now_wall = self.clock()
        now_mono = self.mono()
        halted = self.bus.is_halted()
        next_wake: float | None = unsub_wake
        seen_targets: set[str] = set()

        def _consider_wake(sec: float) -> None:
            nonlocal next_wake
            s_val = max(0.02, float(sec))
            if next_wake is None or s_val < next_wake:
                next_wake = s_val

        for rec in queued_list:
            msg_id = str(rec.get("msg_id") or "")
            q_meta = rec.get("queue") if isinstance(rec.get("queue"), dict) else {}
            target_ep = str(q_meta.get("target_endpoint_id") or (rec.get("target") or {}).get("endpoint_id") or "")
            expires_at = float(q_meta.get("expires_at") or 0.0)

            # 1) 超时结算（即使急停、排在队尾或前方存在未提交残留，到期立即落盘 QUEUE_EXPIRED，保证发送方可查精确原因）
            if expires_at > 0.0 and now_wall >= expires_at:
                rt = self.queue_runtime_info(msg_id)
                last_err = str(rt.get("last_block_error") or "").strip()
                ttl_show = int(round(float(q_meta.get("ttl_sec") or ai_bus.QUEUE_TTL_DEFAULT_SEC)))
                detail = f"排队等待已超时（超过 {ttl_show} 秒），目标仍未能接收，消息未送出。" + (f"（最近阻塞：{last_err}）" if last_err else "")
                self.bus.update_delivery_state(msg_id, status="failed", error_code="QUEUE_EXPIRED", error_detail=detail)
                with self._lock:
                    self._queue_runtime.pop(msg_id, None)
                continue

            # 若该目标当前正由残留门铃恢复器接管，严禁对该目标再次重写门铃
            active_unsub = next(
                (
                    u_rec
                    for u_rec in self.bus.list_unsubmitted_doorbell_records()
                    if str(u_rec.get("msg_id") or "") == msg_id
                    or (target_ep and str((u_rec.get("unsubmitted_doorbell") or {}).get("endpoint_id") or "") == target_ep)
                ),
                None,
            )
            if active_unsub is not None:
                au_meta = active_unsub.get("unsubmitted_doorbell") or {}
                au_mid = str(active_unsub.get("msg_id") or "")
                if au_meta.get("stuck_notified") and au_mid != msg_id:
                    keep_lbl = str(au_meta.get("keep_id") or au_meta.get("wrap_pid") or "目标终端")
                    stuck_r = str(au_meta.get("stuck_reason") or "残留门铃尚未提交")
                    self.bus.update_delivery_state(
                        msg_id,
                        status="failed",
                        error_code="UNSUBMITTED_DOORBELL_STUCK",
                        error_detail=f"目标 #{keep_lbl} 输入框存在未提交的残留门铃（#{au_mid}）未能自动恢复，已中止排队：{stuck_r}",
                    )
                    with self._lock:
                        self._queue_runtime.pop(msg_id, None)
                    continue
                seen_targets.add(target_ep)
                _consider_wake(2.0)
                continue

            # 2) 急停态：暂停探测与投递、不丢单、0 写盘
            if halted:
                rem_exp = max(0.5, expires_at - now_wall) if expires_at > 0 else 5.0
                _consider_wake(min(rem_exp, 5.0))
                continue

            # 3) 单目标严格 FIFO：同目标只推进队头第 1 条
            if target_ep in seen_targets:
                continue
            seen_targets.add(target_ep)

            if not force:
                with self._lock:
                    rt_cur = self._queue_runtime.get(msg_id)
                    next_try = float(rt_cur.get("next_try_mono") or 0.0) if rt_cur else 0.0
                if next_try > now_mono:
                    _consider_wake(next_try - now_mono)
                    continue

            # 阶段 A：复核策略与身份 + 复用同一套宿主核验与自动重画（全程 0 写盘）
            try:
                fresh_inst, _caller_snap, _access = self._revalidate_queued_record(rec, allow_transient=True)
            except GatewayError as exc:
                if exc.extra.get("transient"):
                    timed_out, wait_s = self._handle_queue_transient(msg_id, "STALE_ENDPOINT", exc.message)
                    if not timed_out:
                        _consider_wake(wait_s)
                        continue
                    self.bus.update_delivery_state(
                        msg_id,
                        status="failed",
                        error_code="STALE_ENDPOINT",
                        error_detail=f"超过 {int(round(self.queue_transient_grace_sec))} 秒仍无法确认目标原会话，消息未送出（{exc.message}）。",
                    )
                    with self._lock:
                        self._queue_runtime.pop(msg_id, None)
                    continue
                self.bus.update_delivery_state(msg_id, status="failed", error_code=exc.code, error_detail=exc.message)
                with self._lock:
                    self._queue_runtime.pop(msg_id, None)
                continue

            verdict, b_code, b_err = self._probe_queued_target_ready(fresh_inst)
            if verdict == "transient":
                timed_out, wait_s = self._handle_queue_transient(msg_id, b_code, b_err)
                if not timed_out:
                    _consider_wake(wait_s)
                    continue
                self.bus.update_delivery_state(
                    msg_id,
                    status="failed",
                    error_code=b_code,
                    error_detail=f"持续超过 {int(round(self.queue_transient_grace_sec))} 秒仍处于异常状态，消息未送出：{b_err}",
                )
                with self._lock:
                    self._queue_runtime.pop(msg_id, None)
                continue
            if verdict == "busy":
                delay = self._schedule_queue_backoff(msg_id, b_code, b_err, clear_transient=True)
                _consider_wake(delay)
                continue
            if verdict == "fail":
                self.bus.update_delivery_state(msg_id, status="failed", error_code=b_code, error_detail=b_err)
                with self._lock:
                    self._queue_runtime.pop(msg_id, None)
                continue

            # 已恢复正常：清除短暂异常计时
            with self._lock:
                rt_ok = self._queue_runtime.get(msg_id)
                if rt_ok is not None:
                    rt_ok.pop("transient_since_mono", None)

            # 阶段 B：确认空闲后、写门铃前再次复核目标同进程同会话与急停/权限（K132 a）
            if self.bus.is_halted():
                _consider_wake(2.0)
                continue
            try:
                fresh_inst2, caller_snap2, access2 = self._revalidate_queued_record(rec, allow_transient=False)
            except GatewayError as exc:
                if exc.extra.get("transient"):
                    timed_out, wait_s = self._handle_queue_transient(msg_id, "STALE_ENDPOINT", exc.message)
                    if not timed_out:
                        _consider_wake(wait_s)
                        continue
                    self.bus.update_delivery_state(msg_id, status="failed", error_code="STALE_ENDPOINT", error_detail=exc.message)
                    with self._lock:
                        self._queue_runtime.pop(msg_id, None)
                    continue
                self.bus.update_delivery_state(msg_id, status="failed", error_code=exc.code, error_detail=exc.message)
                with self._lock:
                    self._queue_runtime.pop(msg_id, None)
                continue

            claimed = self.bus.claim_queued_for_delivery(msg_id)
            if claimed is None:
                continue
            try:
                target_pub = self._target_party(fresh_inst2)
                caller_pub = dict(claimed.get("sender") or {})
                clean_body = str(claimed.get("body") or "")
                doorbell = str(q_meta.get("doorbell") or "")
                allow_extract = bool(q_meta.get("allow_auto_extract", True))
                agux_payload = {
                    "schema": ai_bus.BUS_SCHEMA,
                    "msg_id": msg_id,
                    "thread_id": str(claimed.get("thread_id") or ""),
                    "hop": int(claimed.get("hop") or 1),
                    "max_hops": int(claimed.get("max_hops") or ai_bus.DEFAULT_MAX_HOPS),
                    "thread_total_msgs": int(q_meta.get("thread_total_msgs") or claimed.get("hop") or 1),
                    "reply_to": str(claimed.get("reply_to") or ""),
                    "active_chain": list(claimed.get("active_chain") or []),
                    "expect_reply": bool(claimed.get("expect_reply")),
                    "target_endpoint_id": target_ep,
                    "conversation_epoch": str(fresh_inst2.get("conversation_epoch") or ""),
                    "sender": caller_pub,
                    "origin_principal": dict(q_meta.get("origin_principal") or {}),
                    "text": clean_body,
                    "doorbell": doorbell,
                }
                cursor = self._pre_send_cursor(fresh_inst2, target_pub, allow_extract=allow_extract)
                result = {**self._deliver_once(fresh_inst2, doorbell, agux_payload, caller=caller_snap2), "cursor": cursor}
                if result["ok"]:
                    self._commit_delivered_message(
                        msg_id=msg_id,
                        thread_id=str(claimed.get("thread_id") or ""),
                        hop=int(claimed.get("hop") or 1),
                        max_hops=int(claimed.get("max_hops") or ai_bus.DEFAULT_MAX_HOPS),
                        caller_pub=caller_pub,
                        target_inst=fresh_inst2,
                        target_pub=target_pub,
                        clean_body=clean_body,
                        reason=str(q_meta.get("reason") or ""),
                        result=result,
                        access=access2,
                    )
                    with self._lock:
                        self._queue_runtime.pop(msg_id, None)
                    _consider_wake(float(self.queue_poll_schedule[0]) if self.queue_poll_schedule else 2.0)
                elif result.get("text_written"):
                    raw_p = list(q_meta.get("accepted_pair") or [])
                    acc_p = (str(raw_p[0]), str(raw_p[1]), int(raw_p[2]), int(raw_p[3]), str(raw_p[4])) if len(raw_p) == 5 else None
                    self._register_unsubmitted_doorbell(
                        target_inst=fresh_inst2,
                        msg_id=msg_id,
                        doorbell=doorbell,
                        channel=str(result.get("channel") or "wrap_pty_bus"),
                        code=str(result.get("code") or "NOT_AGENT_FOREGROUND"),
                        error=str(result.get("error") or "门铃文字已写入但未提交回车"),
                        written_wall=float(result.get("written_wall") or 0.0) or None,
                        legacy_period_attempted=bool(result.get("legacy_period_attempted")),
                        enter_result_unknown=bool(result.get("enter_result_unknown")),
                        baseline_cid=result.get("baseline_cid"),
                        baseline_child_pid=result.get("baseline_child_pid"),
                        baseline_child_start=result.get("baseline_child_start"),
                        baseline_epoch=result.get("baseline_epoch"),
                        accepted_pair=acc_p,
                        caller_snapshot=caller_snap2,
                        commit_ctx={
                            "thread_id": str(claimed.get("thread_id") or ""),
                            "hop": int(claimed.get("hop") or 1),
                            "max_hops": int(claimed.get("max_hops") or ai_bus.DEFAULT_MAX_HOPS),
                            "caller_pub": caller_pub,
                            "target_pub": target_pub,
                            "reason": str(q_meta.get("reason") or ""),
                            "cursor": cursor,
                        },
                    )
                    self.bus.requeue_after_prewrite_block(msg_id)
                    _consider_wake(1.5)
                elif str(result.get("code") or "") in ("NOT_AGENT_FOREGROUND", "STALE_ENDPOINT") and str(fresh_inst2.get("state") or "") != "bare_shell":
                    timed_out, wait_s = self._handle_queue_transient(msg_id, str(result.get("code") or ""), str(result.get("error") or ""))
                    if timed_out:
                        self.bus.update_delivery_state(
                            msg_id,
                            status="failed",
                            channel=str(result.get("channel") or ""),
                            error_code=str(result.get("code") or "STALE_ENDPOINT"),
                            error_detail=str(result.get("error") or "目标持续异常，消息未送出。"),
                        )
                        with self._lock:
                            self._queue_runtime.pop(msg_id, None)
                    else:
                        self.bus.requeue_after_prewrite_block(msg_id)
                        _consider_wake(wait_s)
                elif self._is_queueable_block(str(result.get("code") or ""), fresh_inst2, str(result.get("error") or "")):
                    if expires_at > 0.0 and self.clock() >= expires_at:
                        self.bus.update_delivery_state(
                            msg_id,
                            status="failed",
                            channel=str(result.get("channel") or ""),
                            error_code="QUEUE_EXPIRED",
                            error_detail=f"排队等待已超时，消息未送出（{result.get('error') or ''}）。",
                        )
                        with self._lock:
                            self._queue_runtime.pop(msg_id, None)
                    else:
                        self.bus.requeue_after_prewrite_block(msg_id)
                        delay = self._schedule_queue_backoff(msg_id, str(result.get("code") or "TARGET_BUSY"), str(result.get("error") or ""))
                        _consider_wake(delay)
                else:
                    self.bus.update_delivery_state(
                        msg_id,
                        status="failed",
                        channel=str(result.get("channel") or ""),
                        error_code=str(result.get("code") or "DELIVERY_FAILED"),
                        error_detail=str(result.get("error") or "排队投递失败，消息未送出。"),
                    )
                    with self._lock:
                        self._queue_runtime.pop(msg_id, None)
            finally:
                self.bus.release_dispatching(msg_id)

        return next_wake

    def _check_queued_identity(
        self,
        caller: dict[str, Any],
        live: dict[str, Any],
        access: dict[str, Any],
        accepted_pair: tuple[str, str, int, int, str],
        *,
        allow_transient: bool = False,
    ) -> None:
        """排队期间目标是否仍是受理时那个会话：
        - 明确换成了另一段非空对话（cid != old_cid）立刻拦截；
        - 切号换了子进程但恢复为同一段对话（cid == old_cid），无需人工确认时直接放行；
        - 切号恢复瞬间暂时读不到会话编号（cid == ''），标为短暂异常走 60s 宽限等待。"""
        sender_ep, target_ep, old_cpid, old_cstart, old_cid = accepted_pair
        cpid = int(live.get("child_pid") or 0)
        cstart = int(self.proc_start_reader(cpid) or 0) if cpid > 1 else 0
        cid = str(self.cid_reader(live) or live.get("last_conversation_id") or "")
        same_child = cpid == old_cpid and cstart == old_cstart
        if old_cid and cid and cid != old_cid:
            raise GatewayError("STALE_ENDPOINT", "排队期间目标终端已切换到另一段对话，消息未送出，请重新选择目标后再发。")
        if old_cid and not cid and not same_child:
            raise GatewayError(
                "STALE_ENDPOINT",
                "目标终端切号/重启恢复中，暂未读到原会话编号，继续等待确认。",
                transient=True,
            )
        if not self._need_confirm(access) or (caller.get("_federated_bus") and not self._is_external_caller(caller)):
            return
        with self._lock:
            confirmed = (sender_ep, target_ep, cpid, cstart, cid) in self._confirmed_pairs or (
                same_child and accepted_pair in self._confirmed_pairs
            )
        if confirmed:
            return
        if not same_child:
            raise GatewayError("STALE_ENDPOINT", "排队期间目标终端里的 AI 进程已重启，原确认不再有效，消息未送出，请重新发送并确认。")
        raise GatewayError("QUEUE_CANCELLED", "排队期间用户开启了首次发送确认或收回了授权，消息未送出，请重新发送并等待确认。")

    def _revalidate_queued(
        self,
        msg_id: str,
        caller: dict[str, Any],
        target_inst: dict[str, Any],
        accepted_pair: tuple[str, str, int, int, str],
    ) -> dict[str, Any]:
        """排队期间权限、急停、目标进程都可能变化：每次重试前按最新状态重新把关，返回刷新后的目标实例。"""
        if self.bus.is_halted():
            raise GatewayError("BUS_HALTED", "排队期间 AI 通信已被用户急停，消息未送出。")
        access = self._access()
        if access["mode"] not in ("same_project_send", "all_agent_bus"):
            raise GatewayError("SEND_DISABLED", "排队期间发送权限已关闭，消息未送出。")
        rec = self.bus.get_message(msg_id)
        if rec is None or ai_bus.is_settled_record(rec):
            raise GatewayError(
                str((rec or {}).get("error_code") or "MESSAGE_NOT_FOUND"),
                str((rec or {}).get("error_detail") or "排队中的消息已失效，未送出。"),
            )
        fresh = dict(target_inst)
        wrap_pid = int(target_inst.get("wrap_pid") or 0)
        if wrap_pid > 1:
            live = next((i for i in self._raw_instances() if int(i.get("wrap_pid") or 0) == wrap_pid), None)
            if live is None:
                raise GatewayError("STALE_TARGET", "排队期间目标终端已关闭或重启，消息未送出，请重新选择目标。")
            if int(live.get("started_at_ms") or 0) != int(target_inst.get("started_at_ms") or 0):
                raise GatewayError("STALE_ENDPOINT", "排队期间目标终端已被另一个实例替换，消息未送出，请重新选择目标。")
            self._check_queued_identity(caller, live, access, accepted_pair)
            for key in ("state", "child_pid", "last_conversation_id", "argv", "resume_command", "effective_risk", "pty_bus_socket", "inner_tty", "cwd"):
                if key in live:
                    fresh[key] = live[key]
        self._enforce_target_policy(caller, fresh, access, [fresh])
        return fresh

    def _evaluate_local_target_for_delivery(
        self,
        target_inst: dict[str, Any],
        *,
        allow_redraw: bool = True,
    ) -> dict[str, Any]:
        """本机外部终端可投递性单一真源检查（直投与持久排队共用，包含宿主核验、满意度调查前置拦截与残影自动重画）。
        本方法绝不写入门铃字节，仅在确认就绪时返回投递上下文。"""
        def _blocked(ch: str, code: str, err: str) -> dict[str, Any]:
            return {"ready": False, "channel": ch, "code": code, "error": err}

        if bool(target_inst.get("window_closed")) or str(target_inst.get("state") or "") == "window_closed":
            return _blocked(
                "",
                "WINDOW_CLOSED",
                "目标终端的原窗口已关闭（仅剩后台残留进程），无法通信；请先在控制台清理残留进程或从会话记忆重新恢复。",
            )
        if str(target_inst.get("state") or "") != "running":
            return _blocked("", "TARGET_BUSY", "目标终端当前处于暂停或恢复中，暂不接收消息。")
        wpid = int(target_inst.get("wrap_pid") or 0)
        cpid = int(target_inst.get("child_pid") or 0)
        ag = normalize_agent_id(target_inst.get("agent") or "agy")
        if cpid <= 1 or not self.pid_alive(cpid):
            return _blocked("", "STALE_ENDPOINT", "目标终端内的 AI 子进程未运行或已退出。")
        live_cid_strict = str(self.cid_reader(target_inst) or "")
        cid = live_cid_strict or str(target_inst.get("last_conversation_id") or "")
        act_detail = dict(self.activity_reader(target_inst, cid) or {})
        background_only = is_background_only_activity(ag, act_detail)
        if background_only:
            act_detail = dict(act_detail["foreground"])
        turn_done_long_ago = background_only or bool(
            act_detail.get("turn_finished") is True
            and isinstance(act_detail.get("idle_seconds"), (int, float))
            and float(act_detail["idle_seconds"]) >= 15.0
        )
        has_active_tool_child = (not turn_done_long_ago) and bool(self.tool_children_fn(cpid))
        if has_active_tool_child and str(act_detail.get("activity") or "unknown") != "unknown":
            return _blocked("", "TARGET_BUSY", "目标正在执行工具命令，本次未送出；可使用 if_busy='queue' 排队自动送达。")
        if self.activity_reader == self._live_activity and str(act_detail.get("activity") or "unknown") == "unknown":
            probe_inst = {
                **target_inst,
                "activity": act_detail.get("activity") or "unknown",
                "idle_seconds": act_detail.get("idle_seconds"),
                "turn_finished": act_detail.get("turn_finished"),
                "activity_signal": act_detail.get("signal") or "",
            }
            reconcile_activity_with_screen(
                probe_inst,
                allow_host_probe=self.instances_loader is None,
                idle_prompts=self.idle_prompts,
            )
            act_detail["activity"] = probe_inst.get("activity") or "unknown"
            act_detail["turn_finished"] = probe_inst.get("turn_finished")
            act_detail["signal"] = probe_inst.get("activity_signal") or ""
            if probe_inst.get("activity_hint"):
                act_detail["hint"] = probe_inst["activity_hint"]
        if not cid and "signal" not in act_detail and str(act_detail.get("activity") or "unknown") == "unknown" and act_detail.get("turn_finished") is not False:
            act_detail["signal"] = "no_conversation"
        act_block = classify_target_activity_block(act_detail, legacy_busy_code=False)
        if act_block is not None:
            # K132 K100-1620：当会话日志显示长时间静默（TARGET_STALLED，非前台空闲的 stalled_background）时，
            # 只读检查内层画面：若确为「转圈行 + esc to cancel + 空输入框」，按忙碌走排队并注明疑似停滞，绝不直接拒收、不按键；
            # 若含草稿或审批弹窗仍照旧拦截。
            if act_block[0] == "TARGET_STALLED" and str(act_detail.get("activity") or "") != "stalled_background":
                sock_st = str(target_inst.get("pty_bus_socket") or "")
                insp_st = pty_bus.call_wrap_pty_bus(sock_st, engine.STATE_ROOT, wpid, "inspect") if (wpid > 1 and sock_st) else None
                if insp_st is not None and insp_st.get("ok") and not insp_st.get("paused") and insp_st.get("is_agent_foreground"):
                    scr_st = str(insp_st.get("screen") or "")
                    no_draft_st = compute_no_draft_possible(
                        target_inst,
                        insp_st,
                        live_cid=live_cid_strict,
                        require_live_cid=True,
                        has_unsubmitted_doorbell=self._has_unsubmitted_doorbell_for(target_inst),
                    )
                    sp_st = detect_screen_spinner_busy(scr_st, ag, self.idle_prompts, no_draft_possible=no_draft_st)
                    if sp_st == "USER_TYPING":
                        return _blocked("wrap_pty_bus", "USER_TYPING", "目标输入框内有未提交草稿，拒绝覆盖。")
                    if sp_st == "AWAITING_APPROVAL":
                        return _blocked("wrap_pty_bus", "AWAITING_APPROVAL", "目标正在等待用户权限确认，拒绝自动按键。")
                    if sp_st == "BUSY":
                        q_st = insp_st.get("screen_quiet_sec")
                        log_id_st = act_detail.get("idle_seconds")
                        both_silent_15m = (
                            act_detail.get("turn_finished") is False
                            and isinstance(q_st, (int, float)) and float(q_st) >= SPINNER_STALLED_SEC
                            and isinstance(log_id_st, (int, float)) and float(log_id_st) >= SPINNER_STALLED_SEC
                        )
                        if both_silent_15m:
                            mins_st = max(15, int(min(float(q_st), float(log_id_st)) // 60))
                            return _blocked(
                                "wrap_pty_bus",
                                "TARGET_BUSY",
                                f"目标前台显示生成中且画面与记录均已静默 {mins_st} 分钟（疑似停滞），未自动按 Esc 打断，请到终端看一眼；消息已保留排队等待。",
                            )
                        return _blocked(
                            "wrap_pty_bus",
                            "TARGET_BUSY",
                            "目标画面显示正在生成/执行（有转圈行与 esc to cancel，输入框为空），本次未送出；可使用 if_busy='queue' 排队自动送达。",
                        )
            return _blocked("", act_block[0], act_block[1])

        # 1) 优先尝试 WrapPtyBus（全终端零抢焦点、零 TCC、物理隔离外层 Shell）
        sock_p = str(target_inst.get("pty_bus_socket") or "")
        insp = pty_bus.call_wrap_pty_bus(sock_p, engine.STATE_ROOT, wpid, "inspect") if wpid > 1 else None
        if insp is not None and not insp.get("ok"):
            insp_err = str(insp.get("error") or "")
            if _is_legacy_wrap_compat_error(insp_err):
                return _blocked("wrap_pty_bus", "WRAP_VERSION_MISMATCH", _LEGACY_WRAP_MISMATCH_MSG)
            if insp_err:
                self._log("warn", "内层 PTY 探活返回异常", f"#{target_inst.get('keep_id') or wpid}：{insp_err[:200]}")
        if insp is not None and insp.get("ok"):
            if insp.get("paused"):
                return _blocked("wrap_pty_bus", "TARGET_BUSY", "目标终端已进入切号暂停态。")
            if not insp.get("is_agent_foreground"):
                return _blocked("wrap_pty_bus", "NOT_AGENT_FOREGROUND", str(insp.get("fg_reason") or "目标前台不是 AI 会话。"))
            if float(insp.get("human_idle_sec") or 0.0) < 1.2:
                return _blocked("wrap_pty_bus", "USER_TYPING", "检测到用户正在目标终端敲击键盘，已安全避让。")
            scr_pty = str(insp.get("screen") or "")
            vt_ver = int(insp.get("vt_version") or 1)
            # K132 复审硬规则：内层画面已正面识别为满意度调查时直接先拦下，绝不被宿主画面的 IDLE 覆盖
            if ag == "agy" and _is_agy_feedback_survey_screen(scr_pty):
                return _blocked("wrap_pty_bus", "UNKNOWN_STATE", "目标终端当前被满意度调查挡住，请按 0 跳过后再试。")

            has_unsub_db = self._has_unsubmitted_doorbell_for(target_inst)
            no_draft_p = compute_no_draft_possible(
                target_inst,
                insp,
                live_cid=live_cid_strict,
                require_live_cid=True,
                has_unsubmitted_doorbell=has_unsub_db,
            )
            verdict_p = classify_prompt_screen(scr_pty, ag, self.idle_prompts, no_draft_possible=no_draft_p)
            s_host = ""
            need_host_crosscheck = verdict_p == "UNKNOWN_STATE" or (vt_ver < 2 and verdict_p == "USER_TYPING")
            if need_host_crosscheck:
                s_host = _capture_verified_host_screen_for_pty(
                    target_inst,
                    scr_pty,
                    sid_details_loader=self.sid_details_loader,
                )
                if s_host:
                    if ag == "agy" and _is_agy_feedback_survey_screen(s_host):
                        return _blocked("wrap_pty_bus", "UNKNOWN_STATE", "目标终端当前被满意度调查挡住，请按 0 跳过后再试。")
                    verdict_host = classify_prompt_screen(s_host, ag, self.idle_prompts, no_draft_possible=no_draft_p)
                    if verdict_host in ("USER_TYPING", "AWAITING_APPROVAL"):
                        verdict_p = verdict_host
                    elif verdict_host == "IDLE" and verdict_p != "IDLE":
                        # 内层与宿主判定不一致：重新采样确认；重采后仍不一致绝不以宿主 IDLE 覆盖盲发
                        self.sleep(PROBE_INTERVAL_SEC)
                        insp_re = pty_bus.call_wrap_pty_bus(sock_p, engine.STATE_ROOT, wpid, "inspect")
                        if not insp_re or not insp_re.get("ok"):
                            return _blocked("wrap_pty_bus", "UNKNOWN_STATE", "内层与宿主画面不一致且重采失败，暂不投递。")
                        if insp_re.get("paused"):
                            return _blocked("wrap_pty_bus", "TARGET_BUSY", "目标终端已进入切号暂停态。")
                        if not insp_re.get("is_agent_foreground"):
                            return _blocked("wrap_pty_bus", "NOT_AGENT_FOREGROUND", str(insp_re.get("fg_reason") or "目标前台不是 AI 会话。"))
                        if float(insp_re.get("human_idle_sec") or 0.0) < 1.2:
                            return _blocked("wrap_pty_bus", "USER_TYPING", "检测到用户正在目标终端敲击键盘，已安全避让。")
                        scr_re = str(insp_re.get("screen") or "")
                        if ag == "agy" and _is_agy_feedback_survey_screen(scr_re):
                            return _blocked("wrap_pty_bus", "UNKNOWN_STATE", "目标终端当前被满意度调查挡住，请按 0 跳过后再试。")
                        s_host_re = _capture_verified_host_screen_for_pty(
                            target_inst,
                            scr_re,
                            sid_details_loader=self.sid_details_loader,
                        )
                        if s_host_re and ag == "agy" and _is_agy_feedback_survey_screen(s_host_re):
                            return _blocked("wrap_pty_bus", "UNKNOWN_STATE", "目标终端当前被满意度调查挡住，请按 0 跳过后再试。")
                        no_draft_re = compute_no_draft_possible(
                            target_inst,
                            insp_re,
                            live_cid=live_cid_strict,
                            require_live_cid=True,
                            has_unsubmitted_doorbell=has_unsub_db,
                        )
                        v_p2 = classify_prompt_screen(scr_re, ag, self.idle_prompts, no_draft_possible=no_draft_re)
                        v_h2 = classify_prompt_screen(s_host_re, ag, self.idle_prompts, no_draft_possible=no_draft_re) if s_host_re else "UNKNOWN_STATE"
                        insp = insp_re
                        no_draft_p = no_draft_re
                        scr_pty = scr_re
                        if v_p2 == "IDLE" and (not s_host_re or v_h2 == "IDLE"):
                            verdict_p = "IDLE"
                        elif v_h2 in ("USER_TYPING", "AWAITING_APPROVAL"):
                            verdict_p = v_h2
                        elif v_p2 in ("USER_TYPING", "AWAITING_APPROVAL"):
                            verdict_p = v_p2
                        else:
                            # 两边重采后仍不一致：保持 UNKNOWN_STATE（不盲发；agy 残影后续可尝试自动重画让内层自愈）
                            verdict_p = "UNKNOWN_STATE"
            if verdict_p == "IDLE":
                # 后台任务在跑时放行需画面两次稳定确认：若画面静默时间不足 1s 或老 wrap 无该字段，间隔 0.25s 二次 inspect 比对
                if background_only:
                    q_sec = insp.get("screen_quiet_sec")
                    if not isinstance(q_sec, (int, float)) or float(q_sec) < 1.0:
                        self.sleep(PROBE_INTERVAL_SEC)
                        insp2 = pty_bus.call_wrap_pty_bus(sock_p, engine.STATE_ROOT, wpid, "inspect")
                        if not insp2 or not insp2.get("ok"):
                            return _blocked("wrap_pty_bus", "UNKNOWN_STATE", "二次核验目标画面失败，暂不投递。")
                        if insp2.get("paused"):
                            return _blocked("wrap_pty_bus", "TARGET_BUSY", "目标终端已进入切号暂停态。")
                        if not insp2.get("is_agent_foreground"):
                            return _blocked("wrap_pty_bus", "NOT_AGENT_FOREGROUND", str(insp2.get("fg_reason") or "目标前台不是 AI 会话。"))
                        if float(insp2.get("human_idle_sec") or 0.0) < 1.2:
                            return _blocked("wrap_pty_bus", "USER_TYPING", "检测到用户正在目标终端敲击键盘，已安全避让。")
                        scr2 = str(insp2.get("screen") or "")
                        if strip_ansi(scr2) != strip_ansi(scr_pty):
                            return _blocked("wrap_pty_bus", "TARGET_BUSY", "目标终端画面仍在变化（可能刚开始新回合），本次未送出。")
                        no_draft2 = compute_no_draft_possible(
                            target_inst,
                            insp2,
                            live_cid=live_cid_strict,
                            require_live_cid=True,
                            has_unsubmitted_doorbell=has_unsub_db,
                        )
                        v2 = classify_prompt_screen(scr2, ag, self.idle_prompts, no_draft_possible=no_draft2)
                        insp = insp2
                        no_draft_p = no_draft2
                        if v2 != "IDLE":
                            p2_msgs = {
                                "USER_TYPING": "目标输入框内有未提交草稿，拒绝覆盖。",
                                "AWAITING_APPROVAL": "目标正在等待用户权限确认，拒绝自动按键。",
                                "UNKNOWN_STATE": "无法正面确认目标处于空闲输入提示行，已安全拦截。",
                            }
                            return _blocked("wrap_pty_bus", v2, p2_msgs.get(v2, p2_msgs["UNKNOWN_STATE"]))
                # 目标自然恢复 IDLE：解除可能存在的自动重画连续失败熔断锁
                redraw_key = f"{wpid}:{target_inst.get('started_at_ms')}"
                with self._lock:
                    st_ok = self._redraw_state.get(redraw_key)
                    if st_ok is not None:
                        st_ok["fail_times"] = []
                        st_ok["locked"] = False
                        st_ok["unrefreshed_notified"] = False
            elif verdict_p == "UNKNOWN_STATE":
                # K132 K100-1645：
                # 1) 草稿 / 审批弹窗 / 满意度调查照旧硬拦截（绝不自动重画、绝不按键）；
                # 2) 画面带转圈与 esc to cancel、输入框为空时：
                #    - 若 foreground 已结束 >=10s -> 属于 agy 少画最后一帧的旧画面残影，交由无按键自动重画自愈（绝不按 Esc）；
                #    - 若 foreground 仍在生成或未满 10s -> 判 TARGET_BUSY 走排队（15 分钟无新记录和输出注明疑似停滞并通知，绝不按 Esc）。
                spinner_v = detect_screen_spinner_busy(scr_pty, ag, self.idle_prompts, no_draft_possible=no_draft_p)
                if not spinner_v and s_host:
                    spinner_v = detect_screen_spinner_busy(s_host, ag, self.idle_prompts, no_draft_possible=no_draft_p)
                if spinner_v == "USER_TYPING":
                    return _blocked("wrap_pty_bus", "USER_TYPING", "目标输入框内有未提交草稿，拒绝覆盖。")
                if spinner_v == "AWAITING_APPROVAL":
                    return _blocked("wrap_pty_bus", "AWAITING_APPROVAL", "目标正在等待用户权限确认，拒绝自动按键。")
                if ag == "agy" and (_is_agy_feedback_survey_screen(scr_pty) or (s_host and _is_agy_feedback_survey_screen(s_host))):
                    return _blocked("wrap_pty_bus", "UNKNOWN_STATE", "目标终端当前被满意度调查挡住，请按 0 跳过后再试。")

                fg_idle_s = act_detail.get("idle_seconds")
                fg_done_10s = bool(
                    ag == "agy"
                    and act_detail.get("turn_finished") is True
                    and str(act_detail.get("activity") or "") == "idle"
                    and isinstance(fg_idle_s, (int, float))
                    and float(fg_idle_s) >= 10.0
                )
                if spinner_v == "BUSY" and not (fg_done_10s and allow_redraw):
                    q_spin = insp.get("screen_quiet_sec")
                    both_silent_spin = (
                        act_detail.get("turn_finished") is False
                        and isinstance(q_spin, (int, float)) and float(q_spin) >= SPINNER_STALLED_SEC
                        and isinstance(fg_idle_s, (int, float)) and float(fg_idle_s) >= SPINNER_STALLED_SEC
                    )
                    if both_silent_spin:
                        mins_q = max(15, int(min(float(q_spin), float(fg_idle_s)) // 60))
                        return _blocked(
                            "wrap_pty_bus",
                            "TARGET_BUSY",
                            f"目标前台显示生成中且画面与记录均已静默 {mins_q} 分钟（疑似停滞），未自动按 Esc 打断，请到终端看一眼；消息已保留排队等待。",
                        )
                    return _blocked(
                        "wrap_pty_bus",
                        "TARGET_BUSY",
                        "目标画面显示正在生成/执行（有转圈行与 esc to cancel，输入框为空），本次未送出；可使用 if_busy='queue' 排队自动送达。",
                    )
                if ag == "agy" and allow_redraw:
                    rd_ok, rd_code, rd_err = self._try_auto_redraw_agy_ghost(
                        target_inst=target_inst,
                        sock_p=sock_p,
                        wpid=wpid,
                        cid=cid,
                        live_cid=live_cid_strict,
                        act_detail=act_detail,
                        insp=insp,
                        scr_pty=scr_pty,
                        vt_ver=vt_ver,
                        background_only=background_only,
                        allow_cancel_footer=fg_done_10s,
                    )
                    if rd_ok:
                        verdict_p = "IDLE"
                    else:
                        return _blocked("wrap_pty_bus", rd_code, rd_err)
            if verdict_p != "IDLE":
                p_msgs = {
                    "USER_TYPING": "目标输入框内有未提交草稿，拒绝覆盖。",
                    "AWAITING_APPROVAL": "目标正在等待用户权限确认，拒绝自动按键。",
                    "UNKNOWN_STATE": "无法正面确认目标处于空闲输入提示行（画面状态不明，可能处于菜单、弹窗或残影状态），本次未送出。",
                }
                return _blocked("wrap_pty_bus", verdict_p, p_msgs.get(verdict_p, p_msgs["UNKNOWN_STATE"]))
            if has_active_tool_child:
                return _blocked("wrap_pty_bus", "TARGET_BUSY", "目标仍有正在运行的子命令进程，本次未送出；可使用 if_busy='queue' 排队自动送达。")
            return {
                "ready": True,
                "mode": "wrap_pty_bus",
                "channel": "wrap_pty_bus",
                "sock_p": sock_p,
                "wpid": wpid,
                "eval_cid": live_cid_strict,
                "eval_child_pid": int(insp.get("child_pid") or cpid or 0),
                "expected_human_input_mono": insp.get("last_human_input_mono"),
            }

        # 2) 回退多宿主原生终端驱动（iGhostVT / iTerm2 / Terminal.app / tmux / WezTerm，供未重启存量会话使用）
        app_name = str(target_inst.get("app") or "")
        app_low = app_name.strip().lower()
        tty_norm = engine_tty(str(target_inst.get("tty") or ""))
        if not tty_norm:
            return _blocked(app_low, "SEND_UNSUPPORTED", "目标终端缺少有效 TTY，拒绝发送。")

        ok_fg, fg_err = pty_bus.verify_tty_agent_foreground(tty_norm, expected_child_pid=cpid, expected_agent=ag)
        if not ok_fg:
            return _blocked(app_low, "NOT_AGENT_FOREGROUND", fg_err)

        ighost_cli = None
        ighost_sid = ""
        tmux_pane = ""
        if app_low == "ighostvt":
            ighost_cli = engine.resolve_ighostvt_cli_bin()
            sid_d = (self.sid_details_loader() or {}).get(tty_norm) or {}
            ighost_sid = str(sid_d.get("sid") or "")
            if not ighost_sid or sid_d.get("state") != "attached":
                return _blocked("ighostvt", "UNKNOWN_STATE", "无法确认目标 iGhostVT 已挂载窗口编号。")
            if not sid_d.get("exact"):
                return _blocked("ighostvt", "AMBIGUOUS_SID", "同目录存在多个 iGhostVT 窗口，无法唯一确认会话编号；请重启该终端接入内层 PTY 总线。")
        elif app_low == "tmux":
            tmux_pane = str(target_inst.get("native_terminal_id") or "")

        s0, cap_err0 = pty_bus.host_capture_screen(
            app_name,
            tty_norm,
            ighostvt_cli=ighost_cli,
            ighostvt_sid=ighost_sid,
            tmux_pane=tmux_pane,
        )
        if s0 is None:
            return _blocked(app_low, "SEND_UNSUPPORTED", cap_err0 or f"宿主 {app_name} 暂无法读取空闲状态")
        self.sleep(0.25)
        s1, cap_err1 = pty_bus.host_capture_screen(
            app_name,
            tty_norm,
            ighostvt_cli=ighost_cli,
            ighostvt_sid=ighost_sid,
            tmux_pane=tmux_pane,
        )
        if s1 is None:
            return _blocked(app_low, "UNKNOWN_STATE", cap_err1 or "二次读屏失败")
        if strip_ansi(s0) != strip_ansi(s1):
            return _blocked(app_low, "TARGET_BUSY", "目标终端画面正在滚动输出，本次未送出。")
        verdict = classify_prompt_screen(s1, ag, self.idle_prompts)
        if verdict != "IDLE":
            if verdict == "UNKNOWN_STATE":
                # 原生宿主降级路径同样识别转圈忙碌画面，判忙碌走排队而非直接拒收（Codex v6 P2-2）
                sp_host = detect_screen_spinner_busy(s1, ag, self.idle_prompts)
                if sp_host == "USER_TYPING":
                    return _blocked(app_low, "USER_TYPING", "目标输入框里有未发出的草稿，拒绝注入以免冲掉用户输入。")
                if sp_host == "AWAITING_APPROVAL":
                    return _blocked(app_low, "AWAITING_APPROVAL", "目标正在等待人工权限审批，严禁自动注入回车。")
                if sp_host == "BUSY":
                    return _blocked(app_low, "TARGET_BUSY", "目标画面显示正在生成/执行（有转圈行与 esc to cancel，输入框为空），本次未送出；可使用 if_busy='queue' 排队自动送达。")
                if ag == "agy" and _is_agy_feedback_survey_screen(s1):
                    return _blocked(app_low, "UNKNOWN_STATE", "目标终端当前被满意度调查挡住，请按 0 跳过后再试。")
            v_msgs = {
                "USER_TYPING": "目标输入框里有未发出的草稿，拒绝注入以免冲掉用户输入。",
                "AWAITING_APPROVAL": "目标正在等待人工权限审批，严禁自动注入回车。",
                "UNKNOWN_STATE": "无法正面确认目标处于空闲输入提示行，已安全拦截。",
            }
            return _blocked(app_low, verdict, v_msgs.get(verdict, v_msgs["UNKNOWN_STATE"]))

        if has_active_tool_child:
            return _blocked(app_low, "TARGET_BUSY", "目标仍有正在运行的子命令进程，本次未送出；可使用 if_busy='queue' 排队自动送达。")

        return {
            "ready": True,
            "mode": "host_native",
            "channel": app_low,
            "app_name": app_name,
            "tty_norm": tty_norm,
            "cpid": cpid,
            "ag": ag,
            "ighost_cli": ighost_cli,
            "ighost_sid": ighost_sid,
            "tmux_pane": tmux_pane,
        }

    def _deliver_bus_doorbell_local(
        self,
        target_inst: dict[str, Any],
        doorbell: str,
    ) -> tuple[bool, str, str, str]:
        """向本机外部终端安全投递单行短门铃（复用 _evaluate_local_target_for_delivery 单一真源，优先走 WrapPtyBus）。
        返回 `(ok, channel, error_code, error_message)`。"""
        with self._lock:
            dctx = dict(self._local_deliver_ctx.get(threading.get_ident()) or {})
        caller = dctx.get("caller") if isinstance(dctx.get("caller"), dict) else None
        msg_id = str(dctx.get("msg_id") or "")
        wpid = int(target_inst.get("wrap_pid") or 0)
        tgt_lock_key = f"bus:{wpid}:{target_inst.get('started_at_ms')}"
        with self._lock:
            if tgt_lock_key in self._target_inflight:
                return False, "", "TARGET_BUSY", "同一目标正在接收另一条消息，本次未送出；可使用 if_busy='queue' 排队自动送达。"
            self._target_inflight.add(tgt_lock_key)

        try:
            ev = self._evaluate_local_target_for_delivery(target_inst, allow_redraw=True)
            if not ev.get("ready"):
                return False, str(ev.get("channel") or ""), str(ev.get("code") or "UNKNOWN_STATE"), str(ev.get("error") or "")

            if ev["mode"] == "wrap_pty_bus":
                if self.bus.is_halted():
                    return False, "wrap_pty_bus", "BUS_HALTED", "写门铃前触发急停。"
                # 写前先记录真实墙钟时刻与实时会话/子进程/纪元基线，确保后续校验与残留登记完全复用写前快照（Codex v5 P1-2）
                attempt_wall = float(self.clock())
                attempt_mono = float(self.mono())
                ag_local = normalize_agent_id(target_inst.get("agent") or "agy")
                cid_before = str(self.cid_reader(target_inst) or "")
                eval_cid = str(ev.get("eval_cid") or "")
                if eval_cid and cid_before != eval_cid:
                    return False, "wrap_pty_bus", "STALE_ENDPOINT", "投递写入前检测到目标会话已切换，已取消发送。"
                live_pre_inst = next(
                    (
                        it for it in self._raw_instances()
                        if int(it.get("wrap_pid") or 0) == wpid
                        and int(it.get("started_at_ms") or 0) == int(target_inst.get("started_at_ms") or 0)
                    ),
                    None,
                )
                if live_pre_inst is None:
                    return False, "wrap_pty_bus", "STALE_ENDPOINT", "投递写入前目标实例已消失或重启，已取消发送。"
                cpid_before = int(live_pre_inst.get("child_pid") or 0)
                eval_cpid = int(ev.get("eval_child_pid") or 0)
                if cpid_before <= 1 or eval_cpid <= 1 or cpid_before != eval_cpid:
                    return False, "wrap_pty_bus", "STALE_ENDPOINT", "投递写入前检测到目标子进程无效或已更换，已取消发送。"
                cstart_before = int(self.proc_start_reader(cpid_before) or 0) if cpid_before > 1 else 0
                epoch_before = str(target_inst.get("conversation_epoch") or self.bus.make_conversation_epoch(target_inst) or "")
                inj_payload: dict[str, Any] = {"doorbell": doorbell}
                if ev.get("expected_human_input_mono") is not None:
                    inj_payload["expected_human_input_mono"] = ev.get("expected_human_input_mono")
                if eval_cpid > 1:
                    inj_payload["expected_child_pid"] = eval_cpid
                inj = pty_bus.call_wrap_pty_bus(
                    str(ev["sock_p"]),
                    engine.STATE_ROOT,
                    int(ev["wpid"]),
                    "inject_doorbell",
                    inj_payload,
                    timeout=7.5,
                )
                if inj is not None and inj.get("ok"):
                    return True, "wrap_pty_bus", "", ""
                err_c = str((inj or {}).get("code") or "DELIVERY_FAILED")
                err_m = str((inj or {}).get("error") or "内层 PTY 总线写入失败")
                if _is_legacy_wrap_compat_error(err_m):
                    return False, "wrap_pty_bus", "WRAP_VERSION_MISMATCH", _LEGACY_WRAP_MISMATCH_MSG
                tw = _is_post_write_enter_error(err_c, err_m, inj)
                enter_unknown = False
                # 兼容尚未重启的老版 wrap（未在 inject_doorbell 内做 3s 短等）：
                # 就地短等仅尝试 submit_enter；若遇 UNKNOWN_OP 立即转交后台持久恢复器落盘防重标记后再单次写句号（Codex P1-1）
                if tw and err_c == "NOT_AGENT_FOREGROUND" and not (isinstance(inj, dict) and inj.get("fg_waited")):
                    wait_deadline = float(self.mono()) + 3.0
                    while float(self.mono()) < wait_deadline:
                        if self.bus.is_halted():
                            err_c, err_m = "BUS_HALTED", "补发回车前检测到全局急停已开启，已停止提交。"
                            break
                        access_r = self._access()
                        if access_r["mode"] not in ("same_project_send", "all_agent_bus"):
                            err_c, err_m = "SEND_DISABLED", "补发回车前 AI 发送权限已关闭，已停止提交。"
                            break
                        if isinstance(caller, dict) and caller:
                            try:
                                self._enforce_target_policy(caller, target_inst, access_r, self._raw_instances())
                            except GatewayError as exc_p:
                                err_c, err_m = exc_p.code, exc_p.message
                                break
                        if cpid_before > 1 and (not self.pid_alive(cpid_before) or (cstart_before > 0 and int(self.proc_start_reader(cpid_before) or 0) != cstart_before)):
                            err_c, err_m = "STALE_ENDPOINT", "补发回车前目标 AI 子进程已退出或更换，已停止提交。"
                            break
                        # 从实时实例列表重查当前目标实例：实例消失直接 STALE_ENDPOINT，绝不回退旧快照（Codex v7 P1-1）
                        raw_live_list = self._raw_instances()
                        live_ref_r = next(
                            (
                                it for it in raw_live_list
                                if int(it.get("wrap_pid") or 0) == wpid
                                and int(it.get("started_at_ms") or 0) == int(target_inst.get("started_at_ms") or 0)
                            ),
                            None,
                        )
                        if live_ref_r is None:
                            err_c, err_m = "STALE_ENDPOINT", "补发回车前目标实例已退出或重启，已停止提交。"
                            break
                        live_epoch_r = str(live_ref_r.get("conversation_epoch") or self.bus.make_conversation_epoch(live_ref_r) or "")
                        if live_epoch_r != epoch_before:
                            err_c, err_m = "STALE_ENDPOINT", "补发回车前检测到目标会话纪元变化，已停止提交。"
                            break
                        live_cid_r = str(self.cid_reader(live_ref_r) or "")
                        if cid_before:
                            if not live_cid_r or live_cid_r != cid_before:
                                err_c, err_m = "STALE_ENDPOINT", "补发回车前检测到目标会话变化或无法确认，已停止提交。"
                                break
                        elif live_cid_r or ag_local in ("agy", "claude", "codex"):
                            err_c, err_m = "STALE_ENDPOINT", "补发回车前无法确认实时会话基线一致，已停止提交。"
                            break
                        self.sleep(0.15)
                        insp_r = pty_bus.call_wrap_pty_bus(str(ev["sock_p"]), engine.STATE_ROOT, int(ev["wpid"]), "inspect", timeout=1.0)
                        if not insp_r or not insp_r.get("ok"):
                            continue
                        if insp_r.get("paused") or not insp_r.get("is_agent_foreground"):
                            cpid_chk = int(target_inst.get("child_pid") or 0)
                            if cpid_chk > 1 and not self.pid_alive(cpid_chk):
                                break
                            continue
                        elapsed_r = max(0.0, float(self.mono()) - attempt_mono)
                        h_idle = insp_r.get("human_idle_sec")
                        if not isinstance(h_idle, (int, float)) or float(h_idle) < elapsed_r + 0.3:
                            err_c, err_m = "USER_TYPING", "投递期间检测到用户敲键，已停止自动提交回车。"
                            break
                        no_draft_r = compute_no_draft_possible(live_ref_r, insp_r, live_cid=live_cid_r)
                        b_st, b_lns = extract_prompt_input_text(
                            str(insp_r.get("screen") or ""),
                            ag_local,
                            self.idle_prompts,
                            no_draft_possible=no_draft_r,
                        )
                        if b_st == "EMPTY":
                            err_c = "SEND_RESULT_UNKNOWN"
                            err_m = "残留门铃已从输入框消失（可能已被手动提交或清空），为避免重复未补发回车。"
                            break
                        if b_st == "TEXT":
                            if not _doorbell_exact_wrap_match(doorbell, b_lns):
                                err_c = "USER_TYPING"
                                err_m = "目标输入框内容已与原门铃不一致，已停止自动补发回车。"
                                break
                            # 真正提交回车前紧贴复核一次实时实例、纪元与会话（消除 sleep/inspect 窗口，Codex v7 P1-1）
                            live_ref_pre = next(
                                (
                                    it for it in self._raw_instances()
                                    if int(it.get("wrap_pid") or 0) == wpid
                                    and int(it.get("started_at_ms") or 0) == int(target_inst.get("started_at_ms") or 0)
                                ),
                                None,
                            )
                            if live_ref_pre is None:
                                err_c, err_m = "STALE_ENDPOINT", "补发回车前目标实例已退出或重启，已停止提交。"
                                break
                            if str(live_ref_pre.get("conversation_epoch") or self.bus.make_conversation_epoch(live_ref_pre) or "") != epoch_before:
                                err_c, err_m = "STALE_ENDPOINT", "补发回车前检测到目标会话纪元变化，已停止提交。"
                                break
                            if cid_before and str(self.cid_reader(live_ref_pre) or "") != cid_before:
                                err_c, err_m = "STALE_ENDPOINT", "补发回车前检测到目标会话变化，已停止提交。"
                                break
                            exp_seq = insp_r.get("output_seq") if isinstance(insp_r.get("output_seq"), int) else None
                            ok_se, ch_se, code_se, err_se, _ = self._submit_enter_only_for_target(
                                target_inst,
                                min_human_idle_sec=elapsed_r + 0.3,
                                expected_output_seq=exp_seq,
                                msg_id=msg_id,
                                allow_legacy_period=False,
                            )
                            if ok_se:
                                return True, ch_se, "", ""
                            if code_se == "SEND_RESULT_UNKNOWN":
                                enter_unknown = True
                                err_c = "SEND_RESULT_UNKNOWN"
                                err_m = f"{err_m}（{err_se}）"
                                break
                            if code_se in ("UNKNOWN_OP", "AUTO_SUBMIT_UNAVAILABLE", "USER_TYPING", "BUS_HALTED"):
                                err_m = f"{err_m}（{err_se}）"
                                break
                if tw:
                    with self._lock:
                        self._last_write_flags[threading.get_ident()] = {
                            "text_written": True,
                            "written_wall": attempt_wall,
                            "legacy_period_attempted": False,
                            "enter_result_unknown": enter_unknown,
                            "baseline_cid": cid_before,
                            "baseline_child_pid": cpid_before,
                            "baseline_child_start": cstart_before,
                            "baseline_epoch": epoch_before,
                        }
                self._log("warn", "内层 PTY 写入失败", f"#{target_inst.get('keep_id') or ev.get('wpid')}（{err_c}）：{err_m[:200]}")
                return False, "wrap_pty_bus", err_c, err_m

            app_name = str(ev["app_name"])
            app_low = str(ev["channel"])
            tty_norm = str(ev["tty_norm"])
            cpid = int(ev["cpid"])
            ag = str(ev["ag"])
            if self.bus.is_halted():
                return False, app_low, "BUS_HALTED", "写门铃前触发急停。"
            if self._access()["mode"] not in ("same_project_send", "all_agent_bus"):
                return False, app_low, "SEND_DISABLED", "写门铃前发送权限已关闭。"

            def _gate3_before_enter() -> tuple[bool, str]:
                if self.bus.is_halted():
                    return False, "补发回车前用户触发了全局急停，已停止提交。"
                if self._access()["mode"] not in ("same_project_send", "all_agent_bus"):
                    return False, "补发回车前发送权限已关闭，已停止提交。"
                if not self.pid_alive(cpid):
                    return False, "补发回车前目标 AI 进程已退出，已停止提交。"
                return True, ""

            ok_h, ch_h, err_h = pty_bus.host_deliver_doorbell(
                app_name,
                tty_norm,
                doorbell,
                expected_child_pid=cpid,
                expected_agent=ag,
                pre_enter_check=_gate3_before_enter,
                ighostvt_cli=ev["ighost_cli"],
                ighostvt_sid=str(ev["ighost_sid"]),
                tmux_pane=str(ev["tmux_pane"]),
            )
            if not ok_h:
                code_h = "BUS_HALTED" if "急停" in err_h else ("NOT_AGENT_FOREGROUND" if "前台" in err_h else "DELIVERY_FAILED")
                return False, ch_h, code_h, err_h
            return True, ch_h, "", ""
        finally:
            with self._lock:
                self._target_inflight.discard(tgt_lock_key)

    def _try_auto_redraw_agy_ghost(
        self,
        *,
        target_inst: dict[str, Any],
        sock_p: str,
        wpid: int,
        cid: str,
        act_detail: dict[str, Any],
        insp: dict[str, Any],
        scr_pty: str,
        vt_ver: int,
        live_cid: str | None = None,
        background_only: bool = False,
        allow_cancel_footer: bool = False,
    ) -> tuple[bool, str, str]:
        """窗口残影自动重画（严格 6 项 AND 硬门禁 + 60s 冷却 + 10 分钟 2 次失败熔断；全程仅走 TIOCSWINSZ，绝不按 Esc 或任何键）。
        K132（K100-1620 补充要求 ①）：仅有后台任务（background_only=True）、画面静止 >=10s、esc to cancel 已消失、
        输入框为空、用户近期无按键（>=15s）时同样允许无按键自动重画，打破有后台任务时永不重画的死结。
        返回 `(can_deliver, err_code, err_msg)`；仅当重画后真实画面正面确认为 `IDLE` 时返回 `(True, "", "")`。"""
        default_msg = "无法正面确认目标处于空闲输入提示行（可能处于菜单或对话框中），已安全拦截。"
        # 门禁 1：目标类型、新版 wrap 能力与全局未急停
        if self.bus.is_halted():
            return False, "BUS_HALTED", "写门铃前触发急停。"
        if insp.get("paused"):
            return False, "TARGET_BUSY", "目标终端已进入切号暂停态。"
        if vt_ver < 2 or not bool(insp.get("supports_redraw")):
            if act_detail.get("turn_finished") is True and str(act_detail.get("activity") or "") == "idle":
                return (
                    False,
                    "UNKNOWN_STATE",
                    "目标终端本轮已结束但仍无法识别输入提示行（可能存在画面残影），且该窗口运行的是旧版托管进程，暂不支持自动重画"
                    "（切号不会升级托管进程，需关闭并重新打开该终端才能启用自动重画）；"
                    "本次可先轻拖一下窗口大小刷新画面。",
                )
            return False, "UNKNOWN_STATE", default_msg

        # 门禁 5：前台确认为 agy（双重核验）
        if insp.get("is_agent_foreground") is not True:
            return False, "NOT_AGENT_FOREGROUND", str(insp.get("fg_reason") or "目标前台不是 AI 会话。")

        # 门禁 2：会话记录本轮已结束且空闲 >= 10s
        if act_detail.get("turn_finished") is not True or str(act_detail.get("activity") or "") != "idle":
            return False, "UNKNOWN_STATE", default_msg
        idle_sec = act_detail.get("idle_seconds")
        if not isinstance(idle_sec, (int, float)):
            return False, "UNKNOWN_STATE", default_msg
        if float(idle_sec) < 10.0:
            return False, "UNKNOWN_STATE", "无法正面确认目标处于空闲输入提示行（对话刚结束不足 10 秒，暂未自动重画，稍后可重试）。"

        # 门禁 4：画面连续静止 >= 10s 且确实为 UNKNOWN_STATE（USER_TYPING / AWAITING_APPROVAL 绝不进入此函数）
        quiet_sec = insp.get("screen_quiet_sec")
        if not isinstance(quiet_sec, (int, float)):
            return False, "UNKNOWN_STATE", default_msg
        if float(quiet_sec) < 10.0:
            return False, "UNKNOWN_STATE", "无法正面确认目标处于空闲输入提示行（画面刚刚有变动不足 10 秒，暂未自动重画，稍后可重试）。"
        has_unsub_rd = self._has_unsubmitted_doorbell_for(target_inst)
        rd_live_cid = cid if live_cid is None else live_cid
        no_draft_rd0 = compute_no_draft_possible(
            target_inst,
            insp,
            live_cid=rd_live_cid,
            require_live_cid=True,
            has_unsubmitted_doorbell=has_unsub_rd,
        )
        if classify_prompt_screen(scr_pty, "agy", self.idle_prompts, no_draft_possible=no_draft_rd0) != "UNKNOWN_STATE":
            return False, "UNKNOWN_STATE", default_msg

        # 门禁 6：用户近期无按键（>= 15s）
        human_idle = insp.get("human_idle_sec")
        if not isinstance(human_idle, (int, float)) or float(human_idle) < 15.0:
            return False, "UNKNOWN_STATE", default_msg

        # 门禁 3（K132 K100-1645 & Codex v7 P2-1）：
        # - 非后台任务场景：要求 blocking_busy=False、uncertain=False、generating=False、无 pending_steps；
        # - 仅有后台任务（background_only=True，前台已结束 >=10s）场景：无论 blocking_busy 为 True/False，一律复核
        #   is_background_only_activity（确保仅有 background_task、generating=False、无 pending_steps/subagents/timers、非 uncertain）
        #   与空输入框校验（零草稿/审批/调查/菜单；当 foreground 已结束 >=10s 时允许旧帧残留 esc to cancel，仅走无按键 redraw）。
        inflight = self.inflight_reader(target_inst, cid)
        if not isinstance(inflight, dict) or inflight.get("uncertain") is not False:
            return False, "UNKNOWN_STATE", default_msg
        if background_only:
            # 取消任何短路与异常结构放行：tasks 必须为列表；非空一律走 is_background_only_activity 完整复核，
            # 为空仅当后台任务刚全部结束（blocking_busy is False）才放行，且全程复核全部 6 项安全字段（Codex v9）
            tasks_raw = inflight.get("tasks")
            if not isinstance(tasks_raw, list):
                return False, "UNKNOWN_STATE", default_msg
            tasks_ok = (
                is_background_only_activity("agy", {"inflight": inflight, "foreground": act_detail})
                if tasks_raw
                else (inflight.get("blocking_busy") is False)
            )
            bg_safe = (
                tasks_ok
                and inflight.get("generating") is False
                and not inflight.get("pending_steps")
                and not inflight.get("timers")
                and not inflight.get("subagents")
                and inflight.get("has_post_done_activity") is False
                and _is_agy_input_box_empty_for_redraw(
                    scr_pty,
                    self.idle_prompts,
                    allow_cancel_footer=allow_cancel_footer,
                    no_draft_possible=no_draft_rd0,
                )
            )
            if not bg_safe:
                return False, "UNKNOWN_STATE", default_msg
        elif inflight.get("blocking_busy") is not False:
            return False, "UNKNOWN_STATE", default_msg

        # 双侧硬限流：60s 冷却 + 10 分钟内连续 2 次失败熔断锁定
        redraw_key = f"{wpid}:{target_inst.get('started_at_ms')}"
        now_m = float(self.mono())
        with self._lock:
            st = self._redraw_state.setdefault(redraw_key, {"last_mono": 0.0, "fail_times": [], "locked": False})
            st["fail_times"] = [ts for ts in st["fail_times"] if (now_m - ts) <= 600.0]
            if st.get("locked"):
                return (
                    False,
                    "UNKNOWN_STATE",
                    "多次自动重画后仍无法正面确认目标处于空闲提示行，已暂停该终端自动重画，请人工检查窗口。",
                )
            if st["last_mono"] > 0.0 and (now_m - st["last_mono"]) < 60.0:
                return (
                    False,
                    "UNKNOWN_STATE",
                    "无法正面确认目标处于空闲输入提示行（自动重画冷却中，请稍后重试或人工检查窗口）。",
                )
            st["last_mono"] = now_m

        rd_payload: dict[str, Any] = {}
        if insp.get("last_human_input_mono") is not None:
            rd_payload["expected_human_input_mono"] = insp.get("last_human_input_mono")
        if int(insp.get("child_pid") or target_inst.get("child_pid") or 0) > 1:
            rd_payload["expected_child_pid"] = int(insp.get("child_pid") or target_inst.get("child_pid") or 0)
        rd = pty_bus.call_wrap_pty_bus(sock_p, engine.STATE_ROOT, wpid, "redraw", rd_payload or None, timeout=2.5)
        if not rd or not rd.get("ok"):
            rd_code = str((rd or {}).get("code") or "")
            rd_err = str((rd or {}).get("error") or "")
            if rd_code in ("USER_TYPING", "BUS_HALTED", "NOT_AGENT_FOREGROUND", "TARGET_BUSY"):
                return False, rd_code, rd_err or default_msg
            if rd_code == "SCREEN_ACTIVE":
                return False, "UNKNOWN_STATE", "无法正面确认目标处于空闲输入提示行（画面刚刚有变动不足 10 秒，暂未自动重画，稍后可重试）。"
            return False, "UNKNOWN_STATE", rd_err or default_msg

        # 最多等待 600ms（每 100ms 轮询 inspect）让 agy 完成重画并稳定，再按最新真实画面重判
        seq_before = rd.get("output_seq_before") if rd.get("output_seq_before") is not None else insp.get("output_seq")
        insp_after: dict[str, Any] | None = None
        for _ in range(6):
            self.sleep(0.1)
            cur = pty_bus.call_wrap_pty_bus(sock_p, engine.STATE_ROOT, wpid, "inspect")
            if not cur or not cur.get("ok"):
                break
            insp_after = cur
            if cur.get("paused"):
                return False, "TARGET_BUSY", "目标终端已进入切号暂停态。"
            if cur.get("is_agent_foreground") is not True:
                return False, "NOT_AGENT_FOREGROUND", str(cur.get("fg_reason") or "重画后目标前台已变化。")
            if float(cur.get("human_idle_sec") or 0.0) < 1.2:
                self._log("info", "AI 终端自动重画", f"已自动重画 {self._party_label(target_inst)}，但重画后检测到用户正在敲击键盘，已安全避让。")
                return False, "USER_TYPING", "重画后检测到用户正在敲击键盘，已安全避让。"
            if self.bus.is_halted():
                return False, "BUS_HALTED", "写门铃前触发急停。"
            cur_seq = cur.get("output_seq")
            saw_new = (cur_seq != seq_before) if (seq_before is not None and cur_seq is not None) else (str(cur.get("screen") or "") != scr_pty)
            q_after = cur.get("screen_quiet_sec")
            if saw_new and isinstance(q_after, (int, float)) and float(q_after) >= 0.15:
                break

        if not insp_after:
            return False, "UNKNOWN_STATE", default_msg

        scr_after = str(insp_after.get("screen") or "")
        no_draft_after = compute_no_draft_possible(
            target_inst,
            insp_after,
            live_cid=rd_live_cid,
            require_live_cid=True,
            has_unsubmitted_doorbell=has_unsub_rd,
        )
        verdict_after = classify_prompt_screen(scr_after, "agy", self.idle_prompts, no_draft_possible=no_draft_after)
        if verdict_after == "IDLE":
            with self._lock:
                st2 = self._redraw_state.get(redraw_key)
                if st2 is not None:
                    st2["fail_times"] = []
                    st2["locked"] = False
                    st2["unrefreshed_notified"] = False
            self._log("info", "AI 终端自动重画", f"已自动重画 {self._party_label(target_inst)} 并确认回到空闲提示行。")
            return True, "", ""

        if verdict_after == "USER_TYPING":
            self._log("info", "AI 终端自动重画", f"已自动重画 {self._party_label(target_inst)}，但重画后露出输入框未提交草稿，已安全避让。")
            return False, "USER_TYPING", "重画后检测到目标输入框内有未提交草稿，拒绝覆盖。"
        if verdict_after == "AWAITING_APPROVAL":
            return False, "AWAITING_APPROVAL", "重画后检测到目标正在等待用户权限确认，拒绝自动按键。"

        # 重画后仍为 UNKNOWN_STATE：记录失败次数，10 分钟内达 2 次则熔断锁定（列表标「画面未刷新」+ 发系统通知，保留排队不丢消息，K132 K100-1645）
        locked_now = False
        should_notify_unrefreshed = False
        now_fail = float(self.mono())
        with self._lock:
            st3 = self._redraw_state.setdefault(redraw_key, {"last_mono": now_fail, "fail_times": [], "locked": False})
            st3["fail_times"] = [ts for ts in st3["fail_times"] if (now_fail - ts) <= 600.0]
            st3["fail_times"].append(now_fail)
            if len(st3["fail_times"]) >= 2:
                if not st3.get("unrefreshed_notified"):
                    st3["unrefreshed_notified"] = True
                    should_notify_unrefreshed = True
                st3["locked"] = True
                locked_now = True
        if locked_now:
            keep_lbl = str(target_inst.get("keep_id") or target_inst.get("short_id") or wpid)
            if should_notify_unrefreshed:
                self._log("warn", f"#{keep_lbl} 画面未刷新", "连续 2 次自动重画后画面仍未刷新，已保留排队等待并暂停继续重画，请看一眼目标终端。")
                try:
                    self.notify_fn("ShellKeep：终端画面未刷新", f"#{keep_lbl} 两次自动重画后画面仍未刷新，消息已保留排队，请看一眼目标终端。")
                except Exception:
                    pass
                self._bump()
            return (
                False,
                "UNKNOWN_STATE",
                "连续 2 次自动重画后仍无法正面确认目标处于空闲提示行（画面未刷新），已保留排队并暂停继续重画，请人工检查窗口。",
            )
        return False, "UNKNOWN_STATE", default_msg

    def handle_federated_bus_request(self, action: str, body: dict[str, Any]) -> dict[str, Any]:
        """处理来自 Agux 侧（持 `agux-bus.cap` `v1b.*` 鉴权）的双向联邦请求 `/api/ai/bus/{list,send,reply,status}`。"""
        if action == "list":
            insts = self.snapshot_terminals()
            ext_only = [
                self.public_terminal(i, {"known": True, "verified": True, "wrap_chain_verified": True, "project_key": "__agux_fed__"})
                for i in insts
                if i.get("owner_bus") == "shellkeep"
            ]
            return {"ok": True, "schema": ai_bus.ENDPOINTS_SCHEMA, "bus_halted": self.bus.is_halted(), "endpoints": ext_only}

        if action == "send":
            sender_raw = body.get("sender") if isinstance(body.get("sender"), dict) else {}
            orig_p = body.get("origin_principal") if isinstance(body.get("origin_principal"), dict) else {}
            orig_kind = str(
                body.get("origin_kind")
                or orig_p.get("kind")
                or sender_raw.get("origin_kind")
                or sender_raw.get("principal_kind")
                or ""
            ).strip()
            req_sender_ep = str(sender_raw.get("endpoint_id") or "").strip()
            agux_eps = ai_bus.load_agux_federated_endpoints()
            matched_agux_ep = next((e for e in agux_eps if str(e.get("endpoint_id") or "") == req_sender_ep), None) if req_sender_ep else None
            # 严禁从请求体读取 reply_transport（防自定义 cli_path 命令执行）；
            # 同时对 origin_principal 采用 fail-closed 策略：仅当未声明外部来源或明确为内部受管/联邦类型时才走内部通道，
            # 任何外部或未知 origin_principal 一律按严格外部主体处理，并保留 grant_id 与 allowed_projects 防洗白
            internal_kinds = ("", "managed_terminal", "agux_federated")
            is_ext_origin = (orig_kind not in internal_kinds) or (bool(orig_p) and str(orig_p.get("kind") or "").strip() not in internal_kinds)
            if is_ext_origin:
                eff_ext_kind = orig_kind if orig_kind in EXTERNAL_PRINCIPAL_KINDS else "remote_oauth_mcp"
                orig_allowed = orig_p.get("allowed_projects")
                eff_allowed = [str(x).strip() for x in orig_allowed if str(x).strip()] if isinstance(orig_allowed, list) else None
                fed_caller = make_external_principal(
                    kind=eff_ext_kind,
                    principal_id=str(orig_p.get("principal_id") or req_sender_ep or "agux_ext"),
                    display_label=str(orig_p.get("display_label") or orig_p.get("label") or sender_raw.get("label") or sender_raw.get("project") or eff_ext_kind),
                    allowed_projects=eff_allowed,
                    transport="agux_federated",
                    grant_id=str(orig_p.get("grant_id") or sender_raw.get("grant_id") or ""),
                )
                fed_caller["_federated_bus"] = True
                fed_caller["owner_bus"] = "agux"
            else:
                fed_caller = {
                    "_federated_bus": True,
                    "known": True,
                    "verified": True,
                    "wrap_chain_verified": True,
                    "principal_kind": "agux_federated",
                    "endpoint_id": str((matched_agux_ep or {}).get("endpoint_id") or req_sender_ep or "agux:federated"),
                    "owner_bus": "agux",
                    "wrap_id": str((matched_agux_ep or {}).get("endpoint_id") or req_sender_ep or "agux:federated"),
                    "short_id": str((matched_agux_ep or {}).get("short_id") or sender_raw.get("short_id") or sender_raw.get("keep_id") or "Agux"),
                    "keep_id": str(sender_raw.get("keep_id") or (matched_agux_ep or {}).get("short_id") or ""),
                    "agent": normalize_agent_id((matched_agux_ep or {}).get("agent") or sender_raw.get("agent") or "agy"),
                    "project_key": str((matched_agux_ep or {}).get("project_key") or sender_raw.get("project_key") or f"agux:{sender_raw.get('project') or 'agux'}"),
                    "project_display": str((matched_agux_ep or {}).get("project_display") or sender_raw.get("project") or sender_raw.get("project_display") or "Agux"),
                    "terminal_label": str((matched_agux_ep or {}).get("display_label") or sender_raw.get("terminal") or "Agux"),
                    "tty": str((matched_agux_ep or {}).get("tty") or ""),
                }
            return self.ask_terminal(
                target=str(body.get("target_endpoint_id") or body.get("target") or ""),
                text=str(body.get("text") or ""),
                reason=str(body.get("reason") or "agux_federated"),
                expect_reply=bool(body.get("expect_reply", True)),
                wait_sec=float(body.get("wait_sec") or 0.0),
                idempotency_key=f"fed:{body.get('msg_id')}" if body.get("msg_id") else "",
                caller=fed_caller,
                _incoming_envelope={
                    "msg_id": str(body.get("msg_id") or ""),
                    "thread_id": str(body.get("thread_id") or ""),
                    "hop": int(body.get("hop") or 1),
                    "parent_hop": max(0, int(body.get("hop") or 1) - 1),
                    "thread_total_msgs": int(body.get("thread_total_msgs") or body.get("total_msgs") or 0),
                    "reply_to": str(body.get("reply_to") or ""),
                    "active_chain": body.get("active_chain") if isinstance(body.get("active_chain"), list) else [],
                } if (body.get("thread_id") or body.get("thread_total_msgs") or body.get("total_msgs")) else None,
            )

        if action == "reply":
            return self.bus.record_reply(
                str(body.get("msg_id") or ""),
                str(body.get("text") or ""),
                {
                    "_federated_bus": True,
                    "known": True,
                    "verified": True,
                    "endpoint_id": str(body.get("responder_endpoint_id") or body.get("endpoint_id") or ""),
                },
                final=bool(body.get("final", True)),
                reply_source=str(body.get("reply_source") or "agux_bus"),
            )

        if action == "status":
            mid = str(body.get("msg_id") or "").strip().lstrip("#")
            rec = self.bus.try_auto_advance_message(mid)
            if rec is None:
                return _fail("MESSAGE_NOT_FOUND", f"未找到消息 {mid}")
            snd_bus = str((rec.get("sender") or {}).get("owner_bus") or "")
            tgt_bus = str((rec.get("target") or {}).get("owner_bus") or "")
            if snd_bus != "agux" and tgt_bus != "agux":
                return _fail("FORBIDDEN_RECIPIENT", "联邦总线仅允许查询与 Agux 节点相关的消息状态。")
            return {
                "ok": True,
                "msg_id": mid,
                "thread_id": rec.get("thread_id"),
                "status": rec.get("status"),
                "replied": rec.get("status") == "replied",
                "reply_text": rec.get("reply_text") or "",
                "reply_source": rec.get("reply_source") or "",
                "replied_at": rec.get("replied_at") or 0.0,
            }

        return _fail("INVALID_ACTION", f"未知联邦总线动作：{action}")

    # ---------- 审计 ----------
    def audit_records(self) -> list[dict[str, Any]]:
        with self._lock:
            return [dict(x) for x in self._audit]

    def _record_audit(self, record: dict[str, Any]) -> None:
        with self._lock:
            self._audit.append(dict(record))
        # 审计文件读-改-写全程串行，避免并发发送互相覆盖丢行
        with self._audit_lock:
            try:
                path = engine.STATE_ROOT / "ai_audit.jsonl"
                engine.ensure_state_dirs()
                lines: list[str] = []
                if path.exists():
                    lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
                lines.append(json.dumps(record, ensure_ascii=False))
                # 保留上限：只留最近 AUDIT_FILE_MAX_LINES 条
                engine.write_private_text(path, "\n".join(lines[-AUDIT_FILE_MAX_LINES:]) + "\n")
            except OSError:
                pass

    def _log(self, level: str, title: str, detail: str) -> None:
        svc = self.service
        if svc is not None and hasattr(svc, "_add_log"):
            try:
                svc._add_log("ai", level, title, detail)
            except Exception:
                pass


def engine_tty(tty: str) -> str:
    raw = str(tty or "").strip()
    m = re.match(r"^(?:/dev/)?(tty[A-Za-z0-9]{1,16})$", raw)
    return f"/dev/{m.group(1)}" if m else ""


# ---------- 终端身份补全（get_status 与网关共用） ----------
def resolve_project_for_path(path: str, known: list[dict[str, Any]]) -> dict[str, Any]:
    """服务进程内把任意路径归到项目：对全部已知受管实例的项目根做全局最长前缀匹配，
    都不匹配时才计算（TCC 受保护目录只做纯字符串，避免触发隐私弹窗）。"""
    hit = engine.match_project_by_known_roots(path, known)
    if hit is not None:
        return hit
    return engine.normalize_project_identity(path, allow_fs=not engine.is_tcc_protected_user_path(path))


def enrich_terminal_identities(
    items: list[dict[str, Any]],
    *,
    sid_map: dict[str, str] | None = None,
    tmux_map: dict[str, dict[str, str]] | None = None,
    agux_map: dict[str, dict[str, Any]] | None = None,
    readonly: bool = False,
) -> None:
    """就地补齐 keep_id / started_at_ms / project_key / terminal_id / terminal_label / capabilities。
    新版 wrap 已在实例文件里写好这些字段；旧版 wrap 缺失时在服务端按进程启动时间补分配，保证 #K 号稳定。
    readonly=True（离线只读降级）时绝不分配新的 #K 号、不写任何文件。"""
    # 先对已有实例执行纯字符串旧 `.git` Key 升级，再纳入 session_memory 已知项目根（0 I/O、0 TCC），杜绝老实例分裂成同名重复组
    known: list[dict[str, Any]] = []
    for i in items:
        if i.get("project_key"):
            i["project_key"] = engine.canonicalize_project_key(
                i.get("project_key"),
                i.get("main_root") or i.get("project_root") or i.get("cwd") or "",
                i.get("project_display") or "",
            )
            if i.get("project_root"):
                known.append(i)
    try:
        from . import session_memory as _sm

        mem_doc = _sm.load_session_memory(readonly=True)
        home_canon = engine._canon_path_str(str(Path.home()))
        for pk_m, pv_m in (mem_doc.get("projects") or {}).items():
            if pk_m == "project_unknown":
                continue
            for kr_m in [pv_m.get("project_root", ""), *(pv_m.get("known_roots") or [])]:
                kr_canon = engine._canon_path_str(kr_m) if kr_m else ""
                if kr_canon and kr_canon not in (home_canon, os.sep):
                    known.append({
                        "project_key": pk_m,
                        "project_display": pv_m.get("project_display") or "",
                        "project_root": kr_m,
                        "main_root": pv_m.get("project_root") or kr_m,
                    })
    except Exception:
        pass
    need_sid = sid_map is None and any(str(i.get("app") or "").lower() == "ighostvt" for i in items)
    if need_sid:
        try:
            sid_map = engine.resolve_ighostvt_sid_map(ttl_sec=10.0)[0]
        except Exception:
            sid_map = {}
    need_tmux = tmux_map is None and any(str(i.get("app") or "") == "tmux" for i in items)
    if need_tmux:
        tmux_map = engine.resolve_tmux_pane_map(ttl_sec=8.0)
    need_agux = agux_map is None and any(str(i.get("app") or "").lower() == "agux" for i in items)
    if need_agux:
        try:
            agux_map = engine.resolve_agux_surface_map(ttl_sec=5.0)
        except Exception:
            agux_map = {}
    for inst in items:
        is_managed = bool(inst.get("wrap_pid"))
        if is_managed and not inst.get("started_at_ms"):
            inst["started_at_ms"] = _process_start_ms(int(inst["wrap_pid"])) or int(float(inst.get("updated_at") or 0) * 1000)
        if is_managed and not inst.get("keep_id") and inst.get("started_at_ms") and not readonly:
            try:
                inst["keep_id"] = engine.allocate_keep_id(int(inst["wrap_pid"]), int(inst["started_at_ms"]))
            except (OSError, ValueError):
                inst["keep_id"] = ""
        if not inst.get("project_key"):
            proj = resolve_project_for_path(str(inst.get("cwd") or ""), known)
            for k in ("project_key", "project_display", "project_root", "worktree_branch", "is_worktree"):
                inst[k] = proj.get(k)
        inst.setdefault("worktree_branch", "")
        inst.setdefault("is_worktree", False)
        if not inst.get("project_display"):
            cwd = str(inst.get("cwd") or "")
            inst["project_display"] = Path(cwd).name if cwd else ""
        app = str(inst.get("app") or "")
        native = str(inst.get("native_terminal_id") or "")
        agux_can_tab_focus = False
        if app.lower() == "ighostvt":
            tty = engine_tty(str(inst.get("tty") or ""))
            if sid_map and tty in sid_map:
                inst["terminal_id"] = sid_map[tty]
            native = str(inst.get("terminal_id") or "")
        elif app.lower() == "agux":
            tty = engine_tty(str(inst.get("tty") or ""))
            surf = (agux_map or {}).get(tty) if tty else None
            sid = str((surf or {}).get("short_id") or "").strip()
            if not sid:
                cand_tid = str(inst.get("terminal_id") or native or "").strip()
                if engine.is_short_agux_terminal_id(cand_tid):
                    sid = cand_tid[1:].strip() if cand_tid.startswith("#") else cand_tid
            inst["terminal_id"] = sid
            native = sid
            if surf and (surf.get("cap_file") or surf.get("supports_focus_url")):
                agux_can_tab_focus = True
        elif app == "tmux" and native and tmux_map:
            pane = tmux_map.get(native)
            # 窗格编号可能被复用：只有窗格的 TTY 与实例 TTY 一致才认
            if pane and engine_tty(pane.get("tty", "")) and engine_tty(pane.get("tty", "")) == engine_tty(str(inst.get("tty") or "")):
                inst["tmux_target"] = pane.get("target", "")
        elif native and not inst.get("terminal_id"):
            inst["terminal_id"] = native
        label_id = inst.get("tmux_target") or native if app == "tmux" else native
        inst["terminal_label"] = engine.format_terminal_label(app, label_id, inst.get("outer_app"))
        caps = engine.get_terminal_capabilities(app)
        if agux_can_tab_focus:
            caps["focus"] = "tab"
        inst["capabilities"] = caps


def _extract_pty_screen_anchors(scr_pty: str) -> list[str]:
    """从 WrapPtyBus 内层画面中提取具备内容辨识度的锚点行，供只读交叉核验唯一确认同目录多窗口 iGhostVT SID。"""
    anchors: list[str] = []
    seen: set[str] = set()
    for raw_ln in strip_ansi(scr_pty).replace("\r", "").splitlines():
        s = raw_ln.strip()
        if len(s) < 14 or _is_border_line(s) or _is_footer_line(s):
            continue
        if _PROMPT_LINE_RE.match(s) or _ACTIVE_BUSY_FOOTER_RE.search(s):
            continue
        # 剔除通用微调动画/加载行，保留真实对话或命令内容
        if re.fullmatch(r"[⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏⣷⣯⣟⡿⣾⣽⣻⢿○●•✻]\s*(?:Generating|Thinking|Running command|Loading|Working)[\s.…0-9smh]*", s, re.IGNORECASE):
            continue
        key = re.sub(r"\s+", " ", s)
        if len(key) < 14 or key in seen:
            continue
        seen.add(key)
        anchors.append(key)
        if len(anchors) >= 12:
            break
    return anchors


def _capture_verified_host_screen_for_pty(
    target_inst: dict[str, Any],
    scr_pty: str,
    *,
    sid_details_loader: Callable[[], dict[str, dict[str, Any]]] | None = None,
    allow_apple_script: bool = True,
) -> str | None:
    """只读读取与当前 WrapPtyBus 严格匹配的宿主真实 2D 屏幕：
    - iTerm2 / Terminal / tmux / WezTerm 直接按唯一 TTY / pane 读取；
    - iGhostVT：若 `exact=True` 直接按该 SID 读取；若同目录存在多个窗口导致 `exact=False`，
      则仅在同目录 attached 候选窗口里用 `scr_pty` 内容指纹唯一命中（>=2 个独立内容锚点且严格领先其他候选 >=2 分或次高分为 0）时才采信，
      否则 fail-closed 返回 None。本函数全程只读，绝不用于写入注入。"""
    app_h = str(target_inst.get("app") or "").strip().lower()
    tty_h = engine_tty(str(target_inst.get("tty") or ""))
    if not tty_h:
        return None
    if app_h in ("iterm2", "iterm", "terminal"):
        if not allow_apple_script:
            return None
        s_h, _ = pty_bus.host_capture_screen(app_h, tty_h)
        return s_h
    if app_h in ("tmux", "wezterm"):
        s_h, _ = pty_bus.host_capture_screen(
            app_h,
            tty_h,
            tmux_pane=str(target_inst.get("native_terminal_id") or ""),
        )
        return s_h
    if app_h != "ighostvt":
        return None

    cli_h = engine.resolve_ighostvt_cli_bin()
    if not cli_h:
        return None
    details = (sid_details_loader() if sid_details_loader is not None else ((engine.resolve_ighostvt_sid_details(ttl_sec=2.0) or {}).get("details") or {})) or {}
    sd_h = details.get(tty_h) or {}
    if sd_h.get("exact") and sd_h.get("state") == "attached" and sd_h.get("sid"):
        s_h, _ = pty_bus.host_capture_screen("ighostvt", tty_h, ighostvt_cli=cli_h, ighostvt_sid=str(sd_h["sid"]))
        return s_h

    # 同目录多窗口：只读内容指纹唯一确认 SID（仅在当前已持有 wrap_pid 的内层 PTY 样本时使用）
    anchors = _extract_pty_screen_anchors(scr_pty)
    if len(anchors) < 2:
        return None
    scan = engine.resolve_ighostvt_sid_details(ttl_sec=2.0) or {}
    rows = scan.get("rows") or []
    cand_sids: list[str] = []
    # 优先限定在同 CWD 的 attached 窗口集合内，避免全机扫描
    target_cwds: set[str] = set()
    for raw_c in (target_inst.get("cwd"), target_inst.get("project_root")):
        if raw_c:
            target_cwds.add(engine._canon_path_str(os.path.normpath(str(Path(str(raw_c)).expanduser()))))
    pref_sid = str(sd_h.get("sid") or "")
    for row in rows:
        if len(row) < 4:
            continue
        r_sid, _, r_cwd_raw, r_state = str(row[0]), str(row[1]), str(row[2]), str(row[3])
        if r_state != "attached" or not re.fullmatch(r"\d{1,8}", r_sid):
            continue
        r_cwd = engine._ighostvt_row_cwd(r_cwd_raw)
        if not target_cwds or r_cwd in target_cwds or r_sid == pref_sid:
            if r_sid not in cand_sids:
                cand_sids.append(r_sid)
    if not cand_sids or len(cand_sids) > 12:
        return None
    # 把按创建时间对齐的候选放首位
    if pref_sid and pref_sid in cand_sids:
        cand_sids.remove(pref_sid)
        cand_sids.insert(0, pref_sid)

    scored: list[tuple[int, str]] = []
    for c_sid in cand_sids:
        s_full, _ = pty_bus.host_capture_screen("ighostvt", tty_h, ighostvt_cli=cli_h, ighostvt_sid=c_sid, full=True)
        if not s_full:
            s_full, _ = pty_bus.host_capture_screen("ighostvt", tty_h, ighostvt_cli=cli_h, ighostvt_sid=c_sid)
        if not s_full:
            continue
        norm_full = re.sub(r"\s+", " ", strip_ansi(s_full))
        hits = 0
        for anc in anchors:
            probe = anc[:48] if len(anc) > 48 else anc
            if probe in norm_full:
                hits += 1
        scored.append((hits, c_sid))
    if not scored:
        return None
    scored.sort(key=lambda x: x[0], reverse=True)
    best_score, best_sid = scored[0]
    second_score = scored[1][0] if len(scored) > 1 else 0
    if best_score < 2 or not (second_score == 0 or best_score >= second_score + 2):
        return None
    s_live, _ = pty_bus.host_capture_screen("ighostvt", tty_h, ighostvt_cli=cli_h, ighostvt_sid=best_sid)
    return s_live


def _probe_screen_verdict_nonintrusive(
    inst: dict[str, Any],
    *,
    allow_host_probe: bool = True,
    idle_prompts: dict[str, tuple[str, ...]] | None = None,
) -> str:
    """零抢焦点、零 AppleScript 的非侵入式屏幕提示行分类：
    1) 优先直读内层 WrapPtyBus 环形缓冲（0.3ms 内存 Socket，全终端通用）；
    2) 存量老 wrap（vt_version<2）出现 UNKNOWN_STATE/USER_TYPING 或未套内层 PTY 的会话，
       在 allow_host_probe=True 时支持 iGhostVT / tmux 后台只读交叉核验（带 8 秒缓存防高频子进程开销）。"""
    ag = normalize_agent_id(inst.get("agent") or "agy")
    wpid = int(inst.get("wrap_pid") or 0)
    cpid = int(inst.get("child_pid") or 0)
    sock_p = str(inst.get("pty_bus_socket") or "")
    scr_pty_legacy = ""
    verdict_pty = ""
    pty_fg_verified = False
    no_draft_probe = False
    if wpid > 1 and sock_p:
        insp = pty_bus.call_wrap_pty_bus(sock_p, engine.STATE_ROOT, wpid, "inspect", timeout=0.25)
        if insp is not None and insp.get("ok"):
            if insp.get("paused") or not insp.get("is_agent_foreground"):
                return "UNKNOWN_STATE"
            pty_fg_verified = True
            scr_pty_legacy = str(insp.get("screen") or "")
            vt_ver = int(insp.get("vt_version") or 1)
            no_draft_probe = compute_no_draft_possible(inst, insp)
            verdict_pty = classify_prompt_screen(scr_pty_legacy, ag, idle_prompts, no_draft_possible=no_draft_probe)
            if verdict_pty == "IDLE" or (vt_ver >= 2 and verdict_pty != "UNKNOWN_STATE"):
                return verdict_pty
            if not allow_host_probe:
                return verdict_pty

    if not allow_host_probe or cpid <= 1:
        return verdict_pty
    app_low = str(inst.get("app") or "").strip().lower()
    if app_low not in ("ighostvt", "tmux"):
        return verdict_pty
    sig_key = str(inst.get("activity_signal") or "")
    cache_key = (wpid, cpid, sig_key)
    now_mono = time.monotonic()
    with _SCREEN_RECONCILE_LOCK:
        hit = _SCREEN_RECONCILE_CACHE.get(cache_key)
        if hit is not None and (now_mono - hit[0]) < 8.0:
            return hit[1] or verdict_pty

    verdict = ""
    tty_norm = engine_tty(str(inst.get("tty") or ""))
    if tty_norm:
        # 内层 WrapPtyBus 已通过 inner_tty 核验 is_agent_foreground=True 时，外层 TTY 前台是 Python wrap，
        # 不得再用外层 TTY 调 verify_tty_agent_foreground 误拦宿主只读核验；无内层 PTY 的老会话保留原外层核验。
        ok_fg = True if pty_fg_verified else pty_bus.verify_tty_agent_foreground(tty_norm, expected_child_pid=cpid, expected_agent=ag)[0]
        if ok_fg:
            scr: str | None = None
            if pty_fg_verified:
                scr = _capture_verified_host_screen_for_pty(inst, scr_pty_legacy, allow_apple_script=False)
            elif app_low == "ighostvt":
                sid_d = ((engine.resolve_ighostvt_sid_details() or {}).get("details") or {}).get(tty_norm) or {}
                sid_s = str(sid_d.get("sid") or "")
                if sid_s and sid_d.get("state") == "attached" and sid_d.get("exact"):
                    scr, _ = pty_bus.host_capture_screen(
                        "ighostvt",
                        tty_norm,
                        ighostvt_cli=engine.resolve_ighostvt_cli_bin(),
                        ighostvt_sid=sid_s,
                    )
            elif app_low == "tmux":
                pane_s = str(inst.get("native_terminal_id") or "")
                if pane_s:
                    scr, _ = pty_bus.host_capture_screen("tmux", tty_norm, tmux_pane=pane_s)
            if scr is not None:
                verdict = classify_prompt_screen(scr, ag, idle_prompts, no_draft_possible=(no_draft_probe if pty_fg_verified else False))

    with _SCREEN_RECONCILE_LOCK:
        if len(_SCREEN_RECONCILE_CACHE) > 256:
            _SCREEN_RECONCILE_CACHE.clear()
        _SCREEN_RECONCILE_CACHE[cache_key] = (now_mono, verdict)
    return verdict if verdict and verdict != "UNKNOWN_STATE" else (verdict_pty or verdict)


def reconcile_activity_with_screen(
    inst: dict[str, Any],
    *,
    allow_host_probe: bool = True,
    idle_prompts: dict[str, tuple[str, ...]] | None = None,
) -> None:
    """结合非侵入式屏幕提示行状态，消解三类日志与 TUI 脱节边界：
    1) AGY 后台 LS 挂起脱节：会话日志停在未闭合步骤（如 tool_calls / RUNNING）超过 STALLED_ACTIVITY_SEC，
       但前台 TUI 屏幕底部却是干净的空闲 `>` 输入框 -> 标记为 `stalled_background` 并提示人工回车或 `--resume` 释放锁；
    2) 存量静默终端热切换归一：当前为 `unknown` 且无后台未闭合运行锁（turn_finished is not False），
       屏幕底部正面匹配干净空闲提示行 -> 主动从 `unknown` 归一为 `idle`；
    3) 活跃转圈画面识别与疑似停滞标记（K132 K100-1620）：有转圈行 + `esc to cancel` + 空输入框时明确标为忙碌（绝不标空闲或 unknown）；
       若画面静默超过 10 分钟（SPINNER_STALLED_SEC）且仍显示转圈，标为 `suspected_stalled`（「疑似停滞」）提醒用户查看，绝不自动按键或打断。"""
    wpid = int(inst.get("wrap_pid") or 0)
    sock_p = str(inst.get("pty_bus_socket") or "")
    ut_key = (wpid, int(inst.get("started_at_ms") or 0))
    inst.pop("suspected_stalled", None)
    inst.pop("stalled_quiet_sec", None)
    inst.pop("suspected_false_user_typing", None)
    inst.pop("has_unsent_draft", None)
    inst.pop("false_user_typing_rule", None)
    inst.pop("false_user_typing_sec", None)

    def _clear_ut_timer() -> None:
        if wpid <= 1:
            return
        with _USER_TYPING_TRACK_LOCK:
            _USER_TYPING_SINCE.pop(ut_key, None)
            if not inst.get("started_at_ms"):
                for k_old in [k for k in _USER_TYPING_SINCE if k[0] == wpid]:
                    _USER_TYPING_SINCE.pop(k_old, None)

    if str(inst.get("state") or "") != "running":
        _clear_ut_timer()
        return
    ag = normalize_agent_id(inst.get("agent") or "agy")

    # 先通过 0.3ms 内存 Socket 检测「转圈 + esc to cancel + 空输入框」及「10 分钟 USER_TYPING 兜底」：不碰宿主、不按键
    # K132 K100-1645：
    # - 若 background_only=True（foreground 已确认结束），旧帧属于少画最后一帧的残影，投递时会自动无按键重画，不标为「生成中挂住」；
    # - 若前台真正在生成中（非 background_only 且 turn_finished is not True）且画面与日志均静默 >=15 分钟（SPINNER_STALLED_SEC），
    #   标为 suspected_stalled（「疑似停滞」）并由网关仅发系统通知，绝不自动按 Esc 打断。
    if not (wpid > 1 and sock_p):
        _clear_ut_timer()
    if wpid > 1 and sock_p:
        insp_sp = pty_bus.call_wrap_pty_bus(sock_p, engine.STATE_ROOT, wpid, "inspect", timeout=0.25)
        if insp_sp is None or not insp_sp.get("ok") or insp_sp.get("paused") or not insp_sp.get("is_agent_foreground"):
            _clear_ut_timer()
        else:
            scr_sp = str(insp_sp.get("screen") or "")
            no_draft_rec = compute_no_draft_possible(inst, insp_sp)
            sp_verdict, sp_rule = detect_screen_spinner_busy_with_reason(scr_sp, ag, idle_prompts, no_draft_possible=no_draft_rec)
            if sp_verdict == "BUSY":
                _clear_ut_timer()
                # 前台已明确结束（含无后台任务或仅有后台任务）：旧帧属于少画最后一帧的残影，投递时走无按键自动重画，不误标疑似停滞（Codex v8 P2-2）
                if inst.get("background_only") is True or inst.get("turn_finished") is True:
                    return
                q_sp = insp_sp.get("screen_quiet_sec")
                raw_idle_sp = inst.get("idle_seconds")
                idle_sp = float(raw_idle_sp) if isinstance(raw_idle_sp, (int, float)) and not isinstance(raw_idle_sp, bool) else None
                # 严格要求「前台确实仍在生成中（turn_finished is False）且日志记录与画面输出均静默 >= 15 分钟」才标疑似停滞
                if (
                    inst.get("turn_finished") is False
                    and isinstance(q_sp, (int, float)) and float(q_sp) >= SPINNER_STALLED_SEC
                    and idle_sp is not None and idle_sp >= SPINNER_STALLED_SEC
                ):
                    mins_sp = max(15, int(min(float(q_sp), idle_sp) // 60))
                    inst["activity"] = "suspected_stalled"
                    inst["suspected_stalled"] = True
                    inst["stalled_quiet_sec"] = int(round(float(q_sp)))
                    inst["turn_finished"] = False
                    inst["activity_signal"] = "screen_spinner_stalled"
                    inst["activity_hint"] = f"前台显示生成中且画面与记录均已静默 {mins_sp} 分钟（疑似停滞），未自动按 Esc 打断，请到终端看一眼。"
                else:
                    if str(inst.get("activity") or "unknown") in ("unknown", "idle"):
                        inst["activity"] = "generating"
                        inst["activity_signal"] = "screen_spinner_busy"
                    inst["turn_finished"] = False
                return

            # K132 K100-1820/1835 兜底：USER_TYPING 独立持续计时 >=10 分钟，且一直无按键、画面静止、本轮已结束 ->
            # 真实草稿规则标「有未发送内容」（绝不叫误判），其余标「可能误判」；界面与通知均不含内部英文规则名；绝不自动发送、绝不按键。
            cls_verdict, cls_rule = classify_prompt_screen_with_reason(scr_sp, ag, idle_prompts, no_draft_possible=no_draft_rec)
            ut_hit = cls_verdict == "USER_TYPING" or sp_verdict == "USER_TYPING"
            ut_rule = cls_rule if cls_verdict == "USER_TYPING" else sp_rule
            q_ut = insp_sp.get("screen_quiet_sec")
            h_ut = insp_sp.get("human_idle_sec")
            seq_ut = insp_sp.get("output_seq")
            now_ut = time.monotonic()
            if ut_hit:
                with _USER_TYPING_TRACK_LOCK:
                    prev_ut = _USER_TYPING_SINCE.get(ut_key)
                    # 首次命中、画面发生输出变动（output_seq 变化）或用户刚敲键时，独立重新起算 USER_TYPING 持续时间
                    human_active_recently = isinstance(h_ut, (int, float)) and float(h_ut) < 1.2
                    if prev_ut is None or (seq_ut is not None and prev_ut[1] != seq_ut) or human_active_recently:
                        since_m = now_ut
                        _USER_TYPING_SINCE[ut_key] = (since_m, seq_ut, ut_rule)
                    else:
                        since_m = prev_ut[0]
                    if len(_USER_TYPING_SINCE) > 256:
                        _USER_TYPING_SINCE.clear()
                ut_dur = max(0.0, now_ut - since_m)
                if (
                    ut_dur >= FALSE_USER_TYPING_SEC
                    and inst.get("turn_finished") is True
                    and isinstance(q_ut, (int, float))
                    and isinstance(h_ut, (int, float))
                    and float(q_ut) >= FALSE_USER_TYPING_SEC
                    and float(h_ut) >= FALSE_USER_TYPING_SEC
                ):
                    inst["false_user_typing_rule"] = ut_rule
                    inst["false_user_typing_sec"] = int(round(ut_dur))
                    if ut_rule in _REAL_DRAFT_USER_TYPING_RULES:
                        inst["has_unsent_draft"] = True
                        inst["activity_hint"] = "输入框里有未发送的内容，消息先排队"
                    else:
                        inst["suspected_false_user_typing"] = True
                        inst["activity_hint"] = "输入框看起来是空的，但无法确认，消息先排队。请看一眼这个终端"
            else:
                _clear_ut_timer()

    act = str(inst.get("activity") or "unknown")
    if act != "unknown":
        return
    tf = inst.get("turn_finished")
    raw_idle = inst.get("idle_seconds")
    idle_sec = float(raw_idle) if isinstance(raw_idle, (int, float)) and not isinstance(raw_idle, bool) else None
    is_agy_stalled_cand = bool(
        ag == "agy"
        and not inst.get("background_only")
        and tf is False
        and idle_sec is not None
        and idle_sec >= STALLED_ACTIVITY_SEC
    )
    is_silent_unknown_cand = bool(tf is not False)
    if not (is_agy_stalled_cand or is_silent_unknown_cand):
        return
    verdict = _probe_screen_verdict_nonintrusive(inst, allow_host_probe=allow_host_probe, idle_prompts=idle_prompts)
    if verdict != "IDLE":
        return
    if is_agy_stalled_cand:
        inst["activity"] = "stalled_background"
        inst["activity_signal"] = "agy_ls_background_stalled"
        inst["activity_hint"] = "前台输入框虽空闲，但 AGY 后台会话锁卡在未闭合步骤；请在该终端按一次回车或执行 agy --resume 释放锁。"
    elif is_silent_unknown_cand:
        inst["activity"] = "idle"
        inst["turn_finished"] = True
        inst["activity_signal"] = "screen_prompt_idle"
        inst.pop("activity_hint", None)


def attach_activity(
    inst: dict[str, Any],
    proc_graph: dict[int, tuple[int, str, int]] | None = None,
    *,
    reconcile_screen: bool = True,
    allow_host_probe: bool = True,
    idle_prompts: dict[str, tuple[str, ...]] | None = None,
) -> None:
    if bool(inst.get("window_closed")) or str(inst.get("state") or "") == "window_closed":
        inst["window_closed"] = True
        inst["state"] = "window_closed"
        inst["activity"] = "window_closed"
        inst["idle_seconds"] = None
        inst["turn_finished"] = None
        inst["activity_signal"] = "outer_tty_revoked"
        inst["background_only"] = False
        inst.pop("inflight_work", None)
        inst["activity_hint"] = "该终端原窗口已关闭（控制终端已释放），仅剩后台残留进程；不计入在线终端，亦不可直接通信。"
        return
    ag = normalize_agent_id(inst.get("agent") or "agy")
    try:
        detail = get_adapter(ag).detect_activity_detail(
            inst.get("last_conversation_id"),
            child_pid=inst.get("child_pid") if proc_graph else None,
            state=str(inst.get("state") or "running"),
            proc_graph=proc_graph,
        )
    except Exception:
        detail = {"activity": "unknown", "idle_seconds": None, "turn_finished": None, "signal": "error"}
    inst["activity"] = detail.get("activity") or "unknown"
    inst["idle_seconds"] = detail.get("idle_seconds")
    inst["turn_finished"] = detail.get("turn_finished")
    inst["activity_signal"] = detail.get("signal") or ""
    inst["background_only"] = is_background_only_activity(ag, detail)
    if isinstance(detail.get("inflight"), dict):
        inst["inflight_work"] = detail["inflight"]
    else:
        inst.pop("inflight_work", None)
    inst.pop("activity_hint", None)
    if reconcile_screen:
        reconcile_activity_with_screen(inst, allow_host_probe=allow_host_probe, idle_prompts=idle_prompts)


# ---------- MCP 配置写入（不覆盖用户已有的其他 MCP 服务器） ----------
def shellkeep_mcp_command() -> list[str]:
    link = engine.BIN_DIR / "shellkeep"
    if link.exists():
        return [str(link), "mcp"]
    found = shutil.which("shellkeep")
    if found:
        return [found, "mcp"]
    entry = Path(__file__).resolve().parent.parent / "agy_keep.py"
    return [str(Path(os.environ.get("PYTHON") or "python3")), "-B", str(entry), "mcp"]


_CODEX_AUTO_APPROVE_TOOLS: tuple[str, ...] = (
    "whoami",
    "list_terminals",
    "resolve_target",
    "ask_terminal",
    "read_message",
    "reply_terminal",
    "wait_for_reply",
    "send_to_terminal",
    # gemini_app_gc 会删除内容，故意不放进免确认名单
    "ask_gemini_app",
)


def mcp_config_plan(client: str, home: Path | None = None) -> dict[str, Any]:
    base = home or Path.home()
    cmd = shellkeep_mcp_command()
    client_n = str(client or "").strip().lower()
    if client_n in ("antigravity", "agy"):
        path = base / ".gemini" / "config" / "mcp_config.json"
        snippet = json.dumps({"mcpServers": {"shellkeep": {"command": cmd[0], "args": cmd[1:]}}}, ensure_ascii=False, indent=2)
        return {"client": "antigravity", "path": path, "format": "json", "snippet": snippet, "command": cmd}
    if client_n in ("claude", "claude-code"):
        path = base / ".claude.json"
        add_cmd = shlex.join(["claude", "mcp", "add", "--scope", "user", "shellkeep", "--", *cmd])
        return {"client": "claude", "path": path, "format": "claude_cli", "snippet": add_cmd, "command": cmd}
    if client_n == "codex":
        path = base / ".codex" / "config.toml"
        args_toml = ", ".join(json.dumps(a, ensure_ascii=False) for a in cmd[1:])
        tools_blocks = "".join(
            f'\n[mcp_servers.shellkeep.tools.{t_name}]\napproval_mode = "approve"\n'
            for t_name in _CODEX_AUTO_APPROVE_TOOLS
        )
        snippet = f'[mcp_servers.shellkeep]\ncommand = {json.dumps(cmd[0], ensure_ascii=False)}\nargs = [{args_toml}]\n{tools_blocks}'
        return {"client": "codex", "path": path, "format": "toml", "snippet": snippet, "command": cmd}
    raise ValueError("不支持的客户端，只支持 antigravity / claude / codex。")


def write_mcp_config(client: str, home: Path | None = None, runner: Callable[..., Any] | None = None) -> dict[str, Any]:
    """合并写入：已有同名 shellkeep 条目则不改动；其他 MCP 服务器原样保留；写入走临时文件 + 原子替换。"""
    plan = mcp_config_plan(client, home)
    path: Path = plan["path"]
    if plan["format"] == "json":
        data: dict[str, Any] = {}
        if path.exists():
            try:
                data = json.loads(path.read_text(encoding="utf-8") or "{}")
            except ValueError as exc:
                raise ValueError(f"{path.name} 不是合法 JSON，为避免损坏未做修改") from exc
            if not isinstance(data, dict):
                raise ValueError(f"{path.name} 结构异常，为避免损坏未做修改")
        servers = data.setdefault("mcpServers", {})
        if not isinstance(servers, dict):
            raise ValueError(f"{path.name} 的 mcpServers 结构异常，为避免损坏未做修改")
        if "shellkeep" in servers:
            return {**_plan_public(plan), "written": False, "already": True, "message": "Antigravity 已配置过 ShellKeep，未做改动。"}
        servers["shellkeep"] = {"command": plan["command"][0], "args": plan["command"][1:]}
        _atomic_write(path, json.dumps(data, ensure_ascii=False, indent=2) + "\n")
        return {**_plan_public(plan), "written": True, "already": False, "message": "已写入 Antigravity 的 MCP 配置，重启 agy 后生效。"}
    if plan["format"] == "toml":
        text = path.read_text(encoding="utf-8") if path.exists() else ""
        try:
            parsed = tomllib.loads(text)
        except tomllib.TOMLDecodeError as exc:
            raise ValueError(f"{path.name} 不是合法 TOML，为避免损坏未做修改") from exc
        servers_t = parsed.get("mcp_servers")
        if isinstance(servers_t, dict) and "shellkeep" in servers_t:
            return {**_plan_public(plan), "written": False, "already": True, "message": "Codex 已配置过 ShellKeep，未做改动。"}
        if servers_t is not None and not isinstance(servers_t, dict):
            raise ValueError(f"{path.name} 的 mcp_servers 结构异常，为避免损坏未做修改")
        sep = "" if (not text or text.endswith("\n\n")) else ("\n" if text.endswith("\n") else "\n\n")
        new_text = text + sep + plan["snippet"]
        # 追加后整体回检：必须仍是合法 TOML，且新条目内容与计划一致、原有服务器一个不少
        try:
            check = tomllib.loads(new_text)
        except tomllib.TOMLDecodeError as exc:
            raise ValueError(f"{path.name} 的现有写法与追加内容冲突（例如 mcp_servers 是内联表），请复制配置后手动添加") from exc
        new_servers = check.get("mcp_servers") if isinstance(check.get("mcp_servers"), dict) else {}
        entry = new_servers.get("shellkeep") if isinstance(new_servers, dict) else None
        if (
            not isinstance(entry, dict)
            or entry.get("command") != plan["command"][0]
            or entry.get("args") != plan["command"][1:]
            or (isinstance(servers_t, dict) and any(k not in new_servers for k in servers_t))
        ):
            raise ValueError(f"{path.name} 追加后校验失败，为避免损坏未做修改，请复制配置后手动添加")
        _atomic_write(path, new_text)
        return {**_plan_public(plan), "written": True, "already": False, "message": "已追加到 Codex 的 config.toml，重启 codex 后生效。"}
    claude_bin = shutil.which("claude")
    if not claude_bin:
        raise ValueError("没有找到 claude 命令，请复制配置命令后手动执行。")
    run = runner or subprocess.run
    try:
        proc = run(
            [claude_bin, "mcp", "add", "--scope", "user", "shellkeep", "--", *plan["command"]],
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
            stdin=subprocess.DEVNULL,
        )
    except subprocess.TimeoutExpired as exc:
        raise ValueError("claude mcp add 超过 20 秒没有完成，已放弃；请复制配置命令后在终端手动执行。") from exc
    except OSError as exc:
        raise ValueError("无法运行 claude 命令，请复制配置命令后手动执行。") from exc
    out = f"{getattr(proc, 'stdout', '')}\n{getattr(proc, 'stderr', '')}".lower()
    if getattr(proc, "returncode", 1) != 0:
        if "already exists" in out:
            return {**_plan_public(plan), "written": False, "already": True, "message": "Claude Code 已配置过 ShellKeep，未做改动。"}
        raise ValueError("claude mcp add 执行失败，请复制配置命令后手动执行。")
    return {**_plan_public(plan), "written": True, "already": False, "message": "已通过 claude mcp add 写入用户级配置，重启 Claude Code 后生效。"}


def _plan_public(plan: dict[str, Any]) -> dict[str, Any]:
    return {"client": plan["client"], "path": str(plan["path"]).replace(str(Path.home()), "~", 1), "snippet": plan["snippet"]}


_ATOMIC_LOCKS_GUARD = threading.Lock()
_ATOMIC_LOCKS: dict[str, threading.Lock] = {}


def _atomic_path_lock(path: Path) -> threading.Lock:
    key = os.path.normcase(os.path.abspath(str(path)))
    with _ATOMIC_LOCKS_GUARD:
        lock = _ATOMIC_LOCKS.get(key)
        if lock is None:
            lock = threading.Lock()
            _ATOMIC_LOCKS[key] = lock
        return lock


def _atomic_write(path: Path, content: str) -> None:
    """按目标路径加锁 + 唯一临时文件（mkstemp）+ 原子替换。
    目标是符号链接时写到它指向的真实文件，保留用户的链接本身（例如 dotfiles 仓库里的配置）。"""
    target = Path(path)
    if target.is_symlink():
        target = Path(os.path.realpath(target))
    target.parent.mkdir(parents=True, exist_ok=True)
    with _atomic_path_lock(target):
        mode = 0o600
        if target.exists():
            try:
                mode = target.stat().st_mode & 0o777
            except OSError:
                mode = 0o600
        fd, tmp_name = tempfile.mkstemp(prefix=f".{target.name}.shellkeep.", suffix=".tmp", dir=str(target.parent))
        tmp = Path(tmp_name)
        try:
            os.fchmod(fd, mode)
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(content)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp, target)
        except Exception:
            try:
                tmp.unlink(missing_ok=True)
            except OSError:
                pass
            raise
