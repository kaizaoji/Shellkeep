"""Agux × ShellKeep 全终端、跨项目 AI-to-AI 直连沟通总线引擎（`ai_bus.v1`，纯 Python 3.11+ 标准库）。

核心能力：
1. 独立硬急停开关（`STATE_ROOT/ai_bus_halt.json`，`0600`）：
   - 跨重启持久化、文件损坏 fail-closed 默认进入暂停；
   - 在请求受理、写门铃前、补回车前 3 处门禁即时阻断，并 0ms 唤醒所有 `wait_for_reply` 等待线程返回 `BUS_HALTED`。
2. 对称双向联邦与单一投递主权（`owner_bus`）：
   - 向 `STATE_ROOT/ai-endpoints.json` + `agux-bus.cap`（`0600` 原子写）导出外部受管终端目录；
   - 读取 `~/.agux(-test)/term/ai-endpoints.json` + `shellkeep-bus.cap`（`v1b.*`），按规范化 `tty` + `surface_id`
     自动去重合并（保留 `#K` 与 `Agux #` 双别名，凡 `agux_*` 节点一律 `owner_bus = "agux"` 交由 Agux 投递）；
   - 原生支持 Agux Unix Control Socket（`_agux_capability_v1 <v1b.*> {"method":"bus....",...}`）与本机回环 HTTP 双传输。
3. 短门铃 + `0600` 后台信箱 + 双保险回复回传：
   - 完整多行正文（≤ 8192 UTF-8 字节）存 `0600` 信箱，终端只写零 Shell 元字符单行短门铃；
   - 首选接收方主动调用 `reply_terminal`（或 CLI `shellkeep msg reply`）精准回传；
   - 次选基于发送前 `(path, inode, offset, cid)` 游标的 JSONL 增量摘取（支持 `AGY` / `Claude` / `Codex` / `Pi`），
     严格锚定本条 `msg_id` 轮次，一旦检测到中途人类插话立即中止摘取，严防私密对话串台。
4. 防死锁等待图与服务端跳数硬熔断：
   - `active_chain` 检测 `A → B → A` 或多角等待环立即返回 `CYCLE_DETECTED`；
   - `hop` 由服务端因果上下文强制 `+1`（`max_hops <= 6`、`max_total_msgs <= 10`）。
"""

from __future__ import annotations

from collections import OrderedDict, deque
import hashlib
import hmac
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import socket
import stat
import threading
import time
from typing import Any, Callable

from . import engine, pty_bus
from .adapters import get_adapter, normalize_agent_id


BUS_SCHEMA = "ai_bus.v1"
ENDPOINTS_SCHEMA = "ai_bus.endpoints.v1"
MAX_BUS_BODY_BYTES = 8192
# Gemini.app 虚拟终端：回复常是万字级审查，单条正文上限放宽；更长的完整原文另存文件分页读取
GEMINI_APP_ENDPOINT_ID = "shellkeep:gemini_app:main"
GEMINI_APP_REPLY_MAX_BYTES = 65536
FULL_REPLY_MAX_BYTES = 8 * 1024 * 1024
READ_PAGE_DEFAULT_CHARS = 32768
MAILBOX_FILE_MAX_BYTES = 64 * 1024 * 1024
MAILBOX_PERSIST_BUDGET_BYTES = 48 * 1024 * 1024
DEFAULT_MAX_HOPS = 6
MAX_HOPS_HARD_CAP = 10
MAX_THREAD_TOTAL_MSGS = 10
MAILBOX_TTL_SEC = 86400.0
# 按时间保留 24 小时，适当提高条数上限避免活跃多终端不到 1 小时就把未读/残留通知挤出信箱
MAILBOX_MAX_MESSAGES = 2000
MAX_QUEUED_PER_TARGET = 10
MAX_QUEUED_GLOBAL = 30
# agy 单轮任务常超过 10 分钟，默认排队 30 分钟，上限 2 小时
QUEUE_TTL_DEFAULT_SEC = 1800.0
QUEUE_TTL_MIN_SEC = 60.0
QUEUE_TTL_MAX_SEC = 7200.0
IDEMPOTENCY_TTL_SEC = 300.0
ATTEMPT_RATE_PER_MIN = 15
DELIVERY_RATE_PER_MIN = 6
PAIR_BUSY_BACKOFF_SEC = 3.0
# 消息终态：进入后不再等待；收到迟到的真实回复时仍允许升级为 replied
SETTLED_STATUSES = ("replied", "failed", "interrupted", "stopped")
# 这些失败都发生在门铃提交之前，消息确定没有送达，因此同一幂等键允许重新发起
RETRYABLE_UNDELIVERED_CODES = frozenset({
    "TARGET_BUSY", "TARGET_BUSY_TIMEOUT", "BUSY", "USER_TYPING", "UNKNOWN_STATE", "AWAITING_APPROVAL",
    "BUS_HALTED", "SEND_DISABLED", "QUEUE_CANCELLED", "QUEUE_EXPIRED", "QUEUE_FULL", "DAEMON_RESTARTED",
})


def is_settled_record(rec: dict[str, Any]) -> bool:
    """消息是否已有最终结果；单向通知没有回复，送达即为终态。"""
    status = str(rec.get("status") or "")
    return status in SETTLED_STATUSES or (status == "delivered" and not rec.get("expect_reply"))

_ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[@-Z\\-_]")
_CTRL_KEEP_NL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")
_SAFE_DOORBELL_LABEL_RE = re.compile(r"[^0-9A-Za-z_\u4e00-\u9fff.·/-]+")
_SECRET_REDACT_RES: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\bv1[bf]\.[A-Za-z0-9._-]{16,}\b"), "[已脱敏能力凭据]"),
    (re.compile(r"\b(?:sk|rk|pk|ak)_[A-Za-z0-9_-]{20,}\b"), "[已脱敏密钥]"),
    (re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"), "[已脱敏密钥]"),
    (re.compile(r"\bBearer\s+[A-Za-z0-9._~+/=-]{20,}\b", re.IGNORECASE), "Bearer [已脱敏令牌]"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"), "[已脱敏JWT]"),
    (re.compile(r"\bAIza[0-9A-Za-z_-]{30,}\b"), "[已脱敏Google密钥]"),
    (re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{16,})\b"), "[已脱敏代码仓令牌]"),
    (re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{16,}\b"), "[已脱敏令牌]"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[已脱敏AWS密钥]"),
    (re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"), "[已脱敏私钥块]"),
)


def sanitize_outbound_reply(text: str, max_bytes: int = MAX_BUS_BODY_BYTES) -> str:
    """对出站/自动摘取的回复做 ANSI 剥离、控制字符清洗、内联凭据脱敏与 UTF-8 字符边界截断。"""
    cleaned = _ANSI_ESCAPE_RE.sub("", str(text or ""))
    cleaned = cleaned.replace("\r\n", "\n").replace("\r", "\n")
    cleaned = _CTRL_KEEP_NL_RE.sub("", cleaned)
    for pat, repl in _SECRET_REDACT_RES:
        cleaned = pat.sub(repl, cleaned)
    cleaned = cleaned.strip()
    raw = cleaned.encode("utf-8")
    if len(raw) <= max_bytes:
        return cleaned
    # 按完整 UTF-8 字符安全截断
    clipped = raw[: max(0, max_bytes - 24)].decode("utf-8", errors="ignore").rstrip()
    return clipped + "\n…[已截断]"


def _safe_label(val: Any, limit: int = 32) -> str:
    cleaned = _SAFE_DOORBELL_LABEL_RE.sub("", str(val or "").strip())
    return (cleaned or "unknown")[:limit]


def build_doorbell(
    *,
    msg_id: str,
    sender_project: str,
    sender_agent: str,
    sender_short_id: str,
    hop: int,
    max_hops: int = DEFAULT_MAX_HOPS,
    expect_reply: bool = True,
    sender_label: str = "",
) -> str:
    """构造单行、零 ASCII Shell 元字符的短门铃文本。
    即使极端情况下落入普通命令行，首词也是不存在的中文全角括号词，绝不触发子进程、管道、重定向或通配符展开。"""
    mid = re.sub(r"[^0-9A-Za-z_-]", "", str(msg_id or ""))[:40]
    custom_lbl = _safe_label(sender_label, 36) if str(sender_label or "").strip() else ""
    if custom_lbl and custom_lbl != "unknown":
        origin_part = custom_lbl
    else:
        proj = _safe_label(sender_project, 28)
        try:
            ag_lbl = _safe_label(get_adapter(sender_agent).short_label, 12)
        except Exception:
            ag_lbl = _safe_label(sender_agent, 12)
        sid = _safe_label(str(sender_short_id or "").lstrip("#"), 16)
        id_part = f" #{sid}" if sid and sid != "unknown" else ""
        origin_part = f"{proj}/{ag_lbl}{id_part}"
    hop_n = max(1, int(hop or 1))
    max_h = max(1, int(max_hops or DEFAULT_MAX_HOPS))
    if expect_reply:
        return (
            f"【AI总线来信 #{mid}｜来自 {origin_part}｜第{hop_n}/{max_h}跳】"
            f"请立即调用 shellkeep 的 read_message 读取 msg_id 为 {mid} 的来信并用 reply_terminal 回复，"
            f"无MCP可执行 shellkeep msg read {mid}"
        )
    return (
        f"【AI总线来信 #{mid}｜来自 {origin_part}｜第{hop_n}/{max_h}跳｜仅通知】"
        f"请调用 shellkeep 的 read_message 读取 msg_id 为 {mid} 的通知，无需回复，"
        f"无MCP可执行 shellkeep msg read {mid}"
    )


# ---------- 独立硬急停状态文件（ai_bus_halt.json） ----------

def halt_file_path(state_root: Path | None = None) -> Path:
    return (state_root or engine.STATE_ROOT) / "ai_bus_halt.json"


def read_halt_state(state_root: Path | None = None) -> dict[str, Any]:
    """读取急停状态：文件不存在视为未暂停；文件存在但权限/JSON 损坏时按 fail-closed 视为已暂停。"""
    path = halt_file_path(state_root)
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return {"halted": False, "updated_at": 0.0, "reason": ""}
    except OSError:
        return {"halted": True, "updated_at": time.time(), "reason": "急停状态文件无法访问（安全暂停）"}
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid():
        return {"halted": True, "updated_at": time.time(), "reason": "急停状态文件属主或类型异常（安全暂停）"}
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {"halted": True, "updated_at": time.time(), "reason": "急停状态文件损坏（安全暂停）"}
    if not isinstance(raw, dict) or not isinstance(raw.get("halted"), bool):
        return {"halted": True, "updated_at": time.time(), "reason": "急停状态格式无效（安全暂停）"}
    return {
        "halted": bool(raw["halted"]),
        "updated_at": float(raw.get("updated_at") or 0.0),
        "reason": str(raw.get("reason") or "")[:160],
    }


def write_halt_state(halted: bool, reason: str = "", state_root: Path | None = None) -> dict[str, Any]:
    root = state_root or engine.STATE_ROOT
    engine.ensure_state_dirs()
    payload = {
        "halted": bool(halted),
        "updated_at": round(time.time(), 3),
        "reason": str(reason or ("用户手动暂停全部 AI 通信" if halted else ""))[:160],
    }
    engine.write_private_json(halt_file_path(root), payload)
    return payload


# ---------- 会话 JSONL 游标快照与严格归属回复提取（AGY / Claude / Codex / Pi） ----------

def resolve_agent_session_log_path(agent: str, conversation_id: str, cwd: str = "") -> Path | None:
    """定位指定会话对应的本地 JSONL 会话日志路径（全程不调用 realpath 触碰用户受保护目录）。"""
    cid = str(conversation_id or "").strip()
    if not cid:
        return None
    ag = normalize_agent_id(agent)
    home = Path.home()
    if ag == "agy":
        logs_dir = home / ".gemini" / "antigravity-cli" / "brain" / cid / ".system_generated" / "logs"
        full_p = logs_dir / "transcript_full.jsonl"
        if full_p.is_file():
            return full_p
        compact_p = logs_dir / "transcript.jsonl"
        return compact_p if compact_p.is_file() else None
    if ag in ("claude", "codex", "pi"):
        try:
            ad = get_adapter(ag)
            resolver = getattr(ad, "_resolve_session_path", None)
            if callable(resolver):
                p = resolver(cid)
                if isinstance(p, Path) and p.is_file():
                    return p
        except Exception:
            pass
    if ag == "claude" and cwd:
        slug = os.path.normpath(os.path.expanduser(cwd)).replace("/", "-").replace(".", "-")
        cand = home / ".claude" / "projects" / slug / f"{cid}.jsonl"
        if cand.is_file():
            return cand
    return None


def snapshot_session_cursor(agent: str, conversation_id: str, cwd: str = "") -> dict[str, Any] | None:
    """在写门铃前记录目标会话 JSONL 的精确 `(path, inode, offset, cid)` 游标。"""
    fp = resolve_agent_session_log_path(agent, conversation_id, cwd)
    if fp is None:
        return None
    try:
        st = fp.stat()
    except OSError:
        return None
    return {
        "agent": normalize_agent_id(agent),
        "cid": str(conversation_id),
        "path": str(fp),
        "inode": int(st.st_ino),
        "offset": int(st.st_size),
    }


def _extract_text_blocks(content: Any) -> str:
    if isinstance(content, str):
        return content.strip()
    if not isinstance(content, list):
        return ""
    parts: list[str] = []
    for item in content:
        if not isinstance(item, dict):
            continue
        btype = str(item.get("type") or "")
        if btype in ("text", "input_text", "output_text"):
            txt = str(item.get("text") or "").strip()
            if txt:
                parts.append(txt)
    return "\n".join(parts).strip()


def extract_reply_from_cursor(cursor: dict[str, Any] | None, msg_id: str) -> dict[str, Any]:
    """按发送前游标增量扫描会话 JSONL：
    返回 `{"state": "waiting_anchor"|"processing"|"completed"|"interrupted"|"aborted", "text": str, "reason": str}`。
    铁律：
    1) 必须先看到包含 `msg_id` 的本轮用户输入锚点（证明门铃已被目标 TUI 提交进入模型会话）；
    2) 若锚点之后、本轮结束或之后出现另一条不含 `msg_id` 的人类用户输入，立即返回 `aborted (human_interjected)`；
    3) 仅在目标会话进入明确完成态（`end_turn` / `task_complete` / `stop` / `PLANNER_RESPONSE DONE` 无工具调用）时提取最终回复。"""
    if not cursor or not msg_id:
        return {"state": "waiting_anchor", "text": "", "reason": "no_cursor"}
    path_s = str(cursor.get("path") or "")
    ag = normalize_agent_id(str(cursor.get("agent") or "agy"))
    exp_ino = int(cursor.get("inode") or 0)
    offset = max(0, int(cursor.get("offset") or 0))
    if not path_s:
        return {"state": "waiting_anchor", "text": "", "reason": "empty_path"}
    fp = Path(path_s)
    # 若发送前只有 transcript.jsonl，运行后生成了 transcript_full.jsonl，仅在 offset==0 时切换，否则保持同 inode 文件
    try:
        st = fp.stat()
    except OSError:
        return {"state": "waiting_anchor", "text": "", "reason": "stat_failed"}
    if exp_ino and int(st.st_ino) != exp_ino:
        return {"state": "aborted", "text": "", "reason": "file_rotated"}
    if int(st.st_size) < offset:
        return {"state": "aborted", "text": "", "reason": "file_truncated"}
    if int(st.st_size) == offset:
        return {"state": "waiting_anchor", "text": "", "reason": "no_new_bytes"}

    read_cap = min(int(st.st_size) - offset, 2 * 1024 * 1024)
    try:
        with fp.open("rb") as fh:
            fh.seek(offset)
            chunk = fh.read(read_cap)
    except OSError:
        return {"state": "waiting_anchor", "text": "", "reason": "read_failed"}

    raw_lines = chunk.decode("utf-8", errors="replace").splitlines()
    events: list[dict[str, Any]] = []
    for ln in raw_lines:
        s = ln.strip()
        if not s.startswith("{"):
            continue
        try:
            obj = json.loads(s)
        except ValueError:
            continue
        if isinstance(obj, dict):
            events.append(obj)
    if not events:
        return {"state": "waiting_anchor", "text": "", "reason": "no_events"}

    anchor_seen = False
    last_assistant_text = ""
    turn_completed = False
    turn_interrupted = False

    if ag == "claude":
        for ev in events:
            if ev.get("isSidechain") or ev.get("isMeta"):
                continue
            etype = str(ev.get("type") or "")
            msg = ev.get("message") if isinstance(ev.get("message"), dict) else {}
            content = msg.get("content")
            if etype == "user":
                # Claude 工具返回也是 type=="user" 但 blocks 全为 tool_result；只有真实文本块才是用户发言
                if isinstance(content, list) and all(isinstance(b, dict) and b.get("type") == "tool_result" for b in content if isinstance(b, dict)):
                    continue
                utext = _extract_text_blocks(content)
                if not utext:
                    continue
                if msg_id in utext:
                    anchor_seen = True
                    turn_completed = False
                    last_assistant_text = ""
                elif anchor_seen:
                    return {"state": "aborted", "text": "", "reason": "human_interjected"}
            elif etype == "assistant" and anchor_seen:
                blocks = [b for b in content if isinstance(b, dict)] if isinstance(content, list) else []
                atext = _extract_text_blocks(blocks if blocks else content)
                if atext:
                    last_assistant_text = atext
                stop = str(msg.get("stop_reason") or "")
                has_tool_use = any(str(b.get("type") or "") == "tool_use" for b in blocks) or stop == "tool_use"
                if has_tool_use:
                    turn_completed = False
                elif stop in ("end_turn", "stop_sequence", "max_tokens"):
                    turn_completed = True

    elif ag == "codex":
        for ev in events:
            ot = str(ev.get("type") or "")
            payload = ev.get("payload") if isinstance(ev.get("payload"), dict) else {}
            pt = str(payload.get("type") or "")
            if (ot == "event_msg" and pt == "user_message") or (ot == "response_item" and pt == "message" and str(payload.get("role") or "") == "user"):
                utext = str(payload.get("message") or "").strip() if pt == "user_message" else _extract_text_blocks(payload.get("content"))
                if not utext or utext.startswith("<environment_context>") or utext.startswith("<permissions instructions>"):
                    continue
                if msg_id in utext:
                    anchor_seen = True
                    turn_completed = False
                    last_assistant_text = ""
                elif anchor_seen:
                    return {"state": "aborted", "text": "", "reason": "human_interjected"}
            elif anchor_seen:
                if ot == "event_msg" and pt == "agent_message":
                    am = str(payload.get("message") or "").strip()
                    if am:
                        last_assistant_text = am
                elif ot == "response_item" and pt == "message" and str(payload.get("role") or "") == "assistant":
                    am = _extract_text_blocks(payload.get("content"))
                    if am:
                        last_assistant_text = am
                elif ot == "event_msg" and pt == "task_complete":
                    lam = str(payload.get("last_agent_message") or "").strip()
                    if lam:
                        last_assistant_text = lam
                    turn_completed = True
                elif ot == "event_msg" and pt == "turn_aborted":
                    turn_interrupted = True

    elif ag == "pi":
        for ev in events:
            if str(ev.get("type") or "") != "message" or not isinstance(ev.get("message"), dict):
                continue
            msg = ev["message"]
            role = str(msg.get("role") or "")
            if role == "user":
                utext = _extract_text_blocks(msg.get("content"))
                if not utext:
                    continue
                if msg_id in utext:
                    anchor_seen = True
                    turn_completed = False
                    last_assistant_text = ""
                elif anchor_seen:
                    return {"state": "aborted", "text": "", "reason": "human_interjected"}
            elif role == "assistant" and anchor_seen:
                atext = _extract_text_blocks(msg.get("content"))
                if atext:
                    last_assistant_text = atext
                stop = str(msg.get("stopReason") or "")
                if stop == "toolUse":
                    turn_completed = False
                elif stop in ("stop", "end_turn", "length", "max_tokens"):
                    turn_completed = True
                elif stop in ("aborted", "canceled", "error"):
                    turn_interrupted = True

    elif ag == "agy":
        for ev in events:
            etype = str(ev.get("type") or "")
            status = str(ev.get("status") or "").upper()
            if etype == "USER_INPUT":
                utext = str(ev.get("content") or "").strip()
                if not utext:
                    continue
                if msg_id in utext:
                    anchor_seen = True
                    turn_completed = False
                    last_assistant_text = ""
                elif anchor_seen:
                    return {"state": "aborted", "text": "", "reason": "human_interjected"}
            elif anchor_seen and etype == "PLANNER_RESPONSE":
                if status == "CANCELED":
                    turn_interrupted = True
                    continue
                has_tools = bool(ev.get("tool_calls"))
                ctext = str(ev.get("content") or ev.get("response") or "").strip()
                if ctext:
                    last_assistant_text = ctext
                if status == "DONE" and not has_tools:
                    turn_completed = True
                elif has_tools:
                    turn_completed = False

    if not anchor_seen:
        return {"state": "waiting_anchor", "text": "", "reason": "anchor_not_found"}
    if turn_interrupted:
        return {"state": "interrupted", "text": "", "reason": "turn_interrupted"}
    if turn_completed and last_assistant_text:
        return {"state": "completed", "text": sanitize_outbound_reply(last_assistant_text), "reason": "ok"}
    return {"state": "processing", "text": "", "reason": "turn_in_progress"}


# ---------- Agux 联邦目录读取与 v1b.* 双向通信桥 ----------

_AGUX_EP_LOCK = threading.Lock()
_AGUX_EP_CACHE: dict[str, tuple[tuple[int, int, int], dict[str, Any]]] = {}


def _iter_agux_endpoint_files() -> list[Path]:
    override = str(os.environ.get("AGUX_AI_ENDPOINTS_FILE") or "").strip()
    if override:
        return [Path(override).expanduser()]
    home = Path.home()
    return [
        home / ".agux" / "term" / "ai-endpoints.json",
        home / ".agux-test" / "term" / "ai-endpoints.json",
    ]


def load_agux_federated_endpoints() -> list[dict[str, Any]]:
    """零 fork 读取 `~/.agux(-test)/term/ai-endpoints.json`（0600 严格属主与非软链校验，按 stat 签名缓存）。"""
    collected: list[tuple[float, dict[str, Any]]] = []
    seen_files: set[str] = set()
    for path in _iter_agux_endpoint_files():
        pkey = str(path)
        seen_files.add(pkey)
        try:
            st = os.lstat(path)
        except OSError:
            with _AGUX_EP_LOCK:
                _AGUX_EP_CACHE.pop(pkey, None)
            continue
        if not stat.S_ISREG(st.st_mode) or stat.S_ISLNK(st.st_mode) or st.st_uid != os.getuid() or (st.st_mode & 0o077) != 0:
            with _AGUX_EP_LOCK:
                _AGUX_EP_CACHE.pop(pkey, None)
            continue
        sig = (int(st.st_mtime_ns), int(st.st_ctime_ns), int(st.st_size))
        doc: dict[str, Any] | None = None
        with _AGUX_EP_LOCK:
            hit = _AGUX_EP_CACHE.get(pkey)
            if hit is not None and hit[0] == sig:
                doc = hit[1]
        if doc is None:
            loaded = engine._read_private_owner_file(path, max_bytes=1048576)
            if loaded is None:
                continue
            fst, raw = loaded
            try:
                parsed = json.loads(raw)
            except ValueError:
                continue
            if not isinstance(parsed, dict):
                continue
            doc = parsed
            with _AGUX_EP_LOCK:
                _AGUX_EP_CACHE[pkey] = ((int(fst.st_mtime_ns), int(fst.st_ctime_ns), int(fst.st_size)), doc)

        app_pid = int(doc.get("app_pid") or doc.get("daemon_pid") or 0)
        if app_pid > 1 and not engine.is_pid_alive(app_pid):
            continue
        updated_at = float(doc.get("updated_at") or 0.0)
        transport = dict(doc.get("transport") or {}) if isinstance(doc.get("transport"), dict) else {}
        for k_top in ("socket_path", "cap_file", "base_url", "port", "bundle_id", "app_path"):
            if doc.get(k_top) and k_top not in transport:
                transport[k_top] = doc[k_top]
        if not transport.get("cap_file"):
            default_cap = path.parent / "shellkeep-bus.cap"
            transport["cap_file"] = str(default_cap)
        transport["app_pid"] = app_pid
        transport["agux_halted"] = bool(doc.get("bus_halted", False))

        raw_eps = doc.get("endpoints")
        if not isinstance(raw_eps, list):
            continue
        for ep in raw_eps:
            if not isinstance(ep, dict):
                continue
            ep_id = str(ep.get("endpoint_id") or "").strip()
            if not ep_id:
                continue
            owner_b = str(ep.get("owner_bus") or "agux").strip().lower()
            node_k = str(ep.get("node_kind") or "agux_terminal").strip()
            # 只导入属于 Agux 自身的节点（外部终端由在线的 ShellKeep 守护进程自己权威掌控，防止环回重复）
            if owner_b != "agux" and not node_k.startswith("agux_"):
                continue
            norm_ep = dict(ep)
            norm_ep["owner_bus"] = "agux"
            norm_ep["node_kind"] = node_k
            norm_ep["tty"] = pty_bus.normalize_tty(str(ep.get("tty") or ""))
            norm_ep["surface_id"] = str(ep.get("surface_id") or "").strip()
            norm_ep["short_id"] = str(ep.get("short_id") or "").strip().lstrip("#")
            norm_ep["_agux_transport"] = transport
            collected.append((updated_at, norm_ep))

    with _AGUX_EP_LOCK:
        for old_k in list(_AGUX_EP_CACHE.keys()):
            if old_k not in seen_files:
                _AGUX_EP_CACHE.pop(old_k, None)

    by_id: dict[str, tuple[float, dict[str, Any]]] = {}
    for ts, item in collected:
        eid = item["endpoint_id"]
        prev = by_id.get(eid)
        if prev is None or ts >= prev[0]:
            by_id[eid] = (ts, item)
    return [v[1] for v in by_id.values()]


def _read_agux_bus_capability(transport: dict[str, Any]) -> str:
    cap_file = str(transport.get("cap_file") or "").strip()
    if not cap_file:
        return ""
    loaded = engine._read_private_owner_file(Path(cap_file), max_bytes=4096)
    if loaded is None:
        return ""
    tok = loaded[1].strip().splitlines()[0].strip() if loaded[1].strip() else ""
    # 严格只接受 v1b.* 最小作用域总线凭据，绝不接受或混用 v1.* 全权限或 v1f.* 聚焦凭据
    if not tok.startswith("v1b.") or any(ch.isspace() for ch in tok):
        return ""
    return tok


def call_agux_bus(
    transport: dict[str, Any],
    action: str,
    params: dict[str, Any],
    timeout: float = 8.0,
) -> dict[str, Any]:
    """调用 Agux `v1b.*` 总线接口（`action` 取 `list` / `send` / `reply` / `status`）：
    1) 若 `transport` 提供 `base_url` / `http_loopback`：走 `127.0.0.1` HTTP POST；
    2) 若 `transport` 提供 `socket_path`（Agux Control Socket）：直接以 `_agux_capability_v1 <v1b.*> {"method":"bus.<action>",...}` 零 fork 调用；
    3) 若提供 `cli_path` 回退：以最小环境变量调用 `<cli_path>`。"""
    if action not in ("list", "send", "reply", "status"):
        return {"ok": False, "code": "INVALID_ACTION", "error": f"不支持的 Agux 总线动作：{action}"}
    cap_tok = _read_agux_bus_capability(transport)
    if not cap_tok:
        return {
            "ok": False,
            "code": "AGUX_CAP_UNAVAILABLE",
            "error": "未读取到有效的 Agux 0600 shellkeep-bus.cap（v1b.*）总线凭据。",
        }

    # 通道 A：本机回环 HTTP（若 Agux 暴露了 http_loopback 端口）
    base_url = str(transport.get("base_url") or "").strip().rstrip("/")
    port_raw = transport.get("port")
    if base_url.startswith("http://127.0.0.1:") or (isinstance(port_raw, int) and 1 <= port_raw <= 65535 and str(transport.get("kind") or "") == "http_loopback"):
        if base_url.startswith("http://127.0.0.1:"):
            rest = base_url[len("http://127.0.0.1:") :]
            port_s, _, prefix_p = rest.partition("/")
            port_n = int(port_s) if port_s.isdigit() else 0
            req_path = f"/{prefix_p}/{action}".replace("//", "/") if prefix_p else f"/api/ai/bus/{action}"
        else:
            port_n = int(port_raw)
            req_path = f"/api/ai/bus/{action}"
        if 1 <= port_n <= 65535:
            body_b = json.dumps(params, ensure_ascii=False).encode("utf-8")
            conn = http.client.HTTPConnection("127.0.0.1", port_n, timeout=timeout)
            try:
                conn.request(
                    "POST",
                    req_path,
                    body=body_b,
                    headers={
                        "Content-Type": "application/json",
                        "Content-Length": str(len(body_b)),
                        "Authorization": f"Bearer {cap_tok}",
                        "X-Agux-Bus-Capability": cap_tok,
                        "Connection": "close",
                    },
                )
                resp = conn.getresponse()
                raw_s = resp.read().decode("utf-8", errors="replace")
                parsed = json.loads(raw_s or "{}")
                if isinstance(parsed, dict):
                    return parsed
            except (OSError, http.client.HTTPException, ValueError):
                pass
            finally:
                try:
                    conn.close()
                except Exception:
                    pass

    # 通道 B：Agux 原生 Unix Control Socket（ControlRequestLine 约定：`method` 键必须排第一）
    sock_path = str(transport.get("socket_path") or "").strip()
    if sock_path:
        try:
            st = os.lstat(sock_path)
            is_sock = stat.S_ISSOCK(st.st_mode) and st.st_uid == os.getuid()
        except OSError:
            is_sock = False
        if is_sock:
            req_id = "sk_" + secrets.token_hex(8)
            # 严格保持 "method" 为首个 JSON 键（匹配 AguxControlSocket ControlRequestLine）
            ordered_req = OrderedDict([
                ("method", f"bus.{action}"),
                ("id", req_id),
                ("params", params),
            ])
            json_cmd = json.dumps(ordered_req, ensure_ascii=False, separators=(",", ":"))
            wire_line = f"_agux_capability_v1 {cap_tok} {json_cmd}\n".encode("utf-8")
            cli = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            cli.settimeout(timeout)
            try:
                cli.connect(sock_path)
                cli.sendall(wire_line)
                buf = b""
                while b"\n" not in buf and len(buf) < 1048576:
                    chunk = cli.recv(32768)
                    if not chunk:
                        break
                    buf += chunk
                raw_line = buf.split(b"\n", 1)[0].decode("utf-8", errors="replace").strip()
                if raw_line.startswith("ERROR:"):
                    return {"ok": False, "code": "DELIVERY_FAILED", "error": raw_line}
                if raw_line.startswith("{"):
                    v2 = json.loads(raw_line)
                    if isinstance(v2, dict):
                        if v2.get("ok") is True:
                            res_obj = v2.get("result")
                            if isinstance(res_obj, dict):
                                return {"ok": True, **res_obj}
                            return {"ok": True, "result": res_obj}
                        err_obj = v2.get("error")
                        if isinstance(err_obj, dict):
                            raw_code = str(err_obj.get("code") or "DELIVERY_FAILED").upper()
                            return {
                                "ok": False,
                                "code": raw_code,
                                "error": str(err_obj.get("message") or "Agux 总线拒绝请求"),
                                **(err_obj.get("data") if isinstance(err_obj.get("data"), dict) else {}),
                            }
                        if isinstance(err_obj, str):
                            return {"ok": False, "code": str(v2.get("code") or "DELIVERY_FAILED"), "error": err_obj}
            except (OSError, ValueError) as exc:
                return {"ok": False, "code": "DELIVERY_FAILED", "error": f"连接 Agux 总线套接字失败：{exc}"}
            finally:
                try:
                    cli.close()
                except OSError:
                    pass

    return {"ok": False, "code": "DELIVERY_FAILED", "error": "无法连通 Agux 总线传输通道。"}


def _resolve_trusted_agux_transport(party: dict[str, Any]) -> dict[str, Any] | None:
    """从本机 0600 Agux 目录动态解析受信任的 Agux 传输通道（绝不依赖外部请求体传入的不可信地址）。"""
    if isinstance(party.get("_agux_transport"), dict):
        return dict(party["_agux_transport"])
    eps = load_agux_federated_endpoints()
    if not eps:
        return None
    want_ep = str(party.get("endpoint_id") or "")
    for ep in eps:
        if want_ep and ep.get("endpoint_id") == want_ep and isinstance(ep.get("_agux_transport"), dict):
            return dict(ep["_agux_transport"])
    t0 = eps[0].get("_agux_transport")
    return dict(t0) if isinstance(t0, dict) else None


# ---------- AiBusEngine：信箱、等待环检测、跳数预算、双向联邦核心 ----------

class AiBusEngine:
    """挂在 AiGateway 上的 `ai_bus.v1` 核心状态机。"""

    def __init__(self, gateway: Any) -> None:
        self.gateway = gateway
        self._lock = threading.RLock()
        self._cond = threading.Condition(self._lock)
        self.agux_bus_cap: str = "v1b." + secrets.token_urlsafe(32)
        self._last_export_sig: str = ""
        self._loaded_disk_root: str = ""

        # msg_id -> MessageRecord dict
        self._messages: OrderedDict[str, dict[str, Any]] = OrderedDict()
        # thread_id -> {"thread_id", "created_at", "updated_at", "total_msgs", "max_hops", "halted", "participants"}
        self._threads: OrderedDict[str, dict[str, Any]] = OrderedDict()
        # client_idempotency_key / inbound msg_id -> (mono_ts, msg_id)
        self._idempotency: OrderedDict[str, tuple[float, str]] = OrderedDict()
        # endpoint_id -> OrderedDict[msg_id, {"msg_id", "thread_id", "hop", "active_chain", "at"}]（尚未回复的活跃入站调用栈，防并发覆盖漏检死锁环）
        self._active_inbound_stack: dict[str, OrderedDict[str, dict[str, Any]]] = {}
        # endpoint_id -> {"msg_id", "thread_id", "hop", "at"}（15 分钟内最近一次入站因果上下文，回复后仍保留以防 ping-pong / 单向通知绕过跳数上限）
        self._last_inbound_causal: dict[str, dict[str, Any]] = {}
        # waiter_endpoint_id -> target_endpoint_id（当前正在同步 wait_for_reply 的有向等待边，实时拦截死锁环）
        self._waiting_edges: dict[str, set[str]] = {}
        # 正在由后台排班器提交门铃的 msg_id（防并发双发）
        self._dispatching_ids: set[str] = set()

        # 双桶限流：尝试桶（15/min，防探测轰炸，失败不退）+ 投递桶（6/min）+ 会话对 BUSY 退避（3s）
        self._attempt_bucket: dict[str, deque[float]] = {}
        self._delivery_bucket: dict[str, deque[float]] = {}
        self._pair_busy_until: dict[tuple[str, str], float] = {}

        # 终态结算回调：持总线锁时只入队，释放锁后再按入队顺序派发，避免监听方写文件时占住总线锁
        self._settlement_listeners: list[Callable[[dict[str, Any]], None]] = []
        self._settlement_queue: deque[dict[str, Any]] = deque()
        self._settlement_dispatch_lock = threading.RLock()
        self._settlement_dispatching = False

    # ---------- 终态结算 ----------
    def add_settlement_listener(self, listener: Callable[[dict[str, Any]], None]) -> Callable[[], None]:
        """注册消息终态监听（replied / failed / interrupted，以及单向通知送达），参数为消息记录副本；返回注销函数。
        监听方不得反向获取网关锁或总线锁。"""
        with self._settlement_dispatch_lock:
            if listener not in self._settlement_listeners:
                self._settlement_listeners.append(listener)

        def _remove() -> None:
            with self._settlement_dispatch_lock:
                if listener in self._settlement_listeners:
                    self._settlement_listeners.remove(listener)

        return _remove

    def flush_settlements(self) -> None:
        """派发已入队的终态事件；必须在释放总线锁与网关锁之后调用。
        锁内只取出事件与监听器快照，回调（含写磁盘）一律在锁外执行。
        同一时刻只有一个线程负责派发，其余线程入队后直接返回，由它继续取走，从而不持锁也能保持先后顺序。"""
        with self._settlement_dispatch_lock:
            if self._settlement_dispatching:
                return
            self._settlement_dispatching = True
        drained = False
        try:
            while True:
                events: list[dict[str, Any]] = []
                with self._settlement_dispatch_lock:
                    while self._settlement_queue:
                        events.append(self._settlement_queue.popleft())
                    if not events:
                        # 判空与让出派发权必须在同一临界区，否则刚入队的事件会无人派发
                        self._settlement_dispatching = False
                        drained = True
                        return
                    listeners = list(self._settlement_listeners)
                for rec in events:
                    for listener in listeners:
                        try:
                            listener(dict(rec))
                        except Exception as exc:
                            self.gateway._log("warn", "AI 总线结算回调异常", str(exc)[:200])
        finally:
            if not drained:
                with self._settlement_dispatch_lock:
                    self._settlement_dispatching = False

    def _queue_settlement_locked(self, rec: dict[str, Any]) -> None:
        if is_settled_record(rec):
            # 监听方会把记录写进桥接目录等外部位置，一次性回信码不随事件带出
            self._settlement_queue.append({k: v for k, v in rec.items() if k != "reply_token"})

    def _fail_record_locked(self, rec: dict[str, Any], code: str, detail: str) -> None:
        rec["status"] = "failed"
        rec["error_code"] = code
        rec["error_detail"] = detail
        self._queue_settlement_locked(rec)

    def get_message(self, msg_id: str) -> dict[str, Any] | None:
        """按编号取消息记录副本（仅供进程内部使用，不做调用方鉴权）。"""
        with self._lock:
            self._ensure_loaded_locked()
            rec = self._messages.get(str(msg_id or ""))
            return dict(rec) if rec is not None else None

    def fail_held_message(self, msg_id: str, code: str, detail: str) -> bool:
        """把仍在待确认的消息结算为失败并唤醒等待方；调用方负责随后 flush_settlements()。"""
        with self._cond:
            self._ensure_loaded_locked()
            rec = self._messages.get(str(msg_id or ""))
            if rec is None or rec.get("status") != "held_confirm":
                return False
            self._fail_record_locked(rec, code, detail)
            self._persist_locked()
            self._cond.notify_all()
        return True

    def _settle_orphan_holds_locked(self) -> int:
        """待确认消息若没有对应的存活确认单（被清理或进程重启），就永远等不到用户点击，必须结算。"""
        live_ids = self.gateway.live_confirm_msg_ids()
        orphans = [r for mid, r in self._messages.items() if r.get("status") == "held_confirm" and mid not in live_ids]
        for rec in orphans:
            self._fail_record_locked(rec, "CONFIRM_TIMEOUT", "确认请求已失效（超时未处理或后台服务重启过），消息未送出，如仍需要请重新发送。")
        return len(orphans)

    def settle_orphan_holds(self) -> int:
        with self._cond:
            self._ensure_loaded_locked()
            settled = self._settle_orphan_holds_locked()
            if settled:
                self._persist_locked()
                self._cond.notify_all()
        return settled

    def seconds_since_endpoint_activity(self, endpoint_id: str) -> float | None:
        """目标终端最近一次总线投递 / 读信 / 回复距今秒数；没有记录返回 None。"""
        latest = 0.0
        with self._lock:
            for rec in self._messages.values():
                if endpoint_id and str((rec.get("target") or {}).get("endpoint_id") or "") == endpoint_id:
                    latest = max(latest, *(float(rec.get(k) or 0.0) for k in ("delivered_at", "read_at", "replied_at")))
        return max(0.0, self.gateway.clock() - latest) if latest > 0 else None

    # ---------- 持久化信箱加载与落盘（0600，TTL 24h，上限 200 条） ----------
    def _mailbox_file(self) -> Path:
        return engine.STATE_ROOT / "bus_mailbox.json"

    def _ensure_loaded_locked(self) -> None:
        if getattr(self.gateway, "offline", False):
            return
        cur_root = str(engine.STATE_ROOT)
        if self._loaded_disk_root == cur_root:
            return
        self._loaded_disk_root = cur_root
        self._messages.clear()
        self._threads.clear()
        path = self._mailbox_file()
        loaded = engine._read_private_owner_file(path, max_bytes=MAILBOX_FILE_MAX_BYTES)
        if loaded is None:
            return
        try:
            doc = json.loads(loaded[1])
        except ValueError:
            return
        if not isinstance(doc, dict):
            return
        now_wall = self.gateway.clock()
        for th in (doc.get("threads") or []):
            if isinstance(th, dict) and th.get("thread_id"):
                if now_wall - float(th.get("updated_at") or th.get("created_at") or 0.0) <= MAILBOX_TTL_SEC:
                    self._threads[str(th["thread_id"])] = dict(th)
        for m in (doc.get("messages") or []):
            if isinstance(m, dict) and m.get("msg_id"):
                if now_wall - float(m.get("created_at") or 0.0) <= MAILBOX_TTL_SEC:
                    self._messages[str(m["msg_id"])] = dict(m)
        mono_now = self.gateway.mono()
        for idem_row in (doc.get("idempotency") or []):
            if isinstance(idem_row, dict) and idem_row.get("key") and idem_row.get("msg_id"):
                age_w = max(0.0, now_wall - float(idem_row.get("at_wall") or 0.0))
                if age_w <= IDEMPOTENCY_TTL_SEC and str(idem_row["msg_id"]) in self._messages:
                    self._idempotency[str(idem_row["key"])] = (mono_now - age_w, str(idem_row["msg_id"]), now_wall - age_w)
        self._trim_locked(now_wall)
        # 上个进程没走完的消息按类型恢复：
        # - 持久排队（queued 且含完整 queue 元数据）：未过期原样保留，由新进程后台排班器接手送达；已过期结算 QUEUE_EXPIRED
        # - 投递中（delivering）：无法确认是否已写出，严守不重复送原则结算 SEND_RESULT_UNKNOWN
        recovered = self._settle_orphan_holds_locked()
        for rec in self._messages.values():
            st_rec = rec.get("status")
            has_unsub = isinstance(rec.get("unsubmitted_doorbell"), dict) and not rec["unsubmitted_doorbell"].get("cleared")
            if st_rec == "queued":
                q_meta = rec.get("queue")
                if isinstance(q_meta, dict) and q_meta.get("doorbell") and q_meta.get("target_endpoint_id"):
                    exp_at = float(q_meta.get("expires_at") or 0.0)
                    if exp_at > 0.0 and now_wall >= exp_at:
                        self._fail_record_locked(rec, "QUEUE_EXPIRED", "后台服务重启时排队消息已超时，未送出。")
                        recovered += 1
                    continue
                if has_unsub:
                    # 已落盘残留门铃记录：重启后保留给恢复器接管，不直接判废
                    continue
                self._fail_record_locked(rec, "DAEMON_RESTARTED", "后台服务重启时消息还在排队，未送出，请重新发送。")
                recovered += 1
            elif st_rec == "registered":
                if has_unsub:
                    continue
                self._fail_record_locked(rec, "DAEMON_RESTARTED", "后台服务重启时消息尚未送出，请重新发送。")
                recovered += 1
            elif st_rec == "delivering":
                if has_unsub:
                    # 已落盘残留门铃记录：重启后保留给恢复器接管，不直接判废
                    continue
                self._fail_record_locked(rec, "SEND_RESULT_UNKNOWN", "后台服务重启时消息正在投递，无法确认是否送达，请先查看目标终端。")
                recovered += 1
            elif st_rec in ("delivered", "processing") and self._targets_gemini_app(rec):
                # 盯着 Gemini.app 界面取回复的线程随旧进程结束，不结算的话提问方会一直等下去
                self._fail_record_locked(
                    rec, "REPLY_TRACKING_LOST", "后台服务重启时 Gemini.app 还在回答，已停止跟踪；回答可能已在 Gemini.app 的对话里，请打开查看。"
                )
                recovered += 1
        self._sweep_full_reply_files_locked()
        if recovered:
            self._persist_locked()
            self._cond.notify_all()

    # ---------- Gemini.app 长回复原文（0600，随信箱记录一起过期） ----------
    @staticmethod
    def _targets_gemini_app(rec: dict[str, Any]) -> bool:
        return str((rec.get("target") or {}).get("endpoint_id") or "") == GEMINI_APP_ENDPOINT_ID

    @staticmethod
    def _full_reply_path(msg_id: str) -> Path | None:
        # 路径只由消息编号推出，不采信信箱文件里存的路径，避免被改写后读到别的文件
        mid = str(msg_id or "")
        if not re.fullmatch(r"[0-9A-Za-z_-]{1,64}", mid):
            return None
        return engine.STATE_ROOT / "bus" / f"full_{mid}.txt"

    def _write_full_reply(self, msg_id: str, text: str) -> str:
        """原子写入完整回复原文，失败返回空串（此时正文仍保留放宽后的截断版）。"""
        path = self._full_reply_path(msg_id)
        if path is None:
            return ""
        staging = path.with_name(f".{path.name}.{secrets.token_hex(4)}")
        try:
            path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            fd = os.open(staging, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
            with os.fdopen(fd, "wb") as handle:
                handle.write(text.encode("utf-8"))
            os.replace(staging, path)
        except OSError:
            try:
                staging.unlink(missing_ok=True)
            except OSError:
                pass
            return ""
        return str(path)

    def _read_full_reply(self, rec: dict[str, Any]) -> str:
        if rec.get("full_text_path"):
            path = self._full_reply_path(str(rec.get("msg_id") or ""))
            loaded = engine._read_private_owner_file(path, max_bytes=FULL_REPLY_MAX_BYTES + 1024) if path else None
            if loaded is not None:
                raw = loaded[1]
                return raw.decode("utf-8", errors="replace") if isinstance(raw, bytes) else str(raw)
        return str(rec.get("reply_text") or "")

    def _drop_message_locked(self, msg_id: str) -> None:
        rec = self._messages.pop(msg_id, None)
        if rec is None or not rec.get("full_text_path"):
            return
        path = self._full_reply_path(msg_id)
        if path is not None:
            try:
                path.unlink(missing_ok=True)
            except OSError:
                pass

    def set_unsubmitted_doorbell(self, msg_id: str, meta: dict[str, Any]) -> bool:
        """将未提交残留门铃状态直接落盘到信箱对应消息记录（不另建文件，后台重启后可自动接管恢复）。"""
        mid = str(msg_id or "")
        with self._cond:
            self._ensure_loaded_locked()
            rec = self._messages.get(mid)
            if rec is None:
                return False
            rec["unsubmitted_doorbell"] = dict(meta)
            self._persist_locked()
            self._cond.notify_all()
        return True

    def update_unsubmitted_doorbell(self, msg_id: str, *, strict_persist: bool = False, **updates: Any) -> bool:
        mid = str(msg_id or "")
        with self._cond:
            self._ensure_loaded_locked()
            rec = self._messages.get(mid)
            if rec is None or not isinstance(rec.get("unsubmitted_doorbell"), dict):
                return False
            prev_snapshot = dict(rec["unsubmitted_doorbell"])
            rec["unsubmitted_doorbell"].update(updates)
            persisted = self._persist_locked(strict=strict_persist)
            if strict_persist and not persisted:
                rec["unsubmitted_doorbell"] = prev_snapshot
                return False
            self._cond.notify_all()
        return True

    def mark_unsubmitted_stuck(
        self,
        msg_id: str,
        *,
        reason: str,
        detail: str,
        channel: str = "",
    ) -> tuple[bool, bool]:
        """单次原子落盘：标记 stuck_notified=True 并将未结算记录同步结算为 UNSUBMITTED_DOORBELL_STUCK（消除崩溃窗口，Codex v3 P2-1）。
        返回 `(should_notify, settled_changed)`。"""
        mid = str(msg_id or "")
        with self._cond:
            self._ensure_loaded_locked()
            rec = self._messages.get(mid)
            if rec is None or not isinstance(rec.get("unsubmitted_doorbell"), dict):
                return False, False
            u_meta = rec["unsubmitted_doorbell"]
            was_notified = bool(u_meta.get("stuck_notified"))
            was_settled = is_settled_record(rec)
            if was_notified and was_settled:
                return False, False
            prev_rec = dict(rec)
            prev_u = dict(u_meta)
            before = (rec.get("status"), rec.get("error_code"), rec.get("reply_text"))
            u_meta["stuck_notified"] = True
            u_meta["stuck_reason"] = str(reason or "")
            settled_changed = False
            if not was_settled:
                rec["status"] = "failed"
                if channel and not rec.get("delivery_channel"):
                    rec["delivery_channel"] = channel
                rec["error_code"] = "UNSUBMITTED_DOORBELL_STUCK"
                rec["error_detail"] = detail
                settled_changed = True
            persisted = self._persist_locked(strict=True, protect_msg_id=mid)
            if not persisted:
                # 严格写盘失败：原地恢复 u_meta 与 rec 并确保消息索引仍在，绝不入队外部结算回调（Codex v6 P2-1）
                u_meta.clear()
                u_meta.update(prev_u)
                rec.clear()
                rec.update(prev_rec)
                rec["unsubmitted_doorbell"] = u_meta
                self._messages[mid] = rec
                return False, False
            if (rec.get("status"), rec.get("error_code"), rec.get("reply_text")) != before:
                self._queue_settlement_locked(rec)
            self._cond.notify_all()
        self.gateway._bump()
        self.flush_settlements()
        return (not was_notified), settled_changed

    def clear_unsubmitted_doorbell(self, msg_id: str) -> bool:
        mid = str(msg_id or "")
        with self._cond:
            self._ensure_loaded_locked()
            rec = self._messages.get(mid)
            if rec is None or "unsubmitted_doorbell" not in rec:
                return False
            rec.pop("unsubmitted_doorbell", None)
            self._persist_locked()
            self._cond.notify_all()
        return True

    def list_unsubmitted_doorbell_records(self) -> list[dict[str, Any]]:
        """返回全部尚未清理的残留门铃消息记录副本（按写入时间先后）。"""
        with self._lock:
            self._ensure_loaded_locked()
            rows = [
                dict(rec)
                for rec in self._messages.values()
                if isinstance(rec.get("unsubmitted_doorbell"), dict) and not rec["unsubmitted_doorbell"].get("cleared")
            ]
        rows.sort(key=lambda r: float((r.get("unsubmitted_doorbell") or {}).get("written_wall") or r.get("created_at") or 0.0))
        return rows

    def _sweep_full_reply_files_locked(self) -> None:
        """清掉没有对应消息记录的原文文件（上个进程过期或异常退出留下的），防止无限堆积。"""
        try:
            for path in (engine.STATE_ROOT / "bus").glob("full_*.txt"):
                if path.stem[len("full_"):] not in self._messages:
                    path.unlink(missing_ok=True)
        except OSError:
            pass

    @staticmethod
    def _is_trim_protected(rec: dict[str, Any]) -> bool:
        if isinstance(rec.get("unsubmitted_doorbell"), dict) and not rec["unsubmitted_doorbell"].get("cleared"):
            return True
        if str(rec.get("error_code") or "") == "UNSUBMITTED_DOORBELL_STUCK":
            return True
        if str(rec.get("status") or "") == "queued":
            return True
        return False

    def _pick_trim_victim_locked(self, *, protect_msg_id: str = "", force_protected: bool = False) -> str | None:
        victim = next(
            (
                k for k, v in self._messages.items()
                if k != protect_msg_id and is_settled_record(v) and not self._is_trim_protected(v)
            ),
            None,
        )
        if victim is None:
            victim = next(
                (k for k, v in self._messages.items() if k != protect_msg_id and not self._is_trim_protected(v)),
                None,
            )
        if victim is None and force_protected:
            # 极端兜底：仅在文件逼近 64 MiB 硬上限时，优先淘汰最老的已结算卡住记录，绝不让 bus_mailbox.json 超限损坏
            victim = next(
                (k for k, v in self._messages.items() if k != protect_msg_id and is_settled_record(v)),
                None,
            )
        if victim is None and force_protected:
            victim = next((k for k in self._messages if k != protect_msg_id), None)
        return victim

    def _trim_locked(self, now_wall: float, *, protect_msg_id: str = "") -> None:
        for mid in [
            k for k, v in self._messages.items()
            if k != protect_msg_id and now_wall - float(v.get("created_at") or 0.0) > MAILBOX_TTL_SEC
        ]:
            self._drop_message_locked(mid)
        while len(self._messages) > MAILBOX_MAX_MESSAGES:
            victim = self._pick_trim_victim_locked(protect_msg_id=protect_msg_id, force_protected=False)
            if victim is None:
                # 仅剩受保护的排队/残留告警记录，绝不因条数上限强行淘汰
                break
            self._drop_message_locked(victim)
        for tid in [k for k, v in self._threads.items() if now_wall - float(v.get("updated_at") or 0.0) > MAILBOX_TTL_SEC]:
            self._threads.pop(tid, None)
        while len(self._threads) > 120:
            self._threads.popitem(last=False)
        mono_now = self.gateway.mono()
        for ik in [k for k, v in self._idempotency.items() if mono_now - v[0] > IDEMPOTENCY_TTL_SEC]:
            self._idempotency.pop(ik, None)

    def _persist_locked(self, *, strict: bool = False, protect_msg_id: str = "") -> bool:
        if getattr(self.gateway, "offline", False):
            return True
        now_wall = self.gateway.clock()
        self._trim_locked(now_wall, protect_msg_id=protect_msg_id)
        mono_now = self.gateway.mono()

        def _serialize_doc() -> str:
            idem_dump = [
                {
                    "key": ik,
                    "msg_id": val[1],
                    "at_wall": round(val[2] if len(val) > 2 else (now_wall - max(0.0, mono_now - val[0])), 3),
                }
                for ik, val in list(self._idempotency.items())[-256:]
                if val[1] in self._messages
            ]
            doc = {
                "schema": BUS_SCHEMA,
                "updated_at": round(now_wall, 3),
                "threads": list(self._threads.values()),
                "messages": list(self._messages.values()),
                "idempotency": idem_dump,
            }
            return json.dumps(doc, ensure_ascii=False, separators=(",", ":")) + "\n"

        raw_text = _serialize_doc()
        # 1) 常规 48 MiB 字节预算：只淘汰非受保护消息（绝不动排队与活跃残留）
        while len(raw_text.encode("utf-8")) > MAILBOX_PERSIST_BUDGET_BYTES:
            victim = self._pick_trim_victim_locked(protect_msg_id=protect_msg_id, force_protected=False)
            if victim is None:
                break
            self._drop_message_locked(victim)
            raw_text = _serialize_doc()
        # 2) 极端 63 MiB 防损坏硬红线：若全受保护记录本身即将突破 64 MiB 读取上限，按最老已结算优先裁剪，确保重启必可读
        hard_ceiling = max(MAILBOX_PERSIST_BUDGET_BYTES, MAILBOX_FILE_MAX_BYTES - 1024 * 1024)
        while len(raw_text.encode("utf-8")) > hard_ceiling:
            victim = self._pick_trim_victim_locked(protect_msg_id=protect_msg_id, force_protected=True)
            if victim is None:
                break
            self._drop_message_locked(victim)
            raw_text = _serialize_doc()
        try:
            engine.ensure_state_dirs()
            engine.write_private_text(self._mailbox_file(), raw_text)
            return True
        except OSError:
            if strict:
                return False
            return False

    # ---------- 急停开关 ----------
    def halt_status(self) -> dict[str, Any]:
        return read_halt_state(engine.STATE_ROOT)

    def is_halted(self) -> bool:
        return bool(self.halt_status().get("halted"))

    def set_halted(self, halted: bool, reason: str = "") -> dict[str, Any]:
        state = write_halt_state(halted, reason=reason, state_root=engine.STATE_ROOT)
        with self._cond:
            if halted:
                # 急停触发：立即作废全部已签发一次性 target_ref 并唤醒所有同步等待方
                self.gateway._target_refs.clear()
                self._waiting_edges.clear()
            self._cond.notify_all()
        self.gateway._bump()
        self.gateway._log(
            "warn" if halted else "ok",
            "已暂停全部 AI 通信" if halted else "已恢复 AI 通信",
            state.get("reason") or ("新消息投递已立即阻断，正在进行的模型任务不会被强制打断。" if halted else "跨终端 AI 通信已重新开放（不自动重放历史拦截消息）。"),
        )
        return {"ok": True, **state}

    def stop_thread(self, thread_id: str, halted: bool = True) -> dict[str, Any]:
        tid = str(thread_id or "").strip()
        with self._cond:
            self._ensure_loaded_locked()
            th = self._threads.get(tid)
            if th is None:
                return {"ok": False, "code": "THREAD_NOT_FOUND", "error": "未找到该 AI 对话线程。"}
            th["halted"] = bool(halted)
            th["updated_at"] = self.gateway.clock()
            for rec in self._messages.values():
                if str(rec.get("thread_id") or "") != tid:
                    continue
                if halted and not is_settled_record(rec):
                    rec["stopped_from"] = str(rec.get("status") or "")
                    self._fail_record_locked(rec, "THREAD_STOPPED", "该段 AI 对话已被用户在控制台手动停止。")
                elif not halted and rec.get("error_code") == "THREAD_STOPPED" and rec.get("stopped_from") in ("delivered", "processing"):
                    # 已送达的消息目标可能仍在处理，恢复线程后继续等它的回复；未送达的不自动重放
                    rec["status"] = rec.pop("stopped_from")
                    rec["error_code"] = rec["error_detail"] = ""
            self._persist_locked()
            self._cond.notify_all()
        self.gateway.sweep_confirms()
        self.gateway._bump()
        return {"ok": True, "thread_id": tid, "halted": bool(halted)}

    # ---------- 对称导出 ai-endpoints.json & agux-bus.cap ----------
    def verify_agux_bus_cap(self, token: str) -> bool:
        if not isinstance(token, str) or not token.startswith("v1b.") or not self.agux_bus_cap:
            return False
        return hmac.compare_digest(token.encode("utf-8"), self.agux_bus_cap.encode("utf-8"))

    @staticmethod
    def make_shellkeep_endpoint_id(inst: dict[str, Any]) -> str:
        if inst.get("endpoint_id"):
            return str(inst["endpoint_id"])
        return f"shellkeep:wrap:{int(inst.get('wrap_pid') or 0)}:{int(inst.get('started_at_ms') or 0)}"

    @staticmethod
    def make_conversation_epoch(inst: dict[str, Any]) -> str:
        if inst.get("conversation_epoch"):
            return str(inst["conversation_epoch"])
        cid = str(inst.get("last_conversation_id") or "")
        cid_h = hashlib.sha1(cid.encode("utf-8")).hexdigest()[:8] if cid else "nocid"
        return f"ep_{int(inst.get('wrap_pid') or 0)}_{int(inst.get('started_at_ms') or 0)}_{int(inst.get('child_pid') or 0)}_{cid_h}"

    def export_shellkeep_endpoints(self, instances: list[dict[str, Any]], bound_port: int = 0) -> None:
        """向 `STATE_ROOT/ai-endpoints.json` 与 `agux-bus.cap` 导出 0600 联邦目录（签名未变时 0 磁盘写入）。"""
        if getattr(self.gateway, "offline", False):
            return
        svc = getattr(self.gateway, "service", None)
        port = int(bound_port or getattr(svc, "bound_port", 0) or 0)
        if port <= 0:
            return
        root = engine.STATE_ROOT
        cap_path = root / "agux-bus.cap"
        ep_path = root / "ai-endpoints.json"
        halted = self.is_halted()

        exported_eps: list[dict[str, Any]] = []
        for inst in instances:
            if not inst.get("wrap_pid"):
                continue
            # Agux 内部终端由 Agux 自身作为 owner_bus="agux" 权威导出，此处只导出外部宿主受管终端
            if str(inst.get("app") or "").strip().lower() == "agux":
                continue
            wpid = int(inst.get("wrap_pid") or 0)
            has_pty = bool(inst.get("pty_bus_socket") or Path(f"/tmp/sk-{os.getuid()}/w_{wpid}.sock").exists())
            has_drv = pty_bus.has_live_send_driver(inst, root)
            delivery = "pty_bus" if has_pty else ("host_driver" if has_drv else "mailbox_only")
            keep_id = str(inst.get("keep_id") or "")
            proj_disp = str(inst.get("project_display") or "")
            ag = normalize_agent_id(inst.get("agent") or "agy")
            try:
                ag_lbl = get_adapter(ag).short_label
            except Exception:
                ag_lbl = ag.upper()
            exported_eps.append({
                "endpoint_id": self.make_shellkeep_endpoint_id(inst),
                "owner_bus": "shellkeep",
                "node_kind": "external_terminal",
                "short_id": keep_id,
                "keep_id": keep_id,
                "display_label": f"{proj_disp} · {ag_lbl} #{keep_id}".strip(" ·#"),
                "agent": ag,
                "project_key": str(inst.get("project_key") or ""),
                "project_display": proj_disp,
                "worktree_branch": str(inst.get("worktree_branch") or ""),
                "tty": pty_bus.normalize_tty(str(inst.get("tty") or "")),
                "surface_id": "",
                "workspace_id": "",
                "terminal_app": str(inst.get("app") or ""),
                "terminal_label": str(inst.get("terminal_label") or ""),
                "conversation_epoch": self.make_conversation_epoch(inst),
                "state": str(inst.get("state") or "running"),
                "activity": str(inst.get("activity") or "unknown"),
                "note": str(inst.get("note") or ""),
                "capabilities": {
                    "delivery": delivery,
                    "reply_modes": ["mcp_reply", "cli_reply", "jsonl_extract"],
                    "supports_wait": True,
                    "focus": str((inst.get("capabilities") or {}).get("focus") or "app"),
                    "external_principal_restricted": False,
                },
            })

        sig_obj = {"port": port, "halted": halted, "cap": self.agux_bus_cap, "eps": exported_eps}
        sig = hashlib.sha1(json.dumps(sig_obj, ensure_ascii=False, sort_keys=True).encode("utf-8")).hexdigest()
        if sig == self._last_export_sig and cap_path.exists() and ep_path.exists():
            return

        try:
            engine.ensure_state_dirs()
            if not cap_path.is_symlink():
                engine.write_private_text(cap_path, self.agux_bus_cap + "\n")
            manifest = {
                "schema": ENDPOINTS_SCHEMA,
                "updated_at": round(time.time(), 3),
                "daemon_pid": os.getpid(),
                "bus_halted": halted,
                "transport": {
                    "kind": "http_loopback",
                    "host": "127.0.0.1",
                    "port": port,
                    "base_url": f"http://127.0.0.1:{port}/api/ai/bus",
                    "cap_file": str(cap_path),
                },
                "endpoints": exported_eps,
            }
            if not ep_path.is_symlink():
                engine.write_private_json(ep_path, manifest)
            self._last_export_sig = sig
        except OSError:
            pass

    # ---------- 联邦目录合并去重（ShellKeep 受管实例 + Agux 三类节点） ----------
    def merge_with_agux_endpoints(self, sk_instances: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """将 ShellKeep 受管实例与 Agux `ai-endpoints.json` 按 `tty` + `surface_id` 去重合并：
        - 同一 Agux 独立终端既有 ShellKeep `#K18` 又有 `Agux #12` 时合并为 1 条，`owner_bus = "agux"`，双编号均可寻址；
        - Agux 项目空间（`agux_project_space`）与自由会话（`agux_free_chat`）作为一等虚拟端点加入总目录。"""
        agux_eps = load_agux_federated_endpoints()
        by_tty: dict[str, dict[str, Any]] = {}
        for aep in agux_eps:
            if str(aep.get("state") or "") == "bare_shell" or str(aep.get("agent") or "").strip().lower() in ("shell", "zsh", "bash", "fish", "none"):
                continue
            nt = pty_bus.normalize_tty(str(aep.get("tty") or ""))
            if nt:
                by_tty[nt] = aep

        merged: list[dict[str, Any]] = []
        matched_agux_ids: set[str] = set()

        for inst in sk_instances:
            item = dict(inst)
            nt = pty_bus.normalize_tty(str(item.get("tty") or ""))
            hit_agux = by_tty.get(nt) if nt else None
            if hit_agux is not None:
                matched_agux_ids.add(str(hit_agux["endpoint_id"]))
                item["endpoint_id"] = str(hit_agux["endpoint_id"])
                item["owner_bus"] = "agux"
                item["node_kind"] = str(hit_agux.get("node_kind") or "agux_terminal")
                item["agux_short_id"] = str(hit_agux.get("short_id") or item.get("terminal_id") or "")
                item["surface_id"] = str(hit_agux.get("surface_id") or "")
                item["workspace_id"] = str(hit_agux.get("workspace_id") or "")
                item["conversation_epoch"] = str(hit_agux.get("conversation_epoch") or self.make_conversation_epoch(item))
                item["agux_capabilities"] = hit_agux.get("capabilities") if isinstance(hit_agux.get("capabilities"), dict) else {}
                item["_agux_transport"] = hit_agux.get("_agux_transport")
                if hit_agux.get("display_label"):
                    item["display_label"] = str(hit_agux["display_label"])
            else:
                item.setdefault("endpoint_id", self.make_shellkeep_endpoint_id(item))
                is_agux_host = str(item.get("app") or "").strip().lower() == "agux"
                item.setdefault("owner_bus", "agux" if is_agux_host else "shellkeep")
                item.setdefault("node_kind", "agux_terminal" if is_agux_host else "external_terminal")
                item.setdefault("conversation_epoch", self.make_conversation_epoch(item))
            merged.append(item)

        for aep in agux_eps:
            eid = str(aep["endpoint_id"])
            if eid in matched_agux_ids:
                continue
            raw_ag = str(aep.get("agent") or "").strip().lower()
            is_bare_shell = str(aep.get("state") or "") == "bare_shell" or raw_ag in ("shell", "zsh", "bash", "fish", "none")
            ag_id = "shell" if is_bare_shell else normalize_agent_id(raw_ag or "agy")
            sid = str(aep.get("short_id") or "")
            nkind = str(aep.get("node_kind") or "agux_terminal")
            disp = str(aep.get("display_label") or "")
            if not disp:
                kind_lbl = {"agux_free_chat": "Agux 自由会话", "agux_project_space": "Agux 项目空间"}.get(nkind, "Agux")
                disp = f"{kind_lbl} #{sid}" if sid else kind_lbl
            merged.append({
                "endpoint_id": eid,
                "owner_bus": "agux",
                "node_kind": nkind,
                "wrap_pid": 0,
                "started_at_ms": 0,
                "child_pid": 0,
                "keep_id": sid if sid.upper().startswith("K") else "",
                "agux_short_id": sid,
                "terminal_id": sid,
                "display_label": disp,
                "terminal_label": disp,
                "app": "Agux",
                "agent": ag_id,
                "project_key": str(aep.get("project_key") or f"agux:{aep.get('project_display') or eid}"),
                "project_display": str(aep.get("project_display") or disp),
                "worktree_branch": str(aep.get("worktree_branch") or ""),
                "tty": str(aep.get("tty") or ""),
                "surface_id": str(aep.get("surface_id") or ""),
                "workspace_id": str(aep.get("workspace_id") or ""),
                "conversation_epoch": str(aep.get("conversation_epoch") or f"ep_agux_{eid}"),
                "state": str(aep.get("state") or "running"),
                "activity": str(aep.get("activity") or "idle"),
                "idle_seconds": aep.get("idle_seconds"),
                "note": str(aep.get("note") or ""),
                "capabilities": {"focus": "tab", "send": "guarded", " probe": "agux_bus"},
                "agux_capabilities": aep.get("capabilities") if isinstance(aep.get("capabilities"), dict) else {},
                "_agux_transport": aep.get("_agux_transport"),
            })
        return merged

    # ---------- 因果链、跳数预算、死锁环检测与双桶限频 ----------
    def _has_wait_path_locked(self, start_ep: str, goal_ep: str) -> bool:
        """DFS 检测等待图中是否存在从 `start_ep` 指向 `goal_ep` 的有向路径（拦截 A→B→A 及多角死锁环）。"""
        if not start_ep or not goal_ep:
            return False
        if start_ep == goal_ep:
            return True
        visited: set[str] = set()
        stack = [start_ep]
        while stack:
            cur = stack.pop()
            if cur == goal_ep:
                return True
            if cur in visited:
                continue
            visited.add(cur)
            for nxt in self._waiting_edges.get(cur, ()):
                if nxt not in visited:
                    stack.append(nxt)
        return False

    def prepare_causal_envelope(
        self,
        *,
        sender_ep: str,
        target_ep: str,
        max_hops_cfg: int,
        incoming_envelope: dict[str, Any] | None = None,
    ) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
        """由服务端权威计算 `(thread_id, hop, active_chain)` 并校验跳数、总预算与等待环死锁。
        返回 `(envelope_fields, error_dict_or_None)`。"""
        eff_max_hops = max(1, min(MAX_HOPS_HARD_CAP, int(max_hops_cfg or DEFAULT_MAX_HOPS)))
        now_wall = self.gateway.clock()
        with self._lock:
            self._ensure_loaded_locked()
            # 1) 优先取联邦对端传入的已签名信封上下文，否则检查本机未完结入站栈与 15 分钟最近入站因果链
            ctx = None
            open_cycle_eps: set[str] = set()
            if isinstance(incoming_envelope, dict) and incoming_envelope.get("thread_id"):
                ctx = {
                    "thread_id": str(incoming_envelope["thread_id"]),
                    "msg_id": str(incoming_envelope.get("reply_to") or ""),
                    "hop": int(incoming_envelope.get("parent_hop") if "parent_hop" in incoming_envelope else max(0, int(incoming_envelope.get("hop") or 1) - 1)),
                    "active_chain": [str(x) for x in (incoming_envelope.get("active_chain") or []) if str(x)],
                }
                open_cycle_eps.update(ctx["active_chain"])
            else:
                stack = self._active_inbound_stack.get(sender_ep)
                if stack:
                    for old_mid in [k for k, v in stack.items() if (now_wall - float(v.get("at") or 0.0)) > 900.0]:
                        stack.pop(old_mid, None)
                    if not stack:
                        self._active_inbound_stack.pop(sender_ep, None)
                    else:
                        for item_s in stack.values():
                            open_cycle_eps.update(str(x) for x in (item_s.get("active_chain") or []) if str(x))
                        ctx = next(reversed(stack.values()))
                if ctx is None:
                    last_c = self._last_inbound_causal.get(sender_ep)
                    if last_c and (now_wall - float(last_c.get("at") or 0.0)) <= 900.0:
                        ctx = {
                            "thread_id": str(last_c["thread_id"]),
                            "msg_id": str(last_c.get("msg_id") or ""),
                            "hop": int(last_c["hop"]),
                            "active_chain": [],
                        }

            if ctx is not None:
                thread_id = str(ctx["thread_id"])
                hop = int(ctx["hop"]) + 1
                parent_chain = list(ctx.get("active_chain") or [])
                reply_to = str(ctx.get("msg_id") or "")
            else:
                thread_id = "th_" + secrets.token_urlsafe(10)
                hop = 1
                parent_chain = []
                reply_to = ""

            if sender_ep and sender_ep not in parent_chain:
                active_chain = [*parent_chain, sender_ep]
            else:
                active_chain = list(parent_chain)

            # 死锁环检测：目标在当前调用栈 active_chain 或任意尚未回复的并发入站链中，或目标当前正在同步等待发送方
            if (target_ep and (target_ep in active_chain or target_ep in open_cycle_eps)) or self._has_wait_path_locked(target_ep, sender_ep):
                return None, {
                    "ok": False,
                    "code": "CYCLE_DETECTED",
                    "error": (
                        f"检测到循环等待（{' → '.join([*active_chain, target_ep])}）："
                        "对方正在等待你的回复，请先调用 reply_terminal 回复对方，再发起新的追问。"
                    ),
                    "thread_id": thread_id,
                    "active_chain": active_chain,
                }

            th = self._threads.get(thread_id)
            if th and th.get("halted"):
                return None, {
                    "ok": False,
                    "code": "BUS_HALTED",
                    "error": "该段 AI 对话已被用户在控制台手动停止，请停下并告知用户。",
                    "thread_id": thread_id,
                }

            if hop > eff_max_hops:
                return None, {
                    "ok": False,
                    "code": "HOP_LIMIT_EXCEEDED",
                    "error": f"连续 AI 互发已达最大跳数上限（{eff_max_hops} 跳），已自动熔断防止无限对话循环。",
                    "thread_id": thread_id,
                    "hop": hop,
                    "max_hops": eff_max_hops,
                }

            incoming_total = int((incoming_envelope or {}).get("thread_total_msgs") or 0) if isinstance(incoming_envelope, dict) else 0
            cur_total = max(int((th or {}).get("total_msgs") or 0), max(0, incoming_total - 1), max(0, hop - 1))
            if cur_total >= MAX_THREAD_TOTAL_MSGS:
                return None, {
                    "ok": False,
                    "code": "THREAD_BUDGET_EXCEEDED",
                    "error": f"同一对话链累计消息数已达上限（{MAX_THREAD_TOTAL_MSGS} 条），已自动熔断，请向用户汇报阶段结论。",
                    "thread_id": thread_id,
                    "total_msgs": cur_total,
                }

            return {
                "thread_id": thread_id,
                "hop": hop,
                "max_hops": eff_max_hops,
                "thread_total_msgs": cur_total + 1,
                "reply_to": reply_to,
                "active_chain": active_chain,
            }, None

    def check_rate_and_backoff(
        self,
        sender_ep: str,
        target_ep: str,
        *,
        dry_run: bool = False,
        skip_pair_backoff: bool = False,
    ) -> dict[str, Any] | None:
        """双桶限流：尝试桶（15/min，不可退还）+ 成功投递桶（6/min）+ 同会话对 BUSY 3s 退避。
        排队模式由网关自己控制重试节奏，不受同会话对退避影响（skip_pair_backoff）。"""
        mono_now = self.gateway.mono()
        with self._lock:
            until = self._pair_busy_until.get((sender_ep, target_ep), 0.0)
            if mono_now < until and not skip_pair_backoff:
                wait_left = round(until - mono_now, 1)
                return {
                    "ok": False,
                    "code": "RATE_LIMITED",
                    "error": f"目标刚刚正忙，请至少间隔 {wait_left} 秒后再试（切勿高频轮询轰炸）。",
                }
            att_q = self._attempt_bucket.setdefault(sender_ep, deque())
            while att_q and (mono_now - att_q[0]) > 60.0:
                att_q.popleft()
            if len(att_q) >= ATTEMPT_RATE_PER_MIN:
                return {
                    "ok": False,
                    "code": "RATE_LIMITED",
                    "error": f"每分钟最多尝试发起 {ATTEMPT_RATE_PER_MIN} 次总线请求，请稍后再试。",
                }
            del_q = self._delivery_bucket.setdefault(sender_ep, deque())
            while del_q and (mono_now - del_q[0]) > 60.0:
                del_q.popleft()
            if len(del_q) >= DELIVERY_RATE_PER_MIN:
                return {
                    "ok": False,
                    "code": "RATE_LIMITED",
                    "error": f"每分钟最多成功投递 {DELIVERY_RATE_PER_MIN} 条跨终端提问，请稍后再试。",
                }
            if not dry_run:
                att_q.append(mono_now)
        return None

    def note_pair_busy(self, sender_ep: str, target_ep: str) -> None:
        with self._lock:
            self._pair_busy_until[(sender_ep, target_ep)] = self.gateway.mono() + PAIR_BUSY_BACKOFF_SEC

    def note_delivery_committed(self, sender_ep: str) -> None:
        with self._lock:
            self._delivery_bucket.setdefault(sender_ep, deque()).append(self.gateway.mono())

    # ---------- 信箱消息创建、读取、回复、同步等待与自动提取 ----------
    @staticmethod
    def _scoped_idem_key(idem_key: str, owner_ep: str) -> str:
        clean_k = str(idem_key or "").strip()
        if not clean_k:
            return ""
        clean_ep = str(owner_ep or "").strip() or "anon"
        return f"u:{clean_ep}:{clean_k}"

    def lookup_idempotent(self, idem_key: str, *, owner_ep: str = "") -> dict[str, Any] | None:
        scoped = self._scoped_idem_key(idem_key, owner_ep)
        if not scoped:
            return None
        mono_now = self.gateway.mono()
        with self._lock:
            self._ensure_loaded_locked()
            hit = self._idempotency.get(scoped)
            if hit is None:
                return None
            if (mono_now - hit[0]) > IDEMPOTENCY_TTL_SEC:
                self._idempotency.pop(scoped, None)
                return None
            msg = self._messages.get(hit[1])
            return dict(msg) if msg else None

    def register_message(
        self,
        *,
        msg_id: str,
        thread_id: str,
        hop: int,
        max_hops: int,
        reply_to: str,
        active_chain: list[str],
        sender: dict[str, Any],
        target: dict[str, Any],
        body: str,
        expect_reply: bool,
        cursor: dict[str, Any] | None = None,
        idempotency_key: str = "",
        status: str = "registered",
        min_total_msgs: int = 0,
        allow_auto_extract: bool = True,
        reply_token: str = "",
        conv_id: str = "",
    ) -> dict[str, Any]:
        now_wall = self.gateway.clock()
        rec: dict[str, Any] = {
            "schema": BUS_SCHEMA,
            "msg_id": msg_id,
            "thread_id": thread_id,
            "hop": int(hop),
            "max_hops": int(max_hops),
            "reply_to": reply_to,
            "active_chain": list(active_chain),
            "expect_reply": bool(expect_reply),
            "status": status,  # registered -> held_confirm -> delivering -> queued -> delivered -> processing -> replied / failed / interrupted
            "delivery_channel": "",
            "error_code": "",
            "error_detail": "",
            "created_at": round(now_wall, 3),
            "delivered_at": 0.0,
            "read_at": 0.0,
            "replied_at": 0.0,
            "sender": dict(sender),
            "target": dict(target),
            "body": body,
            "summary": re.sub(r"\s+", " ", body.strip())[:80],
            "sha256": hashlib.sha256(body.encode("utf-8")).hexdigest(),
            "reply_text": "",
            "reply_summary": "",
            "reply_source": "",  # explicit_reply | jsonl_extract | agux_direct
            "cursor": cursor,
            "allow_auto_extract": bool(allow_auto_extract),
            "auto_extract_aborted": "",
            "full_text_path": "",
        }
        # 发给 Gemini.app 的消息一律配一次性回信码：它没有终端身份，只能凭码证明自己是收件方
        if reply_token or self._targets_gemini_app(rec):
            rec["reply_token"] = str(reply_token or secrets.token_urlsafe(18))
        if conv_id:
            rec["conv_id"] = str(conv_id)
        with self._cond:
            self._ensure_loaded_locked()
            th = self._threads.get(thread_id)
            eff_prev_total = max(int((th or {}).get("total_msgs") or 0), max(0, int(min_total_msgs) - 1), max(0, int(hop) - 1))
            if status != "held_confirm" and eff_prev_total >= MAX_THREAD_TOTAL_MSGS:
                raise ValueError(f"THREAD_BUDGET_EXCEEDED:{thread_id}")
            self._messages[msg_id] = rec
            if th is None:
                th = {
                    "thread_id": thread_id,
                    "created_at": round(now_wall, 3),
                    "updated_at": round(now_wall, 3),
                    "total_msgs": 0,
                    "max_hops": int(max_hops),
                    "halted": False,
                    "participants": [],
                }
                self._threads[thread_id] = th
            th["updated_at"] = round(now_wall, 3)
            if status != "held_confirm":
                th["total_msgs"] = max(int(th.get("total_msgs") or 0) + 1, eff_prev_total + 1, int(min_total_msgs))
            elif int(min_total_msgs) > 1:
                th["total_msgs"] = max(int(th.get("total_msgs") or 0), int(min_total_msgs) - 1)
            parts = list(th.get("participants") or [])
            for p_lbl in (
                f"{sender.get('project')}/{sender.get('agent')}#{sender.get('short_id')}",
                f"{target.get('project')}/{target.get('agent')}#{target.get('short_id')}",
            ):
                if p_lbl not in parts:
                    parts.append(p_lbl)
            th["participants"] = parts[:8]
            if idempotency_key:
                scoped_k = self._scoped_idem_key(idempotency_key, str(sender.get("endpoint_id") or ""))
                if scoped_k:
                    self._idempotency[scoped_k] = (self.gateway.mono(), msg_id, now_wall)
            self._persist_locked(protect_msg_id=msg_id)
        return {k: v for k, v in rec.items() if k != "reply_token"}

    def set_message_conversation(self, msg_id: str, conv_id: str) -> None:
        """补记 Gemini.app 对话编号（新建对话要等派发后才知道），供提问方下一轮继续追问。"""
        with self._cond:
            self._ensure_loaded_locked()
            rec = self._messages.get(str(msg_id or ""))
            if rec is None or not conv_id or rec.get("conv_id") == conv_id:
                return
            rec["conv_id"] = str(conv_id)
            self._persist_locked()
            self._cond.notify_all()

    # ---------- 持久自动排队原语（复用 bus_mailbox.json，零副本、不重复送） ----------
    def enqueue_message(
        self,
        msg_id: str,
        *,
        queue_meta: dict[str, Any],
        channel: str = "",
        max_per_target: int = MAX_QUEUED_PER_TARGET,
        max_global: int = MAX_QUEUED_GLOBAL,
    ) -> tuple[bool, int | str, str]:
        """将未送达消息原子写入持久队列（仅落盘 1 次）；超限时直接结算为 QUEUE_FULL。"""
        with self._cond:
            self._ensure_loaded_locked()
            rec = self._messages.get(msg_id)
            if rec is None:
                return False, "MESSAGE_NOT_FOUND", "排队消息已失效。"
            # 并发防重（Codex v4 P1-1）：必须先于 is_settled_record 检查，确保 replied / 已读 / 已送达一律返回 ALREADY_DELIVERED
            if rec.get("read_at") or str(rec.get("status") or "") in ("delivered", "processing", "replied"):
                return False, "ALREADY_DELIVERED", "消息已被送达或读取，无需重新排队。"
            if is_settled_record(rec):
                return False, "MESSAGE_NOT_FOUND", "排队消息已失效。"
            target_ep = str(queue_meta.get("target_endpoint_id") or (rec.get("target") or {}).get("endpoint_id") or "")
            global_q = 0
            target_q = 0
            for mid, other in self._messages.items():
                if mid == msg_id or str(other.get("status") or "") != "queued":
                    continue
                global_q += 1
                o_ep = str((other.get("queue") or {}).get("target_endpoint_id") or (other.get("target") or {}).get("endpoint_id") or "")
                if target_ep and o_ep == target_ep:
                    target_q += 1
            if target_q >= max_per_target:
                detail = f"目标终端排队消息已达上限（{max_per_target} 条），请等待现有队列消化后再发。"
                self._fail_record_locked(rec, "QUEUE_FULL", detail)
                self._persist_locked()
                self._cond.notify_all()
                return False, "QUEUE_FULL", detail
            if global_q >= max_global:
                detail = f"全局排队消息已达上限（{max_global} 条），请稍后再试。"
                self._fail_record_locked(rec, "QUEUE_FULL", detail)
                self._persist_locked()
                self._cond.notify_all()
                return False, "QUEUE_FULL", detail
            rec["status"] = "queued"
            rec["queue"] = dict(queue_meta)
            rec["error_code"] = ""
            rec["error_detail"] = ""
            if channel:
                rec["delivery_channel"] = channel
            self._persist_locked()
            self._cond.notify_all()
            pos = target_q + 1
        self.gateway._bump()
        return True, pos, ""

    def list_queued_records(self) -> list[dict[str, Any]]:
        """按入队先后顺序返回全部待投递的持久排队记录副本（不写盘）。"""
        with self._lock:
            self._ensure_loaded_locked()
            out: list[dict[str, Any]] = []
            for rec in self._messages.values():
                if str(rec.get("status") or "") != "queued":
                    continue
                q_meta = rec.get("queue")
                if isinstance(q_meta, dict) and q_meta.get("doorbell") and q_meta.get("target_endpoint_id"):
                    out.append(dict(rec))
            return out

    def queue_position_for(self, msg_id: str) -> int:
        with self._lock:
            self._ensure_loaded_locked()
            rec = self._messages.get(msg_id)
            if rec is None or str(rec.get("status") or "") != "queued":
                return 0
            target_ep = str((rec.get("queue") or {}).get("target_endpoint_id") or (rec.get("target") or {}).get("endpoint_id") or "")
            pos = 0
            for mid, other in self._messages.items():
                if str(other.get("status") or "") != "queued":
                    continue
                o_ep = str((other.get("queue") or {}).get("target_endpoint_id") or (other.get("target") or {}).get("endpoint_id") or "")
                if target_ep and o_ep != target_ep:
                    continue
                pos += 1
                if mid == msg_id:
                    return pos
            return 0

    def claim_queued_for_delivery(self, msg_id: str) -> dict[str, Any] | None:
        """阶段 B 原子提交：queued -> delivering 并落盘 1 次；若写门铃途中崩掉，重启后必判 SEND_RESULT_UNKNOWN 绝不重发。"""
        with self._cond:
            self._ensure_loaded_locked()
            rec = self._messages.get(msg_id)
            if rec is None or str(rec.get("status") or "") != "queued" or msg_id in self._dispatching_ids:
                return None
            th = self._threads.get(str(rec.get("thread_id") or ""))
            if th and th.get("halted"):
                return None
            rec["status"] = "delivering"
            self._dispatching_ids.add(msg_id)
            self._persist_locked()
            self._cond.notify_all()
            return dict(rec)

    def release_dispatching(self, msg_id: str) -> None:
        with self._cond:
            self._dispatching_ids.discard(msg_id)
            self._cond.notify_all()

    def requeue_after_prewrite_block(self, msg_id: str) -> bool:
        """写门铃前最后 1ms 遇到可自愈阻塞（确认 0 字节写入）时退回 queued 继续等待。"""
        with self._cond:
            self._ensure_loaded_locked()
            rec = self._messages.get(msg_id)
            if rec is None or str(rec.get("status") or "") != "delivering" or not isinstance(rec.get("queue"), dict):
                return False
            rec["status"] = "queued"
            self._persist_locked()
            self._cond.notify_all()
            return True

    def open_inbound_envelope(self, endpoint_id: str) -> dict[str, Any] | None:
        """取某节点最近一条尚未回复的来信因果链，供它在处理期间反向发起提问时继承跳数。"""
        now_wall = self.gateway.clock()
        with self._lock:
            self._ensure_loaded_locked()
            for item in reversed((self._active_inbound_stack.get(endpoint_id) or {}).values()):
                rec = self._messages.get(str(item.get("msg_id") or ""))
                if rec is None or is_settled_record(rec) or now_wall - float(item.get("at") or 0.0) > 900.0:
                    continue
                return {
                    "thread_id": item["thread_id"],
                    "reply_to": item["msg_id"],
                    "parent_hop": int(item["hop"]),
                    "active_chain": list(item.get("active_chain") or []),
                }
        return None

    def update_delivery_state(
        self,
        msg_id: str,
        *,
        status: str,
        channel: str = "",
        error_code: str = "",
        error_detail: str = "",
        direct_reply_text: str = "",
        direct_reply_source: str = "",
        cursor: dict[str, Any] | None = None,
        clear_unsubmitted: bool = False,
    ) -> dict[str, Any] | None:
        now_wall = self.gateway.clock()
        with self._cond:
            self._ensure_loaded_locked()
            rec = self._messages.get(msg_id)
            if rec is None:
                return None
            prev_status = str(rec.get("status") or "")
            was_held = prev_status == "held_confirm"
            before = (rec.get("status"), rec.get("error_code"), rec.get("reply_text"))
            # 终态单调不可逆：并发迟到的 queued / delivering / delivered / processing 等只能补充投递元数据，
            # 不能改动状态与已有结论。迟到的真实答复只走 record_reply 这一个入口升级
            was_settled = prev_status in SETTLED_STATUSES
            if not was_settled:
                # 严禁将已读进入 processing 的消息降级回 delivered（Codex v4 P1-1）
                if not (prev_status == "processing" and status == "delivered"):
                    rec["status"] = status
                if cursor is not None:
                    rec["cursor"] = cursor
            if was_held and status == "delivering":
                th_h = self._threads.get(str(rec.get("thread_id") or ""))
                if th_h is not None:
                    th_h["total_msgs"] = int(th_h.get("total_msgs") or 0) + 1
            if channel and not (was_settled and rec.get("delivery_channel")):
                rec["delivery_channel"] = channel
            if rec["status"] in ("delivered", "processing", "replied"):
                rec["error_code"] = rec["error_detail"] = ""
            elif was_settled:
                # 同终态只补空缺，保留最早的失败原因（如用户停止对话）
                if status == prev_status and not rec.get("error_code"):
                    rec["error_code"] = error_code
                    rec["error_detail"] = error_detail or rec.get("error_detail") or ""
            else:
                if error_code:
                    rec["error_code"] = error_code
                if error_detail:
                    rec["error_detail"] = error_detail
            if status in ("delivered", "processing", "replied") and not rec.get("delivered_at"):
                rec["delivered_at"] = round(now_wall, 3)
                tgt_ep = str((rec.get("target") or {}).get("endpoint_id") or "")
                if tgt_ep:
                    self._last_inbound_causal[tgt_ep] = {
                        "msg_id": msg_id,
                        "thread_id": rec["thread_id"],
                        "hop": int(rec["hop"]),
                        "at": now_wall,
                    }
                    if rec.get("expect_reply") and rec.get("status") not in SETTLED_STATUSES:
                        stack = self._active_inbound_stack.setdefault(tgt_ep, OrderedDict())
                        stack[msg_id] = {
                            "msg_id": msg_id,
                            "thread_id": rec["thread_id"],
                            "hop": int(rec["hop"]),
                            "active_chain": list(rec.get("active_chain") or []),
                            "at": now_wall,
                        }
            can_take_reply = not was_settled or (prev_status == "replied" and rec.get("reply_source") != "explicit_reply")
            if direct_reply_text and can_take_reply:
                clean_r = sanitize_outbound_reply(direct_reply_text)
                rec["reply_text"] = clean_r
                rec["reply_summary"] = re.sub(r"\s+", " ", clean_r)[:80]
                rec["reply_source"] = direct_reply_source or "agux_direct"
                rec["replied_at"] = round(now_wall, 3)
                rec["status"] = "replied"
                tgt_ep = str((rec.get("target") or {}).get("endpoint_id") or "")
                if tgt_ep:
                    stack = self._active_inbound_stack.get(tgt_ep)
                    if stack is not None:
                        stack.pop(msg_id, None)
                        if not stack:
                            self._active_inbound_stack.pop(tgt_ep, None)
            if clear_unsubmitted and "unsubmitted_doorbell" in rec:
                rec.pop("unsubmitted_doorbell", None)
            if (rec.get("status"), rec.get("error_code"), rec.get("reply_text")) != before:
                self._queue_settlement_locked(rec)
            self._persist_locked()
            self._cond.notify_all()
            out = dict(rec)
        self.gateway._bump()
        self.flush_settlements()
        return out

    def _caller_matches_party(self, caller: dict[str, Any], party: dict[str, Any], *, allow_cli_tty: bool = True) -> bool:
        if caller.get("_federated_bus"):
            if str(party.get("owner_bus") or "") != "agux":
                return False
            c_ep_f = str(caller.get("endpoint_id") or "")
            p_ep_f = str(party.get("endpoint_id") or "")
            return bool(c_ep_f and p_ep_f and c_ep_f == p_ep_f)
        if not (caller.get("verified") or caller.get("wrap_chain_verified")):
            return False
        c_bus = str(caller.get("owner_bus") or "")
        p_bus = str(party.get("owner_bus") or "")
        if c_bus and p_bus and c_bus != p_bus:
            return False
        c_ep = str(caller.get("endpoint_id") or "")
        p_ep = str(party.get("endpoint_id") or "")
        if c_ep and p_ep:
            return c_ep == p_ep
        c_wp = int(caller.get("wrap_pid") or 0)
        p_wp = int(party.get("wrap_pid") or 0)
        if c_wp > 1 and p_wp > 1:
            return c_wp == p_wp and int(caller.get("started_at_ms") or 0) == int(party.get("started_at_ms") or 0)
        if allow_cli_tty:
            c_tty = pty_bus.normalize_tty(str(caller.get("tty") or ""))
            p_tty = pty_bus.normalize_tty(str(party.get("tty") or ""))
            p_inner = pty_bus.normalize_tty(str(party.get("inner_tty") or ""))
            if c_tty and (c_tty == p_tty or c_tty == p_inner):
                return True
        return False

    def _caller_is_recipient(self, caller: dict[str, Any], rec: dict[str, Any], reply_token: str = "") -> bool:
        """是否为这条消息的合法接收方：终端身份相符，或持有发给 Gemini.app 那条消息的一次性回信码。
        「Gemini Desktop」只是请求头自报的名字，任何拿到本机令牌的程序都能冒充，不能单凭它放行。"""
        if self._caller_matches_party(caller, rec.get("target") or {}):
            return True
        if not self._targets_gemini_app(rec):
            return False
        expected = str(rec.get("reply_token") or "")
        given = str(reply_token or "").strip()
        return bool(expected and given and hmac.compare_digest(expected.encode("utf-8"), given.encode("utf-8")))

    def _recipient_error(self, rec: dict[str, Any], default: str) -> dict[str, Any]:
        hint = "发给 Gemini.app（#G1）的消息需要带上提问里附的 reply_token，未提供或不匹配。" if self._targets_gemini_app(rec) else ""
        return {"ok": False, "code": "FORBIDDEN_RECIPIENT", "error": default + hint}

    def _page_reply(self, rec: dict[str, Any], offset: int, limit: int) -> dict[str, Any]:
        """按字符分页返回回复原文；短回复默认一页取完，与旧行为一致。"""
        full = self._read_full_reply(rec)
        start = min(max(0, int(offset or 0)), len(full))
        size = max(1, min(READ_PAGE_DEFAULT_CHARS * 2, int(limit or READ_PAGE_DEFAULT_CHARS)))
        end = min(len(full), start + size)
        page: dict[str, Any] = {"reply_text": full[start:end], "reply_total_chars": len(full), "reply_offset": start}
        if end < len(full):
            page["reply_has_more"] = True
            page["reply_next_offset"] = end
            page["reply_page_hint"] = f'回复较长，还有 {len(full) - end} 字未显示，请用 read_message(msg_id="{rec["msg_id"]}", offset={end}) 继续读取。'
        return page

    def read_message(
        self,
        msg_id: str,
        caller: dict[str, Any],
        *,
        offset: int = 0,
        limit: int = READ_PAGE_DEFAULT_CHARS,
        reply_token: str = "",
    ) -> dict[str, Any]:
        """接收方（或原始发送方）读取信箱中的完整正文与已校验来源身份。仅知道 `msg_id` 的无关终端无权偷看。"""
        if self.is_halted():
            return {"ok": False, "code": "BUS_HALTED", "error": "全部 AI 通信已处于暂停（急停）状态。"}
        mid = str(msg_id or "").strip().lstrip("#")
        with self._cond:
            self._ensure_loaded_locked()
            rec = self._messages.get(mid)
            if rec is None:
                return {"ok": False, "code": "MESSAGE_NOT_FOUND", "error": f"信箱中不存在消息 {mid}（可能已超过 24 小时保留期或编号有误）。"}
            is_target = self._caller_is_recipient(caller, rec, reply_token)
            is_sender = self._caller_matches_party(caller, rec.get("sender") or {})
            if not (is_target or is_sender):
                return self._recipient_error(rec, "你不是这条消息的接收方或发送方，无权读取。")
            if is_target and not rec.get("read_at"):
                now_r = round(self.gateway.clock(), 3)
                rec["read_at"] = now_r
                # 接收方已读信：若消息仍在 delivered/queued/delivering/registered，原子转为 processing 并撤掉排队与残留记录，
                # 彻底杜绝普通队列在读信后再次认领重写正文（Codex P1-2）
                if rec.get("status") in ("delivered", "queued", "delivering", "registered"):
                    rec["status"] = "processing"
                    if not rec.get("delivered_at"):
                        rec["delivered_at"] = now_r
                    rec["error_code"] = rec["error_detail"] = ""
                    rec.pop("queue", None)
                if "unsubmitted_doorbell" in rec:
                    rec.pop("unsubmitted_doorbell", None)
                self._persist_locked()
                self.gateway._bump()
            data = dict(rec)
        page = self._page_reply(data, offset, limit)
        conv = {"conv_id": data["conv_id"]} if data.get("conv_id") and is_sender else {}
        q_extra: dict[str, Any] = {}
        if data.get("status") == "queued" and isinstance(data.get("queue"), dict):
            q_extra["queue_position"] = self.queue_position_for(mid)
            q_extra["expires_at"] = float(data["queue"].get("expires_at") or 0.0)
        err_code_cur = str(data.get("error_code") or "")
        is_expired = err_code_cur in ("QUEUE_EXPIRED", "CONFIRM_TIMEOUT", "UNSUBMITTED_DOORBELL_STUCK") or (
            self.gateway.clock() - float(data.get("created_at") or 0.0) > MAILBOX_TTL_SEC
        )
        exp_notice = ""
        if err_code_cur == "UNSUBMITTED_DOORBELL_STUCK":
            exp_notice = "该通知已过期（此前因输入框残留未及时提交超时），以下保留原始正文供核对，执行前请先确认是否仍需处理。"
        elif is_expired:
            exp_notice = "该通知在等待提交期间已过期，以下保留原始正文供核对，执行前请先确认是否仍需处理。"
        reply_instr = (
            f'处理完毕后请调用 reply_terminal(msg_id="{mid}", text="你的答复") 回传结果（无MCP可运行 shellkeep msg reply {mid} "你的答复"）。'
            if data["expect_reply"]
            else "本条为单向通知，无需回复。"
        )
        if exp_notice:
            reply_instr = f"注意：{exp_notice} {reply_instr}"
        return {
            "ok": True,
            "expired": is_expired,
            **({"expired_notice": exp_notice} if exp_notice else {}),
            **page,
            **conv,
            **q_extra,
            "msg_id": data["msg_id"],
            "thread_id": data["thread_id"],
            "hop": data["hop"],
            "max_hops": data["max_hops"],
            "expect_reply": data["expect_reply"],
            "status": data["status"],
            "error_code": err_code_cur,
            "error_detail": data.get("error_detail") or "",
            "sender": {
                "endpoint_id": data["sender"].get("endpoint_id"),
                "project": data["sender"].get("project"),
                "agent": data["sender"].get("agent"),
                "short_id": data["sender"].get("short_id"),
                "terminal": data["sender"].get("terminal"),
            },
            "target": {
                "endpoint_id": data["target"].get("endpoint_id"),
                "project": data["target"].get("project"),
                "agent": data["target"].get("agent"),
                "short_id": data["target"].get("short_id"),
            },
            "text": data["body"],
            "reply_source": data.get("reply_source") or "",
            "reply_instruction": reply_instr,
        }

    def record_reply(
        self,
        msg_id: str,
        text: str,
        caller: dict[str, Any],
        *,
        final: bool = True,
        reply_source: str = "explicit_reply",
        reply_token: str = "",
    ) -> dict[str, Any]:
        """接收方主动回传答复（直接写入本机 `0600` 信箱并唤醒等待方，绝不反向敲击发起方终端屏幕）。"""
        if self.is_halted():
            return {"ok": False, "code": "BUS_HALTED", "error": "全部 AI 通信已处于暂停（急停）状态，停止接收回复。"}
        mid = str(msg_id or "").strip().lstrip("#")
        with self._lock:
            self._ensure_loaded_locked()
            is_gemini = self._targets_gemini_app(self._messages.get(mid) or {})
        clean = sanitize_outbound_reply(text, max_bytes=GEMINI_APP_REPLY_MAX_BYTES if is_gemini else MAX_BUS_BODY_BYTES)
        if not clean:
            return {"ok": False, "code": "EMPTY_TEXT", "error": "回复内容不能为空。"}
        # 原文同样先脱敏再落盘；短回复不产生文件
        full_clean = sanitize_outbound_reply(text, max_bytes=FULL_REPLY_MAX_BYTES) if is_gemini else ""
        needs_full_file = len(full_clean.encode("utf-8")) > MAX_BUS_BODY_BYTES

        forward_agux_transport: dict[str, Any] | None = None
        with self._cond:
            self._ensure_loaded_locked()
            rec = self._messages.get(mid)
            if rec is None:
                return {"ok": False, "code": "MESSAGE_NOT_FOUND", "error": f"未找到原始消息 {mid}。"}
            if not self._caller_is_recipient(caller, rec, reply_token):
                return self._recipient_error(rec, "只有该消息的原始接收终端才能提交回复。")
            # 单次完成幂等裁决：若已有 explicit_reply，则拒绝覆盖；若之前只有自动提取，显式回复可覆盖升级为精准回复
            # 已有最终答复后，阶段性（final=False）回复不得把状态或正文倒退回处理中
            # Gemini.app 的界面提取与回信码两路同时在跑，先到者为准，回信码因此只能生效一次
            if rec.get("status") == "replied" and (is_gemini or rec.get("reply_source") == "explicit_reply" or not final):
                return {
                    "ok": True,
                    "already_replied": True,
                    "msg_id": mid,
                    "thread_id": rec["thread_id"],
                    "message": "该消息已提交过回复（幂等忽略重复提交）。",
                }
            now_wall = self.gateway.clock()
            rec["reply_text"] = clean
            rec["reply_summary"] = re.sub(r"\s+", " ", clean)[:80]
            rec["reply_source"] = reply_source
            if needs_full_file:
                rec["full_text_path"] = self._write_full_reply(mid, full_clean) or rec.get("full_text_path") or ""
            if final:
                rec["status"] = "replied"
                rec["error_code"] = rec["error_detail"] = ""
                rec["replied_at"] = round(now_wall, 3)
                self._queue_settlement_locked(rec)
                tgt_ep = str((rec.get("target") or {}).get("endpoint_id") or "")
                if tgt_ep:
                    stack = self._active_inbound_stack.get(tgt_ep)
                    if stack is not None:
                        stack.pop(mid, None)
                        if not stack:
                            self._active_inbound_stack.pop(tgt_ep, None)
            elif rec.get("status") not in SETTLED_STATUSES:
                rec["status"] = "processing"
            sender_info = rec.get("sender") or {}
            if sender_info.get("owner_bus") == "agux" and not caller.get("_federated_bus"):
                forward_agux_transport = _resolve_trusted_agux_transport(sender_info)
            self._persist_locked()
            self._cond.notify_all()
            sender_lbl = f"{sender_info.get('project')}/{sender_info.get('agent')}#{sender_info.get('short_id')}"
            target_lbl = f"{rec['target'].get('project')}/{rec['target'].get('agent')}#{rec['target'].get('short_id')}"

        self.gateway._bump()
        self.flush_settlements()
        self.gateway._log(
            "ok",
            "AI 总线已回传答复",
            f"{target_lbl} → {sender_lbl}｜#{mid}｜{len(clean.encode('utf-8'))} 字节",
        )

        # 若发起方在 Agux 总线侧（例如 Agux 项目空间向外部终端提问），同步回调 Agux `bus.reply`
        if forward_agux_transport is not None and final:
            try:
                call_agux_bus(
                    forward_agux_transport,
                    "reply",
                    {
                        "msg_id": mid,
                        "responder_endpoint_id": str((rec.get("target") or {}).get("endpoint_id") or ""),
                        "text": clean,
                        "final": True,
                        "reply_source": reply_source,
                    },
                    timeout=4.0,
                )
            except Exception:
                pass

        return {
            "ok": True,
            "replied": True,
            "final": bool(final),
            "msg_id": mid,
            "message": "已将回复写入信箱并通知提问方。",
        }

    def try_auto_advance_message(self, msg_id: str, *, allow_remote: bool = True) -> dict[str, Any] | None:
        """在不持全局大锁的情况下检查 JSONL 增量游标或远端 Agux `bus.status`，自动推进状态与兜底提取回复。"""
        with self._lock:
            self._ensure_loaded_locked()
            rec = self._messages.get(msg_id)
            if rec is None:
                return None
            snap = dict(rec)

        if snap.get("status") in SETTLED_STATUSES or not snap.get("expect_reply"):
            return snap

        # 1) 若目标在 Agux 侧，仅在允许远端轮询（wait_for_reply / status）时查询 Agux `bus.status`，避免 /api/status UI 线程阻塞
        tgt = snap.get("target") or {}
        if tgt.get("owner_bus") == "agux":
            if not allow_remote:
                return snap
            agux_tp = _resolve_trusted_agux_transport(tgt)
            if isinstance(agux_tp, dict):
                agux_st = call_agux_bus(agux_tp, "status", {"msg_id": msg_id}, timeout=3.0)
                if agux_st.get("ok"):
                    r_txt = str(agux_st.get("reply_text") or agux_st.get("text") or "").strip()
                    st_val = str(agux_st.get("status") or "")
                    if r_txt and (st_val == "replied" or agux_st.get("replied")):
                        return self.update_delivery_state(
                            msg_id,
                            status="replied",
                            direct_reply_text=r_txt,
                            direct_reply_source=str(agux_st.get("reply_source") or "agux_bus"),
                        )
                    if st_val == "processing" and snap.get("status") == "delivered":
                        return self.update_delivery_state(msg_id, status="processing")
            return snap

        # 2) 本机外部终端：按发送前记录的 JSONL 游标做严格归属摘取（若接收方未主动调 reply_terminal 也能闭环拿回答复）
        if snap.get("allow_auto_extract") is False or snap.get("auto_extract_aborted"):
            return snap
        cursor = snap.get("cursor")
        if not isinstance(cursor, dict) and allow_remote:
            # 全新终端收到首条消息前尚未生成 JSONL 会话文件（cid 为空）：投递触发首轮后动态绑定 offset=0 游标（仍严格要求命中 msg_id 锚点后才摘取）
            wp_t = int(tgt.get("wrap_pid") or 0)
            ms_t = int(tgt.get("started_at_ms") or 0)
            if wp_t > 1:
                try:
                    live_list = self.gateway._raw_instances() or []
                except Exception:
                    live_list = []
                live_t = next((i for i in live_list if int(i.get("wrap_pid") or 0) == wp_t and (not ms_t or int(i.get("started_at_ms") or 0) == ms_t)), None)
                if live_t is not None:
                    ag_t = normalize_agent_id(str(tgt.get("agent") or live_t.get("agent") or "agy"))
                    cwd_t = str(live_t.get("cwd") or "")
                    try:
                        cid_late = str(self.gateway.cid_reader(live_t) or live_t.get("last_conversation_id") or "")
                    except Exception:
                        cid_late = str(live_t.get("last_conversation_id") or "")
                    if not cid_late and cwd_t:
                        try:
                            cid_late = str(
                                get_adapter(ag_t).fallback_cid_from_disk(
                                    cwd=cwd_t,
                                    started_after=max(0.0, float(snap.get("delivered_at") or snap.get("created_at") or 0.0) - 15.0),
                                )
                                or ""
                            )
                        except Exception:
                            cid_late = ""
                    fp_late = resolve_agent_session_log_path(ag_t, cid_late, cwd_t) if cid_late else None
                    if fp_late is not None:
                        try:
                            st_late = fp_late.stat()
                            cursor = {"agent": ag_t, "cid": cid_late, "path": str(fp_late), "inode": int(st_late.st_ino), "offset": 0}
                            with self._cond:
                                cur_bind = self._messages.get(msg_id)
                                if cur_bind is not None and not isinstance(cur_bind.get("cursor"), dict):
                                    cur_bind["cursor"] = cursor
                        except OSError:
                            cursor = None
        if not isinstance(cursor, dict):
            return snap
        ext = extract_reply_from_cursor(cursor, msg_id)
        estate = ext.get("state")
        if estate == "aborted":
            with self._cond:
                cur = self._messages.get(msg_id)
                if cur is not None:
                    cur["auto_extract_aborted"] = str(ext.get("reason") or "aborted")
                    self._persist_locked()
                    return dict(cur)
            return snap
        if estate == "interrupted":
            return self.update_delivery_state(msg_id, status="interrupted", error_code="INTERRUPTED", error_detail="目标轮次被取消或中断")
        if estate == "processing" and snap.get("status") == "delivered":
            return self.update_delivery_state(msg_id, status="processing")
        if estate == "completed" and ext.get("text"):
            with self._cond:
                cur = self._messages.get(msg_id)
                if cur is not None and cur.get("status") not in SETTLED_STATUSES:
                    now_wall = self.gateway.clock()
                    clean_auto = sanitize_outbound_reply(ext["text"])
                    cur["reply_text"] = clean_auto
                    cur["reply_summary"] = re.sub(r"\s+", " ", clean_auto)[:80]
                    cur["reply_source"] = "jsonl_extract"
                    cur["status"] = "replied"
                    cur["replied_at"] = round(now_wall, 3)
                    tgt_ep = str((cur.get("target") or {}).get("endpoint_id") or "")
                    if tgt_ep:
                        stack = self._active_inbound_stack.get(tgt_ep)
                        if stack is not None:
                            stack.pop(msg_id, None)
                            if not stack:
                                self._active_inbound_stack.pop(tgt_ep, None)
                    self._queue_settlement_locked(cur)
                    self._persist_locked()
                    self._cond.notify_all()
                    res_copy = dict(cur)
                else:
                    res_copy = dict(cur) if cur else snap
            self.gateway._bump()
            self.flush_settlements()
            return res_copy
        return snap

    def wait_for_reply(
        self,
        msg_id: str,
        caller: dict[str, Any],
        wait_sec: float = 15.0,
    ) -> dict[str, Any]:
        """分段短轮询等待回复（单次硬上限 20s，不占发送锁；急停或回复到达 0ms 唤醒；实时登记等待边防死锁）。"""
        if self.is_halted():
            return {"ok": False, "code": "BUS_HALTED", "error": "全部 AI 通信已处于暂停（急停）状态。"}
        mid = str(msg_id or "").strip().lstrip("#")
        clamped_wait = max(0.0, min(20.0, float(wait_sec or 0.0)))

        with self._lock:
            self._ensure_loaded_locked()
            rec = self._messages.get(mid)
            if rec is None:
                return {"ok": False, "code": "MESSAGE_NOT_FOUND", "error": f"未找到消息 {mid}。"}
            if not self._caller_matches_party(caller, rec.get("sender") or {}) and not self._caller_matches_party(caller, rec.get("target") or {}):
                return {"ok": False, "code": "FORBIDDEN_RECIPIENT", "error": "只有该消息的发送方或接收方才能查询回复状态。"}
            waiter_ep = str((rec.get("sender") or {}).get("endpoint_id") or "")
            target_ep = str((rec.get("target") or {}).get("endpoint_id") or "")
            if waiter_ep and target_ep and clamped_wait > 0:
                if self._has_wait_path_locked(target_ep, waiter_ep):
                    return {
                        "ok": False,
                        "code": "CYCLE_DETECTED",
                        "error": "检测到双向同步等待环，已拆环转为异步信箱模式，请先处理你的收件箱消息。",
                        "msg_id": mid,
                    }
                self._waiting_edges.setdefault(waiter_ep, set()).add(target_ep)

        deadline = time.monotonic() + clamped_wait
        try:
            while True:
                if self.is_halted():
                    return {"ok": False, "code": "BUS_HALTED", "error": "等待期间用户暂停了全部 AI 通信。", "msg_id": mid}
                latest = self.try_auto_advance_message(mid)
                if latest is not None and latest.get("status") == "held_confirm":
                    # 等待期间确认单可能刚好到期：主动巡检，不依赖别的请求来触发
                    self.gateway.sweep_confirms()
                    latest = self.get_message(mid)
                if latest is None:
                    return {"ok": False, "code": "MESSAGE_NOT_FOUND", "error": f"未找到消息 {mid}。"}
                th = self._threads.get(str(latest.get("thread_id") or ""))
                if th and th.get("halted"):
                    return {"ok": False, "code": "BUS_HALTED", "error": "该段 AI 对话已被用户手动停止。", "msg_id": mid}
                st_cur = str(latest.get("status") or "")
                conv = {"conv_id": latest["conv_id"]} if latest.get("conv_id") else {}
                if st_cur == "replied":
                    if len(str(latest.get("reply_text") or "").encode("utf-8")) >= GEMINI_APP_REPLY_MAX_BYTES - 64 and latest.get("full_text_path"):
                        conv["reply_page_hint"] = f'这里只含前一部分，完整原文请用 read_message(msg_id="{mid}", offset=0) 分页读取。'
                    return {
                        **conv,
                        "ok": True,
                        "status": "replied",
                        "replied": True,
                        "msg_id": mid,
                        "thread_id": latest["thread_id"],
                        "hop": latest["hop"],
                        "reply_text": latest.get("reply_text") or "",
                        "reply_source": latest.get("reply_source") or "explicit_reply",
                        "replied_at": latest.get("replied_at") or 0.0,
                        "target": {
                            "project": latest["target"].get("project"),
                            "agent": latest["target"].get("agent"),
                            "short_id": latest["target"].get("short_id"),
                        },
                    }
                if st_cur == "delivered" and not latest.get("expect_reply"):
                    return {
                        **conv,
                        "ok": True,
                        "status": "delivered",
                        "delivered": True,
                        "replied": False,
                        "msg_id": mid,
                        "thread_id": latest["thread_id"],
                        "hop": latest["hop"],
                        "delivered_at": latest.get("delivered_at") or 0.0,
                        "message": "消息已送达目标终端。",
                    }
                if st_cur in ("failed", "interrupted", "stopped"):
                    return {
                        **conv,
                        "ok": False,
                        "code": str(latest.get("error_code") or "INTERRUPTED"),
                        "status": st_cur,
                        "msg_id": mid,
                        "thread_id": latest["thread_id"],
                        "error": str(latest.get("error_detail") or "目标会话已中断或投递失败。"),
                    }
                rem = deadline - time.monotonic()
                if rem <= 0:
                    if st_cur == "queued":
                        q_meta = latest.get("queue") if isinstance(latest.get("queue"), dict) else {}
                        exp_at = float(q_meta.get("expires_at") or 0.0)
                        q_pos = self.queue_position_for(mid)
                        rt = self.gateway.queue_runtime_info(mid) if hasattr(self.gateway, "queue_runtime_info") else {}
                        return {
                            **conv,
                            "ok": True,
                            "queued": True,
                            "delivered": False,
                            "status": "queued",
                            "replied": False,
                            "msg_id": mid,
                            "thread_id": latest["thread_id"],
                            "hop": latest["hop"],
                            "queue_position": q_pos,
                            "expires_at": exp_at,
                            "remaining_sec": max(0, int(round(exp_at - self.gateway.clock()))) if exp_at > 0 else 0,
                            **({"last_block_code": rt["last_block_code"]} if rt.get("last_block_code") else {}),
                            "message": "消息仍在排队等待目标空闲，会自动送达，不要重发。",
                            "hint": f'消息仍在排队（队位 #{q_pos}），会自动送达，不要重发；可稍后调用 wait_for_reply(msg_id="{mid}", wait_sec=15) 查询状态。',
                        }
                    return {
                        **conv,
                        "ok": True,
                        "status": st_cur,
                        "replied": False,
                        "msg_id": mid,
                        "thread_id": latest["thread_id"],
                        "hop": latest["hop"],
                        "hint": f'对方仍在处理中（当前状态：{st_cur}），可继续调用 wait_for_reply(msg_id="{mid}", wait_sec=15) 获取结果。',
                    }
                with self._cond:
                    cur_in = self._messages.get(mid)
                    if cur_in and cur_in.get("status") in SETTLED_STATUSES:
                        continue
                    self._cond.wait(timeout=min(0.45, rem))
        finally:
            if waiter_ep and target_ep:
                with self._lock:
                    edges = self._waiting_edges.get(waiter_ep)
                    if edges is not None:
                        edges.discard(target_ep)
                        if not edges:
                            self._waiting_edges.pop(waiter_ep, None)

    # ---------- 控制台 / 菜单栏 UI 视图（局域网自动剥离正文防泄露） ----------
    def ui_summary(self, *, include_bodies: bool = True, limit: int = 40) -> dict[str, Any]:
        halt = self.halt_status()
        pending_by_msg = {p["msg_id"]: p for p in self.gateway.list_pending_confirms(include_bodies=False) if p.get("msg_id")}
        with self._lock:
            self._ensure_loaded_locked()
            msgs_raw = list(self._messages.values())[-max(1, limit) :]
            threads_map = {k: dict(v) for k, v in self._threads.items()}

        # 顺带对最近 4 条尚未回复的已投递消息做一次非阻塞 JSONL 游标推进，保证控制台实时看到最新回复
        for m_cand in reversed(msgs_raw[-4:]):
            if m_cand.get("status") in ("delivered", "processing") and m_cand.get("expect_reply"):
                try:
                    updated = self.try_auto_advance_message(str(m_cand["msg_id"]), allow_remote=False)
                    if updated is not None:
                        m_cand = updated
                except Exception:
                    pass

        with self._lock:
            all_msgs = list(self._messages.values())
            msgs_raw = all_msgs[-max(1, limit) :]
            threads_map = {k: dict(v) for k, v in self._threads.items()}

        active_processing = 0
        waiting_reply = 0
        queued_count = 0
        for m_all in all_msgs:
            st_all = str(m_all.get("status") or "")
            if st_all == "processing":
                active_processing += 1
            if st_all == "queued":
                queued_count += 1
            if st_all in ("delivered", "processing") and m_all.get("expect_reply"):
                waiting_reply += 1

        items: list[dict[str, Any]] = []
        for m in reversed(msgs_raw):
            st = str(m.get("status") or "")
            tid = str(m.get("thread_id") or "")
            th_info = threads_map.get(tid) or {}
            entry: dict[str, Any] = {
                "msg_id": m.get("msg_id"),
                "thread_id": tid,
                "thread_halted": bool(th_info.get("halted")),
                "hop": m.get("hop"),
                "max_hops": m.get("max_hops"),
                "expect_reply": bool(m.get("expect_reply")),
                "status": st,
                "delivery_channel": m.get("delivery_channel") or "",
                "error_code": m.get("error_code") or "",
                "error_detail": m.get("error_detail") or "",
                "created_at": m.get("created_at") or 0.0,
                "delivered_at": m.get("delivered_at") or 0.0,
                "read_at": m.get("read_at") or 0.0,
                "replied_at": m.get("replied_at") or 0.0,
                "sender": {
                    "project": (m.get("sender") or {}).get("project") or "",
                    "agent": (m.get("sender") or {}).get("agent") or "",
                    "short_id": (m.get("sender") or {}).get("short_id") or "",
                    "terminal": (m.get("sender") or {}).get("terminal") or "",
                    "tty": (m.get("sender") or {}).get("tty") or "",
                    "label": (m.get("sender") or {}).get("label") or "",
                    "principal_kind": (m.get("sender") or {}).get("principal_kind") or "",
                },
                "target": {
                    "project": (m.get("target") or {}).get("project") or "",
                    "agent": (m.get("target") or {}).get("agent") or "",
                    "short_id": (m.get("target") or {}).get("short_id") or "",
                    "terminal": (m.get("target") or {}).get("terminal") or "",
                    "tty": (m.get("target") or {}).get("tty") or "",
                },
                "reply_source": m.get("reply_source") or "",
            }
            # 待确认消息附带确认单编号与倒计时，供「最近动态」行内直接允许 / 拒绝；排队消息附带过期倒计时
            pend = pending_by_msg.get(str(m.get("msg_id") or "")) or {} if st == "held_confirm" else {}
            entry["confirm_id"] = str(pend.get("confirm_id") or "")
            if st == "queued" and isinstance(m.get("queue"), dict):
                q_exp = float(m["queue"].get("expires_at") or 0.0)
                entry["expires_at"] = q_exp
                entry["remaining_sec"] = max(0, int(round(q_exp - self.gateway.clock()))) if q_exp > 0 else 0
            else:
                entry["expires_at"] = float(pend.get("expires_at") or 0.0)
                entry["remaining_sec"] = int(pend.get("remaining_sec") or 0)
            if include_bodies:
                entry["summary"] = m.get("summary") or ""
                entry["body"] = m.get("body") or ""
                entry["reply_summary"] = m.get("reply_summary") or ""
                # 状态接口被高频轮询，长回复只带前一段，避免每次都传几百 KB
                entry["reply_text"] = str(m.get("reply_text") or "")[:MAX_BUS_BODY_BYTES]
                entry["has_full_text"] = bool(m.get("full_text_path"))
            else:
                # 局域网访客：严格剔除跨项目消息正文，只展示状态与字节数
                entry["summary"] = f"（本机私密通信 · {len((m.get('body') or '').encode('utf-8'))} 字节）"
                entry["body"] = ""
                entry["reply_summary"] = "（本机私密回复）" if m.get("reply_text") else ""
                entry["reply_text"] = ""
            items.append(entry)

        unsubmitted = (
            self.gateway.unsubmitted_doorbells_public()
            if hasattr(self.gateway, "unsubmitted_doorbells_public")
            else []
        )
        return {
            "schema": BUS_SCHEMA,
            "halted": bool(halt.get("halted")),
            "halt_reason": halt.get("reason") or "",
            "halt_updated_at": halt.get("updated_at") or 0.0,
            "active_processing": active_processing,
            "waiting_reply": waiting_reply,
            "queued_count": queued_count,
            "unsubmitted_doorbells": unsubmitted,
            "messages": items,
        }
