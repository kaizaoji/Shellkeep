"""AI 统一网关：MCP / CLI / HTTP 三个入口共用的唯一裁决点（纯标准库）。

职责：识别调用方是哪个受管终端、列出可见终端、把语义目标解析成一次性 target_ref、
在层层门禁（模式、身份、项目隔离、内容、限频、首次确认、正面空闲探针）全部通过后，
才通过 `ighostvt-cli send` 往目标终端写入一句带防伪头的话。

安全原则：
- 失败即拒绝（fail-closed）：任何无法正面确认的状态一律不发；
- 不返回屏幕内容和聊天内容；审计只存摘要（≤60 字）与 SHA-256；
- 不自动重试、不排队；跨项目在 Phase 3 前一律拒绝。
"""

from __future__ import annotations

from collections import OrderedDict, deque
import hashlib
import json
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
from typing import Any, Callable
import unicodedata

from . import config as ui_config, engine
from .adapters import get_adapter, normalize_agent_id, parse_strict_agent_id


TARGET_REF_TTL_SEC = 60.0
CONFIRM_TTL_SEC = 300.0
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

_ANSI_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[@-Z\\-_]")
# 除换行外的全部 C0 控制字符、DEL 与 C1 控制字符（含 ESC）
_CTRL_RE = re.compile(r"[\x00-\x09\x0b-\x1f\x7f-\x9f]")
_BARE_LOCATOR_RE = re.compile(r"^(?:#?\d{1,8}|#?K\d{1,9}|(?:/dev/)?tty[A-Za-z0-9]{1,16}|%\d{1,8})$", re.IGNORECASE)

# 各 CLI 输入框为空时的提示行（去 ANSI 后整行匹配）。Claude / Codex 空输入框会显示灰色占位提示，
# 去色后与真实输入无法区分，所以只把已知占位文案列入白名单，其余一律视为有草稿或未知。
DEFAULT_IDLE_PROMPTS: dict[str, tuple[str, ...]] = {
    "agy": (
        r"^[│┃|]?\s*[>❯›]\s*[│┃|]?$",
    ),
    "claude": (
        r"^[│┃|]?\s*[>❯]\s*[│┃|]?$",
        r'^[│┃|]?\s*[>❯]\s*Try "[^"]{1,120}"\s*[│┃|]?$',
    ),
    "codex": (
        r"^[›>]\s*$",
        r"^›\s*(?:Ask Codex to do anything|Explain this codebase|Summarize recent commits|"
        r"Implement \{feature\}|Find and fix a bug in @filename|Write tests for @filename|"
        r"Improve documentation in @filename|Run /review on my current changes|"
        r"Use /skills to list available skills)\s*$",
    ),
}
# 「这一行是输入提示行」的通用形状（用于在没匹配白名单时判断是不是用户正在输入）
_PROMPT_LINE_RE = re.compile(r"^[│┃|]?\s*[>❯›]\s?(?P<rest>.*?)\s*[│┃|]?$")
_BORDER_CHARS = set("─━═-╭╮╰╯┌┐└┘│┃|▔▁ ")
# 明确识别的底部状态栏 / 快捷键提示行：只有这些（以及空行、纯边框线）允许在向上找提示行时跳过
_FOOTER_LINE_RES: tuple[re.Pattern[str], ...] = tuple(
    re.compile(p, re.IGNORECASE)
    for p in (
        r"^\?\s*for shortcuts\b",
        r"\bshift\s*\+\s*tab\b.*\bto cycle\b",
        r"^(?:⏵⏵|⏸|⇢)?\s*(?:auto-accept edits|accept edits|bypass permissions|plan mode)\s+on\b",
        r"^\d{1,3}%\s+context left\b",
        r"\b\d{1,3}%\s+context left\s*$",
        r"^⏎\s+send\b",
        r"^(?:ctrl|⌃)\s*\+?\s*[a-z]\s+(?:newline|transcript|quit|exit)\b",
        r"^context left until auto-compact:\s*\d{1,3}%$",
    )
)


def _is_footer_line(stripped: str) -> bool:
    inner = stripped.strip("│┃| ").strip()
    return any(p.search(inner) for p in _FOOTER_LINE_RES)


_APPROVAL_MARKERS = (
    "do you want to", "do you want me to", "would you like to run", "allow this", "allow once",
    "always allow", "approve", "(y/n)", "[y/n]", "y/n", "yes, and don't ask again",
    "press enter to confirm", "permission required", "允许", "是否继续", "确认执行",
)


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


def classify_prompt_screen(screen: str, agent: str, idle_prompts: dict[str, tuple[str, ...]] | None = None) -> str:
    """根据去 ANSI 后末 12 行判断目标输入框状态：IDLE / USER_TYPING / AWAITING_APPROVAL / UNKNOWN_STATE。
    只有正面匹配到空输入提示行才算 IDLE。"""
    ag = normalize_agent_id(agent)
    table = dict(DEFAULT_IDLE_PROMPTS)
    table.update(idle_prompts if idle_prompts is not None else _load_idle_prompt_overrides())
    patterns = [re.compile(p) for p in table.get(ag, ())]
    lines = [ln.rstrip() for ln in strip_ansi(screen).replace("\r", "").split("\n")]
    while lines and not lines[-1].strip():
        lines.pop()
    tail = lines[-PROBE_TAIL_LINES:]
    if not tail:
        return "UNKNOWN_STATE"
    low_tail = "\n".join(tail).lower()
    if any(marker in low_tail for marker in _APPROVAL_MARKERS):
        return "AWAITING_APPROVAL"
    # 从下往上找输入提示行：只允许跳过空行、纯边框线和已明确识别的底部状态栏 / 快捷键提示；
    # 遇到任何其他文字（模型正在思考、草稿续行、普通输出）立即停止，判为无法确认，绝不越过正文去命中上方历史里的 >
    for line in reversed(tail):
        stripped = line.strip()
        if not stripped or set(stripped) <= _BORDER_CHARS:
            continue
        if any(p.match(stripped) for p in patterns):
            return "IDLE"
        m_prompt = _PROMPT_LINE_RE.match(stripped)
        if m_prompt and m_prompt.group("rest").strip():
            return "USER_TYPING"
        if _is_footer_line(stripped):
            continue
        return "UNKNOWN_STATE"
    return "UNKNOWN_STATE"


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


class AiGateway:
    """网关状态都在内存里：重启守护进程后 target_ref、确认记录、限频计数全部作废（偏安全）。"""

    def __init__(self, service: Any = None) -> None:
        self.service = service
        self._lock = threading.RLock()
        self._audit_lock = threading.Lock()
        self._target_refs: OrderedDict[str, dict[str, Any]] = OrderedDict()
        # 确认记录绑定：(来源 wrap_id, 目标 wrap 指纹, 目标子进程 PID, 子进程启动时间, 会话 ID)；子进程或会话更替后自动失效
        self._confirmed_pairs: set[tuple[str, str, int, int, str]] = set()
        self._pending: OrderedDict[str, dict[str, Any]] = OrderedDict()
        # 来源分钟额度：元素为 (单调时刻, 预留令牌)；失败时按令牌归还
        self._src_rate: dict[str, deque[tuple[float, str]]] = {}
        self._target_last: dict[str, float] = {}
        self._target_inflight: set[str] = set()
        self._audit: deque[dict[str, Any]] = deque(maxlen=200)
        self.last_flash: dict[str, Any] | None = None
        self.rev = 0
        # 离线只读降级（MCP 守护进程不在时）：零写入、全部 can_send=False
        self.offline = False
        # 以下钩子供测试替换；默认走真实实现
        self.clock: Callable[[], float] = time.time
        self.mono: Callable[[], float] = time.monotonic
        self.sleep: Callable[[float], None] = time.sleep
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
        """实时读取目标会话 ID：不走 12 秒缓存，读不到返回空串，绝不回退实例文件里的旧 CID。"""
        cpid = int(inst.get("child_pid") or 0)
        if cpid <= 1:
            return ""
        try:
            cid = engine.detect_conversation_id(
                cpid,
                inst.get("argv") or [],
                agent=normalize_agent_id(inst.get("agent") or "agy"),
                cwd=inst.get("cwd"),
            )
        except Exception:
            cid = None
        return str(cid or "")

    @staticmethod
    def _live_activity(inst: dict[str, Any], cid: str) -> dict[str, Any]:
        ag = normalize_agent_id(inst.get("agent") or "agy")
        try:
            return get_adapter(ag).detect_activity_detail(cid or None, child_pid=None, state=str(inst.get("state") or "running"))
        except Exception:
            return {"activity": "unknown", "idle_seconds": None, "turn_finished": None, "signal": "error"}

    def _agent_has_idle_prompts(self, agent: str) -> bool:
        table = dict(DEFAULT_IDLE_PROMPTS)
        table.update(self.idle_prompts if self.idle_prompts is not None else _load_idle_prompt_overrides())
        return bool(table.get(normalize_agent_id(agent)))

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
            for inst in insts:
                attach_activity(inst, proc_graph=graph)
        for inst in insts:
            caps = inst.get("capabilities") or engine.get_terminal_capabilities(inst.get("app"))
            inst["can_send"] = bool(
                not self.offline
                and caps.get("send") == "guarded"
                and inst.get("state") == "running"
                and access["mode"] == "same_project_send"
                and self._agent_has_idle_prompts(inst.get("agent") or "agy")
            )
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
        env = {k: str(v) for k, v in (caller_env or {}).items() if isinstance(k, str) and k.startswith("SHELLKEEP_")}
        env_wrap = env.get("SHELLKEEP_WRAP_ID", "")
        matched: dict[str, Any] | None = None
        verified = False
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
                break
            if matched is not None and env_wrap:
                env_mismatch = env_wrap != f"{matched.get('wrap_pid')}:{matched.get('started_at_ms')}"
        if matched is None and env_wrap:
            pid_s, _, ms_s = env_wrap.partition(":")
            cand = by_pid.get(int(pid_s)) if pid_s.isdigit() else None
            if cand is not None and str(cand.get("started_at_ms") or "") == ms_s:
                matched = cand
        if matched is None:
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
        if caller_pid and verified:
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
        return {
            "known": True,
            "verified": verified,
            "env_mismatch": env_mismatch,
            "project_mismatch": project_mismatch,
            "live_project_display": live_project_display,
            "caller_pid": int(caller_pid or 0),
            "wrap_pid": int(matched.get("wrap_pid") or 0),
            "started_at_ms": int(matched.get("started_at_ms") or 0),
            "wrap_id": f"{matched.get('wrap_pid')}:{matched.get('started_at_ms')}",
            "keep_id": str(matched.get("keep_id") or ""),
            "agent": normalize_agent_id(matched.get("agent") or "agy"),
            "project_key": project["project_key"],
            "project_display": clean_display_text(project["project_display"]),
            "worktree_branch": clean_display_text(project["worktree_branch"]),
            "cwd": live_cwd or str(matched.get("cwd") or ""),
            "tty": str(matched.get("tty") or ""),
            "terminal_label": str(matched.get("terminal_label") or ""),
        }

    @staticmethod
    def public_caller(caller: dict[str, Any]) -> dict[str, Any]:
        if not caller.get("known"):
            return {"known": False, "verified": False}
        out = {
            "known": True,
            "verified": bool(caller.get("verified")),
            "keep_id": caller.get("keep_id"),
            "agent": caller.get("agent"),
            "project": caller.get("project_display"),
            "project_key": caller.get("project_key"),
            "worktree_branch": caller.get("worktree_branch"),
            "terminal": caller.get("terminal_label"),
            "tty": caller.get("tty"),
        }
        if caller.get("project_mismatch"):
            out["project_mismatch"] = True
            out["live_project"] = caller.get("live_project_display") or ""
        return out

    def public_terminal(self, inst: dict[str, Any], caller: dict[str, Any] | None = None) -> dict[str, Any]:
        """给 AI 看的终端条目：只有定位信息与状态，不含屏幕、聊天、会话 ID。
        can_send 按「当前调用方 + 目标」共同计算：自己、其他项目、未验证调用方、项目未知、不支持受保护发送的宿主均为 False。"""
        caller = caller or {}
        is_self = bool(caller.get("known") and int(inst.get("wrap_pid") or 0) == int(caller.get("wrap_pid") or 0))
        tgt_key = str(inst.get("project_key") or "")
        same = bool(caller.get("known") and tgt_key and tgt_key == caller.get("project_key"))
        can_send = bool(
            inst.get("can_send")
            and not self.offline
            and caller.get("known")
            and caller.get("verified")
            and not is_self
            and same
            and tgt_key != "project_unknown"
        )
        return {
            "keep_id": inst.get("keep_id") or "",
            "agent": normalize_agent_id(inst.get("agent") or "agy"),
            "project": clean_display_text(inst.get("project_display") or ""),
            "project_key": tgt_key,
            "worktree_branch": clean_display_text(inst.get("worktree_branch") or ""),
            "terminal": inst.get("terminal_label") or "",
            "tty": inst.get("tty") or "",
            "state": inst.get("state") or "",
            "activity": inst.get("activity") or "unknown",
            "idle_seconds": inst.get("idle_seconds"),
            "note": clean_display_text(inst.get("note") or "", 60),
            "can_send": can_send,
            "tag": "self" if is_self else ("same_project" if same else "other_project"),
        }

    def whoami(self, caller: dict[str, Any]) -> dict[str, Any]:
        access = self._access()
        if access["mode"] == "off":
            return _fail("AI_ACCESS_DISABLED", "ShellKeep 的 AI 接入已关闭，请让用户在控制台「设置 → AI 接入」中开启。")
        return {"ok": True, "mode": access["mode"], "caller": self.public_caller(caller)}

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
            ag_filter = parse_strict_agent_id(agent) or ""
            if not ag_filter:
                return _fail("INVALID_AGENT", "agent 只能是 agy / claude / codex 等已知工具名。")
        insts = instances if instances is not None else self.snapshot_terminals()
        want_all = str(scope or "") == "all"
        items: list[dict[str, Any]] = []
        other = 0
        proj_filter = str(project or "").strip().lower()
        for inst in insts:
            same = bool(caller.get("known") and inst.get("project_key") == caller.get("project_key"))
            if not want_all and not same:
                other += 1
                continue
            if ag_filter and normalize_agent_id(inst.get("agent") or "agy") != ag_filter:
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
            "scope": "all" if want_all else "current_project",
            "caller": self.public_caller(caller),
            "terminals": items,
            "other_projects_count": other,
        }
        try:
            from . import session_memory as _sm

            if want_all or caller.get("known"):
                p_filter = "" if want_all else str(caller.get("project_key") or "")
                mem_view = _sm.build_memory_view(
                    live_instances=insts,
                    project_filter=p_filter,
                    agent_filter=ag_filter,
                    limit=20,
                )
                disc_count = sum(int(p.get("recoverable_count") or 0) for p in (mem_view.get("projects") or []))
                res["recently_disconnected_count"] = disc_count
                if disc_count > 0:
                    now_ts = time.time()
                    disc_preview: list[dict[str, Any]] = []
                    for p_obj in (mem_view.get("projects") or []):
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
    def _candidates(self, insts: list[dict[str, Any]], project: str, agent: str, note_contains: str, caller: dict[str, Any]) -> list[dict[str, Any]]:
        proj_l = str(project or "").strip().lower()
        note_l = str(note_contains or "").strip().lower()
        out = []
        for inst in insts:
            if caller.get("known") and int(inst.get("wrap_pid") or 0) == int(caller.get("wrap_pid") or 0):
                continue
            if proj_l and proj_l not in (str(inst.get("project_display") or "").lower(), str(inst.get("project_key") or "").lower()):
                continue
            if agent and normalize_agent_id(inst.get("agent") or "agy") != agent:
                continue
            if note_l and note_l not in str(inst.get("note") or "").lower():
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
            and int(i.get("wrap_pid") or 0) != int(caller.get("wrap_pid") or 0)
            and (not ag or normalize_agent_id(i.get("agent") or "agy") == ag)
        ][:8]

    def _readonly_candidates(self, insts: list[dict[str, Any]], caller: dict[str, Any]) -> list[dict[str, Any]]:
        return self._same_project_suggestions(insts, caller) or [
            self.public_terminal(i, caller) for i in insts if int(i.get("wrap_pid") or 0) != int(caller.get("wrap_pid") or 0)
        ][:8]

    def resolve_target(
        self,
        project: str,
        agent: str,
        note_contains: str = "",
        caller: dict[str, Any] | None = None,
        instances: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        caller = caller or {"known": False}
        access = self._access()
        if access["mode"] == "off":
            return _fail("AI_ACCESS_DISABLED", "ShellKeep 的 AI 接入已关闭。")
        proj_s = str(project or "").strip()
        if not proj_s or not str(agent or "").strip():
            return _fail("INVALID_TARGET_SPEC", "必须同时给出目标项目名（project）和工具（agent），例如 project=agy-keep, agent=claude。")
        ag = parse_strict_agent_id(agent)
        if not ag:
            return _fail("INVALID_AGENT", "agent 只能是 agy / claude / codex 等已知工具名。")
        if _BARE_LOCATOR_RE.match(proj_s):
            return _fail("INVALID_TARGET_SPEC", "不接受裸编号 / TTY 作为目标，请用项目名 + 工具 + 备注描述目标，再从 list_terminals 结果里确认。")
        insts = instances if instances is not None else self.snapshot_terminals()
        if caller.get("project_mismatch"):
            return _fail(
                "PROJECT_MISMATCH",
                "你当前所在目录属于另一个项目，与所在受管终端的项目不一致，拒绝签发发送凭证。",
                candidates=self._readonly_candidates(insts, caller),
            )
        if not caller.get("known") or not caller.get("verified"):
            return _fail(
                "UNKNOWN_CALLER",
                "无法通过进程链确认你属于哪个受管终端，只能只读查看，不签发发送凭证。",
                candidates=self._readonly_candidates(insts, caller),
            )
        cands = self._candidates(insts, proj_s, ag, note_contains, caller)
        if not cands:
            return _fail("NOT_FOUND", "没有找到匹配的终端。", candidates=self._readonly_candidates(insts, caller))
        if len(cands) > 1:
            return _fail(
                "AMBIGUOUS",
                "匹配到多个终端，请加上 note_contains（备注关键词）缩小范围，或先问用户要哪一个。",
                candidates=[self.public_terminal(i, caller) for i in cands],
            )
        target = cands[0]
        if not caller.get("wrap_id"):
            return _fail("UNKNOWN_CALLER", "调用方身份不完整，拒绝签发发送凭证。")
        now = self.mono()
        child_pid = int(target.get("child_pid") or 0)
        try:
            child_start = int(self.proc_start_reader(child_pid) or 0) if child_pid > 1 else 0
        except Exception:
            child_start = 0
        try:
            live_cid = str(self.cid_reader(target) or "")
        except Exception:
            live_cid = ""
        ref = "tr_" + secrets.token_urlsafe(18)
        binding = {
            "wrap_pid": int(target.get("wrap_pid") or 0),
            "started_at_ms": int(target.get("started_at_ms") or 0),
            "child_pid": child_pid,
            "child_start_ms": child_start,
            "tty": str(target.get("tty") or ""),
            "conversation_id": live_cid,
            "project_key": str(target.get("project_key") or ""),
            "project_display": clean_display_text(target.get("project_display") or ""),
            "agent": normalize_agent_id(target.get("agent") or "agy"),
            "keep_id": str(target.get("keep_id") or ""),
            "terminal_id": str(target.get("terminal_id") or ""),
            "issued_to": str(caller.get("wrap_id") or ""),
            "issued_at": now,
            "expires_at": now + TARGET_REF_TTL_SEC,
            "in_flight": False,
        }
        with self._lock:
            self._prune_locked(now)
            self._target_refs[ref] = binding
            while len(self._target_refs) > 256:
                self._target_refs.popitem(last=False)
        return {
            "ok": True,
            "target_ref": ref,
            "expires_in_sec": int(TARGET_REF_TTL_SEC),
            "target": self.public_terminal(target, caller),
            "cross_project": bool(binding["project_key"] != caller.get("project_key")),
        }

    def _prune_locked(self, now: float) -> None:
        for key in [k for k, v in self._target_refs.items() if v.get("expires_at", 0) < now and not v.get("in_flight")]:
            self._target_refs.pop(key, None)
        expired = [k for k, v in self._pending.items() if v.get("expires_at", 0) < now]
        for key in expired:
            self._pending.pop(key, None)
        if expired:
            self.rev += 1

    # ---------- 首次确认 ----------
    def pending_confirms_public(self) -> list[dict[str, Any]]:
        now = self.mono()
        with self._lock:
            self._prune_locked(now)
            return [
                {
                    "confirm_id": cid,
                    "caller": dict(item["caller"]),
                    "target": dict(item["target"]),
                    "created_at": item["created_at"],
                    "expires_in": max(0, int(item["expires_at"] - now)),
                }
                for cid, item in self._pending.items()
            ]

    def confirm(self, confirm_id: str, decision: str) -> dict[str, Any]:
        with self._lock:
            self._prune_locked(self.mono())
            item = self._pending.pop(str(confirm_id or ""), None)
            if item is None:
                return _fail("CONFIRM_NOT_FOUND", "这条确认请求不存在或已过期。")
            allow = str(decision or "") == "allow"
            if allow:
                self._confirmed_pairs.add(tuple(item["pair"]))  # type: ignore[arg-type]
        self._bump()
        c, t = item["caller"], item["target"]
        msg = (
            f"已允许 {c.get('project')}/{c.get('agent')} #{c.get('keep_id')} 在本会话内向 "
            f"{t.get('project')}/{t.get('agent')} #{t.get('keep_id')} 发送消息。"
            if allow
            else "已拒绝这次发送请求。"
        )
        self._log("info" if allow else "warn", "AI 发送确认", msg)
        return {"ok": True, "allowed": allow, "message": msg}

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
            self._prune_locked(now)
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
        if access["mode"] != "same_project_send":
            raise GatewayError("SEND_DISABLED", "当前是「只读观测」模式，不允许发送；需要用户在设置里改成「同项目受保护发送」。")
        if self.offline:
            raise GatewayError("DAEMON_UNAVAILABLE", "ShellKeep 后台服务没有运行，无法发送。")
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

            pair = (src_key, tgt_key, int(binding.get("child_pid") or 0), int(binding.get("child_start_ms") or 0), str(binding.get("conversation_id") or ""))
            with self._lock:
                need_confirm = access["require_first_send_confirm"] and pair not in self._confirmed_pairs
            if need_confirm and not dry_run:
                confirm_id = self._open_confirm(pair, caller_pub, target_pub)
                raise GatewayError(
                    "CONFIRM_REQUIRED",
                    "同项目首次发送需要用户在 ShellKeep 控制台点「允许本会话」。请告诉用户去确认，确认后再重新发送。",
                    confirm_id=confirm_id,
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

    def _open_confirm(self, pair: tuple[str, str, int, int, str], caller_pub: dict[str, Any], target_pub: dict[str, Any]) -> str:
        now = self.mono()
        with self._lock:
            existing = next((k for k, v in self._pending.items() if v["pair"] == pair), None)
            confirm_id = existing or ("cf_" + secrets.token_urlsafe(9))
            if existing is None:
                self._pending[confirm_id] = {
                    "pair": pair,
                    "caller": caller_pub,
                    "target": target_pub,
                    "created_at": self.clock(),
                    "expires_at": now + CONFIRM_TTL_SEC,
                }
                while len(self._pending) > 32:
                    self._pending.popitem(last=False)
        self._bump()
        self._log("warn", "AI 发送待确认", f"{caller_pub['project']}/{caller_pub['agent']} #{caller_pub['keep_id']} → {target_pub['project']}/{target_pub['agent']} #{target_pub['keep_id']}")
        return confirm_id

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
        if self.tool_children_fn(cpid):
            raise GatewayError("BUSY", "目标正在执行工具命令，请稍后再试。")
        cid = str(binding.get("conversation_id") or "")
        detail = self.activity_reader(live, cid) or {}
        activity = str(detail.get("activity") or "unknown")
        if detail.get("turn_finished") is False or activity in BUSY_ACTIVITIES:
            raise GatewayError("BUSY", "目标还在处理上一轮（思考、生成或执行工具），请稍后再试。")
        no_session_log = (not cid) or str(detail.get("signal") or "") in ("no_conversation", "mtime")
        if activity != "idle" and not (no_session_log and activity == "unknown"):
            raise GatewayError("UNKNOWN_STATE", "无法从会话记录确认目标已结束上一轮，拒绝发送。")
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


def attach_activity(inst: dict[str, Any], proc_graph: dict[int, tuple[int, str, int]] | None = None) -> None:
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


# ---------- MCP 配置写入（不覆盖用户已有的其他 MCP 服务器） ----------
def shellkeep_mcp_command() -> list[str]:
    link = engine.BIN_DIR / "shellkeep"
    if link.exists():
        return [str(link), "mcp"]
    found = shutil.which("shellkeep")
    if found:
        return [found, "mcp"]
    entry = Path(__file__).resolve().parent.parent / "agy_keep.py"
    return [str(Path(os.environ.get("PYTHON") or "python3")), str(entry), "mcp"]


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
        snippet = f'[mcp_servers.shellkeep]\ncommand = {json.dumps(cmd[0], ensure_ascii=False)}\nargs = [{args_toml}]\n'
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
