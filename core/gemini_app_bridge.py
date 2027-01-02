"""本机 Gemini.app 双向桥（虚拟终端 `#G1`，纯标准库）。

职责：
- 调用 `gemini-ax-driver` 二进制完成后台派发、取回复与删除，全部入参走 stdin，提示词不出现在进程列表里；
- 维护所有权账本：只有本模块亲自新建并确认的对话才登记，也只有登记过的对话才可能被清理；
- 并发控制、回复跟踪线程，以及后台自检。

权限、急停、限流、首次确认都由 `ai_gateway` 把关，本模块不重复裁决。
锁序：`_ax_lock`（操作界面）→ `_lock`（内存状态）→ `_ledger_lock`（账本）；持 `_lock` 时不得调用驱动或总线。
"""

from __future__ import annotations

from dataclasses import dataclass, field
import json
import os
from pathlib import Path
import plistlib
import re
import secrets
import subprocess
import threading
import time
from typing import Any

from . import ai_bus, config as ui_config, engine, state_paths


ENDPOINT_ID = ai_bus.GEMINI_APP_ENDPOINT_ID
NODE_KIND = "gemini_app"
AGENT_ID = "gemini_app"
PROJECT_KEY = "app:gemini"
PROJECT_DISPLAY = "Gemini.app"
SHORT_ID = "G1"
ALIASES = ("#G1", "G1", "gemini.app", "gemini_app", "Gemini.app")
_ALIAS_SET = frozenset({alias.lower() for alias in ALIASES} | {ENDPOINT_ID})

DRIVER_NAME = "gemini-ax-driver"
DRIVER_ENV = "SHELLKEEP_GEMINI_AX_BIN"
DRIVER_LINK_NAME = "shellkeep-gemini-ax"
CONV_PREFIX = "sidebar.conversation."
CONV_ACTIONS = ("new", "followup", "steer")
_CONV_ID_RE = re.compile(r"[0-9A-Za-z][0-9A-Za-z._:-]{0,199}")

STATUS_TTL_SEC = 1.5
# 缺少辅助功能权限时的状态探测退避阶梯（秒）：逐步拉长避免每 2 秒反复触发 tccd 拒权日志；
# 用户点击「授权辅助功能」后进入短期观察窗口（AX_GRANT_WATCH_TTL_SEC），授权后 3 秒内自动转绿；
# force=True 或派发成功立即穿透并清零退避。
AX_UNTRUSTED_BACKOFF_STEPS: tuple[float, ...] = (5.0, 15.0, 30.0, 60.0, 120.0)
AX_GRANT_WATCH_TTL_SEC = 3.0
AX_GRANT_WATCH_SEC = 60.0
STATUS_TIMEOUT_SEC = 3.0
# 驱动自带上限：等锁 15 秒 + 操作 90 秒（删除时每条再加 15 秒）。这里必须更长，
# 否则会在它按下发送的途中把它杀掉，本来成功的发送也变成「结果未知」
DISPATCH_TIMEOUT_SEC = 110.0
POLL_TIMEOUT_SEC = 110.0
DELETE_TIMEOUT_SEC = 110.0
DELETE_TIMEOUT_PER_ITEM_SEC = 15.0
# 查状态和派发共用驱动的一把锁，忙时查不到属正常，这段时间内沿用上次读到的结果
STATUS_REUSE_SEC = 180.0
STABLE_SAMPLES = 3
MAX_POLL_MISSES = 40
# 对话已停止生成、却连续这么多次对不上本次提问，才判定跟丢；刚切换对话时偶尔读不全属正常
MAX_PROMPT_MISMATCHES = 12
# 重试也不会好转的错误：连续出现几次就结束等待，并原样保留驱动给出的原因
PERMANENT_POLL_CODES = frozenset({
    "AMBIGUOUS_CONVERSATION", "CONVERSATION_NOT_FOUND", "AX_PERMISSION_REQUIRED", "DRIVER_NOT_INSTALLED", "GEMINI_NOT_INSTALLED",
})
PERMANENT_ERROR_CONFIRMATIONS = 3
TASK_MAX_SEC = 1800.0
DELETE_BATCH = 5
LEDGER_SCHEMA = "gemini_app_ledger.v1"
LEDGER_MAX_ENTRIES = 500
LEDGER_DELETED_TTL_SEC = 7 * 86400.0

# 驱动的错误码统一成网关认识的说法；没轮到锁时消息肯定没送出，同样可以排队
_CODE_ALIASES = {
    "BUSY": "TARGET_BUSY",
    "GENERATING": "TARGET_BUSY",
    "CONVERSATION_BUSY": "TARGET_BUSY",
    "AX_LOCK_BUSY": "TARGET_BUSY",
    "AX_NOT_TRUSTED": "AX_PERMISSION_REQUIRED",
}
_GONE_WORDS = ("not_found", "missing", "not found")
PROMPT_PREFIX_CHARS = 400
_ERROR_TEXT = {
    "USER_TYPING": "你正在使用 Gemini.app 或输入框里有未发送的内容，暂不打扰。",
    "TARGET_BUSY": "Gemini.app 正在处理其他任务，请稍后再试。",
    "AX_PERMISSION_REQUIRED": "ShellKeep 还没有「辅助功能」权限，无法操作 Gemini.app，请前往「系统设置 → 隐私与安全性 → 辅助功能」开启 ShellKeep。",
    "DRIVER_NOT_INSTALLED": "Gemini.app 连接组件尚未安装，请在「AI 接入中心」点击安装。",
    "GEMINI_NOT_INSTALLED": "这台电脑没有安装 Gemini.app。",
    "SEND_RESULT_UNKNOWN": "无法确认消息是否已发到 Gemini.app，为避免重复发送没有重试，请先打开 Gemini.app 查看。",
}


def is_gemini_alias(raw: Any) -> bool:
    return str(raw or "").strip().lower() in _ALIAS_SET


def is_gemini_node(inst: dict[str, Any] | None) -> bool:
    return str((inst or {}).get("node_kind") or "") == NODE_KIND


def find_driver() -> Path | None:
    """按固定顺序查找驱动；显式指定了环境变量就只认它，避免测试时误用真实驱动操作界面。"""
    override = str(os.environ.get(DRIVER_ENV) or "").strip()
    if override:
        path = Path(override).expanduser()
        return path if _is_executable(path) else None
    here = Path(__file__).resolve()
    candidates: list[Path] = []
    # 打包后的位置是 Contents/Resources/runtime/core/，驱动在 Contents/MacOS/
    if len(here.parents) > 3 and here.parents[2].name == "Resources":
        candidates.append(here.parents[3] / "MacOS" / DRIVER_NAME)
    candidates.append(Path("/Applications/ShellKeep.app/Contents/MacOS") / DRIVER_NAME)
    candidates.append(here.parents[1] / "macos-menubar" / "ShellKeep.app" / "Contents" / "MacOS" / DRIVER_NAME)
    bin_dir = state_paths.first_env(state_paths.BIN_DIR_ENV_KEYS)
    candidates.append((Path(bin_dir).expanduser() if bin_dir else Path.home() / ".local" / "bin") / DRIVER_LINK_NAME)
    return next((path for path in candidates if _is_executable(path)), None)


def _is_executable(path: Path) -> bool:
    return path.is_file() and os.access(path, os.X_OK)


def _find_app() -> tuple[str, str]:
    """驱动不可用时的兜底：只看安装位置和版本号。返回（路径, 版本）。"""
    for path in (Path("/Applications/Gemini.app"), Path.home() / "Applications" / "Gemini.app"):
        if not path.is_dir():
            continue
        try:
            with open(path / "Contents" / "Info.plist", "rb") as handle:
                version = str(plistlib.load(handle).get("CFBundleShortVersionString") or "")
        except (OSError, ValueError, plistlib.InvalidFileException):
            version = ""
        return str(path), version
    return "", ""


def empty_public_status() -> dict[str, Any]:
    """没有可用的桥时返回的同结构状态，页面不必为「缺字段」另写分支。"""
    return {
        "installed": False,
        "app_path": "",
        "version": "",
        "running": False,
        "pid": 0,
        "endpoint_id": ENDPOINT_ID,
        "short_id": SHORT_ID,
        "can_send": False,
        "hint": "",
        "forward_mcp": {
            "binary_installed": False,
            "binary_path": "",
            "db_configured": False,
            "handshake_seen": False,
            "last_seen_at": 0.0,
            "bridge_fallback_active": False,
            "ready": False,
        },
        "reverse_ax": {
            "driver_installed": False,
            "ax_trusted": False,
            "window_ready": False,
            "composer_ready": False,
            "active_tasks": 0,
            "max_concurrent": 3,
            "ready": False,
        },
        "ledger": {"managed_total": 0, "gc_candidates_count": 0},
    }


def _as_int(value: Any) -> int:
    try:
        return int(value or 0)
    except (TypeError, ValueError):
        return 0


def _str_list(value: Any) -> list[str]:
    return [str(x) for x in value if str(x)] if isinstance(value, (list, tuple)) else []


@dataclass
class _Task:
    """一次派发及其回复跟踪。`msg_id` 对应总线消息；自检这类不经总线的任务 `on_bus=False`。"""

    msg_id: str
    action: str
    conv_id: str
    prompt: str
    caller_label: str
    auto_gc: bool
    on_bus: bool
    expect_reply: bool
    state_root: str
    created_new: bool = False
    # 提问已确认送进 Gemini.app；还在排队等界面的任务不能被别人的 steer 作废
    dispatched: bool = False
    # 结论只认第一个写入者，防止「答完」与「被 steer 作废」同时发生时互相覆盖
    resolved: bool = False
    superseded: bool = False
    prompt_mismatches: int = 0
    owned: bool = False
    pre_sidebar_ids: list[str] | None = None
    baseline_turn_count: int = 0
    baseline_last_text: str = ""
    focus_preserved: bool = False
    clipboard_preserved: bool = False
    reply_text: str = ""
    error_code: str = ""
    error_detail: str = ""
    gc_cleaned: bool = False
    done: threading.Event = field(default_factory=threading.Event)


class GeminiAppBridge:
    """Gemini.app 的派发、回复跟踪与所有权账本；每个网关一个实例。"""

    def __init__(self, gateway: Any = None) -> None:
        self.gateway = gateway
        self.poll_interval = 0.75
        self._lock = threading.RLock()
        self._ax_lock = threading.RLock()
        self._ledger_lock = threading.RLock()
        self._status_lock = threading.Lock()
        self._status_cache: tuple[float, dict[str, Any]] | None = None
        # 最近一次真正从驱动读到状态的时刻；沿用旧值时不更新它
        self._status_read_at = float("-inf")
        self._status_refreshing = False
        self._ax_untrusted_streak = 0
        self._ax_grant_watch_until = 0.0
        self._active_tasks: dict[str, _Task] = {}
        self._stop = threading.Event()

    # ---------- 驱动调用 ----------
    def _run_driver(self, subcmd: str, payload: dict[str, Any], timeout: float) -> dict[str, Any]:
        """执行一次驱动子命令。返回里的 `_transport_failed` 表示没拿到可信结果（超时、崩溃、输出损坏）。"""
        driver = find_driver()
        if driver is None:
            return {"ok": False, "code": "DRIVER_NOT_INSTALLED", "error": _ERROR_TEXT["DRIVER_NOT_INSTALLED"]}
        try:
            proc = subprocess.run(
                [str(driver), subcmd],
                input=json.dumps(payload, ensure_ascii=False),
                text=True,
                encoding="utf-8",
                errors="replace",
                capture_output=True,
                timeout=timeout,
                check=False,
                # 驱动的锁文件放在状态目录里，必须与本进程用同一个目录
                env={**os.environ, "SHELLKEEP_STATE_DIR": str(engine.STATE_ROOT)},
            )
        except subprocess.TimeoutExpired:
            return {"ok": False, "code": "DRIVER_TIMEOUT", "error": "Gemini.app 连接组件响应超时。", "_transport_failed": True}
        except OSError:
            # 进程根本没启动，可以确定没有任何内容送出
            return {"ok": False, "code": "DRIVER_NOT_INSTALLED", "error": "Gemini.app 连接组件无法启动，请重新安装。"}
        try:
            result = json.loads(proc.stdout)
        except ValueError:
            result = None
        if not isinstance(result, dict):
            return {"ok": False, "code": "DRIVER_BAD_OUTPUT", "error": "Gemini.app 连接组件返回了无法识别的结果。", "_transport_failed": True}
        if result.get("code"):
            result["code"] = _CODE_ALIASES.get(str(result["code"]), str(result["code"]))
        return result

    # ---------- 状态 ----------
    def begin_ax_grant_watch(self, duration_sec: float = AX_GRANT_WATCH_SEC) -> None:
        """用户点击「授权辅助功能」后开启短期高频观察窗，授权生效后几秒内自动恢复并清零退避。"""
        now = time.monotonic()
        with self._status_lock:
            self._ax_grant_watch_until = max(self._ax_grant_watch_until, now + max(5.0, float(duration_sec)))
            if self._ax_untrusted_streak > 1:
                self._ax_untrusted_streak = 1

    def _effective_status_ttl_locked(self, now: float, cached_info: dict[str, Any]) -> float:
        if cached_info.get("installed") and cached_info.get("driver_installed") and not cached_info.get("ax_trusted"):
            if now < self._ax_grant_watch_until:
                return AX_GRANT_WATCH_TTL_SEC
            idx = min(max(0, self._ax_untrusted_streak - 1), len(AX_UNTRUSTED_BACKOFF_STEPS) - 1)
            return AX_UNTRUSTED_BACKOFF_STEPS[idx]
        return STATUS_TTL_SEC

    def status(self, force: bool = False, *, allow_stale: bool = False) -> dict[str, Any]:
        """Gemini.app 当前状态，带短缓存；缺少辅助功能权限时按阶梯逐步拉长探测间隔，`force=True` 始终立即探测。"""
        with self._status_lock:
            cached = self._status_cache
            now = time.monotonic()
            ttl = self._effective_status_ttl_locked(now, cached[1]) if cached is not None else STATUS_TTL_SEC
            fresh = cached is not None and (now - cached[0]) < ttl
            if cached is not None and not force and (fresh or allow_stale):
                if not fresh and not self._status_refreshing:
                    self._status_refreshing = True
                    threading.Thread(target=self._refresh_in_background, name="gemini-app-status", daemon=True).start()
                return dict(cached[1])
        return dict(self._refresh_status())

    def _refresh_in_background(self) -> None:
        try:
            before = self._status_cache[1] if self._status_cache else {}
            after = self._refresh_status()
            watched = ("installed", "running", "ax_trusted", "window_ready", "composer_ready", "driver_installed")
            if self.gateway is not None and any(before.get(k) != after.get(k) for k in watched):
                self.gateway._bump()
        finally:
            with self._status_lock:
                self._status_refreshing = False

    def _refresh_status(self) -> dict[str, Any]:
        driver = find_driver()
        raw = self._run_driver("status", {}, STATUS_TIMEOUT_SEC) if driver is not None else {}
        now = time.monotonic()
        if driver is not None and "installed" not in raw:
            with self._status_lock:
                # 驱动正忙着派发或取回复时查不到状态，不能因此误报成「没有辅助功能权限」
                if self._status_cache is not None and now - self._status_read_at < STATUS_REUSE_SEC:
                    self._status_cache = (now, self._status_cache[1])
                    return self._status_cache[1]
        info: dict[str, Any] = {
            "driver_installed": driver is not None,
            "installed": bool(raw.get("installed")),
            "app_path": str(raw.get("app_path") or ""),
            "version": str(raw.get("version") or ""),
            "running": bool(raw.get("running")),
            "pid": _as_int(raw.get("pid")),
            "ax_trusted": bool(raw.get("ax_trusted")),
            "window_count": _as_int(raw.get("window_count")),
            "window_ready": bool(raw.get("window_ready")),
            "composer_ready": bool(raw.get("composer_ready")),
            "user_active": bool(raw.get("user_active")),
            "has_unsent_draft": bool(raw.get("has_unsent_draft")),
            "selected_conv_id": str(raw.get("selected_conv_id") or ""),
            "sidebar_conv_ids": _str_list(raw.get("sidebar_conv_ids")),
            "focus_preserved": bool(raw.get("focus_preserved", True)),
            "clipboard_preserved": bool(raw.get("clipboard_preserved", True)),
        }
        if "installed" not in raw:
            info["app_path"], info["version"] = _find_app()
            info["installed"] = bool(info["app_path"])
        regained_ax = False
        with self._status_lock:
            prev_info = self._status_cache[1] if self._status_cache is not None else None
            if info["installed"] and info["driver_installed"] and not info["ax_trusted"]:
                self._ax_untrusted_streak = min(self._ax_untrusted_streak + 1, len(AX_UNTRUSTED_BACKOFF_STEPS))
            else:
                if prev_info is not None and not prev_info.get("ax_trusted") and info["ax_trusted"]:
                    regained_ax = True
                self._ax_untrusted_streak = 0
                self._ax_grant_watch_until = 0.0
            self._status_cache = (time.monotonic(), info)
            self._status_read_at = now if "installed" in raw else float("-inf")
        if regained_ax and self.gateway is not None:
            self.gateway._bump()
        return info

    def active_count(self) -> int:
        with self._lock:
            return len(self._active_tasks)

    def _active_conv_ids(self) -> set[str]:
        with self._lock:
            return {t.conv_id for t in self._active_tasks.values() if t.conv_id}

    @staticmethod
    def _access() -> dict[str, Any]:
        return ui_config.normalize_ai_access(ui_config.load_ui_config(readonly=True).get("ai_access"))

    def _gateway_access(self) -> dict[str, Any]:
        return self.gateway._access() if self.gateway is not None else self._access()

    def availability(self, status: dict[str, Any], access: dict[str, Any], halted: bool) -> tuple[bool, str, str]:
        """`#G1` 能否接收消息的唯一判断。返回（可发送, 活动状态, 给人看的说明）。"""
        if not status.get("installed"):
            return False, "not_installed", _ERROR_TEXT["GEMINI_NOT_INSTALLED"]
        if not status.get("driver_installed"):
            return False, "driver_missing", _ERROR_TEXT["DRIVER_NOT_INSTALLED"]
        if not status.get("ax_trusted"):
            return False, "ax_permission_required", _ERROR_TEXT["AX_PERMISSION_REQUIRED"]
        if self.active_count() >= int(access["gemini_app_max_concurrent"]):
            return False, "generating", "Gemini.app 同时处理的任务已达上限，可排队等待。"
        return bool(access["mode"] == "all_agent_bus" and not halted), "idle", ""

    def terminal_node(self, access: dict[str, Any], halted: bool) -> dict[str, Any] | None:
        """供网关终端列表使用的虚拟终端条目；没装 Gemini.app 时返回 None。"""
        status = self.status(allow_stale=True)
        if not status["installed"]:
            return None
        can_send, activity, hint = self.availability(status, access, halted)
        blocked = {str(x).strip().lower() for x in (access.get("blocked_projects") or [])}
        is_blocked = bool(blocked & {PROJECT_KEY, PROJECT_DISPLAY.lower()})
        node = {
            "endpoint_id": ENDPOINT_ID,
            "owner_bus": "shellkeep",
            "node_kind": NODE_KIND,
            "keep_id": SHORT_ID,
            "short_id": SHORT_ID,
            "agent": AGENT_ID,
            "project": PROJECT_DISPLAY,
            "project_display": PROJECT_DISPLAY,
            "project_key": PROJECT_KEY,
            "project_blocked": is_blocked,
            "terminal": "Gemini.app (macOS)",
            "terminal_label": "Gemini.app (macOS)",
            "aliases": list(ALIASES),
            "conversation_epoch": "gemini_app",
            "state": "running",
            "activity": activity,
            "has_live_driver": bool(status["driver_installed"]),
            "can_send": can_send and not is_blocked,
        }
        if hint:
            node["activity_hint"] = hint
        return node

    def public_status(self, *, force: bool = False, bridge_fallback_active: bool = False, client_is_local: bool = True) -> dict[str, Any]:
        """控制台「Gemini.app」卡片所需的完整状态；局域网访客不下发本机路径与进程号。"""
        from . import mcp_clients

        status = self.status(force, allow_stale=not force)
        access = self._gateway_access()
        halted = bool(self.gateway is not None and self.gateway.bus.is_halted())
        can_send, _activity, hint = self.availability(status, access, halted)
        preview = self.gc_conversations(dry_run=True)
        forward = mcp_clients.gemini_forward_mcp_status(bridge_fallback_active=bridge_fallback_active)
        result = {
            "installed": status["installed"],
            "app_path": status["app_path"],
            "version": status["version"],
            "running": status["running"],
            "pid": status["pid"],
            "endpoint_id": ENDPOINT_ID,
            "short_id": SHORT_ID,
            "can_send": can_send,
            "hint": hint,
            "forward_mcp": forward,
            "reverse_ax": {
                "driver_installed": status["driver_installed"],
                "ax_trusted": status["ax_trusted"],
                "window_ready": status["window_ready"],
                "composer_ready": status["composer_ready"],
                "active_tasks": self.active_count(),
                "max_concurrent": int(access["gemini_app_max_concurrent"]),
                "ready": bool(status["installed"] and status["driver_installed"] and status["ax_trusted"]),
            },
            "ledger": {
                "managed_total": preview["managed_total"],
                "gc_candidates_count": len(preview["candidates"]),
            },
        }
        if not client_is_local:
            result.update(app_path="", pid=0, forward_mcp={**forward, "binary_path": ""})
        return result

    # ---------- 所有权账本 ----------
    @staticmethod
    def _ledger_file() -> Path:
        return engine.STATE_ROOT / "gemini_app_ledger.json"

    def _load_ledger(self) -> dict[str, dict[str, Any]]:
        """读不到或损坏时按空账本处理：宁可少清理，也不误删用户的对话。"""
        loaded = engine._read_private_owner_file(self._ledger_file(), max_bytes=2 * 1024 * 1024)
        if loaded is None:
            return {}
        try:
            rows = json.loads(loaded[1]).get("conversations")
        except (ValueError, AttributeError):
            return {}
        if not isinstance(rows, dict):
            return {}
        return {str(cid): dict(row) for cid, row in rows.items() if isinstance(row, dict)}

    def _save_ledger(self, rows: dict[str, dict[str, Any]]) -> None:
        now = time.time()
        kept = {
            cid: row for cid, row in rows.items()
            if row.get("status") != "deleted" or now - float(row.get("updated_at") or 0.0) < LEDGER_DELETED_TTL_SEC
        }
        if len(kept) > LEDGER_MAX_ENTRIES:
            newest = sorted(kept.items(), key=lambda kv: float(kv[1].get("updated_at") or 0.0), reverse=True)
            kept = dict(newest[:LEDGER_MAX_ENTRIES])
        try:
            engine.ensure_state_dirs()
            engine.write_private_json(self._ledger_file(), {"schema": LEDGER_SCHEMA, "updated_at": round(now, 3), "conversations": kept})
        except OSError as exc:
            # 账本写不进去只影响事后清理，不能让已经送出的提问跟着失败
            self._log("warn", "Gemini.app 对话账本保存失败", str(exc)[:200])

    def _ledger_register(self, task: _Task) -> None:
        now = round(time.time(), 3)
        with self._ledger_lock:
            rows = self._load_ledger()
            rows[task.conv_id] = {
                "conv_id": task.conv_id,
                "owned_by_shellkeep": True,
                "created_at": now,
                "updated_at": now,
                "last_msg_id": task.msg_id,
                "caller_label": task.caller_label,
                "status": "active",
                "auto_gc": task.auto_gc,
            }
            self._save_ledger(rows)

    def _ledger_touch(self, conv_id: str, status: str, msg_id: str = "") -> None:
        """只更新已登记的对话；对用户自己的对话追问时账本里没有它，这里什么也不做。"""
        with self._ledger_lock:
            rows = self._load_ledger()
            row = rows.get(conv_id)
            if row is None or row.get("status") == "deleted":
                return
            row["status"] = status
            row["updated_at"] = round(time.time(), 3)
            if msg_id:
                row["last_msg_id"] = msg_id
            self._save_ledger(rows)

    @staticmethod
    def _is_owned(row: dict[str, Any] | None) -> bool:
        return bool(row and row.get("owned_by_shellkeep") is True and row.get("status") != "deleted")

    def gc_conversations(self, *, dry_run: bool = True, keep_recent: int = 5, conv_ids: list[str] | None = None) -> dict[str, Any]:
        """预览或清理由 ShellKeep 新建的对话。显式指定的编号也必须在账本内，否则一律拒绝。
        `conv_ids=None` 才表示按保留条数自动挑选；空列表表示「一条都不选」，绝不能当成没传而变成全量清理。"""
        with self._ledger_lock:
            rows = self._load_ledger()
        active = self._active_conv_ids()
        owned = {cid: row for cid, row in rows.items() if cid.startswith(CONV_PREFIX) and self._is_owned(row)}
        skipped_unowned: list[str] = []
        skipped_active: list[str] = []
        candidates: list[str] = []
        if conv_ids is not None:
            for cid in dict.fromkeys(str(x or "").strip() for x in conv_ids):
                if not cid:
                    continue
                if cid not in owned:
                    skipped_unowned.append(cid)
                elif cid in active:
                    skipped_active.append(cid)
                else:
                    candidates.append(cid)
        else:
            idle = [cid for cid in owned if cid not in active]
            idle.sort(key=lambda cid: float(owned[cid].get("updated_at") or 0.0), reverse=True)
            candidates = idle[max(0, int(keep_recent)):]
        result: dict[str, Any] = {
            "ok": True,
            "dry_run": bool(dry_run),
            "candidates": candidates,
            "deleted": [],
            "missing": [],
            "skipped": [],
            "errors": [],
            "managed_total": len(owned),
            "protected_count": len(owned) - len(candidates),
            "skipped_unowned": skipped_unowned,
            "skipped_active": skipped_active,
        }
        if dry_run:
            result["message"] = f"可清理 {len(candidates)} 条由 ShellKeep 新建的对话，其余 {result['protected_count']} 条保留。"
            return result
        if not candidates:
            result["message"] = "没有需要清理的对话，未做任何删除。"
            return result
        outcome = self._delete_batches(candidates)
        deleted, missing, errors = outcome["deleted"], outcome["missing"], outcome["errors"]
        result.update(outcome, ok=not errors)
        left = len(candidates) - len(deleted) - len(missing)
        result["message"] = f"已清理 {len(deleted)} 条由 ShellKeep 新建的对话。"
        if missing:
            result["message"] += f"另有 {len(missing)} 条此前已被手动删除，已从名单移除。"
        if errors:
            result["code"] = "GC_INCOMPLETE"
            result["error"] = f"有 {left} 条没有清理成功：{errors[0]}"
            result["message"] = result["error"]
        elif left > 0:
            result["message"] += f"还有 {left} 条本次跳过，可稍后重试。"
        if (deleted or missing) and self.gateway is not None:
            self.gateway._bump()
        return result

    def _deletable_now(self, conv_ids: list[str]) -> list[str]:
        """删除前最后一次复核：仍登记在账本内，且没有任务正在使用。调用方须持有 `_ax_lock`，
        这样复核之后新来的追问只能等删除结束，不会插到中间。"""
        with self._lock, self._ledger_lock:
            rows = self._load_ledger()
            active = self._active_conv_ids()
            return [cid for cid in conv_ids if cid.startswith(CONV_PREFIX) and self._is_owned(rows.get(cid)) and cid not in active]

    @staticmethod
    def _parse_delete_result(res: dict[str, Any], batch: list[str]) -> dict[str, Any]:
        """把驱动的删除结果统一成一种结构；`skipped` 兼容编号或对象列表，`errors` 兼容字典或列表。"""
        wanted = set(batch)
        deleted = set(_str_list(res.get("deleted"))) & wanted
        # 用户已自行删掉的对话视为清理完成，否则会一直留在待清理名单里
        missing = set(_str_list(res.get("missing"))) & wanted
        skipped: list[dict[str, str]] = []
        for item in res.get("skipped") if isinstance(res.get("skipped"), list) else []:
            row = item if isinstance(item, dict) else {"conv_id": item}
            cid, code, reason = (str(row.get(key) or "") for key in ("conv_id", "code", "reason"))
            if cid not in wanted:
                continue
            if any(word in f"{code} {reason}".lower() for word in _GONE_WORDS):
                missing.add(cid)
            else:
                skipped.append({"conv_id": cid, "code": code, "reason": reason})
        missing -= deleted
        gone = deleted | missing
        raw_errors = res.get("errors")
        if isinstance(raw_errors, dict):
            errors = [str(msg or "Gemini.app 没有完成清理。") for cid, msg in raw_errors.items() if str(cid) not in gone]
        elif isinstance(raw_errors, (list, tuple)):
            errors = [str(msg) for msg in raw_errors if msg]
        else:
            errors = [str(raw_errors)] if raw_errors else []
        if not errors and not res.get("ok") and gone != wanted:
            errors.append(str(res.get("error") or "Gemini.app 没有完成清理。"))
        return {
            "deleted": [cid for cid in batch if cid in deleted],
            "missing": [cid for cid in batch if cid in missing],
            "skipped": [row for row in skipped if row["conv_id"] not in gone],
            "errors": errors,
        }

    def _delete_batches(self, candidates: list[str]) -> dict[str, Any]:
        total: dict[str, Any] = {"deleted": [], "missing": [], "skipped": [], "errors": []}
        for start in range(0, len(candidates), DELETE_BATCH):
            with self._ax_lock:
                batch = self._deletable_now(candidates[start:start + DELETE_BATCH])
                if not batch:
                    continue
                res = self._run_driver("delete", {"conv_ids": batch}, DELETE_TIMEOUT_SEC + DELETE_TIMEOUT_PER_ITEM_SEC * len(batch))
            parsed = self._parse_delete_result(res, batch)
            gone = parsed["deleted"] + parsed["missing"]
            if gone:
                with self._ledger_lock:
                    rows = self._load_ledger()
                    for cid in gone:
                        if cid in rows:
                            rows[cid].update(status="deleted", updated_at=round(time.time(), 3))
                    self._save_ledger(rows)
            for key, values in parsed.items():
                total[key].extend(values)
            for key in ("focus_preserved", "clipboard_preserved"):
                if key in res:
                    total[key] = total.get(key, True) and res[key] is True
            if res.get("_transport_failed") or res.get("code") in ("DRIVER_NOT_INSTALLED", "AX_PERMISSION_REQUIRED"):
                break
        return total

    # ---------- 派发 ----------
    @staticmethod
    def check_conversation_args(conv_id: str, action: str) -> str:
        """校验对话参数组合，返回错误说明；空串表示合法。"""
        if action not in CONV_ACTIONS:
            return "conv_action 只能是 new（新建）、followup（追问）或 steer（中途调整）。"
        if action == "new":
            return "指定了 conv_id 就是要接着聊，请同时传 conv_action='followup'；新建对话请不要传 conv_id。" if conv_id else ""
        if not conv_id:
            return "追问或中途调整必须传入 conv_id（上一次提问返回的对话编号）。"
        return "" if _CONV_ID_RE.fullmatch(conv_id) else "conv_id 格式不正确。"

    def _build_prompt(self, text: str, msg_id: str, reply_token: str) -> str:
        """默认原样发送；只有确认 Gemini 已接入本机工具时才附一行可选回传提示。"""
        if not reply_token:
            return text
        from . import mcp_clients

        if not mcp_clients.gemini_handshake_active():
            return text
        return (
            f"{text}\n\n（可选：如果你能调用 shellkeep 的 reply_terminal 工具，可用 msg_id={msg_id}、"
            f"reply_token={reply_token} 回传最终答复；不能调用就直接在这里回答。）"
        )

    def dispatch_message(
        self,
        *,
        msg_id: str,
        text: str,
        conv_id: str = "",
        action: str = "new",
        auto_gc: bool = False,
        caller_label: str = "",
        reply_token: str = "",
        expect_reply: bool = True,
        on_bus: bool = True,
    ) -> dict[str, Any]:
        """派发一条消息并启动回复跟踪。返回 `{ok, code, error, conv_id, task}`。"""
        problem = self.check_conversation_args(conv_id, action)
        if problem:
            return self._refuse("INVALID_ARGUMENT", problem)
        access = self._gateway_access()
        task = _Task(
            msg_id=msg_id,
            action=action,
            conv_id=conv_id,
            prompt=self._build_prompt(text, msg_id, reply_token),
            caller_label=caller_label[:80],
            auto_gc=bool(auto_gc or (action == "new" and access["gemini_app_auto_gc"])),
            on_bus=on_bus,
            expect_reply=expect_reply,
            state_root=str(engine.STATE_ROOT),
        )
        # 先占并发名额再操作界面，避免多个请求同时通过检查而超出上限
        with self._lock:
            # steer 会顶替同一段对话里的旧任务，旧任务不占它的名额
            occupied = sum(1 for t in self._active_tasks.values() if action != "steer" or t.conv_id != conv_id)
            if occupied >= int(access["gemini_app_max_concurrent"]):
                return self._refuse("TARGET_BUSY", "Gemini.app 同时处理的任务已达上限，请稍后再试。")
            if action == "followup" and conv_id in self._active_conv_ids():
                return self._refuse("TARGET_BUSY", "这段对话还在回答上一个问题，请等它答完再追问，或用 steer 中途调整。")
            self._active_tasks[msg_id] = task
        started = False
        try:
            refusal = self._dispatch_to_app(task)
            if refusal is not None:
                return refusal
            threading.Thread(target=self._track, args=(task,), name=f"gemini-app-{msg_id}", daemon=True).start()
            started = True
        finally:
            if not started:
                self._release(task)
        if self.gateway is not None:
            self.gateway._bump()
        return {
            "ok": True,
            "code": "",
            "error": "",
            "conv_id": task.conv_id,
            "focus_preserved": task.focus_preserved,
            "clipboard_preserved": task.clipboard_preserved,
            "task": task,
        }

    @staticmethod
    def _refuse(code: str, error: str) -> dict[str, Any]:
        return {"ok": False, "code": code, "error": error, "conv_id": ""}

    def _dispatch_to_app(self, task: _Task) -> dict[str, Any] | None:
        """真正操作界面；成功返回 None 并填好基线，失败返回拒绝结果。"""
        payload = {"action": task.action, "conv_id": task.conv_id, "prompt": task.prompt, "launch_if_needed": True}
        superseded: list[_Task] = []
        with self._ax_lock:
            if self.gateway is not None and self.gateway.bus.is_halted():
                return self._refuse("BUS_HALTED", "发送前一刻 AI 通信已被用户暂停，消息未送出。")
            res = self._run_driver("dispatch", payload, DISPATCH_TIMEOUT_SEC)
            if res.get("ok"):
                # 派发已成功说明辅助功能权限已恢复，立刻清零无权限退避并刷新陈旧缓存
                with self._status_lock:
                    self._ax_untrusted_streak = 0
                    self._ax_grant_watch_until = 0.0
                    if self._status_cache is not None and not self._status_cache[1].get("ax_trusted"):
                        self._status_cache = None
                # 必须在放开界面锁之前作废旧任务，否则它可能抢先读到新提问的答案
                superseded = self._mark_dispatched(task)
        for old in superseded:
            # 已拿到答案的旧任务由它自己的线程回写；那一步遇到急停会一直等，不能拖住这次派发
            if old.error_code:
                self._settle_task(old)
        if not res.get("ok"):
            code = str(res.get("code") or "DELIVERY_FAILED")
            # 只要驱动不是因为无辅助功能权限/未安装/通信异常失败（例如返回 TARGET_BUSY / USER_TYPING），
            # 说明辅助功能已获授权，立即清零无权限退避并使陈旧的未授权缓存失效
            if code not in ("AX_PERMISSION_REQUIRED", "DRIVER_NOT_INSTALLED", "GEMINI_NOT_INSTALLED", "DRIVER_TIMEOUT", "DRIVER_BAD_OUTPUT"):
                cleared = False
                with self._status_lock:
                    self._ax_untrusted_streak = 0
                    self._ax_grant_watch_until = 0.0
                    if self._status_cache is not None and not self._status_cache[1].get("ax_trusted"):
                        self._status_cache = None
                        cleared = True
                if cleared and self.gateway is not None:
                    self.gateway._bump()
            if res.get("_transport_failed"):
                # 可能已经按下发送但没来得及回报，绝不当作「没发出去」而重试
                return self._refuse("SEND_RESULT_UNKNOWN", _ERROR_TEXT["SEND_RESULT_UNKNOWN"])
            return self._refuse(code, _ERROR_TEXT.get(code) or str(res.get("error") or "Gemini.app 没有接收这条消息。"))
        # 编号还没生成时驱动给的是布尔标记，不是编号
        pending = bool(res.get("pending_conv_id"))
        conv_id = str(res.get("conv_id") or "")
        task.created_new = task.action == "new" and (bool(res.get("created_new")) or (pending and not conv_id))
        task.pre_sidebar_ids = _str_list(res.get("pre_sidebar_ids")) if isinstance(res.get("pre_sidebar_ids"), list) else None
        task.baseline_turn_count = _as_int(res.get("baseline_turn_count"))
        task.baseline_last_text = str(res.get("baseline_last_text") or "")
        task.focus_preserved = bool(res.get("focus_preserved"))
        task.clipboard_preserved = bool(res.get("clipboard_preserved"))
        if task.action == "new":
            matched = res.get("prompt_matched")
            # 驱动没有明确比对时可以先记下编号去取回复，但不授予删除权；明确对不上就留给轮询重新找
            if conv_id and matched is not False and self._adopt_new_conversation(task, conv_id) and matched is True:
                self._claim_ownership(task)
        else:
            self._ledger_touch(task.conv_id, "active", task.msg_id)
        return None

    def _mark_dispatched(self, task: _Task) -> list[_Task]:
        """登记提问已送出；steer 同时作废同一段对话里仍在等答案的旧任务，返回被作废的任务。"""
        with self._lock:
            task.dispatched = True
            if task.action != "steer":
                return []
            old_tasks = [t for t in self._active_tasks.values() if t is not task and t.dispatched and t.conv_id == task.conv_id]
            for old in old_tasks:
                self._resolve(old, code="STEERED_SUPERSEDED", detail="这次提问已被同一段对话里的中途调整取代，请以新消息的回复为准。")
                old.superseded = True
                self._active_tasks.pop(old.msg_id, None)
        return old_tasks

    def _resolve(self, task: _Task, *, reply: str = "", code: str = "", detail: str = "") -> bool:
        """写入任务结论，只有第一次有效。"""
        with self._lock:
            if task.resolved:
                return False
            task.resolved = True
            task.reply_text, task.error_code, task.error_detail = reply, code, detail
        return True

    @staticmethod
    def _note_side_effects(task: _Task, res: dict[str, Any]) -> None:
        """累计各阶段的打扰情况：任何一步抢过焦点或动过剪贴板，整次就算有打扰。"""
        if "focus_preserved" in res:
            task.focus_preserved = task.focus_preserved and res["focus_preserved"] is True
        if "clipboard_preserved" in res:
            task.clipboard_preserved = task.clipboard_preserved and res["clipboard_preserved"] is True

    def _adopt_new_conversation(self, task: _Task, conv_id: str) -> bool:
        """记下新对话编号；派发前就有的、或已属于另一个在跑任务的一律拒绝，防止认错对话。"""
        if conv_id in (task.pre_sidebar_ids or []):
            return False
        with self._lock:
            if any(t is not task and t.conv_id == conv_id for t in self._active_tasks.values()):
                return False
            task.conv_id = conv_id
        return True

    def _claim_ownership(self, task: _Task) -> None:
        """把本次新建的对话登记为可清理。调用方须已拿到驱动的提问比对结果（prompt_matched 为 True）；
        没有派发前的清单、或派发前就存在的，都证明不了是新建的，一律不登记。"""
        if task.owned or task.action != "new" or not task.created_new or not task.conv_id.startswith(CONV_PREFIX):
            return
        if task.pre_sidebar_ids is None or task.conv_id in task.pre_sidebar_ids:
            return
        task.owned = True
        self._ledger_register(task)

    def _release(self, task: _Task) -> None:
        with self._lock:
            self._active_tasks.pop(task.msg_id, None)

    # ---------- 回复跟踪 ----------
    def _track(self, task: _Task) -> None:
        try:
            self._poll_until_settled(task)
        except Exception as exc:
            self._resolve(task, code="REPLY_TRACKING_LOST", detail="读取 Gemini.app 回复时出错，请打开 Gemini.app 查看这段对话。")
            self._log("warn", "Gemini.app 回复跟踪异常", f"{type(exc).__name__}: {exc}"[:200])
        finally:
            self._release(task)
            try:
                if str(engine.STATE_ROOT) == task.state_root:
                    self._settle_task(task)
            finally:
                task.done.set()

    def _bus_record_state(self, task: _Task) -> str:
        """总线消息当前情况：open 仍在等回复；answered 已由回信码回复；dropped 已停止或过期。"""
        if not task.on_bus or self.gateway is None or not task.expect_reply:
            return "open"
        rec = self.gateway.bus.get_message(task.msg_id)
        if rec is None:
            return "dropped"
        if rec.get("status") == "replied":
            self._resolve(task, reply=str(rec.get("reply_text") or ""))
            return "answered"
        return "dropped" if rec.get("status") in ai_bus.SETTLED_STATUSES else "open"

    def _poll_until_settled(self, task: _Task) -> None:
        deadline = time.monotonic() + TASK_MAX_SEC
        answered_at = 0.0
        last_text, stable, misses = "", 0, 0
        last_code, same_code = "", 0
        while not self._stop.wait(self.poll_interval):
            if task.superseded or str(engine.STATE_ROOT) != task.state_root:
                return
            if time.monotonic() > deadline:
                self._resolve(task, code="REPLY_TIMEOUT", detail="Gemini.app 超过 30 分钟没有答完，已停止等待，请打开 Gemini.app 查看这段对话。")
                return
            state = self._bus_record_state(task)
            if state == "dropped":
                return
            if state == "answered":
                answered_at = answered_at or time.monotonic()
                # 要清理临时对话时等它把话说完再删，否则可能删不掉正在生成的对话
                if not task.auto_gc or time.monotonic() - answered_at > 60.0:
                    return
            if self.gateway is not None and self.gateway.bus.is_halted():
                last_text, stable = "", 0
                continue
            res = self._poll_once(task)
            if not res.get("ok"):
                misses += 1
                last_text, stable = "", 0
                code = str(res.get("code") or "")
                same_code = same_code + 1 if code == last_code else 1
                last_code = code
                if code in PERMANENT_POLL_CODES and same_code >= PERMANENT_ERROR_CONFIRMATIONS:
                    self._resolve(task, code=code, detail=str(res.get("error") or _ERROR_TEXT.get(code) or "读取不到 Gemini.app 的回复。"))
                    return
                if misses >= MAX_POLL_MISSES:
                    self._resolve(task, code="REPLY_TRACKING_LOST", detail="连续多次读取不到 Gemini.app 的回复，请打开 Gemini.app 查看这段对话。")
                    return
                continue
            misses, last_code, same_code = 0, "", 0
            if task.prompt_mismatches >= MAX_PROMPT_MISMATCHES:
                self._resolve(task, code="REPLY_TRACKING_LOST", detail="Gemini.app 已停止生成，但始终找不到本次提问对应的回答，请打开 Gemini.app 查看。")
                return
            generating = bool(res.get("generating"))
            if state == "answered":
                if not generating and not res.get("deferred_user_active"):
                    return
                continue
            text = str(res.get("reply_text") or "")
            if generating or res.get("deferred_user_active") or not res.get("has_new_turn") or not text.strip():
                last_text, stable = "", 0
                continue
            stable = stable + 1 if text == last_text else 1
            last_text = text
            if stable >= STABLE_SAMPLES:
                self._resolve(task, reply=text)
                return

    def _poll_once(self, task: _Task) -> dict[str, Any]:
        known_ids = list(task.pre_sidebar_ids or [])
        if not task.conv_id:
            # 已归其他任务的对话也算「已知」，驱动就不会再把它当成本次的新对话
            known_ids += sorted(self._active_conv_ids() - set(known_ids))
        payload = {
            "conv_id": task.conv_id,
            "pre_sidebar_ids": known_ids,
            "baseline_turn_count": task.baseline_turn_count,
            "baseline_last_text": task.baseline_last_text,
            # 驱动靠它找到提问气泡；太短会退化成必须全文一致，长提问就对不上
            "prompt_prefix": task.prompt[:PROMPT_PREFIX_CHARS],
        }
        waiting = {"ok": True, "generating": True, "has_new_turn": False}
        with self._ax_lock:
            # 等锁期间可能已被 steer 作废，此时再读到的就是别人的答案
            if task.superseded:
                return waiting
            res = self._run_driver("poll_reply", payload, POLL_TIMEOUT_SEC)
        self._note_side_effects(task, res)
        if not res.get("ok") or res.get("deferred_user_active"):
            return res
        found, matched = str(res.get("conv_id") or ""), res.get("prompt_matched")
        if task.conv_id:
            trusted = found == task.conv_id and matched is not False
        else:
            trusted = bool(found) and matched is True and self._adopt_new_conversation(task, found)
            if trusted and task.on_bus and self.gateway is not None:
                self.gateway.bus.set_message_conversation(task.msg_id, found)
        if not trusted:
            # 证明不了这段内容属于本次提问，就只当作还在等，绝不把正文交出去
            task.prompt_mismatches = 0 if res.get("generating") else task.prompt_mismatches + 1
            return waiting
        task.prompt_mismatches = 0
        # 多于一问一答说明用户已接着聊，这段对话就不再归 ShellKeep 清理
        if matched is True and _as_int(res.get("turn_count")) <= 2:
            self._claim_ownership(task)
        return res

    def _settle_task(self, task: _Task) -> None:
        """跟踪结束后的收尾：回写总线、更新账本、按需清理临时对话。"""
        if task.on_bus and self.gateway is not None and task.expect_reply:
            bus = self.gateway.bus
            if task.error_code:
                bus.update_delivery_state(task.msg_id, status="failed", error_code=task.error_code, error_detail=task.error_detail)
            elif task.reply_text:
                self._record_bus_reply(task)
        if task.superseded:
            # 对话已交给新的任务使用，账本状态与清理都由新任务负责
            return
        if task.conv_id:
            self._ledger_touch(task.conv_id, "completed", task.msg_id)
        if task.auto_gc and task.reply_text and task.conv_id and not task.error_code:
            res = self.gc_conversations(dry_run=False, keep_recent=0, conv_ids=[task.conv_id])
            task.gc_cleaned = task.conv_id in res["deleted"] or task.conv_id in res["missing"]
            self._note_side_effects(task, res)
        if self.gateway is not None:
            self.gateway._bump()

    def _record_bus_reply(self, task: _Task) -> None:
        caller = {"known": True, "verified": True, "owner_bus": "shellkeep", "endpoint_id": ENDPOINT_ID}
        while not self._stop.is_set():
            res = self.gateway.bus.record_reply(task.msg_id, task.reply_text, caller, reply_source="gemini_ax")
            # 恰好在此刻急停：回复已经拿到手，等恢复后再写入，不丢弃
            if res.get("code") != "BUS_HALTED":
                return
            self._stop.wait(1.0)

    def _log(self, level: str, title: str, detail: str) -> None:
        if self.gateway is not None:
            self.gateway._log(level, title, detail)

    # ---------- 直接提问与自检 ----------
    def ask_gemini(
        self,
        text: str,
        *,
        conv_id: str = "",
        action: str = "new",
        wait_sec: float = 90.0,
        auto_gc: bool = False,
        if_busy: str = "queue",
        caller_label: str = "ShellKeep",
    ) -> dict[str, Any]:
        """进程内直接提问（不经总线信箱），供自检使用；AI 终端的提问一律走网关的 ask_terminal。"""
        if self.gateway is not None and self.gateway.bus.is_halted():
            return self._refuse("BUS_HALTED", "AI 通信当前已暂停，请先恢复后再试。")
        deadline = time.monotonic() + max(0.0, float(wait_sec))
        msg_id = "g_" + secrets.token_hex(6)
        while True:
            sent = self.dispatch_message(
                msg_id=msg_id, text=text, conv_id=conv_id, action=action, auto_gc=auto_gc, caller_label=caller_label, on_bus=False
            )
            queueable = sent.get("code") in ("USER_TYPING", "TARGET_BUSY") and if_busy == "queue"
            if sent["ok"] or not queueable or time.monotonic() >= deadline or self._stop.wait(0.5):
                break
        if not sent["ok"]:
            return sent
        task: _Task = sent["task"]
        finished = task.done.wait(max(0.0, deadline - time.monotonic()))
        base = {
            "msg_id": msg_id,
            "conv_id": task.conv_id,
            "focus_preserved": task.focus_preserved,
            "clipboard_preserved": task.clipboard_preserved,
            "gc_cleaned": task.gc_cleaned,
        }
        if task.reply_text:
            return {**base, "ok": True, "replied": True, "reply_text": task.reply_text}
        if finished:
            return {**base, "ok": False, "code": task.error_code or "INTERRUPTED", "error": task.error_detail or "等待回复时被中断。"}
        return {**base, "ok": False, "code": "REPLY_TIMEOUT", "error": f"等了 {int(wait_sec)} 秒还没有收到 Gemini.app 的回复。"}

    def run_self_test(self) -> dict[str, Any]:
        """后台走一遍「提问 → 取回复 → 删除临时对话」，并核对没有抢焦点、没有动剪贴板。"""
        token = "SK_AX_PING_" + secrets.token_hex(4)
        started = time.monotonic()
        res = self.ask_gemini(text=f"请原样回复口令（不要多余解释）：{token}", action="new", wait_sec=45, auto_gc=True, caller_label="ShellKeep 自检")
        reply = str(res.get("reply_text") or "")
        focus_ok, clipboard_ok = bool(res.get("focus_preserved")), bool(res.get("clipboard_preserved"))
        gc_cleaned = bool(res.get("gc_cleaned"))
        problems: list[str] = []
        if not res.get("ok"):
            problems.append(str(res.get("error") or "没有收到回复。"))
        else:
            if token not in reply:
                problems.append("收到了回复，但内容不含自检口令。")
            if not focus_ok:
                problems.append("过程中抢走了当前窗口焦点。")
            if not clipboard_ok:
                problems.append("过程中改动了剪贴板。")
        message = "自检未通过：" + "".join(problems) if problems else "自检通过：Gemini.app 可以在后台收发消息。"
        if res.get("ok") and not gc_cleaned:
            message += "自检用的临时对话没有自动删除，可在 Gemini.app 里手动删除。"
        out = {
            "ok": not problems,
            "latency_ms": int((time.monotonic() - started) * 1000),
            "conv_id": str(res.get("conv_id") or ""),
            "reply_preview": reply.strip()[:160],
            "focus_preserved": focus_ok,
            "clipboard_preserved": clipboard_ok,
            "gc_cleaned": gc_cleaned,
            "message": message,
        }
        if problems:
            out.update(code=str(res.get("code") or "SELF_TEST_FAILED"), error=message)
        return out

    def shutdown(self) -> None:
        """后台服务退出时停止跟踪线程；未取回的回复会在下次启动时按「跟踪中断」结算。"""
        self._stop.set()
