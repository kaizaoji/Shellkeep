"""多 CLI 适配器注册表：统一抽象 Antigravity (agy) / Codex / Claude Code 的会话捕获、恢复与进程识别。"""

from __future__ import annotations

from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import shlex
import time
from typing import Any, Callable


UUID_RE = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")

AGENT_ORDER: tuple[str, ...] = ("agy", "codex", "claude", "copilot", "kimi", "deepseek", "pi")


def normalize_agent_id(raw: str | None) -> str:
    """将各种别名统一归一化为 agy / codex / claude / copilot / kimi / deepseek / pi。"""
    val = str(raw or "agy").strip().lower()
    if val in ("agy", "agy-cli", "antigravity", "agy-native"):
        return "agy"
    if val in ("codex", "codex-cli", "openai-codex"):
        return "codex"
    if val in ("claude", "claude-code", "anthropic"):
        return "claude"
    if val in ("copilot", "github", "github-copilot", "gh-copilot"):
        return "copilot"
    if val in ("kimi", "moonshot", "kimi-cli"):
        return "kimi"
    if val in ("deepseek", "deepseek-cli"):
        return "deepseek"
    if val in ("pi", "pi-cli", "pi-coding-agent"):
        return "pi"
    return "agy"


# 外部输入（MCP / HTTP 的 agent 参数）可接受的全部写法；不在表里的一律视为非法，绝不静默回退 agy
_STRICT_AGENT_ALIASES: dict[str, str] = {
    "agy": "agy", "agy-cli": "agy", "antigravity": "agy", "agy-native": "agy",
    "codex": "codex", "codex-cli": "codex", "openai-codex": "codex",
    "claude": "claude", "claude-code": "claude", "anthropic": "claude",
    "copilot": "copilot", "github": "copilot", "github-copilot": "copilot", "gh-copilot": "copilot",
    "kimi": "kimi", "moonshot": "kimi", "kimi-cli": "kimi",
    "deepseek": "deepseek", "deepseek-cli": "deepseek",
    "pi": "pi", "pi-cli": "pi", "pi-coding-agent": "pi",
}


def parse_strict_agent_id(raw: Any) -> str | None:
    """严格解析外部传入的工具名：只认已知工具名与显式别名；空值、非字符串或未知串返回 None。"""
    if not isinstance(raw, str):
        return None
    return _STRICT_AGENT_ALIASES.get(raw.strip().lower())


ACTIVITY_VALUES = ("idle", "generating", "thinking", "running_tool", "paused", "stalled_background", "unknown")
# 后台工具或未收尾步骤超过 5 分钟无任何输出/写入，视为挂起阈值（与暂时忙碌区分）
STALLED_ACTIVITY_SEC = 300.0
# 未收尾事件超过这么久仍无任何写入，可能卡在等待确认或进程已异常，不再冒充「运行中」
STALE_NONTERMINAL_SEC = 300.0
_TAIL_STEPS = (4096, 65536, 262144)

# 脱敏与副作用判定（绝不把命令原文写入快照、日志或 -i 进程参数）
_SECRET_REDACT_RES: tuple[re.Pattern[str], ...] = tuple(
    re.compile(p, re.IGNORECASE)
    for p in (
        r"\b(?:sk|pk|ak|rk|gho|ghp|ghu|ghs|ghr|glpat|xox[baprs]|AIza)[A-Za-z0-9_\-.]{8,}\b",
        r"\bBearer\s+[A-Za-z0-9_\-.~+/=]{8,}\b",
        r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}(?:\.[A-Za-z0-9_-]*)?\b",
        r"(?i)\b(?:api[_-]?key|token|secret|password|passwd|pwd|auth(?:orization)?|credential|cookie)\s*[:=]\s*['\"]?[^\s'\",;]{4,}",
        r"://[^/\s:@]+:[^/\s@]+@",
    )
)
_SIDE_EFFECT_KEYWORDS_RE = re.compile(
    r"(?i)(?:\b(?:deploy|push|publish|release|rm\s+-[a-z]*[rf]|delete|drop\s+table|truncate|migrate|install|overwrite|send|broadcast|reboot|shutdown|kill\s+-9)\b|"
    r"部署|推送|发布|删除|清空|迁移|覆盖安装|外发|群发|重启服务|重装)"
)


def sanitize_inflight_summary(raw: Any, limit: int = 60) -> str:
    """脱敏任务摘要：去换行/控制字符、抹除潜在密钥与 Token、限长 <=60 字。"""
    text = re.sub(r"[\x00-\x1f\x7f-\x9f]+", " ", str(raw or ""))
    text = re.sub(r"\s+", " ", text).strip()
    if not text:
        return ""
    for pat in _SECRET_REDACT_RES:
        text = pat.sub("[REDACTED]", text)
    text = re.sub(r"\s+", " ", text).strip()
    if len(text) > limit:
        return text[: max(1, limit - 1)].rstrip() + "…"
    return text


def detect_side_effect_hint(*texts: Any) -> bool:
    """仅做只读布尔判定是否涉及不可逆/有副作用操作，绝不向外暴露源文本。"""
    for item in texts:
        if item and _SIDE_EFFECT_KEYWORDS_RE.search(str(item)):
            return True
    return False


def make_empty_inflight_work() -> dict[str, Any]:
    return {
        "busy": False,
        "blocking_busy": False,
        "needs_resume": False,
        "uncertain": False,
        "generating": False,
        "has_side_effect": False,
        "tasks": [],
        "pending_steps": [],
        "timers": [],
        "subagents": [],
        "tool_children": [],
        "daemons": [],
        "max_done_planner_idx": 0,
        "has_post_done_activity": False,
        "reasons": [],
        "summary_text": "",
    }


def format_inflight_summary_text(info: dict[str, Any]) -> str:
    parts: list[str] = []
    if info.get("generating"):
        parts.append("正在生成")
    t_cnt = len(info.get("tasks") or [])
    if t_cnt:
        parts.append(f"后台任务 {t_cnt} 个")
    tm_cnt = len(info.get("timers") or [])
    if tm_cnt:
        parts.append(f"定时器 {tm_cnt} 个")
    sub_cnt = len(info.get("subagents") or [])
    if sub_cnt:
        parts.append(f"子代理 {sub_cnt} 个")
    ch_cnt = len(info.get("tool_children") or [])
    if ch_cnt and not t_cnt:
        parts.append(f"工具进程 {ch_cnt} 个")
    if info.get("uncertain") and not parts:
        parts.append("状态待确认（保守按忙）")
    return "、".join(parts)


def read_jsonl_tail(
    path: Path | str,
    max_bytes: int = 4096,
    predicate: Callable[[dict[str, Any]], bool] | None = None,
) -> list[dict[str, Any]]:
    """只 seek 到文件尾部读取最近若干条 JSONL 事件（绝不全量解析）。
    先读 4KB，再逐级放宽到 64KB / 256KB；停止条件：
    - 给了 predicate：窗口里出现至少一条满足 predicate 的有效业务事件，或已读到文件头 / 256KB 上限；
      （避免尾部一串 progress / token_count / CHECKPOINT 把前面一条很长的有效事件挤出窗口）
    - 没给 predicate：窗口里出现任意一条完整 JSON 对象，或已读到文件头。
    尾部切口处的半行、坏 UTF-8 一律丢弃。返回按文件顺序排列的 dict 列表。"""
    steps = [b for b in _TAIL_STEPS if b >= max_bytes] or [max_bytes]
    if steps[0] != max_bytes:
        steps.insert(0, max_bytes)
    events: list[dict[str, Any]] = []
    try:
        with open(path, "rb") as handle:
            handle.seek(0, os.SEEK_END)
            size = handle.tell()
            for limit in steps:
                start = max(0, size - limit)
                handle.seek(start)
                chunk = handle.read(size - start)
                lines = chunk.split(b"\n")
                if start > 0 and lines:
                    lines = lines[1:]
                events = []
                for raw in lines:
                    raw = raw.strip()
                    if not raw:
                        continue
                    try:
                        item = json.loads(raw.decode("utf-8", errors="ignore"))
                    except (ValueError, UnicodeDecodeError):
                        continue
                    if isinstance(item, dict):
                        events.append(item)
                if start == 0:
                    return events
                if predicate is None:
                    if events:
                        return events
                elif any(_safe_pred(predicate, ev) for ev in events):
                    return events
    except OSError:
        return []
    return events


def _safe_pred(predicate: Callable[[dict[str, Any]], bool], ev: dict[str, Any]) -> bool:
    try:
        return bool(predicate(ev))
    except Exception:
        return False


def make_activity(
    activity: str,
    *,
    idle_seconds: float | None = None,
    turn_finished: bool | None = None,
    signal: str = "",
) -> dict[str, Any]:
    act = activity if activity in ACTIVITY_VALUES else "unknown"
    return {
        "activity": act,
        "idle_seconds": round(float(idle_seconds), 1) if isinstance(idle_seconds, (int, float)) and idle_seconds >= 0 else None,
        "turn_finished": turn_finished,
        "signal": signal,
    }


def _latest_mtime(paths: list[Path]) -> float | None:
    best: float | None = None
    for path_item in paths:
        try:
            mt = path_item.stat().st_mtime
        except OSError:
            continue
        best = mt if best is None else max(best, mt)
    return best


@dataclass(frozen=True)
class AgentAdapter:
    """单个 AI CLI 的生命周期适配规范。"""

    agent_id: str
    display_name: str
    short_label: str
    magpie_agent: str
    wrap_cmd: str
    bin_name: str
    keychain_service: str = ""
    keychain_account: str = ""
    supports_resume: bool = True
    hot_switch_without_restart: bool = False

    def resolve_binary(self) -> str:
        raise NotImplementedError

    def matches_process(self, comm: str, args: str) -> bool:
        raise NotImplementedError

    def extract_cid_from_argv(self, argv: list[str]) -> str | None:
        raise NotImplementedError

    def parse_cid_from_lsof(self, lsof_output: str) -> str | None:
        raise NotImplementedError

    def session_watch_dir(self, cwd: str | None = None) -> Path | None:
        return None

    def fallback_cid_from_disk(
        self,
        cwd: str | None = None,
        started_after: float = 0.0,
        exclude_cids: set[str] | None = None,
    ) -> str | None:
        return None

    def rebuild_resume_argv(self, argv: list[str], conversation_id: str | None) -> list[str]:
        raise NotImplementedError

    def apply_preset_to_argv(
        self,
        argv: list[str],
        conversation_id: str | None,
        preset: dict[str, Any] | None,
    ) -> list[str]:
        raise NotImplementedError

    def format_resume_command(self, argv: list[str]) -> str:
        return " ".join([self.bin_name, *(shlex.quote(a) for a in argv)])

    def detect_activity(self, conversation_id: str | None, active_window_sec: float = 5.0) -> str:
        return "idle"

    def _tail_activity(self, conversation_id: str, now: float) -> dict[str, Any] | None:
        """子类按各自会话日志尾部语义判定；返回 None 表示没有可用日志，回退到文件修改时间。"""
        return None

    def inspect_inflight_work(
        self,
        conversation_id: str | None,
        *,
        child_pid: int | None = None,
        state: str = "running",
        proc_graph: dict[int, tuple[int, str, int]] | None = None,
        bypass_cache: bool = False,
        summary_row: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """统一在途工作探测（基类默认实现，AgyAdapter 覆写完整 4 路信号融合）。"""
        info = make_empty_inflight_work()
        if str(state or "running") != "running":
            return info
        now = time.time()
        detail = None
        if conversation_id:
            try:
                detail = self._tail_activity(conversation_id, now)
            except Exception:
                detail = None
        if detail is not None:
            act = str(detail.get("activity") or "idle")
            if act in ("generating", "thinking", "running_tool") or detail.get("turn_finished") is False:
                info["generating"] = True
                info["reasons"].append(act)
        elif conversation_id and self.detect_activity(conversation_id, active_window_sec=5.0) == "generating":
            info["generating"] = True
            info["reasons"].append("generating")
        if child_pid:
            try:
                from .. import engine as _engine

                children_meta = _engine.list_active_tool_children_meta(int(child_pid), proc_graph=proc_graph)
                if children_meta:
                    info["tool_children"] = children_meta
                    info["reasons"].append("tool_child")
            except Exception:
                pass
        info["blocking_busy"] = bool(info["generating"] or info["tasks"] or info["subagents"] or info["tool_children"] or info["uncertain"])
        info["needs_resume"] = bool(info["blocking_busy"] or info["timers"])
        info["busy"] = info["needs_resume"]
        info["summary_text"] = format_inflight_summary_text(info)
        return info

    def detect_activity_detail(
        self,
        conversation_id: str | None,
        child_pid: int | None = None,
        state: str = "running",
        proc_graph: dict[int, tuple[int, str, int]] | None = None,
        bypass_cache: bool = False,
    ) -> dict[str, Any]:
        """多信号状态机：受管状态 → 在途后台任务/子代理/工具子进程 → 会话日志尾部语义 → 文件修改时间兜底。"""
        st = str(state or "running")
        if st != "running":
            if st in ("paused", "pausing"):
                return make_activity("paused", signal=f"state:{st}")
            # 暂停失败是独立的失败态，不冒充「已暂停」；界面按 state=stop_failed 显示「暂停失败」
            if st == "stop_failed":
                return make_activity("unknown", turn_finished=None, signal="state:stop_failed")
            return make_activity("unknown", signal=f"state:{st}")
        now = time.time()
        detail: dict[str, Any] | None = None
        if conversation_id:
            try:
                detail = self._tail_activity(conversation_id, now)
            except Exception:
                detail = None
        inflight: dict[str, Any] | None = None
        if self.agent_id == "agy":
            try:
                inflight = self.inspect_inflight_work(
                    conversation_id,
                    child_pid=child_pid,
                    state=st,
                    proc_graph=proc_graph,
                    bypass_cache=bypass_cache,
                )
            except Exception:
                inflight = None
            if inflight and inflight.get("blocking_busy"):
                idle_hint = detail.get("idle_seconds") if isinstance(detail, dict) else None
                base_act = str(detail.get("activity") or "") if isinstance(detail, dict) else ""
                if base_act in ("running_tool", "thinking"):
                    out_act = base_act
                    sig = str(detail.get("signal") or "agy_inflight_work")
                elif inflight.get("tasks") or inflight.get("subagents") or inflight.get("pending_steps"):
                    out_act = "running_tool"
                    sig = "agy_inflight_work"
                elif inflight.get("tool_children"):
                    out_act = "running_tool"
                    sig = "tool_child"
                else:
                    out_act = "generating"
                    sig = "agy_inflight_generating"
                res = make_activity(out_act, idle_seconds=idle_hint, turn_finished=False, signal=sig)
                res["inflight"] = inflight
                # 保留前台回合自身的结论：切号看整体忙碌，投递消息只看前台是否已结束
                res["foreground"] = dict(detail) if isinstance(detail, dict) else {}
                return res
        # 非 agy 平台：若会话日志已正面确认本轮结束（turn_finished=True）且静默 >=15 秒，残留子进程多为常驻服务
        turn_clearly_done = bool(
            self.agent_id != "agy"
            and detail is not None
            and detail.get("turn_finished") is True
            and isinstance(detail.get("idle_seconds"), (int, float))
            and float(detail["idle_seconds"]) >= 15.0
        )
        if child_pid and not turn_clearly_done and self.agent_id != "agy":
            try:
                from .. import engine as _engine

                if _engine.has_active_tool_children(int(child_pid), proc_graph=proc_graph):
                    idle_hint = detail.get("idle_seconds") if isinstance(detail, dict) else None
                    return make_activity("running_tool", idle_seconds=idle_hint, turn_finished=False, signal="tool_child")
            except Exception:
                pass
        if not conversation_id:
            out = make_activity("unknown", signal="no_conversation")
            if inflight is not None:
                out["inflight"] = inflight
            return out
        if detail is not None:
            if inflight is not None:
                detail["inflight"] = inflight
            return detail
        legacy = self.detect_activity(conversation_id)
        out = make_activity("generating" if legacy == "generating" else "idle", signal="mtime")
        if inflight is not None:
            out["inflight"] = inflight
        return out

    def to_meta_dict(self) -> dict[str, Any]:
        return {
            "id": self.agent_id,
            "display_name": self.display_name,
            "short_label": self.short_label,
            "magpie_agent": self.magpie_agent,
            "wrap_cmd": self.wrap_cmd,
            "bin_name": self.bin_name,
            "hot_switch_without_restart": self.hot_switch_without_restart,
        }


_ADAPTER_INSTANCES: dict[str, AgentAdapter] = {}


def _instantiate_adapter(ag: str) -> AgentAdapter:
    if ag == "agy":
        from .agy import AgyAdapter
        return AgyAdapter()
    if ag == "codex":
        from .codex import CodexAdapter
        return CodexAdapter()
    if ag == "claude":
        from .claude import ClaudeAdapter
        return ClaudeAdapter()
    from .extra import CopilotAdapter, DeepSeekAdapter, KimiAdapter, PiAdapter
    if ag == "copilot":
        return CopilotAdapter()
    if ag == "kimi":
        return KimiAdapter()
    if ag == "pi":
        return PiAdapter()
    return DeepSeekAdapter()


class _LazyAdaptersDict(dict[str, AgentAdapter]):
    """按需懒加载单平台适配器（使 `*-wrap` 进程无需导入其余 5 个平台模块），同时完整保持 `ADAPTERS[k]` 兼容。"""

    def _ensure_all(self) -> None:
        for ag in AGENT_ORDER:
            _ = self[ag]

    def __getitem__(self, key: str) -> AgentAdapter:
        ag = normalize_agent_id(key)
        inst = _ADAPTER_INSTANCES.get(ag)
        if inst is None:
            inst = _instantiate_adapter(ag)
            _ADAPTER_INSTANCES[ag] = inst
            super().__setitem__(ag, inst)
        return inst

    def __contains__(self, key: object) -> bool:
        return isinstance(key, str) and normalize_agent_id(key) in AGENT_ORDER

    def __iter__(self):
        return iter(AGENT_ORDER)

    def __len__(self) -> int:
        return len(AGENT_ORDER)

    def keys(self):  # type: ignore[override]
        self._ensure_all()
        return super().keys()

    def values(self):  # type: ignore[override]
        self._ensure_all()
        return super().values()

    def items(self):  # type: ignore[override]
        self._ensure_all()
        return super().items()

    def get(self, key: str, default: Any = None) -> Any:  # type: ignore[override]
        if not isinstance(key, str) or key.strip().lower() not in AGENT_ORDER and normalize_agent_id(key) != key.strip().lower():
            # 若传入未知键且 normalize 回落到默认 agy，先校验是否真属于已知别名
            raw = str(key or "").strip().lower()
            if raw not in _STRICT_AGENT_ALIASES:
                return default
        try:
            return self[key]
        except Exception:
            return default


ADAPTERS: dict[str, AgentAdapter] = _LazyAdaptersDict()


def __getattr__(name: str) -> Any:
    if name == "AgyAdapter":
        from .agy import AgyAdapter
        return AgyAdapter
    if name == "CodexAdapter":
        from .codex import CodexAdapter
        return CodexAdapter
    if name == "ClaudeAdapter":
        from .claude import ClaudeAdapter
        return ClaudeAdapter
    if name in ("CopilotAdapter", "KimiAdapter", "DeepSeekAdapter", "PiAdapter"):
        from . import extra
        return getattr(extra, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def get_adapter(agent: str | None = "agy") -> AgentAdapter:
    return ADAPTERS[normalize_agent_id(agent)]


def list_adapters() -> list[AgentAdapter]:
    return [ADAPTERS[k] for k in AGENT_ORDER]
