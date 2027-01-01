"""Antigravity CLI (agy) 适配器。"""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import threading
import time
from typing import Any

from . import (
    STALLED_ACTIVITY_SEC,
    STALE_NONTERMINAL_SEC,
    AgentAdapter,
    UUID_RE,
    _latest_mtime,
    detect_side_effect_hint,
    format_inflight_summary_text,
    make_activity,
    make_empty_inflight_work,
    read_jsonl_tail,
    sanitize_inflight_summary,
)

HOME = Path.home()
AGY_CLI_HOME = HOME / ".gemini" / "antigravity-cli"

_AGY_DB_INFLIGHT_CACHE_LOCK = threading.Lock()
_AGY_DB_INFLIGHT_CACHE: dict[str, tuple[tuple[int, int, int, int], dict[str, Any]]] = {}
_AGY_SUMMARY_CACHE_LOCK = threading.Lock()
_AGY_SUMMARY_CACHE_KEY: tuple[str, int, int, int, int] = ("", 0, 0, 0, 0)
_AGY_SUMMARY_CACHE_VAL: dict[str, dict[str, Any]] = {}
_JSON_OBJ_START_RE = re.compile(r"\{")


def clear_agy_inflight_cache() -> None:
    """清空 AGY 在途扫描 mtime 缓存（供测试隔离或强制刷新使用）。"""
    global _AGY_SUMMARY_CACHE_KEY, _AGY_SUMMARY_CACHE_VAL
    with _AGY_DB_INFLIGHT_CACHE_LOCK:
        _AGY_DB_INFLIGHT_CACHE.clear()
    with _AGY_SUMMARY_CACHE_LOCK:
        _AGY_SUMMARY_CACHE_KEY = ("", 0, 0, 0, 0)
        _AGY_SUMMARY_CACHE_VAL = {}


def _stat_sig(path: Path) -> tuple[int, int]:
    try:
        st = path.stat()
        return int(st.st_mtime_ns), int(st.st_size)
    except OSError:
        return 0, 0


def _extract_first_json_dict(text: str) -> dict[str, Any]:
    """从 agy SQLite step_payload（含 protobuf 头 + JSON args）中稳健抽取首个 JSON 对象。"""
    dec = json.JSONDecoder()
    for m in _JSON_OBJ_START_RE.finditer(text):
        try:
            obj, _ = dec.raw_decode(text, m.start())
            if isinstance(obj, dict):
                return obj
        except ValueError:
            continue
    return {}


def _parse_iso_ts(raw: str) -> float | None:
    s = str(raw or "").strip()
    if not s or s.startswith("0001-"):
        return None
    try:
        from datetime import datetime

        return datetime.fromisoformat(s.replace("Z", "+00:00").replace(" ", "T")).timestamp()
    except Exception:
        return None


def _query_agy_summaries_snapshot(*, bypass_cache: bool = False) -> dict[str, dict[str, Any]]:
    """单次只读批量加载 conversation_summaries.db（按文件 mtime+size 缓存，不逐终端重复打开）。"""
    global _AGY_SUMMARY_CACHE_KEY, _AGY_SUMMARY_CACHE_VAL
    cs_db = AGY_CLI_HOME / "conversation_summaries.db"
    if not cs_db.is_file():
        return {}
    wal = AGY_CLI_HOME / "conversation_summaries.db-wal"
    sig = (str(cs_db), *_stat_sig(cs_db), *_stat_sig(wal))
    if not bypass_cache:
        with _AGY_SUMMARY_CACHE_LOCK:
            if sig == _AGY_SUMMARY_CACHE_KEY and _AGY_SUMMARY_CACHE_VAL:
                return _AGY_SUMMARY_CACHE_VAL
    out: dict[str, dict[str, Any]] = {}
    children_by_parent: dict[str, list[dict[str, Any]]] = {}
    try:
        con = sqlite3.connect(f"file:{cs_db}?mode=ro", uri=True, timeout=0.35)
        try:
            rows = con.execute(
                """
                SELECT conversation_id, status, not_fully_idle, killed, has_waiting_steps,
                       parent_conversation_id, spawner_conversation_id, agent_name, last_modified_time
                FROM conversation_summaries
                WHERE not_fully_idle != 0
                   OR has_waiting_steps != 0
                   OR (status != '' AND status != 'CASCADE_RUN_STATUS_IDLE')
                   OR (parent_conversation_id != '' AND killed = 0)
                   OR (spawner_conversation_id != '' AND killed = 0)
                """
            ).fetchall()
        finally:
            con.close()
    except sqlite3.Error:
        return {}
    for row in rows:
        cid = str(row[0] or "").strip()
        if not cid:
            continue
        rec = {
            "conversation_id": cid,
            "status": str(row[1] or ""),
            "not_fully_idle": bool(row[2]),
            "killed": bool(row[3]),
            "has_waiting_steps": bool(row[4]),
            "parent_conversation_id": str(row[5] or "").strip(),
            "spawner_conversation_id": str(row[6] or "").strip(),
            "agent_name": sanitize_inflight_summary(row[7] or "", 36),
            "last_modified_ts": _parse_iso_ts(str(row[8] or "")),
            "active_subagents": [],
        }
        out[cid] = rec
        if not rec["killed"] and (rec["not_fully_idle"] or rec["status"] == "CASCADE_RUN_STATUS_RUNNING"):
            for p_cid in {rec["parent_conversation_id"], rec["spawner_conversation_id"]}:
                if p_cid:
                    children_by_parent.setdefault(p_cid, []).append(rec)
    for p_cid, kids in children_by_parent.items():
        holder = out.setdefault(
            p_cid,
            {
                "conversation_id": p_cid,
                "status": "CASCADE_RUN_STATUS_IDLE",
                "not_fully_idle": False,
                "killed": False,
                "has_waiting_steps": False,
                "parent_conversation_id": "",
                "spawner_conversation_id": "",
                "agent_name": "",
                "last_modified_ts": None,
                "active_subagents": [],
            },
        )
        holder["active_subagents"] = kids
    with _AGY_SUMMARY_CACHE_LOCK:
        _AGY_SUMMARY_CACHE_KEY = sig
        _AGY_SUMMARY_CACHE_VAL = out
    return out


def _read_agy_db_running_steps(conversation_id: str, *, bypass_cache: bool = False) -> tuple[bool, dict[str, Any]]:
    """只读查询单个会话 SQLite 的未结束步骤（status IN (1, 2)），按 db+wal mtime/size 缓存。
    返回 `(ok, parsed)`；ok=False 表示文件存在但读取/锁超时失败（调用方应按 fail-closed 判忙）。"""
    db_path = AGY_CLI_HOME / "conversations" / f"{conversation_id}.db"
    if not db_path.is_file():
        return True, {"tasks": [], "timers": [], "subagents": [], "daemons": [], "generating": False, "has_side_effect": False}
    wal_path = AGY_CLI_HOME / "conversations" / f"{conversation_id}.db-wal"
    sig = (*_stat_sig(db_path), *_stat_sig(wal_path))
    cache_key = str(db_path)
    if not bypass_cache:
        with _AGY_DB_INFLIGHT_CACHE_LOCK:
            hit = _AGY_DB_INFLIGHT_CACHE.get(cache_key)
            if hit is not None and hit[0] == sig:
                return True, hit[1]
    try:
        con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=0.35)
        try:
            rows = con.execute(
                "SELECT idx, step_type, status, step_payload FROM steps WHERE status IN (1, 2) ORDER BY idx ASC LIMIT 64"
            ).fetchall()
        finally:
            con.close()
    except sqlite3.Error:
        return False, {"tasks": [], "timers": [], "subagents": [], "daemons": [], "generating": False, "has_side_effect": False}

    tasks: list[dict[str, Any]] = []
    timers: list[dict[str, Any]] = []
    subagents: list[dict[str, Any]] = []
    daemons: list[dict[str, Any]] = []
    generating = False
    has_side_effect = False

    for idx, stype, status, payload in rows:
        raw_txt = (payload or b"").decode("utf-8", errors="ignore")
        args_obj = _extract_first_json_dict(raw_txt)
        is_daemon = bool(args_obj.get("IsDaemon") is True)
        # 先取 JSON 参数之前的工具名段（避免 CommandLine / Prompt 内容里的子串误伤分类）
        brace_pos = raw_txt.find("{")
        header_txt = raw_txt[:brace_pos] if brace_pos >= 0 else raw_txt[:160]
        # 绝不从 CommandLine / Prompt 抽取摘要（防密钥泄露）；只用 toolSummary / 时长 / 角色名
        # 1) 优先按结构化字段判定命令行任务（防止 CommandLine 含 swarm/invoke_subagent 丢掉副作用或 IsDaemon 标记）
        if "CommandLine" in args_obj or ("run_command" in header_txt and "toolSummary" in args_obj):
            summary_clean = sanitize_inflight_summary(args_obj.get("toolSummary") or "", 60) or "后台命令任务"
            # 副作用标记只在内存里做布尔扫描，绝不输出 CommandLine 原文
            se_flag = detect_side_effect_hint(args_obj.get("toolSummary"), args_obj.get("CommandLine"))
            item = {
                "id": f"task-{idx}",
                "kind": "background_task",
                "summary": summary_clean,
                "is_daemon": is_daemon,
                "has_side_effect": se_flag,
            }
            if is_daemon:
                daemons.append(item)
            else:
                tasks.append(item)
                if se_flag:
                    has_side_effect = True
            continue
        # 2) 结构化字段判定定时器（schedule）
        if ("DurationSeconds" in args_obj or "CronExpression" in args_obj) or ("schedule" in header_txt and "Prompt" in args_obj):
            dur = args_obj.get("DurationSeconds")
            cron = sanitize_inflight_summary(args_obj.get("CronExpression") or "", 24)
            label = f"定时 {dur}s" if dur else (f"周期 {cron}" if cron else "定时提醒")
            item = {"id": f"task-{idx}", "kind": "timer", "summary": label, "is_daemon": is_daemon}
            if is_daemon:
                daemons.append(item)
            else:
                timers.append(item)
            continue
        # 3) 结构化字段或工具头判定子代理（invoke_subagent / swarm）
        is_subagent_step = (
            ("TypeName" in args_obj and "Prompt" in args_obj)
            or (str(args_obj.get("action") or "") in ("add", "model", "status", "kill") and ("brief" in args_obj or "swarm" in header_txt))
            or ("invoke_subagent" in header_txt)
            or (bool(re.search(r"\bswarm\b", header_txt)))
        )
        if is_subagent_step:
            role_s = sanitize_inflight_summary(args_obj.get("Role") or args_obj.get("TypeName") or "子代理任务", 40)
            subagents.append({"id": f"task-{idx}", "kind": "subagent", "summary": role_s or "子代理任务"})
            continue
        if "run_command" in header_txt or "toolSummary" in args_obj:
            summary_clean = sanitize_inflight_summary(args_obj.get("toolSummary") or "", 60) or "后台命令任务"
            se_flag = detect_side_effect_hint(args_obj.get("toolSummary"), args_obj.get("CommandLine"))
            item = {
                "id": f"task-{idx}",
                "kind": "background_task",
                "summary": summary_clean,
                "is_daemon": is_daemon,
                "has_side_effect": se_flag,
            }
            if is_daemon:
                daemons.append(item)
            else:
                tasks.append(item)
                if se_flag:
                    has_side_effect = True
            continue
        if int(stype or 0) == 15:
            generating = True
            continue
        # 其他未完成工具步骤（如 call_mcp_tool / edit_file / write_file）保守按后台任务处理，且不泄露参数正文
        tool_tag = "工具调用"
        for cand_tool in ("call_mcp_tool", "edit_file", "write_file", "run_workflow", "manage_task"):
            if cand_tool in header_txt or cand_tool in raw_txt[:200]:
                tool_tag = cand_tool
                break
        se_other = tool_tag in ("write_file", "edit_file", "call_mcp_tool") and detect_side_effect_hint(raw_txt[:400])
        tasks.append({"id": f"task-{idx}", "kind": "tool", "summary": tool_tag, "is_daemon": False, "has_side_effect": se_other})
        if se_other:
            has_side_effect = True

    parsed = {
        "tasks": tasks,
        "timers": timers,
        "subagents": subagents,
        "daemons": daemons,
        "generating": generating,
        "has_side_effect": has_side_effect,
    }
    with _AGY_DB_INFLIGHT_CACHE_LOCK:
        if len(_AGY_DB_INFLIGHT_CACHE) > 256:
            _AGY_DB_INFLIGHT_CACHE.clear()
        _AGY_DB_INFLIGHT_CACHE[cache_key] = (sig, parsed)
    return True, parsed


def read_agy_db_max_step_idx(conversation_id: str | None) -> int:
    """只读读取会话 DB 当前最大 steps.idx，用作暂停前基线（不存在或读取失败返回 0）。"""
    cid = str(conversation_id or "").strip()
    if not cid:
        return 0
    db_path = AGY_CLI_HOME / "conversations" / f"{cid}.db"
    if not db_path.is_file():
        return 0
    try:
        con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=0.35)
        try:
            row = con.execute("SELECT COALESCE(MAX(idx), 0) FROM steps").fetchone()
            return int(row[0] or 0) if row else 0
        finally:
            con.close()
    except sqlite3.Error:
        return 0


def verify_agy_continue_started(
    conversation_id: str | None,
    pre_pause_max_step_idx: int,
    batch_markers: tuple[str, ...],
) -> bool:
    """严格核实 AGY 续跑是否真正开工（零 WAL/启动写入误报）：
    必须同时满足：
    1) 在 `idx > pre_pause_max_step_idx` 之后出现 `step_type == 14`（USER_INPUT）且负载含本批次标记；
    2) 在该 USER_INPUT 之后已出现至少一条模型/工具步骤（`step_type IN (15, 132)`）。
    SYSTEM_MESSAGE(101)、.db-wal 启动写入、conversation_summaries 时间变化一律不算开工。"""
    cid = str(conversation_id or "").strip()
    markers = tuple(m for m in (batch_markers or ()) if m)
    if not cid or not markers:
        return False
    base_idx = max(0, int(pre_pause_max_step_idx or 0))
    db_path = AGY_CLI_HOME / "conversations" / f"{cid}.db"
    if db_path.is_file():
        try:
            con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=0.35)
            try:
                rows = con.execute(
                    "SELECT idx, step_type, step_payload FROM steps WHERE idx > ? ORDER BY idx ASC LIMIT 128",
                    (base_idx,),
                ).fetchall()
            finally:
                con.close()
        except sqlite3.Error:
            return False
        matched_user_idx: int | None = None
        for idx_i, stype_i, payload_b in rows:
            st_int = int(stype_i or 0)
            if matched_user_idx is None:
                if st_int == 14:
                    txt = (payload_b or b"").decode("utf-8", errors="ignore")
                    if any(m in txt for m in markers):
                        matched_user_idx = int(idx_i)
            else:
                if int(idx_i) > matched_user_idx and st_int in (15, 132):
                    return True
        return False

    # 无 SQLite DB 时的纯 transcript 严格兜底（同样要求 > base_idx、带批次标记的 USER_INPUT + 后续 PLANNER_RESPONSE）
    t_path = AGY_CLI_HOME / "brain" / cid / ".system_generated" / "logs" / "transcript.jsonl"
    if not t_path.is_file():
        return False
    tail_rows = read_jsonl_tail(t_path, max_bytes=131072)
    matched_t_idx: int | None = None
    for pos, row in enumerate(tail_rows):
        if not isinstance(row, dict):
            continue
        rtype = str(row.get("type") or "").upper()
        sidx = int(row.get("step_index") or 0)
        if sidx and sidx <= base_idx:
            continue
        if matched_t_idx is None:
            if rtype == "USER_INPUT":
                blob = str(row.get("content") or row.get("text") or "")
                if any(m in blob for m in markers):
                    matched_t_idx = pos
        else:
            if pos > matched_t_idx and rtype == "PLANNER_RESPONSE":
                return True
    return False


class AgyAdapter(AgentAdapter):
    def __init__(self) -> None:
        super().__init__(
            agent_id="agy",
            display_name="Antigravity (agy)",
            short_label="AGY",
            magpie_agent="agy-cli",
            wrap_cmd="agy-wrap",
            bin_name="agy",
            keychain_service="gemini",
            keychain_account="antigravity",
        )

    def resolve_binary(self) -> str:
        env_bin = os.environ.get("AGY_BIN")
        if env_bin:
            p = Path(env_bin).expanduser()
            if p.is_file():
                return str(p.resolve())
        for candidate in (
            shutil.which("agy"),
            str(HOME / ".local/bin/agy"),
            str(HOME / ".gemini/antigravity-cli/bin/agy"),
        ):
            if candidate and Path(candidate).exists():
                return str(Path(candidate).resolve())
        raise FileNotFoundError("未找到 agy 命令，请确认已安装 Antigravity CLI 并在 PATH 中。")

    @staticmethod
    def _first_positional_subcmd(tokens: list[str]) -> str:
        val_flags = {
            "--model", "-m", "--mode", "--effort", "--conversation", "--resume", "-r",
            "--add-dir", "--config", "-c", "--profile", "-p",
        }
        idx = 0
        while idx < len(tokens):
            tok = tokens[idx]
            if tok == "--":
                return tokens[idx + 1] if idx + 1 < len(tokens) else ""
            if tok in val_flags:
                idx += 2
                continue
            if tok.startswith("-"):
                idx += 1
                continue
            return tok
        return ""

    def matches_process(self, comm: str, args: str) -> bool:
        comm_name = Path(comm).name
        parts = args.split()
        first_name = Path(parts[0]).name if parts else ""
        if comm_name == "agy-wrap" or first_name == "agy-wrap":
            return False
        if not (comm_name == "agy" or first_name == "agy"):
            return False
        rest = parts[1:]
        if any(f in rest for f in ("-p", "--print", "--version", "-v", "-V", "--help", "-h")):
            return False
        subcmd = self._first_positional_subcmd(rest)
        if subcmd in ("usage", "acp", "auth", "login", "logout", "status", "config", "update", "upgrade", "help"):
            return False
        return True

    def extract_cid_from_argv(self, argv: list[str]) -> str | None:
        idx = 0
        while idx < len(argv):
            arg = argv[idx]
            if arg in ("--conversation", "--resume", "-r") and idx + 1 < len(argv):
                cand = str(argv[idx + 1]).strip()
                if cand and cand.lower() not in ("{id}", "{uuid}", "<id>", "<uuid>") and not any(c in cand for c in "{}<> "):
                    return cand
            for prefix in ("--conversation=", "--resume="):
                if arg.startswith(prefix):
                    cand = arg.split("=", 1)[1].strip()
                    if cand and cand.lower() not in ("{id}", "{uuid}", "<id>", "<uuid>") and not any(c in cand for c in "{}<> "):
                        return cand
            idx += 1
        return None

    def parse_cid_from_lsof(self, lsof_output: str) -> str | None:
        presence_cids: list[str] = []
        db_cids: list[str] = []
        for line in lsof_output.splitlines():
            if not line.startswith("n"):
                continue
            path_str = line[1:]
            if "/presence/" in path_str and path_str.endswith(".lock"):
                match = UUID_RE.search(Path(path_str).name)
                if match:
                    presence_cids.append(match.group(0))
            elif "/conversations/" in path_str and (".db" in path_str):
                match = UUID_RE.search(Path(path_str).name)
                if match:
                    db_cids.append(match.group(0))
        if presence_cids:
            return presence_cids[-1]
        if db_cids:
            return db_cids[-1]
        return None

    def session_watch_dir(self, cwd: str | None = None) -> Path | None:
        presence_dir = AGY_CLI_HOME / "presence"
        if presence_dir.is_dir():
            return presence_dir
        return AGY_CLI_HOME if AGY_CLI_HOME.is_dir() else None

    def fallback_cid_from_disk(
        self,
        cwd: str | None = None,
        started_after: float = 0.0,
        exclude_cids: set[str] | None = None,
    ) -> str | None:
        """AGY 死后唯一时间窗兜底：仅当 `started_after > 0`、排除存活会话与子智能体（`parent_references` 非空）后
        恰好命中唯一 1 个顶层会话 `.db` 时才返回，彻底杜绝多窗口串号与子智能体误识别。
        """
        if started_after <= 0:
            return None
        conv_dir = AGY_CLI_HOME / "conversations"
        if not conv_dir.is_dir():
            return None
        excluded = {str(x).strip().lower() for x in (exclude_cids or set()) if x}
        candidates: list[tuple[float, Path, str]] = []
        try:
            for fp in conv_dir.glob("*.db"):
                m = UUID_RE.fullmatch(fp.stem)
                if not m:
                    continue
                cid = m.group(0).lower()
                if cid in excluded:
                    continue
                try:
                    st = fp.stat()
                except OSError:
                    continue
                birth = float(getattr(st, "st_birthtime", 0.0) or st.st_ctime or st.st_mtime)
                # 仅接受在该终端启动后新建（或首次落盘）的顶层会话文件
                if st.st_mtime < started_after - 2.0 or birth < started_after - 5.0:
                    continue
                candidates.append((st.st_mtime, fp, cid))
        except OSError:
            return None
        if not candidates:
            return None
        top_level_cids: list[str] = []
        for _, fp, cid in sorted(candidates, key=lambda item: item[0], reverse=True)[:8]:
            is_subagent = False
            try:
                conn = sqlite3.connect(f"file:{fp}?mode=ro", uri=True, timeout=0.4)
                try:
                    row = conn.execute("SELECT 1 FROM parent_references LIMIT 1").fetchone()
                    if row is not None:
                        is_subagent = True
                finally:
                    conn.close()
            except sqlite3.Error:
                pass
            if not is_subagent:
                top_level_cids.append(cid)
        if len(top_level_cids) == 1:
            return top_level_cids[0]
        return None

    def rebuild_resume_argv(self, argv: list[str], conversation_id: str | None) -> list[str]:
        cleaned: list[str] = []
        idx = 0
        while idx < len(argv):
            arg = argv[idx]
            if arg in ("--conversation", "--resume", "-r"):
                idx += 2
                continue
            if arg.startswith("--conversation=") or arg.startswith("--resume="):
                idx += 1
                continue
            if arg in ("--continue", "-c"):
                idx += 1
                continue
            cleaned.append(arg)
            idx += 1
        if conversation_id:
            return ["--conversation", conversation_id, *cleaned]
        return ["--continue", *cleaned]

    def apply_preset_to_argv(
        self,
        argv: list[str],
        conversation_id: str | None,
        preset: dict[str, Any] | None,
    ) -> list[str]:
        base = self.rebuild_resume_argv(argv, conversation_id)
        if not preset or preset.get("preserve_original"):
            return base

        # 剥离原有权限相关参数，保留 --conversation / --model / --effort / --add-dir 等非权限参数
        kept: list[str] = []
        idx = 0
        while idx < len(base):
            arg = base[idx]
            if arg == "--mode":
                idx += 2
                continue
            if arg.startswith("--mode="):
                idx += 1
                continue
            if arg in ("--sandbox", "--dangerously-skip-permissions"):
                idx += 1
                continue
            kept.append(arg)
            idx += 1

        preset_flags = [str(f) for f in (preset.get("flags") or []) if str(f).strip()]
        return [*kept, *preset_flags]

    def detect_activity(self, conversation_id: str | None, active_window_sec: float = 5.0) -> str:
        if not conversation_id:
            return "idle"
        now = time.time()
        candidates = (
            AGY_CLI_HOME / "conversations" / f"{conversation_id}.db-wal",
            AGY_CLI_HOME / "conversations" / f"{conversation_id}.db",
            AGY_CLI_HOME / "brain" / conversation_id / ".system_generated" / "logs" / "transcript.jsonl",
        )
        for path in candidates:
            try:
                if path.exists():
                    st = path.stat()
                    # 只读连接 WAL 模式 SQLite 会在原无 -wal 时创建 0 字节 -wal，不能将其当作正在生成
                    if path.name.endswith("-wal") and st.st_size <= 0:
                        continue
                    age = now - st.st_mtime
                    if 0 <= age <= active_window_sec:
                        return "generating"
            except OSError:
                continue
        return "idle"

    def _tail_activity(self, conversation_id: str, now: float) -> dict[str, Any] | None:
        transcript = AGY_CLI_HOME / "brain" / conversation_id / ".system_generated" / "logs" / "transcript.jsonl"
        wal = AGY_CLI_HOME / "conversations" / f"{conversation_id}.db-wal"
        if not transcript.exists():
            return None
        wal_mt: float | None = None
        try:
            if wal.exists():
                wal_st = wal.stat()
                if wal_st.st_size > 0:
                    wal_mt = wal_st.st_mtime
        except OSError:
            wal_mt = None
        last_write = _latest_mtime([transcript])
        if wal_mt is not None and (last_write is None or wal_mt > last_write):
            last_write = wal_mt
        idle = (now - last_write) if last_write is not None else None
        wal_recent = wal_mt is not None and 0 <= (now - wal_mt) <= 5.0
        def _is_business(e: dict[str, Any]) -> bool:
            return str(e.get("type") or "") not in ("SYSTEM_MESSAGE", "CHECKPOINT")

        events = [e for e in read_jsonl_tail(transcript, predicate=_is_business) if _is_business(e)]
        if not events:
            return None
        last = events[-1]
        ev_type = str(last.get("type") or "")
        status = str(last.get("status") or "").upper()
        has_tools = bool(last.get("tool_calls"))
        finished = (
            (ev_type == "PLANNER_RESPONSE" and status == "DONE" and not has_tools)
            or (status == "CANCELED")
        )
        if finished:
            if wal_recent:
                # 本轮已收尾但数据库仍在写：多半是新一轮刚开始，保守判为生成中
                return make_activity("generating", idle_seconds=idle, turn_finished=False, signal="agy_wal_after_done")
            return make_activity("idle", idle_seconds=idle, turn_finished=True, signal="agy_planner_done")
        if idle is not None and idle > min(STALLED_ACTIVITY_SEC, STALE_NONTERMINAL_SEC) and not wal_recent:
            sig_stale = (
                "agy_unclosed_tool_calls"
                if ((ev_type == "PLANNER_RESPONSE" and has_tools) or (ev_type == "GENERIC" and status == "RUNNING"))
                else "agy_stale_nonterminal"
            )
            return make_activity("unknown", idle_seconds=idle, turn_finished=False, signal=sig_stale)
        if ev_type == "GENERIC" and status == "RUNNING":
            return make_activity("running_tool", idle_seconds=idle, turn_finished=False, signal="agy_tool_running")
        if ev_type == "PLANNER_RESPONSE" and has_tools:
            return make_activity("running_tool", idle_seconds=idle, turn_finished=False, signal="agy_tool_call_pending")
        if ev_type == "PLANNER_RESPONSE":
            return make_activity("generating", idle_seconds=idle, turn_finished=False, signal="agy_planner_streaming")
        return make_activity("thinking", idle_seconds=idle, turn_finished=False, signal=f"agy_last_{ev_type.lower() or 'event'}")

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
        """AGY 4 路信号融合在途探测（SQLite running steps + summaries 活跃/子代理 + transcript/WAL + 工具子进程）。
        - 定时器单独存在时不置 blocking_busy（不阻塞切号），但置 needs_resume=True（恢复后重建）；
        - IsDaemon=true 常驻服务不阻塞切号；
        - 数据库读取异常/锁超时无法正面确认空闲时 fail-closed 置 uncertain=True -> blocking_busy=True。"""
        info = make_empty_inflight_work()
        if str(state or "running") != "running":
            return info
        now = time.time()
        cid = str(conversation_id or "").strip()

        # 1) SQLite 会话表 status IN (1, 2)
        db_ok = True
        if cid:
            db_ok, db_info = _read_agy_db_running_steps(cid, bypass_cache=bypass_cache)
            if not db_ok:
                info["uncertain"] = True
                info["reasons"].append("db_unreadable")
            else:
                info["tasks"].extend(dict(x) for x in db_info["tasks"])
                info["timers"].extend(dict(x) for x in db_info["timers"])
                info["subagents"].extend(dict(x) for x in db_info["subagents"])
                info["daemons"].extend(dict(x) for x in db_info["daemons"])
                if db_info["generating"]:
                    info["generating"] = True
                if db_info["has_side_effect"]:
                    info["has_side_effect"] = True

        # 2) 官方摘要库 conversation_summaries.db（状态 + 活跃子代理）
        if cid:
            s_row = summary_row
            if s_row is None:
                s_row = _query_agy_summaries_snapshot(bypass_cache=bypass_cache).get(cid)
            if isinstance(s_row, dict):
                s_status = str(s_row.get("status") or "")
                s_mtime = s_row.get("last_modified_ts")
                s_age = (now - float(s_mtime)) if isinstance(s_mtime, (int, float)) else None
                if s_status == "CASCADE_RUN_STATUS_RUNNING" and (s_age is None or s_age <= STALLED_ACTIVITY_SEC):
                    info["generating"] = True
                elif s_row.get("has_waiting_steps") and (s_age is None or s_age <= STALLED_ACTIVITY_SEC):
                    info["uncertain"] = True
                    info["reasons"].append("summary_waiting")
                # 活跃子代理：再做一次子 DB 核验防历史脏标
                seen_subs = {str(x.get("id") or "") for x in info["subagents"]}
                for kid_s in (s_row.get("active_subagents") or []):
                    sub_cid = str(kid_s.get("conversation_id") or "").strip()
                    if not sub_cid or sub_cid[:8] in seen_subs:
                        continue
                    sub_ok, sub_db = _read_agy_db_running_steps(sub_cid, bypass_cache=bypass_cache)
                    sub_mt = kid_s.get("last_modified_ts")
                    sub_recent = isinstance(sub_mt, (int, float)) and (now - float(sub_mt)) <= STALLED_ACTIVITY_SEC
                    if (not sub_ok) or sub_db["tasks"] or sub_db["subagents"] or sub_db["generating"] or sub_recent:
                        seen_subs.add(sub_cid[:8])
                        info["subagents"].append(
                            {
                                "id": sub_cid[:8],
                                "kind": "subagent",
                                "summary": sanitize_inflight_summary(kid_s.get("agent_name") or "活跃子代理", 40) or "活跃子代理",
                            }
                        )
                        if sub_db.get("has_side_effect"):
                            info["has_side_effect"] = True

        # 3) transcript.jsonl 尾部 + WAL 写入（捕获尚未刷入 steps 表的瞬态生成）
        if cid:
            tail = None
            try:
                tail = self._tail_activity(cid, now)
            except Exception:
                tail = None
            if tail is not None:
                t_act = str(tail.get("activity") or "idle")
                if t_act in ("generating", "thinking", "running_tool"):
                    info["generating"] = True
                elif t_act == "unknown" and tail.get("turn_finished") is False and db_ok and not info["tasks"]:
                    # 仅当近期（<=300s）未知未收尾才按不确定处理；历史僵死卡锁不永远阻塞切号
                    t_idle = tail.get("idle_seconds")
                    if t_idle is None or float(t_idle) < STALLED_ACTIVITY_SEC:
                        info["uncertain"] = True
                        info["reasons"].append(str(tail.get("signal") or "tail_unknown"))
            elif self.detect_activity(cid, active_window_sec=5.0) == "generating":
                info["generating"] = True

        # 4) 内核进程树非 helper 工具子进程（排除已明确标记 IsDaemon=true 的纯常驻情况）
        if child_pid:
            try:
                from .. import engine as _engine

                children_meta = _engine.list_active_tool_children_meta(int(child_pid), proc_graph=proc_graph)
                if children_meta:
                    # 仅当完全没有非 daemon 后台任务、且存在明确 IsDaemon=true 守护进程并且对话已静默 >=15s 时才把子进程归为 daemon
                    only_known_daemons = bool(
                        info["daemons"]
                        and not info["tasks"]
                        and not info["generating"]
                        and len(children_meta) <= len(info["daemons"])
                    )
                    if not only_known_daemons:
                        info["tool_children"] = children_meta
            except Exception:
                pass

        if info["generating"]:
            info["reasons"].append("generating")
        if info["tasks"]:
            info["reasons"].append("background_task")
        if info["subagents"]:
            info["reasons"].append("subagent")
        if info["tool_children"]:
            info["reasons"].append("tool_child")
        if info["timers"]:
            info["reasons"].append("timer")
        if info["uncertain"]:
            info["reasons"].append("uncertain")
        # 关键约束：定时器单独存在时不阻塞切号（避免循环巡检永远卡死），但 needs_resume=True 恢复后必重建
        info["blocking_busy"] = bool(
            info["generating"] or info["tasks"] or info["subagents"] or info["tool_children"] or info["uncertain"]
        )
        info["needs_resume"] = bool(info["blocking_busy"] or info["timers"])
        info["busy"] = info["needs_resume"]
        info["summary_text"] = format_inflight_summary_text(info)
        return info
