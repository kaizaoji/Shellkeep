"""Antigravity CLI (agy) 适配器。"""

from __future__ import annotations

import os
from pathlib import Path
import shutil
import sqlite3
import time
from typing import Any

from . import STALLED_ACTIVITY_SEC, STALE_NONTERMINAL_SEC, AgentAdapter, UUID_RE, _latest_mtime, make_activity, read_jsonl_tail

HOME = Path.home()
AGY_CLI_HOME = HOME / ".gemini" / "antigravity-cli"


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
                    age = now - path.stat().st_mtime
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
        last_write = _latest_mtime([transcript, wal])
        idle = (now - last_write) if last_write is not None else None
        wal_mt = _latest_mtime([wal])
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
