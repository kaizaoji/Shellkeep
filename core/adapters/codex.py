"""OpenAI Codex CLI (codex) 适配器。"""

from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import time
from typing import Any

from . import AgentAdapter, UUID_RE
from . import STALE_NONTERMINAL_SEC, make_activity, read_jsonl_tail

HOME = Path.home()
CODEX_HOME = HOME / ".codex"


class CodexAdapter(AgentAdapter):
    def __init__(self) -> None:
        kwargs: dict[str, Any] = dict(
            agent_id="codex",
            display_name="Codex CLI",
            short_label="Codex",
            magpie_agent="codex",
            wrap_cmd="codex-wrap",
            bin_name="codex",
            keychain_service="agy-keep.codex.active",
            keychain_account="codex",
        )
        if "hot_switch_without_restart" in getattr(AgentAdapter, "__dataclass_fields__", ()):
            kwargs["hot_switch_without_restart"] = True
        super().__init__(**kwargs)

    def resolve_binary(self) -> str:
        env_bin = os.environ.get("CODEX_BIN")
        if env_bin:
            p = Path(env_bin).expanduser()
            if p.is_file():
                return str(p.resolve())
        for candidate in (
            shutil.which("codex"),
            "/opt/homebrew/bin/codex",
            "/usr/local/bin/codex",
            str(HOME / ".local/bin/codex"),
        ):
            if candidate and Path(candidate).exists():
                return str(Path(candidate).resolve())
        raise FileNotFoundError("未找到 codex 命令，请确认已安装 Codex CLI 并在 PATH 中。")

    @staticmethod
    def _first_positional_subcmd(tokens: list[str]) -> str:
        val_flags = {
            "-m", "--model", "-c", "--config", "-p", "--profile", "-s", "--sandbox",
            "-a", "--ask-for-approval", "-C", "--cd", "--add-dir", "--local-provider",
            "--enable", "--disable", "--color", "-o", "--output-last-message",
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
        if comm_name == "codex-wrap" or first_name == "codex-wrap":
            return False
        if first_name.startswith("python") and len(parts) > 1 and Path(parts[1]).name in ("codex-wrap", "agy_keep.py"):
            return False
        if parts and "/app-server-daemon/" in parts[0]:
            return False

        is_codex_exe = False
        arg_start = 1
        if (
            comm_name == "codex"
            or first_name == "codex"
            or comm_name.startswith(("codex-aarch64", "codex-x86_64"))
            or first_name.startswith(("codex-aarch64", "codex-x86_64"))
        ):
            is_codex_exe = True
            arg_start = 1
        elif comm_name in ("node", "nodejs") and len(parts) > 1:
            script_name = Path(parts[1]).name
            if script_name in ("codex", "codex.js", "codex.mjs"):
                is_codex_exe = True
                arg_start = 2
        if not is_codex_exe:
            return False

        rest = parts[arg_start:]
        if any(f in rest for f in ("--version", "-V", "-h", "--help")):
            return False
        subcmd = self._first_positional_subcmd(rest)
        # 排除非交互一次性子命令与登录守护任务（支持带前置 -m / -c 参数的 `codex -m x exec ...`）
        if subcmd in ("app-server", "exec", "login", "logout", "auth", "mcp", "mcp-server", "completion", "debug", "help", "cloud", "apply"):
            return False
        return True

    def extract_cid_from_argv(self, argv: list[str]) -> str | None:
        # 兼容 `codex resume <UUID>`
        for idx, arg in enumerate(argv):
            if arg == "resume" and idx + 1 < len(argv):
                nxt = argv[idx + 1]
                if not nxt.startswith("-") and UUID_RE.fullmatch(nxt):
                    return nxt
        return None

    def parse_cid_from_lsof(self, lsof_output: str) -> str | None:
        found: list[str] = []
        lock_found: list[str] = []
        for line in lsof_output.splitlines():
            if not line.startswith("n"):
                continue
            path_str = line[1:]
            if "/.codex/sessions/" in path_str and path_str.endswith(".jsonl"):
                m = UUID_RE.search(Path(path_str).name)
                if m:
                    found.append(m.group(0))
            elif "/.codex/thread-writer-locks/" in path_str and path_str.endswith(".lock"):
                m = UUID_RE.search(Path(path_str).name)
                if m:
                    lock_found.append(m.group(0))
        if found:
            return found[-1]
        return lock_found[-1] if lock_found else None

    @staticmethod
    def _recent_session_files(sessions_root: Path, max_files: int = 30) -> list[Path]:
        """按 ~/.codex/sessions/YYYY/MM/DD 日期目录倒序快速收集最新会话文件，避免对数千历史文件做全量 rglob + stat 风暴。"""
        collected: list[Path] = []
        try:
            years = sorted([p for p in sessions_root.iterdir() if p.is_dir()], key=lambda x: x.name, reverse=True)
            for y_dir in years[:3]:
                months = sorted([p for p in y_dir.iterdir() if p.is_dir()], key=lambda x: x.name, reverse=True)
                for m_dir in months[:4]:
                    days = sorted([p for p in m_dir.iterdir() if p.is_dir()], key=lambda x: x.name, reverse=True)
                    for d_dir in days[:10]:
                        files = sorted(d_dir.glob("*.jsonl"), key=lambda x: x.name, reverse=True)
                        for fp in files:
                            collected.append(fp)
                            if len(collected) >= max_files:
                                return collected
            for fp in sorted(sessions_root.glob("*.jsonl"), key=lambda x: x.name, reverse=True):
                collected.append(fp)
                if len(collected) >= max_files:
                    break
        except OSError:
            pass
        return collected

    def session_watch_dir(self, cwd: str | None = None) -> Path | None:
        sessions_root = CODEX_HOME / "sessions"
        if not sessions_root.is_dir():
            return None
        today_dir = sessions_root / time.strftime("%Y/%m/%d")
        return today_dir if today_dir.is_dir() else sessions_root

    def fallback_cid_from_disk(
        self,
        cwd: str | None = None,
        started_after: float = 0.0,
        exclude_cids: set[str] | None = None,
    ) -> str | None:
        """扫描 ~/.codex/sessions 最近修改的 rollout JSONL，按首行 session_meta 的 cwd 精准匹配会话 ID。"""
        sessions_root = CODEX_HOME / "sessions"
        if not sessions_root.is_dir():
            return None
        excluded = {str(x).strip().lower() for x in (exclude_cids or set()) if x}
        recent_set: dict[str, Path] = {}
        for fp in self._recent_session_files(sessions_root, max_files=30):
            recent_set[str(fp)] = fp
        if started_after > 0:
            tm = time.localtime(started_after)
            day_dir = sessions_root / f"{tm.tm_year:04d}" / f"{tm.tm_mon:02d}" / f"{tm.tm_mday:02d}"
            if day_dir.is_dir():
                try:
                    for fp in day_dir.glob("*.jsonl"):
                        recent_set[str(fp)] = fp
                except OSError:
                    pass
        raw_files: list[tuple[float, Path]] = []
        for fp in recent_set.values():
            try:
                raw_files.append((fp.stat().st_mtime, fp))
            except OSError:
                continue
        raw_files.sort(key=lambda item: item[0], reverse=True)
        candidates = [fp for _, fp in raw_files[:25]]

        # 严禁对其他终端的 cwd / scwd 调用 Path.resolve()/realpath()，仅做纯字符串路径规范化，彻底杜绝服务进程触碰 ~/Desktop 触发 TCC
        target_cwd = os.path.normpath(os.path.expanduser(cwd)) if cwd else ""
        matched_sids: list[tuple[float, str]] = []
        for fp in candidates:
            try:
                st = fp.stat()
                if started_after and st.st_mtime < started_after - 3.0:
                    continue
                birth = float(getattr(st, "st_birthtime", 0.0) or st.st_ctime or st.st_mtime)
                with fp.open("r", encoding="utf-8", errors="ignore") as f:
                    first_line = f.readline(65536).strip()
                if not first_line:
                    continue
                meta = json.loads(first_line)
                payload = meta.get("payload") if isinstance(meta, dict) else None
                if not isinstance(payload, dict):
                    continue
                sid = str(payload.get("id") or "")
                scwd = str(payload.get("cwd") or "")
                if not sid:
                    m = UUID_RE.search(fp.name)
                    sid = m.group(0) if m else ""
                if not sid or sid.lower() in excluded:
                    continue
                if target_cwd:
                    if not scwd:
                        continue
                    if os.path.normpath(os.path.expanduser(scwd)) != target_cwd:
                        continue
                matched_sids.append((birth, sid))
            except Exception:
                continue
        if not matched_sids:
            return None
        if started_after > 0 and len(matched_sids) > 1:
            newly_born = [sid for birth, sid in matched_sids if birth >= started_after - 3.0]
            if len(newly_born) > 1:
                return None
            if len(newly_born) == 1:
                return newly_born[0]
        return matched_sids[0][1]

    def rebuild_resume_argv(self, argv: list[str], conversation_id: str | None) -> list[str]:
        cleaned: list[str] = []
        idx = 0
        while idx < len(argv):
            arg = argv[idx]
            if arg == "resume":
                idx += 1
                # 跳过紧跟在 resume 后的旧会话 ID 或 --last
                if idx < len(argv) and (argv[idx] == "--last" or UUID_RE.fullmatch(argv[idx])):
                    idx += 1
                continue
            if arg == "--last":
                idx += 1
                continue
            cleaned.append(arg)
            idx += 1
        if conversation_id:
            return ["resume", conversation_id, *cleaned]
        return ["resume", "--last", *cleaned]

    def apply_preset_to_argv(
        self,
        argv: list[str],
        conversation_id: str | None,
        preset: dict[str, Any] | None,
    ) -> list[str]:
        base = self.rebuild_resume_argv(argv, conversation_id)
        if not preset or preset.get("preserve_original"):
            return base

        # 剥离原有 Codex 权限/沙箱参数
        kept: list[str] = []
        idx = 0
        while idx < len(base):
            arg = base[idx]
            if arg in ("-s", "--sandbox", "-a", "--ask-for-approval"):
                idx += 2
                continue
            if arg.startswith(("--sandbox=", "--ask-for-approval=")):
                idx += 1
                continue
            if arg in ("--full-auto", "--dangerously-bypass-approvals-and-sandbox"):
                idx += 1
                continue
            kept.append(arg)
            idx += 1

        risk = str(preset.get("risk") or "balanced")
        preset_flags = [str(f) for f in (preset.get("flags") or [])]
        if "--dangerously-skip-permissions" in preset_flags or risk == "danger":
            mapped = ["--dangerously-bypass-approvals-and-sandbox"]
        elif risk == "safe":
            mapped = ["--sandbox", "read-only", "--ask-for-approval", "on-request"]
        elif risk == "sandbox":
            mapped = ["--sandbox", "workspace-write"]
        else:
            mapped = ["--full-auto"]
        return [*kept, *mapped]

    _session_path_cache: dict[str, Path] = {}
    _session_miss_until: dict[str, float] = {}

    def detect_activity(self, conversation_id: str | None, active_window_sec: float = 5.0) -> str:
        if not conversation_id:
            return "idle"
        cached = self._session_path_cache.get(conversation_id)
        if cached is not None:
            try:
                if cached.exists():
                    age = time.time() - cached.stat().st_mtime
                    return "generating" if 0 <= age <= active_window_sec else "idle"
            except OSError:
                pass
            self._session_path_cache.pop(conversation_id, None)
        now_mono = time.monotonic()
        if now_mono < self._session_miss_until.get(conversation_id, 0.0):
            return "idle"
        sessions_root = CODEX_HOME / "sessions"
        if not sessions_root.is_dir():
            return "idle"
        for fp in self._recent_session_files(sessions_root, max_files=60):
            if conversation_id in fp.name:
                if len(self._session_path_cache) > 128:
                    self._session_path_cache.clear()
                self._session_path_cache[conversation_id] = fp
                self._session_miss_until.pop(conversation_id, None)
                try:
                    age = time.time() - fp.stat().st_mtime
                    if 0 <= age <= active_window_sec:
                        return "generating"
                except OSError:
                    pass
                return "idle"
        if len(self._session_miss_until) > 256:
            self._session_miss_until.clear()
        self._session_miss_until[conversation_id] = now_mono + 20.0
        return "idle"

    _CODEX_SKIP_EVENTS = frozenset({"token_count", "item_completed", "item_started", "turn_context", "session_meta"})

    def _resolve_session_path(self, conversation_id: str) -> Path | None:
        cached = self._session_path_cache.get(conversation_id)
        if cached is not None and cached.exists():
            return cached
        if time.monotonic() < self._session_miss_until.get(conversation_id, 0.0):
            return None
        sessions_root = CODEX_HOME / "sessions"
        if not sessions_root.is_dir():
            return None
        for fp in self._recent_session_files(sessions_root, max_files=60):
            if conversation_id in fp.name:
                if len(self._session_path_cache) > 128:
                    self._session_path_cache.clear()
                self._session_path_cache[conversation_id] = fp
                return fp
        return None

    def _tail_activity(self, conversation_id: str, now: float) -> dict[str, Any] | None:
        fp = self._resolve_session_path(conversation_id)
        if fp is None:
            return None
        try:
            idle = now - fp.stat().st_mtime
        except OSError:
            return None
        skip = self._CODEX_SKIP_EVENTS

        def _is_relevant(ev: dict[str, Any]) -> bool:
            payload_r = ev.get("payload") if isinstance(ev.get("payload"), dict) else {}
            return str(ev.get("type") or "") in ("event_msg", "response_item") and str(payload_r.get("type") or "") not in skip

        relevant: list[tuple[str, str, dict[str, Any]]] = []
        for ev in read_jsonl_tail(fp, predicate=_is_relevant):
            if not _is_relevant(ev):
                continue
            payload = ev.get("payload") if isinstance(ev.get("payload"), dict) else {}
            relevant.append((str(ev.get("type") or ""), str(payload.get("type") or ""), payload))
        if not relevant:
            return None
        kind, sub, payload = relevant[-1]
        if sub in ("task_complete", "turn_aborted"):
            return make_activity("idle", idle_seconds=idle, turn_finished=True, signal=f"codex_{sub}")
        if idle > STALE_NONTERMINAL_SEC:
            return make_activity("unknown", idle_seconds=idle, turn_finished=False, signal=f"codex_stale_{sub or kind}")
        if sub in ("function_call", "custom_tool_call", "local_shell_call", "exec_command_begin", "mcp_tool_call_begin"):
            return make_activity("running_tool", idle_seconds=idle, turn_finished=False, signal=f"codex_{sub}")
        if sub in ("agent_message",) or (sub == "message" and str(payload.get("role") or "") == "assistant"):
            return make_activity("generating", idle_seconds=idle, turn_finished=False, signal="codex_agent_message")
        return make_activity("thinking", idle_seconds=idle, turn_finished=False, signal=f"codex_{sub or kind}")
