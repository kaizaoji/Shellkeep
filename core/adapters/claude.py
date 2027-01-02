"""Anthropic Claude Code CLI (claude) 适配器。"""

from __future__ import annotations

import os
from pathlib import Path
import shutil
import time
from typing import Any

from . import AgentAdapter, UUID_RE
from . import STALE_NONTERMINAL_SEC, make_activity, read_jsonl_tail

HOME = Path.home()
CLAUDE_HOME = HOME / ".claude"


def _encode_claude_project_dir(cwd: str) -> str:
    """Claude Code 将工作目录路径中的 `/` 与 `.` 替换为 `-` 作为 ~/.claude/projects/ 子目录名。"""
    return cwd.replace("/", "-").replace(".", "-")


class ClaudeAdapter(AgentAdapter):
    def __init__(self) -> None:
        kwargs: dict[str, Any] = dict(
            agent_id="claude",
            display_name="Claude Code",
            short_label="Claude",
            magpie_agent="claude",
            wrap_cmd="claude-wrap",
            bin_name="claude",
            keychain_service="Claude Code-credentials",
            keychain_account="",
        )
        if "hot_switch_without_restart" in getattr(AgentAdapter, "__dataclass_fields__", ()):
            kwargs["hot_switch_without_restart"] = True
        super().__init__(**kwargs)

    def resolve_binary(self) -> str:
        env_bin = os.environ.get("CLAUDE_BIN")
        if env_bin:
            p = Path(env_bin).expanduser()
            if p.is_file():
                return os.path.abspath(str(p))
        for candidate in (
            shutil.which("claude"),
            str(HOME / ".local/bin/claude"),
            "/opt/homebrew/bin/claude",
            "/usr/local/bin/claude",
        ):
            if candidate and Path(candidate).exists():
                return os.path.abspath(str(candidate))
        raise FileNotFoundError("未找到 claude 命令，请确认已安装 Claude Code CLI 并在 PATH 中。")

    @staticmethod
    def _first_positional_subcmd(tokens: list[str]) -> str:
        val_flags = {
            "--model", "--effort", "--resume", "-r", "--session-id", "--permission-mode",
            "--output-format", "--input-format", "--add-dir", "--settings", "--setting-sources",
            "--system-prompt", "--system-prompt-file", "--append-system-prompt", "--append-system-prompt-file",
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
        if comm_name == "claude-wrap" or first_name == "claude-wrap":
            return False
        if first_name.startswith("python") and len(parts) > 1 and Path(parts[1]).name in ("claude-wrap", "agy_keep.py"):
            return False
        if "Claude.app" in comm or (parts and "Claude.app" in parts[0]):
            return False
        if first_name in ("bg-pty-ho", "bg-spare"):
            return False

        is_claude_exe = False
        arg_start = 1
        comm_norm = comm.replace("\\", "/")
        first_norm = parts[0].replace("\\", "/") if parts else ""
        if (
            comm_name == "claude"
            or first_name == "claude"
            or "/claude/versions/" in comm_norm
            or "/claude/versions/" in first_norm
        ):
            is_claude_exe = True
            arg_start = 1
        elif comm_name in ("node", "nodejs") and len(parts) > 1:
            script_name = Path(parts[1]).name
            if script_name in ("claude", "cli.js", "claude.js", "claude.mjs") and "claude" in parts[1].lower():
                is_claude_exe = True
                arg_start = 2
        if not is_claude_exe:
            return False

        rest = parts[arg_start:]
        if any(flag in rest for flag in ("--bg-pty-host", "--bg-spare", "-p", "--print", "--no-session-persistence", "/usage", "--version", "-v", "-V", "--help", "-h")):
            return False
        subcmd = self._first_positional_subcmd(rest)
        if subcmd in ("daemon", "bg-pty-host", "bg-spare", "auth", "login", "logout", "mcp", "plugin", "config", "update", "doctor", "install-ripgrep", "help"):
            return False
        return True

    def extract_cid_from_argv(self, argv: list[str]) -> str | None:
        idx = 0
        while idx < len(argv):
            arg = argv[idx]
            if arg in ("--resume", "-r", "--session-id") and idx + 1 < len(argv):
                cand = str(argv[idx + 1]).strip()
                if cand and cand.lower() not in ("{id}", "{uuid}", "<id>", "<uuid>") and not any(c in cand for c in "{}<> "):
                    return cand
            for prefix in ("--resume=", "--session-id="):
                if arg.startswith(prefix):
                    cand = arg.split("=", 1)[1].strip()
                    if cand and cand.lower() not in ("{id}", "{uuid}", "<id>", "<uuid>") and not any(c in cand for c in "{}<> "):
                        return cand
            idx += 1
        return None

    def parse_cid_from_lsof(self, lsof_output: str) -> str | None:
        found: list[str] = []
        for line in lsof_output.splitlines():
            if not line.startswith("n"):
                continue
            path_str = line[1:]
            if "/.claude/projects/" in path_str and path_str.endswith(".jsonl"):
                m = UUID_RE.search(Path(path_str).name)
                if m:
                    found.append(m.group(0))
        return found[-1] if found else None

    @staticmethod
    def _resolve_claude_proj_dir(projects_root: Path, cwd: str) -> Path | None:
        resolved = os.path.normpath(os.path.expanduser(cwd))
        candidates = [resolved]
        if resolved.startswith(("/var/", "/tmp/")):
            candidates.append(f"/private{resolved}")
        elif resolved.startswith(("/private/var/", "/private/tmp/")):
            candidates.append(resolved[len("/private"):])
        for cand in candidates:
            p = projects_root / _encode_claude_project_dir(cand)
            if p.is_dir():
                return p
        return None

    def session_watch_dir(self, cwd: str | None = None) -> Path | None:
        projects_root = CLAUDE_HOME / "projects"
        if cwd:
            proj_dir = self._resolve_claude_proj_dir(projects_root, cwd)
            if proj_dir is not None:
                return proj_dir
        return projects_root if projects_root.is_dir() else None

    def fallback_cid_from_disk(
        self,
        cwd: str | None = None,
        started_after: float = 0.0,
        exclude_cids: set[str] | None = None,
    ) -> str | None:
        """从 ~/.claude/projects/<encoded-cwd>/<UUID>.jsonl 定位最近活跃的会话 UUID。
        注意：严禁在此对其他终端的 cwd 调用 Path.resolve()/realpath()，避免当 cwd 位于 ~/Desktop 等目录时由服务进程触发 macOS TCC 校验！
        """
        projects_root = CLAUDE_HOME / "projects"
        if not projects_root.is_dir() or not cwd:
            return None
        proj_dir = self._resolve_claude_proj_dir(projects_root, cwd)
        if proj_dir is None:
            return None
        excluded = {str(x).strip().lower() for x in (exclude_cids or set()) if x}
        raw_files: list[tuple[float, float, Path, str]] = []
        try:
            for fp in proj_dir.glob("*.jsonl"):
                m = UUID_RE.fullmatch(fp.stem)
                if not m:
                    continue
                cid = m.group(0)
                if cid.lower() in excluded:
                    continue
                try:
                    st = fp.stat()
                    birth = float(getattr(st, "st_birthtime", 0.0) or st.st_ctime or st.st_mtime)
                    raw_files.append((st.st_mtime, birth, fp, cid))
                except OSError:
                    continue
        except OSError:
            return None
        raw_files.sort(key=lambda item: item[0], reverse=True)
        matched: list[tuple[float, float, str]] = []
        for mtime, birth, _, cid in raw_files[:10]:
            if started_after and mtime < started_after - 3.0:
                continue
            matched.append((mtime, birth, cid))
        if not matched:
            return None
        if started_after > 0 and len(matched) > 1:
            # 若同一目录在该终端启动后新建了 >=2 个未占用的并发会话，拒绝盲猜以防同目录多窗口串号
            newly_born = [cid for _, birth, cid in matched if birth >= started_after - 3.0]
            if len(newly_born) > 1:
                return None
            if len(newly_born) == 1:
                return newly_born[0]
        return matched[0][2]

    def rebuild_resume_argv(self, argv: list[str], conversation_id: str | None) -> list[str]:
        cleaned: list[str] = []
        idx = 0
        while idx < len(argv):
            arg = argv[idx]
            if arg in ("--resume", "-r", "--session-id"):
                idx += 2
                continue
            if arg.startswith(("--resume=", "--session-id=")):
                idx += 1
                continue
            if arg in ("--continue", "-c"):
                idx += 1
                continue
            if idx == 0 and arg == "resume":
                idx += 1
                continue
            cleaned.append(arg)
            idx += 1
        if conversation_id:
            return ["--resume", conversation_id, *cleaned]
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

        kept: list[str] = []
        idx = 0
        while idx < len(base):
            arg = base[idx]
            if arg == "--permission-mode":
                idx += 2
                continue
            if arg.startswith("--permission-mode="):
                idx += 1
                continue
            if arg in ("--dangerously-skip-permissions", "--allow-dangerously-skip-permissions"):
                idx += 1
                continue
            kept.append(arg)
            idx += 1

        risk = str(preset.get("risk") or "balanced")
        preset_flags = [str(f) for f in (preset.get("flags") or [])]
        if "--dangerously-skip-permissions" in preset_flags or risk == "danger":
            mapped = ["--dangerously-skip-permissions"]
        elif risk == "safe":
            mapped = ["--permission-mode", "plan"]
        elif risk == "sandbox":
            mapped = ["--permission-mode", "default"]
        else:
            mapped = ["--permission-mode", "acceptEdits"]
        return [*kept, *mapped]

    _session_path_cache: dict[str, Path] = {}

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
        projects_root = CLAUDE_HOME / "projects"
        if not projects_root.is_dir():
            return "idle"
        try:
            for fp in projects_root.glob(f"*/{conversation_id}.jsonl"):
                if len(self._session_path_cache) > 128:
                    self._session_path_cache.clear()
                self._session_path_cache[conversation_id] = fp
                age = time.time() - fp.stat().st_mtime
                if 0 <= age <= active_window_sec:
                    return "generating"
                break
        except OSError:
            pass
        return "idle"

    def _resolve_session_path(self, conversation_id: str) -> Path | None:
        cached = self._session_path_cache.get(conversation_id)
        if cached is not None and cached.exists():
            return cached
        projects_root = CLAUDE_HOME / "projects"
        if not projects_root.is_dir():
            return None
        try:
            for fp in projects_root.glob(f"*/{conversation_id}.jsonl"):
                if len(self._session_path_cache) > 128:
                    self._session_path_cache.clear()
                self._session_path_cache[conversation_id] = fp
                return fp
        except OSError:
            return None
        return None

    def _tail_activity(self, conversation_id: str, now: float) -> dict[str, Any] | None:
        fp = self._resolve_session_path(conversation_id)
        if fp is None:
            return None
        try:
            idle = now - fp.stat().st_mtime
        except OSError:
            return None
        # 只看对话事件；cost-state / system / progress / summary 等元数据行一律跳过
        def _is_turn(e: dict[str, Any]) -> bool:
            return str(e.get("type") or "") in ("user", "assistant")

        events = [e for e in read_jsonl_tail(fp, predicate=_is_turn) if _is_turn(e)]
        if not events:
            return None

        def _is_synthetic_idle_user_event(ev: dict[str, Any]) -> bool:
            if str(ev.get("type") or "") != "user":
                return False
            if ev.get("isCompactSummary") or ev.get("isMeta"):
                return True
            m_obj = ev.get("message") if isinstance(ev.get("message"), dict) else {}
            raw_c = m_obj.get("content")
            if isinstance(raw_c, str):
                s_strip = raw_c.lstrip()
                if s_strip.startswith((
                    "This session is being continued from a previous conversation",
                    "<task-notification>",
                    "<local-command-stdout>",
                    "<local-command-caveat>",
                    "<command-name>/",
                )):
                    return True
            return False

        idx_last = len(events) - 1
        skipped_meta_user = False
        while idx_last >= 0 and _is_synthetic_idle_user_event(events[idx_last]):
            skipped_meta_user = True
            idx_last -= 1
        if idx_last < 0:
            return make_activity("idle", idle_seconds=idle, turn_finished=True, signal="claude_compact_idle")
        last = events[idx_last]
        if skipped_meta_user and str(last.get("type")) == "user" and idle >= 15.0:
            # /compact 摘要或后台任务停止通知之后未触发新模型轮次：会话处于空闲提示行
            return make_activity("idle", idle_seconds=idle, turn_finished=True, signal="claude_compact_idle")
        msg = last.get("message") if isinstance(last.get("message"), dict) else {}
        content = msg.get("content")
        blocks = [b for b in content if isinstance(b, dict)] if isinstance(content, list) else []
        last_block = str(blocks[-1].get("type") or "") if blocks else ""
        if str(last.get("type")) == "assistant":
            stop = msg.get("stop_reason")
            if last_block == "tool_use" or stop == "tool_use":
                if idle > STALE_NONTERMINAL_SEC:
                    return make_activity("unknown", idle_seconds=idle, turn_finished=False, signal="claude_stale_tool_use")
                return make_activity("running_tool", idle_seconds=idle, turn_finished=False, signal="claude_tool_use")
            if stop in ("end_turn", "stop_sequence", "max_tokens", "refusal"):
                return make_activity("idle", idle_seconds=idle, turn_finished=True, signal=f"claude_{stop}")
            if idle > STALE_NONTERMINAL_SEC:
                return make_activity("unknown", idle_seconds=idle, turn_finished=False, signal="claude_stale_stream")
            return make_activity("generating", idle_seconds=idle, turn_finished=False, signal="claude_streaming")
        if idle > STALE_NONTERMINAL_SEC:
            return make_activity("unknown", idle_seconds=idle, turn_finished=False, signal="claude_stale_user")
        if any(str(b.get("type")) == "tool_result" for b in blocks):
            return make_activity("thinking", idle_seconds=idle, turn_finished=False, signal="claude_tool_result")
        return make_activity("thinking", idle_seconds=idle, turn_finished=False, signal="claude_user_input")
