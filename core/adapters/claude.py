"""Anthropic Claude Code CLI (claude) 适配器。"""

from __future__ import annotations

import os
from pathlib import Path
import shutil
import time
from typing import Any

from . import AgentAdapter, UUID_RE

HOME = Path.home()
CLAUDE_HOME = HOME / ".claude"


def _encode_claude_project_dir(cwd: str) -> str:
    """Claude Code 将工作目录路径中的 `/` 与 `.` 替换为 `-` 作为 ~/.claude/projects/ 子目录名。"""
    return cwd.replace("/", "-").replace(".", "-")


class ClaudeAdapter(AgentAdapter):
    def __init__(self) -> None:
        super().__init__(
            agent_id="claude",
            display_name="Claude Code",
            short_label="Claude",
            magpie_agent="claude",
            wrap_cmd="claude-wrap",
            bin_name="claude",
            keychain_service="Claude Code-credentials",
            keychain_account="",
        )

    def resolve_binary(self) -> str:
        env_bin = os.environ.get("CLAUDE_BIN")
        if env_bin and Path(env_bin).is_file():
            return env_bin
        for candidate in (
            shutil.which("claude"),
            str(HOME / ".local/bin/claude"),
            "/opt/homebrew/bin/claude",
            "/usr/local/bin/claude",
        ):
            if candidate and Path(candidate).exists():
                return candidate
        raise FileNotFoundError("未找到 claude 命令，请确认已安装 Claude Code CLI 并在 PATH 中。")

    def matches_process(self, comm: str, args: str) -> bool:
        comm_name = Path(comm).name
        parts = args.split()
        first_name = Path(parts[0]).name if parts else ""
        # 仅排除包装器自身以及桌面应用 Claude.app，避免用户 prompt 含 "claude-wrap" 误判
        if comm_name == "claude-wrap" or first_name == "claude-wrap":
            return False
        if first_name.startswith("python") and len(parts) > 1 and Path(parts[1]).name in ("claude-wrap", "agy_keep.py"):
            return False
        if "Claude.app" in comm or (parts and "Claude.app" in parts[0]):
            return False
        # 排除 Claude Code 内部后台守护/空闲 PTY 池进程及非交互探针（-p / --print / --no-session-persistence / /usage）
        if first_name in ("bg-pty-ho", "bg-spare") or (len(parts) > 1 and parts[1] in ("daemon", "bg-pty-host", "bg-spare", "--version", "-v")):
            return False
        if any(flag in parts[1:] for flag in ("--bg-pty-host", "--bg-spare", "-p", "--print", "--no-session-persistence", "/usage")):
            return False
        if comm_name == "claude" or first_name == "claude":
            return True
        if comm_name in ("node", "nodejs") and len(parts) > 1:
            script_name = Path(parts[1]).name
            if script_name in ("claude", "cli.js", "claude.js", "claude.mjs") and "claude" in parts[1].lower():
                return True
        return False

    def extract_cid_from_argv(self, argv: list[str]) -> str | None:
        idx = 0
        while idx < len(argv):
            arg = argv[idx]
            if arg in ("--resume", "-r", "--session-id") and idx + 1 < len(argv):
                return argv[idx + 1]
            for prefix in ("--resume=", "--session-id="):
                if arg.startswith(prefix):
                    return arg.split("=", 1)[1]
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

    def fallback_cid_from_disk(self, cwd: str | None = None, started_after: float = 0.0) -> str | None:
        """从 ~/.claude/projects/<encoded-cwd>/<UUID>.jsonl 定位最近活跃的会话 UUID。"""
        projects_root = CLAUDE_HOME / "projects"
        if not projects_root.is_dir() or not cwd:
            return None
        try:
            resolved = str(Path(cwd).resolve())
        except OSError:
            resolved = cwd
        proj_dir = projects_root / _encode_claude_project_dir(resolved)
        if not proj_dir.is_dir():
            return None
        raw_files: list[tuple[float, Path]] = []
        try:
            for fp in proj_dir.glob("*.jsonl"):
                try:
                    raw_files.append((fp.stat().st_mtime, fp))
                except OSError:
                    continue
        except OSError:
            return None
        raw_files.sort(key=lambda item: item[0], reverse=True)
        candidates = [fp for _, fp in raw_files[:10]]
        for fp in candidates:
            try:
                if started_after and fp.stat().st_mtime < started_after - 3.0:
                    continue
                m = UUID_RE.fullmatch(fp.stem)
                if m:
                    return m.group(0)
            except OSError:
                continue
        return None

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
