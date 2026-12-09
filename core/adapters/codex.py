"""OpenAI Codex CLI (codex) 适配器。"""

from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import time
from typing import Any

from . import AgentAdapter, UUID_RE

HOME = Path.home()
CODEX_HOME = HOME / ".codex"


class CodexAdapter(AgentAdapter):
    def __init__(self) -> None:
        super().__init__(
            agent_id="codex",
            display_name="Codex CLI",
            short_label="Codex",
            magpie_agent="codex",
            wrap_cmd="codex-wrap",
            bin_name="codex",
            keychain_service="agy-keep.codex.active",
            keychain_account="codex",
        )

    def resolve_binary(self) -> str:
        env_bin = os.environ.get("CODEX_BIN")
        if env_bin and Path(env_bin).is_file():
            return env_bin
        for candidate in (
            shutil.which("codex"),
            "/opt/homebrew/bin/codex",
            "/usr/local/bin/codex",
            str(HOME / ".local/bin/codex"),
        ):
            if candidate and Path(candidate).exists():
                return candidate
        raise FileNotFoundError("未找到 codex 命令，请确认已安装 Codex CLI 并在 PATH 中。")

    def matches_process(self, comm: str, args: str) -> bool:
        comm_name = Path(comm).name
        parts = args.split()
        first_name = Path(parts[0]).name if parts else ""
        # 仅排除包装器自身（argv[0] 或 python 宿主参数），避免用户 prompt 含 "codex-wrap" 误判
        if comm_name == "codex-wrap" or first_name == "codex-wrap":
            return False
        if first_name.startswith("python") and len(parts) > 1 and Path(parts[1]).name in ("codex-wrap", "agy_keep.py"):
            return False
        # 排除 Codex CLI 内部常驻守护进程与非交互一次性任务（app-server / exec / --version）
        if parts and ("/app-server-daemon/" in parts[0] or (len(parts) > 1 and parts[1] in ("app-server", "exec", "--version", "-V", "help"))):
            return False
        if comm_name == "codex" or first_name == "codex":
            return True
        if comm_name in ("node", "nodejs") and len(parts) > 1:
            script_name = Path(parts[1]).name
            if script_name in ("codex", "codex.js", "codex.mjs"):
                return True
        return False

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
        for line in lsof_output.splitlines():
            if not line.startswith("n"):
                continue
            path_str = line[1:]
            if "/.codex/sessions/" in path_str and path_str.endswith(".jsonl"):
                m = UUID_RE.search(Path(path_str).name)
                if m:
                    found.append(m.group(0))
        return found[-1] if found else None

    def fallback_cid_from_disk(self, cwd: str | None = None, started_after: float = 0.0) -> str | None:
        """扫描 ~/.codex/sessions 最近修改的 rollout JSONL，按首行 session_meta 的 cwd 精准匹配会话 ID。"""
        sessions_root = CODEX_HOME / "sessions"
        if not sessions_root.is_dir():
            return None
        raw_files: list[tuple[float, Path]] = []
        try:
            for fp in sessions_root.rglob("*.jsonl"):
                try:
                    raw_files.append((fp.stat().st_mtime, fp))
                except OSError:
                    continue
        except OSError:
            return None
        raw_files.sort(key=lambda item: item[0], reverse=True)
        candidates = [fp for _, fp in raw_files[:15]]

        target_cwd = str(Path(cwd).resolve()) if cwd else ""
        for fp in candidates:
            try:
                st = fp.stat()
                if started_after and st.st_mtime < started_after - 3.0:
                    continue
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
                if not sid:
                    continue
                if target_cwd:
                    if not scwd:
                        continue
                    try:
                        if str(Path(scwd).resolve()) != target_cwd:
                            continue
                    except OSError:
                        if scwd != cwd:
                            continue
                return sid
            except Exception:
                continue
        return None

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
        sessions_root = CODEX_HOME / "sessions"
        if not sessions_root.is_dir():
            return "idle"
        try:
            for fp in sessions_root.rglob(f"*{conversation_id}.jsonl"):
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
