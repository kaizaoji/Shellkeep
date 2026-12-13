"""Antigravity CLI (agy) 适配器。"""

from __future__ import annotations

import os
from pathlib import Path
import shutil
import time
from typing import Any

from . import AgentAdapter, UUID_RE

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
                return argv[idx + 1]
            for prefix in ("--conversation=", "--resume="):
                if arg.startswith(prefix):
                    return arg.split("=", 1)[1]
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
