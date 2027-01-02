"""扩展品牌适配器：GitHub Copilot / Kimi / DeepSeek / Pi。"""

from __future__ import annotations

from pathlib import Path
import os
import shutil
import time
from typing import Any

from . import AgentAdapter, STALE_NONTERMINAL_SEC, UUID_RE, make_activity, read_jsonl_tail


class CopilotAdapter(AgentAdapter):
    """GitHub Copilot（支持 Magpie copilot 账号池与独立槽位）。"""

    def __init__(self) -> None:
        kwargs: dict[str, Any] = dict(
            agent_id="copilot",
            display_name="GitHub Copilot",
            short_label="Copilot",
            magpie_agent="copilot",
            wrap_cmd="copilot-wrap",
            bin_name="gh",
            keychain_service="agy-keep.live.copilot",
            keychain_account="default",
            supports_resume=False,
        )
        if "hot_switch_without_restart" in getattr(AgentAdapter, "__dataclass_fields__", ()):
            kwargs["hot_switch_without_restart"] = True
        super().__init__(**kwargs)

    def resolve_binary(self) -> str:
        return shutil.which("copilot") or shutil.which("gh") or "gh"

    def matches_process(self, comm: str, args: str) -> bool:
        parts = (args or "").split()
        if not parts:
            return False
        comm_base = os.path.basename(comm or "").lower()
        first_base = os.path.basename(parts[0]).lower()
        if comm_base in ("copilot-wrap",) or first_base in ("copilot-wrap",):
            return False
        is_help_or_ver = any(f in parts[1:] for f in ("-h", "--help", "-v", "-V", "--version"))
        if comm_base in ("copilot", "copilot-cli", "github-copilot-cli") or first_base in ("copilot", "copilot-cli", "github-copilot-cli"):
            return not is_help_or_ver
        if comm_base == "node" or first_base == "node":
            for idx, tok in enumerate(parts[1:], start=1):
                if tok.startswith("-"):
                    continue
                low_tok = tok.lower()
                b_tok = os.path.basename(low_tok)
                if b_tok in ("copilot", "copilot.js", "copilot-cli", "github-copilot-cli") or "/@github/copilot/" in low_tok or "/github-copilot-cli/" in low_tok:
                    return not any(f in parts[idx + 1 :] for f in ("-h", "--help", "-v", "-V", "--version"))
                break
        if comm_base == "gh" or first_base == "gh":
            return len(parts) > 1 and parts[1] == "copilot" and not any(f in parts[2:] for f in ("-h", "--help", "--version"))
        return False

    def extract_cid_from_argv(self, argv: list[str]) -> str | None:
        return None

    def parse_cid_from_lsof(self, lsof_output: str) -> str | None:
        return None

    def rebuild_resume_argv(self, argv: list[str], conversation_id: str | None) -> list[str]:
        return list(argv)

    def apply_preset_to_argv(
        self,
        argv: list[str],
        conversation_id: str | None,
        preset: dict[str, Any] | None,
    ) -> list[str]:
        return list(argv)


class KimiAdapter(AgentAdapter):
    """Kimi / Moonshot（支持 Keychain API Key 多账号槽位一键切换）。"""

    def __init__(self) -> None:
        kwargs: dict[str, Any] = dict(
            agent_id="kimi",
            display_name="Kimi",
            short_label="Kimi",
            magpie_agent="kimi",
            wrap_cmd="kimi-wrap",
            bin_name="kimi",
            keychain_service="agy-keep.live.kimi",
            keychain_account="default",
            supports_resume=False,
        )
        if "hot_switch_without_restart" in getattr(AgentAdapter, "__dataclass_fields__", ()):
            kwargs["hot_switch_without_restart"] = True
        super().__init__(**kwargs)

    def resolve_binary(self) -> str:
        return shutil.which("kimi") or "kimi"

    def matches_process(self, comm: str, args: str) -> bool:
        c = os.path.basename(comm or "").lower()
        parts = (args or "").split()
        first = os.path.basename(parts[0]).lower() if parts else ""
        if c == "kimi-wrap" or first == "kimi-wrap":
            return False
        if not (c == "kimi" or first == "kimi"):
            return False
        return not any(f in parts[1:] for f in ("-h", "--help", "-v", "-V", "--version"))

    def extract_cid_from_argv(self, argv: list[str]) -> str | None:
        return None

    def parse_cid_from_lsof(self, lsof_output: str) -> str | None:
        return None

    def rebuild_resume_argv(self, argv: list[str], conversation_id: str | None) -> list[str]:
        return list(argv)

    def apply_preset_to_argv(
        self,
        argv: list[str],
        conversation_id: str | None,
        preset: dict[str, Any] | None,
    ) -> list[str]:
        return list(argv)


class DeepSeekAdapter(AgentAdapter):
    """DeepSeek（支持 Keychain API Key 多账号槽位一键切换）。"""

    def __init__(self) -> None:
        kwargs: dict[str, Any] = dict(
            agent_id="deepseek",
            display_name="DeepSeek",
            short_label="DeepSeek",
            magpie_agent="deepseek",
            wrap_cmd="deepseek-wrap",
            bin_name="deepseek",
            keychain_service="agy-keep.live.deepseek",
            keychain_account="default",
            supports_resume=False,
        )
        if "hot_switch_without_restart" in getattr(AgentAdapter, "__dataclass_fields__", ()):
            kwargs["hot_switch_without_restart"] = True
        super().__init__(**kwargs)

    def resolve_binary(self) -> str:
        return shutil.which("deepseek") or "deepseek"

    def matches_process(self, comm: str, args: str) -> bool:
        c = os.path.basename(comm or "").lower()
        parts = (args or "").split()
        first = os.path.basename(parts[0]).lower() if parts else ""
        if c == "deepseek-wrap" or first == "deepseek-wrap":
            return False
        if not (c == "deepseek" or first == "deepseek"):
            return False
        return not any(f in parts[1:] for f in ("-h", "--help", "-v", "-V", "--version"))

    def extract_cid_from_argv(self, argv: list[str]) -> str | None:
        return None

    def parse_cid_from_lsof(self, lsof_output: str) -> str | None:
        return None

    def rebuild_resume_argv(self, argv: list[str], conversation_id: str | None) -> list[str]:
        return list(argv)

    def apply_preset_to_argv(
        self,
        argv: list[str],
        conversation_id: str | None,
        preset: dict[str, Any] | None,
    ) -> list[str]:
        return list(argv)


_PI_NON_INTERACTIVE_FLAGS = frozenset({
    "-h", "--help", "-v", "-V", "--version", "-p", "--print", "--no-session",
})
_PI_NON_INTERACTIVE_SUBCOMMANDS = frozenset({
    "install", "remove", "uninstall", "update", "list", "config", "auth", "mcp", "help",
})
_PI_VAL_FLAGS = frozenset({
    "-m", "--model", "--provider", "--thinking", "--session", "--fork", "--session-dir",
    "--agent-dir", "-c", "--config", "-t", "--tools", "-xt", "--exclude-tools",
    "-e", "--extension", "-n", "--name", "--models", "--mode",
})


class PiAdapter(AgentAdapter):
    """Pi Coding Agent（识别交互式 pi 终端会话、会话 JSONL 活动状态与托管恢复）。"""

    _session_path_cache: dict[str, Path] = {}

    def __init__(self) -> None:
        kwargs: dict[str, Any] = dict(
            agent_id="pi",
            display_name="Pi",
            short_label="Pi",
            magpie_agent="pi",
            wrap_cmd="pi-wrap",
            bin_name="pi",
            keychain_service="agy-keep.live.pi",
            keychain_account="default",
            supports_resume=True,
        )
        if "hot_switch_without_restart" in getattr(AgentAdapter, "__dataclass_fields__", ()):
            kwargs["hot_switch_without_restart"] = True
        super().__init__(**kwargs)

    @staticmethod
    def _encode_cwd_slug(cwd: str) -> str:
        norm = os.path.normpath(os.path.expanduser(cwd)).lstrip("/\\")
        slug = norm.replace("/", "-").replace("\\", "-").replace(":", "-")
        return f"--{slug}--" if slug else ""

    def extract_cid_from_argv(self, argv: list[str]) -> str | None:
        for idx, tok in enumerate(argv):
            if tok in ("--session", "--session-id") and idx + 1 < len(argv):
                m = UUID_RE.search(str(argv[idx + 1]))
                if m:
                    return m.group(0).lower()
            elif tok.startswith(("--session=", "--session-id=")):
                m = UUID_RE.search(tok.split("=", 1)[1])
                if m:
                    return m.group(0).lower()
        return None

    def parse_cid_from_lsof(self, lsof_output: str) -> str | None:
        found: list[str] = []
        for line in (lsof_output or "").splitlines():
            if not line.startswith("n"):
                continue
            p_str = line[1:].strip()
            if "/.pi/agent/sessions/" in p_str and p_str.endswith(".jsonl"):
                m = UUID_RE.search(Path(p_str).name)
                if m:
                    found.append(m.group(0).lower())
        return found[-1] if found else None

    def fallback_cid_from_disk(
        self,
        cwd: str | None = None,
        started_after: float = 0.0,
        exclude_cids: set[str] | None = None,
    ) -> str | None:
        if not cwd:
            return None
        sess_root = Path.home() / ".pi" / "agent" / "sessions"
        slug = self._encode_cwd_slug(cwd)
        proj_dir = sess_root / slug if slug else None
        if proj_dir is None or not proj_dir.is_dir():
            return None
        excluded = {str(x).strip().lower() for x in (exclude_cids or set()) if x}
        cands: list[tuple[float, float, str]] = []
        try:
            for fp in proj_dir.glob("*.jsonl"):
                if "_pi-task-" in fp.name:
                    continue
                m = UUID_RE.search(fp.name)
                if not m:
                    continue
                cid = m.group(0).lower()
                if cid in excluded:
                    continue
                st = fp.stat()
                if started_after and st.st_mtime < started_after - 3.0:
                    continue
                birth = float(getattr(st, "st_birthtime", 0.0) or st.st_ctime or st.st_mtime)
                cands.append((st.st_mtime, birth, cid))
        except OSError:
            return None
        if not cands:
            return None
        cands.sort(key=lambda x: x[0], reverse=True)
        if started_after > 0 and len(cands) > 1:
            newly = [cid for _, b, cid in cands if b >= started_after - 3.0]
            if len(newly) == 1:
                return newly[0]
            if len(newly) > 1:
                return None
        return cands[0][2]

    def _resolve_session_path(self, conversation_id: str) -> Path | None:
        cached = self._session_path_cache.get(conversation_id)
        if cached is not None and cached.exists():
            return cached
        sess_root = Path.home() / ".pi" / "agent" / "sessions"
        if not sess_root.is_dir():
            return None
        try:
            for fp in sess_root.glob(f"*/*{conversation_id}*.jsonl"):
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

        def _is_msg(e: dict[str, Any]) -> bool:
            return str(e.get("type") or "") == "message" and isinstance(e.get("message"), dict)

        events = [e for e in read_jsonl_tail(fp, predicate=_is_msg) if _is_msg(e)]
        if not events:
            return None
        last_msg = events[-1]["message"]
        role = str(last_msg.get("role") or "")
        stop = str(last_msg.get("stopReason") or "")
        if role == "assistant":
            if stop in ("stop", "end_turn", "length", "max_tokens"):
                return make_activity("idle", idle_seconds=idle, turn_finished=True, signal=f"pi_{stop}")
            if stop in ("aborted", "error", "canceled"):
                return make_activity("idle", idle_seconds=idle, turn_finished=True, signal=f"pi_{stop}")
            if stop == "toolUse":
                if idle > STALE_NONTERMINAL_SEC:
                    return make_activity("unknown", idle_seconds=idle, turn_finished=False, signal="pi_stale_tool")
                return make_activity("running_tool", idle_seconds=idle, turn_finished=False, signal="pi_tool_use")
            if idle > STALE_NONTERMINAL_SEC:
                return make_activity("unknown", idle_seconds=idle, turn_finished=False, signal="pi_stale_stream")
            return make_activity("generating", idle_seconds=idle, turn_finished=False, signal="pi_streaming")
        if idle > STALE_NONTERMINAL_SEC:
            return make_activity("unknown", idle_seconds=idle, turn_finished=False, signal="pi_stale_user")
        return make_activity("thinking", idle_seconds=idle, turn_finished=False, signal=f"pi_{role or 'turn'}")

    def resolve_binary(self) -> str:
        return shutil.which("pi") or "pi"

    @staticmethod
    def _is_interactive_pi_tail(tail: list[str]) -> bool:
        prev_val_flag = ""
        first_pos = ""
        for tok in tail:
            if prev_val_flag:
                if prev_val_flag == "--mode" and tok.strip().lower() in ("json", "rpc"):
                    return False
                prev_val_flag = ""
                continue
            if tok == "--":
                break
            if tok in _PI_NON_INTERACTIVE_FLAGS:
                return False
            if tok.startswith("--mode="):
                if tok.split("=", 1)[1].strip().lower() in ("json", "rpc"):
                    return False
                continue
            if tok in _PI_VAL_FLAGS:
                prev_val_flag = tok
                continue
            if tok.startswith("-"):
                continue
            if not first_pos:
                first_pos = tok.strip().lower()
        return first_pos not in _PI_NON_INTERACTIVE_SUBCOMMANDS

    def matches_process(self, comm: str, args: str) -> bool:
        parts = (args or "").split()
        if not parts:
            return False
        comm_base = os.path.basename(comm or "").lower()
        first_base = os.path.basename(parts[0]).lower()
        if comm_base == "pi-wrap" or first_base == "pi-wrap":
            return False
        if comm_base == "pi" or first_base == "pi":
            # Node 进程改写 process.title='pi' 后 argv[0] 可能也是 'pi'
            tail = parts[1:] if first_base == "pi" else (parts[2:] if len(parts) > 1 and os.path.basename(parts[1]).lower() == "pi" else parts[1:])
            return self._is_interactive_pi_tail(tail)
        if comm_base == "node" or first_base == "node":
            for idx, tok in enumerate(parts[1:], start=1):
                if tok.startswith("-"):
                    continue
                low_tok = tok.lower()
                b_tok = os.path.basename(low_tok)
                if b_tok in ("pi", "pi.js") or "/pi-coding-agent/" in low_tok:
                    return self._is_interactive_pi_tail(parts[idx + 1 :])
                break
        return False

    def rebuild_resume_argv(self, argv: list[str], conversation_id: str | None) -> list[str]:
        cleaned: list[str] = []
        idx = 0
        while idx < len(argv):
            arg = argv[idx]
            if arg in ("--session", "--session-id"):
                idx += 2
                continue
            if arg.startswith(("--session=", "--session-id=")):
                idx += 1
                continue
            if arg in ("--continue", "-c", "--resume", "-r"):
                idx += 1
                continue
            cleaned.append(arg)
            idx += 1
        if conversation_id:
            return ["--session", conversation_id, *cleaned]
        return list(cleaned)

    def apply_preset_to_argv(
        self,
        argv: list[str],
        conversation_id: str | None,
        preset: dict[str, Any] | None,
    ) -> list[str]:
        return list(argv)
