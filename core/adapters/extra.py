"""扩展品牌适配器：GitHub Copilot / Kimi / DeepSeek / Pi。"""

from __future__ import annotations

import os
import shutil
from typing import Any

from . import AgentAdapter


class CopilotAdapter(AgentAdapter):
    """GitHub Copilot（支持 Magpie copilot 账号池与独立槽位）。"""

    def __init__(self) -> None:
        super().__init__(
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
        super().__init__(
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
        super().__init__(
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
    """Pi Coding Agent（识别交互式 pi 终端会话并支持托管与定位）。"""

    def __init__(self) -> None:
        super().__init__(
            agent_id="pi",
            display_name="Pi",
            short_label="Pi",
            magpie_agent="pi",
            wrap_cmd="pi-wrap",
            bin_name="pi",
            keychain_service="agy-keep.live.pi",
            keychain_account="default",
            supports_resume=False,
        )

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
