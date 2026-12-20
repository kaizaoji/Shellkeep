"""扩展品牌适配器：GitHub Copilot / Kimi / DeepSeek。"""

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
