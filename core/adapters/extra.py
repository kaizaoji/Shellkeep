"""扩展品牌适配器：GitHub Copilot / Kimi / DeepSeek。"""

from __future__ import annotations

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
        )

    def resolve_binary(self) -> str:
        return shutil.which("gh") or "gh"

    def matches_process(self, comm: str, args: str) -> bool:
        low = (args or "").lower()
        return "gh copilot" in low or "copilot-cli" in low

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
        )

    def resolve_binary(self) -> str:
        return shutil.which("kimi") or "kimi"

    def matches_process(self, comm: str, args: str) -> bool:
        c = (comm or "").lower()
        return c == "kimi" or c.endswith("/kimi")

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
        )

    def resolve_binary(self) -> str:
        return shutil.which("deepseek") or "deepseek"

    def matches_process(self, comm: str, args: str) -> bool:
        c = (comm or "").lower()
        return c == "deepseek" or c.endswith("/deepseek")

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
