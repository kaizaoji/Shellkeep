"""多 CLI 适配器注册表：统一抽象 Antigravity (agy) / Codex / Claude Code 的会话捕获、恢复与进程识别。"""

from __future__ import annotations

from dataclasses import dataclass
import re
import shlex
from typing import Any


UUID_RE = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")

AGENT_ORDER: tuple[str, ...] = ("agy", "codex", "claude", "copilot", "kimi", "deepseek")


def normalize_agent_id(raw: str | None) -> str:
    """将各种别名统一归一化为 agy / codex / claude / copilot / kimi / deepseek。"""
    val = str(raw or "agy").strip().lower()
    if val in ("agy", "agy-cli", "antigravity", "agy-native"):
        return "agy"
    if val in ("codex", "codex-cli", "openai-codex"):
        return "codex"
    if val in ("claude", "claude-code", "anthropic"):
        return "claude"
    if val in ("copilot", "github", "github-copilot", "gh-copilot"):
        return "copilot"
    if val in ("kimi", "moonshot", "kimi-cli"):
        return "kimi"
    if val in ("deepseek", "deepseek-cli"):
        return "deepseek"
    return "agy"


@dataclass(frozen=True)
class AgentAdapter:
    """单个 AI CLI 的生命周期适配规范。"""

    agent_id: str
    display_name: str
    short_label: str
    magpie_agent: str
    wrap_cmd: str
    bin_name: str
    keychain_service: str = ""
    keychain_account: str = ""

    def resolve_binary(self) -> str:
        raise NotImplementedError

    def matches_process(self, comm: str, args: str) -> bool:
        raise NotImplementedError

    def extract_cid_from_argv(self, argv: list[str]) -> str | None:
        raise NotImplementedError

    def parse_cid_from_lsof(self, lsof_output: str) -> str | None:
        raise NotImplementedError

    def fallback_cid_from_disk(self, cwd: str | None = None, started_after: float = 0.0) -> str | None:
        return None

    def rebuild_resume_argv(self, argv: list[str], conversation_id: str | None) -> list[str]:
        raise NotImplementedError

    def apply_preset_to_argv(
        self,
        argv: list[str],
        conversation_id: str | None,
        preset: dict[str, Any] | None,
    ) -> list[str]:
        raise NotImplementedError

    def format_resume_command(self, argv: list[str]) -> str:
        return " ".join([self.bin_name, *(shlex.quote(a) for a in argv)])

    def detect_activity(self, conversation_id: str | None, active_window_sec: float = 5.0) -> str:
        return "idle"

    def to_meta_dict(self) -> dict[str, Any]:
        return {
            "id": self.agent_id,
            "display_name": self.display_name,
            "short_label": self.short_label,
            "magpie_agent": self.magpie_agent,
            "wrap_cmd": self.wrap_cmd,
            "bin_name": self.bin_name,
        }


_ADAPTER_INSTANCES: dict[str, AgentAdapter] = {}


def _instantiate_adapter(ag: str) -> AgentAdapter:
    if ag == "agy":
        from .agy import AgyAdapter
        return AgyAdapter()
    if ag == "codex":
        from .codex import CodexAdapter
        return CodexAdapter()
    if ag == "claude":
        from .claude import ClaudeAdapter
        return ClaudeAdapter()
    from .extra import CopilotAdapter, DeepSeekAdapter, KimiAdapter
    if ag == "copilot":
        return CopilotAdapter()
    if ag == "kimi":
        return KimiAdapter()
    return DeepSeekAdapter()


class _LazyAdaptersDict(dict[str, AgentAdapter]):
    """按需懒加载单平台适配器（使 `*-wrap` 进程无需导入其余 5 个平台模块），同时完整保持 `ADAPTERS[k]` 兼容。"""

    def _ensure_all(self) -> None:
        for ag in AGENT_ORDER:
            _ = self[ag]

    def __getitem__(self, key: str) -> AgentAdapter:
        ag = normalize_agent_id(key)
        inst = _ADAPTER_INSTANCES.get(ag)
        if inst is None:
            inst = _instantiate_adapter(ag)
            _ADAPTER_INSTANCES[ag] = inst
            super().__setitem__(ag, inst)
        return inst

    def __contains__(self, key: object) -> bool:
        return isinstance(key, str) and normalize_agent_id(key) in AGENT_ORDER

    def __iter__(self):
        return iter(AGENT_ORDER)

    def __len__(self) -> int:
        return len(AGENT_ORDER)

    def keys(self):  # type: ignore[override]
        self._ensure_all()
        return super().keys()

    def values(self):  # type: ignore[override]
        self._ensure_all()
        return super().values()

    def items(self):  # type: ignore[override]
        self._ensure_all()
        return super().items()

    def get(self, key: str, default: Any = None) -> Any:  # type: ignore[override]
        if not isinstance(key, str) or key.strip().lower() not in AGENT_ORDER and normalize_agent_id(key) != key.strip().lower():
            # 若传入未知键且 normalize 回落到默认 agy，先校验是否真属于已知别名
            raw = str(key or "").strip().lower()
            if raw not in ("agy", "agy-cli", "antigravity", "agy-native", "codex", "codex-cli", "openai-codex", "claude", "claude-code", "anthropic", "copilot", "github", "github-copilot", "gh-copilot", "kimi", "moonshot", "kimi-cli", "deepseek", "deepseek-cli"):
                return default
        try:
            return self[key]
        except Exception:
            return default


ADAPTERS: dict[str, AgentAdapter] = _LazyAdaptersDict()


def __getattr__(name: str) -> Any:
    if name == "AgyAdapter":
        from .agy import AgyAdapter
        return AgyAdapter
    if name == "CodexAdapter":
        from .codex import CodexAdapter
        return CodexAdapter
    if name == "ClaudeAdapter":
        from .claude import ClaudeAdapter
        return ClaudeAdapter
    if name in ("CopilotAdapter", "KimiAdapter", "DeepSeekAdapter"):
        from . import extra
        return getattr(extra, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def get_adapter(agent: str | None = "agy") -> AgentAdapter:
    return ADAPTERS[normalize_agent_id(agent)]


def list_adapters() -> list[AgentAdapter]:
    return [ADAPTERS[k] for k in AGENT_ORDER]
