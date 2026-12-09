"""账号后端抽象接口，支持 Magpie 联动模式与无 Magpie 独立模式。"""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any


class AccountProvider(ABC):
    name: str = "base"
    display_name: str = "未知后端"
    supports_direct_switch: bool = False
    supports_multi_quota: bool = False

    @abstractmethod
    def is_available(self) -> bool:
        """检测该后端在当前机器是否可用。"""

    @abstractmethod
    def list_accounts(self) -> list[dict[str, Any]]:
        """返回账号列表，每项包含 user、active、windows 等字段。"""

    def get_active_account(self) -> str | None:
        for acc in self.list_accounts():
            if acc.get("active"):
                return str(acc.get("user") or "")
        return None

    def pick_best_account(self) -> str | None:
        """从非当前激活账号中挑选综合剩余额度最高的账号。"""
        accounts = self.list_accounts()
        candidates: list[tuple[float, str]] = []
        for acc in accounts:
            if acc.get("active") or not acc.get("on", True):
                continue
            user = str(acc.get("user") or "")
            if not user:
                continue
            windows = acc.get("windows") or []
            rems = [float(w["remaining"]) for w in windows if isinstance(w.get("remaining"), (int, float))]
            score = sum(rems) / len(rems) if rems else 0.0
            candidates.append((score, user))
        if not candidates:
            return None
        candidates.sort(key=lambda item: item[0], reverse=True)
        return candidates[0][1]

    @abstractmethod
    def switch_account(self, target: str) -> tuple[bool, str]:
        """执行切号动作，返回 (是否成功, 说明信息)。"""
