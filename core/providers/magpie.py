"""Magpie 后端适配器：统一复用本机官方 magpie CLI 管理 agy-cli / codex / claude 多账号与实时额度。"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import shutil
import subprocess
from typing import Any

from ..adapters import AGENT_ORDER, get_adapter, normalize_agent_id
from .base import AccountProvider


HOME = Path.home()


def parse_magpie_accounts_json(raw_output: str) -> list[dict[str, Any]]:
    """解析 magpie accounts <agent> --json 输出（自动跳过前置插件日志行）。"""
    text = raw_output.strip()
    if not text:
        return []
    start = text.find("[")
    end = text.rfind("]")
    if start == -1 or end == -1 or end < start:
        raise ValueError(f"无法从 magpie 输出解析账号 JSON：{text[:200]}")
    data = json.loads(text[start : end + 1])
    if not isinstance(data, list):
        raise ValueError("magpie 账号输出格式不是数组")
    return data


def resolve_magpie_binary() -> str | None:
    env_bin = os.environ.get("MAGPIE_BIN")
    if env_bin and Path(env_bin).is_file():
        return env_bin
    for candidate in (
        shutil.which("magpie"),
        str(HOME / ".local/bin/magpie"),
        "/Applications/magpie.app/Contents/MacOS/magpie",
    ):
        if candidate and Path(candidate).exists():
            return candidate
    return None


class MagpieProvider(AccountProvider):
    name = "magpie"
    display_name = "Magpie（三端多账号池 + 实时额度）"
    supports_direct_switch = True
    supports_multi_quota = True

    def is_available(self) -> bool:
        return resolve_magpie_binary() is not None

    def list_accounts(self, agent: str = "agy") -> list[dict[str, Any]]:
        ag = normalize_agent_id(agent)
        # Kimi / DeepSeek 非 Magpie 原生订阅池，自动回退读取本地 Keychain 独立槽位
        if ag in ("kimi", "deepseek"):
            from .native import NativeProvider
            return NativeProvider().list_accounts(ag, query_usage=False)
        magpie_bin = resolve_magpie_binary()
        if not magpie_bin:
            raise FileNotFoundError("未找到 magpie 命令")
        adapter = get_adapter(ag)
        proc = subprocess.run(
            [magpie_bin, "accounts", adapter.magpie_agent, "--json"],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        if proc.returncode != 0:
            err = (proc.stderr or proc.stdout).strip()
            raise RuntimeError(f"查询 Magpie ({adapter.short_label}) 账号失败（退出码 {proc.returncode}）：{err}")
        items = parse_magpie_accounts_json(proc.stdout)
        for item in items:
            if isinstance(item, dict):
                item["cli_agent"] = ag
        return items

    def list_all_accounts(self) -> tuple[dict[str, list[dict[str, Any]]], dict[str, str]]:
        """并发查询 agy / codex / claude 三端账号与实时额度，耗时仅等于单次查询。"""
        accounts_map: dict[str, list[dict[str, Any]]] = {ag: [] for ag in AGENT_ORDER}
        errors_map: dict[str, str] = {ag: "" for ag in AGENT_ORDER}

        def _fetch(ag: str) -> tuple[str, list[dict[str, Any]], str]:
            try:
                return ag, self.list_accounts(ag), ""
            except Exception as exc:
                return ag, [], str(exc)

        with ThreadPoolExecutor(max_workers=len(AGENT_ORDER)) as pool:
            for ag, items, err in pool.map(_fetch, AGENT_ORDER):
                accounts_map[ag] = items
                errors_map[ag] = err
        return accounts_map, errors_map

    def refresh_quota(self, agent: str = "agy", user: str | None = None) -> tuple[bool, str]:
        """让 Magpie 立即重新读额度（magpie quota refresh）。
        `magpie accounts --json` 只返回 Magpie 缓存的上次读数，不调这个的话「刷新」拿到的一直是旧数据。
        不传 user 时刷新这一端全部账号。"""
        ag = normalize_agent_id(agent)
        if ag in ("kimi", "deepseek"):
            return True, "已同步本地 Keychain 槽位"
        magpie_bin = resolve_magpie_binary()
        if not magpie_bin:
            return False, "未找到 magpie 命令"
        adapter = get_adapter(ag)
        cmd = [magpie_bin, "quota", "refresh", adapter.magpie_agent]
        if user:
            cmd.append(user)
        cmd.append("--json")
        try:
            proc = subprocess.run(
                cmd, capture_output=True, text=True, timeout=90, check=False, stdin=subprocess.DEVNULL
            )
        except subprocess.TimeoutExpired:
            return False, "Magpie 读取额度超时（90 秒），请稍后再试"
        if proc.returncode != 0:
            return False, f"Magpie 读取 {adapter.short_label} 额度失败（退出码 {proc.returncode}）"
        try:
            cards = json.loads(proc.stdout or "[]")
        except ValueError:
            return True, "已刷新"
        errors = [str(c.get("error")) for c in cards if isinstance(c, dict) and c.get("error")]
        if errors:
            return False, f"部分账号额度读取失败：{errors[0][:120]}"
        return True, "已刷新"

    def switch_account(self, target: str, agent: str = "agy") -> tuple[bool, str]:
        ag = normalize_agent_id(agent)
        if ag in ("kimi", "deepseek"):
            from .native import NativeProvider
            return NativeProvider().switch_account(target, agent=ag)
        magpie_bin = resolve_magpie_binary()
        if not magpie_bin:
            return False, "未找到 magpie 命令"
        adapter = get_adapter(ag)
        sw = subprocess.run(
            [magpie_bin, "accounts", "switch", adapter.magpie_agent, target],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        if sw.returncode != 0:
            err = (sw.stderr or sw.stdout).strip()
            return False, f"Magpie 切换 {adapter.short_label} 失败（退出码 {sw.returncode}）：{err}"
        return True, f"已通过 Magpie 将 {adapter.short_label} 切换到 {target}"
