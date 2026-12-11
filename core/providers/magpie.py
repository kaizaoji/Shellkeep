"""Magpie 后端适配器：统一复用本机官方 magpie CLI 管理 agy-cli / codex / claude 多账号与实时额度。"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
import json
import os
from pathlib import Path
import shutil
import subprocess
import threading
from typing import Any

from ..adapters import AGENT_ORDER, get_adapter, normalize_agent_id
from .. import engine
from .base import AccountProvider


HOME = Path.home()
_FRESH_QUOTA_LOCK = threading.Lock()
# 持久化缓存 magpie quota refresh 返回的最新实时读数（STATE_ROOT/quota_cache.json，0600），
# 按 readAt 单调时间戳防止重启或升级后回弹到 magpie accounts --json 的数小时前旧快照
_FRESH_QUOTA_CACHE: dict[tuple[str, str], dict[str, Any]] = {}
_FRESH_QUOTA_LOADED_PATH: Path | None = None


def _quota_cache_path() -> Path:
    return engine.STATE_ROOT / "quota_cache.json"


def _ensure_quota_cache_loaded_locked() -> None:
    global _FRESH_QUOTA_LOADED_PATH
    path = _quota_cache_path()
    if _FRESH_QUOTA_LOADED_PATH == path:
        return
    _FRESH_QUOTA_CACHE.clear()
    _FRESH_QUOTA_LOADED_PATH = path
    try:
        if not path.exists():
            return
        raw = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            return
        for k, val in raw.items():
            if not isinstance(k, str) or ":" not in k or not isinstance(val, dict):
                continue
            ag, user = k.split(":", 1)
            if ag and user and isinstance(val.get("windows"), list):
                _FRESH_QUOTA_CACHE[(ag, user)] = val
    except Exception:
        pass


def _save_quota_cache_locked() -> None:
    path = _quota_cache_path()
    try:
        payload = {f"{ag}:{user}": val for (ag, user), val in _FRESH_QUOTA_CACHE.items()}
        engine.write_private_json(path, payload)
    except Exception:
        pass


def _parse_iso_ts(raw: Any) -> float:
    if not isinstance(raw, str) or not raw.strip():
        return 0.0
    try:
        return datetime.fromisoformat(raw.strip().replace("Z", "+00:00")).timestamp()
    except Exception:
        return 0.0


def _record_fresh_cards(ag: str, cards: list[dict[str, Any]]) -> None:
    with _FRESH_QUOTA_LOCK:
        _ensure_quota_cache_loaded_locked()
        changed = False
        for card in cards:
            if not isinstance(card, dict) or card.get("error") or card.get("readError"):
                continue
            user = str(card.get("user") or card.get("account") or "").strip()
            if not user:
                continue
            windows = card.get("windows")
            if not isinstance(windows, list) or not windows:
                continue
            read_at = str(card.get("readAt") or card.get("asOf") or "")
            new_ts = _parse_iso_ts(read_at)
            key = (ag, user)
            prev = _FRESH_QUOTA_CACHE.get(key)
            prev_ts = _parse_iso_ts(prev.get("readAt")) if prev else 0.0
            if prev and prev_ts > 0 and (new_ts <= 0 or prev_ts > new_ts):
                continue
            _FRESH_QUOTA_CACHE[key] = {
                "readAt": read_at,
                "asOf": str(card.get("asOf") or read_at),
                "windows": windows,
                "plan": card.get("plan"),
                "lapsed": card.get("lapsed"),
            }
            changed = True
        if changed:
            _save_quota_cache_locked()


def _merge_fresh_quota(ag: str, item: dict[str, Any]) -> None:
    user = str(item.get("user") or "").strip()
    if not user:
        return
    with _FRESH_QUOTA_LOCK:
        _ensure_quota_cache_loaded_locked()
        fresh = _FRESH_QUOTA_CACHE.get((ag, user))
    if not fresh:
        return
    item_ts = _parse_iso_ts(item.get("readAt") or item.get("asOf"))
    fresh_ts = _parse_iso_ts(fresh.get("readAt"))
    if fresh_ts > item_ts:
        item["windows"] = fresh["windows"]
        item["readAt"] = fresh["readAt"]
        if fresh.get("asOf"):
            item["asOf"] = fresh["asOf"]
        if fresh.get("plan"):
            item["plan"] = fresh["plan"]
        if fresh.get("lapsed") is not None:
            item["lapsed"] = fresh["lapsed"]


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
                _merge_fresh_quota(ag, item)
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
            cards = parse_magpie_accounts_json(proc.stdout or "[]")
        except ValueError:
            return True, "已刷新"
        _record_fresh_cards(ag, cards)
        errors = [
            str(c.get("error") or c.get("readError"))
            for c in cards
            if isinstance(c, dict) and (c.get("error") or c.get("readError"))
        ]
        if errors:
            raw_err = errors[0]
            if "not eligible for Antigravity" in raw_err or "Eligibility" in raw_err:
                return False, "该新 AGY 账号尚未完成 Google 首次资格验证：切入后在终端打开验证链接完成认证，再点「重启」即可恢复额度读取。"
            if "temporarily unavailable" in raw_err.lower():
                return False, f"官方额度接口暂时不可用，沿用上次缓存（{raw_err[:120]}）"
            return False, f"部分账号额度读取失败：{raw_err[:160]}"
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
        try:
            sw = subprocess.run(
                [magpie_bin, "accounts", "switch", adapter.magpie_agent, target],
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
                stdin=subprocess.DEVNULL,
            )
        except subprocess.TimeoutExpired:
            return False, f"Magpie 切换 {adapter.short_label} 超时（30 秒），请核对当前账号状态后重试"
        if sw.returncode != 0:
            raw_err = (sw.stderr or sw.stdout or "").strip()
            clean_lines = [
                ln.strip()
                for ln in raw_err.splitlines()
                if ln.strip()
                and "plugin: host starts with no proxy" not in ln
                and "plugin: Please provide a form" not in ln
            ]
            err = "\n".join(clean_lines) or raw_err
            return False, f"Magpie 切换 {adapter.short_label} 失败（退出码 {sw.returncode}）：{err}"
        return True, f"已通过 Magpie 将 {adapter.short_label} 切换到 {target}"
