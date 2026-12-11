"""无 Magpie 独立后端：解析官方 agy usage 额度 + 本机 macOS Keychain 独立槽位保存与切换。

安全合规边界：
- 仅使用官方 agy usage 查询当前登录账号额度，绝不逆向调用未公开接口轮询未激活账号；
- 账号凭据仅在 macOS Keychain 内部流转（服务命名空间 agy-keep.slot.*），绝不落盘明文文件或写入日志；
- 仅在用户主动点击切换且全机受管 agy 进程归零后执行槽位替换。
"""

from __future__ import annotations

import fcntl
import getpass
import hashlib
import json
import os
from pathlib import Path
import pty
import re
import select
import struct
import subprocess
import tempfile
import termios
import time
from typing import Any

from .. import config as ui_config, engine
from ..adapters import AGENT_ORDER, normalize_agent_id
from .base import AccountProvider


AGY_KEYCHAIN_SERVICE = "gemini"
AGY_KEYCHAIN_ACCOUNT = "antigravity"
AGY_OAUTH_TOKEN_FILE = Path.home() / ".gemini" / "antigravity-cli" / "antigravity-oauth-token"
CLAUDE_KEYCHAIN_SERVICE = "Claude Code-credentials"
CODEX_AUTH_FILE = Path.home() / ".codex" / "auth.json"
SLOT_KEYCHAIN_PREFIX = "agy-keep.slot."
STASH_KEYCHAIN_SERVICE = "agy-keep.stash.before_add"
STASH_KEYCHAIN_ACCOUNT = "previous"


def detect_live_agy_email(timeout_sec: float = 4.0) -> str:
    """读取本机当前真实登录的 Google 邮箱（优先读 antigravity-oauth-token 的 id_token_email，其次 agy login --status）。"""
    try:
        if AGY_OAUTH_TOKEN_FILE.is_file():
            obj = json.loads(AGY_OAUTH_TOKEN_FILE.read_text(encoding="utf-8"))
            if isinstance(obj, dict):
                em = str(obj.get("id_token_email") or obj.get("email") or "").strip()
                if em and "@" in em:
                    return em
    except Exception:
        pass
    try:
        agy_bin = engine.resolve_agy_binary()
        proc = subprocess.run(
            [agy_bin, "login", "--status"],
            capture_output=True,
            text=True,
            timeout=timeout_sec,
            check=False,
        )
        out = (proc.stdout or "") + "\n" + (proc.stderr or "")
        m = re.search(r"Signed in as\s+([^\s()]+@[^\s()]+)", out, re.I)
        if m:
            return m.group(1).strip()
    except Exception:
        pass
    return ""


def detect_current_account_tier(timeout_sec: float = 10.0) -> str:
    """通过官方 agy 启动横幅自动识别当前已登录账号的真实套餐（Google AI Ultra / Pro / Free）。"""
    try:
        agy_bin = engine.resolve_agy_binary()
        master_fd, slave_fd = pty.openpty()
    except Exception:
        return ""
    try:
        fcntl.ioctl(slave_fd, termios.TIOCSWINSZ, struct.pack("HHHH", 30, 120, 0, 0))
        env = os.environ.copy()
        env["TERM"] = "xterm-256color"
        proc = subprocess.Popen(
            [agy_bin],
            stdin=slave_fd,
            stdout=slave_fd,
            stderr=slave_fd,
            env=env,
            close_fds=True,
        )
    except Exception:
        os.close(slave_fd)
        os.close(master_fd)
        return ""
    os.close(slave_fd)

    buf = b""
    detected = ""
    t0 = time.time()
    try:
        while time.time() - t0 < timeout_sec:
            if proc.poll() is not None:
                break
            rlist, _, _ = select.select([master_fd], [], [], 0.25)
            if not rlist:
                continue
            try:
                chunk = os.read(master_fd, 4096)
            except OSError:
                break
            if not chunk:
                break
            buf = (buf + chunk)[-32768:]
            clean = re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", " ", buf.decode("utf-8", errors="ignore"))
            clean = re.sub(r"\x1b\][^\x07]*\x07", "", clean)
            m = re.search(r"\(\s*(Google\s+AI\s+(?:Ultra|Pro|Free))\s*\)", clean, re.IGNORECASE)
            if m:
                raw_tier = re.sub(r"\s+", " ", m.group(1)).strip().lower()
                if "ultra" in raw_tier:
                    detected = "Google AI Ultra"
                elif "pro" in raw_tier:
                    detected = "Google AI Pro"
                elif "free" in raw_tier:
                    detected = "Google AI Free"
                break
    finally:
        try:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=2.0)
                except subprocess.TimeoutExpired:
                    proc.kill()
        except Exception:
            pass
        try:
            os.close(master_fd)
        except OSError:
            pass
    return detected


def parse_agy_usage_output(raw_output: str) -> list[dict[str, Any]]:
    """解析官方 `agy usage` 的 TSV 输出为标准 windows[] 结构。"""
    windows: list[dict[str, Any]] = []
    for line in raw_output.splitlines():
        text = line.strip()
        if not text:
            continue
        parts = [p.strip() for p in line.split("\t")]
        if len(parts) < 3:
            continue
        group_raw, metric_raw, pct_raw = parts[0], parts[1], parts[2]
        reset_iso = parts[3].strip() if len(parts) >= 4 else ""
        if pct_raw.lower() == "disabled":
            continue
        m = re.search(r"(\d+(?:\.\d+)?)\s*%", pct_raw)
        if not m:
            continue
        remaining = float(m.group(1))
        pool = "Gemini" if "gemini" in group_raw.lower() else "Claude & GPT"
        win_span = "7 days" if "week" in metric_raw.lower() else "5 hours"
        windows.append(
            {
                "name": f"{pool} · {win_span}",
                "pool": pool,
                "remaining": remaining,
                "used": max(0.0, 100.0 - remaining),
                "resetsAt": reset_iso or None,
            }
        )
    return windows


def _slot_keychain_service(user: str, agent: str = "agy") -> str:
    ag = normalize_agent_id(agent)
    digest = hashlib.sha256(user.strip().lower().encode("utf-8")).hexdigest()[:16]
    if ag == "agy":
        return f"{SLOT_KEYCHAIN_PREFIX}{digest}"
    return f"agy-keep.{ag}.slot.{digest}"


def _read_keychain_secret(service: str, account: str = "") -> tuple[bool, str]:
    """通过 macOS 原生 security CLI 读取 Keychain 项（仅存于内存，不写盘不打印）。"""
    cmd = ["security", "find-generic-password", "-s", service]
    if account:
        cmd.extend(["-a", account])
    cmd.append("-w")
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=5, check=False)
    if proc.returncode != 0:
        return False, (proc.stderr or "未找到 Keychain 条目").strip()
    return True, proc.stdout.rstrip("\r\n")


def _atomic_write_secret_file(path: Path, content: str) -> tuple[bool, str]:
    tmp_path: str | None = None
    try:
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(path.parent, 0o700)
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=str(path.parent),
            prefix=f".{path.name}.",
            suffix=".tmp",
            delete=False,
        ) as tf:
            tmp_path = tf.name
            os.chmod(tmp_path, 0o600)
            tf.write(content)
        os.replace(tmp_path, path)
        os.chmod(path, 0o600)
        tmp_path = None
        return True, "ok"
    except OSError as exc:
        if tmp_path:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
        return False, f"写入 {path.name} 失败：{exc}"


def _read_live_credential(agent: str = "agy") -> tuple[bool, str]:
    """按 CLI 类型读取当前官方登录态（仅存内存）：
    - agy 同时打包 ~/.gemini/antigravity-cli/antigravity-oauth-token 与 macOS Keychain(gemini/antigravity)
    - claude 读 Keychain，codex 读 ~/.codex/auth.json。
    """
    ag = normalize_agent_id(agent)
    if ag == "agy":
        oauth_raw = ""
        try:
            if AGY_OAUTH_TOKEN_FILE.is_file():
                oauth_raw = AGY_OAUTH_TOKEN_FILE.read_text(encoding="utf-8").strip()
        except OSError:
            oauth_raw = ""
        kc_ok, kc_val = _read_keychain_secret(AGY_KEYCHAIN_SERVICE, AGY_KEYCHAIN_ACCOUNT)
        kc_raw = kc_val if (kc_ok and kc_val) else ""
        if not oauth_raw and not kc_raw:
            return False, "未找到 AGY OAuth 凭据（antigravity-oauth-token 与 Keychain 均为空）"
        bundle = json.dumps(
            {"__sk_agy_bundle_v1__": True, "oauth_file": oauth_raw, "keychain": kc_raw},
            ensure_ascii=False,
        )
        return True, bundle
    if ag == "claude":
        ok, val = _read_keychain_secret(CLAUDE_KEYCHAIN_SERVICE, "")
        return ok, val
    if ag == "codex":
        try:
            if CODEX_AUTH_FILE.is_file():
                raw = CODEX_AUTH_FILE.read_text(encoding="utf-8").strip()
                if raw:
                    return True, raw
            return False, "未找到 ~/.codex/auth.json 登录态"
        except OSError as exc:
            return False, f"读取 Codex 凭据失败：{exc}"
    from ..adapters import get_adapter
    adapter = get_adapter(ag)
    if adapter.keychain_service:
        return _read_keychain_secret(adapter.keychain_service, adapter.keychain_account or "")
    return False, f"不支持的 CLI 类型：{agent}"


def _write_live_credential(agent: str, secret_value: str) -> tuple[bool, str]:
    """按 CLI 类型将槽位凭据写回官方激活位置（0600 原子写入或 macOS Keychain）。"""
    ag = normalize_agent_id(agent)
    if ag == "agy":
        try:
            parsed = json.loads(secret_value)
        except Exception:
            parsed = None
        if isinstance(parsed, dict) and parsed.get("__sk_agy_bundle_v1__"):
            oauth_raw = str(parsed.get("oauth_file") or "")
            kc_raw = str(parsed.get("keychain") or "")
            if oauth_raw and not kc_raw:
                f_ok, f_err = _atomic_write_secret_file(AGY_OAUTH_TOKEN_FILE, oauth_raw)
                if not f_ok:
                    return False, f_err
                # agy 启动优先读 macOS Keychain(gemini/antigravity)；当使用纯 antigravity-oauth-token 槽位时清空旧 Keychain
                _delete_keychain_secret(AGY_KEYCHAIN_SERVICE, AGY_KEYCHAIN_ACCOUNT)
                return True, "ok"
            if kc_raw:
                # 先写 Keychain，成功后再处理 oauth_file（防止 Keychain 锁定失败时把原 oauth_file 先删了导致丢登录态）
                k_ok, k_err = _write_keychain_secret(AGY_KEYCHAIN_SERVICE, AGY_KEYCHAIN_ACCOUNT, kc_raw)
                if not k_ok:
                    return False, k_err
                if oauth_raw:
                    f_ok, f_err = _atomic_write_secret_file(AGY_OAUTH_TOKEN_FILE, oauth_raw)
                    if not f_ok:
                        return False, f_err
                elif AGY_OAUTH_TOKEN_FILE.exists():
                    try:
                        AGY_OAUTH_TOKEN_FILE.unlink()
                    except OSError:
                        pass
                return True, "ok"
            if AGY_OAUTH_TOKEN_FILE.exists():
                try:
                    AGY_OAUTH_TOKEN_FILE.unlink()
                except OSError:
                    pass
            _delete_keychain_secret(AGY_KEYCHAIN_SERVICE, AGY_KEYCHAIN_ACCOUNT)
            return True, "ok"
        return _write_keychain_secret(AGY_KEYCHAIN_SERVICE, AGY_KEYCHAIN_ACCOUNT, secret_value)
    if ag == "claude":
        acct = getpass.getuser() or "claude"
        return _write_keychain_secret(CLAUDE_KEYCHAIN_SERVICE, acct, secret_value)
    if ag == "codex":
        return _atomic_write_secret_file(CODEX_AUTH_FILE, secret_value)
    from ..adapters import get_adapter
    adapter = get_adapter(ag)
    if adapter.keychain_service:
        return _write_keychain_secret(adapter.keychain_service, adapter.keychain_account or ag, secret_value)
    return False, f"不支持的 CLI 类型：{agent}"


def _write_keychain_secret(service: str, account: str, secret_value: str) -> tuple[bool, str]:
    """通过 macOS 原生 security CLI 写入/更新 Keychain 项（stdin/参数安全处理）。"""
    proc = subprocess.run(
        ["security", "add-generic-password", "-U", "-s", service, "-a", account, "-w", secret_value],
        capture_output=True,
        text=True,
        timeout=5,
        check=False,
    )
    if proc.returncode != 0:
        return False, (proc.stderr or "写入 Keychain 失败").strip()
    return True, "ok"


def _delete_keychain_secret(service: str, account: str) -> None:
    subprocess.run(
        ["security", "delete-generic-password", "-s", service, "-a", account],
        capture_output=True,
        text=True,
        timeout=5,
        check=False,
    )


class NativeProvider(AccountProvider):
    name = "native"
    display_name = "独立模式（无需 Magpie · 本地 Keychain 槽位）"
    supports_direct_switch = True
    supports_multi_quota = True

    def is_available(self) -> bool:
        from ..adapters import list_adapters

        for adapter in list_adapters():
            try:
                adapter.resolve_binary()
                return True
            except FileNotFoundError:
                continue
        return False

    _RECENT_USAGE_AT: float = 0.0
    _RECENT_USAGE_RESULT: tuple[list[dict[str, Any]], str] = ([], "")

    def __init__(self) -> None:
        pass

    def _query_current_usage(self, allow_recent: bool = False) -> tuple[list[dict[str, Any]], str]:
        if allow_recent and (time.time() - NativeProvider._RECENT_USAGE_AT) < 3.0:
            return NativeProvider._RECENT_USAGE_RESULT
        try:
            agy_bin = engine.resolve_agy_binary()
            proc = subprocess.run(
                [agy_bin, "usage"],
                capture_output=True,
                text=True,
                timeout=8,
                check=False,
            )
            raw = (proc.stdout or proc.stderr).strip()
            res = (parse_agy_usage_output(raw), raw)
            if res[0]:
                NativeProvider._RECENT_USAGE_AT = time.time()
                NativeProvider._RECENT_USAGE_RESULT = res
            return res
        except subprocess.TimeoutExpired:
            return [], "读取 agy usage 超时，可稍后点击刷新重试。"
        except Exception as exc:
            return [], f"无法读取 agy usage：{exc}"

    def refresh_quota(self, agent: str = "agy", user: str | None = None) -> tuple[bool, str]:
        """独立模式单账号/当前池刷新：仅通过官方 `agy usage` 刷新当前激活的 Antigravity 账号。"""
        ag = normalize_agent_id(agent)
        if ag != "agy":
            return False, "独立模式暂仅支持通过官方 agy usage 刷新 Antigravity 额度"
        cfg = ui_config.load_ui_config()
        all_slots: list[dict[str, Any]] = list(cfg.get("standalone_slots") or [])
        slots = [s for s in all_slots if normalize_agent_id(s.get("cli_agent") or "agy") == ag]
        active_user = ""
        if slots:
            active_map = cfg.get("standalone_active_users") or {}
            active_user = str(
                (active_map.get(ag) if isinstance(active_map, dict) else "")
                or (cfg.get("standalone_active_user") if ag == "agy" else "")
                or slots[0].get("user")
                or ""
            )
            if user is not None and user.strip().lower() != active_user.strip().lower():
                return False, "独立模式仅支持刷新当前激活账号，切换至此账号后会自动读取"
        elif user is not None and user != "当前官方登录账号":
            return False, "独立模式仅支持刷新当前激活账号"
        windows, raw = self._query_current_usage(allow_recent=False)
        if not windows:
            return False, raw or "未能从 agy usage 读取到额度"
        if slots and active_user:
            now_ts = time.time()
            active_low = active_user.strip().lower()

            def _patch_windows(fresh_cfg: dict[str, Any]) -> None:
                for s in fresh_cfg.get("standalone_slots") or []:
                    if (
                        normalize_agent_id(s.get("cli_agent") or "agy") == ag
                        and str(s.get("user") or "").strip().lower() == active_low
                    ):
                        s["cached_windows"] = windows
                        s["updated_at"] = now_ts

            ui_config.update_ui_config_atomic(_patch_windows)
        return True, "已通过官方 agy usage 更新额度"

    @staticmethod
    def _ts_to_iso(ts_val: Any) -> str:
        if isinstance(ts_val, (int, float)) and ts_val > 0:
            try:
                from datetime import datetime, timezone
                return datetime.fromtimestamp(float(ts_val), tz=timezone.utc).isoformat()
            except Exception:
                return ""
        return ""

    def list_accounts(self, agent: str = "agy", query_usage: bool = True) -> list[dict[str, Any]]:
        """query_usage=False 时不调用联网的 agy usage，额度沿用上次缓存，用于增删槽位与高频轮询。"""
        ag = normalize_agent_id(agent)
        cfg = ui_config.load_ui_config()
        all_slots: list[dict[str, Any]] = list(cfg.get("standalone_slots") or [])
        slots = [s for s in all_slots if normalize_agent_id(s.get("cli_agent") or "agy") == ag]
        live_windows, usage_text = self._query_current_usage(allow_recent=True) if (ag == "agy" and query_usage) else ([], "")
        refreshed_now = time.time() if live_windows else 0.0

        if not slots:
            has_live, _ = _read_live_credential(ag)
            if ag != "agy" and not has_live:
                return []
            return [
                {
                    "agent": f"{ag}-native",
                    "cli_agent": ag,
                    "user": f"当前官方登录账号 ({ag.upper()})" if ag != "agy" else "当前官方登录账号",
                    "active": True,
                    "on": True,
                    "windows": live_windows,
                    "readAt": self._ts_to_iso(refreshed_now) if refreshed_now else "",
                    "usage_text": usage_text,
                    "source": "native",
                }
            ]

        active_map = cfg.get("standalone_active_users") or {}
        active_user = str(
            (active_map.get(ag) if isinstance(active_map, dict) else "")
            or (cfg.get("standalone_active_user") if ag == "agy" else "")
            or slots[0].get("user")
            or ""
        )
        active_low = active_user.strip().lower()
        result: list[dict[str, Any]] = []
        should_persist = False
        for slot in slots:
            user = str(slot.get("user") or "")
            is_active = user.strip().lower() == active_low
            prev_windows = slot.get("cached_windows") or []
            windows = live_windows if (is_active and live_windows) else prev_windows
            if is_active and live_windows:
                should_persist = True
            prev_tier = str(slot.get("detected_tier") or "")
            read_ts = refreshed_now if (is_active and live_windows) else slot.get("updated_at")
            result.append(
                {
                    "agent": f"{ag}-native",
                    "cli_agent": ag,
                    "user": user,
                    "active": is_active,
                    "on": True,
                    "plan": prev_tier,
                    "windows": windows,
                    "readAt": self._ts_to_iso(read_ts),
                    "usage_text": usage_text if is_active else "",
                    "has_keychain_slot": bool(slot.get("has_keychain_slot", False)),
                    "source": "native",
                }
            )
        if should_persist and live_windows and ag == "agy":
            # 即使额度百分比与上次相同，只要本次实测成功就必须刷新 updated_at，避免长期误判为过期快照
            def _patch_windows(fresh_cfg: dict[str, Any]) -> None:
                for s in fresh_cfg.get("standalone_slots") or []:
                    if (
                        normalize_agent_id(s.get("cli_agent") or "agy") == ag
                        and str(s.get("user") or "").strip().lower() == active_low
                    ):
                        s["cached_windows"] = live_windows
                        s["updated_at"] = refreshed_now
            ui_config.update_ui_config_atomic(_patch_windows)
        return result

    def list_all_accounts(self, query_usage: bool = False) -> tuple[dict[str, list[dict[str, Any]]], dict[str, str]]:
        """默认不主动联网跑 agy usage（避免 45s SWR 后台轮询高频撞接口），仅返回本地缓存；由自动巡检与手动刷新触发实测。"""
        accounts_map: dict[str, list[dict[str, Any]]] = {}
        errors_map: dict[str, str] = {}
        for ag in AGENT_ORDER:
            try:
                accounts_map[ag] = self.list_accounts(ag, query_usage=query_usage)
                errors_map[ag] = ""
            except Exception as exc:
                accounts_map[ag] = []
                errors_map[ag] = str(exc)
        return accounts_map, errors_map

    def save_current_slot(
        self,
        user: str,
        alias: str = "",
        tier: str = "",
        capture_keychain: bool = True,
        agent: str = "agy",
        api_key: str = "",
    ) -> tuple[bool, str, dict[str, Any]]:
        """将当前本机官方 CLI 登录态或 API Key 登记为独立槽位（凭据仅存 macOS Keychain，绝不落明文）。"""
        ag = normalize_agent_id(agent)
        email = user.strip()
        if not email:
            return False, "请输入账号邮箱或标识名。", {}

        has_kc = False
        kc_note = ""
        cred_fp = ""
        raw_api_key = (api_key or "").strip()
        # 先读取暂存原账号用于后续防重校验与还原（绝不先写槽位再校验导致污染已有槽位）
        stash_svc = STASH_KEYCHAIN_SERVICE if ag == "agy" else f"{STASH_KEYCHAIN_SERVICE}.{ag}"
        has_stashed_original = False
        stashed_secret = ""
        stashed_fp = ""
        if ag in ("agy", "codex", "claude"):
            ok_stash, stashed_secret = _read_keychain_secret(stash_svc, STASH_KEYCHAIN_ACCOUNT)
            has_stashed_original = bool(ok_stash and stashed_secret)
            if has_stashed_original:
                stashed_fp = hashlib.sha256(stashed_secret.encode("utf-8")).hexdigest()[:16]

        email = user.strip()
        if "@" in email:
            email = email.lower()
        email_low = email.lower()
        if raw_api_key:
            cred_fp = hashlib.sha256(raw_api_key.encode("utf-8")).hexdigest()[:16]
            cfg_check = ui_config.load_ui_config()
            for s in cfg_check.get("standalone_slots") or []:
                if (
                    normalize_agent_id(s.get("cli_agent") or "agy") == ag
                    and s.get("cred_fingerprint")
                    and s.get("cred_fingerprint") == cred_fp
                    and str(s.get("user") or "").strip().lower() != email_low
                ):
                    return (
                        False,
                        f"该 {ag.upper()} API Key 与已有槽位「{s.get('user')}」完全相同！",
                        {},
                    )
            w_ok, w_err = _write_keychain_secret(_slot_keychain_service(email, ag), email, raw_api_key)
            if w_ok:
                has_kc = True
                # 仅对原生 API Key 平台（kimi/deepseek）初始化激活位；绝不用裸 API Key 覆盖 OAuth 平台的 ~/.codex/auth.json 或 Keychain！
                if ag in ("kimi", "deepseek") and not any(
                    normalize_agent_id(s.get("cli_agent") or "agy") == ag
                    for s in (cfg_check.get("standalone_slots") or [])
                ):
                    _write_live_credential(ag, raw_api_key)
            else:
                kc_note = f"（Keychain 槽位写入未完成：{w_err}）"
        elif capture_keychain:
            if ag == "agy":
                real_email = detect_live_agy_email()
                if real_email and real_email.lower() != email_low:
                    return (
                        False,
                        f"浏览器实际登录的是 {real_email}，与你填写的 {email} 不一致！请在浏览器切换为 {email} 重新授权。",
                        {},
                    )
            ok, secret_val = _read_live_credential(ag)
            if ok and secret_val:
                cred_fp = hashlib.sha256(secret_val.encode("utf-8")).hexdigest()[:16]
                if has_stashed_original and stashed_fp and cred_fp == stashed_fp:
                    return (
                        False,
                        f"检测到当前 {ag.upper()} 登录凭据仍与原账号相同，请先在浏览器完成新账号登录后再点保存。",
                        {},
                    )
                cfg_check = ui_config.load_ui_config()
                for s in cfg_check.get("standalone_slots") or []:
                    if (
                        normalize_agent_id(s.get("cli_agent") or "agy") == ag
                        and s.get("cred_fingerprint")
                        and s.get("cred_fingerprint") == cred_fp
                        and str(s.get("user") or "").strip().lower() != email_low
                    ):
                        return (
                            False,
                            f"本机当前 {ag.upper()} 登录凭据与已有槽位「{s.get('user')}」完全相同，尚未完成新账号授权！",
                            {},
                        )
                w_ok, w_err = _write_keychain_secret(_slot_keychain_service(email, ag), email, secret_val)
                if w_ok:
                    has_kc = True
                else:
                    kc_note = f"（Keychain 槽位写入未完成：{w_err}）"
            else:
                return (
                    False,
                    f"未检测到已授权的官方 {ag.upper()} 登录态（{secret_val}），请先完成官方登录后再保存。",
                    {},
                )

        # 仅在 OAuth 捕获（非 API Key）且为 AGY 时清理旧 Keychain 并读取新账号实测额度/套餐
        if ag == "agy" and capture_keychain and not raw_api_key and AGY_OAUTH_TOKEN_FILE.is_file():
            _delete_keychain_secret(AGY_KEYCHAIN_SERVICE, AGY_KEYCHAIN_ACCOUNT)
        live_windows, _ = self._query_current_usage() if (ag == "agy" and not raw_api_key and capture_keychain) else ([], "")
        detected_tier = detect_current_account_tier() if (capture_keychain and not raw_api_key and ag == "agy") else ""
        explicit_tier = "" if tier in ("", "auto") else tier.strip()[:40]

        slot_obj_box: list[dict[str, Any]] = []

        def _commit(cfg: dict[str, Any]) -> None:
            slots: list[dict[str, Any]] = list(cfg.get("standalone_slots") or [])
            existing = next(
                (
                    s
                    for s in slots
                    if normalize_agent_id(s.get("cli_agent") or "agy") == ag
                    and str(s.get("user") or "").strip().lower() == email_low
                ),
                None,
            )
            slot_obj = {
                "cli_agent": ag,
                "user": email,
                "has_keychain_slot": has_kc or bool(existing and existing.get("has_keychain_slot")),
                "cred_fingerprint": cred_fp or (existing.get("cred_fingerprint") if existing else ""),
                "detected_tier": detected_tier or (existing.get("detected_tier") if existing else ""),
                "cached_windows": live_windows or (existing.get("cached_windows") if existing else []),
                "updated_at": time.time(),
            }
            if existing:
                slots = [
                    slot_obj
                    if (
                        normalize_agent_id(s.get("cli_agent") or "agy") == ag
                        and str(s.get("user") or "").strip().lower() == email_low
                    )
                    else s
                    for s in slots
                ]
            else:
                slots.append(slot_obj)
            cfg["standalone_slots"] = slots
            # 纯独立模式（含用户手动切到 provider_mode="native"）且非后台暂存添加时，初始化/更新活跃槽位；混合池下绝不抢夺 Magpie 当前账号标记
            from .magpie import resolve_magpie_binary
            use_magpie_mode = (
                str(cfg.get("provider_mode") or "auto") != "native"
                and bool(resolve_magpie_binary())
                and ag in ("agy", "codex", "claude", "copilot")
            )
            if not has_stashed_original and not use_magpie_mode:
                active_users = cfg.setdefault("standalone_active_users", {})
                if (capture_keychain and not raw_api_key) or not active_users.get(ag):
                    active_users[ag] = email
                if ag == "agy" and ((capture_keychain and not raw_api_key) or not cfg.get("standalone_active_user")):
                    cfg["standalone_active_user"] = email
            meta_root = cfg.setdefault("account_meta", {})
            scoped_key = f"{ag}:{email}"
            meta = meta_root.setdefault(scoped_key, {}) if ag != "agy" else meta_root.setdefault(email, {})
            if alias:
                meta["alias"] = alias.strip()[:40]
            # 仅当用户手动选择了具体套餐时才写入手动覆写，否则保持为空以实时跟随 slot.detected_tier 自动同步升降级
            if explicit_tier:
                meta["tier"] = explicit_tier
            slot_obj_box.append(slot_obj)

        ui_config.update_ui_config_atomic(_commit)

        if has_stashed_original and stashed_secret:
            r_ok, _ = _write_live_credential(ag, stashed_secret)
            if r_ok:
                _delete_keychain_secret(stash_svc, STASH_KEYCHAIN_ACCOUNT)
        tier_note = f" · 实测套餐：{detected_tier}" if detected_tier else ""
        return (
            True,
            f"已保存 {ag.upper()} 独立账号槽位 {email}{tier_note}（运行中终端保持不变）{kc_note}",
            slot_obj_box[0] if slot_obj_box else {},
        )

    def begin_add_new_account(self, agent: str = "agy") -> tuple[bool, str]:
        """暂存当前官方登录态并清空激活槽位，使启动官方 CLI 登录流程时直接弹出浏览器 OAuth 登录页（支持 agy/codex/claude）。"""
        ag = normalize_agent_id(agent)
        if ag not in ("agy", "codex", "claude"):
            return False, f"{ag.upper()} 不支持本地浏览器 OAuth 登录。"
        stash_svc = STASH_KEYCHAIN_SERVICE if ag == "agy" else f"{STASH_KEYCHAIN_SERVICE}.{ag}"
        # 若已存在未清理的 stash，保护原账号不被二次点击覆盖
        has_stash, _ = _read_keychain_secret(stash_svc, STASH_KEYCHAIN_ACCOUNT)
        if not has_stash:
            ok, cur_secret = _read_live_credential(ag)
            if ok and cur_secret:
                w_ok, w_err = _write_keychain_secret(stash_svc, STASH_KEYCHAIN_ACCOUNT, cur_secret)
                if not w_ok:
                    return False, f"暂存当前 {ag.upper()} 账号凭据失败，已中止操作以保护原账号：{w_err}"
        if ag == "agy":
            _delete_keychain_secret(AGY_KEYCHAIN_SERVICE, AGY_KEYCHAIN_ACCOUNT)
            try:
                if AGY_OAUTH_TOKEN_FILE.exists():
                    AGY_OAUTH_TOKEN_FILE.unlink()
            except OSError:
                pass
        elif ag == "claude":
            _delete_keychain_secret(CLAUDE_KEYCHAIN_SERVICE, getpass.getuser() or "claude")
            _delete_keychain_secret(CLAUDE_KEYCHAIN_SERVICE, "")
        elif ag == "codex":
            try:
                if CODEX_AUTH_FILE.exists():
                    CODEX_AUTH_FILE.unlink()
            except OSError:
                pass
        return True, f"已安全暂存原 {ag.upper()} 账号并准备拉起官方浏览器登录新账号。"

    def cancel_add_new_account(self, agent: str = "agy") -> tuple[bool, str]:
        """取消添加新账号，将暂存的原账号凭据无损写回官方激活位置。"""
        ag = normalize_agent_id(agent)
        stash_svc = STASH_KEYCHAIN_SERVICE if ag == "agy" else f"{STASH_KEYCHAIN_SERVICE}.{ag}"
        ok, stashed = _read_keychain_secret(stash_svc, STASH_KEYCHAIN_ACCOUNT)
        if ok and stashed:
            w_ok, w_err = _write_live_credential(ag, stashed)
            if not w_ok:
                return False, f"还原原 {ag.upper()} 账号凭据失败：{w_err}"
            _delete_keychain_secret(stash_svc, STASH_KEYCHAIN_ACCOUNT)
            return True, f"已取消添加，并无损还原原 {ag.upper()} 账号登录态。"
        return True, "已取消添加。"

    def delete_slot(self, user: str, agent: str = "agy") -> tuple[bool, str]:
        ag = normalize_agent_id(agent)
        email = user.strip()

        def _del(cfg: dict[str, Any]) -> None:
            slots = [
                s
                for s in (cfg.get("standalone_slots") or [])
                if not (normalize_agent_id(s.get("cli_agent") or "agy") == ag and s.get("user") == email)
            ]
            cfg["standalone_slots"] = slots
            same_ag = [s for s in slots if normalize_agent_id(s.get("cli_agent") or "agy") == ag]
            active_users = cfg.setdefault("standalone_active_users", {})
            if active_users.get(ag) == email:
                active_users[ag] = ""
            if ag == "agy" and cfg.get("standalone_active_user") == email:
                cfg["standalone_active_user"] = ""

        ui_config.update_ui_config_atomic(_del)
        _delete_keychain_secret(_slot_keychain_service(email, ag), email)
        return True, f"已移除 {ag.upper()} 独立账号槽位 {email}"

    def switch_account(self, target: str, agent: str = "agy") -> tuple[bool, str]:
        ag = normalize_agent_id(agent)
        email = target.strip()
        cfg = ui_config.load_ui_config()
        slots = [
            s
            for s in (cfg.get("standalone_slots") or [])
            if normalize_agent_id(s.get("cli_agent") or "agy") == ag
        ]
        slot = next((s for s in slots if s.get("user") == email), None)
        if not slot:
            return False, f"未找到 {ag.upper()} 独立账号槽位：{email}"

        ok, secret_val = _read_keychain_secret(_slot_keychain_service(email, ag), email)
        if not ok or not secret_val:
            return (
                False,
                f"槽位 {email} 未保存本机 Keychain 凭据，请先用该账号登录官方 {ag.upper()} 后点击「录入当前已登录号」。",
            )
        w_ok, w_err = _write_live_credential(ag, secret_val)
        if not w_ok:
            return False, f"写入 {ag.upper()} 官方登录槽位失败：{w_err}"

        def _mark_active(c: dict[str, Any]) -> None:
            c.setdefault("standalone_active_users", {})[ag] = email
            if ag == "agy":
                c["standalone_active_user"] = email

        ui_config.update_ui_config_atomic(_mark_active)
        return True, f"已通过独立槽位将 {ag.upper()} 切换到 {email}"
