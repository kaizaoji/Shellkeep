"""Magpie 后端适配器：统一复用本机官方 magpie CLI 管理 agy-cli / codex / claude 多账号与实时额度。

防雪崩安全架构（v0.2.16+）：
1. 独立进程组 + 工作目录隔离：所有 magpie 子进程强制在 start_new_session=True 与安全临时目录（/tmp）下启动，
   超时或异常时整组 os.killpg(SIGTERM -> SIGKILL)，绝不继承 ~/Desktop 触发 macOS TCC 桌面目录风暴。
2. 跨会话孤儿探针精准清理与源头避让：针对 magpie 内部通过 setsid 派生的独立会话 `claude -p /usage --no-session-persistence`
   （或 cwd 位于 magpie-claude-* 临时目录）的非交互探针，在拉起 claude 相关探测前先做活跃探针避让（有活跃探针绝不叠加），
   并在启动/超时后精准清理超时遗留的孤儿探针（严格跳过带控制终端或非 /usage 的用户正常 Claude 会话）。
3. 单飞锁（Single-Flight）+ 连续失败指数退避（60s -> 120s -> 300s -> 600s）：杜绝超时重叠堆积。
4. 轮询低频缓存优先：后台常规轮询对 Claude 走轻量缓存间隔（≥10 分钟才向 magpie 重读一次列表，期间直接复用上次列表 + 本地新鲜缓存），
   避免每 45 秒触发 `claude -p /usage`。
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import signal
import subprocess
import tempfile
import threading
import time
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

# 单飞锁与连续超时/失败指数退避状态（按 agent 隔离，绝不让 claude 阻塞 agy / codex）
_AGENT_STATE_LOCK = threading.Lock()
_AGENT_FLIGHT_LOCKS: dict[str, threading.Lock] = {}
_AGENT_FAIL_STREAK: dict[str, int] = {}
_AGENT_BACKOFF_UNTIL: dict[str, float] = {}
_AGENT_LAST_ERROR: dict[str, str] = {}
_AGENT_LAST_ACCOUNTS: dict[str, list[dict[str, Any]]] = {}
_AGENT_LAST_LIST_AT: dict[str, float] = {}

_BACKOFF_SCHEDULE_SEC = (60.0, 120.0, 300.0, 600.0)
# Claude 的 `magpie accounts claude --json` 可能在 Magpie 内部派生 `claude -p /usage`，后台常规轮询最少间隔 10 分钟
CLAUDE_PASSIVE_LIST_MIN_INTERVAL_SEC = 600.0


def _get_agent_flight_lock(ag: str) -> threading.Lock:
    with _AGENT_STATE_LOCK:
        lk = _AGENT_FLIGHT_LOCKS.get(ag)
        if lk is None:
            lk = threading.Lock()
            _AGENT_FLIGHT_LOCKS[ag] = lk
        return lk


def _safe_subprocess_cwd() -> str:
    """返回绝对不位于 ~/Desktop / ~/Documents / ~/Downloads 下的安全空工作目录，避免子进程触发 macOS TCC 弹窗或校验风暴。"""
    base = Path(tempfile.gettempdir()) / "shellkeep-probe-cwd"
    try:
        base.mkdir(parents=True, exist_ok=True, mode=0o700)
        return str(base)
    except OSError:
        return tempfile.gettempdir()


def _parse_ps_etime_seconds(raw_etime: str) -> int:
    """将 macOS `ps -o etime=` 输出（如 `02:15`、`01:02:03`、`2-03:04:05`）解析为秒数。"""
    s = raw_etime.strip()
    if not s:
        return 0
    days = 0
    if "-" in s:
        d_part, s = s.split("-", 1)
        try:
            days = int(d_part)
        except ValueError:
            days = 0
    parts = s.split(":")
    try:
        nums = [int(x) for x in parts]
    except ValueError:
        return 0
    if len(nums) == 2:
        return days * 86400 + nums[0] * 60 + nums[1]
    if len(nums) == 3:
        return days * 86400 + nums[0] * 3600 + nums[1] * 60 + nums[2]
    return 0


def _is_claude_usage_probe_cmdline(cmdline: str) -> bool:
    """严格判定命令行是否为非交互式 `claude -p /usage` 额度探针，100% 排除用户正常 Claude 会话。"""
    if not cmdline:
        return False
    try:
        tokens = shlex.split(cmdline)
    except ValueError:
        tokens = cmdline.split()
    if not tokens:
        return False
    exe_path = tokens[0].lower()
    exe_name = os.path.basename(exe_path)
    is_claude_bin = (
        exe_name == "claude"
        or exe_name.startswith("claude-")
        or "/claude/versions/" in exe_path
    )
    if not is_claude_bin:
        return False
    # 必须紧跟 `-p /usage` 或 `--print /usage`（或精确存在独立参数 `/usage` 且带 -p/--print）
    has_exact_print_usage = False
    for idx, tok in enumerate(tokens[1:], start=1):
        if tok in ("-p", "--print") and idx + 1 < len(tokens) and tokens[idx + 1] == "/usage":
            has_exact_print_usage = True
            break
    if not has_exact_print_usage:
        has_print_flag = ("-p" in tokens) or ("--print" in tokens)
        has_exact_usage_tok = any(t == "/usage" for t in tokens[1:])
        if not (has_print_flag and has_exact_usage_tok):
            return False
    return True


def inspect_or_reap_claude_usage_probes(*, reap_older_than_sec: float | None = None) -> dict[str, list[int]]:
    """扫描当前系统的非交互 `claude -p /usage` 探针进程；
    - 返回 `{"active": [...], "killed": [...]}`；
    - 若传入 `reap_older_than_sec`，仅精准清理无控制终端（tty 为 ?? / -）或已孤儿化（ppid==1 / cwd 为 magpie-claude-*）
      且存活时长 >= 阈值的超时探针，绝不触碰任何带 TTY 的用户交互式 Claude 终端！
    """
    uid = os.getuid()
    try:
        ps_proc = subprocess.run(
            ["ps", "-U", str(uid), "-o", "pid=,ppid=,pgid=,tty=,etime=,command="],
            capture_output=True,
            text=True,
            timeout=4,
            cwd=_safe_subprocess_cwd(),
            stdin=subprocess.DEVNULL,
            check=False,
        )
    except Exception:
        return {"active": [], "killed": []}

    active_pids: list[int] = []
    killed_pids: list[int] = []
    line_re = re.compile(r"^\s*(\d+)\s+(\d+)\s+(\d+)\s+(\S+)\s+(\S+)\s+(.*)$")
    for raw_line in (ps_proc.stdout or "").splitlines():
        m = line_re.match(raw_line)
        if not m:
            continue
        pid = int(m.group(1))
        ppid = int(m.group(2))
        tty = m.group(4).strip()
        etime_sec = _parse_ps_etime_seconds(m.group(5))
        cmd = m.group(6).strip()
        if pid == os.getpid() or not _is_claude_usage_probe_cmdline(cmd):
            continue
        # 带真实交互 TTY（如 ttys001）的一律视为用户在终端里手动运行，跳过不杀
        has_controlling_tty = tty not in ("??", "?", "-")
        if has_controlling_tty:
            continue
        active_pids.append(pid)
        if reap_older_than_sec is not None and etime_sec >= reap_older_than_sec:
            # 进一步核验：PPID==1 孤儿进程，或带有 --no-session-persistence，或 cwd 位于 magpie-claude-*
            is_magpie_probe = ("--no-session-persistence" in cmd) or (ppid == 1)
            if not is_magpie_probe:
                try:
                    lsof_p = subprocess.run(
                        ["lsof", "-a", "-p", str(pid), "-d", "cwd", "-Fn"],
                        capture_output=True,
                        text=True,
                        timeout=2,
                        cwd=_safe_subprocess_cwd(),
                        stdin=subprocess.DEVNULL,
                        check=False,
                    )
                    if "magpie-claude-" in (lsof_p.stdout or ""):
                        is_magpie_probe = True
                except Exception:
                    pass
            if not is_magpie_probe:
                continue
            try:
                os.kill(pid, signal.SIGTERM)
            except ProcessLookupError:
                killed_pids.append(pid)
                continue
            except PermissionError:
                continue
            killed_pids.append(pid)

    if killed_pids:
        time.sleep(0.35)
        for pid in list(killed_pids):
            try:
                os.kill(pid, 0)
            except ProcessLookupError:
                if pid in active_pids:
                    active_pids.remove(pid)
                continue
            except PermissionError:
                continue
            try:
                os.kill(pid, signal.SIGKILL)
                if pid in active_pids:
                    active_pids.remove(pid)
            except OSError:
                pass

    return {"active": active_pids, "killed": killed_pids}


def _kill_process_group_safely(proc: subprocess.Popen[Any], grace_sec: float = 1.2) -> None:
    """整组终止 start_new_session=True 的子进程组（SIGTERM -> 等待 -> SIGKILL），防止泄漏子/孙进程。"""
    pgid: int | None = None
    try:
        pgid = os.getpgid(proc.pid)
    except OSError:
        pgid = proc.pid
    if pgid and pgid > 1:
        try:
            os.killpg(pgid, signal.SIGTERM)
        except OSError:
            try:
                proc.terminate()
            except OSError:
                pass
    else:
        try:
            proc.terminate()
        except OSError:
            pass

    deadline = time.time() + max(0.2, grace_sec)
    while time.time() < deadline:
        if proc.poll() is not None:
            break
        time.sleep(0.1)

    if pgid and pgid > 1:
        try:
            os.killpg(pgid, signal.SIGKILL)
        except OSError:
            pass
    if proc.poll() is None:
        try:
            proc.kill()
        except OSError:
            pass
    try:
        proc.wait(timeout=0.5)
    except Exception:
        pass


def _run_cmd_in_pgrp(
    cmd: list[str],
    *,
    timeout: float,
    reap_claude_probes_on_timeout: bool = False,
) -> subprocess.CompletedProcess[str]:
    """在独立会话/进程组（start_new_session=True）与非桌面安全目录中执行外部命令；
    超时或异常退出时整组清理进程组，并按需收割 setsid 脱离的超时 `claude -p /usage` 孤儿探针。
    """
    safe_cwd = _safe_subprocess_cwd()
    proc = subprocess.Popen(
        cmd,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        cwd=safe_cwd,
        start_new_session=True,
        close_fds=True,
    )
    try:
        stdout_data, stderr_data = proc.communicate(timeout=timeout)
        return subprocess.CompletedProcess(cmd, proc.returncode, stdout_data or "", stderr_data or "")
    except subprocess.TimeoutExpired:
        _kill_process_group_safely(proc, grace_sec=1.2)
        try:
            out_tail, err_tail = proc.communicate(timeout=0.5)
        except Exception:
            out_tail, err_tail = "", ""
        if reap_claude_probes_on_timeout:
            inspect_or_reap_claude_usage_probes(reap_older_than_sec=max(20.0, timeout - 5.0))
        raise subprocess.TimeoutExpired(cmd, timeout, output=out_tail, stderr=err_tail)
    except BaseException:
        _kill_process_group_safely(proc, grace_sec=0.5)
        raise


def _record_agent_success(ag: str, items: list[dict[str, Any]] | None = None) -> None:
    with _AGENT_STATE_LOCK:
        _AGENT_FAIL_STREAK.pop(ag, None)
        _AGENT_BACKOFF_UNTIL.pop(ag, None)
        _AGENT_LAST_ERROR.pop(ag, None)
        if items is not None:
            _AGENT_LAST_ACCOUNTS[ag] = [dict(x) for x in items if isinstance(x, dict)]
            _AGENT_LAST_LIST_AT[ag] = time.time()


def _record_agent_failure(ag: str, err_msg: str) -> float:
    """记录失败并计算指数退避（60s -> 120s -> 300s -> 600s），返回退避截止时间戳。"""
    now = time.time()
    with _AGENT_STATE_LOCK:
        streak = _AGENT_FAIL_STREAK.get(ag, 0) + 1
        _AGENT_FAIL_STREAK[ag] = streak
        idx = min(streak - 1, len(_BACKOFF_SCHEDULE_SEC) - 1)
        backoff_sec = _BACKOFF_SCHEDULE_SEC[idx]
        until = now + backoff_sec
        _AGENT_BACKOFF_UNTIL[ag] = until
        _AGENT_LAST_ERROR[ag] = f"{err_msg}（已触发保护退避 {int(backoff_sec)}s）"
        return until


def _get_cached_accounts_with_fresh_quota(ag: str) -> list[dict[str, Any]] | None:
    with _AGENT_STATE_LOCK:
        cached = _AGENT_LAST_ACCOUNTS.get(ag)
        if cached is None:
            return None
        cloned = [dict(x) for x in cached]
    for item in cloned:
        item["cli_agent"] = ag
        _merge_fresh_quota(ag, item)
    return cloned


def reset_magpie_runtime_guards_for_tests() -> None:
    with _AGENT_STATE_LOCK:
        _AGENT_FAIL_STREAK.clear()
        _AGENT_BACKOFF_UNTIL.clear()
        _AGENT_LAST_ERROR.clear()
        _AGENT_LAST_ACCOUNTS.clear()
        _AGENT_LAST_LIST_AT.clear()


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

    def list_accounts(self, agent: str = "agy", *, passive: bool = False) -> list[dict[str, Any]]:
        ag = normalize_agent_id(agent)
        # Kimi / DeepSeek 非 Magpie 原生订阅池，自动回退读取本地 Keychain 独立槽位
        if ag in ("kimi", "deepseek"):
            from .native import NativeProvider
            return NativeProvider().list_accounts(ag, query_usage=False)
        magpie_bin = resolve_magpie_binary()
        if not magpie_bin:
            raise FileNotFoundError("未找到 magpie 命令")

        now = time.time()
        # 1) 后台常规轮询对 Claude 优先复用内存+磁盘缓存（10 分钟内不重复拉起 magpie accounts claude，从根源避免 claude -p /usage 风暴）
        if passive and ag == "claude":
            with _AGENT_STATE_LOCK:
                last_at = _AGENT_LAST_LIST_AT.get(ag, 0.0)
            if last_at > 0 and (now - last_at) < CLAUDE_PASSIVE_LIST_MIN_INTERVAL_SEC:
                cached = _get_cached_accounts_with_fresh_quota(ag)
                if cached is not None:
                    return cached

        # 2) 连续超时/失败退避期检查：在退避期内绝不重复拉起 magpie 子进程
        with _AGENT_STATE_LOCK:
            backoff_until = _AGENT_BACKOFF_UNTIL.get(ag, 0.0)
            last_err = _AGENT_LAST_ERROR.get(ag, "")
        if passive and now < backoff_until:
            cached = _get_cached_accounts_with_fresh_quota(ag)
            if cached is not None:
                return cached
            left = int(backoff_until - now) + 1
            raise RuntimeError(f"{last_err or 'Magpie 查询退避保护中'}（剩余 {left}s）")

        flight_lock = _get_agent_flight_lock(ag)
        if not flight_lock.acquire(blocking=not passive):
            # 单飞互斥：上一轮同平台查询仍在执行时，后台轮询立即跳过并复用上次结果，绝不并发叠加
            cached = _get_cached_accounts_with_fresh_quota(ag)
            if cached is not None:
                return cached
            return []

        try:
            # 3) Claude 专项源头限流：先收割超时 >75s 的僵死孤儿探针；若本机仍有活跃的 `claude -p /usage` 探针（含 Magpie.app 自身拉起），跳过本轮轮询！
            if ag == "claude":
                probe_state = inspect_or_reap_claude_usage_probes(reap_older_than_sec=75.0)
                if probe_state["active"]:
                    cached = _get_cached_accounts_with_fresh_quota(ag)
                    if cached is not None:
                        return cached
                    if passive:
                        return []

            adapter = get_adapter(ag)
            try:
                proc = _run_cmd_in_pgrp(
                    [magpie_bin, "accounts", adapter.magpie_agent, "--json"],
                    timeout=25.0,
                    reap_claude_probes_on_timeout=(ag == "claude"),
                )
            except subprocess.TimeoutExpired as exc:
                msg = f"查询 Magpie ({adapter.short_label}) 账号超时（25 秒）"
                _record_agent_failure(ag, msg)
                cached = _get_cached_accounts_with_fresh_quota(ag)
                if passive and cached is not None:
                    return cached
                raise RuntimeError(msg) from exc

            if proc.returncode != 0:
                err = (proc.stderr or proc.stdout).strip()
                msg = f"查询 Magpie ({adapter.short_label}) 账号失败（退出码 {proc.returncode}）：{err}"
                _record_agent_failure(ag, msg)
                raise RuntimeError(msg)

            items = parse_magpie_accounts_json(proc.stdout)
            for item in items:
                if isinstance(item, dict):
                    item["cli_agent"] = ag
                    _merge_fresh_quota(ag, item)
            _record_agent_success(ag, items)
            return items
        finally:
            flight_lock.release()

    def list_all_accounts(self, *, passive: bool = True) -> tuple[dict[str, list[dict[str, Any]]], dict[str, str]]:
        """并发查询多平台账号列表（每个平台自带 Single-Flight 单飞锁、退避保护与独立进程组隔离）。"""
        accounts_map: dict[str, list[dict[str, Any]]] = {ag: [] for ag in AGENT_ORDER}
        errors_map: dict[str, str] = {ag: "" for ag in AGENT_ORDER}

        def _fetch(ag: str) -> tuple[str, list[dict[str, Any]], str]:
            try:
                return ag, self.list_accounts(ag, passive=passive), ""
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

        flight_lock = _get_agent_flight_lock(ag)
        if not flight_lock.acquire(blocking=False):
            return False, f"{adapter.short_label} 正在执行另一项账号/额度探测，请稍候几秒再试（防并发堆积）"

        try:
            if ag == "claude":
                probe_state = inspect_or_reap_claude_usage_probes(reap_older_than_sec=75.0)
                if probe_state["active"]:
                    return False, "检测到后台已有运行中的 Claude /usage 额度探针，已自动跳过本轮重复刷新以防进程堆积"

            cmd = [magpie_bin, "quota", "refresh", adapter.magpie_agent]
            if user:
                cmd.append(user)
            cmd.append("--json")
            timeout_sec = 45.0 if ag == "claude" else 65.0
            try:
                proc = _run_cmd_in_pgrp(
                    cmd,
                    timeout=timeout_sec,
                    reap_claude_probes_on_timeout=(ag == "claude"),
                )
            except subprocess.TimeoutExpired:
                _record_agent_failure(ag, f"Magpie 读取 {adapter.short_label} 额度超时")
                return False, f"Magpie 读取额度超时（{int(timeout_sec)} 秒，已自动清理子进程组），请稍后再试"

            if proc.returncode != 0:
                _record_agent_failure(ag, f"Magpie 读取 {adapter.short_label} 额度失败（退出码 {proc.returncode}）")
                return False, f"Magpie 读取 {adapter.short_label} 额度失败（退出码 {proc.returncode}）"

            _record_agent_success(ag)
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
        finally:
            flight_lock.release()

    def switch_account(self, target: str, agent: str = "agy") -> tuple[bool, str]:
        ag = normalize_agent_id(agent)
        if ag in ("kimi", "deepseek"):
            from .native import NativeProvider
            return NativeProvider().switch_account(target, agent=ag)
        magpie_bin = resolve_magpie_binary()
        if not magpie_bin:
            return False, "未找到 magpie 命令"
        adapter = get_adapter(ag)
        flight_lock = _get_agent_flight_lock(ag)
        with flight_lock:
            try:
                sw = _run_cmd_in_pgrp(
                    [magpie_bin, "accounts", "switch", adapter.magpie_agent, target],
                    timeout=30.0,
                    reap_claude_probes_on_timeout=(ag == "claude"),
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
        # 切号成功后强制使该平台下次列表查询走实时更新
        with _AGENT_STATE_LOCK:
            _AGENT_LAST_LIST_AT.pop(ag, None)
        return True, f"已通过 Magpie 将 {adapter.short_label} 切换到 {target}"
