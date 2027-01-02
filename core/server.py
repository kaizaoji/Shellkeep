"""agy-keep 本地回环/内网 HTTP API 与 Web 控制台服务（默认端口 19527，零外部依赖）。"""

from __future__ import annotations

from collections import deque
from contextlib import ExitStack
import fcntl
import gzip
import hashlib
import hmac
from http import HTTPStatus
import ipaddress
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import pty
import re
import secrets
import select
import shlex
import shutil
import signal
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import termios
import threading
import time
from typing import Any
import webbrowser

from . import (
    APP_NAME,
    REPO_URL,
    __version__,
    ai_bus,
    ai_gateway,
    config as ui_config,
    engine,
    gemini_app_bridge,
    gemini_channels,
    mcp_clients,
    mcp_server,
    pty_bus,
    session_memory,
)
from .adapters import AGENT_ORDER, get_adapter, normalize_agent_id
from .providers import get_provider
from .providers import magpie as magpie_provider_mod
from .providers.native import (
    AGY_KEYCHAIN_ACCOUNT,
    AGY_KEYCHAIN_SERVICE,
    NativeProvider,
    STASH_KEYCHAIN_ACCOUNT,
    STASH_KEYCHAIN_SERVICE,
    _isolated_agy_env,
    _read_isolated_agy_credential,
    _read_keychain_secret,
    _is_keychain_unavailable,
    _read_live_credential,
    cleanup_private_temp_dir,
    detect_live_agy_email,
    make_private_temp_dir,
    reap_stale_temp_dirs,
    shutdown_active_native_probes,
    sync_magpie_agy_switch_timeline,
)


WEB_DIR = Path(__file__).resolve().parent.parent / "web"
EXPECTED_APPLE_TEAM_ID = "MS422UT229"


def _lsof_endpoint(ip: str, port: int) -> str:
    return f"[{ip}]:{int(port)}" if ":" in ip else f"{ip}:{int(port)}"


def _peer_pid_for_loopback_port(client_ip: str, client_port: int, server_port: int) -> int:
    """用 lsof 反查本机回环连接的对端进程（不信任请求里自报的 PID）。
    同时兼容 127.0.0.1 与 ::1：要求该进程持有「本端=client_ip:client_port、远端=client_ip:server_port」的连接；
    命中多个不同的非自身进程时无法唯一确认，返回 0。"""
    try:
        addr = ipaddress.ip_address(str(client_ip or ""))
    except ValueError:
        return 0
    mapped = getattr(addr, "ipv4_mapped", None)
    if mapped is not None:
        addr = mapped
    if not addr.is_loopback or not client_port or client_port <= 0 or not server_port or server_port <= 0:
        return 0
    ip_s = str(addr)
    want_local = _lsof_endpoint(ip_s, client_port)
    want_remote = _lsof_endpoint(ip_s, server_port)
    flag = f"-iTCP@[{ip_s}]:{int(client_port)}" if addr.version == 6 else f"-iTCP@{ip_s}:{int(client_port)}"
    try:
        proc = subprocess.run(
            ["lsof", "-nP", flag, "-sTCP:ESTABLISHED", "-Fpn"],
            capture_output=True,
            text=True,
            timeout=2.0,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return 0
    own = os.getpid()
    found: set[int] = set()
    cur = 0
    for line in proc.stdout.splitlines():
        if line.startswith("p") and line[1:].isdigit():
            cur = int(line[1:])
        elif line.startswith("n") and cur and cur != own:
            local, sep, remote = line[1:].partition("->")
            if sep and local == want_local and remote == want_remote:
                found.add(cur)
    return found.pop() if len(found) == 1 else 0


def _is_tcc_protected_user_path(path_str: str) -> bool:
    """纯字符串判断路径是否位于 macOS TCC 受保护的用户隐私目录（大小写不敏感，统一实现见 engine）。"""
    return engine.is_tcc_protected_user_path(path_str)


def web_ui_version() -> str:
    """页面文件的修改时间戳。菜单栏 App 的窗口只加载一次页面，之后只刷新数据；
    页面据此发现服务端已有新代码并自动重新加载，否则升级后要重启 App 才看得到。"""
    stamps = []
    for name in ("index.html", "popover.html"):
        try:
            stamps.append((WEB_DIR / name).stat().st_mtime_ns)
        except OSError:
            stamps.append(0)
    return "-".join(str(x) for x in stamps)
REFRESH_COOLDOWN_SEC = 30.0

# 局域网模式下走明文 HTTP，令牌可能被同网段截获；会在本机执行命令或操作 Keychain 的高危接口只允许本机来源调用
LOCAL_ONLY_PATHS = frozenset(
    {
        "/api/terminal/launch",
        "/api/terminal/focus",
        "/api/terminal/project",
        "/api/terminal/adopt",
        "/api/unmanaged/adopt",
        "/api/shell-init/enable",
        "/api/app/download-update",
        "/api/upgrade",
        "/api/accounts/add",
        "/api/accounts/standalone/begin-login",
        "/api/accounts/standalone/save",
        "/api/accounts/standalone/cancel-login",
        "/api/accounts/standalone/delete",
        "/api/ai/confirm",
        "/api/ai/mcp-config",
        "/api/ai/rotate-token",
        "/api/ai/thread-stop",
        "/api/ai/clients",
        "/api/ai/clients/action",
        "/api/ai/bridge",
        "/api/ai/tunnel",
        "/api/ai/gemini-app",
        "/mcp",
        "/api/session-memory/restore",
        "/api/session-memory/restore-project",
        "/api/session-memory/patch",
        "/api/session-memory/pin-project",
        "/api/session-memory/delete",
        "/api/session-memory/cleanup-project",
        "/api/session-memory/prune",
    }
)
# AI 网关接口：只允许本机回环访问，并且只认独立的 X-ShellKeep-AI-Token（与管理端 Key 严格分离）
AI_TOKEN_PATHS = frozenset(
    {
        "/api/ai/whoami",
        "/api/ai/terminals",
        "/api/ai/resolve",
        "/api/ai/send",
        "/api/ai/ask",
        "/api/ai/read",
        "/api/ai/reply",
        "/api/ai/wait",
        "/api/ai/gemini/ask",
        "/api/ai/gemini/gc",
    }
)
# 这些客户端默认 60 秒就放弃工具调用；等待必须更短，否则它们会以为失败而重复提问
SHORT_TOOL_TIMEOUT_CLIENTS = frozenset({"codex", "pi", "gemini_cli"})
SHORT_CLIENT_GEMINI_WAIT_SEC = 35.0
SHORT_CLIENT_QUEUE_WAIT_SEC = 10.0
# 经 /mcp 转发的本机组件 120 秒放弃等待；排队、派发、等回复三段加起来必须更短
MCP_PROXY_GEMINI_WAIT_SEC = 60.0
MCP_PROXY_QUEUE_WAIT_SEC = 20.0


def _gemini_wait_limits(client_key: str, caller: dict[str, Any], transport: str) -> tuple[float, float | None]:
    """向 Gemini.app 提问时按客户端自身时限决定（最长等回复秒数, 最长排队秒数）；None 表示用网关默认。"""
    if client_key in SHORT_TOOL_TIMEOUT_CLIENTS or caller.get("agent") in SHORT_TOOL_TIMEOUT_CLIENTS:
        return SHORT_CLIENT_GEMINI_WAIT_SEC, SHORT_CLIENT_QUEUE_WAIT_SEC
    if transport != "stdio":
        return MCP_PROXY_GEMINI_WAIT_SEC, MCP_PROXY_QUEUE_WAIT_SEC
    return ai_gateway.GEMINI_WAIT_MAX_SEC, None


# Agux 双向联邦接口：只允许本机回环访问，接受 `agux-bus.cap`（v1b.*）或 `X-ShellKeep-AI-Token`
AI_BUS_FEDERATION_PATHS = frozenset(
    {
        "/api/ai/bus/list",
        "/api/ai/bus/send",
        "/api/ai/bus/reply",
        "/api/ai/bus/status",
    }
)
# MCP 薄客户端可转发的调用方环境变量白名单（其余一律丢弃）
AI_CALLER_ENV_KEYS = frozenset(
    {
        "SHELLKEEP_WRAP_ID",
        "SHELLKEEP_KEEP_ID",
        "SHELLKEEP_AGENT",
        "SHELLKEEP_PROJECT",
        "SHELLKEEP_TTY",
        "SHELLKEEP_OUTER_TTY",
        "SHELLKEEP_TERMINAL_APP",
        "AGUX_SURFACE_ID",
        "AGUX_TERMINAL_ID",
    }
)
# 各 AI 接口的参数类型表：字符串字段必须是 str，布尔字段必须是 bool，数值字段必须是 int/float（严禁 null 冒充布尔/数值）
_AI_PARAM_SPECS: dict[str, tuple[dict[str, Any], tuple[str, ...]]] = {
    "/api/ai/whoami": ({}, ()),
    "/api/ai/terminals": ({"scope": str, "project": str, "agent": str}, ()),
    "/api/ai/resolve": (
        {"project": str, "agent": str, "note_contains": str, "locator": str, "endpoint_id": str},
        (),
    ),
    "/api/ai/send": (
        {"target_ref": str, "expected_project": str, "expected_agent": str, "text": str, "reason": str, "dry_run": bool},
        ("target_ref", "expected_project", "expected_agent", "text"),
    ),
    "/api/ai/ask": (
        {
            "target": str,
            "target_ref": str,
            "project": str,
            "agent": str,
            "note_contains": str,
            "expected_project": str,
            "expected_agent": str,
            "text": str,
            "reason": str,
            "expect_reply": bool,
            "wait_sec": (int, float),
            "dry_run": bool,
            "idempotency_key": str,
            "if_busy": str,
            "conv_id": str,
            "conv_action": str,
            "auto_gc": bool,
        },
        ("text",),
    ),
    "/api/ai/read": ({"msg_id": str, "offset": (int, float), "limit": (int, float), "reply_token": str}, ("msg_id",)),
    "/api/ai/reply": ({"msg_id": str, "text": str, "final": bool, "reply_token": str}, ("msg_id", "text")),
    "/api/ai/wait": ({"msg_id": str, "wait_sec": (int, float)}, ("msg_id",)),
    "/api/ai/gemini/ask": (
        {"text": str, "conv_id": str, "conv_action": str, "wait_sec": (int, float), "auto_gc": bool, "if_busy": str},
        ("text",),
    ),
    "/api/ai/gemini/gc": ({"dry_run": bool, "keep_recent": (int, float), "conv_ids": list}, ()),
}


def _validate_ai_body(path: str, body: Any) -> str:
    """返回空串表示合法，否则返回人看得懂的错误说明。"""
    if not isinstance(body, dict):
        return "请求体必须是 JSON 对象。"
    spec, required = _AI_PARAM_SPECS.get(path, ({}, ()))
    for key in required:
        if key not in body or body[key] is None:
            return f"缺少必填参数 {key}。"
    for key, typ in spec.items():
        if key not in body:
            continue
        val = body[key]
        if typ is bool:
            if not (type(val) is bool):
                return f"参数 {key} 类型不对，应为布尔值。"
        elif typ == (int, float):
            if val is None or isinstance(val, bool) or not isinstance(val, (int, float)):
                return f"参数 {key} 类型不对，应为数字。"
        elif typ is str:
            if val is not None and not (type(val) is str):
                return f"参数 {key} 类型不对，应为字符串。"
        elif typ is list:
            if not isinstance(val, list) or not all(isinstance(item, str) for item in val):
                return f"参数 {key} 类型不对，应为字符串列表。"
    if "caller_env" in body and not isinstance(body["caller_env"], dict):
        return "参数 caller_env 必须是对象。"
    return ""


def _safe_token_equal(provided: Any, expected: Any) -> bool:
    """常量时间比较令牌：统一先编码成 UTF-8 字节，非 ASCII 等异常请求头也不会抛 TypeError。"""
    if not isinstance(provided, str) or not isinstance(expected, str) or not provided or not expected:
        return False
    try:
        return hmac.compare_digest(provided.encode("utf-8", errors="surrogateescape"), expected.encode("utf-8"))
    except (TypeError, UnicodeError):
        return False

_LAN_IPS_CACHE: tuple[float, list[str]] = (0.0, [])


def is_loopback_client(client_ip: str) -> bool:
    """判断请求来源是否为本机回环地址（兼容 IPv4 映射的 IPv6 形式，如 ::ffff:127.0.0.1）。"""
    try:
        addr = ipaddress.ip_address(client_ip)
    except ValueError:
        return False
    mapped = getattr(addr, "ipv4_mapped", None)
    if mapped is not None:
        addr = mapped
    return addr.is_loopback


_TTY_NAME_RE = re.compile(r"^(?:/dev/)?(tty[A-Za-z0-9]{1,16})$")


def normalize_tty_path(raw: str) -> str:
    """统一成 AppleScript 认的 /dev/ttysNNN；ps 给的野生进程是 ttys001 这种短名。
    只放行 tty 名，其余一律返回空串，避免任意字符串拼进 AppleScript。"""
    match = _TTY_NAME_RE.match(str(raw or "").strip())
    return f"/dev/{match.group(1)}" if match else ""


def is_blocked_for_client(path: str, client_ip: str) -> bool:
    """非本机来源访问高危接口时返回 True。"""
    if is_loopback_client(client_ip):
        return False
    if path in LOCAL_ONLY_PATHS:
        return True
    if path.startswith("/api/session-memory/"):
        return True
    return False


def detect_lan_ips() -> list[str]:
    """尽力获取本机非回环 IPv4 局域网地址（60s 内存缓存，避免 5s 轮询反复阻塞 DNS/UDP）。"""
    global _LAN_IPS_CACHE
    now = time.time()
    if now - _LAN_IPS_CACHE[0] < 60.0 and _LAN_IPS_CACHE[1]:
        return list(_LAN_IPS_CACHE[1])
    ips: list[str] = []
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.connect(("8.8.8.8", 80))
            ip = sock.getsockname()[0]
            if ip and not ip.startswith("127.") and ip not in ips:
                ips.append(ip)
        finally:
            sock.close()
    except OSError:
        pass
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            ip = info[4][0]
            if ip and not ip.startswith("127.") and ip not in ips:
                ips.append(ip)
    except OSError:
        pass
    # 过滤 198.18/198.19 虚拟 TUN/代理网卡地址，优先排布真实局域网 IP
    real_ips = [ip for ip in ips if not ip.startswith(("198.18.", "198.19.", "169.254."))]
    res = (real_ips or ips)[:3]
    _LAN_IPS_CACHE = (now, res)
    return res


_SHELL_INIT_CACHE: tuple[tuple[tuple[int, int], ...], bool] | None = None
_SWITCH_STATE_FILE_CACHE: dict[str, tuple[tuple[int, int, int], dict[str, Any]]] = {}


def _detect_shell_init_enabled() -> bool:
    """检测用户 ~/.zshrc 或 ~/.bashrc 是否已开启 agy-keep shell-init 自动纳管（按文件 mtime_ns+size 缓存，避免每次轮询读盘）。"""
    global _SHELL_INIT_CACHE
    home = Path.home()
    rc_paths = [home / ".zshrc", home / ".bashrc", home / ".zprofile"]
    stamps: list[tuple[int, int]] = []
    for rp in rc_paths:
        try:
            st = rp.stat()
            stamps.append((int(st.st_mtime_ns), int(st.st_size)))
        except OSError:
            stamps.append((0, 0))
    stamps_tup = tuple(stamps)
    hit = _SHELL_INIT_CACHE
    if hit is not None and hit[0] == stamps_tup:
        return hit[1]

    enabled = False
    for rp in rc_paths:
        try:
            if rp.is_file():
                text = rp.read_text(encoding="utf-8", errors="ignore")
                if "agy-keep shell-init" in text or "shellkeep shell-init" in text:
                    enabled = True
                    break
        except OSError:
            continue
    _SHELL_INIT_CACHE = (stamps_tup, enabled)
    return enabled


def _read_switch_state_cached(ag: str) -> dict[str, Any]:
    """按 (st_ino, st_mtime_ns, st_size) 缓存读取各 CLI 的 switch.state*.json，消除每次 /api/status 重复读 7 次磁盘 JSON。"""
    sw_path = engine._switch_state_file(ag)
    key = str(sw_path)
    try:
        st = sw_path.stat()
        sig = (int(st.st_ino), int(st.st_mtime_ns), int(st.st_size))
    except OSError:
        _SWITCH_STATE_FILE_CACHE.pop(key, None)
        return engine.read_switch_state(ag)
    hit = _SWITCH_STATE_FILE_CACHE.get(key)
    if hit is not None and hit[0] == sig:
        return dict(hit[1])
    val = engine.read_switch_state(ag)
    if len(_SWITCH_STATE_FILE_CACHE) > 32:
        _SWITCH_STATE_FILE_CACHE.clear()
    _SWITCH_STATE_FILE_CACHE[key] = (sig, dict(val))
    return val


def _switch_states_stamp() -> tuple[tuple[int, int], ...]:
    out: list[tuple[int, int]] = []
    for ag_k in ("agy", "codex", "claude", "copilot"):
        try:
            st = engine._switch_state_file(ag_k).stat()
            out.append((int(st.st_ino), int(st.st_mtime_ns)))
        except OSError:
            out.append((0, 0))
    return tuple(out)


def _call_native_refresh_quota(
    ag: str,
    user: str | None = None,
    *,
    detect_tier: bool = False,
    is_background: bool = False,
    also_in_magpie: bool = False,
) -> tuple[bool, str]:
    import inspect

    np = NativeProvider()
    fn = np.refresh_quota
    try:
        params = inspect.signature(fn).parameters
        accepts_kw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values()) or (
            "also_in_magpie" in params and "is_background" in params
        )
    except (TypeError, ValueError):
        accepts_kw = True
    if accepts_kw:
        return fn(
            ag,
            user,
            detect_tier=detect_tier,
            is_background=is_background,
            also_in_magpie=also_in_magpie,
        )
    return fn(ag, user)


def _call_provider_list_accounts(provider: Any, ag: str, *, passive: bool = True) -> list[dict[str, Any]]:
    import inspect

    fn = provider.list_accounts
    try:
        params = inspect.signature(fn).parameters
        accepts_passive = "passive" in params or any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())
    except (TypeError, ValueError):
        accepts_passive = False
    return fn(ag, passive=passive) if accepts_passive else fn(ag)


def read_agy_version() -> str:
    try:
        agy_bin = engine.resolve_agy_binary()
        proc = subprocess.run(
            [agy_bin, "--version"],
            capture_output=True,
            text=True,
            timeout=3,
            check=False,
        )
        out = (proc.stdout or proc.stderr).strip()
        return out.splitlines()[0] if out else "unknown"
    except Exception:
        return "unknown"


def _get_account_meta(meta: dict[str, Any], user: str, ag: str = "agy") -> dict[str, Any]:
    """按 CLI 命名空间读取账号元信息（f'{ag}:{user}'），仅 agy 向后兼容旧版无前缀键，杜绝跨 CLI 串号。"""
    norm_ag = normalize_agent_id(ag)
    scoped = meta.get(f"{norm_ag}:{user}")
    if isinstance(scoped, dict):
        return scoped
    if norm_ag == "agy":
        legacy = meta.get(user)
        if isinstance(legacy, dict):
            return legacy
    return {}


def _window_pool_key(win: dict[str, Any]) -> str:
    name = str(win.get("pool") or win.get("name") or "").lower()
    if "gemini" in name:
        return "gemini"
    if "claude" in name or "gpt" in name:
        return "claude-gpt"
    return "default"


def _account_pool_mins(account: dict[str, Any]) -> dict[str, float]:
    windows = account.get("windows") or []
    pools: dict[str, list[float]] = {}
    for w in windows:
        rem = w.get("remaining")
        if not isinstance(rem, (int, float)):
            continue
        pk = _window_pool_key(w)
        pools.setdefault(pk, []).append(float(rem))
    return {pk: min(vals) for pk, vals in pools.items()}


def _account_effective_remaining(account: dict[str, Any], dimension: str = "combined") -> float | None:
    """按模型池计算账号可用余量：
    - 同一模型池内取 min（如单池 5h=100%、7d=0% 视为该池已耗尽）；
    - 多模型池（如 Antigravity 的 Gemini 与 Claude/GPT）：
      * 指定子池维度时仅看对应池；
      * 综合池（combined）取各池可用余量的最大值，避免 Claude/GPT 0% 误杀 Gemini 仍有 84% 的账号。
    """
    pool_mins = _account_pool_mins(account)
    if not pool_mins:
        return None
    if dimension == "gemini-5h" and "gemini" in pool_mins:
        return pool_mins["gemini"]
    if dimension == "claude-5h" and "claude-gpt" in pool_mins:
        return pool_mins["claude-gpt"]
    return max(pool_mins.values())


def _account_bottleneck_remaining(account: dict[str, Any], dimension: str = "combined") -> float | None:
    """用于低额度触发与巡检加密：综合池下任一模型池（Gemini 或 Claude/GPT）耗尽即视为瓶颈。"""
    pool_mins = _account_pool_mins(account)
    if not pool_mins:
        return None
    if dimension == "gemini-5h" and "gemini" in pool_mins:
        return pool_mins["gemini"]
    if dimension == "claude-5h" and "claude-gpt" in pool_mins:
        return pool_mins["claude-gpt"]
    return min(pool_mins.values())


def _account_min_remaining(account: dict[str, Any]) -> float | None:
    return _account_effective_remaining(account, "combined")


def _inspect_exhausted_reset_state(
    account: dict[str, Any],
    *,
    dimension: str = "combined",
    low_threshold: int = 10,
    is_active: bool = False,
    raw_enabled: bool = True,
    now: float | None = None,
) -> tuple[bool, str]:
    """判定账号是否处于「额度已耗尽 / 几乎耗尽且等待到点重置」的休眠窗口：
    1) 全部可用池归零（`eff_rem <= 0`）：直接休眠停刷（携带最近未来重置时间，若有）；
    2) 非当前活跃账号且可用池或瓶颈池已几乎耗尽（`<= 1.0%`）并带有未来 `resetsAt`：自动关闭周期刷新，待到点后执行单次重置复核；
    3) 非当前活跃且已停用备选（`raw_enabled=False`），同时瓶颈池处于低额阈值内（`<= max(1%, threshold)`）并带有未来 `resetsAt`：自动休眠停刷。
    返回 `(should_pause_periodic_refresh, earliest_future_reset_iso)`。
    """
    from datetime import datetime

    now_ts = time.time() if now is None else float(now)
    eff_rem = _account_effective_remaining(account, dimension)
    bn_rem = _account_bottleneck_remaining(account, dimension)
    if eff_rem is None and bn_rem is None:
        return False, ""

    low_cap = max(1.0, float(low_threshold or 0))
    future_near_zero: list[tuple[float, str]] = []
    future_low: list[tuple[float, str]] = []
    for w in (account.get("windows") or []):
        rem = w.get("remaining")
        if not isinstance(rem, (int, float)):
            continue
        rem_f = float(rem)
        resets_raw = str(w.get("resetsAt") or w.get("resets_at") or "").strip()
        if not resets_raw:
            continue
        try:
            rts = datetime.fromisoformat(resets_raw.replace("Z", "+00:00")).timestamp()
        except Exception:
            continue
        if rts > now_ts:
            if rem_f <= 1.0:
                future_near_zero.append((rts, resets_raw))
            if rem_f <= low_cap:
                future_low.append((rts, resets_raw))

    future_near_zero.sort(key=lambda it: it[0])
    future_low.sort(key=lambda it: it[0])
    earliest_near_iso = future_near_zero[0][1] if future_near_zero else ""
    earliest_low_iso = future_low[0][1] if future_low else ""

    if eff_rem is not None and eff_rem <= 0.0:
        return True, (earliest_near_iso or earliest_low_iso)
    if not is_active:
        if eff_rem is not None and eff_rem <= 1.0 and earliest_near_iso:
            return True, earliest_near_iso
        if bn_rem is not None and bn_rem <= 1.0 and earliest_near_iso:
            return True, earliest_near_iso
        if (not raw_enabled) and bn_rem is not None and bn_rem <= low_cap and earliest_low_iso:
            return True, earliest_low_iso
    return False, ""


def _format_quota_pct_num(val: float) -> int | float:
    """与官方 CLI/TUI 一致的配额百分比数值格式化：
    - 精确整数（如 0 / 100 / Codex 31 / Claude 92）返回 int；
    - 非零小数（如 AGY 0.12% / 91.27%）保留 2 位小数且严格限制在 [0.01, 99.99]，绝不把 0.12% 四舍五入成 0%。
    """
    v = max(0.0, min(100.0, float(val)))
    if v <= 0.0:
        return 0
    if v >= 100.0:
        return 100
    if abs(v - round(v)) < 1e-5:
        return int(round(v))
    return min(99.99, max(0.01, round(v, 2)))


# 切号失败分类：目标账号自身不可用（登录凭据失效等）时临时隔离，避免自动切号每个冷却周期都选中同一坏号、
# 反复暂停/重启全部受管终端（2026-12-15 事故：baocekeji 凭据不可读导致每 5 分钟重启 9 个 agy）。
_SWITCH_CREDENTIAL_MARKERS = (
    "sign-in can't be read",
    "sign-in cannot be read",
    "sign in to it again",
    "sign in again",
    "signed out",
    "not signed in",
    "re-login",
    "relogin",
    "login expired",
    "token expired",
    "invalid_grant",
    "unauthorized",
    "account not found",
    "no such account",
    "credential",
    "未保存 keychain",
    "未保存本机 keychain",
    "凭据已失效",
    "凭据损坏",
    "凭据格式",
    "登录已过期",
    "找不到账号",
    "未找到该账号",
)
# 与目标账号无关的瞬时阻塞（生成中、残留进程、未纳管阻塞、超时），不隔离账号
_SWITCH_TRANSIENT_MARKERS = (
    "钥匙串暂时读不到",
    "out of reach from this session",  # Magpie 对钥匙串锁定/过慢的提示
    "钥匙串异常",
    "正在执行额度刷新",
    "并发变更",
    "middle of a turn",
    "once it has finished",
    "(pid ",
    "未受管",
    "未纳管",
    "阻塞进程",
    "进程表",
    "timed out",
    "timeout",
    "超时",
)
SWITCH_QUARANTINE_CREDENTIAL_SEC = 6 * 3600
SWITCH_QUARANTINE_OTHER_SEC = 30 * 60


def _classify_switch_failure(msg: str) -> tuple[str, int] | None:
    """返回 (隔离类型, 隔离秒数)；瞬时阻塞返回 None 表示不隔离。"""
    low = str(msg or "").lower()
    if any(m in low for m in _SWITCH_CREDENTIAL_MARKERS):
        return "credential", SWITCH_QUARANTINE_CREDENTIAL_SEC
    if any(m in low for m in _SWITCH_TRANSIENT_MARKERS):
        return None
    return "other", SWITCH_QUARANTINE_OTHER_SEC


def _format_quota_pct_str(val: float) -> str:
    """与官方 CLI/TUI（AGY `%.2f%%`、Codex/Claude 整数 `%`）一致的百分比文本（不含 `%` 号）。"""
    num = _format_quota_pct_num(val)
    if isinstance(num, int):
        return str(num)
    return f"{num:.2f}"


def _account_score(account: dict[str, Any], dimension: str) -> float:
    windows = account.get("windows") or []
    if not windows:
        return 0.0
    matched: list[float] = []
    for win in windows:
        rem = win.get("remaining")
        if not isinstance(rem, (int, float)):
            continue
        name = str(win.get("name") or win.get("pool") or "").lower()
        if dimension == "gemini-5h" and ("gemini" in name and "5" in name):
            matched.append(float(rem))
        elif dimension == "claude-5h" and (("claude" in name or "gpt" in name) and "5" in name):
            matched.append(float(rem))
        elif dimension == "combined":
            matched.append(float(rem))
    if not matched:
        matched = [float(w["remaining"]) for w in windows if isinstance(w.get("remaining"), (int, float))]
    return (sum(matched) / len(matched)) if matched else 0.0


_FOCUS_APP_NAMES: dict[str, list[str]] = {
    "ighostvt": ["iGhostVT"],
    "iGhostVT": ["iGhostVT"],
    "Ghostty": ["Ghostty"],
    "agux": ["Agux DEV", "Agux", "Agux Test"],
    "Agux": ["Agux DEV", "Agux", "Agux Test"],
    "Terminal": ["Terminal"],
    "iTerm2": ["iTerm"],
    "Warp": ["Warp"],
    "Cursor": ["Cursor"],
    "VSCode": ["Visual Studio Code"],
}
# 进程名关键字（小写），用于判断应用是否已在运行，避免 open -a 意外拉起没开的应用
_FOCUS_APP_PROC_HINTS: dict[str, tuple[str, ...]] = {
    "iGhostVT": ("ighostvt",),
    "Ghostty": ("ghostty",),
    "Agux DEV": ("agux dev",),
    "Agux": ("agux",),
    "Agux Test": ("agux test",),
    "Terminal": ("terminal",),
    "iTerm": ("iterm", "iterm2"),
    "Warp": ("warp", "warpterminal", "stable"),
    "Cursor": ("cursor",),
    "Visual Studio Code": ("code", "electron"),
}


# 共享前缀的多个变体（Agux / Agux DEV / Agux Test）只按完整进程名或 .app 包名匹配，避免开着 A 却判成 B 在运行
_FOCUS_APP_EXACT_ONLY = frozenset({"Agux DEV", "Agux", "Agux Test", "Warp"})


def _is_automation_denied(result: Any) -> bool:
    err = f"{getattr(result, 'stderr', '') or ''}".lower()
    return getattr(result, "returncode", 0) != 0 and (
        "-1743" in err or "not authorized" in err or "not authorised" in err or "不允许" in err or "未获授权" in err
    )


def _app_seems_running(app_name: str) -> bool | None:
    graph = engine._snapshot_proc_graph()
    if not graph:
        return None
    hints = _FOCUS_APP_PROC_HINTS.get(app_name, (app_name.lower(),))
    exact_only = app_name in _FOCUS_APP_EXACT_ONLY
    for entry in graph.values():
        raw = str(entry[1] or "")
        comm = os.path.basename(raw).lower()
        # 带路径时也认 .app 包名（例如 /Applications/Agux DEV.app/Contents/MacOS/Agux DEV）
        bundle = ""
        m_app = re.search(r"/([^/]+)\.app/", raw)
        if m_app:
            bundle = m_app.group(1).lower()
        for h in hints:
            if h == comm or h == bundle:
                return True
            if not exact_only and len(h) > 4 and h in comm:
                return True
    return False


def _extract_app_bundle_path(exec_path: str) -> str:
    raw = str(exec_path or "").strip()
    if not raw:
        return ""
    idx = raw.find(".app/")
    if idx > 0:
        cand = raw[: idx + 4]
        if Path(cand).is_dir():
            return cand
    if raw.endswith(".app") and Path(raw).is_dir():
        return raw
    return ""


def _find_running_app_bundle_path(hints: tuple[str, ...]) -> str:
    """从当前运行进程的可执行路径（零 fork KERN_PROCARGS2）反查真实 `.app` 包路径，
    解决诸如 `Agux Test.app/Contents/MacOS/Agux DEV` 进程名与 `.app` 包名不一致导致 `open -a` 找不到的问题。"""
    graph = engine._snapshot_proc_graph()
    if not graph:
        return ""
    hint_set = {h.lower() for h in hints if h}
    matched_pids: list[int] = []
    for pid, entry in graph.items():
        raw = str(entry[1] or "")
        bundle_from_graph = _extract_app_bundle_path(raw)
        if bundle_from_graph:
            bname = Path(bundle_from_graph).stem.lower()
            comm_b = os.path.basename(raw).lower()
            if bname in hint_set or comm_b in hint_set:
                return bundle_from_graph
        comm = os.path.basename(raw).lower()
        if comm in hint_set:
            matched_pids.append(int(pid))
    if matched_pids and subprocess.run is engine._DEFAULT_SUBPROCESS_RUN:
        try:
            from . import _darwin_proc

            if _darwin_proc.DARWIN_FAST_PROC_AVAILABLE:
                for pid in matched_pids[:8]:
                    cmdline = _darwin_proc.read_pid_cmdline_fast(pid)
                    if cmdline and cmdline[0]:
                        found = _extract_app_bundle_path(cmdline[0])
                        if found:
                            return found
        except Exception:
            pass
    return ""


def _fallback_open_app(candidates: list[str], app_label: str, *, only_running: bool = False, project: str = "") -> tuple[bool, str]:
    """open -a 前置应用；用于 AppleScript 被拒（-1743）或宿主本身无标签页 API 的情况。"""
    for name in candidates:
        running = _app_seems_running(name)
        if only_running and running is False:
            continue
        r_open = subprocess.run(["open", "-a", name], capture_output=True, text=True, timeout=4, check=False)
        if r_open.returncode != 0 and running:
            bundle_path = _find_running_app_bundle_path(_FOCUS_APP_PROC_HINTS.get(name, (name.lower(),)))
            if bundle_path:
                r_open = subprocess.run(["open", "-a", bundle_path], capture_output=True, text=True, timeout=4, check=False)
                if r_open.returncode == 0:
                    name = Path(bundle_path).stem
        if r_open.returncode == 0:
            if only_running:
                return True, f"已前置 {name}（{project}）" if project else f"已前置 {name}"
            return True, (
                f"已前置 {app_label}，但没有自动化权限，无法切到具体标签页。"
                f"如需精准定位，请到「系统设置 → 隐私与安全性 → 自动化」允许 ShellKeep 控制 {app_label}。"
            )
    return False, f"未找到运行中的 {app_label}"


class AgyKeepStateService:
    """封装本地控制台的全部真实状态查询、配置持久化、互斥切号与结构化日志。"""

    _switch_window = False  # 切号从准备到恢复终端的时间窗，期间后台刷新一律让路

    def __init__(
        self,
        preferred_provider: str | None = None,
        bound_port: int = 19527,
        bound_host: str = "127.0.0.1",
        token_box: list[str] | None = None,
    ) -> None:
        self.preferred_provider = preferred_provider
        self.bound_port = bound_port
        self.bound_host = bound_host
        self._token_box = token_box if token_box is not None else [secrets.token_urlsafe(24)]
        self._op_lock = threading.Lock()
        self._busy = False
        self._logs_lock = threading.Lock()
        self._logs: deque[dict[str, Any]] = deque(self._load_persisted_logs(), maxlen=200)
        self._rev_lock = threading.Lock()
        self._state_rev: int = 1
        self._resp_cache_lock = threading.Lock()
        self._status_resp_cache: dict[tuple[str, bool], tuple[tuple[Any, ...], str, bytes, bytes | None]] = {}
        self._badge_resp_cache: dict[str, tuple[tuple[Any, ...], str, bytes]] = {}
        self._memory_resp_cache: dict[tuple[Any, ...], tuple[tuple[Any, ...], str, bytes]] = {}
        self._batch_restore_lock = threading.Lock()
        self._restoring_cids_lock = threading.Lock()
        self._restoring_cids: dict[tuple[str, str], float] = {}
        self._last_ui_active_mono: float = 0.0
        self._last_ui_agent: str = "agy"
        self._cached_procs_lite: bool = False
        self._next_auto_quota_check_at: float = 0.0
        self._cached_accounts_by_agent: dict[str, list[dict[str, Any]]] | None = None
        self._cached_errors_by_agent: dict[str, str] = {ag: "" for ag in AGENT_ORDER}
        self._cached_accounts_at: float = 0.0
        self._accounts_gen: int = 0
        self._accounts_refreshing: bool = False
        self._accounts_refresh_pending: bool = False
        self._accounts_lock = threading.Lock()
        self._cached_instances: list[dict[str, Any]] | None = None
        self._cached_unmanaged: list[dict[str, Any]] | None = None
        self._cached_procs_at: float = 0.0
        self._procs_gen: int = 0
        self._procs_refreshing: bool = False
        self._procs_lock = threading.Lock()
        # 切号 / 升级的真实分步进度，前端在请求进行中轮询 /api/progress 读取
        self._progress_lock = threading.Lock()
        self._progress: dict[str, Any] = {"active": False, "id": "", "steps": []}
        self._update_dl_lock = threading.Lock()
        self._update_dl_state: dict[str, Any] = {
            "active": False,
            "stage": "idle",
            "downloaded_bytes": 0,
            "total_bytes": 0,
            "percent": 0,
            "speed_bps": 0,
            "message": "",
        }
        self._last_manual_refresh_at: float = 0.0
        self._quota_refresh_at: dict[str, float] = {}
        self._auto_switch_lock = threading.Lock()
        self._auto_switch_eval_locks: dict[str, threading.Lock] = {}
        self._auto_switch_decision_epoch: dict[str, int] = {}
        self._auto_switch_decided_at: dict[str, float] = {}
        self._bg_threads_lock = threading.Lock()
        self._bg_threads: set[threading.Thread] = set()
        self._last_auto_switch_at: dict[str, float] = {}
        self._deferred_auto_switch: dict[str, dict[str, Any]] = {}
        self._recently_switched_from: dict[str, float] = {}
        # 切号失败临时隔离表：key = "agent:user(小写)"，value = {"until", "kind", "reason"}
        self._switch_quarantine: dict[str, dict[str, Any]] = {}
        # 自动切号遇未受管野生进程拦截的退避状态：key = agent，value = {"pids": frozenset[int], "streak": int, "until": float}
        self._auto_switch_blocked_state: dict[str, dict[str, Any]] = {}
        self._last_temp_reap_at: float = 0.0
        self._last_block_notify_at: dict[str, float] = {}
        self._last_no_backup_log_at: dict[str, float] = {}
        self._quota_refresh_lock = threading.Lock()
        self._auto_quota_lock = threading.Lock()
        self._auto_quota_user_last_at: dict[str, float] = {}
        self._auto_quota_user_backoff_until: dict[str, float] = {}
        self._auto_quota_user_fail_streak: dict[str, int] = {}
        self._auto_quota_next_allowed_at: float = 0.0
        self._auto_quota_running: bool = False
        self._manual_refresh_lock = threading.Lock()
        self._refresh_inflight: set[str] = set()
        self._refresh_seq: int = 0
        self._last_quota_refresh: dict[str, dict[str, Any]] = self._load_last_quota_refresh()
        self._manual_refresh_state: dict[str, Any] = {
            "active": False,
            "run_id": "",
            "agent": "",
            "done": 0,
            "total": 0,
            "ok_count": 0,
            "fail_count": 0,
            "skipped_count": 0,
            "current_user": "",
            "started_at": 0.0,
            "finished_at": 0.0,
            "items": [],
        }
        self._update_install_lock = threading.Lock()
        self._agy_version: str = "unknown"
        self._login_lock = threading.Lock()
        self._login_proc: subprocess.Popen[bytes] | None = None
        self._login_master_fd: int | None = None
        self._login_stdin: Any = None
        self._login_temp_home: Path | None = None
        self._login_agent: str = ""
        self._login_stashed_agent: str = ""
        self._login_output_box: list[str] = [""]
        self._login_session_seq: int = 0
        self._rebind_callback: Any = None
        self._bg_started: bool = False
        self._stopping: bool = False
        self._bg_stop_event = threading.Event()
        # AI 统一网关（MCP / CLI / HTTP 共用唯一裁决入口）；peer_pid_resolver 可在测试中替换
        self.ai_gateway = ai_gateway.AiGateway(service=self)
        self.ai_peer_pid_resolver: Any = _peer_pid_for_loopback_port
        # Gemini 官方双通道（隔离回环 OAuth2.1 + Cloudflare 隧道 / 纯本地 .bridge/ 队列）
        self.gemini_tunnel = gemini_channels.GeminiOAuthTunnelManager(self.ai_gateway, service=self)
        self.folder_bridge = gemini_channels.FolderBridgeWatcher(self.ai_gateway, service=self)
        # 总开关由「档位 + 急停」两份状态组成，凡是成对改动它们的入口都要串行，避免互相覆盖成半开状态
        self._ai_master_lock = threading.RLock()
        self._clients_summary_lock = threading.Lock()
        self._clients_summary_cache: tuple[float, dict[str, Any]] | None = None

    def _refresh_state_file(self) -> Path:
        return engine.STATE_ROOT / "refresh_state.json"

    def _load_last_quota_refresh(self) -> dict[str, dict[str, Any]]:
        try:
            p = self._refresh_state_file()
            if not p.exists():
                return {}
            raw = json.loads(p.read_text(encoding="utf-8"))
            if not isinstance(raw, dict):
                return {}
            out: dict[str, dict[str, Any]] = {}
            for k, v in raw.items():
                if isinstance(k, str) and isinstance(v, dict):
                    out[normalize_agent_id(k)] = dict(v)
            return out
        except Exception:
            return {}

    def _persist_last_quota_refresh(self, snapshot: dict[str, dict[str, Any]]) -> None:
        try:
            engine.ensure_state_dirs()
            p = self._refresh_state_file()
            tmp = p.with_suffix(".json.tmp")
            payload = json.dumps(snapshot, ensure_ascii=False, separators=(",", ":"))
            fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            try:
                os.write(fd, payload.encode("utf-8"))
            finally:
                os.close(fd)
            os.replace(str(tmp), str(p))
            try:
                os.chmod(str(p), 0o600)
            except Exception:
                pass
        except Exception:
            pass

    def _record_last_quota_refresh(
        self,
        agent: str,
        source: str,
        ok_count: int,
        fail_count: int,
        *,
        user: str = "",
        err_code: str = "",
    ) -> None:
        ag = normalize_agent_id(agent)
        if getattr(self, "_stopping", False):
            return
        now = time.time()
        mr_lock = getattr(self, "_manual_refresh_lock", None)
        if mr_lock is None:
            mr_lock = threading.Lock()
            self._manual_refresh_lock = mr_lock
        with mr_lock:
            lqr = getattr(self, "_last_quota_refresh", None)
            if lqr is None:
                lqr = {}
                self._last_quota_refresh = lqr
            rec = dict(lqr.get(ag) or {})
            rec["attempt_at"] = now
            rec["source"] = str(source or "auto")
            rec["ok_count"] = int(ok_count)
            rec["fail_count"] = int(fail_count)
            if user:
                rec["user"] = user
            rec["err_code"] = "" if ok_count > 0 else str(err_code or "")
            if ok_count > 0:
                rec["success_at"] = now
            lqr[ag] = rec
            self._refresh_seq = getattr(self, "_refresh_seq", 0) + 1
            snap = {k: dict(v) for k, v in lqr.items()}
        self._bump_state_rev()
        self._persist_last_quota_refresh(snap)

    def _build_manual_refresh_payload(self) -> dict[str, Any]:
        with self._manual_refresh_lock:
            mr = self._manual_refresh_state
            active = bool(mr.get("active"))
            fin_at = float(mr.get("finished_at") or 0.0)
            retained = active or (fin_at > 0.0 and (time.time() - fin_at) < 8.0)
            if not retained:
                return {
                    "active": False,
                    "run_id": "",
                    "agent": "",
                    "done": 0,
                    "total": 0,
                    "ok_count": 0,
                    "fail_count": 0,
                    "skipped_count": 0,
                    "current_user": "",
                    "started_at": 0.0,
                    "finished_at": 0.0,
                    "items": [],
                }
            return {
                "active": active,
                "run_id": str(mr.get("run_id") or ""),
                "agent": str(mr.get("agent") or ""),
                "done": int(mr.get("done") or 0),
                "total": int(mr.get("total") or 0),
                "ok_count": int(mr.get("ok_count") or 0),
                "fail_count": int(mr.get("fail_count") or 0),
                "skipped_count": int(mr.get("skipped_count") or 0),
                "current_user": str(mr.get("current_user") or ""),
                "started_at": float(mr.get("started_at") or 0.0),
                "finished_at": fin_at,
                "items": [dict(it) for it in (mr.get("items") or [])],
            }

    def _build_last_quota_refresh_map(self, agents_summary: dict[str, Any]) -> dict[str, dict[str, Any]]:
        from datetime import datetime
        with self._manual_refresh_lock:
            persisted = {k: dict(v) for k, v in self._last_quota_refresh.items()}
        out: dict[str, dict[str, Any]] = {}
        for ag in AGENT_ORDER:
            max_read_ts = 0.0
            for acc in (agents_summary.get(ag) or {}).get("accounts") or []:
                raw_ts = str(acc.get("quota_read_at") or acc.get("readAt") or acc.get("asOf") or "").strip()
                if not raw_ts:
                    continue
                try:
                    ts = datetime.fromisoformat(raw_ts.replace("Z", "+00:00")).timestamp()
                    if ts > max_read_ts:
                        max_read_ts = ts
                except Exception:
                    pass
            rec = persisted.get(ag)
            if rec:
                merged_rec = dict(rec)
                if max_read_ts > float(merged_rec.get("success_at") or 0.0):
                    merged_rec["latest_data_at"] = max_read_ts
                out[ag] = merged_rec
            elif max_read_ts > 0.0:
                out[ag] = {
                    "attempt_at": max_read_ts,
                    "success_at": max_read_ts,
                    "source": "cached",
                    "ok_count": 0,
                    "fail_count": 0,
                }
        return out

    def _build_pool_hint(
        self,
        ag: str,
        enr_list: list[dict[str, Any]],
        cfg: dict[str, Any],
        now_ts: float,
    ) -> dict[str, Any]:
        """在 15s ETag 缓存内预计算当前平台号池的「最快回血窗口」与「上次成功切号」，零前端每秒定时器、零空闲 CPU。"""
        from datetime import datetime
        sp = cfg.get("switch_policy") or {}
        dimension = str(sp.get("dimension") or "combined")
        low_thr = max(15.0, float(int(sp.get("low_quota_threshold") or 10)))
        soonest_ts: float | None = None
        soonest_iso: str = ""
        soonest_user: str = ""
        for acc in enr_list or []:
            if acc.get("sign_in_expired"):
                continue
            bn_rem = _account_bottleneck_remaining(acc, dimension)
            if bn_rem is None or bn_rem > low_thr:
                continue
            for w in (acc.get("windows") or []):
                rem = w.get("remaining")
                if not isinstance(rem, (int, float)) or float(rem) > low_thr:
                    continue
                pk = _window_pool_key(w)
                if dimension == "gemini-5h" and pk != "gemini":
                    continue
                if dimension == "claude-5h" and pk != "claude-gpt":
                    continue
                r_iso = str(w.get("resetsAt") or w.get("resets_at") or "").strip()
                if not r_iso:
                    continue
                try:
                    rts = datetime.fromisoformat(r_iso.replace("Z", "+00:00")).timestamp()
                except Exception:
                    continue
                if rts <= now_ts:
                    continue
                if soonest_ts is None or rts < soonest_ts:
                    soonest_ts = rts
                    soonest_iso = r_iso
                    soonest_user = str(acc.get("user") or "")

        last_sw: dict[str, Any] | None = None
        ag_short_low = get_adapter(ag).short_label.lower()
        with self._logs_lock:
            logs_snap = list(self._logs)
        for lg in logs_snap:
            if lg.get("category") != "switch" or lg.get("level") != "ok":
                continue
            title_s = str(lg.get("title") or "")
            if ag_short_low not in title_s.lower() and ag.lower() not in title_s.lower():
                continue
            target_u = ""
            if "→" in title_s:
                target_u = title_s.split("→", 1)[1].strip()
            last_sw = {
                "date": str(lg.get("date") or ""),
                "time": str(lg.get("time") or ""),
                "target": target_u,
                "summary": str(lg.get("summary") or ""),
            }
            break
        return {
            "soonest_reset_at": soonest_iso or None,
            "soonest_user": soonest_user,
            "last_switch": last_sw,
        }

    def _run_auto_quota_tick(self, fallback_agent: str | None = None) -> None:
        """独立定时与后台徽标共用的全平台自动刷额 + 延后切号调度节拍：不依赖前端聚焦或 HTTP 轮询。"""
        if getattr(self, "_stopping", False):
            return
        if self._switch_window or self._busy:
            return
        now = time.time()
        # 优先推进延后中的自动切号与手动等待队列（独立 5s/15s 节奏，不依赖 20s 刷额节拍）
        try:
            self._tick_deferred_switches(now)
        except Exception:
            pass
        if now < getattr(self, "_next_auto_quota_check_at", 0.0):
            return
        # 若活跃账号处于消耗预警加速期，允许最短 20s 节拍复查，否则常规 20s 节拍
        self._next_auto_quota_check_at = now + 20.0
        cfg_bg = ui_config.load_ui_config(readonly=True)
        sp_bg = cfg_bg.get("switch_policy") or {}
        has_urgent = bool(getattr(self, "_deferred_auto_switch", None) or getattr(self, "_quota_urgent_refresh_until", 0.0) > now)
        if int(sp_bg.get("quota_auto_refresh_minutes") or 0) <= 0 and not has_urgent:
            return
        acc_ttl = 45.0 if has_urgent else 90.0
        if self._cached_accounts_by_agent is None or (now - self._cached_accounts_at >= acc_ttl):
            self._trigger_accounts_refresh_async()
        if self._cached_instances is None or (now - self._cached_procs_at >= (15.0 if has_urgent else 30.0)):
            self._trigger_procs_refresh_async(lite=True)
        prov_bg = self._resolve_provider(cfg_bg)
        cmap = self._cached_accounts_by_agent or {}
        cur_ag = normalize_agent_id(fallback_agent or getattr(self, "_last_ui_agent", "agy") or "agy")
        bg_all: dict[str, list[dict[str, Any]]] = {
            k: self._enrich_accounts(self._merge_hybrid_accounts(cmap.get(k), cfg_bg, k, prov_bg.name), cfg_bg, k)
            for k in ("agy", "codex", "claude", "copilot")
        }
        self._maybe_auto_refresh_quota(
            cfg_bg,
            cur_ag,
            prov_bg,
            bg_all.get(cur_ag) or [],
            all_agents_accounts=bg_all,
        )

    def start_background_tasks(self) -> None:
        """仅在 HTTP 服务成功绑定端口后调用（幂等）：
        1) 防止端口冲突重试或单元测试构造 AgyKeepStateService 时意外拉起后台真实进程扫描；
        2) 异步收割历史超期（≥120s）且证实归属 Magpie 的僵死孤儿探针，并预热账号与进程缓存；
        3) 启动独立低开销守护心跳（每 25s Event.wait），确保主窗口关闭/失焦或无浏览器轮询时自动错峰刷新依然准时运行。
        """
        if getattr(self, "_bg_started", False):
            return
        self._bg_started = True
        self._stopping = False
        self._bg_stop_event.clear()

        def _warmup() -> None:
            self._agy_version = read_agy_version()
            try:
                magpie_provider_mod.inspect_or_reap_claude_usage_probes(reap_older_than_sec=120.0)
            except Exception:
                pass
            try:
                with self._login_lock:
                    active_td = {self._login_temp_home} if self._login_temp_home else set()
                reap_stale_temp_dirs(max_age_sec=1200.0, active_paths=active_td)
                self._last_temp_reap_at = time.time()
            except Exception:
                pass
            try:
                live_agy_em = detect_live_agy_email()
                if live_agy_em:
                    sync_magpie_agy_switch_timeline(to_email=live_agy_em)
            except Exception:
                pass
            # 启动自愈（防上次服务被 SIGKILL 导致添加 Codex/Claude 新号期间暂存的原凭据滞留在 stash 中）
            try:
                with self._login_lock:
                    has_active_login = self._login_proc is not None
                if not has_active_login:
                    for ag_chk in ("agy", "codex", "claude"):
                        stash_svc = STASH_KEYCHAIN_SERVICE if ag_chk == "agy" else f"{STASH_KEYCHAIN_SERVICE}.{ag_chk}"
                        has_st, st_val = _read_keychain_secret(stash_svc, STASH_KEYCHAIN_ACCOUNT)
                        if has_st and st_val:
                            has_live, live_reason = _read_live_credential(ag_chk)
                            # 钥匙串暂时读不到时不能断定「无登录态」，否则会用旧暂存覆盖当前账号
                            if not has_live and not _is_keychain_unavailable(has_live, live_reason):
                                ok_rec, msg_rec = NativeProvider().cancel_add_new_account(agent=ag_chk)
                                if ok_rec:
                                    self._add_log("account", "info", f"启动自愈还原 {ag_chk.upper()} 暂存凭据", msg_rec)
            except Exception:
                pass

            # 上个进程遗留的待确认消息已无人能批准，启动时先结算，再启动持久排队排班器接手未过期的 queued 消息
            try:
                self.ai_gateway.sweep_confirms()
            except Exception:
                pass
            try:
                self.ai_gateway.start_queue_dispatcher()
            except Exception:
                pass
            # 仅当用户显式开启本地 .bridge/ 文件夹桥接且配置了目录时，服务启动时才自动挂载监听（与 Agux 通过 .consumer.lock 零冲突协同）
            try:
                ai_cfg_boot = ui_config.normalize_ai_access(ui_config.load_ui_config(readonly=True).get("ai_access"))
                bdir = str(ai_cfg_boot.get("bridge_dir") or "").strip()
                if ai_cfg_boot.get("bridge_enabled") and bdir:
                    self.folder_bridge.start(bdir)
            except Exception:
                pass
            # 若本机已安装零 TCC 启动器，静默校验并同步最新脚本（绝不触碰任何客户端配置）
            try:
                if mcp_clients.launcher_script_path().exists():
                    mcp_clients.ensure_zero_tcc_launcher()
            except Exception:
                pass

        def _auto_quota_daemon() -> None:
            # 预热留 12s 让首次 list_all_accounts 完成填充后再进入定时错峰巡检
            if self._bg_stop_event.wait(12.0):
                return
            while not self._stopping and not self._bg_stop_event.is_set():
                try:
                    self._run_auto_quota_tick()
                    if (time.time() - getattr(self, "_last_temp_reap_at", 0.0)) >= 3600.0:
                        self._last_temp_reap_at = time.time()
                        with self._login_lock:
                            active_td = {self._login_temp_home} if self._login_temp_home else set()
                        reap_stale_temp_dirs(max_age_sec=1200.0, active_paths=active_td)
                except Exception:
                    pass
                has_waiting = bool(
                    getattr(self, "_pending_manual_switch", None) or getattr(self, "_deferred_auto_switch", None)
                )
                if self._bg_stop_event.wait(5.0 if has_waiting else 25.0):
                    break

        def _title_heal_daemon() -> None:
            # 独立轻量 10s 固定周期标题自愈线程（与慢速额度刷新彻底解耦）：
            # 配合 engine.TTY_TITLE_REFRESH_SEC=30s，即便单次命中 SCREEN_ACTIVE 也能在 40~50s（稳定 <=60s）内自动恢复
            next_tick = time.monotonic() + 5.0
            while not self._stopping and not self._bg_stop_event.is_set():
                wait_s = max(0.2, next_tick - time.monotonic())
                if self._bg_stop_event.wait(wait_s):
                    break
                next_tick = time.monotonic() + 10.0
                try:
                    self._sync_running_tty_titles()
                except Exception:
                    pass

        self._spawn_bg_thread(_warmup, name="sk-warmup")
        self._spawn_bg_thread(_auto_quota_daemon, name="sk-auto-quota-daemon")
        self._spawn_bg_thread(_title_heal_daemon, name="sk-title-heal")
        self._trigger_accounts_refresh_async()
        self._trigger_procs_refresh_async()

    def _get_auto_switch_eval_lock(self, ag: str) -> threading.Lock:
        norm = normalize_agent_id(ag)
        with self._auto_switch_lock:
            locks = getattr(self, "_auto_switch_eval_locks", None)
            if locks is None:
                locks = {}
                self._auto_switch_eval_locks = locks
            lk = locks.get(norm)
            if lk is None:
                lk = threading.Lock()
                locks[norm] = lk
            return lk

    def _mark_auto_switch_decided(self, ag: str) -> int:
        norm = normalize_agent_id(ag)
        with self._auto_switch_lock:
            ep_map = getattr(self, "_auto_switch_decision_epoch", None)
            if ep_map is None:
                ep_map = {}
                self._auto_switch_decision_epoch = ep_map
            ts_map = getattr(self, "_auto_switch_decided_at", None)
            if ts_map is None:
                ts_map = {}
                self._auto_switch_decided_at = ts_map
            new_ep = int(ep_map.get(norm, 0)) + 1
            ep_map[norm] = new_ep
            ts_map[norm] = time.monotonic()
            return new_ep

    def _get_title_heal_pool(self):
        lk = getattr(self, "_title_heal_lock", None)
        if lk is None:
            lk = threading.Lock()
            self._title_heal_lock = lk
        with lk:
            if getattr(self, "_stopping", False):
                return None, lk
            pool = getattr(self, "_title_heal_pool", None)
            if pool is None:
                from concurrent.futures import ThreadPoolExecutor

                pool = ThreadPoolExecutor(max_workers=12, thread_name_prefix="sk-title-w")
                self._title_heal_pool = pool
            if not hasattr(self, "_title_heal_inflight"):
                self._title_heal_inflight = {}
            if not hasattr(self, "_title_heal_cond"):
                self._title_heal_cond = threading.Condition(lk)
            if not hasattr(self, "_title_heal_active_writes"):
                self._title_heal_active_writes = 0
            return pool, lk

    def _sync_running_tty_titles(
        self,
        instances: list[dict[str, Any]] | None = None,
        cfg: dict[str, Any] | None = None,
        *,
        budget_sec: float = 5.0,
    ) -> int:
        """低频巡检并自愈所有运行中受管终端的外层标签标题（含仅剩后台任务、画面静默的终端）。
        从函数入口即启动硬预算（覆盖前置实例扫描与并发同步全链路），统一使用服务级常驻有界线程池
        （全局最多 12 个工作线程）+ 跨轮在途去重表，保证停机/切号后绝不越权写入且任意规模准时退出。
        """
        deadline = (time.monotonic() + max(0.05, float(budget_sec))) if budget_sec > 0 else 0.0
        if self._switch_window or getattr(self, "_stopping", False):
            return 0
        pool, lk = self._get_title_heal_pool()
        if pool is None:
            return 0
        need_attach_activity = instances is None
        if instances is None:
            try:
                with lk:
                    scan_fut = getattr(self, "_title_heal_scan_fut", None)
                    if scan_fut is None or scan_fut.done():
                        scan_fut = pool.submit(engine.load_live_instances, cleanup_stale=False, refresh_cid=False, agent=None)
                        self._title_heal_scan_fut = scan_fut
                if deadline > 0.0:
                    rem_scan = deadline - time.monotonic()
                    if rem_scan <= 0.0:
                        return 0
                    instances = scan_fut.result(timeout=rem_scan)
                else:
                    instances = scan_fut.result()
                with lk:
                    if getattr(self, "_title_heal_scan_fut", None) is scan_fut:
                        self._title_heal_scan_fut = None
            except Exception:
                return 0
        if self._switch_window or getattr(self, "_stopping", False):
            return 0
        if deadline > 0.0 and time.monotonic() >= deadline:
            return 0
        running = [item for item in (instances or []) if item.get("state") == "running"]
        if not running:
            return 0
        if cfg is None:
            try:
                with lk:
                    cfg_fut = getattr(self, "_title_heal_cfg_fut", None)
                    if cfg_fut is None or cfg_fut.done():
                        cfg_fut = pool.submit(ui_config.load_ui_config, readonly=True)
                        self._title_heal_cfg_fut = cfg_fut
                if deadline > 0.0:
                    rem_cfg = deadline - time.monotonic()
                    if rem_cfg <= 0.0:
                        return 0
                    cfg = cfg_fut.result(timeout=rem_cfg)
                else:
                    cfg = cfg_fut.result()
                with lk:
                    if getattr(self, "_title_heal_cfg_fut", None) is cfg_fut:
                        self._title_heal_cfg_fut = None
            except Exception:
                return 0
        if self._switch_window or getattr(self, "_stopping", False):
            return 0
        if deadline > 0.0 and time.monotonic() >= deadline:
            return 0
        live_graph = engine._LAST_PROC_GRAPH or None
        n_run = len(running)
        start_idx = int(getattr(self, "_title_heal_cursor", 0)) % n_run
        ordered = [running[(start_idx + step) % n_run] for step in range(n_run)]
        max_global_inflight = 12

        def _sync_one(item: dict[str, Any]) -> bool:
            if self._switch_window or getattr(self, "_stopping", False):
                return False
            if deadline > 0.0 and time.monotonic() >= deadline:
                return False
            # 仅无内层 PTY 总线的终端需要 activity 静默辅助；有内层总线者直接走 WrapPtyBus set_title，不消耗额外扫描时间
            has_bus = bool(str(item.get("pty_bus_socket") or "").strip() or str(item.get("inner_tty") or "").strip())
            if need_attach_activity and not has_bus and not item.get("activity"):
                try:
                    ai_gateway.attach_activity(item, proc_graph=live_graph)
                except Exception:
                    pass
            ov_item = ui_config.get_override_for_session(cfg, item.get("last_conversation_id"), item.get("cwd"))
            note_s = str((ov_item or {}).get("note") or "")

            def _can_write_now() -> bool:
                if self._switch_window or getattr(self, "_stopping", False):
                    return False
                if deadline > 0.0 and time.monotonic() >= deadline:
                    return False
                return True

            # 在 lk 锁下获取并发写租约（多终端可并行，停机栅栏等待租约归零），同时把 _can_write_now 传入写前门禁
            with lk:
                if not _can_write_now():
                    return False
                self._title_heal_active_writes = int(getattr(self, "_title_heal_active_writes", 0)) + 1
            try:
                if not _can_write_now():
                    return False
                return bool(engine.sync_outer_tty_title_if_needed(item, note=note_s, write_guard=_can_write_now))
            finally:
                with lk:
                    self._title_heal_active_writes = max(0, int(getattr(self, "_title_heal_active_writes", 1)) - 1)
                    cond_th = getattr(self, "_title_heal_cond", None)
                    if cond_th is not None:
                        cond_th.notify_all()

        from concurrent.futures import FIRST_COMPLETED, wait as futures_wait

        synced = 0
        processed = 0
        idx_iter = iter(ordered)
        round_futs: dict[Any, tuple[int, str]] = {}

        def _prune_global_inflight() -> None:
            inflight_map: dict[tuple[int, str], Any] = self._title_heal_inflight
            for k, fut in list(inflight_map.items()):
                if fut.done():
                    inflight_map.pop(k, None)

        while True:
            with lk:
                _prune_global_inflight()
                inflight_map = self._title_heal_inflight
                while (
                    len(inflight_map) < max_global_inflight
                    and not self._switch_window
                    and not getattr(self, "_stopping", False)
                ):
                    if deadline > 0.0 and time.monotonic() >= deadline:
                        break
                    nxt = next(idx_iter, None)
                    if nxt is None:
                        break
                    processed += 1
                    item_key = (int(nxt.get("wrap_pid") or 0), str(nxt.get("tty") or ""))
                    if item_key in inflight_map:
                        # 上一轮仍在执行中的慢终端不重复派发，防止跨轮任务累积
                        continue
                    try:
                        fut = pool.submit(_sync_one, nxt)
                    except RuntimeError:
                        break
                    inflight_map[item_key] = fut
                    round_futs[fut] = item_key
            if not round_futs:
                break
            if deadline > 0.0:
                rem = deadline - time.monotonic()
                if rem <= 0.0:
                    break
                done_set, _pending = futures_wait(set(round_futs.keys()), timeout=rem, return_when=FIRST_COMPLETED)
            else:
                done_set, _pending = futures_wait(set(round_futs.keys()), return_when=FIRST_COMPLETED)
            if not done_set:
                break
            for f in done_set:
                k_done = round_futs.pop(f, None)
                if k_done is not None:
                    with lk:
                        if self._title_heal_inflight.get(k_done) is f:
                            self._title_heal_inflight.pop(k_done, None)
                try:
                    if f.result():
                        synced += 1
                except Exception:
                    pass
        self._title_heal_cursor = (start_idx + processed) % n_run
        return synced

    def _spawn_bg_thread(self, target: Any, *, name: str = "sk-bg") -> threading.Thread | None:
        if getattr(self, "_stopping", False):
            return None
        bg_lock = getattr(self, "_bg_threads_lock", None)
        if bg_lock is None:
            bg_lock = threading.Lock()
            self._bg_threads_lock = bg_lock
        bg_set = getattr(self, "_bg_threads", None)
        if bg_set is None:
            bg_set = set()
            self._bg_threads = bg_set

        def _wrapped() -> None:
            cur_t = threading.current_thread()
            try:
                target()
            finally:
                with bg_lock:
                    bg_set.discard(cur_t)

        t = threading.Thread(target=_wrapped, name=name, daemon=True)
        with bg_lock:
            if getattr(self, "_stopping", False):
                return None
            bg_set.add(t)
        t.start()
        return t

    def shutdown_background_tasks(self, join_timeout: float = 2.0) -> None:
        """按严格安全顺序优雅关闭服务：
        1) 最优先快速终止所有外部探测进程组与 setsid 后代（防超时被上层 SIGKILL 截断留下孤儿）；
        2) 等待已启动的后台线程结束，确保停机后不再读写状态目录；
        3) 清理临时登录子进程并无损回滚任何未完成的 Keychain 暂存原凭据；
        4) 若本服务进程正持有未完成的暂停/切号租约，立即回滚唤醒全部受管终端，绝不将用户终端留在永久挂起态。
        """
        self._stopping = True
        if hasattr(self, "_bg_stop_event"):
            self._bg_stop_event.set()
        try:
            th_lk = getattr(self, "_title_heal_lock", None)
            if th_lk is not None:
                with th_lk:
                    self._stopping = True
                    th_pool = getattr(self, "_title_heal_pool", None)
                    self._title_heal_pool = None
                    self._title_heal_scan_fut = None
                    self._title_heal_cfg_fut = None
                    th_cond = getattr(self, "_title_heal_cond", None)
                    if th_cond is not None and int(getattr(self, "_title_heal_active_writes", 0)) > 0:
                        th_cond.wait_for(
                            lambda: int(getattr(self, "_title_heal_active_writes", 0)) == 0,
                            timeout=min(0.8, max(0.1, float(join_timeout))),
                        )
            else:
                th_pool = getattr(self, "_title_heal_pool", None)
                self._title_heal_pool = None
            if th_pool is not None:
                th_pool.shutdown(wait=False, cancel_futures=True)
        except Exception:
            pass
        try:
            if getattr(self, "gemini_tunnel", None) is not None:
                self.gemini_tunnel.shutdown()
        except Exception:
            pass
        try:
            if getattr(self, "folder_bridge", None) is not None:
                self.folder_bridge.stop()
        except Exception:
            pass
        try:
            if getattr(self, "ai_gateway", None) is not None:
                self.ai_gateway.stop_queue_dispatcher(join_timeout=1.5)
        except Exception:
            pass
        try:
            # 只停已创建的桥接，关闭途中不为此新建
            gemini_bridge = getattr(getattr(self, "ai_gateway", None), "gemini_app_bridge", None)
            if gemini_bridge is not None:
                gemini_bridge.shutdown()
        except Exception:
            pass
        try:
            magpie_provider_mod.shutdown_active_magpie_probes(grace_sec=0.25)
        except Exception:
            pass
        try:
            shutdown_active_native_probes(grace_sec=0.25)
        except Exception:
            pass
        # 等待所有被追踪的后台线程收尾（排除当前线程防自锁），杜绝停机/测试结束后继续写状态目录
        bg_lock = getattr(self, "_bg_threads_lock", None)
        bg_set = getattr(self, "_bg_threads", None)
        if bg_lock is not None and isinstance(bg_set, set):
            deadline_j = time.monotonic() + max(0.1, float(join_timeout))
            me = threading.current_thread()
            while True:
                with bg_lock:
                    alive = [t for t in list(bg_set) if t is not me and t.is_alive()]
                if not alive:
                    break
                rem = deadline_j - time.monotonic()
                if rem <= 0:
                    break
                for t in alive:
                    rem_i = deadline_j - time.monotonic()
                    if rem_i <= 0:
                        break
                    t.join(timeout=min(0.25, rem_i))
        try:
            self._cleanup_login_proc(remove_temp_home=True, rollback_stash=True)
        except Exception:
            pass
        try:
            my_pid = os.getpid()
            for ag_sw in AGENT_ORDER:
                sw = engine.read_switch_state(ag_sw)
                if str(sw.get("state") or "idle") != "idle" and int(sw.get("controller_pid") or 0) == my_pid:
                    cur_g = int(sw.get("generation") or 0)
                    engine.wake_all_instances(cur_g + 1, reason="ui_switch_rollback", agent=ag_sw)
        except Exception:
            pass

    @property
    def current_token(self) -> str:
        return self._token_box[0]

    def _bump_state_rev(self) -> None:
        lock = getattr(self, "_rev_lock", None)
        if lock is not None:
            with lock:
                self._state_rev = getattr(self, "_state_rev", 0) + 1
        self._disk_stamp_cache = None
        rc_lock = getattr(self, "_resp_cache_lock", None)
        if rc_lock is not None:
            with rc_lock:
                cache_s = getattr(self, "_status_resp_cache", None)
                if isinstance(cache_s, dict):
                    cache_s.clear()
                cache_b = getattr(self, "_badge_resp_cache", None)
                if isinstance(cache_b, dict):
                    cache_b.clear()
                cache_m = getattr(self, "_memory_resp_cache", None)
                if isinstance(cache_m, dict):
                    cache_m.clear()
        cs_lock = getattr(self, "_clients_summary_lock", None)
        if cs_lock is not None:
            with cs_lock:
                self._clients_summary_cache = None

    def rotate_token(self) -> str:
        new_tok = secrets.token_urlsafe(24)
        self._token_box[0] = new_tok
        ui_config.update_ui_config_atomic(lambda cfg: cfg["web_access"].__setitem__("token", new_tok))
        self._bump_state_rev()
        self._add_log("account", "ok", "已更换本地访问 Key", "旧的浏览器访问链接已立即失效。")
        return new_tok

    def _progress_begin(self, progress_id: str, kind: str, labels: list[str]) -> None:
        with self._progress_lock:
            self._progress = {
                "active": True,
                "id": progress_id[:64],
                "kind": kind,
                "ok": None,
                "steps": [{"label": label, "status": "pending", "detail": ""} for label in labels],
            }

    def _progress_mark(self, index: int, status: str, detail: str = "") -> None:
        """status：running / ok / error / skipped；标记某步开始或结束时调用。"""
        with self._progress_lock:
            steps = self._progress.get("steps") or []
            if 0 <= index < len(steps):
                steps[index]["status"] = status
                steps[index]["detail"] = detail

    def _progress_end(self, ok: bool) -> None:
        with self._progress_lock:
            if not self._progress.get("active"):
                return
            for step in self._progress.get("steps") or []:
                # 中途 return 的操作：正在跑的那步算失败，后面没跑到的算跳过
                if step["status"] == "running":
                    step["status"] = "ok" if ok else "error"
                elif step["status"] == "pending" and not ok:
                    step["status"] = "skipped"
            self._progress["active"] = False
            self._progress["ok"] = ok

    def get_progress(self) -> dict[str, Any]:
        with self._progress_lock:
            return json.loads(json.dumps(self._progress))

    @staticmethod
    def _run_logs_file() -> Path:
        return engine.STATE_ROOT / "run_logs.json"

    def _load_persisted_logs(self) -> list[dict[str, Any]]:
        try:
            p = self._run_logs_file()
            if not p.exists():
                return []
            raw = json.loads(p.read_text(encoding="utf-8"))
            if not isinstance(raw, list):
                return []
            return [x for x in raw if isinstance(x, dict)][-200:]
        except Exception:
            return []

    def _persist_logs_locked(self) -> None:
        try:
            payload = json.dumps(list(self._logs)[-200:], ensure_ascii=False, separators=(",", ":")) + "\n"
            engine.write_private_text(self._run_logs_file(), payload)
        except Exception:
            pass

    @staticmethod
    def _build_log_sessions(instances: list[dict[str, Any]] | None) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        seen: set[tuple[str, str, str]] = set()
        for inst in instances or []:
            if not isinstance(inst, dict):
                continue
            ag = normalize_agent_id(inst.get("agent") or inst.get("cli_agent") or "agy")
            cwd = str(inst.get("cwd") or "").strip()
            project = str(inst.get("project") or (Path(cwd).name if cwd else "")).strip()
            cid = str(inst.get("last_conversation_id") or inst.get("conversation_id") or inst.get("cid") or "").strip()
            raw_cmd = str(inst.get("resume_command") or inst.get("command") or inst.get("adopt_command") or "").strip()
            if not cid and not raw_cmd:
                continue
            key = (ag, cid, cwd)
            if key in seen:
                continue
            seen.add(key)
            if cwd and raw_cmd and not raw_cmd.startswith("cd "):
                resume_cmd = f"cd {shlex.quote(cwd)} && {raw_cmd}"
            else:
                resume_cmd = raw_cmd
            out.append({
                "agent": ag,
                "project": project or "终端",
                "cwd": cwd,
                "cid": cid,
                "resume_cmd": resume_cmd,
            })
        return out

    def _add_log(
        self,
        category: str,
        level: str,
        title: str,
        summary: str,
        duration_ms: int | None = None,
        steps: list[dict[str, Any]] | None = None,
        sessions: list[dict[str, Any]] | None = None,
    ) -> None:
        if getattr(self, "_stopping", False):
            return
        entry = {
            "id": f"log-{time.time_ns()}",
            "date": time.strftime("%m-%d"),
            "time": time.strftime("%H:%M:%S"),
            "category": category,
            "level": level,
            "title": title,
            "summary": summary,
            "duration_ms": duration_ms,
            "steps": steps or [],
            "sessions": sessions or [],
        }
        if not hasattr(self, "_logs_lock") or not hasattr(self, "_logs"):
            return
        with self._logs_lock:
            # 连续完全相同的告警/信息条目原地合并，避免同一故障反复刷爆 200 条日志环形缓冲并放大写盘体积
            last_entry = self._logs[-1] if len(self._logs) > 0 else None
            if (
                isinstance(last_entry, dict)
                and not entry["sessions"]
                and not (last_entry.get("sessions") or [])
                and last_entry.get("category") == category
                and last_entry.get("level") == level
                and last_entry.get("title") == title
                and last_entry.get("summary") == summary
            ):
                last_entry["date"] = entry["date"]
                last_entry["time"] = entry["time"]
                last_entry["repeat_count"] = int(last_entry.get("repeat_count") or 1) + 1
                if entry["steps"]:
                    last_entry["steps"] = entry["steps"]
            else:
                self._logs.append(entry)
                if isinstance(self._logs, list) and len(self._logs) > 200:
                    self._logs = self._logs[-200:]
            self._persist_logs_locked()
        self._bump_state_rev()

    def clear_logs(self) -> tuple[int, dict[str, Any]]:
        if not hasattr(self, "_logs_lock") or not hasattr(self, "_logs"):
            return 200, {"ok": True, "message": "已清空运行日志"}
        with self._logs_lock:
            self._logs.clear()
            self._persist_logs_locked()
        self._bump_state_rev()
        return 200, {"ok": True, "message": "已清空运行日志"}

    def _select_recommended_account(
        self,
        accounts: list[dict[str, Any]],
        cfg: dict[str, Any],
        ag: str = "agy",
        *,
        exclude_users: set[str] | None = None,
        skip_stale_native: bool = False,
        stale_max_age_sec: float = 900.0,
    ) -> str | None:
        policy = cfg.get("switch_policy") or {}
        strategy = str(policy.get("strategy") or "max-remaining")
        dimension = str(policy.get("dimension") or "combined")
        meta = cfg.get("account_meta") or {}
        excl_low = {u.strip().lower() for u in (exclude_users or set()) if u}
        now_ts = time.time()

        active_acc = next((a for a in accounts if a.get("active")), None)
        active_min = _account_effective_remaining(active_acc, dimension) if active_acc else None
        active_score = _account_score(active_acc, dimension) if active_acc else 0.0
        active_pools = _account_pool_mins(active_acc) if active_acc else {}
        active_gemini = active_pools.get("gemini")

        candidates: list[dict[str, Any]] = []
        for idx, acc in enumerate(accounts):
            user = str(acc.get("user") or "")
            if not user or acc.get("active") or not acc.get("on", True):
                continue
            if excl_low and user.strip().lower() in excl_low:
                continue
            # 排除已过期/报错/readError 账号以及当前维度下所有模型池均已耗尽（< 1%）的账号
            if acc.get("error") or acc.get("readError") or acc.get("read_error") or acc.get("sign_in_expired"):
                continue
            if skip_stale_native and acc.get("source") == "native":
                raw_ts = str(acc.get("quota_read_at") or acc.get("readAt") or acc.get("asOf") or "").strip()
                is_stale_n = True
                if raw_ts:
                    try:
                        from datetime import datetime
                        dt = datetime.fromisoformat(raw_ts.replace("Z", "+00:00"))
                        is_stale_n = (now_ts - dt.timestamp()) > stale_max_age_sec
                    except Exception:
                        is_stale_n = True
                if is_stale_n:
                    continue
            min_rem = _account_effective_remaining(acc, dimension)
            if min_rem is not None and min_rem < 1.0:
                continue
            # AGY 综合池下：若当前账号 Gemini 池仍可用（≥1%），不推荐切入 Gemini 为 0% 的账号，避免切完立刻撞 Gemini 限额
            if (
                ag == "agy"
                and dimension == "combined"
                and strategy != "round-robin"
                and active_gemini is not None
                and active_gemini >= 1.0
            ):
                cand_gemini = _account_pool_mins(acc).get("gemini")
                if cand_gemini is not None and cand_gemini < 1.0:
                    continue
            m = _get_account_meta(meta, user, ag)
            if m.get("enabled") is False or acc.get("enabled") is False:
                continue
            bottleneck_rem = _account_bottleneck_remaining(acc, dimension)
            has_quota_data = bottleneck_rem is not None
            candidates.append(
                {
                    "user": user,
                    "idx": idx,
                    "priority": bool(m.get("priority", False)),
                    "has_quota": has_quota_data,
                    "all_healthy": (has_quota_data and bottleneck_rem >= 1.0),
                    "bottleneck": bottleneck_rem if has_quota_data else -1.0,
                    "score": _account_score(acc, dimension) if has_quota_data else -1.0,
                    "min_rem": min_rem if min_rem is not None else -1.0,
                }
            )
        if not candidates:
            return None
        if strategy == "priority-first":
            candidates.sort(
                key=lambda c: (c["priority"], c["has_quota"], c["all_healthy"], c["bottleneck"], c["min_rem"], c["score"]),
                reverse=True,
            )
        elif strategy == "round-robin":
            active_idx = next((i for i, a in enumerate(accounts) if a.get("active")), -1)
            candidates.sort(key=lambda c: (c["idx"] - active_idx) % max(len(accounts), 1))
        else:
            candidates.sort(
                key=lambda c: (c["has_quota"], c["all_healthy"], c["bottleneck"], c["min_rem"], c["score"]),
                reverse=True,
            )
            # 若当前激活账号本身健康且综合/瓶颈余量已优于或等于最佳候选，不误导推荐切到更差账号
            active_bottleneck = _account_bottleneck_remaining(active_acc, dimension) if active_acc else None
            if (
                active_acc
                and not active_acc.get("error")
                and not active_acc.get("sign_in_expired")
                and (active_min is None or active_min >= 1.0)
            ):
                best = candidates[0]
                active_has_quota = active_bottleneck is not None
                active_all_healthy = active_has_quota and active_bottleneck >= 1.0
                if (
                    (not best["has_quota"] and active_has_quota)
                    or (not best["all_healthy"] and active_all_healthy)
                    or (
                        best["has_quota"] == active_has_quota
                        and best["all_healthy"] == active_all_healthy
                        and best["bottleneck"] <= (active_bottleneck if active_bottleneck is not None else -1.0)
                        and best["score"] <= active_score
                        and best["min_rem"] <= (active_min if active_min is not None else -1.0)
                    )
                ):
                    return None
        return candidates[0]["user"]

    def _resolve_provider(self, cfg: dict[str, Any]):
        pm = self.preferred_provider or str(cfg.get("provider_mode") or "auto")
        return get_provider(None if pm == "auto" else pm)

    def _is_also_in_magpie_or_unknown(
        self,
        ag: str,
        user_low: str,
        provider: Any,
        raw_list: list[dict[str, Any]] | None = None,
    ) -> bool:
        """判断本地槽位是否与 Magpie 存在共管（当 Magpie 模式缓存尚未初始化或查询报错时，保守视为可能共管以禁止后台抢跑续期）。"""
        if getattr(provider, "name", "") != "magpie":
            return False
        norm_ag = normalize_agent_id(ag)
        if raw_list is not None:
            return any(
                a.get("source") != "native" and str(a.get("user") or "").strip().lower() == user_low
                for a in raw_list
            )
        cmap = self._cached_accounts_by_agent
        cerr = (self._cached_errors_by_agent or {}).get(norm_ag)
        if cmap is None or norm_ag not in cmap or cerr:
            return True
        return any(
            a.get("source") != "native" and str(a.get("user") or "").strip().lower() == user_low
            for a in (cmap.get(norm_ag) or [])
        )

    def _invalidate_accounts_cache(self, drop_data: bool = False) -> None:
        with self._accounts_lock:
            self._accounts_gen += 1
            if drop_data:
                self._cached_accounts_by_agent = None
            self._cached_accounts_at = 0.0
        self._bump_state_rev()

    def _refresh_accounts_after_local_change(self, agent: str = "agy") -> None:
        """独立账号槽位增删后调用：只标记过期的话，下一次 /api/status 仍返回旧列表，刚加的账号看不到。
        独立模式下槽位是本地数据，先不联网重读这一端的列表写进缓存；额度（要联网跑 agy usage）留给后台刷新。"""
        cfg = ui_config.load_ui_config()
        provider = self._resolve_provider(cfg)
        self._invalidate_accounts_cache()
        if getattr(provider, "name", "") == "native":
            ag = normalize_agent_id(agent)
            try:
                local_list = provider.list_accounts(ag, query_usage=False)
            except Exception:
                local_list = None
            if local_list is not None:
                with self._accounts_lock:
                    if self._cached_accounts_by_agent is None:
                        self._cached_accounts_by_agent = {key: [] for key in AGENT_ORDER}
                    self._cached_accounts_by_agent[ag] = local_list
        self._trigger_accounts_refresh_async()

    def _invalidate_procs_cache(self) -> None:
        with self._procs_lock:
            self._procs_gen += 1
            self._cached_procs_at = 0.0
        self._bump_state_rev()

    def _refresh_accounts_sync(
        self,
        cfg: dict[str, Any] | None = None,
        expected_gen: int | None = None,
        *,
        passive: bool = True,
        only_agent: str | None = None,
    ) -> None:
        if getattr(self, "_stopping", False):
            return
        fetch_mono = time.monotonic()
        with self._accounts_lock:
            start_gen = self._accounts_gen if expected_gen is None else expected_gen
        c = cfg if cfg is not None else ui_config.load_ui_config()
        provider = self._resolve_provider(c)
        target_ag = normalize_agent_id(only_agent) if only_agent else None

        if target_ag is not None:
            single_items: list[dict[str, Any]] = []
            single_err = ""
            try:
                try:
                    single_items = provider.list_accounts(target_ag, passive=passive)
                except TypeError:
                    single_items = provider.list_accounts(target_ag)
            except Exception as exc:
                single_err = str(exc)
            if getattr(self, "_stopping", False):
                return
            changed_single = False
            with self._accounts_lock:
                if self._accounts_gen != start_gen and expected_gen is not None:
                    return
                if self._cached_accounts_by_agent is None:
                    self._cached_accounts_by_agent = {ag: [] for ag in AGENT_ORDER}
                    changed_single = True
                prev_items = self._cached_accounts_by_agent.get(target_ag)
                prev_err = self._cached_errors_by_agent.get(target_ag, "")
                if not single_err or not prev_items:
                    if prev_items != single_items:
                        changed_single = True
                    self._cached_accounts_by_agent[target_ag] = single_items
                if prev_err != single_err:
                    changed_single = True
                self._cached_errors_by_agent[target_ag] = single_err
                self._cached_accounts_at = time.time()
                snap_accounts = dict(self._cached_accounts_by_agent)
                snap_errors = dict(self._cached_errors_by_agent)
            if changed_single:
                self._bump_state_rev()
            if not getattr(self, "_stopping", False):
                self._maybe_auto_switch(snap_accounts, snap_errors, c, async_run=True, snapshot_mono=fetch_mono)
            return

        accounts_by_agent: dict[str, list[dict[str, Any]]] = {ag: [] for ag in AGENT_ORDER}
        errors_by_agent: dict[str, str] = {ag: "" for ag in AGENT_ORDER}
        try:
            if hasattr(provider, "list_all_accounts"):
                try:
                    accounts_by_agent, errors_by_agent = provider.list_all_accounts(passive=passive)
                except TypeError:
                    accounts_by_agent, errors_by_agent = provider.list_all_accounts()
            else:
                accounts_by_agent["agy"] = provider.list_accounts()
        except Exception as exc:
            errors_by_agent["agy"] = str(exc)
        if getattr(self, "_stopping", False):
            return
        changed_all = False
        with self._accounts_lock:
            if self._accounts_gen != start_gen:
                return
            if (
                self._cached_accounts_by_agent != accounts_by_agent
                or self._cached_errors_by_agent != errors_by_agent
            ):
                changed_all = True
            self._cached_accounts_by_agent = accounts_by_agent
            self._cached_errors_by_agent = errors_by_agent
            self._cached_accounts_at = time.time()
        if changed_all:
            self._bump_state_rev()
        if not getattr(self, "_stopping", False):
            self._maybe_auto_switch(accounts_by_agent, errors_by_agent, c, async_run=True, snapshot_mono=fetch_mono)

    def _quarantined_users(self, ag: str) -> set[str]:
        """当前仍在隔离期内的账号（小写），过期条目顺手清理。"""
        qmap = getattr(self, "_switch_quarantine", None)
        if not qmap:
            return set()
        now_q = time.time()
        out: set[str] = set()
        pruned = False
        with self._auto_switch_lock:
            for key in list(qmap.keys()):
                if float(qmap[key].get("until") or 0) <= now_q:
                    qmap.pop(key, None)
                    pruned = True
                elif key.startswith(f"{ag}:"):
                    out.add(key[len(ag) + 1 :])
        if pruned and hasattr(self, "_bump_state_rev"):
            self._bump_state_rev()
        return out

    def _quarantine_switch_target(self, ag: str, user: str, msg: str) -> bool:
        """按失败原因隔离切号目标账号；返回是否已隔离。"""
        verdict = _classify_switch_failure(msg)
        if not verdict or not user:
            return False
        kind, ttl = verdict
        if not hasattr(self, "_switch_quarantine"):
            self._switch_quarantine = {}
        with self._auto_switch_lock:
            self._switch_quarantine[f"{ag}:{user.strip().lower()}"] = {
                "until": time.time() + ttl,
                "kind": kind,
                "reason": str(msg or "")[:300],
            }
        if hasattr(self, "_bump_state_rev"):
            self._bump_state_rev()
        hint = "登录凭据失效，请重新登录该账号" if kind == "credential" else "切换失败"
        self._add_log(
            "switch",
            "warn",
            f"{get_adapter(ag).short_label} 账号 {user} 已暂停参与自动切号",
            f"{hint}；{ttl // 60} 分钟内自动切号不再选它（手动切到该账号成功或重登后立即恢复）",
        )
        return True

    def _clear_switch_quarantine(self, ag: str, user: str) -> None:
        qmap = getattr(self, "_switch_quarantine", None)
        if qmap and user:
            with self._auto_switch_lock:
                removed = qmap.pop(f"{ag}:{user.strip().lower()}", None) is not None
            if removed and hasattr(self, "_bump_state_rev"):
                self._bump_state_rev()

    def _notify_desktop(self, title: str, message: str) -> None:
        """向 macOS 通知中心发送轻量告警（测试可 mock，绝不阻塞主流程）。"""
        safe_title = str(title or "ShellKeep").replace("\\", "\\\\").replace('"', "'").replace("\n", " ")[:80]
        safe_msg = str(message or "").replace("\\", "\\\\").replace('"', "'").replace("\n", " ")[:220]
        if not safe_msg:
            return
        try:
            subprocess.run(
                ["osascript", "-e", f'display notification "{safe_msg}" with title "{safe_title}"'],
                capture_output=True,
                text=True,
                timeout=3,
                check=False,
            )
        except Exception:
            pass

    def _scan_agent_inflight_work(
        self,
        ag: str,
        instances: list[dict[str, Any]] | None = None,
        *,
        bypass_cache: bool = False,
        proc_graph: dict[int, tuple[int, str, int]] | None = None,
    ) -> list[dict[str, Any]]:
        """扫描指定平台所有运行中受管终端的在途工作（单一真源）：
        - bypass_cache=False 时走文件 mtime 缓存，0 额外数据库打开；
        - 切号暂停窗（_switch_window）内且非 bypass_cache 时直接返回上次缓存结果，零慢查询。"""
        norm_ag = normalize_agent_id(ag)
        if self._switch_window and not bypass_cache:
            cached = getattr(self, "_last_inflight_scan", {}).get(norm_ag)
            return [dict(x) for x in cached] if isinstance(cached, list) else []
        live_list = instances if instances is not None else engine.load_live_instances(cleanup_stale=True, agent=norm_ag)
        running_ag = [
            i for i in (live_list or [])
            if normalize_agent_id(i.get("agent") or "agy") == norm_ag and i.get("state") == "running"
        ]
        if not running_ag:
            if not hasattr(self, "_last_inflight_scan"):
                self._last_inflight_scan = {}
            self._last_inflight_scan[norm_ag] = []
            return []

        ad = get_adapter(norm_ag)
        graph = proc_graph if proc_graph is not None else (engine._snapshot_proc_graph() if bypass_cache else (engine._LAST_PROC_GRAPH or None))
        summaries_map: dict[str, dict[str, Any]] = {}
        if norm_ag == "agy":
            try:
                from .adapters import agy as agy_mod

                summaries_map = agy_mod._query_agy_summaries_snapshot(bypass_cache=bypass_cache)
            except Exception:
                summaries_map = {}

        results: list[dict[str, Any]] = []
        for inst in running_ag:
            cid = str(inst.get("last_conversation_id") or "").strip()
            cpid = int(inst.get("child_pid") or 0)
            wpid = int(inst.get("wrap_pid") or 0)
            inf = ad.inspect_inflight_work(
                cid or None,
                child_pid=cpid if cpid > 1 else None,
                state="running",
                proc_graph=graph,
                bypass_cache=bypass_cache,
                summary_row=summaries_map.get(cid) if cid else None,
            )
            proj_lbl = str(inst.get("project_display") or inst.get("project") or (Path(str(inst.get("cwd") or "")).name if inst.get("cwd") else "workspace"))
            kid = str(inst.get("keep_id") or "")
            had_draft = engine._detect_terminal_has_user_draft(inst) if norm_ag == "agy" else False
            sum_txt = str(inf.get("summary_text") or "")
            if had_draft:
                inf = {**inf, "had_user_draft": True}
                if "草稿" not in sum_txt:
                    sum_txt = f"{sum_txt}、有未发草稿" if sum_txt else "有未发草稿"
            results.append(
                {
                    "wrap_pid": wpid,
                    "child_pid": cpid,
                    "keep_id": kid,
                    "label": f"#{kid}" if kid else f"PID {wpid}",
                    "project": proj_lbl,
                    "conversation_id": cid,
                    "blocking_busy": bool(inf.get("blocking_busy") or had_draft),
                    "needs_resume": bool(inf.get("needs_resume")),
                    "has_side_effect": bool(inf.get("has_side_effect")),
                    "uncertain": bool(inf.get("uncertain")),
                    "had_user_draft": bool(had_draft),
                    "summary_text": sum_txt,
                    "inflight": inf,
                }
            )
        if not hasattr(self, "_last_inflight_scan"):
            self._last_inflight_scan = {}
        self._last_inflight_scan[norm_ag] = [dict(x) for x in results]
        return results

    def _record_and_estimate_burn(
        self,
        ag: str,
        user: str,
        rem: float | None,
        *,
        hard_floor: float,
        threshold: float,
        now: float,
    ) -> dict[str, Any]:
        """按最近有效下降读数估算消耗速率与触底 ETA，动态决定是否提前预警与提速刷新。"""
        out = {"burn_rate_per_min": 0.0, "eta_to_floor_min": None, "pre_warn": False, "urgent": False}
        if rem is None or not user:
            return out
        if not hasattr(self, "_quota_burn_history"):
            self._quota_burn_history = {}
        key = f"{ag}:{user.strip().lower()}"
        hist: list[tuple[float, float]] = self._quota_burn_history.setdefault(key, [])
        if not hist or abs(now - hist[-1][0]) >= 25.0 or abs(rem - hist[-1][1]) >= 0.05:
            if hist and rem > hist[-1][1] + 5.0:
                # 配额刚发生周期重置：清空旧窗口斜率
                hist.clear()
            hist.append((now, float(rem)))
            if len(hist) > 6:
                del hist[:-6]
        # 找最近 30 分钟内最早且高于当前余量的点计算消耗速率
        rate = 0.0
        for ts_old, rem_old in hist[:-1]:
            dt_min = (now - ts_old) / 60.0
            drop = rem_old - float(rem)
            if dt_min >= 0.5 and dt_min <= 45.0 and drop > 0.05:
                rate = max(rate, drop / dt_min)
        eta_min = None
        if rate > 0.01 and rem > hard_floor:
            eta_min = (float(rem) - hard_floor) / rate
        pre_warn = bool(
            rem <= max(threshold + 5.0, threshold * 1.5)
            or (eta_min is not None and eta_min <= 25.0)
        )
        urgent = bool(
            rem <= threshold
            or (eta_min is not None and eta_min <= 10.0)
        )
        if pre_warn:
            self._quota_urgent_refresh_until = max(getattr(self, "_quota_urgent_refresh_until", 0.0), now + 180.0)
        out.update(
            {
                "burn_rate_per_min": round(rate, 4),
                "eta_to_floor_min": round(eta_min, 1) if eta_min is not None else None,
                "pre_warn": pre_warn,
                "urgent": urgent,
            }
        )
        return out

    def _tick_deferred_switches(self, now: float | None = None) -> None:
        """后台高频轻巡检：推进手动排队「等任务结束再切」与自动切号「15s 低谷抓窗」，绝不卡住主锁。"""
        if self._busy or self._switch_window or getattr(self, "_stopping", False):
            return
        cur_now = time.time() if now is None else float(now)

        # 1) 手动排队等待切号（每 5s 复查一次；绝不在成功前过早移除队列，且全程保留原 since/deadline）
        pend_map = getattr(self, "_pending_manual_switch", None)
        if isinstance(pend_map, dict) and pend_map:
            for ag_k, item in list(pend_map.items()):
                if not isinstance(item, dict):
                    pend_map.pop(ag_k, None)
                    continue
                if item.get("in_flight"):
                    continue
                if cur_now < float(item.get("next_check_at") or 0.0):
                    continue
                item["next_check_at"] = cur_now + 5.0
                scan = self._scan_agent_inflight_work(ag_k, bypass_cache=True)
                blockers = [x for x in scan if x["blocking_busy"]]
                item["busy_terminals"] = [
                    {
                        "keep_id": x["keep_id"],
                        "label": x["label"],
                        "project": x["project"],
                        "summary_text": x["summary_text"],
                        "has_side_effect": x["has_side_effect"],
                        "had_user_draft": bool(x.get("had_user_draft")),
                    }
                    for x in blockers
                ]
                deadline = float(item.get("deadline") or 0.0)
                orig_since = float(item.get("since") or cur_now)
                if not blockers:
                    item["in_flight"] = True
                    target_u = item.get("target")
                    auto_b = bool(item.get("auto_best"))
                    kind_m = str(item.get("kind") or "switch")

                    def _exec_queued(
                        ag_q: str = ag_k,
                        t_q: Any = target_u,
                        ab_q: bool = auto_b,
                        k_q: str = kind_m,
                        s_q: float = orig_since,
                        dl_q: float = deadline,
                    ) -> None:
                        try:
                            if k_q == "upgrade":
                                code_q, res_q = self.upgrade_agy(
                                    busy_policy="wait",
                                    _preserve_wait_since=s_q,
                                    _preserve_wait_deadline=dl_q,
                                )
                            else:
                                code_q, res_q = self.switch_account(
                                    target=t_q,
                                    auto_best=ab_q,
                                    agent=ag_q,
                                    busy_policy="wait",
                                    _preserve_wait_since=s_q,
                                    _preserve_wait_deadline=dl_q,
                                )
                        except Exception as exc_q:
                            code_q, res_q = 500, {"ok": False, "error": str(exc_q)}
                        pm = getattr(self, "_pending_manual_switch", None)
                        if not isinstance(pm, dict):
                            return
                        if code_q == 200:
                            pm.pop(ag_q, None)
                        elif code_q == 202:
                            cur_entry = pm.get(ag_q)
                            if isinstance(cur_entry, dict):
                                cur_entry["in_flight"] = False
                                cur_entry["since"] = s_q
                                if dl_q > 0:
                                    cur_entry["deadline"] = dl_q
                        elif code_q == 409 and isinstance(res_q, dict) and res_q.get("busy_lock"):
                            cur_entry = pm.get(ag_q)
                            if isinstance(cur_entry, dict):
                                cur_entry["in_flight"] = False
                                cur_entry["next_check_at"] = time.time() + 5.0
                        else:
                            pm.pop(ag_q, None)
                            err_q = str((res_q or {}).get("error") or f"HTTP {code_q}") if isinstance(res_q, dict) else f"HTTP {code_q}"
                            op_lbl = "等待升级" if k_q == "upgrade" else "等待切号"
                            self._add_log(
                                "switch",
                                "error",
                                f"{op_lbl}执行失败（{get_adapter(ag_q).short_label}）",
                                err_q,
                            )
                            self._notify_desktop(f"ShellKeep {op_lbl}失败", err_q[:160])
                        self._bump_state_rev()

                    self._spawn_bg_thread(_exec_queued, name=f"sk-wait-exec-{ag_k}")
                    return
                if deadline > 0 and cur_now >= deadline:
                    pend_map.pop(ag_k, None)
                    names = "、".join(f"{b['label']}({b['project']})" for b in blockers[:4])
                    self._add_log(
                        "switch",
                        "warn",
                        f"等待切号超时已取消（{get_adapter(ag_k).short_label}）",
                        f"超过最长等待时限，以下终端仍有正在进行的任务：{names}；如需立即切换请手动选择「立即切号」。",
                    )
                    self._notify_desktop("ShellKeep 等待切号超时", f"{names} 仍有正在进行的任务，已取消自动排队，请决定是否立即切号。")
                    self._bump_state_rev()

        # 2) 自动切号延后复查（独立 15s 节拍，不污染真正切号冷却）
        def_map = getattr(self, "_deferred_auto_switch", None)
        if isinstance(def_map, dict) and def_map:
            need_eval = any(
                isinstance(v, dict) and cur_now >= float(v.get("next_check_at") or 0.0)
                for v in def_map.values()
            )
            if need_eval and self._cached_accounts_by_agent:
                cfg_d = ui_config.load_ui_config(readonly=True)
                self._maybe_auto_switch(
                    dict(self._cached_accounts_by_agent),
                    dict(self._cached_errors_by_agent or {}),
                    cfg_d,
                    async_run=True,
                )

    def cancel_pending_switch(self, agent: str | None = None) -> tuple[int, dict[str, Any]]:
        pend_map = getattr(self, "_pending_manual_switch", None)
        if not isinstance(pend_map, dict) or not pend_map:
            return 200, {"ok": True, "cancelled": False, "message": "当前没有等待中的切号队列。"}
        removed = 0
        if agent:
            ag_k = normalize_agent_id(agent)
            if pend_map.pop(ag_k, None) is not None:
                removed = 1
        else:
            removed = len(pend_map)
            pend_map.clear()
        if removed:
            self._add_log("switch", "info", "已取消等待切号", f"已取消 {removed} 项排队等待中的切号任务。")
            self._bump_state_rev()
        return 200, {"ok": True, "cancelled": bool(removed), "message": "已取消等待切号。" if removed else "当前没有等待中的切号队列。"}

    def _maybe_auto_switch(
        self,
        accounts_by_agent: dict[str, list[dict[str, Any]]],
        errors_by_agent: dict[str, str],
        cfg: dict[str, Any],
        *,
        async_run: bool = True,
        snapshot_mono: float | None = None,
    ) -> list[tuple[str, str]]:
        """低额度自动切号检查：
        - 仅在用户显式开启 switch_policy.auto_switch_enabled 且阈值 > 0 时触发；
        - 同一 CLI 同一时刻严格经 `_get_auto_switch_eval_lock(ag)` 串行评估，并用 `_auto_switch_decided_at` 拦截陈旧快照回写；
        - 带防风控冷却（默认 300s）与防乒乓保护（目标号可用余量必须高于阈值）；
        - 复用完整 switch_account 流程：自动暂停受管终端 → 切号 → 原位恢复；遇野生进程自动拦截跳过。
        """
        policy = cfg.get("switch_policy") or {}
        if not policy.get("auto_switch_enabled"):
            if getattr(self, "_deferred_auto_switch", None):
                self._deferred_auto_switch.clear()
            return []
        threshold = int(policy.get("low_quota_threshold") or 0)
        if threshold <= 0:
            return []
        cooldown = max(60, int(policy.get("auto_switch_cooldown_sec") or 300))
        dimension = str(policy.get("dimension") or "combined")
        provider = self._resolve_provider(cfg)
        if not provider.supports_direct_switch or not provider.supports_multi_quota:
            return []
        if self._busy or getattr(self, "_stopping", False):
            return []

        triggered: list[tuple[str, str]] = []
        for ag in AGENT_ORDER:
            if errors_by_agent.get(ag):
                continue
            runner_fn: Any = None
            need_stale_refresh = False
            with self._get_auto_switch_eval_lock(ag):
                if self._busy or self._switch_window or getattr(self, "_stopping", False):
                    continue
                now = time.time()
                decided_at = float(getattr(self, "_auto_switch_decided_at", {}).get(ag, 0.0))
                if snapshot_mono is not None and decided_at > 0.0 and float(snapshot_mono) < decided_at:
                    # 这份账号快照采集于本 CLI 已做切号决定之前，绝不写回延后记录或重复切号
                    continue
                ag_adapter_cur = get_adapter(ag)
                is_hot_switch_ag = bool(ag_adapter_cur.hot_switch_without_restart)
                with self._auto_switch_lock:
                    last_at = self._last_auto_switch_at.get(ag, 0.0)
                    if now - last_at < cooldown:
                        continue
                    blk_map = getattr(self, "_auto_switch_blocked_state", None)
                    if blk_map is None:
                        blk_map = {}
                        self._auto_switch_blocked_state = blk_map
                    if is_hot_switch_ag:
                        blk_map.pop(ag, None)
                    else:
                        blk_entry = blk_map.get(ag)
                        if isinstance(blk_entry, dict) and now < float(blk_entry.get("until") or 0.0):
                            cached_unm_chk = getattr(self, "_cached_unmanaged", None)
                            if cached_unm_chk is not None:
                                ag_still_unm = [u for u in cached_unm_chk if normalize_agent_id(u.get("agent") or "agy") == ag]
                                if not ag_still_unm:
                                    blk_map.pop(ag, None)
                                else:
                                    continue
                            else:
                                continue
                merged_ag = self._merge_hybrid_accounts(accounts_by_agent.get(ag) or [], cfg, ag, provider.name)
                enr = self._enrich_accounts(merged_ag, cfg, ag)
                active_acc = next((a for a in enr if a.get("active")), None)
                if not active_acc:
                    continue
                active_rem = _account_bottleneck_remaining(active_acc, dimension)
                hard_floor_cfg = float(policy.get("auto_switch_hard_floor_pct") or 1.5)
                hard_floor = max(0.5, min(hard_floor_cfg, max(0.5, float(threshold) * 0.5) if threshold <= hard_floor_cfg else hard_floor_cfg))
                max_defer_sec = max(60.0, min(3600.0, float(policy.get("auto_switch_max_defer_sec") or 900)))

                burn_info = self._record_and_estimate_burn(
                    ag,
                    str(active_acc.get("user") or ""),
                    active_rem,
                    hard_floor=hard_floor,
                    threshold=float(threshold),
                    now=now,
                )

                def _account_quota_age_sec(acc_obj: dict[str, Any] | None) -> float | None:
                    if not isinstance(acc_obj, dict):
                        return None
                    raw_ts = str(acc_obj.get("quota_read_at") or acc_obj.get("readAt") or acc_obj.get("asOf") or "").strip()
                    if not raw_ts:
                        return None
                    try:
                        from datetime import datetime
                        dt = datetime.fromisoformat(raw_ts.replace("Z", "+00:00"))
                        return max(0.0, now - dt.timestamp())
                    except Exception:
                        return None

                refresh_min = max(1, int(policy.get("quota_auto_refresh_minutes") or 30))
                active_quota_age = _account_quota_age_sec(active_acc)
                active_quota_stale = bool(
                    active_quota_age is not None and active_quota_age > max(900.0, refresh_min * 60.0 * 1.5)
                )
                need_switch = bool(active_acc.get("sign_in_expired")) or (
                    active_rem is not None and active_rem <= float(threshold)
                ) or bool(
                    not is_hot_switch_ag
                    and active_rem is not None
                    and burn_info.get("eta_to_floor_min") is not None
                    and float(burn_info["eta_to_floor_min"]) <= 12.0
                    and active_rem <= max(float(threshold) + 5.0, float(threshold) * 1.5)
                )
                if not need_switch:
                    if getattr(self, "_deferred_auto_switch", None) and ag in self._deferred_auto_switch:
                        self._deferred_auto_switch.pop(ag, None)
                        self._bump_state_rev()
                    continue
                recent_excluded: set[str] = set()
                for rk, rts in getattr(self, "_recently_switched_from", {}).items():
                    if rk.startswith(f"{ag}:") and (now - rts) < 600.0:
                        recent_excluded.add(rk[len(ag) + 1 :])
                recent_excluded |= self._quarantined_users(ag)
                best = self._select_recommended_account(
                    enr,
                    cfg,
                    ag=ag,
                    exclude_users=recent_excluded,
                    skip_stale_native=True,
                    stale_max_age_sec=900.0,
                )
                if not best:
                    last_nb = getattr(self, "_last_no_backup_log_at", {}).get(ag, 0.0)
                    if now - last_nb >= 900.0:
                        self._last_no_backup_log_at[ag] = now
                        self._add_log(
                            "switch",
                            "warn",
                            f"{get_adapter(ag).short_label} 低额度提醒（暂无可切换健康备选）",
                            f"当前账号 {active_acc.get('user') or ''} 余量偏低或已过期，但其余备选账号均已耗尽、缓存过期或刚切离",
                        )
                    continue
                best_acc = next((a for a in enr if a.get("user") == best), None)
                active_eff = _account_effective_remaining(active_acc, dimension)
                best_bottleneck = _account_bottleneck_remaining(best_acc, dimension) if best_acc else None
                best_eff = _account_effective_remaining(best_acc, dimension) if best_acc else None
                if active_eff is not None and active_eff > float(threshold) and not active_acc.get("sign_in_expired"):
                    best_check = best_bottleneck
                else:
                    best_check = best_eff
                if best_check is not None and best_check <= float(threshold):
                    continue
                if (
                    not active_acc.get("sign_in_expired")
                    and best_bottleneck is not None
                    and active_rem is not None
                    and best_bottleneck <= active_rem
                    and (best_eff is None or active_eff is None or best_eff <= active_eff)
                ):
                    continue

                def _quota_is_stale(acc_obj: dict[str, Any] | None, max_age_sec: float = 900.0) -> bool:
                    if not isinstance(acc_obj, dict):
                        return False
                    raw_ts = str(acc_obj.get("quota_read_at") or acc_obj.get("readAt") or acc_obj.get("asOf") or "").strip()
                    if not raw_ts:
                        return True if acc_obj.get("source") == "native" else False
                    try:
                        from datetime import datetime
                        dt = datetime.fromisoformat(raw_ts.replace("Z", "+00:00"))
                        return (time.time() - dt.timestamp()) > max_age_sec
                    except Exception:
                        return False

                best_is_native = bool(best_acc and best_acc.get("source") == "native")
                best_is_stale = _quota_is_stale(best_acc, max_age_sec=900.0)
                if best_is_native and best_is_stale:
                    continue

                need_live_verify = (
                    provider.name == "magpie"
                    and not best_is_native
                    and hasattr(provider, "refresh_quota")
                    and best_is_stale
                )
                def_map = getattr(self, "_deferred_auto_switch", None)
                if def_map is None:
                    def_map = {}
                    self._deferred_auto_switch = def_map
                auto_forced_fallback = False
                auto_valley_wraps: frozenset[int] = frozenset()
                defer_since_saved = now
                defer_deadline_saved = now + max_defer_sec
                if not is_hot_switch_ag:
                    live_insts = getattr(self, "_cached_instances", None)
                    scan_items = self._scan_agent_inflight_work(ag, instances=live_insts, bypass_cache=True)
                    blockers = [x for x in scan_items if x["blocking_busy"]]
                    side_effect_blockers = [x for x in blockers if x["has_side_effect"]]
                    uncertain_blockers = [x for x in blockers if x.get("uncertain")]
                    draft_blockers = [x for x in blockers if x.get("had_user_draft")]
                    prev_def = def_map.get(ag)
                    since_ts = float(prev_def["since"]) if isinstance(prev_def, dict) and prev_def.get("since") else now
                    eff_max_defer = min(max_defer_sec, 120.0) if active_quota_stale else max_defer_sec
                    deadline_ts = float(prev_def["deadline"]) if isinstance(prev_def, dict) and prev_def.get("deadline") else (since_ts + eff_max_defer)
                    if active_quota_stale:
                        deadline_ts = min(deadline_ts, since_ts + eff_max_defer)
                    defer_since_saved = since_ts
                    defer_deadline_saved = deadline_ts
                    if active_quota_stale and not getattr(self, "_accounts_refreshing", False):
                        need_stale_refresh = True

                    in_soft_zone = bool(
                        not active_acc.get("sign_in_expired")
                        and active_rem is not None
                        and active_rem > hard_floor
                        and now < deadline_ts
                    )
                    elapsed_ratio = ((now - since_ts) / max(1.0, eff_max_defer)) if eff_max_defer > 0 else 1.0
                    valley_candidate = bool(
                        blockers
                        and not side_effect_blockers
                        and not uncertain_blockers
                        and not draft_blockers
                        and len(blockers) <= 1
                        and (
                            elapsed_ratio >= 0.6
                            or (active_rem is not None and active_rem <= max(hard_floor + 1.5, float(threshold) * 0.7))
                        )
                    )
                    valley_since = float(prev_def.get("valley_since") or 0.0) if isinstance(prev_def, dict) else 0.0
                    if valley_candidate:
                        if valley_since <= 0.0:
                            valley_since = now
                    else:
                        valley_since = 0.0
                    hit_valley = bool(valley_candidate and (now - valley_since) >= 15.0)

                    if blockers and in_soft_zone and not hit_valley:
                        ag_adapter = get_adapter(ag)
                        busy_brief = [
                            {
                                "keep_id": x["keep_id"],
                                "label": x["label"],
                                "project": x["project"],
                                "summary_text": x["summary_text"],
                                "has_side_effect": x["has_side_effect"],
                                "uncertain": bool(x.get("uncertain")),
                                "had_user_draft": bool(x.get("had_user_draft")),
                            }
                            for x in blockers[:6]
                        ]
                        def_map[ag] = {
                            "busy_terminals": len(blockers),
                            "busy_items": busy_brief,
                            "side_effect_count": len(side_effect_blockers),
                            "target": best,
                            "since": since_ts,
                            "deadline": deadline_ts,
                            "next_check_at": now + 15.0,
                            "valley_since": valley_since,
                            "active_rem": _format_quota_pct_num(active_rem),
                            "eta_to_floor_min": burn_info.get("eta_to_floor_min"),
                            "quota_stale": active_quota_stale,
                        }
                        if not prev_def:
                            names_s = "、".join(f"{x['label']}({x['summary_text'] or '正在处理任务'})" for x in blockers[:4])
                            self._add_log(
                                "switch",
                                "info",
                                f"已延后自动切号（{ag_adapter.short_label}）",
                                f"当前余量 {_format_quota_pct_str(active_rem)}% 高于保底线 {_format_quota_pct_str(hard_floor)}%，等待 {len(blockers)} 个有正在进行任务的终端（{names_s}）空闲后再切至 {best}（每 15 秒复查，最多等 {int(round(eff_max_defer / 60))} 分钟）",
                            )
                        self._bump_state_rev()
                        if need_stale_refresh:
                            self._trigger_accounts_refresh_async()
                        continue

                    if blockers:
                        if hit_valley:
                            auto_valley_wraps = frozenset(int(x.get("wrap_pid") or 0) for x in blockers if int(x.get("wrap_pid") or 0) > 1)
                            self._add_log(
                                "switch",
                                "info",
                                f"等待期间遇到较空闲时机，开始自动切号（{get_adapter(ag).short_label}）",
                                f"当前仅 {len(blockers)} 个可安全继续的终端（{blockers[0]['label']}），开始切至 {best} 并在恢复后自动继续",
                            )
                        else:
                            auto_forced_fallback = True
                            if side_effect_blockers:
                                se_names = "、".join(f"{x['label']}({x['project']})" for x in side_effect_blockers[:4])
                                self._add_log(
                                    "switch",
                                    "warn",
                                    f"兜底切号提醒：存在可能涉及发布、删除等操作的任务（{get_adapter(ag).short_label}）",
                                    f"已触及兜底条件（余量 {_format_quota_pct_str(active_rem or 0)}% / 超期），以下终端存在可能涉及发布、删除等操作的任务：{se_names}；切号恢复后不会自动重跑这些操作，请及时核实。",
                                )
                                self._notify_desktop(
                                    "ShellKeep 自动切号操作提醒",
                                    f"兜底切号将暂停 {se_names}（可能涉及发布、删除等操作），恢复后不会自动重跑，请确认状态。",
                                )
                            if draft_blockers:
                                dr_names = "、".join(f"{x['label']}({x['project']})" for x in draft_blockers[:4])
                                self._add_log(
                                    "switch",
                                    "warn",
                                    f"兜底切号告警：存在未发送草稿（{get_adapter(ag).short_label}）",
                                    f"已触及兜底条件，以下终端输入框检测到未发送草稿：{dr_names}；重启 agy 无法保留未发草稿，请留意保存。",
                                )
                                self._notify_desktop(
                                    "ShellKeep 切号草稿提醒",
                                    f"兜底切号将重启 {dr_names}，输入框未发送草稿重启后将丢失，请及时保存。",
                                )
                if ag in def_map:
                    def_map.pop(ag, None)
                    self._bump_state_rev()

                cached_unm_all = getattr(self, "_cached_unmanaged", None)
                if (not is_hot_switch_ag) and cached_unm_all is not None:
                    ag_unm = [u for u in cached_unm_all if normalize_agent_id(u.get("agent") or "agy") == ag]
                    if ag_unm:
                        pids = frozenset(int(u.get("pid") or 0) for u in ag_unm if u.get("pid"))
                        should_log_block = True
                        with self._auto_switch_lock:
                            blk_map = getattr(self, "_auto_switch_blocked_state", None)
                            if blk_map is None:
                                blk_map = {}
                                self._auto_switch_blocked_state = blk_map
                            prev_blk = blk_map.get(ag)
                            if (
                                isinstance(prev_blk, dict)
                                and pids
                                and prev_blk.get("pids")
                                and pids.issubset(prev_blk["pids"])
                            ):
                                streak = int(prev_blk.get("streak") or 1) + 1
                                backoff_sec = min(3600, cooldown * (2 ** min(streak - 1, 4)))
                                blk_map[ag] = {"pids": prev_blk["pids"], "streak": streak, "until": now + backoff_sec}
                                self._last_auto_switch_at[ag] = now
                                should_log_block = False
                            else:
                                blk_map[ag] = {"pids": pids, "streak": 1, "until": now + cooldown}
                                self._last_auto_switch_at[ag] = now
                        if should_log_block:
                            ag_ad = get_adapter(ag)
                            block_desc = "、".join(
                                f"{u.get('project') or '未知项目'}(PID {u.get('pid')}{' · ' + str(u.get('tty')) if u.get('tty') else ''})"
                                for u in ag_unm[:4]
                            )
                            if len(ag_unm) > 4:
                                block_desc += f" 等 {len(ag_unm)} 个"
                            self._add_log(
                                "switch",
                                "warn",
                                f"{ag_ad.short_label} 切号预检拦截",
                                f"发现 {len(ag_unm)} 个未纳管 {ag_ad.bin_name} 窗口：{block_desc}",
                            )
                            self._notify_auto_switch_blocked(ag, ag_unm)
                        continue
                    else:
                        with self._auto_switch_lock:
                            blk_map = getattr(self, "_auto_switch_blocked_state", None)
                            if isinstance(blk_map, dict):
                                blk_map.pop(ag, None)

                with self._auto_switch_lock:
                    if now - self._last_auto_switch_at.get(ag, 0.0) < cooldown:
                        continue
                    self._last_auto_switch_at[ag] = now
                decision_epoch = self._mark_auto_switch_decided(ag)
                triggered.append((ag, best))
                reason = (
                    "当前账号登录已过期"
                    if active_acc.get("sign_in_expired")
                    else f"当前账号余量 {_format_quota_pct_str(active_rem or 0)}% ≤ 阈值 {threshold}%"
                )
                self._add_log(
                    "switch",
                    "info",
                    f"触发低额度自动切号（{get_adapter(ag).short_label}）",
                    f"{reason}，准备{'先复核实时额度再' if need_live_verify else ''}切换至 {best}（冷却 {cooldown}s）",
                )

                def _run_auto_switch(
                    target_u: str = best,
                    target_ag: str = ag,
                    cd: int = cooldown,
                    verify_stale: bool = need_live_verify,
                    dim: str = dimension,
                    thr: int = threshold,
                    act_eff: float | None = active_eff,
                    act_expired: bool = bool(active_acc.get("sign_in_expired")),
                    forced_fb: bool = auto_forced_fallback,
                    valley_wraps: frozenset[int] = auto_valley_wraps,
                    saved_since: float = defer_since_saved,
                    saved_deadline: float = defer_deadline_saved,
                    my_epoch: int = decision_epoch,
                    act_rem_val: float | None = active_rem,
                ) -> None:
                    if verify_stale:
                        try:
                            ref_ok, ref_msg = provider.refresh_quota(target_ag, user=target_u)
                            if not ref_ok:
                                self._add_log(
                                    "switch",
                                    "warn",
                                    "自动切号已取消（无法复核目标号实时额度）",
                                    f"复核 {target_u} 失败（{ref_msg}），拒绝凭过期缓存盲目切入",
                                )
                                return
                            fresh_cfg = ui_config.load_ui_config()
                            fresh_raw = provider.list_accounts(target_ag)
                            fresh_merged = self._merge_hybrid_accounts(fresh_raw, fresh_cfg, target_ag, provider.name)
                            fresh_enr = self._enrich_accounts(fresh_merged, fresh_cfg, target_ag)
                            with self._accounts_lock:
                                if self._cached_accounts_by_agent is None:
                                    self._cached_accounts_by_agent = {k: [] for k in AGENT_ORDER}
                                self._cached_accounts_by_agent[target_ag] = fresh_raw
                                self._cached_accounts_at = time.time()
                            target_fresh = next((a for a in fresh_enr if a.get("user") == target_u), None)
                            t_bn = _account_bottleneck_remaining(target_fresh, dim) if target_fresh else None
                            t_eff = _account_effective_remaining(target_fresh, dim) if target_fresh else None
                            t_check = t_bn if (act_eff is not None and act_eff > float(thr) and not act_expired) else t_eff
                            if (
                                not target_fresh
                                or target_fresh.get("error")
                                or target_fresh.get("readError")
                                or target_fresh.get("sign_in_expired")
                                or (t_check is not None and t_check <= float(thr))
                            ):
                                real_pct = _format_quota_pct_str(t_check or 0) if t_check is not None else "0"
                                self._add_log(
                                    "switch",
                                    "warn",
                                    f"自动切号已取消（目标号实时额度不足）",
                                    f"实时复核 {target_u} 后余量为 {real_pct}% ≤ 阈值 {thr}%（旧缓存已过期），已拒绝切入并落盘最新额度",
                                )
                                with self._auto_switch_lock:
                                    self._last_auto_switch_at[target_ag] = time.time() - max(0, cd - 30)
                                return
                        except Exception as exc:
                            self._add_log(
                                "switch",
                                "warn",
                                "自动切号已取消（复核实时额度异常）",
                                f"复核 {target_u} 时发生异常（{exc}），已中止切换以防切入 0% 账号",
                            )
                            return

                    if forced_fb:
                        eff_bp = "immediate"
                    elif valley_wraps:
                        eff_bp = "auto_valley"
                    else:
                        eff_bp = "auto_safe"
                    sw_kwargs: dict[str, Any] = {
                        "target": target_u,
                        "auto_best": False,
                        "agent": target_ag,
                        "busy_policy": eff_bp,
                        "_auto_triggered": True,
                    }
                    if valley_wraps:
                        sw_kwargs["_allowed_valley_wraps"] = set(valley_wraps)
                    code, res = self.switch_account(**sw_kwargs)
                    err_txt = str((res or {}).get("error") or "").lower() if isinstance(res, dict) else ""
                    if code == 409 and isinstance(res, dict) and res.get("busy_recheck_deferred"):
                        with self._get_auto_switch_eval_lock(target_ag):
                            cur_ep = int(getattr(self, "_auto_switch_decision_epoch", {}).get(target_ag, 0))
                            if cur_ep != my_epoch:
                                return
                            with self._auto_switch_lock:
                                self._last_auto_switch_at.pop(target_ag, None)
                            dm = getattr(self, "_deferred_auto_switch", None)
                            if dm is None:
                                dm = {}
                                self._deferred_auto_switch = dm
                            now_r = time.time()
                            dm[target_ag] = {
                                "busy_terminals": len(res.get("busy_terminals") or []),
                                "busy_items": list(res.get("busy_terminals") or [])[:6],
                                "target": target_u,
                                "since": saved_since,
                                "deadline": saved_deadline,
                                "next_check_at": now_r + 15.0,
                                "valley_since": 0.0,
                                "active_rem": _format_quota_pct_num(act_rem_val),
                            }
                        self._bump_state_rev()
                        return
                    if code == 409 and isinstance(res, dict) and res.get("busy_lock"):
                        with self._auto_switch_lock:
                            self._last_auto_switch_at.pop(target_ag, None)
                    elif code == 409 and isinstance(res, dict) and res.get("unmanaged"):
                        unm_list = res.get("unmanaged") or []
                        pids = frozenset(int(u.get("pid") or 0) for u in unm_list if isinstance(u, dict) and u.get("pid"))
                        now_b = time.time()
                        with self._auto_switch_lock:
                            blk_map = getattr(self, "_auto_switch_blocked_state", None)
                            if blk_map is None:
                                blk_map = {}
                                self._auto_switch_blocked_state = blk_map
                            prev_blk = blk_map.get(target_ag)
                            if isinstance(prev_blk, dict) and pids and prev_blk.get("pids") and pids.issubset(prev_blk["pids"]):
                                streak = int(prev_blk.get("streak") or 1) + 1
                                backoff_sec = min(3600, cd * (2 ** min(streak - 1, 4)))
                                blk_map[target_ag] = {"pids": prev_blk["pids"], "streak": streak, "until": now_b + backoff_sec}
                            else:
                                blk_map[target_ag] = {"pids": pids, "streak": 1, "until": now_b + cd}
                        self._notify_auto_switch_blocked(target_ag, unm_list)
                    elif code != 200 and ("middle of a turn" in err_txt or "once it has finished" in err_txt):
                        with self._auto_switch_lock:
                            self._last_auto_switch_at[target_ag] = time.time() - max(0, cd - 30)
                    elif code != 200 and isinstance(res, dict) and res.get("quarantined"):
                        with self._auto_switch_lock:
                            self._last_auto_switch_at[target_ag] = time.time() - max(0, cd - 60)

                runner_fn = _run_auto_switch

            if runner_fn is not None:
                if async_run:
                    self._spawn_bg_thread(runner_fn, name=f"sk-auto-switch-{ag}")
                else:
                    runner_fn()
                break
        return triggered

    def _notify_auto_switch_blocked(self, ag: str, unmanaged: list[dict[str, Any]]) -> None:
        if sys.platform != "darwin" or "unittest" in sys.modules:
            return
        now = time.time()
        with self._auto_switch_lock:
            if now - self._last_block_notify_at.get(ag, 0.0) < 600.0:
                return
            self._last_block_notify_at[ag] = now
        names = [str(u.get("project") or f"PID {u.get('pid')}") for u in unmanaged[:3]]
        sample = "、".join(names) + (f" 等 {len(unmanaged)} 个" if len(unmanaged) > 3 else "")
        lbl = get_adapter(ag).short_label
        msg = f"{lbl} 自动切号被 {len(unmanaged)} 个未纳管窗口拦截（{sample}），请打开 ShellKeep 点「一键纳管」"
        safe_msg = msg.replace("\\", "\\\\").replace('"', '\\"')
        try:
            subprocess.Popen(
                ["osascript", "-e", f'display notification "{safe_msg}" with title "ShellKeep 自动切号被拦截"'],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        except OSError:
            pass

    def _trigger_accounts_refresh_async(self) -> None:
        # 切号期间不重读账号列表（每次都要排队读钥匙串）；恢复终端后会统一触发一次
        if self._switch_window and self._cached_accounts_by_agent:
            return
        with self._accounts_lock:
            if self._accounts_refreshing:
                self._accounts_refresh_pending = True
                return
            self._accounts_refreshing = True
            self._accounts_refresh_pending = False

        def _worker() -> None:
            try:
                while not getattr(self, "_stopping", False):
                    with self._accounts_lock:
                        self._accounts_refresh_pending = False
                        my_gen = self._accounts_gen
                    self._refresh_accounts_sync(expected_gen=my_gen)
                    with self._accounts_lock:
                        if not self._accounts_refresh_pending:
                            self._accounts_refreshing = False
                            return
            finally:
                with self._accounts_lock:
                    self._accounts_refreshing = False
                    self._accounts_refresh_pending = False

        self._spawn_bg_thread(_worker, name="sk-accounts-refresh")

    def _refresh_procs_sync(
        self,
        expected_gen: int | None = None,
        *,
        lite: bool = False,
    ) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        instances = engine.load_live_instances(cleanup_stale=True, refresh_cid=(not lite), agent=None)
        unmanaged = engine.get_unmanaged_processes(instances, agent=None)
        changed = False
        with self._procs_lock:
            if expected_gen is None or self._procs_gen == expected_gen:
                if (
                    self._cached_instances != instances
                    or self._cached_unmanaged != unmanaged
                    or self._cached_procs_lite != lite
                ):
                    changed = True
                self._cached_instances = instances
                self._cached_unmanaged = unmanaged
                self._cached_procs_at = time.time()
                self._cached_procs_lite = lite
        if changed:
            self._bump_state_rev()
        return instances, unmanaged

    def _trigger_procs_refresh_async(self, *, lite: bool = False) -> None:
        with self._procs_lock:
            if self._procs_refreshing:
                return
            self._procs_refreshing = True
            my_gen = self._procs_gen

        def _worker() -> None:
            try:
                self._refresh_procs_sync(expected_gen=my_gen, lite=lite)
            finally:
                with self._procs_lock:
                    self._procs_refreshing = False

        self._spawn_bg_thread(_worker, name="sk-procs-refresh")

    def _merge_hybrid_accounts(
        self,
        raw_list: list[dict[str, Any]] | None,
        cfg: dict[str, Any],
        ag: str,
        provider_name: str,
    ) -> list[dict[str, Any]]:
        """合并 Magpie 账号与本地独立 Keychain 槽位为统一混合账号池（按邮箱去重；若 Magpie 同邮箱已过期而本地槽位有效，自动回退采用本地槽位）。"""
        slots = [
            s
            for s in (cfg.get("standalone_slots") or [])
            if normalize_agent_id(s.get("cli_agent") or "agy") == ag
        ]
        healthy_slot_by_low: dict[str, dict[str, Any]] = {}
        for s in slots:
            su = str(s.get("user") or "").strip().lower()
            if su and s.get("has_keychain_slot") and not s.get("lapsed") and not str(s.get("read_error") or "").strip():
                healthy_slot_by_low[su] = s

        merged: list[dict[str, Any]] = []
        seen_users: set[str] = set()
        inherited_active_lows: set[str] = set()
        for item in (raw_list or []):
            u = str(item.get("user") or "").strip()
            u_low = u.lower()
            if not u or u_low in seen_users:
                continue
            entry = dict(item)
            if not entry.get("source"):
                entry["source"] = "native" if provider_name == "native" else "magpie"
            if provider_name == "magpie" and entry.get("source") != "native":
                # 读取路径实时合并 quota_cache.json 中的最新单账号刷额结果，彻底消除列表轮询延迟或 10 分钟缓存导致的“已刷新仍显示旧额度”！
                magpie_provider_mod._merge_fresh_quota(ag, entry)
            if (
                provider_name == "magpie"
                and entry.get("source") != "native"
                and bool(entry.get("lapsed"))
                and u_low in healthy_slot_by_low
                and (healthy_slot_by_low[u_low].get("cached_windows") or not entry.get("windows"))
            ):
                if entry.get("active"):
                    inherited_active_lows.add(u_low)
                continue
            seen_users.add(u_low)
            merged.append(entry)

        active_map = cfg.get("standalone_active_users") or {}
        # 混合池（Magpie 存在）下仅认明确切入的 standalone_active_users[ag]，绝不让历史遗留的 standalone_active_user 覆盖 Magpie 真实活跃账号
        if provider_name == "magpie":
            standalone_active_u = str(active_map.get(ag) or "") if isinstance(active_map, dict) else ""
        else:
            standalone_active_u = str(
                (active_map.get(ag) if isinstance(active_map, dict) else "")
                or (cfg.get("standalone_active_user") if ag == "agy" else "")
                or ""
            )
        standalone_active_low = standalone_active_u.strip().lower()
        added_standalone_active = False
        for s in slots:
            u = str(s.get("user") or "").strip()
            u_low = u.lower()
            if not u or u_low in seen_users:
                continue
            seen_users.add(u_low)
            is_act = (
                (u_low == standalone_active_low)
                if standalone_active_low
                else ((u_low in inherited_active_lows) or (not merged and provider_name == "native"))
            )
            if u_low == standalone_active_low and standalone_active_low:
                added_standalone_active = True
            updated_at = s.get("updated_at")
            read_at_iso = ""
            if isinstance(updated_at, (int, float)) and updated_at > 0:
                try:
                    from datetime import datetime, timezone
                    read_at_iso = datetime.fromtimestamp(float(updated_at), tz=timezone.utc).isoformat()
                except Exception:
                    read_at_iso = ""
            merged.append(
                {
                    "agent": f"{ag}-native",
                    "cli_agent": ag,
                    "user": u,
                    "active": bool(is_act),
                    "on": True,
                    "plan": str(s.get("detected_tier") or ""),
                    "windows": s.get("cached_windows") or [],
                    "readAt": read_at_iso,
                    "has_keychain_slot": bool(s.get("has_keychain_slot", False)),
                    "lapsed": bool(s.get("lapsed", False)),
                    "readError": str(s.get("read_error") or ""),
                    "source": "native",
                }
            )
        if added_standalone_active and standalone_active_low:
            for entry in merged:
                entry["active"] = (
                    entry.get("source") == "native"
                    and str(entry.get("user") or "").strip().lower() == standalone_active_low
                )
        return merged

    def _enrich_accounts(self, raw_list: list[dict[str, Any]], cfg: dict[str, Any], ag: str) -> list[dict[str, Any]]:
        meta = cfg.get("account_meta") or {}
        sp = cfg.get("switch_policy") or {}
        dimension = str(sp.get("dimension") or "combined")
        low_thr = int(sp.get("low_quota_threshold") or 0)
        now_ts = time.time()
        norm_ag = normalize_agent_id(ag)
        q_map: dict[str, dict[str, Any]] = {}
        if self._quarantined_users(norm_ag):
            with self._auto_switch_lock:
                q_map = {
                    k[len(norm_ag) + 1 :]: dict(v)
                    for k, v in getattr(self, "_switch_quarantine", {}).items()
                    if k.startswith(f"{norm_ag}:")
                }
        enriched: list[dict[str, Any]] = []
        for acc in raw_list or []:
            user = str(acc.get("user") or "")
            item_ag = normalize_agent_id(acc.get("cli_agent") or norm_ag)
            m = _get_account_meta(meta, user, item_ag)
            item = dict(acc)
            item["cli_agent"] = item_ag
            item["alias"] = str(m.get("alias") or "")
            live_plan = str(acc.get("plan") or "").strip()
            raw_tier = str(m.get("tier") or "").strip()
            # 非 AGY 账号绝不复用历史上错存的 Google AI 套餐标签
            if item_ag != "agy" and raw_tier.lower().startswith("google ai"):
                raw_tier = ""
            # raw_tier 为空即「自动识别」，实时跟随渠道 plan（升级/降级自动变）；
            # raw_tier 非空表示用户手动校准，优先展示校准值，选回「自动识别」即恢复自动同步
            item["tier_live"] = live_plan
            item["tier_override"] = raw_tier
            item["tier"] = raw_tier or live_plan
            item["tier_auto"] = bool(live_plan) and not bool(raw_tier)
            raw_enabled = m.get("enabled", True) is not False
            eff_rem = _account_effective_remaining(acc, dimension)
            is_quota_zero = eff_rem is not None and eff_rem <= 0.0
            # 当账号可用额度归零（0%）时，自动移出多账号备选池；不篡改用户原始手动偏好，待配额重置恢复 > 0% 后自动重新加入备选
            item["manual_enabled"] = raw_enabled
            item["auto_excluded_zero"] = bool(raw_enabled and is_quota_zero)
            item["enabled"] = bool(raw_enabled and not is_quota_zero)
            # 按账号独立控制自动刷新：默认开启；当额度耗尽（或瓶颈池几乎耗尽且有未来重置时间）时自动关闭周期刷新，直到重置时间到点后单次复核恢复
            raw_ar = m.get("auto_refresh", True)
            manual_ar = raw_ar is not False
            force_ar = (raw_ar == "force") and not is_quota_zero
            exhausted_wait, pause_reset_at = _inspect_exhausted_reset_state(
                acc,
                dimension=dimension,
                low_threshold=low_thr,
                is_active=bool(acc.get("active")),
                raw_enabled=raw_enabled,
                now=now_ts,
            )
            item["manual_auto_refresh"] = manual_ar
            item["auto_refresh_force"] = bool(raw_ar == "force")
            item["auto_refresh_paused_reset"] = bool(manual_ar and not force_ar and exhausted_wait)
            item["auto_refresh_pause_reset_at"] = pause_reset_at if item["auto_refresh_paused_reset"] else ""
            item["auto_refresh_enabled"] = bool(manual_ar and (force_ar or not exhausted_wait))
            item["priority"] = bool(m.get("priority", False))
            # 登录过期或读取错误统一透出给页面，避免把几小时前的旧额度或读取失败静默吞掉
            item["sign_in_expired"] = bool(acc.get("lapsed"))
            item["read_error"] = str(acc.get("readError") or acc.get("read_error") or acc.get("error") or "").strip()
            item["quota_read_at"] = str(acc.get("readAt") or acc.get("asOf") or "")
            if item["sign_in_expired"]:
                if acc.get("source") != "native":
                    item["relogin_command"] = f"magpie accounts add {get_adapter(item_ag).magpie_agent}"
                else:
                    item["relogin_hint"] = "请点击「+ 添加账号」重新授权或更新本地凭据"
            # 切号失败临时隔离：透出给账号卡片显示「已隔离」，与自动切号排除口径一致
            q_entry = q_map.get(str(item.get("user") or "").strip().lower())
            if q_entry:
                from datetime import datetime, timezone
                item["switch_quarantine_until"] = datetime.fromtimestamp(float(q_entry["until"]), timezone.utc).isoformat()
                item["switch_quarantine_kind"] = str(q_entry.get("kind") or "other")
            enriched.append(item)
        return enriched

    def get_status(
        self,
        force_accounts: bool = False,
        force_procs: bool = False,
        agent: str = "agy",
        include_logs: bool = True,
        client_is_local: bool = True,
    ) -> dict[str, Any]:
        req_agent = normalize_agent_id(agent)
        cfg = ui_config.load_ui_config(readonly=(not force_accounts))
        provider = self._resolve_provider(cfg)
        now = time.time()

        # 手动刷新施加 30s 冷却保护，且与进行中的错峰刷新互斥，防止并发撞接口
        cooldown_left = 0
        cooldown_blocked = False
        if force_accounts:
            with self._manual_refresh_lock:
                stagger_active = bool(self._manual_refresh_state.get("active"))
                elapsed = now - self._last_manual_refresh_at
                if stagger_active:
                    force_accounts = False
                    cooldown_blocked = True
                    cooldown_left = 5
                elif self._cached_accounts_by_agent is not None and elapsed < REFRESH_COOLDOWN_SEC:
                    cooldown_left = int(REFRESH_COOLDOWN_SEC - elapsed) + 1
                    force_accounts = False
                    cooldown_blocked = True
                else:
                    self._last_manual_refresh_at = now
                    cooldown_left = int(REFRESH_COOLDOWN_SEC)

        if force_accounts:
            if hasattr(provider, "refresh_quota"):
                provider.refresh_quota(req_agent)
            try:
                self._refresh_accounts_sync(cfg, passive=False, only_agent=req_agent)
            except TypeError:
                self._refresh_accounts_sync(cfg)
        elif self._cached_accounts_by_agent is None or (now - self._cached_accounts_at >= 60.0):
            # Stale-While-Revalidate：不阻塞 HTTP 请求，后台异步刷新（Claude 自动走 10 分钟缓存门控，不频繁拉起 /usage）
            self._trigger_accounts_refresh_async()

        cached_map = self._cached_accounts_by_agent
        errors_map = dict(self._cached_errors_by_agent or {})

        # 进程快照 8s SWR 缓存：大幅降低后台 ps/lsof 空转 CPU，切号/暂停前仍走实时 force_procs
        if force_accounts or force_procs:
            instances, unmanaged = self._refresh_procs_sync()
        elif self._cached_instances is None or self._cached_unmanaged is None:
            instances = engine.load_live_instances(cleanup_stale=False, refresh_cid=False, agent=None)
            unmanaged = []
            self._trigger_procs_refresh_async()
        else:
            instances = self._cached_instances
            unmanaged = self._cached_unmanaged
            if now - self._cached_procs_at >= 8.0:
                self._trigger_procs_refresh_async()

        all_presets, preset_idx = ui_config.build_preset_index(cfg)
        enriched_instances: list[dict[str, Any]] = []
        any_skip_perms = False
        shell_init_on = _detect_shell_init_enabled()
        for inst in instances:
            ag = normalize_agent_id(inst.get("agent") or "agy")
            adapter = get_adapter(ag)
            cid = inst.get("last_conversation_id")
            cwd = inst.get("cwd") or ""
            ov = ui_config.get_override_for_session(cfg, cid, cwd)
            preset, is_override = ui_config.resolve_effective_preset(cfg, cid, cwd, preset_index=preset_idx)
            eff_argv = engine.apply_preset_to_argv(inst.get("argv") or [], cid, preset, agent=ag)
            eff_cmd = adapter.format_resume_command(eff_argv)
            wrap_entry = "shellkeep pi-wrap" if ag == "pi" else adapter.wrap_cmd
            wrap_tail = " ".join(shlex.quote(str(a)) for a in eff_argv)
            wrap_resume_cmd = f"{wrap_entry} {wrap_tail}".strip() if wrap_tail else wrap_entry
            copy_cmd_base = eff_cmd if shell_init_on else wrap_resume_cmd
            full_resume_cmd = f"cd {shlex.quote(cwd)} && {copy_cmd_base}" if cwd else copy_cmd_base
            if (
                "--dangerously-skip-permissions" in eff_argv
                or "--dangerously-bypass-approvals-and-sandbox" in eff_argv
            ):
                any_skip_perms = True

            enriched = dict(inst)
            enriched["agent"] = ag
            enriched["agent_label"] = adapter.short_label
            enriched["project"] = Path(cwd).name if cwd else "workspace"
            enriched["app"] = inst.get("app") or engine.detect_terminal_app(inst.get("wrap_pid"))
            enriched["note"] = str(ov.get("note") or "")
            enriched["override_preset_id"] = str(ov.get("override_preset_id") or "follow-default")
            enriched["effective_preset_id"] = preset["id"]
            enriched["effective_preset_name"] = preset["name"]
            enriched["effective_risk"] = preset["risk"]
            enriched["is_override"] = is_override
            enriched["resume_command"] = eff_cmd
            enriched["full_resume_command"] = full_resume_cmd
            enriched_instances.append(enriched)

        # 双编号与项目归属：#K 稳定短号 + 宿主原生编号（iGhostVT #SID / iTerm2 W1:T2 / tmux 窗格…），全程零 AppleScript
        enriched_unmanaged: list[dict[str, Any]] = []
        for u_raw in (unmanaged or []):
            u_copy = dict(u_raw)
            u_cwd = str(u_copy.get("cwd") or "")
            u_cli = str(u_copy.get("cli_adopt_command") or u_copy.get("adopt_command") or "").strip()
            u_wrap = str(u_copy.get("wrap_adopt_command") or u_cli).strip()
            chosen_adopt = u_cli if shell_init_on else (u_wrap or u_cli)
            if chosen_adopt:
                u_copy["adopt_command"] = chosen_adopt
                u_copy["full_adopt_command"] = f"cd {shlex.quote(u_cwd)} && {chosen_adopt}" if u_cwd else chosen_adopt
            enriched_unmanaged.append(u_copy)
        ai_gateway.enrich_terminal_identities(enriched_instances + enriched_unmanaged)
        live_graph = engine._LAST_PROC_GRAPH or None
        ai_cfg = ui_config.normalize_ai_access(cfg.get("ai_access"))
        bus_halted_now = self.ai_gateway.bus.is_halted()
        blocked_projs = {str(x).strip().lower() for x in (ai_cfg.get("blocked_projects") or []) if str(x).strip()}
        for item in enriched_instances:
            if not self._switch_window:
                ai_gateway.attach_activity(item, proc_graph=live_graph)
                self.ai_gateway.enrich_ui_flags(item)
            item["project"] = item.get("project_display") or item.get("project") or "workspace"
            ov_item = ui_config.get_override_for_session(cfg, item.get("last_conversation_id"), item.get("cwd"))
            if item.get("state") == "running" and not self._switch_window:
                engine.sync_outer_tty_title_if_needed(item, note=str((ov_item or {}).get("note") or ""))
            has_drv = pty_bus.has_live_send_driver(item, engine.STATE_ROOT) or (item.get("capabilities") or {}).get("send") == "guarded"
            pk_l = str(item.get("project_key") or "").lower()
            pd_l = str(item.get("project_display") or "").lower()
            proj_blocked = bool(blocked_projs and (pk_l in blocked_projs or pd_l in blocked_projs))
            item["project_blocked"] = proj_blocked
            # 与 AI 网关同一口径：具备实时发送驱动、正在运行、活动态为空闲（unknown / stalled_background / 忙碌均不可发）、模式允许、未急停、项目未屏蔽且有空闲提示符
            item["can_send"] = bool(
                not bus_halted_now
                and not proj_blocked
                and has_drv
                and item.get("state") == "running"
                and ai_gateway.is_instance_activity_sendable(item)
                and ai_cfg["mode"] in ("same_project_send", "all_agent_bus")
                and self.ai_gateway._agent_has_idle_prompts(item.get("agent") or "agy")
            )
        try:
            self.ai_gateway.bus.export_shellkeep_endpoints(enriched_instances, bound_port=self.bound_port)
        except Exception:
            pass
        unmanaged = enriched_unmanaged

        agents_summary: dict[str, Any] = {}
        for ag in AGENT_ORDER:
            adapter = get_adapter(ag)
            raw_list = (cached_map or {}).get(ag)
            hybrid_list = self._merge_hybrid_accounts(raw_list, cfg, ag, provider.name)
            enr_list = self._enrich_accounts(hybrid_list, cfg, ag)
            ag_err = errors_map.get(ag) or ""
            ag_best = (
                self._select_recommended_account(enr_list, cfg, ag=ag, exclude_users=self._quarantined_users(ag))
                if provider.supports_multi_quota and not ag_err
                else None
            )
            active_acc = next((a for a in enr_list if a.get("active")), None)
            min_rem = None
            if active_acc:
                rems = [
                    float(w["remaining"])
                    for w in (active_acc.get("windows") or [])
                    if isinstance(w.get("remaining"), (int, float))
                ]
                if rems:
                    min_rem = _format_quota_pct_num(min(rems))
            def_map_cur = getattr(self, "_deferred_auto_switch", None) or {}
            agents_summary[ag] = {
                **adapter.to_meta_dict(),
                "accounts": enr_list,
                "best_account": ag_best,
                "active_user": str(active_acc.get("user") or "") if active_acc else "",
                "active_alias": str(active_acc.get("alias") or "") if active_acc else "",
                "min_remaining": min_rem,
                "managed_count": sum(1 for i in enriched_instances if i["agent"] == ag),
                "unmanaged_count": sum(1 for u in unmanaged if normalize_agent_id(u.get("agent") or "agy") == ag),
                "switch_state": _read_switch_state_cached(ag),
                "deferred_switch": dict(def_map_cur[ag]) if ag in def_map_cur else None,
                "pool_hint": self._build_pool_hint(ag, enr_list, cfg, now),
                "error": ag_err,
            }

        cur_ag_data = agents_summary[req_agent]
        enriched_accounts = cur_ag_data["accounts"]
        best_account = cur_ag_data["best_account"]
        if not getattr(self, "_bg_started", False) and now >= getattr(self, "_next_auto_quota_check_at", 0.0):
            self._next_auto_quota_check_at = now + 20.0
            all_ag_accounts = {ag_k: (ag_v.get("accounts") or []) for ag_k, ag_v in agents_summary.items()}
            self._maybe_auto_refresh_quota(cfg, req_agent, provider, enriched_accounts, all_agents_accounts=all_ag_accounts)

        wa = cfg["web_access"]
        lan_ips = detect_lan_ips() if wa.get("mode") == "lan" else []
        local_url = f"http://127.0.0.1:{self.bound_port}/#token={self.current_token}"
        lan_urls = [f"http://{ip}:{self.bound_port}/#token={self.current_token}" for ip in lan_ips]

        last_refresh_map = self._build_last_quota_refresh_map(agents_summary)
        for ag_k, ag_info in agents_summary.items():
            ag_info["last_quota_refresh"] = last_refresh_map.get(ag_k)

        return {
            "app_name": APP_NAME,
            "version": __version__,
            "repo_url": REPO_URL,
            "state_dir": str(engine.STATE_ROOT),
            "shell_init_enabled": shell_init_on,
            "agy_version": self._agy_version,
            "active_agent": req_agent,
            "agents": agents_summary,
            "busy": self._busy,
            "server_now": float(int(time.time() // 15) * 15),
            "refresh_cooldown_left": cooldown_left,
            "refresh_cooldown_blocked": cooldown_blocked,
            "last_quota_refresh": last_refresh_map,
            "manual_refresh_progress": self._build_manual_refresh_payload(),
            "any_skip_perms_active": any_skip_perms,
            "provider": {
                "name": provider.name,
                "display_name": provider.display_name,
                "supports_direct_switch": provider.supports_direct_switch,
                "supports_multi_quota": provider.supports_multi_quota,
                "error": cur_ag_data["error"],
            },
            "accounts": enriched_accounts,
            "best_account": best_account,
            "instances": enriched_instances,
            "unmanaged": unmanaged,
            "switch_state": _read_switch_state_cached(req_agent),
            "deferred_auto_switch": dict(getattr(self, "_deferred_auto_switch", None) or {}),
            "pending_manual_switch": dict(getattr(self, "_pending_manual_switch", None) or {}),
            "last_switch_recovery": dict(getattr(self, "_last_switch_recovery", None) or {}) if getattr(self, "_last_switch_recovery", None) else None,
            "snapshot_path": str(engine.SNAPSHOT_FILE),
            "config": {
                "theme": cfg.get("theme", "light"),
                "provider_mode": cfg.get("provider_mode", "auto"),
                "update_channel": cfg.get("update_channel", "stable"),
                "default_preset_id": cfg["default_preset_id"],
                "switch_policy": cfg["switch_policy"],
            },
            "presets": all_presets,
            "web_access": {
                "mode": wa["mode"],
                "port": wa["port"],
                "active_port": self.bound_port,
                "active_host": self.bound_host,
                "local_url": local_url,
                "lan_urls": lan_urls,
                "restart_required": (wa["port"] != self.bound_port)
                or (wa["mode"] == "lan" and self.bound_host == "127.0.0.1")
                or (wa["mode"] == "local" and self.bound_host == "0.0.0.0"),
            },
            "logs": (
                [
                    ({**lg, "summary": "（本机 AI 通信记录，局域网已隐藏内容摘要）"} if lg.get("category") == "ai" else lg)
                    for lg in reversed(self._logs)
                ]
                if not client_is_local
                else list(reversed(self._logs))
            ) if include_logs else [],
            "session_memory": session_memory.build_memory_summary(
                live_instances=enriched_instances,
                unmanaged_procs=unmanaged,
            ),
            "ai_access": {
                **ui_config.public_ai_access(cfg, client_is_local=bool(client_is_local)),
                **self._ai_master_view(cfg.get("ai_access")),
            },
            "ai_bus": self.ai_gateway.bus.ui_summary(
                include_bodies=bool(client_is_local),
                limit=40,
            ),
            "pending_ai_confirms": (pend_confirms := self.ai_gateway.pending_confirms_public(include_bodies=bool(client_is_local))),
            "last_ai_send_flash": dict(self.ai_gateway.last_flash) if self.ai_gateway.last_flash else None,
            "ai_clients_summary": (cli_sum := self.get_ai_clients_summary_cached()),
            "gemini_bridge": (br_pub := self.folder_bridge.public_status(client_is_local=bool(client_is_local))),
            "gemini_tunnel": (tun_pub := self.gemini_tunnel.public_status(client_is_local=bool(client_is_local))),
            "gemini_app": self.get_gemini_app_status(client_is_local=bool(client_is_local)),
            "ai_overall_state": self.compute_ai_overall_state(
                cfg=cfg,
                clients_summary=cli_sum,
                bridge_status=br_pub,
                tunnel_status=tun_pub,
                pending_confirms=pend_confirms,
            ),
        }

    def compute_ai_overall_state(
        self,
        *,
        cfg: dict[str, Any],
        clients_summary: dict[str, Any],
        bridge_status: dict[str, Any],
        tunnel_status: dict[str, Any],
        pending_confirms: list[dict[str, Any]],
    ) -> dict[str, Any]:
        """AI 接入中心总状态聚合单一真源（顶栏胶囊、底部角标、页面标题、设置页与菜单栏共用）。"""
        aa = ui_config.normalize_ai_access(cfg.get("ai_access"))
        mode = str(aa.get("mode") or "off")
        halted = bool(self.ai_gateway.bus.is_halted())
        br_enabled = bool(bridge_status.get("enabled"))
        br_err = str(bridge_status.get("error") or "").strip()
        tun_running = bool(tunnel_status.get("running"))
        tun_err = str(tunnel_status.get("error") or "").strip()
        pending_auths = len(tunnel_status.get("pending_auth_requests") or [])
        pending_total = len(pending_confirms or []) + pending_auths
        conn_n = int((clients_summary or {}).get("connected_count") or 0)
        inst_n = int((clients_summary or {}).get("installed_count") or 0)

        mode_labels = {
            "off": ("已关闭", "AI 接入 · 关闭"),
            "read_only": ("只读", "AI 接入 · 只读"),
            "same_project_send": ("仅同项目", "AI 接入 · 仅同项目"),
            "all_agent_bus": ("跨项目全互通", "AI 接入 · 全互通"),
        }
        if halted:
            state_key, badge_label, top_label = "halted", "已暂停", "AI 通信 · 已暂停"
        elif br_err or tun_err:
            state_key, badge_label, top_label = "error", "通道异常", "AI 接入 · 需处理"
        elif mode == "off" and (br_enabled or tun_running or conn_n > 0):
            if conn_n > 0:
                state_key = "mode_off_connected"
                badge_label = f"权限未开 · 已连 {conn_n} 工具"
                top_label = "AI 接入 · 待授权"
            else:
                state_key = "mode_off_connected"
                badge_label = "权限未开 · 通道待同步"
                top_label = "AI 接入 · 待授权"
        elif mode == "read_only" and br_enabled:
            state_key, badge_label, top_label = "read_only", "只读 · 桥接仅查看", "AI 接入 · 只读"
        else:
            badge_label, top_label = mode_labels.get(mode, ("已关闭", "AI 接入 · 关闭"))
            state_key = mode

        return {
            "state": state_key,
            "mode": mode,
            "halted": halted,
            **self._ai_master_view(aa, halted=halted),
            "badge_label": badge_label,
            "top_label": top_label,
            "pending_total": pending_total,
            "pending_confirms": len(pending_confirms or []),
            "pending_auths": pending_auths,
            "connected_count": conn_n,
            "installed_count": inst_n,
            "bridge_enabled": br_enabled,
            "bridge_role": str(bridge_status.get("role") or "stopped"),
            "tunnel_running": tun_running,
            "has_error": bool(br_err or tun_err),
        }

    def on_ai_bus_halt_changed(self, want_halt: bool, reason: str = "") -> dict[str, Any]:
        """暂停/恢复 AI 通信总线时同步联动本地文件夹桥接：
        - 暂停：立即唤醒桥接把 status.json 刷成 bus_halted=True，inbox/ 积压文件原位保留不丢单；
        - 恢复：若桥接已启用且配置了目录，立即检查线程存活并重拉/重拿锁 + 毫秒级唤醒，2 秒内刷新心跳并补扫消费 inbox/ 积压。"""
        res_h = self.ai_gateway.bus.set_halted(want_halt, reason=reason)
        if want_halt:
            self._wake_bridge_if_alive()
        else:
            self._kick_bridge_if_enabled()
        self._bump_state_rev()
        return {**res_h, "bridge": self.folder_bridge.public_status(client_is_local=True)}

    def _wake_bridge_if_alive(self) -> None:
        try:
            if self.folder_bridge.public_status(client_is_local=True).get("alive"):
                self.folder_bridge.wake(force_refresh=True)
        except Exception:
            pass

    def _kick_bridge_if_enabled(self) -> None:
        try:
            aa = self._current_ai_access()
            bdir = str(aa.get("bridge_dir") or "").strip()
            if self._ai_master_view(aa)["master_enabled"] and aa.get("bridge_enabled") and bdir:
                self.folder_bridge.kick_resume(bdir)
        except Exception:
            pass

    # ---------- AI 接入总开关 ----------
    @staticmethod
    def _current_ai_access() -> dict[str, Any]:
        return ui_config.normalize_ai_access(ui_config.load_ui_config(readonly=True).get("ai_access"))

    def _ai_master_view(self, ai_access: Any, *, halted: bool | None = None) -> dict[str, Any]:
        """总开关状态的唯一推导处：档位非关闭且未急停才算开启。"""
        aa = ui_config.normalize_ai_access(ai_access)
        is_halted = bool(self.ai_gateway.bus.is_halted()) if halted is None else halted
        enabled = aa["mode"] != "off" and not is_halted
        return {
            "master_enabled": enabled,
            "last_active_mode": aa["last_active_mode"],
            "effective_mode": aa["mode"] if enabled else "off",
        }

    @staticmethod
    def _patch_ai_access(**fields: Any) -> None:
        def _mut(cfg: dict[str, Any]) -> None:
            # 先归一再覆盖：归一时已把当前非关闭档位记进 last_active_mode，改成 off 也不会丢
            cur_ai = ui_config.normalize_ai_access(cfg.get("ai_access"))
            cur_ai.update(fields)
            cfg["ai_access"] = cur_ai

        ui_config.update_ui_config_atomic(_mut)

    def set_ai_master(self, enabled: bool, mode: str = "", reason: str = "") -> tuple[int, dict[str, Any]]:
        """AI 接入唯一总开关。关闭时保留桥接设置与 inbox/ 积压；开启时绝不自动重开公网隧道。"""
        if enabled:
            with self._ai_master_lock:
                want = ui_config.normalize_ai_mode(mode, fallback="")
                target = want if want in ui_config.AI_ACTIVE_MODES else self._current_ai_access()["last_active_mode"]
                self._patch_ai_access(mode=target, last_active_mode=target)
                if target == "read_only":
                    # 只读档没有发送权限：先作废旧授权与待确认消息，再解除急停
                    self.ai_gateway.reset_send_grants("SEND_DISABLED", "用户已将 AI 接入改为只读，待确认消息已作废，未送出。")
                res = self.on_ai_bus_halt_changed(False, reason=reason)
            message = "AI 接入已开启。"
        else:
            why = reason or "用户关闭了 AI 接入总开关"
            # 先急停再等锁：隧道启动可能占锁几十秒，关闭必须立刻生效
            res = self.on_ai_bus_halt_changed(True, reason=why)
            with self._ai_master_lock:
                self._patch_ai_access(mode="off")
                if not self.ai_gateway.bus.is_halted():
                    res = self.on_ai_bus_halt_changed(True, reason=why)
                try:
                    if self.gemini_tunnel.public_status().get("running"):
                        self.gemini_tunnel.stop_tunnel(keep_grants=True)
                except Exception as exc:
                    self._add_log("ai", "warn", "关闭远程隧道失败", str(exc)[:200])
                self.ai_gateway.reset_send_grants("SEND_DISABLED", "用户关闭了 AI 接入总开关，待确认消息已作废，未送出。")
                self._wake_bridge_if_alive()
            message = "AI 接入已关闭，桥接目录与未处理的请求均已保留。"
        self._bump_state_rev()
        aa = self._current_ai_access()
        view = self._ai_master_view(aa)
        self._add_log("config", "info", "AI 接入总开关", message)
        return 200, {
            **res,
            "ok": True,
            "message": message,
            "mode": aa["mode"],
            **view,
            "enabled": view["master_enabled"],
            "halted": bool(self.ai_gateway.bus.is_halted()),
            "bridge": self.folder_bridge.public_status(client_is_local=True),
            "tunnel": self.gemini_tunnel.public_status(client_is_local=True),
        }

    def resume_ai_bus(self, reason: str = "") -> dict[str, Any]:
        """解除急停；若档位也是关闭，一并恢复上次档位，避免「解除了暂停却仍然不能用」。"""
        with self._ai_master_lock:
            if self._current_ai_access()["mode"] == "off":
                return self.set_ai_master(True, reason=reason)[1]
            return self.on_ai_bus_halt_changed(False, reason=reason)

    def _start_channel_with_master(self, start_channel: Any) -> dict[str, Any]:
        """在急停保护下写入档位并启动子通道，成功后才解除急停；失败则把档位、急停与桥接设置完整还原。
        启动期间总线始终处于急停，积压消息不可能提前发出。"""
        with self._ai_master_lock:
            prev = self._current_ai_access()
            if self._ai_master_view(prev)["master_enabled"]:
                return start_channel()
            halt_before = self.ai_gateway.bus.halt_status()
            bridge_was_alive = bool(self.folder_bridge.public_status(client_is_local=True).get("alive"))
            tunnel_was_running = bool(self.gemini_tunnel.public_status().get("running"))
            # 先落一份急停再开档位：档位关闭但没有急停时，否则启动期间就会放行积压；
            # 原本已急停的也重写一次（原因照旧），急停文件损坏时每次读到的时间都不同，不重写就无法比对
            self.ai_gateway.bus.set_halted(
                True,
                reason=str(halt_before.get("reason") or "") if halt_before.get("halted") else "正在启动通道，启动成功后自动恢复",
            )
            guard_halt = self.ai_gateway.bus.halt_status()

            def _halted_by_user() -> bool:
                # 急停状态与启动前记录的不同，说明启动期间用户另外按了急停，必须以用户的为准
                return self.ai_gateway.bus.halt_status() != guard_halt

            try:
                target = prev["last_active_mode"]
                self._patch_ai_access(mode=target, last_active_mode=target)
                res = start_channel()
            except Exception as exc:
                self._add_log("ai", "warn", "子通道启动异常", f"{type(exc).__name__}: {exc}"[:200])
                res = {"ok": False, "code": "CHANNEL_START_FAILED", "error": "通道启动时发生异常，已恢复到开启前的状态。"}
            if res.get("ok"):
                if _halted_by_user():
                    self._wake_bridge_if_alive()
                else:
                    self.on_ai_bus_halt_changed(False, reason="随子通道一并开启")
                return res

            self._patch_ai_access(
                mode=prev["mode"],
                last_active_mode=prev["last_active_mode"],
                bridge_enabled=prev["bridge_enabled"],
                bridge_dir=prev["bridge_dir"],
            )
            try:
                if not tunnel_was_running and self.gemini_tunnel.public_status().get("running"):
                    self.gemini_tunnel.stop_tunnel(keep_grants=True)
                if bridge_was_alive and prev["bridge_dir"]:
                    self.folder_bridge.start(prev["bridge_dir"])
                elif self.folder_bridge.public_status(client_is_local=True).get("alive"):
                    self.folder_bridge.stop()
            except Exception as exc:
                self._add_log("ai", "warn", "还原子通道状态失败", str(exc)[:200])
            # 档位已还原为关闭后，才撤掉本方法自己加的临时急停；原本就有的急停继续保留
            if not halt_before.get("halted") and not _halted_by_user():
                self.ai_gateway.bus.set_halted(False, reason=str(halt_before.get("reason") or ""))
            self._wake_bridge_if_alive()
            self._bump_state_rev()
            return {**res, "rolled_back": True}

    def _get_disk_stamps_fast(self) -> tuple[Any, Any, str, Any, Any]:
        """将跨进程外部磁盘修改探测合并在 250ms 窗口内（进程内一切变更通过 _bump_state_rev 0ms 即刻清空缓存）。"""
        mono = time.monotonic()
        cached = getattr(self, "_disk_stamp_cache", None)
        if cached is not None and (mono - cached[0]) < 0.25:
            return cached[1]
        val = (
            ui_config.get_config_stamp(),
            _switch_states_stamp(),
            web_ui_version(),
            session_memory._file_stamp(session_memory.get_session_memory_file()),
            session_memory._file_stamp(ai_bus.halt_file_path(engine.STATE_ROOT)),
        )
        self._disk_stamp_cache = (mono, val)
        return val

    def _compute_status_ver_tuple(self, req_agent: str, client_is_local: bool, *, for_badge: bool = False) -> tuple[Any, ...]:
        mr = getattr(self, "_manual_refresh_state", None) or {}
        mr_active = bool(mr.get("active"))
        mr_fin = float(mr.get("finished_at") or 0.0)
        mr_retained = mr_active or (mr_fin > 0.0 and (time.time() - mr_fin) < 8.0)
        cfg_stamp, sw_stamp, ui_ver, mem_stamp, halt_stamp = self._get_disk_stamps_fast()
        def_cur = (getattr(self, "_deferred_auto_switch", None) or {}).get(req_agent)
        def_sig = (int(def_cur.get("busy_terminals") or 0), str(def_cur.get("target") or "")) if isinstance(def_cur, dict) else None
        base = (
            getattr(self, "_state_rev", 0),
            getattr(self, "_refresh_seq", 0),
            bool(getattr(self, "_busy", False)),
            getattr(self, "_agy_version", ""),
            getattr(self, "bound_host", ""),
            getattr(self, "bound_port", 0),
            self.current_token,
            mr_active,
            mr_retained,
            str(mr.get("run_id") or ""),
            int(mr.get("done") or 0),
            int(mr.get("total") or 0),
            def_sig,
            cfg_stamp,
            sw_stamp,
            mem_stamp,
            halt_stamp,
            getattr(getattr(self, "ai_gateway", None), "rev", 0),
        )
        if for_badge:
            return (*base, req_agent)
        # 15s 桶让运行中终端 generating <-> idle 状态变化平滑刷新，同时在 15s 内 100% 命中 0-CPU 预序列化缓存
        return (*base, req_agent, client_is_local, ui_ver, int(time.time() // 15))

    def _schedule_background_swr(self, *, interactive_ui: bool) -> None:
        now = time.time()
        mono = time.monotonic()
        if interactive_ui:
            self._last_ui_active_mono = mono
        if self._cached_accounts_by_agent is None or (now - self._cached_accounts_at >= 60.0):
            self._trigger_accounts_refresh_async()
        ui_recently_active = (mono - getattr(self, "_last_ui_active_mono", 0.0)) < 30.0
        procs_ttl = 8.0 if (interactive_ui or ui_recently_active) else 20.0
        need_full = interactive_ui and getattr(self, "_cached_procs_lite", False)
        if self._cached_instances is None or need_full or (now - self._cached_procs_at >= procs_ttl):
            self._trigger_procs_refresh_async(lite=(not interactive_ui and not ui_recently_active))

    def get_status_response_cached(
        self,
        *,
        req_agent: str,
        client_is_local: bool,
        if_none_match: str | None,
        accept_gzip: bool,
        lite: bool = False,
    ) -> tuple[int, str, bytes, bool]:
        """预序列化 + 预 gzip 响应缓存：
        - ETag 命中直接 O(1) 返回 304（< 0.02ms，零字典构造、零 JSON 序列化、零 SHA1、零 gzip）；
        - 200 缓存命中直接返回内存 bytes（< 0.04ms）；lite=True 时省略 200 条完整日志专供菜单栏弹窗轻载轮询。
        """
        ag_norm = normalize_agent_id(req_agent)
        self._last_ui_agent = ag_norm
        self._schedule_background_swr(interactive_ui=True)
        ver_tuple = self._compute_status_ver_tuple(ag_norm, client_is_local, for_badge=False)
        cache_key = (ag_norm, client_is_local, bool(lite))
        with self._resp_cache_lock:
            hit = self._status_resp_cache.get(cache_key)
        if hit is not None and hit[0] == ver_tuple:
            _, etag, raw_bytes, gz_bytes = hit
            if if_none_match and if_none_match == etag:
                return int(HTTPStatus.NOT_MODIFIED), etag, b"", False
            if accept_gzip and len(raw_bytes) >= 2048:
                if gz_bytes is None:
                    gz_bytes = gzip.compress(raw_bytes, compresslevel=4, mtime=0)
                    with self._resp_cache_lock:
                        cur_hit = self._status_resp_cache.get(cache_key)
                        if cur_hit is not None and cur_hit[0] == ver_tuple:
                            self._status_resp_cache[cache_key] = (ver_tuple, etag, raw_bytes, gz_bytes)
                return 200, etag, gz_bytes, True
            return 200, etag, raw_bytes, False

        payload = self.get_status(
            force_accounts=False,
            force_procs=False,
            agent=ag_norm,
            include_logs=(not lite),
            client_is_local=client_is_local,
        )
        payload["client_is_local"] = client_is_local
        payload["ui_version"] = web_ui_version()
        raw_bytes = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        etag = '"' + hashlib.sha1(raw_bytes).hexdigest()[:16] + '"'
        gz_bytes = gzip.compress(raw_bytes, compresslevel=4, mtime=0) if (accept_gzip and len(raw_bytes) >= 2048) else None
        ver_after = self._compute_status_ver_tuple(ag_norm, client_is_local, for_badge=False)
        if ver_after == ver_tuple:
            with self._resp_cache_lock:
                if len(self._status_resp_cache) >= 8:
                    self._status_resp_cache.clear()
                self._status_resp_cache[cache_key] = (ver_tuple, etag, raw_bytes, gz_bytes)
        if if_none_match and if_none_match == etag:
            return int(HTTPStatus.NOT_MODIFIED), etag, b"", False
        if gz_bytes is not None:
            return 200, etag, gz_bytes, True
        return 200, etag, raw_bytes, False

    def get_badge_summary(self, agent: str = "agy") -> dict[str, Any]:
        """构造专供 Swift 菜单栏轮询的超轻量徽标摘要（< 220 字节，严格对齐控制台顶部胶囊与原 Swift 解析口径）。"""
        req_agent = normalize_agent_id(agent)
        cfg = ui_config.load_ui_config(readonly=True)
        provider = self._resolve_provider(cfg)
        self._schedule_background_swr(interactive_ui=False)

        instances = self._cached_instances
        unmanaged_all = self._cached_unmanaged
        if instances is None:
            instances = engine.load_live_instances(cleanup_stale=False, refresh_cid=False, agent=None)
        if unmanaged_all is None:
            unmanaged_all = []

        managed_total = sum(
            1
            for i in instances
            if not bool(i.get("window_closed")) and str(i.get("state") or "") != "window_closed"
        )
        total_unmanaged = len(unmanaged_all)
        cur_unmanaged = sum(1 for u in unmanaged_all if normalize_agent_id(u.get("agent") or "agy") == req_agent)
        other_unmanaged = max(0, total_unmanaged - cur_unmanaged)

        cached_map = self._cached_accounts_by_agent or {}
        ag_parts: list[str] = []
        min_rem_by_ag: dict[str, int | float] = {}
        active_label = ""
        bottleneck_pct: int | float | None = None

        all_ag_accounts: dict[str, list[dict[str, Any]]] = {}
        for key, lbl in (("agy", "AGY"), ("codex", "Codex"), ("claude", "Claude"), ("copilot", "Copilot")):
            raw_list = cached_map.get(key)
            hybrid_list = self._merge_hybrid_accounts(raw_list, cfg, key, provider.name)
            enr_list = self._enrich_accounts(hybrid_list, cfg, key)
            all_ag_accounts[key] = enr_list
            cnt = len(enr_list)
            act = next((a for a in enr_list if a.get("active")), None)
            rem_num: int | float | None = None
            rem_txt: str | None = None
            if act:
                vals = [
                    float(w["remaining"])
                    for w in (act.get("windows") or [])
                    if isinstance(w.get("remaining"), (int, float))
                ]
                if vals:
                    min_v = min(vals)
                    rem_num = _format_quota_pct_num(min_v)
                    rem_txt = _format_quota_pct_str(min_v)
                    min_rem_by_ag[key] = rem_num
            if cnt > 0:
                ag_parts.append(f"{lbl} {rem_txt}%" if rem_txt is not None else f"{lbl} {cnt}号")
            if key == req_agent and act:
                active_label = str(act.get("alias") or "").strip() or str(act.get("user") or "")
                bottleneck_pct = rem_num

        if bottleneck_pct is None and min_rem_by_ag:
            bottleneck_pct = min(min_rem_by_ag.values())

        if not getattr(self, "_bg_started", False) and time.time() >= getattr(self, "_next_auto_quota_check_at", 0.0):
            self._next_auto_quota_check_at = time.time() + 30.0
            enr_cur = all_ag_accounts.get(req_agent) or self._enrich_accounts(
                self._merge_hybrid_accounts(cached_map.get(req_agent), cfg, req_agent, provider.name),
                cfg,
                req_agent,
            )
            self._maybe_auto_refresh_quota(cfg, req_agent, provider, enr_cur, all_agents_accounts=all_ag_accounts)

        tip_chunks = list(ag_parts)
        if other_unmanaged > 0:
            tip_chunks.append(f"其他工具未纳管 {other_unmanaged}")
        multi_tip = (" · " + " · ".join(tip_chunks)) if tip_chunks else ""

        return {
            "ok": True,
            "managed": managed_total,
            "unmanaged": cur_unmanaged,
            "other_unmanaged": other_unmanaged,
            "active_agent": req_agent,
            "bottleneck_pct": bottleneck_pct,
            "active_account_label": active_label,
            "multi_agent_tooltip": multi_tip,
            "busy": bool(self._busy),
        }

    def get_badge_response_cached(
        self,
        *,
        req_agent: str = "agy",
        if_none_match: str | None = None,
    ) -> tuple[int, str, bytes]:
        ag_norm = normalize_agent_id(req_agent)
        mono_now = time.monotonic()
        if (mono_now - getattr(self, "_last_badge_bg_tick_mono", 0.0)) >= 60.0:
            self._last_badge_bg_tick_mono = mono_now
            self._schedule_background_swr(interactive_ui=False)
            self._run_auto_quota_tick(fallback_agent=getattr(self, "_last_ui_agent", ag_norm))
        ver_tuple = self._compute_status_ver_tuple(ag_norm, True, for_badge=True)
        with self._resp_cache_lock:
            hit = self._badge_resp_cache.get(ag_norm)
        if hit is not None and hit[0] == ver_tuple:
            _, etag, raw_bytes = hit
            if if_none_match and if_none_match == etag:
                return int(HTTPStatus.NOT_MODIFIED), etag, b""
            return 200, etag, raw_bytes

        summary = self.get_badge_summary(ag_norm)
        raw_bytes = json.dumps(summary, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        etag = '"' + hashlib.sha1(raw_bytes).hexdigest()[:16] + '"'
        ver_after = self._compute_status_ver_tuple(ag_norm, True, for_badge=True)
        if ver_after == ver_tuple:
            with self._resp_cache_lock:
                self._badge_resp_cache[ag_norm] = (ver_tuple, etag, raw_bytes)
        if if_none_match and if_none_match == etag:
            return int(HTTPStatus.NOT_MODIFIED), etag, b""
        return 200, etag, raw_bytes

    def update_config(self, body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        if not isinstance(body.get("ai_access"), dict):
            return self._apply_config_patch(body, {})
        before: dict[str, Any] = {}
        with self._ai_master_lock:
            code, res = self._apply_config_patch(body, before)
        after = self._current_ai_access()
        # 放行会真实投递并可能短暂等待目标空闲，放在锁外，不挡住总开关关闭
        if before.get("require_first_send_confirm") and not after["require_first_send_confirm"]:
            released = self.ai_gateway.release_pending_confirms()
            if released:
                res["released_confirms"] = released
                self._bump_state_rev()
        cfg_out = res.get("config")
        if isinstance(cfg_out, dict) and isinstance(cfg_out.get("ai_access"), dict):
            cfg_out["ai_access"] = {**cfg_out["ai_access"], **self._ai_master_view(after)}
        return code, res

    def _apply_config_patch(self, body: dict[str, Any], ai_before: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        """写入配置并同步运行态；ai_before 会被填入改动前的 AI 接入设置，供调用方比较。"""
        changes: list[str] = []
        invalidate_accounts = False

        def _mutator(cfg: dict[str, Any]) -> None:
            nonlocal invalidate_accounts
            if isinstance(body.get("theme"), str) and body["theme"] in ("light", "dark"):
                cfg["theme"] = body["theme"]
                changes.append(f"界面主题 → {'冰川浅蓝' if body['theme'] == 'dark' else '纯净浅灰'}")

            if isinstance(body.get("provider_mode"), str) and body["provider_mode"] in ("auto", "magpie", "native"):
                cfg["provider_mode"] = body["provider_mode"]
                self.preferred_provider = None if body["provider_mode"] == "auto" else body["provider_mode"]
                invalidate_accounts = True
                changes.append(f"切换引擎 → {body['provider_mode']}")

            if isinstance(body.get("update_channel"), str) and body["update_channel"] in ("stable", "beta"):
                cfg["update_channel"] = body["update_channel"]
                changes.append(f"更新通道 → {'Beta 预发布' if body['update_channel'] == 'beta' else '正式版'}")

            if isinstance(body.get("default_preset_id"), str):
                cfg["default_preset_id"] = body["default_preset_id"]
                preset = ui_config.find_preset(cfg["default_preset_id"], cfg)
                changes.append(f"默认恢复命令 → {preset['name']}")

            if isinstance(body.get("switch_policy"), dict):
                sp = body["switch_policy"]
                for key in ("strategy", "dimension", "low_quota_threshold"):
                    if key in sp:
                        cfg["switch_policy"][key] = sp[key]
                if "auto_switch_enabled" in sp:
                    cfg["switch_policy"]["auto_switch_enabled"] = bool(sp["auto_switch_enabled"])
                if "auto_switch_cooldown_sec" in sp:
                    try:
                        cfg["switch_policy"]["auto_switch_cooldown_sec"] = max(60, min(3600, int(sp["auto_switch_cooldown_sec"])))
                    except (TypeError, ValueError):
                        pass
                if "auto_switch_max_defer_sec" in sp:
                    try:
                        cfg["switch_policy"]["auto_switch_max_defer_sec"] = max(60, min(3600, int(sp["auto_switch_max_defer_sec"])))
                    except (TypeError, ValueError):
                        pass
                if "auto_switch_hard_floor_pct" in sp:
                    try:
                        cfg["switch_policy"]["auto_switch_hard_floor_pct"] = round(max(0.5, min(5.0, float(sp["auto_switch_hard_floor_pct"]))), 2)
                    except (TypeError, ValueError):
                        pass
                if "quota_auto_refresh_minutes" in sp:
                    cfg["switch_policy"]["quota_auto_refresh_minutes"] = ui_config._safe_quota_refresh_minutes(
                        sp["quota_auto_refresh_minutes"], 30
                    )
                if "auto_continue_interrupted" in sp:
                    cfg["switch_policy"]["auto_continue_interrupted"] = bool(sp["auto_continue_interrupted"])
                cfg["switch_policy"]["wild_policy"] = "block"
                changes.append("已更新智能切号策略")

            if isinstance(body.get("add_preset"), dict):
                norm = ui_config._normalize_preset(body["add_preset"])
                cfg["custom_presets"] = [p for p in cfg["custom_presets"] if p["id"] != norm["id"]]
                cfg["custom_presets"].append(norm)
                changes.append(f"新增预设「{norm['name']}」")

            if isinstance(body.get("delete_preset_id"), str):
                pid = body["delete_preset_id"]
                cfg["custom_presets"] = [p for p in cfg["custom_presets"] if p["id"] != pid]
                if cfg["default_preset_id"] == pid:
                    cfg["default_preset_id"] = "preserve-original"
                changes.append(f"删除自定义预设 {pid}")

            if isinstance(body.get("account_meta_patch"), dict):
                patch = body["account_meta_patch"]
                user = str(patch.get("user") or "")
                if user:
                    patch_ag = normalize_agent_id(patch.get("agent") or "agy")
                    meta_key = f"{patch_ag}:{user}"
                    cur = cfg["account_meta"].setdefault(meta_key, {})
                    # 迁移旧版 agy 无前缀键中的已有字段
                    if patch_ag == "agy" and isinstance(cfg["account_meta"].get(user), dict):
                        for k_old, v_old in cfg["account_meta"][user].items():
                            cur.setdefault(k_old, v_old)
                    for field in ("alias", "tier", "enabled", "priority", "auto_refresh"):
                        if field in patch:
                            if field == "auto_refresh":
                                cur[field] = "force" if patch[field] == "force" else bool(patch[field])
                            else:
                                cur[field] = patch[field]
                    changes.append(f"更新账号备注/状态 {user} ({patch_ag})")

            if isinstance(body.get("ai_access"), dict):
                patch_ai = body["ai_access"]
                cur_ai = ui_config.normalize_ai_access(cfg.get("ai_access"))
                ai_before.update(cur_ai)
                mode_labels = {
                    "off": "关闭",
                    "read_only": "只读观测",
                    "same_project_send": "同项目受保护发送",
                    "all_agent_bus": "跨项目全互通",
                }
                req_mode = ui_config.normalize_ai_mode(patch_ai.get("mode"), fallback="")
                if req_mode:
                    cur_ai["mode"] = req_mode
                    if req_mode != "off":
                        cur_ai["last_active_mode"] = req_mode
                    changes.append(f"AI 接入 → {mode_labels[req_mode]}")
                # 确认只有一个开关；旧字段名单独传入时等同于改它
                confirm_key = next((k for k in ("require_first_send_confirm", "external_require_confirm") if k in patch_ai), "")
                if confirm_key:
                    need_confirm = bool(patch_ai[confirm_key])
                    cur_ai["require_first_send_confirm"] = cur_ai["external_require_confirm"] = need_confirm
                    changes.append(f"首次发送确认 → {'开' if need_confirm else '关'}")
                if "flash_on_send" in patch_ai:
                    cur_ai["flash_on_send"] = bool(patch_ai["flash_on_send"])
                    changes.append(f"发送闪烁提示 → {'开' if cur_ai['flash_on_send'] else '关'}")
                if "blocked_projects" in patch_ai and isinstance(patch_ai["blocked_projects"], list):
                    cleaned_bp: list[str] = []
                    for bp_it in patch_ai["blocked_projects"]:
                        bp_s = str(bp_it or "").strip()
                        if bp_s and bp_s not in cleaned_bp and len(cleaned_bp) < 128:
                            cleaned_bp.append(bp_s[:120])
                    cur_ai["blocked_projects"] = cleaned_bp
                    changes.append(f"AI 通信屏蔽项目（{len(cleaned_bp)} 个）")
                if "max_hops" in patch_ai and not isinstance(patch_ai["max_hops"], bool):
                    try:
                        cur_ai["max_hops"] = max(1, min(10, int(patch_ai["max_hops"])))
                        changes.append(f"AI 连续对话上限 → {cur_ai['max_hops']} 跳")
                    except (TypeError, ValueError):
                        pass
                if "gemini_app_max_concurrent" in patch_ai and not isinstance(patch_ai["gemini_app_max_concurrent"], bool):
                    try:
                        cur_ai["gemini_app_max_concurrent"] = max(1, min(8, int(patch_ai["gemini_app_max_concurrent"])))
                        changes.append(f"Gemini.app 同时任务数 → {cur_ai['gemini_app_max_concurrent']}")
                    except (TypeError, ValueError):
                        pass
                if "gemini_app_auto_gc" in patch_ai:
                    cur_ai["gemini_app_auto_gc"] = patch_ai["gemini_app_auto_gc"] is True
                    changes.append(f"自动清理 Gemini.app 临时对话 → {'开' if cur_ai['gemini_app_auto_gc'] else '关'}")
                if "external_allowed_projects" in patch_ai and isinstance(patch_ai["external_allowed_projects"], list):
                    cleaned_ext = ui_config._normalize_clean_str_list(patch_ai["external_allowed_projects"], max_items=128)
                    cur_ai["external_allowed_projects"] = cleaned_ext
                    changes.append(f"外部允许项目（{len(cleaned_ext)} 个）")
                if "external_allow_danger_targets" in patch_ai:
                    cur_ai["external_allow_danger_targets"] = bool(patch_ai["external_allow_danger_targets"])
                    changes.append(f"允许外部发往高危终端 → {'开' if cur_ai['external_allow_danger_targets'] else '关'}")
                if "bridge_enabled" in patch_ai:
                    cur_ai["bridge_enabled"] = bool(patch_ai["bridge_enabled"])
                    changes.append(f"本地文件夹桥接 → {'开' if cur_ai['bridge_enabled'] else '关'}")
                if "bridge_dir" in patch_ai and isinstance(patch_ai["bridge_dir"], str):
                    raw_bd = patch_ai["bridge_dir"].strip()
                    if raw_bd:
                        norm_bd = ui_config.normalize_bridge_dir(raw_bd)
                        if norm_bd:
                            cur_ai["bridge_dir"] = norm_bd
                            changes.append("更新本地桥接目录")
                    else:
                        cur_ai["bridge_dir"] = ""
                        cur_ai["bridge_enabled"] = False
                        changes.append("清空本地桥接目录并关闭桥接")
                # 切到「关闭」档位时自动停掉本地桥接开关（保留目录路径不丢），杜绝权限关闭与通道绿灯分裂
                if "mode" in patch_ai and cur_ai.get("mode") == "off" and cur_ai.get("bridge_enabled"):
                    cur_ai["bridge_enabled"] = False
                    changes.append("随档位关闭已自动暂停本地文件夹桥接")
                if "tunnel_mode" in patch_ai and str(patch_ai["tunnel_mode"]) in ("quick", "named"):
                    cur_ai["tunnel_mode"] = str(patch_ai["tunnel_mode"])
                if "tunnel_custom_domain" in patch_ai and isinstance(patch_ai["tunnel_custom_domain"], str):
                    cur_ai["tunnel_custom_domain"] = ui_config._normalize_https_origin(patch_ai["tunnel_custom_domain"])
                # ai_token 只能由服务端生成，不接受页面传入
                cfg["ai_access"] = cur_ai

            if isinstance(body.get("session_override_patch"), dict):
                patch = body["session_override_patch"]
                cid = patch.get("conversation_id")
                cwd = patch.get("cwd")
                key = str(cid) if cid else (f"cwd:{cwd}" if cwd else "")
                if key:
                    cur = cfg["conversation_overrides"].setdefault(key, {})
                    if "note" in patch:
                        cur["note"] = str(patch["note"] or "").strip()[:40]
                    if "override_preset_id" in patch:
                        cur["override_preset_id"] = str(patch["override_preset_id"] or "follow-default")
                    changes.append(f"更新终端配置 ({key[:12]})")

        saved = ui_config.update_ui_config_atomic(_mutator)
        if isinstance(body.get("ai_access"), dict):
            patch_ai_post = body["ai_access"]
            saved_ai = ui_config.normalize_ai_access(saved.get("ai_access"))
            if ui_config.normalize_ai_mode(patch_ai_post.get("mode"), fallback="") in ("off", "read_only"):
                self.ai_gateway.reset_send_grants("SEND_DISABLED", "用户关闭了 AI 发送权限，待确认消息已作废，未送出。")
            if "bridge_enabled" in patch_ai_post or "bridge_dir" in patch_ai_post or "mode" in patch_ai_post:
                try:
                    saved_bdir = str(saved_ai.get("bridge_dir") or "").strip()
                    if saved_ai.get("mode") != "off" and saved_ai.get("bridge_enabled") and saved_bdir:
                        self.folder_bridge.start(saved_bdir)
                    else:
                        self.folder_bridge.stop()
                        if saved_ai.get("mode") == "off" and self.gemini_tunnel.public_status().get("running"):
                            self.gemini_tunnel.stop_tunnel(keep_grants=True)
                except Exception:
                    pass
            # 总开关关闭会同时留下急停；从关闭改到可用档位时一并解除。档位本来就开着的手动急停不受影响
            if ai_before.get("mode") == "off" and saved_ai["mode"] != "off" and self.ai_gateway.bus.is_halted():
                self.on_ai_bus_halt_changed(False)
        if invalidate_accounts:
            self._invalidate_accounts_cache(drop_data=True)
            self._refresh_accounts_sync(saved)
        else:
            self._bump_state_rev()
        summary = "；".join(changes) if changes else "配置已保存"
        self._add_log("config", "info", "更新本地配置", summary)
        return 200, {"ok": True, "message": summary, "config": ui_config.sanitize_config_for_response(saved)}

    def update_web_access(self, body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        if body.get("rotate_key"):
            new_tok = self.rotate_token()
            return 200, {
                "ok": True,
                "new_token": new_tok,
                "local_url": f"http://127.0.0.1:{self.bound_port}/#token={new_tok}",
                "message": "已生成新的访问 Key，当前页面将自动切换至新令牌。",
            }
        new_port: int | None = None
        if "port" in body:
            try:
                p = int(body["port"])
                if not (1024 <= p <= 65535):
                    return 400, {"ok": False, "error": "端口必须在 1024 ~ 65535 之间。"}
                new_port = p
            except (TypeError, ValueError):
                return 400, {"ok": False, "error": "端口号格式无效。"}
        new_mode = body.get("mode") if body.get("mode") in ("off", "local", "lan") else None

        def _mut_wa(cfg: dict[str, Any]) -> None:
            if new_mode is not None:
                cfg["web_access"]["mode"] = new_mode
            if new_port is not None:
                cfg["web_access"]["port"] = new_port

        saved = ui_config.update_ui_config_atomic(_mut_wa)
        wa = saved["web_access"]
        want_host = "0.0.0.0" if wa["mode"] == "lan" else "127.0.0.1"
        want_port = int(wa.get("port") or 19527)
        need_rebind = (want_host != self.bound_host) or (want_port != self.bound_port)
        rebound = False
        if need_rebind and callable(self._rebind_callback):
            cb = self._rebind_callback
            threading.Timer(0.12, cb, args=(want_host, want_port)).start()
            rebound = True
        if rebound:
            self._add_log("config", "ok", "更新浏览器访问设置", f"模式={wa['mode']}，已自动重新监听 {want_host}:{want_port}")
            msg = f"已立即生效：监听 {want_host}:{want_port}（模式：{wa['mode']}）"
        else:
            self._add_log("config", "info", "更新浏览器访问设置", f"模式={wa['mode']}，端口={wa['port']}")
            msg = f"已保存（模式：{wa['mode']}，端口：{wa['port']}）。"
            if need_rebind:
                msg += "若修改了端口或局域网绑定，重启 agy-keep ui 后生效。"
        return 200, {
            "ok": True,
            "web_access": wa,
            "rebound": rebound,
            "message": msg,
        }

    def pause_instances(
        self,
        wrap_pid: int | None = None,
        agent: str | None = None,
        *,
        force: bool = False,
    ) -> tuple[int, dict[str, Any]]:
        if not self._op_lock.acquire(blocking=False):
            return 409, {"ok": False, "error": "当前已有切号或暂停操作正在进行，请稍候。"}
        self._busy = True
        t0 = time.time()
        try:
            if wrap_pid:
                wpid_i = int(wrap_pid)
                live_all = engine.load_live_instances(cleanup_stale=True, agent=None)
                target_inst = next((i for i in live_all if int(i.get("wrap_pid") or 0) == wpid_i), None)
                if target_inst is not None and engine.is_window_closed_instance(target_inst):
                    return 409, {"ok": False, "code": "WINDOW_CLOSED", "error": f"终端 PID={wrap_pid} 的原窗口已关闭，无法执行暂停操作。"}
                if target_inst and normalize_agent_id(target_inst.get("agent") or "agy") == "agy":
                    scan_one = self._scan_agent_inflight_work("agy", instances=[target_inst], bypass_cache=True)
                    blockers_one = [x for x in scan_one if x["blocking_busy"]]
                    if blockers_one and not force:
                        return 409, {
                            "ok": False,
                            "code": "INFLIGHT_WORK_ACTIVE",
                            "busy_terminals": [
                                {"wrap_pid": x["wrap_pid"], "keep_id": x["keep_id"], "label": x["label"], "project": x["project"], "summary_text": x["summary_text"], "has_side_effect": x["has_side_effect"]}
                                for x in blockers_one
                            ],
                            "error": f"终端 {blockers_one[0]['label']} 有正在进行的任务（{blockers_one[0]['summary_text']}），确认中断请传 force=true。",
                        }
                    base_g = int(engine.read_switch_state("agy").get("generation") or 0)
                    engine.capture_terminal_interrupted_work(
                        target_inst,
                        paused_gen=base_g,
                        source="server_pre_pause_single",
                        inflight_override=scan_one[0]["inflight"] if scan_one else None,
                    )
                inst = engine.pause_single_instance(wpid_i)
                ms = int((time.time() - t0) * 1000)
                if not inst:
                    return 404, {"ok": False, "error": f"未找到受管终端 PID={wrap_pid}"}
                if engine.is_window_closed_instance(inst):
                    return 409, {"ok": False, "code": "WINDOW_CLOSED", "error": f"终端 PID={wrap_pid} 的原窗口已关闭，无法执行暂停操作。"}
                if inst.get("state") != "paused":
                    return 504, {"ok": False, "error": f"暂停终端 PID={wrap_pid} 超时（当前状态：{inst.get('state')}）"}
                self._add_log("terminal", "info", "暂停单个终端", f"已暂停 wrap_pid={wrap_pid}", duration_ms=ms, sessions=self._build_log_sessions([inst]))
                return 200, {"ok": True, "message": f"已暂停终端 {wrap_pid}。"}

            norm_ag_p = normalize_agent_id(agent) if agent else "agy"
            if not force and (agent is None or norm_ag_p == "agy"):
                scan_p = self._scan_agent_inflight_work("agy", bypass_cache=True)
                blockers_p = [x for x in scan_p if x["blocking_busy"]]
                if blockers_p:
                    names_p = "、".join(f"{x['label']}({x['summary_text'] or '正在处理任务'})" for x in blockers_p[:4])
                    return 409, {
                        "ok": False,
                        "code": "INFLIGHT_WORK_ACTIVE",
                        "busy_terminals": [
                            {"wrap_pid": x["wrap_pid"], "keep_id": x["keep_id"], "label": x["label"], "project": x["project"], "summary_text": x["summary_text"], "has_side_effect": x["has_side_effect"]}
                            for x in blockers_p
                        ],
                        "error": f"有 {len(blockers_p)} 个 AGY 终端有正在进行的任务（{names_p}），如需强制暂停请确认。",
                    }

            try:
                _, instances = engine.pause_all_instances(agent=agent, pre_record_inflight=True, strict_snapshot=(not force))
            except engine.SnapshotWriteError as exc_sn:
                self._add_log("terminal", "error", "暂停终端中止（中断快照写入失败）", str(exc_sn))
                return 500, {"ok": False, "error": str(exc_sn)}
            not_paused = [
                i for i in instances
                if not engine.is_window_closed_instance(i) and i.get("state") not in ("paused",)
            ]
            ms = int((time.time() - t0) * 1000)
            scope_lbl = get_adapter(agent).short_label if agent else "全部"
            if not_paused:
                self._add_log("terminal", "warn", f"暂停{scope_lbl}受管终端部分未就绪", f"{len(not_paused)}/{len(instances)} 个终端未能在超时内进入 paused 状态。", duration_ms=ms, sessions=self._build_log_sessions(instances))
                return 504, {"ok": False, "paused_count": len(instances) - len(not_paused), "error": f"有 {len(not_paused)} 个{scope_lbl}终端未能在时限内完成暂停，请检查终端状态后重试。"}
            self._add_log("terminal", "info", f"暂停{scope_lbl}受管终端", f"已暂停 {len(instances)} 个终端并写入恢复快照。", duration_ms=ms, sessions=self._build_log_sessions(instances))
            return 200, {"ok": True, "paused_count": len(instances), "message": f"已暂停 {len(instances)} 个{scope_lbl}受管终端并备份恢复快照。"}
        finally:
            self._invalidate_procs_cache()
            self._busy = False
            self._op_lock.release()

    def resume_instances(self, wrap_pid: int | None = None, agent: str | None = None) -> tuple[int, dict[str, Any]]:
        if not self._op_lock.acquire(blocking=False):
            return 409, {"ok": False, "error": "当前有操作正在进行，请稍候。"}
        self._busy = True
        t0 = time.time()
        try:
            if wrap_pid:
                wpid_i = int(wrap_pid)
                live_r = engine.load_live_instances(cleanup_stale=False, refresh_cid=False, agent=None)
                hit_r = next((i for i in live_r if int(i.get("wrap_pid") or 0) == wpid_i), None)
                if hit_r is not None and engine.is_window_closed_instance(hit_r):
                    return 409, {"ok": False, "code": "WINDOW_CLOSED", "error": f"终端 PID={wrap_pid} 的原窗口已关闭，无法唤醒恢复。"}
                ok = engine.wake_single_instance(wpid_i)
                ms = int((time.time() - t0) * 1000)
                if not ok:
                    return 404, {"ok": False, "error": f"未找到受管终端 PID={wrap_pid}"}
                self._add_log("terminal", "ok", "恢复单个终端", f"已唤醒 wrap_pid={wrap_pid}", duration_ms=ms)
                return 200, {"ok": True, "message": f"已唤醒终端 {wrap_pid} 原位恢复。"}

            instances = engine.wake_all_instances(reason="ui_resume", agent=agent)
            ms = int((time.time() - t0) * 1000)
            scope_lbl = get_adapter(agent).short_label if agent else "全部"
            self._add_log("terminal", "ok", f"恢复{scope_lbl}受管终端", f"已向 {len(instances)} 个终端发送恢复信号。", duration_ms=ms, sessions=self._build_log_sessions(instances))
            return 200, {"ok": True, "resumed_count": len(instances), "message": f"已向 {len(instances)} 个{scope_lbl}受管终端发送恢复信号。"}
        finally:
            self._invalidate_procs_cache()
            self._busy = False
            self._op_lock.release()

    def restart_instances(
        self,
        wrap_pids: list[int] | None = None,
        agent: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        """无损重启受管终端（先暂停 SIGUSR1 落盘会话 → 再唤醒 SIGUSR2 原位重拉），支持默认全部或勾选部分重启。"""
        if not self._op_lock.acquire(blocking=False):
            return 409, {"ok": False, "error": "当前有切号或终端操作正在进行，请稍候。"}
        self._busy = True
        t0 = time.time()
        try:
            clean_pids: list[int] = []
            for p in (wrap_pids or []):
                try:
                    n = int(p)
                    if n > 1 and n not in clean_pids:
                        clean_pids.append(n)
                except (TypeError, ValueError):
                    continue

            if wrap_pids is not None:
                if not clean_pids:
                    return 400, {"ok": False, "error": "所选终端 PID 无效，未执行重启。"}
                live_rs = engine.load_live_instances(cleanup_stale=False, refresh_cid=False, agent=None)
                by_wp_rs = {int(i.get("wrap_pid") or 0): i for i in live_rs}
                operable_pids = [p for p in clean_pids if not engine.is_window_closed_instance(by_wp_rs.get(p))]
                if not operable_pids:
                    return 409, {"ok": False, "code": "WINDOW_CLOSED", "error": "所选终端的原窗口已关闭，无法无损重启。"}
                restarted = 0
                restarted_insts: list[dict[str, Any]] = []
                for pid in operable_pids:
                    inst = engine.pause_single_instance(pid)
                    if inst and not engine.is_window_closed_instance(inst) and inst.get("state") == "paused":
                        restarted_insts.append(inst)
                        if engine.wake_single_instance(pid):
                            restarted += 1
                ms = int((time.time() - t0) * 1000)
                self._add_log(
                    "terminal",
                    "ok" if restarted else "warn",
                    f"重启所选受管终端 ({restarted}/{len(clean_pids)})",
                    f"已完成暂停并原位恢复 {restarted} 个终端（载入最新凭据与认证状态）。",
                    duration_ms=ms,
                    sessions=self._build_log_sessions(restarted_insts),
                )
                return 200, {
                    "ok": restarted > 0,
                    "restarted_count": restarted,
                    "message": f"已无损重启 {restarted} 个受管终端（上下文已原位保留）。",
                }

            try:
                _, paused_list = engine.pause_all_instances(agent=agent)
            except engine.SnapshotWriteError:
                raise
            except Exception as exc_pa:
                # 若已在 pause_all_instances 中进入 draining，异常退出前强制回滚唤醒，防止终端永久挂起
                check_agents = (normalize_agent_id(agent),) if agent else AGENT_ORDER
                if any(str(engine.read_switch_state(a).get("state") or "") == "draining" for a in check_agents):
                    try:
                        engine.wake_all_instances(reason="ui_restart_rollback", agent=agent)
                    except Exception as exc_rb:
                        self._add_log("terminal", "error", "全部重启异常回滚失败", f"暂停异常：{exc_pa}；回滚异常：{exc_rb}")
                raise
            paused_only_pids = {
                int(i.get("wrap_pid") or 0)
                for i in paused_list
                if not engine.is_window_closed_instance(i) and i.get("state") == "paused" and int(i.get("wrap_pid") or 0) > 1
            }
            # 无论是否全部暂停成功，始终执行 wake_all_instances 将 draining 复位为 idle（防迟到暂停终端永久挂起）
            woke_all = engine.wake_all_instances(
                reason="ui_restart" if paused_only_pids else "ui_restart_rollback",
                agent=agent,
            )
            woke_list = [i for i in woke_all if int(i.get("wrap_pid") or 0) in paused_only_pids]
            ms = int((time.time() - t0) * 1000)
            scope_lbl = get_adapter(agent).short_label if agent else "全部"
            cnt = len(woke_list)
            ok_all = cnt > 0 or not paused_list
            self._add_log(
                "terminal",
                "ok" if ok_all else "warn",
                f"重启{scope_lbl}受管终端",
                f"已先暂停再原位恢复 {cnt} 个终端（载入最新凭据与认证状态）。" if ok_all else f"有 {len(paused_list)} 个终端未完成暂停或唤醒，实际重启 0 个。",
                duration_ms=ms,
                sessions=self._build_log_sessions(woke_list or paused_list),
            )
            return (200 if ok_all else 504), {
                "ok": ok_all,
                "restarted_count": cnt,
                "message": (
                    f"已无损重启 {cnt} 个{scope_lbl}受管终端（上下文已原位保留）。"
                    if ok_all
                    else f"未能完成{scope_lbl}受管终端无损重启（成功唤醒 0/{len(paused_list)}）。"
                ),
            }
        finally:
            self._invalidate_procs_cache()
            self._busy = False
            self._op_lock.release()

    def snapshot(self) -> tuple[int, dict[str, Any]]:
        instances = engine.load_live_instances(cleanup_stale=True, refresh_cid=True, agent=None)
        path = engine.write_snapshot(instances)
        content = path.read_text(encoding="utf-8")
        self._add_log("terminal", "info", "刷新恢复快照", f"已写入 {len(instances)} 个终端恢复命令至 {path}", sessions=self._build_log_sessions(instances))
        return 200, {"ok": True, "path": str(path), "content": content}

    @staticmethod
    def _is_codex_using_magpie_gateway() -> bool:
        """只读检测 ~/.codex/config.toml 当前是否使用 Magpie 本机网关（model_provider == 'magpie'）。"""
        try:
            import tomllib
            cfg_path = Path.home() / ".codex" / "config.toml"
            if not cfg_path.is_file():
                return False
            doc = tomllib.loads(cfg_path.read_text(encoding="utf-8", errors="replace"))
            return str(doc.get("model_provider") or "").strip().lower() == "magpie"
        except Exception:
            return False

    def _verify_switch_recovery(
        self,
        *,
        ag: str,
        target: str,
        expected_gen: int,
        paused_instances: list[dict[str, Any]],
        interrupted_by_wrap: dict[int, dict[str, Any]],
        resumed_at: float,
        timeout_sec: float = 30.0,
        poll_interval_sec: float = 1.0,
        is_rollback: bool = False,
    ) -> dict[str, Any]:
        """切号/升级恢复后两级核验：
        1) 进程恢复：每个参与暂停的受管 wrap_pid 回到 running、child_pid 存活且保留原 conversation_id；
        2) 续跑开工：对被中断且无草稿的终端，核实恢复后会话产生新写入或进入 RUNNING；
           若发现旧 wrap 未触发热重载导致 dispatched_gen==0，在确认安全空闲后走 ai_gateway 补发一次脱敏续跑；
           超期仍恢复失败或续跑未开工，记 warn/error 日志并推送桌面通知，绝不静默假装成功。"""
        from .adapters import agy as agy_mod

        norm_ag = normalize_agent_id(ag)
        expected_map: dict[int, dict[str, Any]] = {
            int(i["wrap_pid"]): dict(i)
            for i in (paused_instances or [])
            if int(i.get("wrap_pid") or 0) > 1
        }
        effective_interrupted: dict[int, dict[str, Any]] = {
            int(wp): dict(snap)
            for wp, snap in (interrupted_by_wrap or {}).items()
            if isinstance(snap, dict)
        }
        expected_paused_gen = int(expected_gen) - 1
        # 补读磁盘快照：捕获子进程退出后 wrap_post_exit 新发现的额度中断快照，确保没接上时绝不漏提醒
        for wpid, old_inst in expected_map.items():
            if wpid in effective_interrupted:
                continue
            disk_snap = engine.read_interrupted_work(wpid)
            if not isinstance(disk_snap, dict):
                continue
            old_cid_chk = str(old_inst.get("last_conversation_id") or "").strip()
            snap_cid = str(disk_snap.get("conversation_id") or "").strip()
            if old_cid_chk and snap_cid != old_cid_chk:
                continue
            raw_pgen = disk_snap.get("paused_gen")
            if raw_pgen is None or int(raw_pgen) != expected_paused_gen:
                continue
            if bool((disk_snap.get("inflight") or {}).get("needs_resume")):
                effective_interrupted[wpid] = dict(disk_snap)

        need_resume_wraps: set[int] = {
            wp
            for wp, snap in effective_interrupted.items()
            if bool((snap.get("inflight") or {}).get("needs_resume"))
            and not bool(snap.get("had_user_draft"))
        }
        draft_skipped_wraps: set[int] = {
            wp
            for wp, snap in effective_interrupted.items()
            if bool((snap.get("inflight") or {}).get("needs_resume"))
            and bool(snap.get("had_user_draft"))
        }
        verified_running: set[int] = set()
        verified_continued: set[int] = set()
        fallback_sent_wraps: set[int] = set()

        deadline = time.time() + max(0.5, float(timeout_sec))
        while True:
            live_now = engine.load_live_instances(cleanup_stale=False, agent=norm_ag)
            live_by_wrap = {int(i.get("wrap_pid") or 0): i for i in live_now if int(i.get("wrap_pid") or 0) > 1}

            for wpid, old_inst in expected_map.items():
                cur = live_by_wrap.get(wpid)
                old_cid = str(old_inst.get("last_conversation_id") or "").strip()
                if (
                    cur is not None
                    and cur.get("state") == "running"
                    and int(cur.get("child_pid") or 0) > 1
                    and engine.is_pid_alive(int(cur["child_pid"]))
                    and (not old_cid or str(cur.get("last_conversation_id") or "").strip() == old_cid)
                ):
                    verified_running.add(wpid)
                else:
                    verified_running.discard(wpid)

                if wpid not in need_resume_wraps or wpid in verified_continued or wpid not in verified_running:
                    continue

                snap_disk = engine.read_interrupted_work(wpid) or effective_interrupted.get(wpid) or {}
                cid = str(snap_disk.get("conversation_id") or old_cid or "").strip()
                disp_gen = int(snap_disk.get("dispatched_gen") or 0)
                pre_max_idx = int(snap_disk.get("pre_pause_max_step_idx") or (effective_interrupted.get(wpid) or {}).get("pre_pause_max_step_idx") or 0)
                nonce_m = str(snap_disk.get("continue_nonce") or (effective_interrupted.get(wpid) or {}).get("continue_nonce") or "").strip()
                batch_markers = tuple(m for m in (f"批次 #{int(expected_gen)}", nonce_m) if m)
                # 严格核实开工：必须出现 > pre_pause_max_step_idx 且带本批次标记的新 USER_INPUT(14)，且其后已出现模型/工具步(15/132)；
                # .db-wal 启动写入、SYSTEM_MESSAGE(101)、conversation_summaries 时间变化一律不算开工。
                started = False
                if cid and norm_ag == "agy":
                    started = agy_mod.verify_agy_continue_started(cid, pre_max_idx, batch_markers)
                if started:
                    verified_continued.add(wpid)
                    if isinstance(snap_disk, dict):
                        snap_disk["verified_started"] = True
                        if disp_gen == 0:
                            snap_disk["dispatched_gen"] = int(expected_gen)
                        try:
                            engine.write_interrupted_work(wpid, snap_disk)
                        except OSError:
                            pass
                    continue

                # 第三道保险：若旧 wrap 未触发 os.execv 重载（或快照写盘失败）导致快照尚未消费（dispatched_gen==0），
                # 在恢复满 6 秒后走现有 ai_gateway 安全总线（仍严格要求正面确认 IDLE 才发）补发一次脱敏续跑
                if (
                    disp_gen == 0
                    and wpid not in fallback_sent_wraps
                    and (time.time() - resumed_at) >= min(6.0, max(0.5, float(timeout_sec) * 0.35))
                    and cur is not None
                ):
                    fallback_sent_wraps.add(wpid)
                    try:
                        # 额度中断续跑：发出前先占账本，账本已有记录（含上次结果不明）绝不重发
                        if not engine.claim_quota_resume_slot(snap_disk, expected_gen):
                            if isinstance(snap_disk, dict):
                                snap_disk["skip_reason"] = "quota_already_dispatched"
                                snap_disk["dispatched_gen"] = int(expected_gen)
                                snap_disk["dispatched_via"] = "skipped_quota_dedup"
                                try:
                                    engine.write_interrupted_work(wpid, snap_disk)
                                except OSError:
                                    pass
                            continue
                        prompt_fb = engine.build_interrupted_continue_prompt(
                            snap_disk,
                            expected_gen,
                            is_rollback=is_rollback,
                        )
                        ok_fb, _, _, _ = self.ai_gateway._deliver_bus_doorbell_local(
                            cur,
                            prompt_fb.replace("\n", " "),
                        )
                        if ok_fb and isinstance(snap_disk, dict):
                            snap_disk["dispatched_gen"] = int(expected_gen)
                            snap_disk["dispatched_at"] = round(time.time(), 3)
                            snap_disk["dispatched_via"] = "server_bus_fallback"
                            try:
                                engine.write_interrupted_work(wpid, snap_disk)
                            except OSError:
                                pass
                    except Exception:
                        pass

            if len(verified_running) == len(expected_map) and verified_continued == need_resume_wraps:
                break
            if time.time() >= deadline:
                break
            time.sleep(max(0.05, float(poll_interval_sec)))

        failed_recover = [
            (f"#{old_inst.get('keep_id')}" if old_inst.get("keep_id") else f"PID {wpid}")
            for wpid, old_inst in expected_map.items()
            if wpid not in verified_running
        ]
        failed_continue = [
            (f"#{expected_map[wpid].get('keep_id')}" if expected_map.get(wpid, {}).get("keep_id") else f"PID {wpid}")
            for wpid in sorted(need_resume_wraps)
            if wpid not in verified_continued
        ]
        quota_not_resumed = [
            (f"#{expected_map[wpid].get('keep_id')}" if expected_map.get(wpid, {}).get("keep_id") else f"PID {wpid}")
            for wpid in sorted(need_resume_wraps)
            if int((effective_interrupted.get(wpid) or {}).get("quota_error_idx") or 0) > 0
            and (wpid not in verified_running or wpid not in verified_continued)
        ]
        report = {
            "agent": norm_ag,
            "target": target,
            "generation": int(expected_gen),
            "checked_at": round(time.time(), 3),
            "total": len(expected_map),
            "recovered": len(verified_running),
            "interrupted": len(need_resume_wraps) + len(draft_skipped_wraps),
            "continued_expected": len(need_resume_wraps),
            "continued_verified": len(verified_continued),
            "draft_skipped": len(draft_skipped_wraps),
            "failed_recover": failed_recover,
            "failed_continue": failed_continue,
            "quota_not_resumed": quota_not_resumed,
            "ok": not failed_recover and not failed_continue,
        }
        self._last_switch_recovery = report
        self._bump_state_rev()

        if failed_recover or failed_continue:
            parts_err: list[str] = []
            if failed_recover:
                parts_err.append(f"恢复失败 {len(failed_recover)} 个（{'、'.join(failed_recover[:6])}）")
            if failed_continue:
                parts_err.append(f"没有自动接上、需要手动继续 {len(failed_continue)} 个（{'、'.join(failed_continue[:6])}）")
            if quota_not_resumed:
                parts_err.append(f"其中额度中断终端未再重发，请手动继续：{'、'.join(quota_not_resumed[:6])}")
            detail_err = "；".join(parts_err)
            self._add_log(
                "switch",
                "error" if failed_recover else "warn",
                f"{get_adapter(norm_ag).short_label} 切号恢复核对告警",
                f"恢复 {len(verified_running)}/{len(expected_map)} 个终端；{detail_err}，请检查对应终端窗口。",
            )
            self._notify_desktop("ShellKeep 切号恢复告警", detail_err)
        elif need_resume_wraps:
            self._add_log(
                "switch",
                "ok",
                f"{get_adapter(norm_ag).short_label} 切号恢复核对通过",
                f"已核实全部 {len(verified_running)}/{len(expected_map)} 个终端恢复运行，且 {len(verified_continued)}/{len(need_resume_wraps)} 个被中断终端已开始续跑。",
            )
        return report

    def switch_account(
        self,
        target: str | None = None,
        auto_best: bool = False,
        agent: str = "agy",
        progress_id: str = "",
        busy_policy: str | None = None,
        _auto_triggered: bool = False,
        _allowed_valley_wraps: set[int] | None = None,
        _preserve_wait_since: float | None = None,
        _preserve_wait_deadline: float | None = None,
    ) -> tuple[int, dict[str, Any]]:
        """按 CLI 分池隔离切号：
        - `agy`（`hot_switch_without_restart=False`）：运行中进程会把旧账号写回覆盖凭据，因此走「预检未纳管 → 在途任务门禁 → 暂停前瞬时复查并落盘中断快照 → SIGUSR1 暂停 → 切凭据 → SIGUSR2 原位恢复 → 两级恢复核对」；
        - `claude` / `codex` 等（`hot_switch_without_restart=True`）：直接免退出原地热切凭据；
        - `busy_policy`（仅对 `hot_switch=False` 生效）：
          * 未传 / `"reject"`：默认安全模式，有阻塞在途任务时返回 409 + `busy_terminals`，绝不默默立即切；
          * `"wait"`：有阻塞任务时进入托管等待队列（每 5s 复查，保留原截止时间），无阻塞任务时立刻切号；
          * `"auto_safe"`：自动切号空闲进入，发信号前瞬时复查，若冒出新阻塞任务则退回延后队列；
          * `"auto_valley"`：自动切号命中低谷进入，暂停前复查仅放行 `_allowed_valley_wraps` 中已确认的无副作用/确定态/无草稿终端，出现其他阻塞项立即退回延后队列；
          * `"immediate"`：明确确认立即切，暂停前瞬时复查并落盘完整中断快照以便恢复后自动续跑。
        """
        ag = normalize_agent_id(agent)
        adapter = get_adapter(ag)
        hot_switch = bool(adapter.hot_switch_without_restart)
        eff_policy = str(busy_policy or "reject").strip().lower()
        if eff_policy not in ("reject", "wait", "immediate", "auto_safe", "auto_valley"):
            eff_policy = "reject"
        allowed_valley_set = {int(x) for x in (_allowed_valley_wraps or set()) if int(x) > 1}
        if not self._op_lock.acquire(blocking=False):
            return 409, {"ok": False, "busy_lock": True, "error": "已有切号操作正在执行中，请勿重复点击。"}
        succeeded = False
        paused_any = False
        wrote_switching_state = False
        base_gen = 0
        t0 = time.time()
        paused_at = 0.0
        steps: list[dict[str, Any]] = []
        prep_guard = ExitStack()  # 持有切号准备阶段的槽位锁，写入完成或任何中止路径都必须释放
        prepared: dict[str, Any] = {}
        pre_pause_interrupted: dict[int, dict[str, Any]] = {}
        prev_active_user = ""
        prev_active_is_native = False
        prev_active_acc: dict[str, Any] | None = None
        instances: list[dict[str, Any]] = []
        try:
            self._busy = True
            self._switch_window = True
            base_gen = int(engine.read_switch_state(ag).get("generation") or 0)
            lbl = adapter.short_label
            if hot_switch:
                self._progress_begin(progress_id, "switch", [
                    f"检查 {lbl} 终端与目标账号",
                    f"保持 {lbl} 终端在线免退出",
                    "无缝热切账号凭据",
                    "同步在线状态与配额",
                ])
            else:
                self._progress_begin(progress_id, "switch", [
                    f"检查 {lbl} 终端与正在进行的任务", f"暂停并捕获 {lbl} 会话", "切换账号凭据", f"原位恢复 {lbl} 终端",
                ])
            self._progress_mark(0, "running")
            cfg = ui_config.load_ui_config()
            provider = self._resolve_provider(cfg)
            if not provider.supports_direct_switch:
                return 400, {
                    "ok": False,
                    "error": "当前为无 Magpie 独立模式：请先点「仅暂停全部终端」，完成官方登录后再点「全部恢复」。",
                }

            # 1. 扫描当前 CLI 终端：仅当 hot_switch=False（如 agy）时才拦截未受管进程与检查在途任务；Claude / Codex 直接在线保持免退出热切
            instances = engine.load_live_instances(cleanup_stale=True, agent=ag)
            unmanaged = engine.get_unmanaged_processes(instances, agent=ag)
            if not hot_switch:
                if unmanaged:
                    time.sleep(1.2)
                    instances = engine.load_live_instances(cleanup_stale=True, agent=ag)
                    unmanaged = engine.get_unmanaged_processes(instances, agent=ag)
                if unmanaged:
                    block_desc = "、".join(
                        f"{u.get('project') or '未知项目'}(PID {u.get('pid')}{' · ' + str(u.get('tty')) if u.get('tty') else ''})"
                        for u in unmanaged[:4]
                    )
                    if len(unmanaged) > 4:
                        block_desc += f" 等 {len(unmanaged)} 个"
                    steps.append({"label": f"1. 预检 {adapter.short_label} 野生进程", "status": "error", "detail": f"发现 {len(unmanaged)} 个未受管 {adapter.bin_name} 进程（{block_desc}），已强制拦截"})
                    self._add_log(
                        "switch",
                        "warn",
                        f"{adapter.short_label} 切号预检拦截",
                        f"发现 {len(unmanaged)} 个未受管 {adapter.bin_name} 进程：{block_desc}",
                        steps=steps,
                    )
                    return 409, {
                        "ok": False,
                        "error": f"检测到 {len(unmanaged)} 个未通过 {adapter.wrap_cmd} 启动的 {adapter.bin_name} 进程，请先手动退出后再切号（其他 CLI 终端不受影响）。",
                        "unmanaged": unmanaged,
                    }
                # 1a. 在途任务预检（未传 busy_policy 默认 reject，绝不默默强切）
                if instances and eff_policy in ("reject", "wait"):
                    pre_scan = self._scan_agent_inflight_work(ag, instances=instances, bypass_cache=True)
                    pre_blockers = [x for x in pre_scan if x["blocking_busy"]]
                    if pre_blockers:
                        brief_busy = [
                            {
                                "wrap_pid": x["wrap_pid"],
                                "keep_id": x["keep_id"],
                                "label": x["label"],
                                "project": x["project"],
                                "summary_text": x["summary_text"],
                                "has_side_effect": x["has_side_effect"],
                            }
                            for x in pre_blockers
                        ]
                        names_b = "、".join(f"{x['label']}({x['summary_text'] or '正在处理任务'})" for x in brief_busy[:4])
                        if eff_policy == "wait":
                            if not hasattr(self, "_pending_manual_switch"):
                                self._pending_manual_switch = {}
                            max_wait_s = max(60.0, min(3600.0, float((cfg.get("switch_policy") or {}).get("auto_switch_max_defer_sec") or 900)))
                            now_w = time.time()
                            prev_q = self._pending_manual_switch.get(ag) if isinstance(self._pending_manual_switch.get(ag), dict) else None
                            eff_since = float(_preserve_wait_since) if _preserve_wait_since else (float(prev_q.get("since") or now_w) if prev_q else now_w)
                            eff_deadline = float(_preserve_wait_deadline) if _preserve_wait_deadline else (float(prev_q.get("deadline") or (eff_since + max_wait_s)) if prev_q else (now_w + max_wait_s))
                            if eff_deadline > 0 and now_w >= eff_deadline:
                                self._pending_manual_switch.pop(ag, None)
                                self._add_log("switch", "warn", f"等待切号超时已取消（{adapter.short_label}）", f"超过最长等待时限，仍有正在进行的任务（{names_b}）。")
                                self._notify_desktop("ShellKeep 等待切号超时", f"{names_b} 仍有正在进行的任务，请决定是否立即切号。")
                                return 408, {"ok": False, "code": "WAIT_TIMEOUT", "error": f"等待切号已超期，仍有正在进行的任务（{names_b}）。"}
                            self._pending_manual_switch[ag] = {
                                "kind": "switch",
                                "agent": ag,
                                "target": target,
                                "auto_best": bool(auto_best),
                                "since": eff_since,
                                "deadline": eff_deadline,
                                "next_check_at": now_w + 5.0,
                                "in_flight": False,
                                "busy_terminals": brief_busy,
                            }
                            self._add_log(
                                "switch",
                                "info",
                                f"已排队等待任务结束后切号（{adapter.short_label}）",
                                f"当前有 {len(brief_busy)} 个终端有正在进行的任务（{names_b}），将在任务结束后自动切至 {target or '最佳账号'}（最多等 {int(round(max_wait_s / 60))} 分钟）。",
                            )
                            self._bump_state_rev()
                            return 202, {
                                "ok": True,
                                "queued": True,
                                "agent": ag,
                                "target": target,
                                "busy_terminals": brief_busy,
                                "message": f"已进入等待队列：待 {len(brief_busy)} 个正在运行的终端（{names_b}）结束后自动切号。",
                            }
                        return 409, {
                            "ok": False,
                            "code": "INFLIGHT_WORK_ACTIVE",
                            "agent": ag,
                            "target": target,
                            "auto_best": bool(auto_best),
                            "busy_terminals": brief_busy,
                            "error": f"有 {len(brief_busy)} 个 {adapter.short_label} 终端有正在进行的任务（{names_b}），建议等任务结束再切号。",
                        }
                steps.append({"label": f"1. 预检 {adapter.short_label} 野生进程", "status": "ok", "detail": f"0 野生，{len(instances)} 个受管终端"})
                self._progress_mark(0, "ok", f"{len(instances)} 个受管终端")
            else:
                online_summary = f"{len(instances)} 个受管终端" + (f"、{len(unmanaged)} 个原生窗口" if unmanaged else "")
                steps.append({"label": f"1. 检查 {adapter.short_label} 终端与目标账号", "status": "ok", "detail": f"在线 {online_summary}（支持免退出无缝热切）"})
                self._progress_mark(0, "ok", f"在线 {online_summary}")

            if auto_best or not target:
                raw_accounts = _call_provider_list_accounts(provider, ag, passive=True)
                hybrid_accounts = self._merge_hybrid_accounts(raw_accounts, cfg, ag, provider.name)
                enriched_accounts = self._enrich_accounts(hybrid_accounts, cfg, ag)
                # 智能切号防脏数据严格状态机：
                # 1) 优先避开 10 分钟内刚切离的账号与缓存超 15 分钟的本地独立槽位；
                # 2) 凡选出的候选账号（Magpie 或本地四大平台槽位）缓存缺失或超 15 分钟，暂停终端前必须先实时刷新复核；
                # 3) 复核失败、余量未知或低于阈值一律加入 failed_verify_excl 排除并继续核验下一备选；
                # 4) 若复核后重新排序产生新榜首，必须继续循环核验新榜首；循环耗尽或超时仍无 verified_target 时强制 502 中止！
                now_pick = time.time()
                recent_excl = {
                    rk[len(ag) + 1 :]
                    for rk, rts in getattr(self, "_recently_switched_from", {}).items()
                    if rk.startswith(f"{ag}:") and (now_pick - rts) < 600.0
                }
                failed_verify_excl: set[str] = self._quarantined_users(ag)
                sp_pick = cfg.get("switch_policy") or {}
                low_thr_pick = float(int(sp_pick.get("low_quota_threshold") or 0))
                dim_pick = str(sp_pick.get("dimension") or "combined")
                max_verify_rounds = min(6, max(4, len(enriched_accounts) + 1))
                verify_deadline = time.monotonic() + 25.0
                verified_target: str | None = None

                for _verify_round in range(max_verify_rounds):
                    cand = self._select_recommended_account(
                        enriched_accounts,
                        cfg,
                        ag=ag,
                        exclude_users=(recent_excl | failed_verify_excl),
                        skip_stale_native=True,
                    ) or self._select_recommended_account(
                        enriched_accounts,
                        cfg,
                        ag=ag,
                        exclude_users=failed_verify_excl,
                    )
                    if not cand:
                        if failed_verify_excl:
                            return 502, {"ok": False, "error": f"实时复核 {adapter.short_label} 备选账号额度失败或无可用余量，已安全中止智能切号。"}
                        return 400, {"ok": False, "error": f"未找到可切换的其他 {adapter.short_label} 启用账号。"}
                    picked_acc = next((a for a in enriched_accounts if a.get("user") == cand), None)
                    if not picked_acc or ag in ("kimi", "deepseek", "pi"):
                        verified_target = cand
                        break
                    picked_is_native = picked_acc.get("source") == "native"
                    can_verify_native = (
                        picked_is_native
                        and ag in ("agy", "codex", "claude", "copilot")
                        and bool(picked_acc.get("has_keychain_slot", True))
                    )
                    can_verify_provider = (
                        (not picked_is_native)
                        and provider.name == "magpie"
                        and hasattr(provider, "refresh_quota")
                    )
                    if picked_is_native and ag in ("agy", "codex", "claude", "copilot") and not bool(picked_acc.get("has_keychain_slot", True)):
                        failed_verify_excl.add(cand)
                        continue
                    if not (can_verify_native or can_verify_provider):
                        verified_target = cand
                        break
                    raw_ts = str(picked_acc.get("quota_read_at") or picked_acc.get("readAt") or "").strip()
                    require_ts = picked_is_native or isinstance(provider, magpie_provider_mod.MagpieProvider)
                    is_stale_pick = (not raw_ts) if require_ts else False
                    if raw_ts:
                        try:
                            from datetime import datetime
                            is_stale_pick = (time.time() - datetime.fromisoformat(raw_ts.replace("Z", "+00:00")).timestamp()) > 900.0
                        except Exception:
                            is_stale_pick = True
                    if not is_stale_pick:
                        verified_target = cand
                        break
                    if time.monotonic() >= verify_deadline:
                        break
                    if can_verify_native:
                        ref_ok, _ = _call_native_refresh_quota(
                            ag,
                            cand,
                            also_in_magpie=self._is_also_in_magpie_or_unknown(ag, cand.strip().lower(), provider, raw_accounts),
                        )
                    else:
                        ref_ok, _ = provider.refresh_quota(ag, user=cand)
                    cfg = ui_config.load_ui_config()
                    raw_accounts = _call_provider_list_accounts(provider, ag, passive=True)
                    hybrid_accounts = self._merge_hybrid_accounts(raw_accounts, cfg, ag, provider.name)
                    enriched_accounts = self._enrich_accounts(hybrid_accounts, cfg, ag)
                    if not ref_ok:
                        failed_verify_excl.add(cand)
                        continue
                    refreshed_pick = next(
                        (a for a in enriched_accounts if str(a.get("user") or "").strip().lower() == cand.strip().lower()),
                        None,
                    )
                    ref_eff = _account_effective_remaining(refreshed_pick, dim_pick) if refreshed_pick else None
                    if (
                        not refreshed_pick
                        or refreshed_pick.get("sign_in_expired")
                        or refreshed_pick.get("read_error")
                        or refreshed_pick.get("error")
                        or ref_eff is None
                        or ref_eff < max(1.0, low_thr_pick)
                    ):
                        failed_verify_excl.add(cand)
                        continue
                    repicked = self._select_recommended_account(
                        enriched_accounts,
                        cfg,
                        ag=ag,
                        exclude_users=(recent_excl | failed_verify_excl),
                        skip_stale_native=True,
                    ) or self._select_recommended_account(
                        enriched_accounts,
                        cfg,
                        ag=ag,
                        exclude_users=failed_verify_excl,
                    )
                    if not repicked:
                        return 400, {"ok": False, "error": f"实时复核后未找到可用的 {adapter.short_label} 备选账号。"}
                    if repicked.strip().lower() == cand.strip().lower():
                        verified_target = repicked
                        break
                    # 若重新排序产生了尚未复核的新榜首，继续进入下一轮对其执行新鲜度与实时额度核验！

                if not verified_target:
                    return 502, {"ok": False, "error": f"实时复核 {adapter.short_label} 备选账号额度未通过或已超时，已安全中止智能切号。"}
                target = verified_target
            # 1b. 暂停终端前先确定切号路由并试读目标凭据：读不出来就直接返回，不打断任何正在运行的终端
            cached_ag_list = (self._cached_accounts_by_agent or {}).get(ag)
            if not cached_ag_list and provider.name == "magpie":
                try:
                    cached_ag_list = provider.list_accounts(ag)
                except Exception:
                    cached_ag_list = []
            magpie_known = {
                str(a.get("user") or "").strip().lower()
                for a in (cached_ag_list or [])
                if a.get("source") != "native"
            }
            standalone_known = {
                str(s.get("user") or "").strip().lower()
                for s in (cfg.get("standalone_slots") or [])
                if normalize_agent_id(s.get("cli_agent") or "agy") == ag
            }
            target_low = target.strip().lower()
            target_mp_entry = next(
                (
                    a
                    for a in (cached_ag_list or [])
                    if a.get("source") != "native" and str(a.get("user") or "").strip().lower() == target_low
                ),
                None,
            )
            use_standalone_switch = (
                provider.name == "magpie"
                and target_low in standalone_known
                and (target_low not in magpie_known or bool(target_mp_entry and target_mp_entry.get("lapsed")))
            )
            if use_standalone_switch or provider.name == "native":
                self._progress_mark(0, "running", "准备账号凭据（终端仍在正常工作）…")
                pre_ok, pre_msg, prepared = prep_guard.enter_context(NativeProvider().prepare_switch(target, agent=ag))
                if not pre_ok:
                    steps.append({"label": "1b. 核对目标账号凭据", "status": "error", "detail": pre_msg})
                    self._add_log("switch", "error", f"{adapter.short_label} 切换至 {target} 失败（未打断终端）", pre_msg, duration_ms=int((time.time() - t0) * 1000), steps=steps)
                    quarantined = self._quarantine_switch_target(ag, str(target or ""), pre_msg)
                    return 500, {"ok": False, "error": pre_msg, "quarantined": quarantined}
                self._progress_mark(0, "ok", f"{len(instances)} 个受管终端")
            self._progress_mark(1, "running")

            # 2. 暂停阶段：仅 hot_switch=False（如 agy）暂停并校验归零；Claude / Codex 保持全部终端原位运行免退出！
            if hot_switch:
                total_live_terms = len(instances) + len(unmanaged)
                steps.append({
                    "label": f"2. 保持 {adapter.short_label} 终端在线免退出",
                    "status": "ok",
                    "detail": f"保持 {total_live_terms} 个 {adapter.short_label} 终端原位运行，零退出、零重启" if total_live_terms else f"当前无打开的 {adapter.short_label} 终端，直接热切默认凭据",
                })
                self._progress_mark(1, "ok", f"保持 {total_live_terms} 个终端在线")
            else:
                if instances:
                    # 2a. 发 SIGUSR1 前瞬时复查（消除判定空闲/低谷到发信号之间的竞态窗口）
                    recheck_scan = self._scan_agent_inflight_work(ag, instances=instances, bypass_cache=True)
                    recheck_blockers = [x for x in recheck_scan if x["blocking_busy"]]
                    if eff_policy == "auto_valley":
                        # 低谷模式只允许打断先前确认过的那 1 个无副作用/确定态/无草稿终端；
                        # 一旦冒出新阻塞终端、副作用任务、状态不确定或未发草稿，立即退回等待队列！
                        unexpected_blockers = [
                            x for x in recheck_blockers
                            if (int(x.get("wrap_pid") or 0) not in allowed_valley_set)
                            or x.get("has_side_effect")
                            or x.get("uncertain")
                            or x.get("had_user_draft")
                        ]
                    else:
                        unexpected_blockers = recheck_blockers
                    if unexpected_blockers and eff_policy in ("reject", "wait", "auto_safe", "auto_valley"):
                        brief_rc = [
                            {
                                "wrap_pid": x["wrap_pid"],
                                "keep_id": x["keep_id"],
                                "label": x["label"],
                                "project": x["project"],
                                "summary_text": x["summary_text"],
                                "has_side_effect": x["has_side_effect"],
                                "uncertain": bool(x.get("uncertain")),
                                "had_user_draft": bool(x.get("had_user_draft")),
                            }
                            for x in unexpected_blockers
                        ]
                        names_rc = "、".join(f"{x['label']}({x['summary_text'] or '正在处理任务'})" for x in brief_rc[:4])
                        if eff_policy == "wait":
                            if not hasattr(self, "_pending_manual_switch"):
                                self._pending_manual_switch = {}
                            max_wait_s = max(60.0, min(3600.0, float((cfg.get("switch_policy") or {}).get("auto_switch_max_defer_sec") or 900)))
                            now_rc = time.time()
                            prev_q_rc = self._pending_manual_switch.get(ag) if isinstance(self._pending_manual_switch.get(ag), dict) else None
                            eff_since_rc = float(_preserve_wait_since) if _preserve_wait_since else (float(prev_q_rc.get("since") or now_rc) if prev_q_rc else now_rc)
                            eff_deadline_rc = float(_preserve_wait_deadline) if _preserve_wait_deadline else (float(prev_q_rc.get("deadline") or (eff_since_rc + max_wait_s)) if prev_q_rc else (now_rc + max_wait_s))
                            if eff_deadline_rc > 0 and now_rc >= eff_deadline_rc:
                                self._pending_manual_switch.pop(ag, None)
                                self._add_log("switch", "warn", f"等待切号超时已取消（{adapter.short_label}）", f"暂停前复查发现新任务（{names_rc}）且已超期。")
                                self._notify_desktop("ShellKeep 等待切号超时", f"复查发现 {names_rc} 且已超时，已取消自动排队。")
                                return 408, {"ok": False, "code": "WAIT_TIMEOUT", "error": f"等待切号已超期，仍有正在进行的任务（{names_rc}）。"}
                            self._pending_manual_switch[ag] = {
                                "kind": "switch",
                                "agent": ag,
                                "target": target,
                                "auto_best": bool(auto_best),
                                "since": eff_since_rc,
                                "deadline": eff_deadline_rc,
                                "next_check_at": now_rc + 5.0,
                                "in_flight": False,
                                "busy_terminals": brief_rc,
                            }
                            self._bump_state_rev()
                            return 202, {
                                "ok": True,
                                "queued": True,
                                "agent": ag,
                                "target": target,
                                "busy_terminals": brief_rc,
                                "message": f"暂停前复查发现新开始的正在进行任务（{names_rc}），已重新排队等待。",
                            }
                        return 409, {
                            "ok": False,
                            "code": "INFLIGHT_WORK_ACTIVE",
                            "busy_recheck_deferred": eff_policy in ("auto_safe", "auto_valley"),
                            "agent": ag,
                            "target": target,
                            "busy_terminals": brief_rc,
                            "error": f"暂停前复查发现新开始的正在进行任务（{names_rc}），已安全延后切号。",
                        }
                    inflight_by_wrap = {int(x["wrap_pid"]): x["inflight"] for x in recheck_scan if int(x.get("wrap_pid") or 0) > 1}
                    strict_snap = eff_policy != "immediate"
                    paused_at = time.time()
                    try:
                        if not strict_snap:
                            if inflight_by_wrap:
                                base_gen, instances = engine.pause_all_instances(
                                    agent=ag,
                                    inflight_by_wrap=inflight_by_wrap,
                                    strict_snapshot=False,
                                )
                            else:
                                base_gen, instances = engine.pause_all_instances(
                                    agent=ag,
                                    strict_snapshot=False,
                                )
                        elif inflight_by_wrap:
                            base_gen, instances = engine.pause_all_instances(
                                agent=ag,
                                inflight_by_wrap=inflight_by_wrap,
                            )
                        else:
                            base_gen, instances = engine.pause_all_instances(agent=ag)
                    except engine.SnapshotWriteError as exc_sn:
                        steps.append({"label": "2. 暂停前写入中断快照", "status": "error", "detail": str(exc_sn)})
                        self._add_log("switch", "error", f"{adapter.short_label} 切号中止（快照写入失败）", str(exc_sn), steps=steps)
                        return 500, {"ok": False, "error": str(exc_sn)}
                    paused_any = True
                    snap_fail_labels: list[str] = []
                    for inst_p in instances:
                        wp_p = int(inst_p.get("wrap_pid") or 0)
                        if wp_p > 1:
                            snap_p = inst_p.get("interrupted_snapshot") or engine.read_interrupted_work(wp_p)
                            if isinstance(snap_p, dict):
                                pre_pause_interrupted[wp_p] = snap_p
                            if inst_p.get("snapshot_write_error"):
                                kid_f = str(inst_p.get("keep_id") or "")
                                snap_fail_labels.append(f"#{kid_f}" if kid_f else f"PID {wp_p}")
                    if snap_fail_labels:
                        sf_txt = "、".join(snap_fail_labels[:4])
                        self._add_log(
                            "switch",
                            "warn",
                            f"强制切号中断快照写入失败（{adapter.short_label}）",
                            f"{sf_txt} 写入中断快照失败，已按「状态待确认」安排恢复后续跑核对，请检查磁盘空间与对应终端。",
                        )
                        self._notify_desktop("ShellKeep 中断快照写入告警", f"{sf_txt} 快照写入失败，已按状态待确认安排续跑，请检查终端。")
                    steps.append({"label": "2. 暂停并捕获会话 ID", "status": "ok", "detail": f"已暂停 {len(instances)} 个 {adapter.short_label} 终端并写入中断与恢复快照"})
                else:
                    steps.append({"label": "2. 暂停并捕获会话 ID", "status": "ok", "detail": f"无运行中 {adapter.short_label} 受管终端"})

                scan_ok, raw_remaining = engine.list_live_processes_checked(ag)
                if not scan_ok:
                    steps.append({"label": "2b. 进程归零校验", "status": "error", "detail": "系统进程表 ps 查询超时，为保护凭据一致性已中止切号"})
                    return 503, {"ok": False, "error": "系统繁忙导致进程状态校验超时，已安全中止切号并自动恢复受管终端。"}
                remaining = engine.filter_switch_blocking_processes(raw_remaining, instances, agent=ag)
                if remaining and instances:
                    # 若仍有受管 wrap 停留在 running（偶发信号丢失），补发一次 SIGUSR1 并短暂等待自然退出
                    still_running_wraps = [
                        int(i["wrap_pid"])
                        for i in instances
                        if i.get("wrap_pid") and i.get("state") == "running"
                    ]
                    for wpid in still_running_wraps:
                        try:
                            os.kill(wpid, signal.SIGUSR1)
                        except OSError:
                            pass
                    if still_running_wraps:
                        wait_sig = time.time() + 2.5
                        while time.time() < wait_sig:
                            instances = engine.load_live_instances(cleanup_stale=True, agent=ag)
                            scan_ok_retry, raw_rem_retry = engine.list_live_processes_checked(ag)
                            if not scan_ok_retry:
                                steps.append({"label": "2b. 进程归零校验", "status": "error", "detail": "等待期间系统进程表 ps 查询超时，已中止切号"})
                                return 503, {"ok": False, "error": "系统繁忙导致进程状态校验超时，已安全中止切号并自动恢复受管终端。"}
                            remaining = engine.filter_switch_blocking_processes(raw_rem_retry, instances, agent=ag)
                            if not remaining:
                                break
                            if not any(i.get("state") == "running" for i in instances):
                                break
                            time.sleep(0.15)

                    # 对所有已进入 pausing/paused/stop_failed 的受管 wrap 残留子进程执行兜底终止，避免因收尾慢误报「未纳管」
                    if remaining:
                        managed_wrap_pids_all = {
                            int(i["wrap_pid"])
                            for i in instances
                            if i.get("wrap_pid") and i.get("state") in ("pausing", "paused", "stop_failed")
                        }
                        managed_child_pids_all = {
                            int(i["child_pid"])
                            for i in instances
                            if i.get("child_pid") and i.get("state") in ("pausing", "paused", "stop_failed")
                        }
                        stuck_managed = [
                            p for p in remaining
                            if int(p.get("ppid") or 0) in managed_wrap_pids_all or int(p.get("pid") or 0) in managed_child_pids_all
                        ]
                        if stuck_managed:
                            for p in stuck_managed:
                                try:
                                    os.kill(int(p["pid"]), signal.SIGTERM)
                                except OSError:
                                    pass
                            deadline_kill = time.time() + 2.5
                            while time.time() < deadline_kill:
                                if not any(engine.is_pid_alive(int(p["pid"])) for p in stuck_managed):
                                    break
                                time.sleep(0.15)
                            for p in stuck_managed:
                                pid_i = int(p["pid"])
                                if engine.is_pid_alive(pid_i):
                                    try:
                                        os.kill(pid_i, signal.SIGKILL)
                                    except OSError:
                                        pass
                            # 等 wrap 收到子进程退出并落盘 state=="paused" 后再切号唤醒，杜绝唤醒竞态
                            deadline_pause = time.time() + 2.5
                            while time.time() < deadline_pause:
                                refreshed_insts = engine.load_live_instances(cleanup_stale=True, agent=ag)
                                if not any(i.get("state") in ("running", "pausing") for i in refreshed_insts):
                                    break
                                time.sleep(0.12)
                            scan_ok_after_kill, raw_rem_after = engine.list_live_processes_checked(ag)
                            if not scan_ok_after_kill:
                                steps.append({"label": "2b. 进程归零校验", "status": "error", "detail": "收尾清理后系统进程表 ps 查询超时，已中止切号"})
                                return 503, {"ok": False, "error": "系统繁忙导致进程状态校验超时，已安全中止切号并自动恢复受管终端。"}
                            remaining = engine.filter_switch_blocking_processes(raw_rem_after, instances, agent=ag)

                if remaining:
                    enriched_unmanaged = engine.get_unmanaged_processes(instances, agent=ag)
                    steps.append({"label": "2b. 进程归零校验", "status": "error", "detail": f"仍有 {len(remaining)} 个 {adapter.bin_name} 进程存活"})
                    self._add_log("switch", "warn", f"{adapter.short_label} 切号中止并回滚", f"仍有 {len(remaining)} 个 {adapter.bin_name} 进程未退出", steps=steps)
                    return 409, {
                        "ok": False,
                        "stuck_managed": not bool(enriched_unmanaged),
                        "error": f"仍有 {len(remaining)} 个 {adapter.bin_name} 进程未完全退出，已自动恢复受管终端。",
                        "unmanaged": enriched_unmanaged,
                    }

                self._progress_mark(1, "ok", f"已暂停 {len(instances)} 个终端")
            # 3. 执行切号（混合池按账号来源自动路由：独立槽位走 NativeProvider，其余走当前 provider）
            self._progress_mark(2, "running")
            engine.write_switch_state("switching", base_gen, reason=f"ui_switch:{ag}:{target}", agent=ag)
            wrote_switching_state = True
            # 记录切号前活跃账号（用于防乒乓 + 离开本地槽位前落盘最新额度 + 回滚时检测原账号是否失效/耗尽）
            try:
                prev_merged = self._merge_hybrid_accounts(cached_ag_list, cfg, ag, provider.name)
                prev_act = next((a for a in prev_merged if a.get("active")), None)
                if prev_act:
                    prev_active_acc = dict(prev_act)
                    prev_active_user = str(prev_act.get("user") or "").strip()
                    prev_active_is_native = prev_act.get("source") == "native"
            except Exception:
                pass
            # 离开的本地槽位额度较旧时需要重读一次，避免残留的旧 100% 误导后续选号；
            # 单次约 1 分钟，因此放到终端恢复之后执行（切走后 10 分钟内本就禁止自动切回，不会误选）
            refresh_prev_after = False
            if (
                prev_active_is_native
                and prev_active_user
                and prev_active_user.lower() != target_low
                and ag in ("agy", "codex", "claude", "copilot")
            ):
                prev_slot = next(
                    (
                        s
                        for s in (cfg.get("standalone_slots") or [])
                        if normalize_agent_id(s.get("cli_agent") or "agy") == ag
                        and str(s.get("user") or "").strip().lower() == prev_active_user.lower()
                    ),
                    None,
                )
                refresh_prev_after = bool(
                    prev_slot and (time.time() - float(prev_slot.get("updated_at") or 0.0)) > 45.0
                )

            if prepared:
                ok, msg = NativeProvider().switch_account(target, agent=ag, prepared=prepared)
            elif use_standalone_switch:
                ok, msg = NativeProvider().switch_account(target, agent=ag)
            else:
                # 刚暂停完 AGY 终端后给 language_server / presence 锁留 1s 释放缓冲，减少首次撞 middle of a turn
                if ag == "agy" and instances:
                    time.sleep(1.0)
                ok, msg = provider.switch_account(target, agent=ag)
                # 当 agy / Antigravity 刚暂停或后台短命探针/子进程尚未完全退出时，Magpie 会短暂返回
                # "in the middle of a turn" 或 "quit agy (pid XXXX) first"；自动诊断并退避重试
                managed_wrap_pids = {int(i["wrap_pid"]) for i in instances if i.get("wrap_pid")}
                managed_child_pids = {int(i["child_pid"]) for i in instances if i.get("child_pid")}
                retry_waits = (1.5, 2.5, 3.5, 4.5, 5.5, 6.5, 7.5)
                for attempt, wait_s in enumerate(retry_waits, start=1):
                    if ok:
                        break
                    low_msg = str(msg or "").lower()
                    is_mid_turn = "middle of a turn" in low_msg or "once it has finished" in low_msg
                    quit_match = re.search(r"quit\s+\S+\s+\(pid\s+(\d+)\)", low_msg)
                    if is_mid_turn:
                        self._progress_mark(2, "running", f"等待对话轮次结束后重试 ({attempt}/{len(retry_waits)})…")
                        time.sleep(wait_s)
                        ok, msg = provider.switch_account(target, agent=ag)
                        continue
                    if quit_match:
                        blocker_pid = int(quit_match.group(1))
                        ps_info = ""
                        blocker_ppid = 0
                        blocker_tty = ""
                        try:
                            pr = subprocess.run(
                                ["ps", "-p", str(blocker_pid), "-o", "ppid=,tty=,args="],
                                capture_output=True,
                                text=True,
                                timeout=2,
                                check=False,
                            )
                            if pr.returncode == 0 and pr.stdout.strip():
                                parts = pr.stdout.strip().split(None, 2)
                                blocker_ppid = int(parts[0]) if len(parts) >= 1 and parts[0].isdigit() else 0
                                blocker_tty = parts[1] if len(parts) >= 2 else ""
                                ps_info = parts[2] if len(parts) >= 3 else ""
                        except Exception:
                            pass
                        # 1) 进程已自然退出 → 立即重试
                        if not engine.is_pid_alive(blocker_pid):
                            self._progress_mark(2, "running", f"残留进程 PID {blocker_pid} 已退出，重试切号 ({attempt}/{len(retry_waits)})…")
                            time.sleep(0.4)
                            ok, msg = provider.switch_account(target, agent=ag)
                            continue
                        # 2) 是本次已暂停的受管 wrap 残留子进程 → 强制清理后重试
                        if blocker_pid in managed_child_pids or blocker_ppid in managed_wrap_pids:
                            self._progress_mark(2, "running", f"清理受管残留子进程 PID {blocker_pid} 后重试 ({attempt}/{len(retry_waits)})…")
                            try:
                                os.kill(blocker_pid, signal.SIGTERM)
                            except OSError:
                                pass
                            time.sleep(1.0)
                            if engine.is_pid_alive(blocker_pid):
                                try:
                                    os.kill(blocker_pid, signal.SIGKILL)
                                except OSError:
                                    pass
                                time.sleep(0.3)
                            ok, msg = provider.switch_account(target, agent=ag)
                            continue
                        # 3) 属于短命非交互调用（agy usage / -p / acp / 无 tty 后台子任务）→ 等待其结束后重试
                        low_cmd = ps_info.lower()
                        is_transient = (
                            blocker_tty in ("", "??")
                            or any(tok in low_cmd for tok in (" usage", " -p ", " --print", " acp", " --version", " auth "))
                        )
                        if is_transient and attempt <= 5:
                            self._progress_mark(2, "running", f"等待后台短命进程 PID {blocker_pid} 结束后重试 ({attempt}/5)…")
                            time.sleep(min(wait_s, 3.0))
                            ok, msg = provider.switch_account(target, agent=ag)
                            continue
                        # 4) 长期未纳管交互进程：补充清晰定位信息，立刻结束无效等待
                        if ps_info:
                            msg = f"{msg}（阻塞进程 PID {blocker_pid} · TTY {blocker_tty or '后台'} · {ps_info[:100]}）"
                        break
                    break
                if ok and provider.name == "magpie":
                    def _clear_sa_active(c: dict[str, Any]) -> None:
                        amap = c.setdefault("standalone_active_users", {})
                        if isinstance(amap, dict):
                            amap.pop(ag, None)
                        if ag == "agy":
                            c["standalone_active_user"] = ""
                    ui_config.update_ui_config_atomic(_clear_sa_active)
                    if ag == "copilot" and adapter.keychain_service:
                        from .providers.native import _delete_keychain_secret
                        _delete_keychain_secret(adapter.keychain_service, adapter.keychain_account or "default")
            step3_lbl = "3. 无缝热切账号凭据" if hot_switch else "3. 切换账号凭据"
            if not ok:
                steps.append({"label": step3_lbl, "status": "error", "detail": msg})
                self._add_log("switch", "error", f"{adapter.short_label} 切换至 {target} 失败", msg, duration_ms=int((time.time() - t0) * 1000), steps=steps, sessions=self._build_log_sessions(instances))
                quarantined = self._quarantine_switch_target(ag, str(target or ""), msg)
                return 500, {"ok": False, "error": msg, "quarantined": quarantined}
            steps.append({"label": step3_lbl, "status": "ok", "detail": msg})
            self._progress_mark(2, "ok")

            # 4. 唤醒恢复当前 CLI 终端（hot_switch 模式下终端全程未退出，先完成状态与缓存同步再标记完成）
            self._progress_mark(3, "running")
            if paused_any:
                engine.wake_all_instances(base_gen + 1, reason="ui_switch_complete", agent=ag)
                paused_any = False
                wrote_switching_state = False
            elif wrote_switching_state:
                engine.write_switch_state("idle", base_gen + 1, reason="ui_hot_switch_complete", agent=ag)
                wrote_switching_state = False
            paused_ms = max(1, int((time.time() - paused_at) * 1000)) if paused_at else 0
            prep_guard.close()  # 先释放槽位锁，后面的额度重读才拿得到
            self._switch_window = False
            total_live_after = len(instances) + len(unmanaged)
            # 切号成功后：1) 同步刷新自动切号冷却，避免手动切号后立刻被自动切号弹回；
            # 2) 记录刚离开的账号，10 分钟内禁止自动切回防乒乓；
            # 3) 若切入本地独立槽位，立即异步读取最新额度并同步乐观更新内存缓存中的 active 标记。
            now_done = time.time()
            self._clear_switch_quarantine(ag, str(target or ""))
            with self._auto_switch_lock:
                self._last_auto_switch_at[ag] = now_done
                if prev_active_user and prev_active_user != target:
                    self._recently_switched_from[f"{ag}:{prev_active_user}"] = now_done
            self._mark_auto_switch_decided(ag)
            refresh_after: list[str] = []
            if (use_standalone_switch or provider.name == "native") and ag in ("agy", "codex", "claude", "copilot"):
                refresh_after.append(str(target or ""))
            if refresh_prev_after:
                refresh_after.append(prev_active_user)
            if refresh_after:
                def _refresh_after_switch(sw_ag: str = ag, users: tuple[str, ...] = tuple(refresh_after)) -> None:
                    for u_after in users:
                        if getattr(self, "_stopping", False):
                            return
                        try:
                            _call_native_refresh_quota(
                                sw_ag, u_after or None, also_in_magpie=(u_after.strip().lower() in magpie_known)
                            )
                            self._invalidate_accounts_cache(drop_data=False)
                            self._trigger_accounts_refresh_async()
                        except Exception:
                            pass
                self._spawn_bg_thread(_refresh_after_switch, name=f"sk-refresh-after-{ag}")

            # 乐观更新内存缓存中的 active 标记，避免切号后页面在后台刷新完成前短暂空白
            with self._accounts_lock:
                if self._cached_accounts_by_agent and ag in self._cached_accounts_by_agent:
                    for item in self._cached_accounts_by_agent[ag]:
                        item["active"] = str(item.get("user") or "").strip().lower() == target_low
            if getattr(self, "_deferred_auto_switch", None):
                self._deferred_auto_switch.pop(ag, None)
            if getattr(self, "_pending_manual_switch", None):
                self._pending_manual_switch.pop(ag, None)
            self._invalidate_accounts_cache(drop_data=False)
            self._trigger_accounts_refresh_async()
            if hot_switch:
                self._progress_mark(3, "ok", "终端无需重启，状态已同步")
                succeeded = True
                steps.append({"label": "4. 同步在线状态与配额", "status": "ok", "detail": f"{total_live_after} 个在线 {adapter.short_label} 终端保持原位运行，无需退出重启"})
            else:
                self._progress_mark(3, "ok", f"已唤醒 {len(instances)} 个终端")
                succeeded = True
                steps.append({"label": "4. 原位恢复全部终端", "status": "ok", "detail": f"已按当前恢复预设唤醒 {len(instances)} 个 {adapter.short_label} 终端并启动恢复核对"})
            ms = int((time.time() - t0) * 1000)
            if hot_switch:
                codex_direct_note = (
                    "；直连模式下已打开会话若需立即切新号可点终端右侧「重启」"
                    if (ag == "codex" and (use_standalone_switch or provider.name == "native" or not self._is_codex_using_magpie_gateway()))
                    else ""
                )
                self._add_log(
                    "switch",
                    "ok",
                    f"{adapter.short_label} 免退热切成功 → {target}",
                    f"保持 {total_live_after} 个在线终端原位运行（零退出、无需重启{codex_direct_note}）",
                    duration_ms=ms,
                    steps=steps,
                    sessions=self._build_log_sessions(instances),
                )
                return 200, {
                    "ok": True,
                    "agent": ag,
                    "target": target,
                    "hot_switched": True,
                    "message": f"已免退出将 {adapter.short_label} 无缝切换到 {target}（{total_live_after} 个在线终端保持运行，无需退出重启{codex_direct_note}）。",
                    "steps": steps,
                }
            interrupted_wraps = [
                wp for wp, sn in pre_pause_interrupted.items()
                if bool((sn.get("inflight") or {}).get("needs_resume"))
            ]
            draft_wraps = [
                wp for wp in interrupted_wraps
                if bool((pre_pause_interrupted.get(wp) or {}).get("had_user_draft"))
            ]
            continue_wraps = [wp for wp in interrupted_wraps if wp not in draft_wraps]
            if interrupted_wraps:
                summary_honest = (
                    f"已恢复 {len(instances)} 个终端，其中 {len(interrupted_wraps)} 个终端有正在进行的任务被中断、"
                    f"已安排恢复后自动继续 {len(continue_wraps)} 个"
                    + (f"、{len(draft_wraps)} 个切号前含未发草稿（重启无法保留，已跳过自动继续）" if draft_wraps else "")
                )
            else:
                summary_honest = f"已恢复 {len(instances)} 个终端（切号前均空闲，无任务中断）"
            if paused_ms:
                summary_honest += f"（终端暂停 {max(1, round(paused_ms / 1000))} 秒）"
            self._add_log("switch", "ok", f"{adapter.short_label} 切号成功 → {target}", summary_honest, duration_ms=ms, steps=steps, sessions=self._build_log_sessions(instances))
            if instances and not getattr(self, "_skip_async_recovery_verify", False):
                resumed_ts = time.time()
                paused_copy = [dict(i) for i in instances]
                inter_copy = {k: dict(v) for k, v in pre_pause_interrupted.items()}
                self._spawn_bg_thread(
                    lambda: self._verify_switch_recovery(
                        ag=ag,
                        target=str(target or ""),
                        expected_gen=base_gen + 1,
                        paused_instances=paused_copy,
                        interrupted_by_wrap=inter_copy,
                        resumed_at=resumed_ts,
                    ),
                    name=f"sk-verify-recovery-{ag}",
                )
            return 200, {
                "ok": True,
                "agent": ag,
                "target": target,
                "hot_switched": False,
                "interrupted_count": len(interrupted_wraps),
                "continued_count": len(continue_wraps),
                "draft_skipped_count": len(draft_wraps),
                "message": f"已将 {adapter.short_label} 切换到 {target}；{summary_honest}。",
                "steps": steps,
            }
        finally:
            rollback_verify_payload: dict[str, Any] | None = None
            try:
                if paused_any:
                    engine.wake_all_instances(base_gen + 1, reason="ui_switch_rollback", agent=ag)
                    self._progress_mark(3, "ok", "操作未完成，已自动恢复全部终端并安排续跑核对")
                    # 切号失败回滚时 agy 同样经历了重启，被中断任务必须续跑并核对；若原账号已失效或耗尽，明确通知用户！
                    rb_interrupted = {
                        wp: dict(sn)
                        for wp, sn in pre_pause_interrupted.items()
                        if isinstance(sn, dict) and bool((sn.get("inflight") or {}).get("needs_resume"))
                    }
                    prev_unusable_reason = ""
                    if isinstance(prev_active_acc, dict):
                        if prev_active_acc.get("sign_in_expired") or prev_active_acc.get("lapsed"):
                            prev_unusable_reason = "原账号登录已过期"
                        else:
                            p_rem = _account_effective_remaining(prev_active_acc, "combined")
                            if p_rem is not None and p_rem <= 0.5:
                                prev_unusable_reason = f"原账号余量已耗尽（{_format_quota_pct_str(p_rem)}%）"
                    if prev_unusable_reason and (rb_interrupted or instances):
                        self._add_log(
                            "switch",
                            "warn",
                            f"{adapter.short_label} 切号回滚告警：{prev_unusable_reason}",
                            f"切号失败回滚后原账号（{prev_active_user or '当前账号'}）{prev_unusable_reason}，回滚恢复的终端可能无法完成自动续跑，请尽快手动切换可用账号并检查被中断任务。",
                        )
                        self._notify_desktop(
                            "ShellKeep 切号回滚告警",
                            f"切号失败已回滚，但{prev_unusable_reason}，中断任务可能无法自动续跑，请手动切号并检查终端。",
                        )
                    if instances and not getattr(self, "_skip_async_recovery_verify", False):
                        rollback_verify_payload = {
                            "ag": ag,
                            "target": prev_active_user or str(target or ""),
                            "expected_gen": base_gen + 1,
                            "paused_instances": [dict(i) for i in instances],
                            "interrupted_by_wrap": {k: dict(v) for k, v in pre_pause_interrupted.items()},
                            "resumed_at": time.time(),
                            "is_rollback": True,
                        }
                elif wrote_switching_state:
                    engine.write_switch_state(
                        "idle",
                        base_gen + (1 if succeeded else 0),
                        reason="ui_switch_complete" if succeeded else "ui_switch_rollback",
                        agent=ag,
                    )
                self._progress_end(succeeded)
                self._invalidate_procs_cache()
            finally:
                prep_guard.close()
                self._switch_window = False
                self._busy = False
                self._op_lock.release()
            if rollback_verify_payload is not None:
                self._spawn_bg_thread(
                    lambda payload_rb=rollback_verify_payload: self._verify_switch_recovery(**payload_rb),
                    name=f"sk-verify-rollback-{ag}",
                )

    def upgrade_agy(
        self,
        progress_id: str = "",
        busy_policy: str | None = None,
        _preserve_wait_since: float | None = None,
        _preserve_wait_deadline: float | None = None,
    ) -> tuple[int, dict[str, Any]]:
        """升级 agy：预检野生进程与在途任务 → 暂停全部终端并落盘中断快照 → agy update → 校验版本 → 原位恢复并核对。"""
        eff_policy = str(busy_policy or "reject").strip().lower()
        if eff_policy not in ("reject", "wait", "immediate"):
            eff_policy = "reject"
        if not self._op_lock.acquire(blocking=False):
            return 409, {"ok": False, "error": "当前有操作正在进行，请稍候。"}
        succeeded = False
        paused_any = False
        wrote_switching_state = False
        base_gen = 0
        t0 = time.time()
        steps: list[dict[str, Any]] = []
        pre_pause_interrupted: dict[int, dict[str, Any]] = {}
        try:
            self._busy = True
            self._switch_window = True
            self._progress_begin(progress_id, "upgrade", ["检查终端与正在进行的任务", "暂停全部终端", "执行 agy update", "原位恢复全部终端"])
            self._progress_mark(0, "running")
            base_gen = int(engine.read_switch_state("agy").get("generation") or 0)
            instances = engine.load_live_instances(cleanup_stale=True, agent="agy")
            unmanaged = engine.get_unmanaged_agy_processes(instances)
            if unmanaged:
                return 409, {"ok": False, "error": f"升级前检测到 {len(unmanaged)} 个未受管 agy 进程，请先手动退出。", "unmanaged": unmanaged}
            upg_scan = self._scan_agent_inflight_work("agy", instances=instances, bypass_cache=True) if instances else []
            upg_blockers = [x for x in upg_scan if x["blocking_busy"]]
            if upg_blockers and eff_policy in ("reject", "wait"):
                brief_u = [
                    {
                        "wrap_pid": x["wrap_pid"],
                        "keep_id": x["keep_id"],
                        "label": x["label"],
                        "project": x["project"],
                        "summary_text": x["summary_text"],
                        "has_side_effect": x["has_side_effect"],
                    }
                    for x in upg_blockers
                ]
                names_u = "、".join(f"{x['label']}({x['summary_text'] or '正在处理任务'})" for x in brief_u[:4])
                if eff_policy == "wait":
                    if not hasattr(self, "_pending_manual_switch"):
                        self._pending_manual_switch = {}
                    now_u = time.time()
                    prev_qu = self._pending_manual_switch.get("agy") if isinstance(self._pending_manual_switch.get("agy"), dict) else None
                    eff_since_u = float(_preserve_wait_since) if _preserve_wait_since else (float(prev_qu.get("since") or now_u) if prev_qu else now_u)
                    eff_deadline_u = float(_preserve_wait_deadline) if _preserve_wait_deadline else (float(prev_qu.get("deadline") or (eff_since_u + 900.0)) if prev_qu else (now_u + 900.0))
                    if eff_deadline_u > 0 and now_u >= eff_deadline_u:
                        self._pending_manual_switch.pop("agy", None)
                        return 408, {"ok": False, "code": "WAIT_TIMEOUT", "error": f"等待升级已超期，仍有正在进行的任务（{names_u}）。"}
                    self._pending_manual_switch["agy"] = {
                        "kind": "upgrade",
                        "agent": "agy",
                        "target": None,
                        "auto_best": False,
                        "since": eff_since_u,
                        "deadline": eff_deadline_u,
                        "next_check_at": now_u + 5.0,
                        "in_flight": False,
                        "busy_terminals": brief_u,
                    }
                    self._bump_state_rev()
                    return 202, {
                        "ok": True,
                        "queued": True,
                        "busy_terminals": brief_u,
                        "message": f"已进入升级等待队列：待 {len(brief_u)} 个正在运行的终端（{names_u}）结束后自动升级。",
                    }
                return 409, {
                    "ok": False,
                    "code": "INFLIGHT_WORK_ACTIVE",
                    "busy_terminals": brief_u,
                    "error": f"有 {len(brief_u)} 个 AGY 终端有正在进行的任务（{names_u}），建议等任务结束后再升级。",
                }
            steps.append({"label": "1. 预检野生进程", "status": "ok", "detail": "0 野生进程"})
            self._progress_mark(0, "ok")
            self._progress_mark(1, "running")

            before_ver = read_agy_version()
            if instances:
                inflight_by_wrap = {int(x["wrap_pid"]): x["inflight"] for x in upg_scan if int(x.get("wrap_pid") or 0) > 1}
                try:
                    base_gen, instances = engine.pause_all_instances(
                        agent="agy",
                        pre_record_inflight=True,
                        inflight_by_wrap=inflight_by_wrap,
                        strict_snapshot=(eff_policy != "immediate"),
                    )
                except engine.SnapshotWriteError as exc_usn:
                    return 500, {"ok": False, "error": str(exc_usn)}
                paused_any = True
                for inst_p in instances:
                    wp_p = int(inst_p.get("wrap_pid") or 0)
                    if wp_p > 1:
                        snap_p = inst_p.get("interrupted_snapshot") or engine.read_interrupted_work(wp_p)
                        if isinstance(snap_p, dict):
                            pre_pause_interrupted[wp_p] = snap_p
            scan_ok_upg, remaining_live = engine.list_live_processes_checked("agy")
            if not scan_ok_upg:
                return 503, {"ok": False, "error": "升级前系统进程表查询超时，已安全中止升级并恢复终端。"}
            if remaining_live:
                return 409, {"ok": False, "error": f"暂停后仍检测到 {len(remaining_live)} 个活跃 agy 进程，已中止升级并自动恢复终端。"}
            steps.append({"label": "2. 暂停全部终端", "status": "ok", "detail": f"已暂停 {len(instances)} 个 agy 终端，确认 0 活跃 agy"})

            self._progress_mark(1, "ok", f"已暂停 {len(instances)} 个终端")
            self._progress_mark(2, "running")
            agy_bin = engine.resolve_agy_binary()
            try:
                proc = magpie_provider_mod._run_cmd_in_pgrp([agy_bin, "update"], timeout=120.0)
            except subprocess.TimeoutExpired:
                steps.append({"label": "3. 执行 agy update", "status": "error", "detail": "执行超时（120 秒），已整组清理升级子进程"})
                self._add_log("terminal", "error", "升级 agy 超时", "agy update 超过 120 秒未完成，已自动恢复受管终端", duration_ms=int((time.time() - t0) * 1000), steps=steps)
                return 504, {"ok": False, "error": "执行 agy update 超时（120 秒），已清理升级子进程并自动恢复全部终端。"}
            after_ver = read_agy_version()
            self._agy_version = after_ver
            out_line = ((proc.stdout or proc.stderr).strip().splitlines() or ["完成"])[-1][:140]
            if proc.returncode != 0:
                steps.append({"label": "3. 执行 agy update", "status": "error", "detail": out_line})
                self._add_log("terminal", "error", "升级 agy 失败", out_line, duration_ms=int((time.time() - t0) * 1000), steps=steps)
                return 500, {"ok": False, "error": f"agy update 失败：{out_line}"}
            steps.append({"label": "3. 执行 agy update", "status": "ok", "detail": f"{before_ver} → {after_ver}"})
            self._progress_mark(2, "ok", f"{before_ver} → {after_ver}")

            self._progress_mark(3, "running")
            if paused_any:
                engine.wake_all_instances(base_gen + 1, reason="ui_wake", agent="agy")
                paused_any = False
            self._progress_mark(3, "ok")
            succeeded = True
            steps.append({"label": "4. 原位恢复全部终端", "status": "ok", "detail": f"已唤醒 {len(instances)} 个 agy 终端"})
            ms = int((time.time() - t0) * 1000)
            inter_u = [wp for wp, sn in pre_pause_interrupted.items() if bool((sn.get("inflight") or {}).get("needs_resume"))]
            upg_note = f"{before_ver} → {after_ver}；已恢复 {len(instances)} 个终端" + (f"（其中 {len(inter_u)} 个有正在进行任务的终端已安排恢复后自动继续）" if inter_u else "（升级前均空闲）")
            self._add_log("terminal", "ok", "升级 agy 完成", upg_note, duration_ms=ms, steps=steps)
            if instances and not getattr(self, "_skip_async_recovery_verify", False):
                upg_verify_kw = {
                    "ag": "agy",
                    "target": after_ver,
                    "expected_gen": base_gen + 1,
                    "paused_instances": [dict(i) for i in instances],
                    "interrupted_by_wrap": {k: dict(v) for k, v in pre_pause_interrupted.items()},
                    "resumed_at": time.time(),
                }
                self._spawn_bg_thread(
                    lambda kw_u=upg_verify_kw: self._verify_switch_recovery(**kw_u),
                    name="sk-verify-upgrade-agy",
                )
            return 200, {"ok": True, "message": f"升级完成（{upg_note}）。", "steps": steps}
        finally:
            try:
                if paused_any:
                    engine.wake_all_instances(base_gen + 1, reason="ui_upgrade_rollback", agent="agy")
                    self._progress_mark(3, "ok", "操作未完成，已自动恢复全部终端")
                self._progress_end(succeeded)
                self._invalidate_procs_cache()
            finally:
                self._switch_window = False
                self._busy = False
                self._op_lock.release()

    @staticmethod
    def _normalize_terminal_launch_app(raw_app: Any) -> str:
        val = str(raw_app or "Terminal").strip()
        low = val.lower()
        if low in ("terminal", "apple_terminal", "terminal.app", ""):
            return "Terminal"
        if low in ("iterm", "iterm2", "iterm.app"):
            return "iTerm2"
        if low in ("ighostvt", "ighost", "ighostvt.app"):
            return "iGhostVT"
        return val[:40]

    def _exec_terminal_app_launch(self, app: str, cwd_path: Path, wrap_cmd_only: str, full_cd_cmd: str) -> bool:
        """在指定终端宿主中拉起受管命令（原生支持 Terminal / iTerm2 / iGhostVT，绝不拼入未校验 app 名）。"""
        safe_cmd = full_cd_cmd.replace("\r", " ").replace("\n", " ").replace("\\", "\\\\").replace('"', '\\"')
        if app == "Terminal":
            script = f'tell application "Terminal"\nactivate\ndo script "{safe_cmd}"\nend tell'
            r = subprocess.run(["osascript", "-e", script], capture_output=True, text=True, timeout=6, check=False)
            return r.returncode == 0
        if app == "iTerm2" and Path("/Applications/iTerm.app").exists():
            script = (
                'tell application "iTerm"\nactivate\n'
                'create window with default profile\n'
                f'tell current session of current window to write text "{safe_cmd}"\nend tell'
            )
            r = subprocess.run(["osascript", "-e", script], capture_output=True, text=True, timeout=6, check=False)
            return r.returncode == 0
        if app == "iGhostVT":
            cli_bin = engine.resolve_ighostvt_cli_bin()
            if cli_bin:
                # 走纯 argv 数组（shell=False），先发送 OSC 7 锁定标签页目录副标题，再在交互登录 zsh 中执行受管命令
                import urllib.parse as _url_p
                osc7_path = shlex.quote(_url_p.quote(os.path.normpath(str(cwd_path)), safe="/._~-"))
                zsh_line = (
                    f"printf '\\033]7;file://%s%s\\007' \"$(hostname)\" {osc7_path}; "
                    f"export PATH=\"$HOME/.local/bin:/opt/homebrew/bin:/usr/local/bin:$PATH\"; {wrap_cmd_only}; exec /bin/zsh -i"
                )
                r1 = subprocess.run(
                    [cli_bin, "new", "--cwd", str(cwd_path), "--attach", "--", "/bin/zsh", "-ilc", zsh_line],
                    capture_output=True,
                    text=True,
                    timeout=6,
                    check=False,
                )
                if r1.returncode == 0:
                    subprocess.run(["open", "-a", "iGhostVT"], capture_output=True, timeout=3, check=False)
                    return True
                # 若 iGhostVT 窗口尚未打开导致 --attach 失败，先拉起 App 再创建并 attach
                subprocess.run(["open", "-a", "iGhostVT"], capture_output=True, timeout=3, check=False)
                r2 = subprocess.run(
                    [cli_bin, "new", "--cwd", str(cwd_path), "--", "/bin/zsh", "-ilc", zsh_line],
                    capture_output=True,
                    text=True,
                    timeout=6,
                    check=False,
                )
                if r2.returncode == 0:
                    sid_new = (r2.stdout or "").strip().splitlines()[0].strip() if (r2.stdout or "").strip() else ""
                    if sid_new.isdigit():
                        subprocess.run([cli_bin, "app", "attach", sid_new], capture_output=True, timeout=4, check=False)
                    return True
        return False

    def launch_terminal(self, body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        cwd = str(body.get("cwd") or str(Path.home())).strip()
        if any(ord(c) < 32 or ord(c) == 127 for c in cwd):
            return 400, {"ok": False, "error": "目录路径包含非法控制字符。"}
        expanded_cwd = os.path.expanduser(cwd)
        cwd_norm = (
            os.path.normpath(expanded_cwd)
            if os.path.isabs(expanded_cwd)
            else os.path.normpath(os.path.join(str(Path.home()), expanded_cwd))
        )
        # 若目标位于 ~/Desktop 等受 TCC 保护目录，服务进程不做 stat/is_dir，直接交由 Terminal/iTerm2/iGhostVT 自身在 shell 中 cd
        if not _is_tcc_protected_user_path(cwd_norm) and not Path(cwd_norm).is_dir():
            return 400, {"ok": False, "error": f"目录不存在：{cwd}"}
        cwd_path = Path(cwd_norm)

        app = self._normalize_terminal_launch_app(body.get("app") or "Terminal")
        ag = normalize_agent_id(body.get("agent") or "agy")
        adapter = get_adapter(ag)
        preset_id = str(body.get("preset_id") or "")
        note = str(body.get("note") or "").strip()
        cfg = ui_config.load_ui_config()
        preset = ui_config.find_preset(preset_id or cfg["default_preset_id"], cfg)
        if ag == "agy":
            flags = [str(f) for f in (preset.get("flags") or [])]
        elif preset.get("preserve_original"):
            flags = []
        else:
            mapped_full = adapter.apply_preset_to_argv([], None, preset)
            # 新建全新终端时剔除 resume / --last / --continue 续会话参数，仅保留权限/沙箱参数
            flags = []
            for tok in mapped_full:
                if tok in ("resume", "--last", "--continue", "-c"):
                    continue
                flags.append(str(tok))
        wrap_cmd_only = adapter.wrap_cmd + ((" " + " ".join(shlex.quote(f) for f in flags)) if flags else "")
        cmd_str = f"cd {shlex.quote(str(cwd_path))} && {wrap_cmd_only}"

        if note:
            note_trimmed = note[:40]
            key = f"cwd:{cwd_path}"
            ui_config.update_ui_config_atomic(
                lambda c: c["conversation_overrides"].setdefault(key, {}).__setitem__("note", note_trimmed)
            )

        launched = self._exec_terminal_app_launch(app, cwd_path, wrap_cmd_only, cmd_str)

        self._invalidate_procs_cache()
        self._add_log("terminal", "ok" if launched else "info", "拉起受管终端", f"{app} · {cwd_path.name}")
        return 200, {
            "ok": True,
            "launched": launched,
            "command": cmd_str,
            "message": f"已在 {app} 中拉起受管终端。" if launched else f"{app} 请手动粘贴执行以下启动命令（已可一键复制）：",
        }

    def get_session_memory_cached(
        self,
        *,
        project_key: str = "",
        agent: str = "",
        include_agux_members: bool = False,
        limit: int = 200,
        client_is_local: bool = True,
        if_none_match: str | None = None,
    ) -> tuple[int, str, bytes]:
        """带 ETag 与版本缓存的项目会话记忆查询（版本未变时 0 JSON 重建直接返回 304 / 内存 bytes）。"""
        safe_limit = max(1, min(200, int(limit or 200)))
        safe_proj = str(project_key or "").strip()[:200]
        safe_ag = normalize_agent_id(agent) if str(agent or "").strip() else ""
        cfg_stamp, _, _, mem_stamp, _ = self._get_disk_stamps_fast()
        ver_tuple = (
            getattr(self, "_state_rev", 0),
            getattr(self, "_procs_gen", 0),
            cfg_stamp,
            mem_stamp,
            client_is_local,
        )
        cache_key = (safe_proj, safe_ag, bool(include_agux_members), safe_limit, client_is_local)
        with self._resp_cache_lock:
            hit = self._memory_resp_cache.get(cache_key)
        if hit is not None and hit[0] == ver_tuple:
            _, etag, raw_bytes = hit
            if if_none_match and if_none_match == etag:
                return int(HTTPStatus.NOT_MODIFIED), etag, b""
            return 200, etag, raw_bytes

        cfg = ui_config.load_ui_config(readonly=True)
        instances = self._cached_instances
        unmanaged = self._cached_unmanaged
        if instances is None:
            instances = engine.load_live_instances(cleanup_stale=False, refresh_cid=False, agent=None)
        if unmanaged is None:
            unmanaged = []

        view = session_memory.build_memory_view(
            live_instances=instances,
            unmanaged_procs=unmanaged,
            cfg=cfg,
            project_filter=safe_proj,
            agent_filter=safe_ag,
            include_agux_members=include_agux_members,
            limit=safe_limit,
            shell_init_enabled=_detect_shell_init_enabled(),
        )
        view["client_is_local"] = client_is_local
        raw_bytes = json.dumps(view, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        etag = '"' + hashlib.sha1(raw_bytes).hexdigest()[:16] + '"'
        with self._resp_cache_lock:
            if len(self._memory_resp_cache) >= 12:
                self._memory_resp_cache.clear()
            self._memory_resp_cache[cache_key] = (ver_tuple, etag, raw_bytes)
        if if_none_match and if_none_match == etag:
            return int(HTTPStatus.NOT_MODIFIED), etag, b""
        return 200, etag, raw_bytes

    def _try_reserve_restore_cid(self, agent: str, cid: str) -> bool:
        """在互斥锁内原子检查 60s 幂等冷却并预占位，彻底消除并发恢复请求同时通过检查的竞态窗口。"""
        ag = normalize_agent_id(agent)
        cid_low = cid.strip().lower()
        now = time.time()
        with self._restoring_cids_lock:
            expired = [k for k, ts in self._restoring_cids.items() if (now - ts) >= 60.0]
            for k in expired:
                self._restoring_cids.pop(k, None)
            if (ag, cid_low) in self._restoring_cids:
                return False
            self._restoring_cids[(ag, cid_low)] = now
            return True

    def _release_restore_cid(self, agent: str, cid: str) -> None:
        key = (normalize_agent_id(agent), cid.strip().lower())
        with self._restoring_cids_lock:
            self._restoring_cids.pop(key, None)

    def _is_cid_currently_active(
        self,
        agent: str,
        cid: str,
        *,
        live_instances: list[dict[str, Any]] | None = None,
        unmanaged_procs: list[dict[str, Any]] | None = None,
    ) -> tuple[bool, str]:
        """三方交集检查：受管活跃实例 ∪ 未纳管野生进程 ∪ AGY presence/<uuid>.lock。"""
        ag = normalize_agent_id(agent)
        cid_low = cid.strip().lower()

        insts = (
            live_instances
            if live_instances is not None
            else engine.load_live_instances(cleanup_stale=False, refresh_cid=True, agent=None)
        )
        for inst in insts:
            if (
                normalize_agent_id(inst.get("agent") or "agy") == ag
                and str(inst.get("last_conversation_id") or "").strip().lower() == cid_low
            ):
                return True, "managed_active"

        unms = (
            unmanaged_procs
            if unmanaged_procs is not None
            else engine.get_unmanaged_processes(instances=insts, agent=ag)
        )
        for unm in unms:
            if (
                normalize_agent_id(unm.get("agent") or "agy") == ag
                and str(unm.get("conversation_id") or "").strip().lower() == cid_low
            ):
                return True, "unmanaged_active"

        if ag == "agy" and engine.is_agy_presence_lock_active(cid_low):
            return True, "presence_lock_active"
        return False, ""

    def restore_session_memory(
        self,
        body: dict[str, Any],
        *,
        _preloaded_live: tuple[list[dict[str, Any]], list[dict[str, Any]]] | None = None,
    ) -> tuple[int, dict[str, Any]]:
        """安全原位恢复单条会话记忆：严格从服务端记忆读取 cwd/cid/agent/base_argv，绝不信任客户端传入参数。"""
        if self._busy:
            return 409, {"ok": False, "code": "busy", "error": "当前正在执行切号或升级操作，请稍后再恢复会话。"}

        mem_id = str(body.get("memory_id") or "").strip()
        if not session_memory.is_valid_memory_id(mem_id):
            return 400, {"ok": False, "code": "invalid_memory_id", "error": "无效的会话记忆 ID。"}

        proj, entry = session_memory.find_memory_entry(mem_id)
        if proj is None or entry is None:
            return 404, {"ok": False, "code": "not_found", "error": "未找到该会话记忆，可能已被清理。"}

        ag = normalize_agent_id(entry.get("agent") or "agy")
        cid = session_memory.validate_conversation_id(entry.get("conversation_id"), ag)
        if not cid:
            return 400, {"ok": False, "code": "unsupported_resume", "error": f"{ag.upper()} 暂不支持会话 ID 原位恢复。"}

        if not self._try_reserve_restore_cid(ag, cid):
            return 409, {
                "ok": False,
                "code": "restoring_cooldown",
                "error": "该会话刚刚已触发恢复，请等待终端窗口加载完成（60 秒防重复保护）。",
            }

        keep_reservation = False
        try:
            if _preloaded_live is not None:
                live_insts, live_unms = _preloaded_live
            else:
                live_insts = engine.load_live_instances(cleanup_stale=True, refresh_cid=True, agent=None)
                live_unms = engine.get_unmanaged_processes(instances=live_insts, agent=ag)

            is_live, live_reason = self._is_cid_currently_active(
                ag, cid, live_instances=live_insts, unmanaged_procs=live_unms
            )
            if is_live:
                return 409, {
                    "ok": False,
                    "code": live_reason or "already_running",
                    "error": "该会话当前已在某个终端窗口中运行，为避免会话锁冲突已阻止重复拉起。",
                }

            saved_cwd = str(entry.get("cwd") or "")
            proj_root = str(proj.get("project_root") or "")
            allow_fallback = bool(body.get("use_project_root", True)) and ag != "claude"
            ok_cwd, chosen_cwd, cwd_warn, used_fb = session_memory.validate_restore_cwd(
                saved_cwd, fallback_root=(proj_root if allow_fallback else "")
            )
            if not ok_cwd:
                if ag == "claude" and proj_root and saved_cwd != proj_root:
                    return 400, {
                        "ok": False,
                        "code": "claude_cwd_missing",
                        "error": f"原工作树目录已不存在（{saved_cwd}）。Claude Code 会话文件绑定原目录路径，换目录将无法加载历史记录，请复制命令或重建目录后恢复。",
                    }
                return 400, {"ok": False, "code": cwd_warn or "cwd_missing", "error": f"项目目录不存在或不可用：{saved_cwd or proj_root}"}

            cfg = ui_config.load_ui_config(readonly=True)
            req_preset_id = str(body.get("preset_id") or "").strip()
            if req_preset_id:
                eff_preset = ui_config.find_preset(req_preset_id, cfg)
            else:
                eff_preset, _ = ui_config.resolve_effective_preset(cfg, cid, chosen_cwd)

            final_argv_r, wrap_cmd_only, _ = session_memory.build_resume_commands(
                ag, cid, entry.get("base_argv") or [], eff_preset
            )
            is_danger_restore = eff_preset.get("risk") == "danger" or any(
                f in ("--dangerously-skip-permissions", "--dangerously-bypass-approvals-and-sandbox")
                for f in final_argv_r
            )
            if is_danger_restore and not bool(body.get("confirm_danger", False)):
                return 409, {
                    "ok": False,
                    "code": "danger_preset_confirm_required",
                    "error": f"会话恢复命令包含高权限跳过参数（预设：{eff_preset.get('name')}），请确认后再恢复。",
                }

            req_app = str(body.get("app") or "").strip()
            pref_app = req_app or str(entry.get("last_app") or "Terminal")
            app = self._normalize_terminal_launch_app(pref_app)

            cwd_path = Path(chosen_cwd)
            full_cmd = f"cd {shlex.quote(str(cwd_path))} && {wrap_cmd_only}"

            launched = self._exec_terminal_app_launch(app, cwd_path, wrap_cmd_only, full_cmd)
            if launched:
                keep_reservation = True
                with self._restoring_cids_lock:
                    self._restoring_cids[(ag, cid.strip().lower())] = time.time()
                session_memory.patch_memory_entry(mem_id, mark_restored=True)

            self._invalidate_procs_cache()
            self._bump_state_rev()
            proj_disp = str(proj.get("project_display") or cwd_path.name)
            self._add_log(
                "terminal",
                "ok" if launched else "info",
                f"恢复项目会话 · {get_adapter(ag).short_label}",
                f"{proj_disp} · {app} · {cid[:8]}",
            )
            fb_tip = "（原工作树已移除，已在主仓库根目录恢复）" if used_fb else ""
            return 200, {
                "ok": True,
                "memory_id": mem_id,
                "launched": launched,
                "app": app,
                "cwd": str(cwd_path),
                "used_fallback_root": used_fb,
                "command": full_cmd,
                "message": (
                    f"已在 {app} 中原位恢复 {proj_disp} 的 {get_adapter(ag).short_label} 会话{fb_tip}。"
                    if launched
                    else f"{app} 不支持自动弹窗，已生成恢复命令（可直接粘贴执行）："
                ),
            }
        finally:
            if not keep_reservation:
                self._release_restore_cid(ag, cid)

    def restore_project_memories(self, body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        """整项目串行恢复断开会话（单批硬上限 8 个、强制串行间隔 300~5000ms、全局互斥锁防并发弹窗风暴）。"""
        if self._busy:
            return 409, {"ok": False, "code": "busy", "error": "当前正在执行切号或升级操作，请稍后再恢复。"}

        if not self._batch_restore_lock.acquire(blocking=False):
            return 409, {"ok": False, "code": "batch_in_progress", "error": "已有批量恢复任务正在执行，请等待完成。"}

        try:
            proj_key = str(body.get("project_key") or "").strip()
            raw_ids = body.get("memory_ids")
            req_ids = [str(x).strip() for x in raw_ids if session_memory.is_valid_memory_id(x)] if isinstance(raw_ids, list) else []
            if not proj_key and not req_ids:
                return 400, {"ok": False, "error": "必须提供 project_key 或 memory_ids。"}

            try:
                max_count = min(8, max(1, int(body.get("max_count") or 4)))
            except (TypeError, ValueError):
                max_count = 4
            try:
                interval_ms = min(5000, max(300, int(body.get("interval_ms") or 600)))
            except (TypeError, ValueError):
                interval_ms = 600

            live_insts = engine.load_live_instances(cleanup_stale=True, refresh_cid=True, agent=None)
            live_unms = engine.get_unmanaged_processes(instances=live_insts, agent=None)
            cfg = ui_config.load_ui_config(readonly=True)
            view = session_memory.build_memory_view(
                live_instances=live_insts,
                unmanaged_procs=live_unms,
                cfg=cfg,
                project_filter=proj_key if not req_ids else "",
                limit=200,
            )

            candidates: list[dict[str, Any]] = []
            id_allow = set(req_ids)
            for p in (view.get("projects") or []):
                for item in (p.get("items") or []):
                    if id_allow and item.get("memory_id") not in id_allow:
                        continue
                    candidates.append(item)

            if not candidates:
                return 200, {"ok": True, "restored": [], "skipped": [], "failed": [], "message": "该项目当前没有待恢复的断开会话。"}

            selected = candidates[:max_count]
            skipped_overflow = [x["memory_id"] for x in candidates[max_count:]]
            req_app = str(body.get("app") or "").strip()
            req_preset = str(body.get("preset_id") or "").strip()
            confirm_danger = bool(body.get("confirm_danger", False))

            restored: list[dict[str, Any]] = []
            skipped: list[dict[str, Any]] = [{"memory_id": mid, "reason": "exceeded_max_count"} for mid in skipped_overflow]
            failed: list[dict[str, Any]] = []

            for idx, item in enumerate(selected):
                mid = str(item.get("memory_id") or "")
                if item.get("effective_preset_risk") == "danger" and not confirm_danger:
                    skipped.append({"memory_id": mid, "reason": "danger_preset_skipped"})
                    continue
                if idx > 0:
                    time.sleep(interval_ms / 1000.0)
                sub_body: dict[str, Any] = {
                    "memory_id": mid,
                    "confirm_danger": confirm_danger,
                }
                if req_app:
                    sub_body["app"] = req_app
                if req_preset:
                    sub_body["preset_id"] = req_preset
                code_r, res_r = self.restore_session_memory(sub_body, _preloaded_live=(live_insts, live_unms))
                if code_r == 200 and res_r.get("ok"):
                    restored.append({
                        "memory_id": mid,
                        "launched": bool(res_r.get("launched")),
                        "app": res_r.get("app"),
                        "command": res_r.get("command"),
                    })
                elif code_r == 409:
                    skipped.append({"memory_id": mid, "reason": res_r.get("code") or "already_running"})
                else:
                    failed.append({"memory_id": mid, "error": res_r.get("error") or "restore_failed"})

            self._bump_state_rev()
            return 200, {
                "ok": True,
                "restored": restored,
                "skipped": skipped,
                "failed": failed,
                "total_candidates": len(candidates),
                "message": f"已完成批量恢复：成功处理 {len(restored)} 个，跳过 {len(skipped)} 个，失败 {len(failed)} 个。",
            }
        finally:
            self._batch_restore_lock.release()

    def patch_session_memory(self, body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        mem_id = str(body.get("memory_id") or "").strip()
        if not session_memory.is_valid_memory_id(mem_id):
            return 400, {"ok": False, "error": "无效的会话记忆 ID。"}
        pinned_arg: bool | None = None
        if "pinned" in body and body["pinned"] is not None:
            if not isinstance(body["pinned"], bool):
                return 400, {"ok": False, "error": "pinned 必须是布尔值。"}
            pinned_arg = body["pinned"]
        note_arg: str | None = None
        if "note" in body and body["note"] is not None:
            if not isinstance(body["note"], str):
                return 400, {"ok": False, "error": "note 必须是字符串。"}
            note_arg = body["note"]
        ok, entry = session_memory.patch_memory_entry(mem_id, pinned=pinned_arg, note=note_arg)
        if not ok or entry is None:
            return 404, {"ok": False, "error": "未找到该会话记忆。"}
        self._bump_state_rev()
        return 200, {"ok": True, "item": entry}

    def pin_project_memory(self, body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        pk = str(body.get("project_key") or "").strip()
        if not pk or len(pk) > 200:
            return 400, {"ok": False, "error": "无效的项目标识。"}
        pinned = bool(body.get("pinned", True))
        ok = session_memory.set_project_pinned(pk, pinned)
        if not ok:
            return 404, {"ok": False, "error": "未找到该项目的会话记忆。"}
        self._bump_state_rev()
        return 200, {"ok": True, "project_key": pk, "pinned": pinned}

    def delete_session_memory(self, body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        force_unpin = bool(body.get("force_unpin", False))
        raw_ids = body.get("memory_ids")
        if isinstance(raw_ids, list):
            if not raw_ids:
                return 400, {"ok": False, "error": "请选择至少一条要删除的会话记忆。"}
            valid_ids = [str(x).strip() for x in raw_ids if session_memory.is_valid_memory_id(x)]
            if not valid_ids:
                return 400, {"ok": False, "error": "无效的会话记忆 ID 列表。"}
            insts = self._cached_instances or engine.load_live_instances(cleanup_stale=False, refresh_cid=False)
            live_set = {
                (normalize_agent_id(i.get("agent") or "agy"), str(i.get("last_conversation_id") or "").strip().lower())
                for i in insts
                if str(i.get("last_conversation_id") or "").strip()
            }
            res = session_memory.delete_memory_entries(
                valid_ids,
                force_unpin=force_unpin,
                live_cids=live_set,
            )
            if res.get("deleted", 0) > 0:
                self._bump_state_rev()
                self._add_log("terminal", "info", "批量删除断开记忆", f"已移除 {res['deleted']} 条会话记忆")
            return 200, {"ok": True, **res}

        mem_id = str(body.get("memory_id") or "").strip()
        ok, reason, _ = session_memory.delete_memory_entry(mem_id, force_unpin=force_unpin)
        if not ok:
            if reason == "pinned_protected":
                return 409, {"ok": False, "code": "pinned_protected", "error": "该会话记忆已置顶保护，请先取消置顶后再移除。"}
            if reason == "invalid_id":
                return 400, {"ok": False, "error": "无效的会话记忆 ID。"}
            return 404, {"ok": False, "error": "未找到该会话记忆。"}
        self._bump_state_rev()
        return 200, {"ok": True, "memory_id": mem_id}

    def cleanup_project_session_memory(self, body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        pk = str(body.get("project_key") or "").strip()
        if not pk or len(pk) > 200:
            return 400, {"ok": False, "error": "无效的项目标识。"}
        inc_pin = bool(body.get("include_pinned", False))
        insts = self._cached_instances or engine.load_live_instances(cleanup_stale=False, refresh_cid=False)
        live_set = {
            (normalize_agent_id(i.get("agent") or "agy"), str(i.get("last_conversation_id") or "").strip().lower())
            for i in insts
            if str(i.get("last_conversation_id") or "").strip()
        }
        found, deleted, kept = session_memory.cleanup_project_memory(
            pk, include_pinned=inc_pin, live_cids=live_set
        )
        if not found:
            return 404, {"ok": False, "error": "未找到该项目的会话记忆。"}
        self._bump_state_rev()
        return 200, {"ok": True, "deleted": deleted, "kept": kept}

    def prune_session_memory(self, body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        try:
            days = int(body.get("older_than_days") or session_memory.RETENTION_DAYS_DEFAULT)
        except (TypeError, ValueError):
            return 400, {"ok": False, "error": "older_than_days 必须是整数。"}
        if days < 1 or days > 3650:
            return 400, {"ok": False, "error": "older_than_days 超出允许范围（1~3650）。"}
        keep_pinned = bool(body.get("keep_pinned", True))
        dry_run = bool(body.get("dry_run", True))
        if not dry_run and not bool(body.get("confirm", False)):
            return 400, {"ok": False, "error": "执行物理过期清理需传入 confirm=true。"}
        insts = self._cached_instances or engine.load_live_instances(cleanup_stale=False, refresh_cid=False)
        live_set = {
            (normalize_agent_id(i.get("agent") or "agy"), str(i.get("last_conversation_id") or "").strip().lower())
            for i in insts
            if str(i.get("last_conversation_id") or "").strip()
        }
        res = session_memory.prune_expired_memories(
            older_than_days=days,
            keep_pinned=keep_pinned,
            dry_run=dry_run,
            live_cids=live_set,
        )
        if not dry_run:
            self._bump_state_rev()
        return 200, {"ok": True, "dry_run": dry_run, **res}

    def _maybe_auto_refresh_quota(
        self,
        cfg: dict[str, Any],
        agent: str,
        provider: Any,
        enriched_accounts: list[dict[str, Any]],
        all_agents_accounts: dict[str, list[dict[str, Any]]] | None = None,
    ) -> None:
        """全平台防封号错峰自动刷新：
        - 当前查看平台按设定周期（默认 30 分钟，最低 15 分钟）刷新；
        - 其他未切过去查看的平台（Claude / Codex / Copilot / AGY）自动按兜底周期（max(设定周期, 30 分钟)）定期轮询保鲜；
        - 全局严格串行，每次仅刷新 1 个最久未更新账号，账号间随机间隔 45~90 秒并带抖动。
        """
        if self._busy or provider.name not in ("magpie", "native"):
            return
        if self._manual_refresh_state.get("active"):
            return
        sp = cfg.get("switch_policy") or {}
        interval_min = int(sp.get("quota_auto_refresh_minutes") or 0)
        if interval_min <= 0:
            return
        now = time.time()
        # 刚执行过手动刷新后 60 秒内不触发自动刷新，避免叠加请求
        if (now - self._last_manual_refresh_at) < 60.0:
            return

        import random
        from datetime import datetime

        base_interval = max(900.0, interval_min * 60.0)
        bg_fallback_interval = max(base_interval, 1800.0)
        auto_switch_on = bool(sp.get("auto_switch_enabled"))
        threshold = int(sp.get("low_quota_threshold") or 0)
        dimension = str(sp.get("dimension") or "combined")
        live_agents = {
            normalize_agent_id(i.get("agent") or i.get("cli_agent") or "agy")
            for i in (self._cached_instances or [])
        }

        def _parse_read_ts(acc: dict[str, Any]) -> float:
            raw = acc.get("quota_read_at")
            if isinstance(raw, str) and raw:
                try:
                    return datetime.fromisoformat(raw.replace("Z", "+00:00")).timestamp()
                except Exception:
                    return 0.0
            return 0.0

        scan_map: dict[str, list[dict[str, Any]]] = (
            all_agents_accounts if isinstance(all_agents_accounts, dict) else {agent: enriched_accounts}
        )
        # 挑选启用且未过期的四大配额平台（AGY / Codex / Claude Code / GitHub Copilot）账号（含 Magpie 与本地独立 Keychain 槽位，跳过 kimi/deepseek）
        # 优先级：-1=到点重置 > 0=活跃账号(当前页或有活终端) > 1=当前页备选 > 2=其他平台兜底定期保鲜
        candidates: list[tuple[int, float, str, str, bool, float, bool, bool]] = []
        # 预建本地槽位 origin 映射（用于识别同邮箱与 Magpie 共管且非 isolated_oauth 的槽位，在挑号阶段直接跳过后台 native 抢跑）
        slot_origin_by_key: dict[str, str] = {}
        for s_item in (cfg.get("standalone_slots") or []):
            if isinstance(s_item, dict) and s_item.get("user"):
                s_ag = normalize_agent_id(s_item.get("cli_agent") or "agy")
                s_u = str(s_item.get("user") or "").strip().lower()
                slot_origin_by_key[f"{s_ag}:{s_u}"] = str(s_item.get("token_origin") or "")
        mp_hydrated = self._cached_accounts_by_agent is not None
        mp_errs = self._cached_errors_by_agent or {}

        for ag_key, acc_list in scan_map.items():
            norm_ag = normalize_agent_id(ag_key)
            if norm_ag not in ("agy", "codex", "claude", "copilot") or not acc_list:
                continue
            is_cur_tab = norm_ag == normalize_agent_id(agent)
            has_live_terminals = norm_ag in live_agents
            for acc in acc_list:
                is_native_acc = acc.get("source") == "native"
                user = str(acc.get("user") or "").strip()
                # Magpie 混合池模式下：
                # 1) 首次 Magpie 账号列表尚未加载完成（None）或该平台 Magpie 查询报错时，挑号阶段直接跳过非 isolated_oauth 的本地槽位，杜绝冷启动误判为纯本地槽位后触发共管拦截；
                # 2) 若同邮箱在 Magpie 已存在（例如 Magpie 端过期而改回显本地槽位）且本地槽位非 isolated_oauth，跳过后台 native 刷新，避免循环共管拦截与虚假 warn 退避。
                if is_native_acc and provider.name == "magpie":
                    s_orig = slot_origin_by_key.get(f"{norm_ag}:{user.lower()}", "")
                    if s_orig != "isolated_oauth":
                        if (not mp_hydrated) or bool(mp_errs.get(norm_ag)):
                            continue
                        if self._is_also_in_magpie_or_unknown(norm_ag, user.lower(), provider):
                            continue
                # 四大配额平台的本地 Keychain 槽位均支持后台无损独立查额（不篡改当前活跃号），激活与备选槽位均可参与自动错峰巡检；
                # 仅跳过未录入凭据的占位槽位或默认未入槽临时标签（尤其是 Claude 未入槽默认标签，后台绝不读第三方钥匙串亦不空转重试）。
                if is_native_acc and norm_ag == "claude" and user.startswith("当前官方登录账号"):
                    continue
                if is_native_acc and not (
                    acc.get("active")
                    or (acc.get("has_keychain_slot", True) and not user.startswith("当前官方登录账号"))
                ):
                    continue
                if not user or acc.get("sign_in_expired"):
                    continue
                is_enabled_acc = bool(acc.get("enabled", True))
                raw_enabled_acc = bool(acc.get("manual_enabled", is_enabled_acc))
                if "auto_refresh_enabled" in acc:
                    manual_ar_acc = bool(acc.get("manual_auto_refresh", True))
                    eff_ar_acc = bool(acc.get("auto_refresh_enabled", True))
                else:
                    m_ar_raw = _get_account_meta(cfg.get("account_meta") or {}, user, norm_ag).get("auto_refresh", True)
                    manual_ar_acc = m_ar_raw is not False
                    exh_w, _ = _inspect_exhausted_reset_state(
                        acc,
                        dimension=dimension,
                        low_threshold=threshold,
                        is_active=bool(acc.get("active")),
                        raw_enabled=raw_enabled_acc,
                        now=now,
                    )
                    eff_oz = _account_effective_remaining(acc, dimension)
                    force_ar_acc = (m_ar_raw == "force") and not (eff_oz is not None and eff_oz <= 0.0)
                    eff_ar_acc = bool(manual_ar_acc and (force_ar_acc or not exh_w))
                # 用户已手动关闭该账号自动刷新：完全跳过后台定时刷新与到点复核
                if not manual_ar_acc:
                    continue
                read_ts = _parse_read_ts(acc)
                user_key = f"{norm_ag}:{user.lower()}"
                legacy_key = f"{norm_ag}:{user}"
                backoff_until = max(
                    self._auto_quota_user_backoff_until.get(user_key, 0.0),
                    self._auto_quota_user_backoff_until.get(legacy_key, 0.0),
                )
                if now < backoff_until:
                    continue
                last_auto = max(
                    self._auto_quota_user_last_at.get(user_key, 0.0),
                    self._auto_quota_user_last_at.get(legacy_key, 0.0),
                )
                latest_ts = max(read_ts, last_auto)

                reset_due = False
                for win in (acc.get("windows") or []):
                    rem = win.get("remaining")
                    resets_raw = win.get("resetsAt") or win.get("resets_at")
                    if isinstance(rem, (int, float)) and rem <= 5.0 and isinstance(resets_raw, str) and resets_raw:
                        try:
                            resets_ts = datetime.fromisoformat(resets_raw.replace("Z", "+00:00")).timestamp()
                            if now >= resets_ts + 20.0 and latest_ts < resets_ts:
                                reset_due = True
                                break
                        except Exception:
                            pass

                is_active_fast = False
                # 已启用备选的账号严格遵守用户设定的刷新周期（如 15 分钟）；「已停用（不参与自动切号）」的未过期账号按低优先级（≥30 分钟）更新面板展示额度
                acc_interval = base_interval if is_enabled_acc else bg_fallback_interval
                # Magpie Claude 账号刷新会在 Magpie 内部派生独立的 `claude -p /usage` 子进程（极重且易触发 macOS TCC 校验），保持 30m/2h 严格限频；
                # 本地独立 Claude 槽位走纯 HTTPS OAuth 接口（零子进程、零 TCC），按标准周期巡检即可。
                if norm_ag == "claude" and not is_native_acc:
                    if not (is_cur_tab or has_live_terminals) or not is_enabled_acc:
                        acc_interval = max(acc_interval, 7200.0)
                    else:
                        acc_interval = max(acc_interval, 1800.0)
                    if reset_due and latest_ts > 0 and (now - latest_ts) < 600.0:
                        reset_due = False
                else:
                    if reset_due and latest_ts > 0 and (now - latest_ts) < 300.0:
                        reset_due = False
                    if acc.get("active") and has_live_terminals:
                        # 当前正在受管终端中活跃运行消耗额度的主账号：即使未开启自动切号也按 ≤10 分钟保鲜；开启自动切号且接近阈值时加密至 5 分钟
                        act_rem = _account_bottleneck_remaining(acc, dimension)
                        if auto_switch_on and threshold > 0 and act_rem is not None and act_rem <= float(max(25, threshold + 15)):
                            acc_interval = min(base_interval, 300.0)
                        else:
                            acc_interval = min(base_interval, 600.0)
                        is_active_fast = acc_interval < base_interval

                # 额度已耗尽/几乎耗尽且有未来重置时间的账号：在重置时间到点前自动休眠停刷，仅在到点（reset_due）时放行单次重置复核
                if not eff_ar_acc and not reset_due:
                    continue
                if not reset_due and latest_ts > 0 and (now - latest_ts) < acc_interval:
                    continue
                if reset_due and (is_enabled_acc or acc.get("auto_excluded_zero") or acc.get("active")):
                    priority_rank = -1
                elif acc.get("active") and (is_cur_tab or has_live_terminals):
                    priority_rank = 0
                elif (reset_due and not is_enabled_acc) or (is_enabled_acc and (is_cur_tab or acc.get("active"))):
                    priority_rank = 1
                elif is_enabled_acc:
                    priority_rank = 2
                else:
                    priority_rank = 3
                candidates.append((priority_rank, latest_ts, norm_ag, user, reset_due, acc_interval, is_active_fast, is_native_acc))

        if not candidates:
            return
        candidates.sort(key=lambda item: (item[0], item[1]))
        target_agent = candidates[0][2]
        target_user = candidates[0][3]
        is_reset_refresh = candidates[0][4]
        target_interval = candidates[0][5]
        is_active_fast = candidates[0][6]
        target_is_native = candidates[0][7]
        target_key = f"{target_agent}:{target_user.lower()}"
        target_also_in_mp = self._is_also_in_magpie_or_unknown(target_agent, target_user.lower(), provider)

        with self._auto_quota_lock:
            if self._auto_quota_running or now < self._auto_quota_next_allowed_at:
                return
            self._auto_quota_running = True
            # 每次自动刷新单个账号后，强制全局错峰冷却 45~90 秒，绝不同步并发刷多个账号
            stagger_sec = random.uniform(45.0, 90.0)
            # 单账号加正向随机抖动，避免机械整点周期
            jitter_sec = random.uniform(0.0, min(target_interval * 0.12, 30.0))
            self._auto_quota_user_last_at[target_key] = now + jitter_sec
            self._auto_quota_next_allowed_at = now + stagger_sec

        def _bg() -> None:
            t0 = time.time()
            with self._manual_refresh_lock:
                if target_key in self._refresh_inflight:
                    with self._auto_quota_lock:
                        self._auto_quota_running = False
                        self._auto_quota_user_last_at[target_key] = time.time() - max(0.0, target_interval - 120.0)
                    return
                self._refresh_inflight.add(target_key)
            try:
                if target_is_native:
                    ok, msg = _call_native_refresh_quota(
                        target_agent,
                        target_user,
                        is_background=True,
                        also_in_magpie=target_also_in_mp,
                    )
                else:
                    ok, msg = provider.refresh_quota(agent=target_agent, user=target_user)
                ms = int((time.time() - t0) * 1000)
                if is_reset_refresh:
                    title_prefix = f"额度重置复核（{target_agent.upper()}）"
                elif is_active_fast:
                    title_prefix = f"活跃账号自动巡检 {target_agent.upper()} 额度"
                else:
                    title_prefix = f"自动错峰刷新 {target_agent.upper()} 额度"
                auto_src = "reset_recheck" if is_reset_refresh else "auto"
                if ok:
                    with self._auto_quota_lock:
                        for k_clr in (target_key, f"{target_agent}:{target_user}"):
                            self._auto_quota_user_fail_streak.pop(k_clr, None)
                            self._auto_quota_user_backoff_until.pop(k_clr, None)
                    self._record_last_quota_refresh(target_agent, auto_src, 1, 0, user=target_user)
                    self._invalidate_accounts_cache(drop_data=False)
                    if not target_is_native or provider.name == "native":
                        try:
                            self._refresh_accounts_sync(ui_config.load_ui_config(), passive=True, only_agent=target_agent)
                        except TypeError:
                            self._refresh_accounts_sync(ui_config.load_ui_config())
                    else:
                        with self._accounts_lock:
                            snap_map = dict(self._cached_accounts_by_agent or {})
                            snap_errs = dict(self._cached_errors_by_agent or {})
                        self._maybe_auto_switch(snap_map, snap_errs, ui_config.load_ui_config(), async_run=True)
                    recovered_quota = True
                    if is_reset_refresh:
                        eff_wins_now: list[dict[str, Any]] | None = None
                        if target_is_native:
                            slot_now = next(
                                (
                                    s
                                    for s in (ui_config.load_ui_config(readonly=True).get("standalone_slots") or [])
                                    if normalize_agent_id(s.get("cli_agent") or "agy") == target_agent
                                    and str(s.get("user") or "").strip().lower() == target_user.lower()
                                ),
                                None,
                            )
                            if slot_now:
                                eff_wins_now = slot_now.get("cached_windows") or []
                        if eff_wins_now is not None:
                            bn_now = _account_bottleneck_remaining({"windows": eff_wins_now}, dimension)
                            recovered_quota = bool(bn_now is not None and bn_now > max(5.0, float(threshold)))
                    if is_reset_refresh and recovered_quota:
                        title_prefix = f"额度已重置恢复（{target_agent.upper()}）"
                        detail_msg = f"账号 {target_user} 已到点重置并恢复可用额度，随时可切回使用"
                    elif is_reset_refresh:
                        detail_msg = f"账号 {target_user} 已完成到点复核（当前瓶颈配额尚未恢复）"
                    else:
                        detail_msg = f"账号 {target_user} 额度已更新，可参与备选切号"
                    self._add_log("account", "ok" if (is_reset_refresh and recovered_quota) else "info", title_prefix, detail_msg, duration_ms=ms)
                elif str(msg or "").startswith("[BUSY]") or str(msg or "").startswith("[CO_MANAGED]"):
                    # 本地单飞互斥、后台探针活跃或 Magpie 共管礼貌避让：不属于外部接口错误，推迟一个周期（或 120s），绝不写 warn、不记失败、不累计退避
                    defer_back = 0.0 if str(msg or "").startswith("[CO_MANAGED]") else max(0.0, target_interval - 120.0)
                    with self._auto_quota_lock:
                        self._auto_quota_user_last_at[target_key] = time.time() - defer_back
                elif str(msg or "").startswith("[TIMEOUT]"):
                    # 偶发超时轻量化处理：首次仅记普通日志并在 2 分钟后重试（不记硬失败）；连续 ≥2 次再写 warn，且活跃账号退避封顶 10 分钟
                    clean_to = str(msg).replace("[TIMEOUT]", "").strip() or "读取额度超时"
                    with self._auto_quota_lock:
                        streak = self._auto_quota_user_fail_streak.get(target_key, 0) + 1
                        self._auto_quota_user_fail_streak[target_key] = streak
                        now_to = time.time()
                        if streak == 1:
                            retry_in = 120.0
                            self._auto_quota_user_last_at[target_key] = now_to - max(0.0, target_interval - retry_in)
                            self._auto_quota_user_backoff_until[target_key] = now_to + retry_in
                        else:
                            max_cap = 600.0 if (is_active_fast or candidates[0][0] <= 0) else 1800.0
                            retry_in = min(max_cap, 300.0 * (2 ** min(streak - 2, 2)))
                            self._auto_quota_user_last_at[target_key] = now_to
                            self._auto_quota_user_backoff_until[target_key] = now_to + retry_in
                    if streak == 1:
                        self._add_log(
                            "account",
                            "info",
                            f"{title_prefix}超时（稍后自动重试）",
                            f"账号 {target_user}：{clean_to}（保留上次有效额度，约 2 分钟后自动重试）",
                            duration_ms=ms,
                        )
                    else:
                        self._add_log(
                            "account",
                            "warn",
                            f"{title_prefix}连续超时",
                            f"账号 {target_user}：{clean_to}（连续第 {streak} 次超时，已退避 {int(retry_in // 60)} 分钟后再试，保留上次有效额度）",
                            duration_ms=ms,
                        )
                elif str(msg or "").startswith("[RATE_LIMITED]"):
                    # 远端接口 429 限流：自动礼貌退避 15 分钟后再巡检
                    with self._auto_quota_lock:
                        now_rl = time.time()
                        self._auto_quota_user_last_at[target_key] = now_rl
                        self._auto_quota_user_backoff_until[target_key] = now_rl + 900.0
                    clean_rl = str(msg).replace("[RATE_LIMITED]", "").strip()
                    self._add_log("account", "info", f"{title_prefix}触发限流保护", f"账号 {target_user}：{clean_rl}（已退避 15 分钟）", duration_ms=ms)
                else:
                    self._record_last_quota_refresh(target_agent, auto_src, 0, 1, user=target_user, err_code="error")
                    self._invalidate_accounts_cache(drop_data=False)
                    # 刷新失败时指数退避（15 → 30 → 60 分钟），绝不每 3 分钟反复高频撞接口
                    with self._auto_quota_lock:
                        streak = self._auto_quota_user_fail_streak.get(target_key, 0) + 1
                        self._auto_quota_user_fail_streak[target_key] = streak
                        backoff_sec = min(3600.0, 900.0 * (2 ** min(streak - 1, 2)))
                        now_ts = time.time()
                        self._auto_quota_user_last_at[target_key] = now_ts
                        self._auto_quota_user_backoff_until[target_key] = now_ts + backoff_sec
                    self._add_log(
                        "account",
                        "warn",
                        f"{title_prefix}失败",
                        f"账号 {target_user}：{msg}（连续第 {streak} 次失败，已自动退避 {int(backoff_sec // 60)} 分钟后再试）",
                        duration_ms=ms,
                    )
            except Exception as exc:
                with self._auto_quota_lock:
                    streak = self._auto_quota_user_fail_streak.get(target_key, 0) + 1
                    self._auto_quota_user_fail_streak[target_key] = streak
                    backoff_sec = min(3600.0, 900.0 * (2 ** min(streak - 1, 2)))
                    now_ts = time.time()
                    self._auto_quota_user_last_at[target_key] = now_ts
                    self._auto_quota_user_backoff_until[target_key] = now_ts + backoff_sec
                self._add_log(
                    "account",
                    "warn",
                    f"自动刷新 {target_agent.upper()} 额度异常",
                    f"账号 {target_user}：{exc}（已自动退避 {int(backoff_sec // 60)} 分钟后再试）",
                )
            finally:
                with self._manual_refresh_lock:
                    self._refresh_inflight.discard(target_key)
                with self._auto_quota_lock:
                    self._auto_quota_running = False

        self._spawn_bg_thread(_bg, name=f"sk-auto-quota-{target_agent}")

    def adopt_unmanaged(self, body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        """优雅结束指定的未纳管 CLI 进程并在原项目目录以受管 wrap 命令恢复同一会话（仅本机回环可用）。"""
        raw_pids = body.get("pids")
        if not isinstance(raw_pids, list) or not raw_pids:
            return 400, {"ok": False, "error": "请至少选择一个未纳管窗口。"}
        req_pids: list[int] = []
        for item in raw_pids[:20]:
            try:
                p = int(item)
                if p > 1 and p not in req_pids:
                    req_pids.append(p)
            except (TypeError, ValueError):
                continue
        if not req_pids:
            return 400, {"ok": False, "error": "无效的进程 PID 列表。"}

        preferred_app = str(body.get("app") or "").strip()
        live_unmanaged = engine.get_unmanaged_processes()
        live_by_pid = {int(w["pid"]): w for w in live_unmanaged if isinstance(w.get("pid"), int)}

        adopted: list[dict[str, Any]] = []
        failed: list[dict[str, Any]] = []

        for pid in req_pids:
            info = live_by_pid.get(pid)
            if not info:
                failed.append({"pid": pid, "reason": "进程已退出或不再位于未纳管列表中"})
                continue

            adopt_cmd = str(info.get("wrap_adopt_command") or info.get("adopt_command") or "").strip()
            cwd_str = str(info.get("cwd") or str(Path.home())).strip()
            cwd_norm = os.path.normpath(os.path.expanduser(cwd_str)) if cwd_str else str(Path.home())
            if not os.path.isabs(cwd_norm):
                cwd_norm = str(Path.home())
            cwd_path = Path(cwd_norm)
            project = str(info.get("project") or cwd_path.name)
            orig_app = str(info.get("app") or "Terminal")
            # 复用统一终端拉起能力（原生支持 iGhostVT 新标签挂载、iTerm2 与系统 Terminal，不再强行弹 Terminal.app）
            norm_pref = self._normalize_terminal_launch_app(preferred_app) if preferred_app else ""
            norm_orig = self._normalize_terminal_launch_app(orig_app)
            target_app = norm_pref if norm_pref in ("Terminal", "iTerm2", "iGhostVT") else (
                norm_orig if norm_orig in ("Terminal", "iTerm2", "iGhostVT") else "Terminal"
            )
            if target_app == "iTerm2" and not Path("/Applications/iTerm.app").exists():
                target_app = "Terminal"
            if target_app == "iGhostVT" and not engine.resolve_ighostvt_cli_bin():
                target_app = "Terminal"

            # 0) 二次核验父进程：若其父进程本身就是活着的 ShellKeep wrap，绝不杀子进程！
            ppid_target = int(info.get("ppid") or 0)
            if ppid_target > 1 and engine.is_live_shellkeep_wrap_pid(ppid_target):
                failed.append({"pid": pid, "project": project, "reason": "该终端实际已在受管 wrap 进程树下运行，已安全跳过"})
                continue

            # 1) 优雅发送 SIGTERM，等待最多 3 秒让原 CLI 落盘会话
            try:
                os.kill(pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
            except PermissionError:
                failed.append({"pid": pid, "project": project, "reason": "无权限结束该进程"})
                continue

            exited = False
            deadline = time.time() + 3.0
            while time.time() < deadline:
                try:
                    os.kill(pid, 0)
                except ProcessLookupError:
                    exited = True
                    break
                except PermissionError:
                    break
                time.sleep(0.12)

            if not exited:
                failed.append({"pid": pid, "project": project, "reason": "原进程 3 秒内未退出，请先手动 /exit 后再试"})
                continue

            # 2) 在原目录、原终端宿主中拉起受管 wrap 恢复命令
            cmd_str = f"cd {shlex.quote(str(cwd_path))} && {adopt_cmd}"
            launched = self._exec_terminal_app_launch(target_app, cwd_path, adopt_cmd, cmd_str)

            if launched:
                adopted.append({
                    "pid": pid,
                    "agent": info.get("agent") or "agy",
                    "project": project,
                    "cwd": str(cwd_path),
                    "conversation_id": info.get("conversation_id") or "",
                    "app": target_app,
                    "command": adopt_cmd,
                })
            else:
                failed.append({"pid": pid, "project": project, "reason": f"原进程已退出，但拉起 {target_app} 失败，请手动执行：{adopt_cmd}"})

        self._invalidate_procs_cache()
        all_ok = len(adopted) > 0 and len(failed) == 0
        summary = f"成功纳管 {len(adopted)} 个窗口" + (f"，失败 {len(failed)} 个" if failed else "")
        self._add_log("terminal", "ok" if all_ok else "warn", "一键无缝纳管未受管终端", summary, sessions=self._build_log_sessions(adopted))
        return 200, {
            "ok": all_ok,
            "can_continue_switch": all_ok,
            "adopted": adopted,
            "failed": failed,
            "message": summary,
        }

    def check_app_update(self, include_beta: bool | None = None) -> tuple[int, dict[str, Any]]:
        """通过 GitHub Releases API 在线检查 ShellKeep 新版本（零第三方依赖）。"""
        import urllib.error
        import urllib.request

        cfg = ui_config.load_ui_config()
        use_beta = (cfg.get("update_channel") == "beta") if include_beta is None else bool(include_beta)
        m = re.match(r"^https?://github\.com/([^/]+)/([^/]+?)(?:\.git|/)?$", REPO_URL.strip())
        if not m:
            return 400, {"ok": False, "error": "仓库地址格式无效，无法检查更新。"}
        owner, repo = m.group(1), m.group(2)
        api_url = (
            f"https://api.github.com/repos/{owner}/{repo}/releases?per_page=10"
            if use_beta
            else f"https://api.github.com/repos/{owner}/{repo}/releases/latest"
        )

        def _parse_ver(raw: str) -> tuple[int, int, int, int]:
            s = raw.strip().lstrip("vV")
            is_pre = 0 if ("-" in s or "beta" in s.lower() or "rc" in s.lower() or "alpha" in s.lower()) else 1
            nums = [int(x) for x in re.findall(r"\d+", s.split("-", 1)[0])[:3]]
            while len(nums) < 3:
                nums.append(0)
            return (nums[0], nums[1], nums[2], is_pre)

        req = urllib.request.Request(
            api_url,
            headers={
                "Accept": "application/vnd.github+json",
                "User-Agent": f"{APP_NAME}/{__version__}",
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                raw_body = resp.read().decode("utf-8", errors="ignore")
                payload = json.loads(raw_body)
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                return 200, {
                    "ok": True,
                    "has_update": False,
                    "current_version": __version__,
                    "latest_version": __version__,
                    "channel": "beta" if use_beta else "stable",
                    "release_url": f"{REPO_URL.rstrip('/')}/releases",
                    "message": "GitHub 仓库暂未发布 Release（推送代码并创建 Release 后即可自动在线检测）。",
                }
            return 502, {"ok": False, "error": f"连接 GitHub 检查更新失败（HTTP {exc.code}）"}
        except Exception as exc:
            # macOS Python 框架未安装 certifi 时可能报 SSL 校验失败，回退至系统 curl（走 macOS Keychain 信任链）
            curl_proc = subprocess.run(
                [
                    "curl", "-sS", "-L", "--max-time", "10",
                    "-H", "Accept: application/vnd.github+json",
                    "-H", f"User-Agent: {APP_NAME}/{__version__}",
                    "-w", "\n%{http_code}",
                    api_url,
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            if curl_proc.returncode != 0:
                return 502, {"ok": False, "error": f"检查更新超时或网络不可用：{exc}"}
            lines = (curl_proc.stdout or "").rsplit("\n", 1)
            body_txt = lines[0] if lines else ""
            code_txt = lines[1].strip() if len(lines) > 1 else ""
            if code_txt == "404":
                return 200, {
                    "ok": True,
                    "has_update": False,
                    "current_version": __version__,
                    "latest_version": __version__,
                    "channel": "beta" if use_beta else "stable",
                    "release_url": f"{REPO_URL.rstrip('/')}/releases",
                    "message": "GitHub 仓库暂未发布 Release（推送代码并创建 Release 后即可自动在线检测）。",
                }
            if code_txt != "200":
                return 502, {"ok": False, "error": f"连接 GitHub 检查更新失败（HTTP {code_txt or '?'}）"}
            try:
                payload = json.loads(body_txt)
            except Exception as parse_exc:
                return 502, {"ok": False, "error": f"解析 GitHub Release 数据失败：{parse_exc}"}

        rel: dict[str, Any] | None = None
        if isinstance(payload, list):
            valid = [r for r in payload if isinstance(r, dict) and not r.get("draft")]
            rel = valid[0] if valid else None
        elif isinstance(payload, dict) and payload.get("tag_name"):
            rel = payload

        if not rel:
            return 200, {
                "ok": True,
                "has_update": False,
                "current_version": __version__,
                "latest_version": __version__,
                "channel": "beta" if use_beta else "stable",
                "release_url": f"{REPO_URL.rstrip('/')}/releases",
                "message": "当前暂无可用更新版本。",
            }

        latest_tag = str(rel.get("tag_name") or "").strip()
        latest_clean = latest_tag.lstrip("vV") or __version__
        has_update = _parse_ver(latest_tag) > _parse_ver(__version__)
        release_url = str(rel.get("html_url") or f"{REPO_URL.rstrip('/')}/releases")
        notes = str(rel.get("body") or "").strip()[:1200]
        published_at = str(rel.get("published_at") or "")

        asset_url = ""
        asset_name = ""
        asset_size = 0
        for a in (rel.get("assets") or []):
            if not isinstance(a, dict):
                continue
            aname = str(a.get("name") or "")
            aurl = str(a.get("browser_download_url") or "")
            if aurl and aname.lower().endswith((".dmg", ".zip", ".pkg")):
                asset_url = aurl
                asset_name = aname
                try:
                    asset_size = int(a.get("size") or 0)
                except (TypeError, ValueError):
                    asset_size = 0
                if "shellkeep" in aname.lower() or "macos" in aname.lower():
                    break

        return 200, {
            "ok": True,
            "has_update": has_update,
            "current_version": __version__,
            "latest_version": latest_clean,
            "latest_tag": latest_tag,
            "prerelease": bool(rel.get("prerelease")),
            "channel": "beta" if use_beta else "stable",
            "published_at": published_at,
            "notes": notes,
            "release_url": release_url,
            "asset_url": asset_url,
            "asset_name": asset_name,
            "asset_size": asset_size,
            "message": f"发现新版本 v{latest_clean}" if has_update else f"当前已是最新版本（v{__version__}）",
        }

    def get_update_download_progress(self) -> dict[str, Any]:
        with self._update_dl_lock:
            return dict(self._update_dl_state)

    def _set_update_dl_progress(
        self,
        *,
        active: bool,
        stage: str,
        downloaded: int = 0,
        total: int = 0,
        speed_bps: float = 0.0,
        message: str = "",
    ) -> None:
        pct = int(min(100, round(downloaded * 100.0 / total))) if total > 0 else 0
        with self._update_dl_lock:
            self._update_dl_state = {
                "active": active,
                "stage": stage,
                "downloaded_bytes": max(0, int(downloaded)),
                "total_bytes": max(0, int(total)),
                "percent": pct,
                "speed_bps": max(0, int(speed_bps)),
                "message": message,
            }

    @staticmethod
    def _resolve_install_apps_dir() -> Path:
        # 若当前正运行于某个 .app/Contents/Resources/runtime 内，优先原位更新当前运行包所在的目录（防止 /Applications 与 ~/Applications 错位）
        for parent in Path(__file__).resolve().parents:
            if parent.suffix.lower() == ".app" and parent.parent.is_dir() and os.access(parent.parent, os.W_OK):
                return parent.parent
        return Path("/Applications") if os.access("/Applications", os.W_OK) else (Path.home() / "Applications")

    @staticmethod
    def _resolve_downloads_dir() -> Path:
        # 使用应用专属缓存目录而非 ~/Downloads，彻底避免下载更新包时触发 macOS kTCCServiceSystemPolicyDownloadsFolder 弹窗或阻塞
        return Path.home() / "Library" / "Caches" / "dev.shellkeep.menubar" / "updates"

    def download_app_update(self, body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        """安全下载 GitHub Release 安装包至应用缓存目录，macOS .dmg 经严格签名校验后原子替换当前 App 并重启。"""
        import tempfile
        import urllib.parse
        import urllib.request

        raw_url = str(body.get("download_url") or body.get("release_url") or "").strip()
        if not raw_url:
            return 400, {"ok": False, "error": "缺少下载地址。"}
        parsed = urllib.parse.urlparse(raw_url)
        host_low = (parsed.hostname or "").lower()
        repo_releases_prefix = urllib.parse.urlparse(REPO_URL.rstrip("/")).path.rstrip("/") + "/releases/download/"
        if parsed.scheme != "https" or host_low != "github.com" or not parsed.path.startswith(repo_releases_prefix):
            return 400, {"ok": False, "error": "安全限制：仅允许从本项目官方 GitHub Releases 地址下载更新。"}

        fname = Path(parsed.path).name
        if fname.lower().endswith((".dmg", ".zip", ".pkg")):
            upd_lock = getattr(self, "_update_install_lock", None)
            if upd_lock is None:
                upd_lock = threading.Lock()
                self._update_install_lock = upd_lock
            if not upd_lock.acquire(blocking=False):
                return 409, {"ok": False, "error": "已有应用更新任务正在下载或校验中，请稍候。"}
            safe_name = re.sub(r"[^A-Za-z0-9._-]", "_", fname)[:120]
            downloads_dir = self._resolve_downloads_dir()
            downloads_dir.mkdir(parents=True, exist_ok=True)
            dest = downloads_dir / safe_name
            tmp_dest = downloads_dir / f".{safe_name}.{os.getpid()}.{secrets.token_hex(4)}.part"
            try:
                expected_total = max(0, int(body.get("asset_size") or 0))
            except (TypeError, ValueError):
                expected_total = 0
            req = urllib.request.Request(raw_url, headers={"User-Agent": f"{APP_NAME}/{__version__}"})
            self._set_update_dl_progress(
                active=True,
                stage="downloading",
                downloaded=0,
                total=expected_total,
                speed_bps=0,
                message="正在连接 GitHub 下载更新包…",
            )
            try:
                t_start = time.time()
                try:
                    with urllib.request.urlopen(req, timeout=60) as resp, tmp_dest.open("wb") as out:
                        cl = resp.headers.get("Content-Length")
                        if cl and cl.isdigit():
                            expected_total = max(expected_total, int(cl))
                        downloaded = 0
                        last_t = t_start
                        last_b = 0
                        speed_ema = 0.0
                        while True:
                            chunk = resp.read(32768)
                            if not chunk:
                                break
                            out.write(chunk)
                            downloaded += len(chunk)
                            now_t = time.time()
                            dt = now_t - last_t
                            if dt >= 0.15 or (expected_total > 0 and downloaded >= expected_total):
                                inst_bps = (downloaded - last_b) / max(dt, 0.01)
                                speed_ema = inst_bps if speed_ema <= 0 else (speed_ema * 0.65 + inst_bps * 0.35)
                                self._set_update_dl_progress(
                                    active=True,
                                    stage="downloading",
                                    downloaded=downloaded,
                                    total=expected_total,
                                    speed_bps=speed_ema,
                                    message="正在下载更新包…",
                                )
                                last_t = now_t
                                last_b = downloaded
                except Exception:
                    stop_watch = threading.Event()
                    def _watch_curl_part() -> None:
                        prev_b = 0
                        prev_t = time.time()
                        ema = 0.0
                        while not stop_watch.is_set():
                            try:
                                cur_b = tmp_dest.stat().st_size if tmp_dest.exists() else 0
                            except OSError:
                                cur_b = prev_b
                            now_t = time.time()
                            dt = max(now_t - prev_t, 0.05)
                            inst = max(0, cur_b - prev_b) / dt
                            ema = inst if ema <= 0 else (ema * 0.65 + inst * 0.35)
                            self._set_update_dl_progress(
                                active=True,
                                stage="downloading",
                                downloaded=cur_b,
                                total=expected_total,
                                speed_bps=ema,
                                message="正在下载更新包…",
                            )
                            prev_b = cur_b
                            prev_t = now_t
                            stop_watch.wait(0.2)
                    watcher = threading.Thread(target=_watch_curl_part, daemon=True)
                    watcher.start()
                    try:
                        dl_proc = subprocess.run(
                            ["curl", "-fsSL", "--max-time", "90", "-A", f"{APP_NAME}/{__version__}", "-o", str(tmp_dest), raw_url],
                            capture_output=True,
                            text=True,
                            timeout=95,
                            check=False,
                        )
                    finally:
                        stop_watch.set()
                        watcher.join(timeout=0.5)
                    if dl_proc.returncode != 0 or not tmp_dest.exists():
                        raise RuntimeError((dl_proc.stderr or "curl 下载失败").strip())
                final_size = tmp_dest.stat().st_size if tmp_dest.exists() else expected_total
                elapsed = max(time.time() - t_start, 0.05)
                self._set_update_dl_progress(
                    active=True,
                    stage="installing",
                    downloaded=final_size,
                    total=max(expected_total, final_size),
                    speed_bps=final_size / elapsed,
                    message="下载完成，正在校验镜像与代码签名…",
                )
                tmp_dest.replace(dest)
                if dest.suffix.lower() == ".dmg" and sys.platform == "darwin":
                    import plistlib

                    mnt_dir = Path(tempfile.mkdtemp(prefix="shellkeep-upd-mnt-"))
                    attached_ok = False
                    attach_err = ""
                    src_app_found = False
                    apps_dir = self._resolve_install_apps_dir()
                    target_app = apps_dir / "ShellKeep.app"
                    staged_app: Path | None = None
                    try:
                        # 启用完整 DMG 校验（不使用 -noverify），确保损坏镜像在挂载阶段即被拦截
                        att = subprocess.run(
                            [
                                "hdiutil", "attach",
                                "-nobrowse", "-readonly", "-noautoopen", "-quiet",
                                "-mountpoint", str(mnt_dir), str(dest),
                            ],
                            capture_output=True,
                            text=True,
                            timeout=35,
                            check=False,
                        )
                        attached_ok = att.returncode == 0
                        if not attached_ok:
                            attach_err = (att.stderr or att.stdout or "hdiutil attach 校验失败").strip()[:160]
                        src_app = mnt_dir / "ShellKeep.app"
                        if attached_ok and src_app.is_dir():
                            src_app_found = True
                            apps_dir.mkdir(parents=True, exist_ok=True)
                            staged_app = apps_dir / f".ShellKeep.app.new.{os.getpid()}.{secrets.token_hex(3)}"
                            cp_res = subprocess.run(
                                ["ditto", str(src_app), str(staged_app)],
                                capture_output=True,
                                text=True,
                                timeout=60,
                                check=False,
                            )
                            if cp_res.returncode != 0 or not staged_app.is_dir():
                                raise RuntimeError("复制新应用包到暂存目录失败")
                    finally:
                        if attached_ok:
                            try:
                                subprocess.run(
                                    ["hdiutil", "detach", "-force", "-quiet", str(mnt_dir)],
                                    capture_output=True,
                                    timeout=8,
                                    check=False,
                                )
                            except Exception:
                                pass
                        try:
                            mnt_dir.rmdir()
                        except OSError:
                            pass

                    if not attached_ok or not src_app_found:
                        dmg_err = (
                            f"更新镜像挂载或完整性校验未通过：{attach_err}"
                            if not attached_ok
                            else "更新镜像中未找到有效的 ShellKeep.app 应用包"
                        )
                        self._set_update_dl_progress(active=False, stage="error", message=dmg_err)
                        self._add_log("config", "warn", "拦截异常自动更新镜像", dmg_err)
                        return 502, {"ok": False, "error": f"{dmg_err}（原应用未受任何改动）"}

                    if staged_app is not None and staged_app.is_dir():
                        # 严苛校验暂存包：1) Bundle ID 与主程序存在；2) codesign --verify --deep --strict；3) 发布者 TeamIdentifier 不降级
                        verify_err = ""
                        try:
                            plist_p = staged_app / "Contents" / "Info.plist"
                            exe_p = staged_app / "Contents" / "MacOS" / "ShellKeep"
                            if not plist_p.is_file() or not exe_p.is_file():
                                verify_err = "安装包结构不完整（缺少 Info.plist 或可执行文件）"
                            else:
                                with plist_p.open("rb") as pf:
                                    pl_data = plistlib.load(pf)
                                if pl_data.get("CFBundleIdentifier") != "dev.shellkeep.menubar":
                                    verify_err = f"Bundle Identifier 不匹配（{pl_data.get('CFBundleIdentifier')}）"
                            if not verify_err:
                                cs_ver = subprocess.run(
                                    ["codesign", "--verify", "--deep", "--strict", str(staged_app)],
                                    capture_output=True,
                                    text=True,
                                    timeout=15,
                                    check=False,
                                )
                                if cs_ver.returncode != 0:
                                    verify_err = f"新版本代码签名或资源封印校验未通过：{(cs_ver.stderr or cs_ver.stdout).strip()[:140]}"
                            if not verify_err:
                                new_cs = subprocess.run(
                                    ["codesign", "-dv", str(staged_app)],
                                    capture_output=True,
                                    text=True,
                                    timeout=8,
                                    check=False,
                                )
                                new_cs_info = new_cs.stderr or ""
                                if "Info.plist=not bound" in new_cs_info:
                                    verify_err = "更新包未绑定 Info.plist（不完整签名会导致 macOS -67062 TCC 风暴），已拒绝安装"
                                else:
                                    new_m = re.search(r"^TeamIdentifier=(.+)$", new_cs_info, re.M)
                                    new_team = (new_m.group(1).strip() if new_m else "not set")
                                    cur_team = "not set"
                                    if target_app.is_dir():
                                        cur_cs = subprocess.run(
                                            ["codesign", "-dv", str(target_app)],
                                            capture_output=True,
                                            text=True,
                                            timeout=8,
                                            check=False,
                                        )
                                        cur_m = re.search(r"^TeamIdentifier=(.+)$", cur_cs.stderr or "", re.M)
                                        cur_team = (cur_m.group(1).strip() if cur_m else "not set")
                                    expected_team = cur_team if cur_team != "not set" else EXPECTED_APPLE_TEAM_ID
                                    if new_team != expected_team:
                                        verify_err = f"更新包开发者团队签名不匹配或未正式签名（期望 {expected_team}，实际 {new_team}），已拒绝自动替换"
                        except Exception as v_exc:
                            verify_err = f"校验安装包异常：{v_exc}"

                        if verify_err:
                            shutil.rmtree(staged_app, ignore_errors=True)
                            self._set_update_dl_progress(active=False, stage="error", message=verify_err)
                            self._add_log("config", "warn", "拦截未通过签名校验的自动更新包", verify_err)
                            return 502, {"ok": False, "error": f"{verify_err}（原应用未受任何改动，安装包保留在 ~/Downloads/{safe_name}）"}

                        # 仅向当前服务自身 PID 与已确认身份的父级菜单栏进程发终止信号（绝不使用 pkill 批量误杀其他实例），并采用备份原子回滚替换
                        my_pid = os.getpid()
                        ppid = os.getppid()
                        parent_kill_cmd = ""
                        if ppid > 1:
                            try:
                                p_chk = subprocess.run(
                                    ["ps", "-p", str(ppid), "-o", "comm="],
                                    capture_output=True,
                                    text=True,
                                    timeout=3,
                                    check=False,
                                )
                                if (p_chk.stdout or "").strip().endswith("/ShellKeep"):
                                    parent_kill_cmd = f"kill -TERM {ppid} 2>/dev/null || true; "
                            except Exception:
                                pass
                        backup_app = apps_dir / f".ShellKeep.app.bak.{my_pid}"
                        t_q = shlex.quote(str(target_app))
                        s_q = shlex.quote(str(staged_app))
                        b_q = shlex.quote(str(backup_app))
                        updater_script = (
                            "sleep 0.6; "
                            f"{parent_kill_cmd}"
                            f"kill -TERM {my_pid} 2>/dev/null || true; "
                            "sleep 0.9; "
                            f"rm -rf {b_q} 2>/dev/null || true; "
                            f"if [ -d {t_q} ]; then mv {t_q} {b_q}; fi; "
                            f"if mv {s_q} {t_q}; then "
                            f"  rm -rf {b_q} 2>/dev/null || true; "
                            f"  open -a {t_q} --args --open-window; "
                            f"else "
                            f"  if [ -d {b_q} ] && [ ! -d {t_q} ]; then mv {b_q} {t_q}; fi; "
                            f"  rm -rf {s_q} 2>/dev/null || true; "
                            f"  open -a {t_q} --args --open-window; "
                            f"fi"
                        )
                        self._add_log("config", "info", "已校验新版本签名，准备原子替换并重启", f"目标路径：{target_app}")
                        subprocess.Popen(
                            ["/bin/sh", "-c", updater_script],
                            stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL,
                            cwd=tempfile.gettempdir(),
                            start_new_session=True,
                        )
                        self._set_update_dl_progress(
                            active=False,
                            stage="restarting",
                            downloaded=final_size,
                            total=max(expected_total, final_size),
                            speed_bps=0,
                            message="签名校验通过，正在原子替换并重启…",
                        )
                        return 200, {
                            "ok": True,
                            "auto_restarting": True,
                            "downloaded_path": str(dest),
                            "installed_path": str(target_app),
                            "message": f"签名校验通过，正在替换为最新版本（{target_app}）并重启…",
                        }
                    subprocess.run(["open", str(dest)], capture_output=True, timeout=5, check=False)
                else:
                    subprocess.run(["open", "-R", str(dest)], capture_output=True, timeout=5, check=False)
                self._add_log("config", "ok", "下载 ShellKeep 更新包", f"已下载至 ~/Downloads/{safe_name}")
                return 200, {
                    "ok": True,
                    "downloaded_path": str(dest),
                    "message": f"已下载更新包至 ~/Downloads/{safe_name}，正在打开安装镜像。",
                }
            except Exception as exc:
                self._set_update_dl_progress(active=False, stage="error", message=f"下载失败：{exc}")
                try:
                    tmp_dest.unlink(missing_ok=True)
                except OSError:
                    pass
                return 502, {"ok": False, "error": f"下载更新包失败：{exc}"}
            finally:
                upd_lock.release()

        webbrowser.open(raw_url)
        return 200, {"ok": True, "opened_browser": True, "message": "已在浏览器打开 GitHub Release 页面。"}

    def handle_ai_request(
        self,
        path: str,
        body: dict[str, Any],
        client_port: int,
        client_ip: str = "127.0.0.1",
        server_port: int = 0,
        mcp_client: str = "",
        transport: str = "stdio",
    ) -> tuple[int, dict[str, Any]]:
        """AI 网关 HTTP 入口：调用方身份以 lsof 反查到的对端进程为准，请求体里自报的 PID 不作数。"""
        gw = self.ai_gateway
        bad = _validate_ai_body(path, body)
        if bad:
            return 400, {"ok": False, "code": "INVALID_PARAMS", "error": bad}
        raw_env = body.get("caller_env")
        caller_env = {
            str(k): str(v)[:200]
            for k, v in raw_env.items()
            if isinstance(k, str) and k in AI_CALLER_ENV_KEYS and isinstance(v, (str, int))
        } if isinstance(raw_env, dict) else {}
        try:
            peer_pid = int(self.ai_peer_pid_resolver(str(client_ip), int(client_port), int(server_port or self.bound_port or 0)) or 0)
        except Exception:
            peer_pid = 0
        insts = gw.snapshot_terminals()
        caller = gw.resolve_caller_identity(caller_pid=peer_pid or None, caller_env=caller_env, instances=insts)
        client_hint = str(mcp_client or body.get("mcp_client") or "").strip()
        client_key = ai_gateway.normalize_mcp_client_key(client_hint)
        if client_key == "gemini_desktop" and not caller.get("known"):
            # 请求已通过本机 AI 令牌校验；只给认不出终端的调用方一个「受项目白名单约束」的外部身份，
            # 已识别的受管终端保持原身份，不能靠改请求头换身份
            caller = ai_gateway.make_external_principal(
                kind="local_mcp_client",
                principal_id="gemini_desktop",
                display_label="Gemini Desktop",
                transport=transport,
                client_key="gemini_desktop",
            )
            caller["caller_pid"] = peer_pid
        if client_hint and client_hint != "shellkeep_probe":
            ai_gateway.record_client_seen(
                client_hint,
                client_name=client_hint,
                transport=transport,
                pid=peer_pid,
                offline=gw.offline,
            )
        elif caller.get("known") and not caller.get("is_external") and caller.get("agent"):
            ai_gateway.record_client_seen(
                str(caller.get("agent") or ""),
                client_name=str(caller.get("agent") or ""),
                transport=transport,
                pid=peer_pid,
                offline=gw.offline,
            )
        if path == "/api/ai/whoami":
            return 200, gw.whoami(caller)
        if path == "/api/ai/terminals":
            return 200, gw.list_terminals(
                caller,
                scope=str(body.get("scope") or "current_project"),
                project=str(body.get("project") or ""),
                agent=str(body.get("agent") or ""),
                instances=insts,
            )
        if path == "/api/ai/resolve":
            return 200, gw.resolve_target(
                str(body.get("project") or ""),
                str(body.get("agent") or ""),
                str(body.get("note_contains") or ""),
                caller=caller,
                instances=insts,
                locator=str(body.get("locator") or ""),
                endpoint_id=str(body.get("endpoint_id") or ""),
            )
        if path == "/api/ai/send":
            return 200, gw.send_to_terminal(
                str(body.get("target_ref") or ""),
                str(body.get("expected_project") or ""),
                str(body.get("expected_agent") or ""),
                str(body.get("text") or ""),
                str(body.get("reason") or ""),
                dry_run=body.get("dry_run") is True,
                caller=caller,
                instances=insts,
            )
        if path == "/api/ai/ask":
            ask_wait = float(body.get("wait_sec") if body.get("wait_sec") is not None else 15.0)
            ask_queue: float | None = None
            if gemini_app_bridge.is_gemini_alias(body.get("target")):
                max_wait, ask_queue = _gemini_wait_limits(client_key, caller, transport)
                ask_wait = min(ask_wait, max_wait)
            return 200, gw.ask_terminal(
                target=str(body.get("target") or ""),
                target_ref=str(body.get("target_ref") or ""),
                project=str(body.get("project") or ""),
                agent=str(body.get("agent") or ""),
                note_contains=str(body.get("note_contains") or ""),
                expected_project=str(body.get("expected_project") or ""),
                expected_agent=str(body.get("expected_agent") or ""),
                text=str(body.get("text") or ""),
                reason=str(body.get("reason") or ""),
                expect_reply=bool(body.get("expect_reply", True)),
                wait_sec=ask_wait,
                queue_wait_sec=ask_queue,
                dry_run=body.get("dry_run") is True,
                idempotency_key=str(body.get("idempotency_key") or ""),
                if_busy=str(body.get("if_busy") or "reject"),
                conv_id=str(body.get("conv_id") or ""),
                conv_action=str(body.get("conv_action") or "new"),
                auto_gc=body.get("auto_gc") is True,
                caller=caller,
                instances=insts,
            )
        if path == "/api/ai/gemini/ask":
            wait_sec = float(body.get("wait_sec") if body.get("wait_sec") is not None else 90.0)
            max_wait, max_queue = _gemini_wait_limits(client_key, caller, transport)
            return 200, gw.ask_gemini_app(
                str(body.get("text") or ""),
                conv_id=str(body.get("conv_id") or ""),
                conv_action=str(body.get("conv_action") or "new"),
                wait_sec=min(wait_sec, max_wait),
                queue_wait_sec=max_queue,
                auto_gc=body.get("auto_gc") is True,
                if_busy=str(body.get("if_busy") or "queue"),
                caller=caller,
                instances=insts,
            )
        if path == "/api/ai/gemini/gc":
            gc_ids = body.get("conv_ids")
            if gc_ids == []:
                # 空列表是「一条都不选」。网关会把空列表当成没传，这里换成一个空编号，桥会忽略它并得到 0 条
                gc_ids = [""]
            return 200, gw.gemini_app_gc(
                dry_run=body.get("dry_run") is not False,
                keep_recent=int(body.get("keep_recent", 5)),
                conv_ids=gc_ids,
                caller=caller,
            )
        if path == "/api/ai/read":
            return 200, gw.read_message(
                str(body.get("msg_id") or ""),
                caller=caller,
                offset=int(body.get("offset", 0)),
                limit=int(body.get("limit", ai_bus.READ_PAGE_DEFAULT_CHARS)),
                reply_token=str(body.get("reply_token") or ""),
            )
        if path == "/api/ai/reply":
            return 200, gw.reply_terminal(
                str(body.get("msg_id") or ""),
                str(body.get("text") or ""),
                final=bool(body.get("final", True)),
                caller=caller,
                reply_token=str(body.get("reply_token") or ""),
            )
        if path == "/api/ai/wait":
            return 200, gw.wait_for_reply(
                str(body.get("msg_id") or ""),
                wait_sec=float(body.get("wait_sec") if body.get("wait_sec") is not None else 15.0),
                caller=caller,
            )
        return 404, {"ok": False, "error": "接口不存在"}

    def handle_loopback_mcp_rpc(
        self,
        msg: Any,
        client_port: int,
        *,
        client_ip: str = "127.0.0.1",
        server_port: int = 0,
        mcp_client: str = "",
    ) -> tuple[int, dict[str, Any] | None]:
        """本机回环 Streamable HTTP `POST /mcp`：与 stdio MCP 共用同一协议引擎与 AiGateway。"""
        if not isinstance(msg, dict):
            return 400, {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request"}}
        effective_client = str(mcp_client or "").strip()
        rpc_transport = "streamable_http"
        if ai_gateway.normalize_mcp_client_key(effective_client) == "gemini_desktop":
            # 由本机原生组件转发而来：以请求头为准，不让 clientInfo 里的通用名字（如 gemini）改写身份
            effective_client = "gemini_desktop"
            rpc_transport = "native_binary"
            mcp_clients.record_client_seen(effective_client, transport=rpc_transport, client_name="Gemini Desktop")
        elif msg.get("method") == "initialize" and isinstance(msg.get("params"), dict):
            ci = msg["params"].get("clientInfo")
            if isinstance(ci, dict) and ci.get("name"):
                effective_client = str(ci.get("name") or "").strip()[:64]
                if effective_client and effective_client != "shellkeep_probe":
                    try:
                        peer_pid = int(
                            self.ai_peer_pid_resolver(str(client_ip), int(client_port), int(server_port or self.bound_port or 0))
                            or 0
                        )
                    except Exception:
                        peer_pid = 0
                    ai_gateway.record_client_seen(
                        effective_client,
                        client_name=effective_client,
                        transport="streamable_http",
                        pid=peer_pid,
                        offline=self.ai_gateway.offline,
                    )

        def _daemon_dispatch(api_path: str, payload: dict[str, Any]) -> dict[str, Any]:
            _, res_d = self.handle_ai_request(
                api_path,
                payload if isinstance(payload, dict) else {},
                client_port,
                client_ip=client_ip,
                server_port=server_port,
                mcp_client=effective_client,
                transport=rpc_transport,
            )
            return res_d

        srv = mcp_server.McpServer(daemon=_daemon_dispatch)
        out = srv.handle(msg)
        if out is None:
            return 202, None
        return 200, out

    def get_ai_clients_summary_cached(self) -> dict[str, Any]:
        mono = time.monotonic()
        with self._clients_summary_lock:
            cached = self._clients_summary_cache
            if cached is not None and (mono - cached[0]) < 10.0:
                return dict(cached[1])
        try:
            scanned = mcp_clients.scan_all_clients(daemon_running=True)
            summary = dict(scanned.get("summary") or {})
        except Exception:
            summary = {"installed_count": 0, "connected_count": 0, "configured_count": 0, "needs_action_count": 0}
        with self._clients_summary_lock:
            self._clients_summary_cache = (mono, summary)
        return dict(summary)

    def get_ai_clients(self) -> tuple[int, dict[str, Any]]:
        scanned = mcp_clients.scan_all_clients(daemon_running=True)
        with self._clients_summary_lock:
            self._clients_summary_cache = (time.monotonic(), dict(scanned.get("summary") or {}))
        # Gemini.app 有专用卡片，只放顶层；混进 clients 会多出一行不支持的操作，并让「一键全部打通」计数偏大
        return 200, {**scanned, "gemini_app": self.get_gemini_app_status(force=True)}

    def handle_ai_clients_action(self, body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        action = str(body.get("action") or "scan").strip().lower()
        client = str(body.get("client") or "").strip()
        try:
            if action == "scan":
                return self.get_ai_clients()
            if action == "preview":
                plan = mcp_clients.build_client_plan(client)
                return 200, {**plan, "ok": True, "path": str(plan.get("display_path") or plan.get("path") or ""), "label": plan.get("name") or client}
            if action == "probe":
                res = mcp_clients.probe_stdio_launcher()
                msg = (
                    f"启动器自检通过（{res.get('tool_count', 0)} 个工具 · {res.get('latency_ms', 0)}ms · Python {res.get('python_path', '')}）"
                    if res.get("ok")
                    else str(res.get("error") or "启动器自检失败")
                )
                return (200 if res.get("ok") else 400), {**res, "message": msg}
            if action in ("mount", "repair"):
                res = mcp_clients.mount_or_repair_client(client, repair=(action == "repair"))
                self._bump_state_rev()
                if res.get("ok"):
                    self._add_log("config", "ok", f"接入本机客户端 · {res.get('client') or client}", str(res.get("message") or ""))
                return (200 if res.get("ok") else 400), res
            if action == "mount_all":
                res = mcp_clients.mount_all_installed()
                self._bump_state_rev()
                succ = int(res.get("succeeded") or 0)
                fail = int(res.get("failed") or 0)
                msg = (
                    f"已一键接入/修复 {succ} 个本机客户端" + (f"（{fail} 个需手动处理）" if fail else "，全部已切换免沙盒启动器。")
                    if (succ or fail)
                    else "所有已安装客户端均已配置免沙盒启动器，无需改动。"
                )
                res = {**res, "message": msg}
                self._add_log("config", "ok" if fail == 0 else "warn", "一键打通本机 AI 客户端", msg)
                return 200, res
            if action == "remove":
                res = mcp_clients.remove_client_config(client)
                self._bump_state_rev()
                if res.get("ok"):
                    self._add_log("config", "info", f"移除本机客户端配置 · {res.get('client') or client}", str(res.get("message") or ""))
                return (200 if res.get("ok") else 400), res
            return 400, {"ok": False, "error": f"不支持的操作：{action}"}
        except (ValueError, OSError) as exc:
            return 400, {"ok": False, "error": str(exc)}

    def _start_bridge_dir(self, new_dir: str, **fields: Any) -> dict[str, Any]:
        """先让桥接在新目录启动成功，再把目录写进配置；任一步失败都恢复原目录监听，配置保持原样。"""
        with self._ai_master_lock:
            prev = self._current_ai_access()
            before = self.folder_bridge.public_status(client_is_local=True)
            old_dir = str(before.get("bridge_dir") or "") if before.get("alive") else ""
            if not old_dir and prev.get("bridge_enabled"):
                old_dir = str(prev.get("bridge_dir") or "").strip()
            try:
                res = self.folder_bridge.start(new_dir)
                if res.get("ok"):
                    self._patch_ai_access(bridge_dir=new_dir, **fields)
                    return res
            except Exception as exc:
                self._add_log("ai", "warn", "切换桥接目录异常", f"{type(exc).__name__}: {exc}"[:200])
                res = {"ok": False, "code": "BRIDGE_START_FAILED", "error": "启用新的桥接目录时发生异常，已恢复到原来的设置。"}
            try:
                if old_dir:
                    self.folder_bridge.start(old_dir)
                else:
                    # 失败的监听线程会自行重试，不停掉就可能在用户不知情时接管新目录
                    self.folder_bridge.stop()
            except Exception as exc:
                self._add_log("ai", "warn", "恢复原桥接目录失败", str(exc)[:200])
            self._bump_state_rev()
            return {**res, "ok": False, "bridge_dir": str(prev.get("bridge_dir") or "")}

    def handle_bridge_action(self, body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        action = str(body.get("action") or "status").strip().lower()
        if action == "status":
            return 200, {"ok": True, "bridge": self.folder_bridge.public_status(client_is_local=True)}
        if action == "pick_dir":
            if sys.platform != "darwin":
                return 400, {"ok": False, "code": "PICK_DIR_UNSUPPORTED", "error": "仅支持在 macOS 本机调用文件夹选择器。"}
            try:
                proc = subprocess.run(
                    [
                        "osascript",
                        "-e",
                        'POSIX path of (choose folder with prompt "选择用于本地 AI 桥接的共享文件夹")',
                    ],
                    capture_output=True,
                    text=True,
                    timeout=120,
                    check=False,
                )
            except (OSError, subprocess.TimeoutExpired) as exc:
                return 400, {"ok": False, "code": "PICK_DIR_FAILED", "error": f"打开文件夹选择器失败：{exc}"}
            if proc.returncode != 0:
                return 200, {"ok": True, "cancelled": True, "bridge": self.folder_bridge.public_status(client_is_local=True)}
            picked = (proc.stdout or "").strip().rstrip("/")
            if not picked:
                return 200, {"ok": True, "cancelled": True, "bridge": self.folder_bridge.public_status(client_is_local=True)}
            bridge_target = ui_config.normalize_bridge_dir(picked)
            if not bridge_target:
                return 400, {"ok": False, "code": "BRIDGE_DIR_INVALID", "error": "所选路径无效或过长，请换一个文件夹。", "bridge": self.folder_bridge.public_status(client_is_local=True)}
            with self._ai_master_lock:
                if self._current_ai_access().get("bridge_enabled"):
                    res_s = self._start_bridge_dir(bridge_target)
                    if not res_s.get("ok"):
                        return 400, {**res_s, "bridge": self.folder_bridge.public_status(client_is_local=True)}
                else:
                    self._patch_ai_access(bridge_dir=bridge_target)
            self._bump_state_rev()
            return 200, {"ok": True, "cancelled": False, "bridge_dir": bridge_target, "bridge": self.folder_bridge.public_status(client_is_local=True), "message": f"已选择桥接目录：{bridge_target}"}
        if action == "set_dir":
            raw_dir = str(body.get("bridge_dir") or "").strip()
            exp_dir = ui_config.normalize_bridge_dir(raw_dir) if raw_dir else ""
            if raw_dir and not exp_dir:
                return 400, {"ok": False, "code": "BRIDGE_DIR_INVALID", "error": "目录路径无效或过长，请重新填写。", "bridge": self.folder_bridge.public_status(client_is_local=True)}
            with self._ai_master_lock:
                if not exp_dir:
                    self._patch_ai_access(bridge_dir="", bridge_enabled=False)
                    self.folder_bridge.stop()
                elif self._current_ai_access().get("bridge_enabled"):
                    res_s = self._start_bridge_dir(exp_dir)
                    if not res_s.get("ok"):
                        return 400, {**res_s, "bridge": self.folder_bridge.public_status(client_is_local=True)}
                else:
                    self._patch_ai_access(bridge_dir=exp_dir)
            self._bump_state_rev()
            return 200, {"ok": True, "bridge_dir": exp_dir, "bridge": self.folder_bridge.public_status(client_is_local=True), "message": ("已保存桥接目录" if exp_dir else "已清空桥接目录并停止监听")}
        if action == "start":
            raw_dir = str(body.get("bridge_dir") or "").strip()
            cur_ai0 = self._current_ai_access()
            if body.get("co_enable_master") is not True and not self._ai_master_view(cur_ai0)["master_enabled"]:
                return 400, {
                    "ok": False,
                    "code": "MODE_REQUIRED",
                    "error": "AI 接入总开关当前为关闭或暂停状态，请先开启总开关，再开启本地桥接。",
                    "bridge": self.folder_bridge.public_status(client_is_local=True),
                }
            target_dir = ui_config.normalize_bridge_dir(raw_dir) if raw_dir else str(cur_ai0.get("bridge_dir") or "").strip()
            if not target_dir:
                return 400, {
                    "ok": False,
                    "code": "BRIDGE_DIR_REQUIRED",
                    "error": "请先选择或填写本地桥接目录后再开启本地文件夹桥接。",
                    "bridge": self.folder_bridge.public_status(client_is_local=True),
                }

            def _start_bridge() -> dict[str, Any]:
                return self._start_bridge_dir(target_dir, bridge_enabled=True)

            res = self._start_channel_with_master(_start_bridge) if body.get("co_enable_master") is True else _start_bridge()
            if not res.get("ok"):
                return 400, {**res, "bridge": self.folder_bridge.public_status(client_is_local=True)}
            self._bump_state_rev()
            return 200, {"ok": True, "bridge": self.folder_bridge.public_status(client_is_local=True), "message": res.get("message") or "本地文件夹桥接已启动。"}
        if action == "stop":
            res = self.folder_bridge.stop()
            def _mut_off(cfg: dict[str, Any]) -> None:
                cur_ai = ui_config.normalize_ai_access(cfg.get("ai_access"))
                cur_ai["bridge_enabled"] = False
                cfg["ai_access"] = cur_ai
            ui_config.update_ui_config_atomic(_mut_off)
            self._bump_state_rev()
            return 200, {"ok": True, "bridge": self.folder_bridge.public_status(client_is_local=True), "message": res.get("message") or "本地文件夹桥接已停止。"}
        return 400, {"ok": False, "error": f"不支持的桥接操作：{action}"}

    def handle_tunnel_action(self, body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        action = str(body.get("action") or "status").strip().lower()
        if action == "status":
            return 200, {"ok": True, "tunnel": self.gemini_tunnel.public_status(client_is_local=True)}
        if action == "start":
            if body.get("co_enable_master") is not True and not self._ai_master_view(self._current_ai_access())["master_enabled"]:
                return 400, {
                    "ok": False,
                    "code": "MODE_REQUIRED",
                    "error": "AI 接入总开关当前为关闭或暂停状态，请先开启总开关，再开启在线连接。",
                    "tunnel": self.gemini_tunnel.public_status(client_is_local=True),
                }
            mode = str(body.get("mode") or "quick").strip().lower()
            if mode not in ("quick", "named"):
                mode = "quick"
            tunnel_token = str(body.get("tunnel_token") or "").strip()
            custom_domain = ui_config._normalize_https_origin(body.get("custom_domain") or "")

            def _start_tunnel() -> dict[str, Any]:
                started = self.gemini_tunnel.start_tunnel(
                    mode=mode,
                    named_token=tunnel_token,
                    custom_domain=custom_domain,
                )
                if started.get("ok"):
                    tunnel_fields = {"tunnel_mode": mode}
                    if custom_domain:
                        tunnel_fields["tunnel_custom_domain"] = custom_domain
                    self._patch_ai_access(**tunnel_fields)
                return started

            res = self._start_channel_with_master(_start_tunnel) if body.get("co_enable_master") is True else _start_tunnel()
            self._bump_state_rev()
            return (200 if res.get("ok") else 400), {**res, "tunnel": self.gemini_tunnel.public_status(client_is_local=True)}
        if action == "stop":
            keep_grants = bool(body.get("keep_grants", True))
            res = self.gemini_tunnel.stop_tunnel(keep_grants=keep_grants)
            self._bump_state_rev()
            return 200, {**res, "tunnel": self.gemini_tunnel.public_status(client_is_local=True)}
        if action == "arm_pairing":
            dur = float(body.get("duration_sec") or gemini_channels.PAIRING_WINDOW_SEC)
            res = self.gemini_tunnel.arm_pairing(duration_sec=max(30.0, min(600.0, dur)))
            return 200, {**res, "tunnel": self.gemini_tunnel.public_status(client_is_local=True)}
        if action == "disarm_pairing":
            res = self.gemini_tunnel.disarm_pairing()
            return 200, {**res, "tunnel": self.gemini_tunnel.public_status(client_is_local=True)}
        if action in ("approve_auth", "deny_auth"):
            req_id = str(body.get("request_id") or body.get("req_id") or "").strip()
            decision = "approve" if action == "approve_auth" else "deny"
            res = self.gemini_tunnel.decide_auth_request(req_id, decision)
            return (200 if res.get("ok") else 400), {**res, "tunnel": self.gemini_tunnel.public_status(client_is_local=True)}
        if action == "revoke":
            cid = str(body.get("client_id") or "").strip()
            res = self.gemini_tunnel.revoke_all(client_id=cid)
            return 200, {**res, "tunnel": self.gemini_tunnel.public_status(client_is_local=True)}
        return 400, {"ok": False, "error": f"不支持的隧道操作：{action}"}

    # ---------- 本机 Gemini.app（#G1） ----------
    def get_gemini_app_status(self, *, force: bool = False, client_is_local: bool = True) -> dict[str, Any]:
        """顶层 `gemini_app` 状态；探测失败只影响这张卡片，不能让整个状态接口报错。"""
        try:
            bridge = self.ai_gateway.get_gemini_app_bridge()
            if bridge is not None:
                fallback = self.folder_bridge.public_status(client_is_local=True)
                return bridge.public_status(
                    force=force,
                    bridge_fallback_active=bool(fallback.get("enabled") and fallback.get("alive")),
                    client_is_local=client_is_local,
                )
        except Exception as exc:
            self._add_log("ai", "warn", "读取 Gemini.app 状态失败", f"{type(exc).__name__}: {exc}"[:200])
        return gemini_app_bridge.empty_public_status()

    def handle_gemini_app_action(self, body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        """控制台「Gemini.app」卡片的全部操作；只允许本机调用。"""
        action = str(body.get("action") or "status").strip().lower()

        def _reply(code: int, payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
            self._bump_state_rev()
            return code, {**payload, "gemini_app": self.get_gemini_app_status(force=True)}

        if action == "status":
            return _reply(200, {"ok": True})
        if action == "install_binary":
            res = mcp_clients.install_native_binaries()
            with self._clients_summary_lock:
                self._clients_summary_cache = None
            self._add_log("config", "ok" if res["ok"] else "error", "安装 Gemini.app 连接组件", str(res.get("message") or res.get("error") or ""))
            return _reply(200 if res["ok"] else 400, res)
        if action == "open_accessibility":
            bridge_ax = self.ai_gateway.get_gemini_app_bridge()
            if bridge_ax is not None:
                try:
                    bridge_ax._run_driver("status", {"prompt_ax": True}, 5.0)
                except Exception:
                    pass
                try:
                    bridge_ax.begin_ax_grant_watch()
                except Exception:
                    pass
            opened = self._open_with_system(["x-apple.systempreferences:com.apple.preference.security?Privacy_Accessibility"])
            return _reply(200, {"ok": True}) if opened else _reply(400, {"ok": False, "code": "OPEN_FAILED", "error": "没能打开系统设置，请手动前往「隐私与安全性 → 辅助功能」。"})
        bridge = self.ai_gateway.get_gemini_app_bridge()
        if bridge is None:
            return _reply(400, {"ok": False, "code": "GEMINI_NOT_AVAILABLE", "error": "当前无法连接 Gemini.app。"})
        if action == "open_gemini":
            app_path = str(bridge.status(True).get("app_path") or "")
            if not app_path:
                return _reply(400, {"ok": False, "code": "GEMINI_NOT_INSTALLED", "error": "这台电脑没有安装 Gemini.app。"})
            # -g 在后台打开，不抢当前窗口焦点
            if not self._open_with_system(["-g", "-a", app_path]):
                return _reply(400, {"ok": False, "code": "OPEN_FAILED", "error": "没能打开 Gemini.app，请手动打开。"})
            return _reply(200, {"ok": True, "message": "已在后台打开 Gemini.app。"})
        if action == "self_test":
            res = bridge.run_self_test()
            self._add_log("ai", "ok" if res["ok"] else "warn", "Gemini.app 双向自检", res["message"], duration_ms=res["latency_ms"])
            return _reply(200, res)
        if action == "gc":
            raw_ids = body.get("conv_ids")
            try:
                keep_recent = int(body.get("keep_recent", 5))
            except (TypeError, ValueError):
                return 400, {"ok": False, "code": "INVALID_PARAMS", "error": "保留条数必须是数字。"}
            if raw_ids is not None and not isinstance(raw_ids, list):
                return 400, {"ok": False, "code": "INVALID_PARAMS", "error": "要清理的对话必须以列表形式传入。"}
            res = bridge.gc_conversations(dry_run=bool(body.get("dry_run", False)), keep_recent=keep_recent, conv_ids=raw_ids)
            if not res["dry_run"]:
                self._add_log("ai", "ok" if res["ok"] else "warn", "清理 Gemini.app 临时对话", res["message"])
            return _reply(200, res)
        return 400, {"ok": False, "error": f"不支持的操作：{action}"}

    @staticmethod
    def _open_with_system(args: list[str]) -> bool:
        try:
            return subprocess.run(["open", *args], capture_output=True, timeout=8, check=False, stdin=subprocess.DEVNULL).returncode == 0
        except (OSError, subprocess.SubprocessError):
            return False

    def rotate_ai_token(self) -> tuple[int, dict[str, Any]]:
        def _mut_ai_tok(cfg: dict[str, Any]) -> None:
            cur_ai = ui_config.normalize_ai_access(cfg.get("ai_access"))
            cur_ai["ai_token"] = secrets.token_urlsafe(32)
            cfg["ai_access"] = cur_ai

        ui_config.update_ui_config_atomic(_mut_ai_tok)
        self.ai_gateway.reset_send_grants("TOKEN_ROTATED", "本机 AI 访问令牌已更换，待确认消息已作废，未送出，请重新发送。")
        self._bump_state_rev()
        self._add_log("config", "ok", "已轮换本机 AI 访问令牌", "旧 AI 令牌与在途引用已立即作废，MCP 客户端将在下次请求时自动读取新令牌。")
        return 200, {"ok": True, "message": "已生成新的本机 AI 访问令牌，旧引用已全部作废。"}

    def handle_mcp_config(self, body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        client = str(body.get("client") or "")
        action = str(body.get("action") or "preview")
        try:
            if action == "write":
                res = ai_gateway.write_mcp_config(client)
                self._add_log("config", "ok", "写入 AI 接入（MCP）配置", res.get("message") or "")
                return 200, {"ok": True, **res}
            plan = ai_gateway.mcp_config_plan(client)
            return 200, {"ok": True, "written": False, **ai_gateway._plan_public(plan)}
        except (ValueError, OSError) as exc:
            return 400, {"ok": False, "error": str(exc)}

    def enable_shell_init(self) -> tuple[int, dict[str, Any]]:
        """幂等地向 ~/.zshrc 写入 eval "$(shellkeep shell-init)"，让新终端直接输 agy/codex/claude 自动纳管。"""
        if _detect_shell_init_enabled():
            return 200, {"ok": True, "enabled": True, "message": "已启用原生命令自动纳管（~/.zshrc 已配置）。"}
        rc_path = Path.home() / ".zshrc"
        snippet = '\n# ShellKeep 原生命令自动纳管（新终端直接输入 agy / codex / claude 即受管）\neval "$(shellkeep shell-init)"\n'
        try:
            with rc_path.open("a", encoding="utf-8") as f:
                f.write(snippet)
        except OSError as exc:
            return 500, {"ok": False, "error": f"写入 ~/.zshrc 失败：{exc}"}
        self._add_log("config", "ok", "启用原生命令自动纳管", "已写入 ~/.zshrc，新开终端直接输入 agy / codex / claude 即可受管")
        return 200, {
            "ok": True,
            "enabled": True,
            "message": "已写入 ~/.zshrc！新开终端直接输入 agy / codex / claude 即可自动受管。",
        }

    def focus_terminal(self, body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        """根据终端宿主与 TTY 精准前置对应 macOS 终端窗口/标签页（仅本机回环可用）。"""
        app = str(body.get("app") or "Terminal").strip()
        tty = str(body.get("tty") or "").strip()
        project = str(body.get("project") or "").strip()
        safe_tty = normalize_tty_path(tty)
        try:
            req_wpid = int(body.get("wrap_pid") or 0)
        except (TypeError, ValueError):
            req_wpid = 0
        # 窗口已关闭的残留进程严禁继续按旧 tty 定位，防止误跳转到后来复用同一 tty 编号的无辜新窗口
        cached_insts = self._cached_instances
        if cached_insts is None:
            try:
                cached_insts = engine.load_live_instances(cleanup_stale=False, refresh_cid=False, agent=None)
            except Exception:
                cached_insts = []
        if req_wpid > 1:
            hit_w = next((i for i in (cached_insts or []) if int(i.get("wrap_pid") or 0) == req_wpid), None)
            if hit_w is None:
                try:
                    fresh_insts = engine.load_live_instances(cleanup_stale=False, refresh_cid=False, agent=None)
                    hit_w = next((i for i in fresh_insts if int(i.get("wrap_pid") or 0) == req_wpid), None)
                except Exception:
                    hit_w = None
            if hit_w is None:
                return 409, {
                    "ok": False,
                    "code": "WINDOW_CLOSED",
                    "error": "该受管终端已不存在或原窗口已关闭，已拒绝按旧 TTY 定位以防误跳其他窗口。",
                }
            is_hit_closed = engine.is_window_closed_instance(hit_w)
            reg_t = normalize_tty_path(hit_w.get("tty"))
            if not reg_t or not safe_tty or safe_tty != reg_t:
                is_hit_closed = True
            if not is_hit_closed:
                k_t = engine._read_kernel_pid_tty(req_wpid)
                norm_kt = normalize_tty_path(k_t) if k_t else ""
                if not k_t or k_t == "??" or not norm_kt or norm_kt != reg_t:
                    is_hit_closed = True
            if is_hit_closed:
                return 409, {
                    "ok": False,
                    "code": "WINDOW_CLOSED",
                    "error": "该终端的原窗口已关闭或无法核实 TTY 归属，无法定位（原终端号可能已被其他新窗口复用）。",
                }
        elif safe_tty:
            matched_tty = [i for i in (cached_insts or []) if normalize_tty_path(i.get("tty")) == safe_tty]
            if matched_tty and all(engine.is_window_closed_instance(i) for i in matched_tty):
                return 409, {
                    "ok": False,
                    "code": "WINDOW_CLOSED",
                    "error": "该终端的原窗口已关闭，无法定位（原终端号可能已被其他新窗口复用）。",
                }
        focused = False
        detail = ""
        matched_sid = ""

        if app == "Terminal" and safe_tty:
            script = (
                'tell application "Terminal"\n'
                '  repeat with w in windows\n'
                '    repeat with t in tabs of w\n'
                f'      if tty of t is "{safe_tty}" then\n'
                '        set selected of t to true\n'
                '        set index of w to 1\n'
                '        activate\n'
                '        return "OK"\n'
                '      end if\n'
                '    end repeat\n'
                '  end repeat\n'
                '  return "NOT_FOUND"\n'
                'end tell'
            )
            r = subprocess.run(["osascript", "-e", script], capture_output=True, text=True, timeout=5, check=False)
            # 找不到这个 tty 时不再把整个 Terminal 调到前面（会打断用户），只回「没找到」，只有返回 OK 才算真的定位到
            focused = r.returncode == 0 and r.stdout.strip() == "OK"
            detail = f"已切到 Terminal · {safe_tty}" if focused else f"Terminal 里没找到 {safe_tty}，可能已关闭"
            if not focused and _is_automation_denied(r):
                focused, detail = _fallback_open_app(["Terminal"], "Terminal")
        elif app == "iTerm2" and safe_tty:
            script = (
                'tell application "iTerm"\n'
                '  repeat with w in windows\n'
                '    repeat with tb in tabs of w\n'
                '      repeat with s in sessions of tb\n'
                f'        if tty of s is "{safe_tty}" then\n'
                '          select tb\n'
                '          select w\n'
                '          activate\n'
                '          return "OK"\n'
                '        end if\n'
                '      end repeat\n'
                '    end repeat\n'
                '  end repeat\n'
                '  return "NOT_FOUND"\n'
                'end tell'
            )
            r = subprocess.run(["osascript", "-e", script], capture_output=True, text=True, timeout=5, check=False)
            focused = r.returncode == 0 and r.stdout.strip() == "OK"
            detail = f"已切到 iTerm2 · {safe_tty}" if focused else f"iTerm2 里没找到 {safe_tty}，可能已关闭"
            if not focused and _is_automation_denied(r):
                focused, detail = _fallback_open_app(["iTerm"], "iTerm2")
        elif app == "tmux":
            # 先把外层终端调到前面，再让 tmux 切到对应窗口与窗格；pane_id 只接受 %数字，杜绝参数注入
            pane_id = str(body.get("terminal_id") or body.get("native_terminal_id") or "").strip()
            outer = str(body.get("outer_app") or "").strip()
            outer_names = _FOCUS_APP_NAMES.get(outer, [])
            tmux_bin = shutil.which("tmux")
            pane_ok = bool(tmux_bin and re.fullmatch(r"%\d{1,8}", pane_id))
            if pane_ok:
                pane_info = engine.resolve_tmux_pane_map(ttl_sec=0.0).get(pane_id)
                pane_tty = normalize_tty_path(str((pane_info or {}).get("tty") or ""))
                # 窗格不存在，或窗格编号已被别的终端复用（TTY 对不上）时不定位，也不前置外层应用
                pane_ok = pane_info is not None and (not safe_tty or pane_tty == safe_tty)
                if not pane_ok:
                    detail = f"tmux 里没找到窗格 {pane_id}（或已被其他终端占用），可能已关闭"
            if pane_ok and outer_names:
                _fallback_open_app(outer_names, outer)
            if not pane_ok:
                detail = detail or "缺少有效的 tmux 窗格编号，无法定位"
            elif tmux_bin:
                r_w = subprocess.run([tmux_bin, "select-window", "-t", pane_id], capture_output=True, text=True, timeout=3, check=False)
                r_p = subprocess.run([tmux_bin, "select-pane", "-t", pane_id], capture_output=True, text=True, timeout=3, check=False)
                focused = r_w.returncode == 0 and r_p.returncode == 0
                detail = f"已切到 tmux 窗格 {pane_id}（{project or safe_tty}）" if focused else f"tmux 里没找到窗格 {pane_id}，可能已关闭"
        elif app in ("ighostvt", "iGhostVT"):
            cli_bin = engine.resolve_ighostvt_cli_bin()
            target_cwd = str(body.get("cwd") or "").strip()
            norm_target_cwd = os.path.normpath(str(Path(target_cwd).expanduser())) if target_cwd else ""
            req_tid = str(body.get("terminal_id") or "").strip()
            if req_tid and not re.fullmatch(r"\d{1,8}", req_tid):
                req_tid = ""
            if cli_bin:
                sid_map, rows = engine.resolve_ighostvt_sid_map(ttl_sec=0.0)
                valid_sids = {r[0] for r in rows}
                # 1) 优先用实时 TTY -> SID 精准映射
                if safe_tty and safe_tty in sid_map:
                    matched_sid = sid_map[safe_tty]
                # 2) 次选前端传入的已验证数字 SID（且仍在当前会话列表中）
                if not matched_sid and req_tid and req_tid in valid_sids:
                    matched_sid = req_tid
                # 3) 回退按目录 + 进程名匹配
                if not matched_sid and rows and (norm_target_cwd or project):
                    candidates_sid: list[tuple[int, str]] = []
                    for sid, proc_name, row_cwd in rows:
                        row_cwd_exp = os.path.normpath(str(Path(row_cwd).expanduser()))
                        score = 0
                        if norm_target_cwd and row_cwd_exp == norm_target_cwd:
                            score += 10
                        elif project and Path(row_cwd_exp).name == project:
                            score += 5
                        if score > 0:
                            if proc_name.lower().startswith("python"):
                                score += 2
                            candidates_sid.append((score, sid))
                    if candidates_sid:
                        candidates_sid.sort(key=lambda x: (-x[0], -int(x[1])))
                        matched_sid = candidates_sid[0][1]

            def _activate_ighostvt() -> bool:
                app_bundle = "/Applications/iGhostVT.app"
                if Path(app_bundle).exists():
                    r_open = subprocess.run(["open", "-a", app_bundle], capture_output=True, text=True, timeout=3, check=False)
                    if r_open.returncode == 0:
                        return True
                r_open2 = subprocess.run(["open", "-a", "iGhostVT"], capture_output=True, text=True, timeout=3, check=False)
                if r_open2.returncode == 0:
                    return True
                r_osa = subprocess.run(
                    ["osascript", "-e", 'tell application "iGhostVT" to activate'],
                    capture_output=True,
                    text=True,
                    timeout=3,
                    check=False,
                )
                return r_osa.returncode == 0

            if cli_bin and matched_sid:
                r_att = subprocess.run([cli_bin, "app", "attach", matched_sid], capture_output=True, text=True, timeout=4, check=False)
                if r_att.returncode == 0:
                    _activate_ighostvt()
                    focused = True
                    detail = f"已切到 iGhostVT #{matched_sid}（{project or safe_tty}）"
            if not focused:
                focused = _activate_ighostvt()
                detail = f"已前置 iGhostVT（{project or safe_tty}）" if focused else f"未找到运行中的 iGhostVT（{project or safe_tty}）"
        elif app.lower() == "agux":
            surf_map = engine.resolve_agux_surface_map(ttl_sec=0.0)
            req_tid = str(body.get("terminal_id") or "").strip().lstrip("#")
            if req_tid and not engine.is_short_agux_terminal_id(req_tid):
                req_tid = ""
            surf = surf_map.get(safe_tty) if safe_tty else None
            if surf is None and req_tid:
                surf = next((v for v in surf_map.values() if v.get("short_id") == req_tid), None)
            if surf and surf.get("short_id"):
                matched_sid = str(surf["short_id"])
            elif req_tid:
                matched_sid = req_tid

            tab_focused = False
            if surf:
                cap_path_s = str(surf.get("cap_file") or "").strip()
                cli_path_s = str(surf.get("cli_path") or "").strip()
                sock_path_s = str(surf.get("socket_path") or "").strip()
                ws_ref = str(surf.get("workspace_ref") or surf.get("workspace_id") or "").strip()
                sf_ref = str(surf.get("surface_ref") or surf.get("pane_ref") or surf.get("surface_id") or "").strip()
                if cap_path_s and cli_path_s and sock_path_s and ws_ref and re.fullmatch(r"[A-Za-z0-9:._-]+", ws_ref):
                    cap_loaded = engine._read_private_owner_file(Path(cap_path_s), max_bytes=4096)
                    cli_p = Path(cli_path_s)
                    if cap_loaded is not None and cli_p.is_file() and os.access(str(cli_p), os.X_OK) and Path(sock_path_s).exists():
                        cap_token = cap_loaded[1].strip().splitlines()[0].strip() if cap_loaded[1].strip() else ""
                        if cap_token:
                            agux_env = {
                                "PATH": os.environ.get("PATH") or "/usr/bin:/bin",
                                "HOME": str(Path.home()),
                                "AGUX_SOCKET_PATH": sock_path_s,
                                "AGUX_SOCKET_CAPABILITY": cap_token,
                            }
                            r_ws = subprocess.run(
                                [str(cli_p), "select-workspace", "--workspace", ws_ref],
                                capture_output=True,
                                text=True,
                                timeout=3,
                                env=agux_env,
                                check=False,
                            )
                            if r_ws.returncode == 0:
                                tab_focused = True
                                if sf_ref and re.fullmatch(r"[A-Za-z0-9:._-]+", sf_ref):
                                    subprocess.run(
                                        [str(cli_p), "focus-panel", "--panel", sf_ref, "--workspace", ws_ref],
                                        capture_output=True,
                                        text=True,
                                        timeout=3,
                                        env=agux_env,
                                        check=False,
                                    )
                if not tab_focused and surf.get("supports_focus_url"):
                    scheme = str(surf.get("focus_url_scheme") or "agux").strip()
                    ws_id = str(surf.get("workspace_id") or ws_ref).strip()
                    sf_id = str(surf.get("surface_id") or sf_ref).strip()
                    if re.fullmatch(r"agux(?:-[a-z0-9]{1,12})?", scheme) and re.fullmatch(r"[A-Za-z0-9:._-]*", ws_id) and re.fullmatch(r"[A-Za-z0-9:._-]*", sf_id):
                        r_url = subprocess.run(
                            ["open", f"{scheme}://focus?workspace={ws_id}&surface={sf_id}"],
                            capture_output=True,
                            text=True,
                            timeout=3,
                            check=False,
                        )
                        tab_focused = r_url.returncode == 0

            agux_bundle = _extract_app_bundle_path(str((surf or {}).get("app_path") or ""))
            if not agux_bundle:
                agux_bundle = _find_running_app_bundle_path(("agux dev", "agux", "agux test"))
            win_activated = False
            activated_name = "Agux"
            if agux_bundle:
                r_act = subprocess.run(["open", "-a", agux_bundle], capture_output=True, text=True, timeout=4, check=False)
                if r_act.returncode == 0:
                    win_activated = True
                    activated_name = Path(agux_bundle).stem
            if not win_activated:
                win_activated, fb_detail = _fallback_open_app(
                    _FOCUS_APP_NAMES["agux"], "Agux", only_running=True, project=project or safe_tty
                )
            focused = tab_focused or win_activated
            if tab_focused and matched_sid:
                detail = f"已切到 Agux #{matched_sid}（{project or safe_tty}）"
            elif tab_focused:
                detail = f"已切到 {activated_name} 终端（{project or safe_tty}）"
            elif win_activated:
                detail = f"已前置 {activated_name} #{matched_sid}（{project or safe_tty}）" if matched_sid else f"已前置 {activated_name}（{project or safe_tty}）"
            else:
                detail = f"未找到运行中的 Agux（{project or safe_tty}）"
        else:
            # Ghostty / Warp / Cursor / VS Code / Agux 等：仅白名单应用名，优先 open -a 前置已运行的应用（零 AppleScript）
            app_candidates = _FOCUS_APP_NAMES.get(app, [])
            if app_candidates:
                focused, detail = _fallback_open_app(app_candidates, app, only_running=True, project=project or safe_tty)

        if focused:
            self._add_log("terminal", "info", "定位终端窗口", detail)
        return 200, {
            "ok": True,
            "focused": focused,
            "terminal_id": matched_sid,
            "message": detail or f"已复制定位路径（{app} · {safe_tty or project}）",
        }

    def set_terminal_project(self, body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        """在线无感改绑受管会话的项目目录（不重启、不暂停正在运行的终端，立即刷新界面分组与记忆归属）。"""
        cid = str(body.get("conversation_id") or "").strip()
        if not cid or len(cid) > 80 or engine._is_template_placeholder_cid(cid):
            return 400, {"ok": False, "error": "无效的会话 ID。"}
        raw_cwd = str(body.get("project_cwd") or "").strip()
        if raw_cwd:
            if any(ord(c) < 32 or ord(c) == 127 for c in raw_cwd):
                return 400, {"ok": False, "error": "目录路径包含非法控制字符。"}
            expanded = os.path.expanduser(raw_cwd)
            if not os.path.isabs(expanded):
                return 400, {"ok": False, "error": "项目目录必须是绝对路径。"}
            norm_cwd = os.path.normpath(expanded)
            if norm_cwd in session_memory._FORBIDDEN_CWD_ROOTS:
                return 400, {"ok": False, "error": "不允许绑定系统根目录。"}
            if not engine.is_tcc_protected_user_path(norm_cwd) and not Path(norm_cwd).is_dir():
                return 400, {"ok": False, "error": f"目录不存在：{raw_cwd}"}
            pinfo = engine.normalize_project_identity(norm_cwd, allow_fs=not engine.is_tcc_protected_user_path(norm_cwd))

            def _apply_ov(c: dict[str, Any]) -> None:
                c.setdefault("conversation_overrides", {}).setdefault(cid, {})["project_cwd"] = norm_cwd

            ui_config.update_ui_config_atomic(_apply_ov)
            engine.clear_active_project_drift_cache()
            self._invalidate_procs_cache()
            self._bump_state_rev()
            return 200, {
                "ok": True,
                "conversation_id": cid,
                "project_cwd": norm_cwd,
                "project_key": pinfo.get("project_key"),
                "project_display": pinfo.get("project_display"),
                "message": f"已将该会话无感绑定到项目 {pinfo.get('project_display')}（终端保持在线运行）。",
            }

        def _clear_ov(c: dict[str, Any]) -> None:
            ov = (c.get("conversation_overrides") or {}).get(cid)
            if isinstance(ov, dict):
                ov.pop("project_cwd", None)

        ui_config.update_ui_config_atomic(_clear_ov)
        engine.clear_active_project_drift_cache()
        self._invalidate_procs_cache()
        self._bump_state_rev()
        return 200, {"ok": True, "conversation_id": cid, "project_cwd": "", "message": "已恢复自动项目归属识别。"}

    def _cleanup_login_proc(
        self,
        remove_temp_home: bool = True,
        *,
        expected_seq: int | None = None,
        rollback_stash: bool = False,
    ) -> None:
        """安全终止用于独立模式 OAuth 的临时子进程，按需清理隔离 HOME 并回滚未完成的暂存原号。"""
        with self._login_lock:
            if expected_seq is not None and self._login_session_seq != expected_seq:
                return
            proc = self._login_proc
            fd = self._login_master_fd
            stdin_pipe = getattr(self, "_login_stdin", None)
            temp_home = getattr(self, "_login_temp_home", None) if remove_temp_home else None
            stashed_ag = getattr(self, "_login_stashed_agent", "") if rollback_stash else ""
            self._login_proc = None
            self._login_master_fd = None
            self._login_stdin = None
            if remove_temp_home:
                self._login_temp_home = None
            if rollback_stash:
                self._login_stashed_agent = ""
        if stdin_pipe is not None:
            try:
                stdin_pipe.close()
            except Exception:
                pass
        if proc is not None:
            try:
                use_pgrp = fd is None
                pgid: int | None = None
                if use_pgrp:
                    try:
                        pgid = os.getpgid(proc.pid)
                    except OSError:
                        pgid = None
                if proc.poll() is None:
                    if pgid and pgid > 1:
                        try:
                            os.killpg(pgid, signal.SIGTERM)
                        except OSError:
                            proc.terminate()
                    else:
                        proc.terminate()
                try:
                    proc.wait(timeout=1.2)
                except subprocess.TimeoutExpired:
                    if pgid and pgid > 1:
                        try:
                            os.killpg(pgid, signal.SIGKILL)
                        except OSError:
                            pass
                    proc.kill()
                    try:
                        proc.wait(timeout=0.6)
                    except Exception:
                        pass
            except Exception:
                pass
            for pipe_obj in (proc.stdout, proc.stderr, proc.stdin):
                if pipe_obj is not None:
                    try:
                        pipe_obj.close()
                    except Exception:
                        pass
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
        if temp_home is not None:
            try:
                cleanup_private_temp_dir(temp_home)
            except Exception:
                pass
        if stashed_ag:
            try:
                NativeProvider().cancel_add_new_account(agent=stashed_ag)
            except Exception:
                pass

    def save_standalone_account(self, body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        user = str(body.get("user") or "").strip()
        alias = str(body.get("alias") or "").strip()
        tier = str(body.get("tier") or "").strip()
        auth_code = str(body.get("auth_code") or "").strip()
        capture_kc = bool(body.get("capture_keychain", True))

        ag = normalize_agent_id(body.get("agent") or "agy")
        api_key = str(body.get("api_key") or "").strip()

        can_auto_detect_user = (
            (ag in ("agy", "codex", "claude", "copilot") and capture_kc and not api_key)
            or (ag == "copilot" and bool(api_key))
        )
        if not user and not can_auto_detect_user:
            return 400, {"ok": False, "error": "请输入要添加的账号邮箱或标识。"}

        isolated_temp_home: Path | None = None
        my_seq: int | None = None
        if auth_code:
            clean_code = auth_code.splitlines()[0].strip()[:4096]
            if not clean_code:
                return 400, {"ok": False, "error": "授权码为空，请复制浏览器显示的授权码后重试。"}
            with self._login_lock:
                my_seq = self._login_session_seq
                login_ag = getattr(self, "_login_agent", "") or "agy"
                proc = self._login_proc
                stdin_pipe = getattr(self, "_login_stdin", None)
                fd = self._login_master_fd
                temp_home = getattr(self, "_login_temp_home", None)
                out_box = getattr(self, "_login_output_box", None)
                if not isinstance(out_box, list) or not out_box:
                    out_box = [""]
                if login_ag != ag:
                    return 400, {
                        "ok": False,
                        "session_ended": True,
                        "error": "当前登录会话平台已切换，请重新点击「跳转浏览器登录并添加」。",
                    }
                already_captured = bool(temp_home and _read_isolated_agy_credential(temp_home)[0])
                session_dead = proc is None or (proc.poll() is not None and not already_captured)
                out_before = len(out_box[0])
            if session_dead:
                self._cleanup_login_proc(remove_temp_home=True, expected_seq=my_seq, rollback_stash=(temp_home is None))
                return 400, {
                    "ok": False,
                    "session_ended": True,
                    "error": "登录会话已结束或已超时，请重新点击「跳转浏览器登录并添加」。",
                }
            if not already_captured:
                try:
                    if stdin_pipe is not None:
                        stdin_pipe.write((clean_code + "\n").encode("utf-8"))
                        stdin_pipe.flush()
                    elif fd is not None:
                        os.write(fd, clean_code.encode("utf-8"))
                        time.sleep(0.15)
                        os.write(fd, b"\r")
                    else:
                        self._cleanup_login_proc(remove_temp_home=True, expected_seq=my_seq, rollback_stash=(temp_home is None))
                        return 400, {
                            "ok": False,
                            "session_ended": True,
                            "error": "登录会话输入通道已关闭，请重新点击「跳转浏览器登录并添加」。",
                        }
                except OSError as exc:
                    self._cleanup_login_proc(remove_temp_home=True, expected_seq=my_seq, rollback_stash=(temp_home is None))
                    return 500, {"ok": False, "session_ended": True, "error": f"向官方 agy 提交授权码失败：{exc}"}
            isolated_temp_home = temp_home

            # 轮询隔离 HOME（或回退到全局登录态）等待 agy 完成 OAuth 令牌换取（最长 45 秒，兼容慢网络代理）
            from .providers.native import _read_live_credential

            deadline = time.time() + 45.0
            got_secret = False
            proc_failed = False
            while time.time() < deadline:
                if isolated_temp_home is not None:
                    kc_ok, kc_val = _read_isolated_agy_credential(isolated_temp_home)
                else:
                    kc_ok, kc_val = _read_live_credential("agy")
                if kc_ok and kc_val:
                    got_secret = True
                    # 给 agy 最多 2.5 秒优雅收尾退出
                    wait_end = time.time() + 2.5
                    while proc.poll() is None and time.time() < wait_end:
                        time.sleep(0.1)
                    break
                rc_now = proc.poll()
                if rc_now is not None:
                    # 进程刚退出时再补查一次文件落盘，避免退出瞬间漏读
                    if isolated_temp_home is not None:
                        kc_ok, kc_val = _read_isolated_agy_credential(isolated_temp_home)
                    else:
                        kc_ok, kc_val = _read_live_credential("agy")
                    if kc_ok and kc_val:
                        got_secret = True
                    else:
                        proc_failed = True
                    break
                time.sleep(0.25)

            if proc_failed or not got_secret:
                # 稍微等 0.15 秒让输出读取线程收齐最后一帧 stderr 错误信息
                time.sleep(0.15)
                tail_out = out_box[0][out_before:] if out_box and len(out_box[0]) >= out_before else (out_box[0] if out_box else "")
                glog_re = re.compile(r"^[IWEF]\d{4}\s+\d{2}:\d{2}:\d{2}\.\d+\s+\d+\s+\S+\]\s*")
                err_lines: list[str] = []
                for raw_ln in tail_out.splitlines():
                    ln = glog_re.sub("", raw_ln.strip()).strip()
                    if not ln:
                        continue
                    if ln.startswith(("Paste the authorization code", "Opening browser", "Visit this URL", "https://accounts.google.com/")):
                        continue
                    err_lines.append(ln)
                detail_tail = err_lines[-1] if err_lines else ""
                self._cleanup_login_proc(remove_temp_home=True, expected_seq=my_seq, rollback_stash=(isolated_temp_home is None))
                if "invalid_grant" in tail_out.lower():
                    err_msg = "授权码已失效或已被使用（Google OAuth 一次性授权码只能提交一次，也可能粘贴了旧链接的授权码）。请重新点击「跳转浏览器登录并添加」获取新链接。"
                elif detail_tail:
                    err_msg = f"授权码换取失败（{detail_tail[:180]}）。请重新点击「跳转浏览器登录并添加」重试。"
                else:
                    err_msg = "授权码在 45 秒内未能完成换取（可能网络代理不通或授权码不完整），请重新点击「跳转浏览器登录并添加」重试。"
                return 400, {"ok": False, "session_ended": True, "error": err_msg}

        # 先校验并保存槽位；绝不在校验前就杀死仍在运行的 Codex/Claude OAuth 回调进程！
        ok, msg, slot = NativeProvider().save_current_slot(
            user=user,
            alias=alias,
            tier=tier,
            capture_keychain=capture_kc,
            agent=ag,
            api_key=api_key,
            isolated_home=isolated_temp_home if (ag == "agy" and auth_code) else None,
        )
        if not ok:
            with self._login_lock:
                if my_seq is None:
                    my_seq = self._login_session_seq
                still_waiting = (
                    self._login_session_seq == my_seq
                    and self._login_proc is not None
                    and self._login_proc.poll() is None
                )
            if isolated_temp_home is not None:
                self._cleanup_login_proc(remove_temp_home=True, expected_seq=my_seq)
                return 400, {"ok": False, "session_ended": True, "error": msg}
            if auth_code or not still_waiting:
                self._cleanup_login_proc(remove_temp_home=True, expected_seq=my_seq, rollback_stash=True)
                NativeProvider().cancel_add_new_account(agent=ag)
            return 400, {"ok": False, "error": msg}

        with self._login_lock:
            if my_seq is None:
                my_seq = self._login_session_seq
            if getattr(self, "_login_stashed_agent", "") == ag and self._login_session_seq == my_seq:
                self._login_stashed_agent = ""
        self._cleanup_login_proc(remove_temp_home=True, expected_seq=my_seq, rollback_stash=False)
        saved_slot_u = str((slot or {}).get("user") or user or "").strip()
        if saved_slot_u:
            self._clear_switch_quarantine(ag, saved_slot_u)
        self._refresh_accounts_after_local_change(ag)
        if body.get("resume_terminals"):
            engine.wake_all_instances(reason="standalone_add_complete", agent=ag)
        saved_user = str((slot or {}).get("user") or user).strip()
        if saved_user:
            qr_lock = getattr(self, "_quota_refresh_lock", None)
            if qr_lock is not None:
                with qr_lock:
                    self._quota_refresh_at.pop(f"{ag}:{saved_user}", None)
                    self._quota_refresh_at.pop(f"{ag}:{saved_user.lower()}", None)
            aq_lock = getattr(self, "_auto_quota_lock", None)
            if aq_lock is not None:
                with aq_lock:
                    for k_clr in (f"{ag}:{saved_user}", f"{ag}:{saved_user.lower()}"):
                        self._auto_quota_user_fail_streak.pop(k_clr, None)
                        self._auto_quota_user_backoff_until.pop(k_clr, None)
        self._add_log("account", "ok", f"添加独立账号槽位 {saved_user}", msg)
        return 200, {"ok": True, "message": msg, "slot": slot}

    def begin_standalone_login(self, body: dict[str, Any] | None = None) -> tuple[int, dict[str, Any]]:
        """零中断拉起官方浏览器 OAuth 登录（支持 AGY / Codex / Claude Code）：
        - AGY：在 0700 隔离临时 HOME + SSH_CONNECTION + AGY_UNIFIED_LOGIN=0 下通过标准管道启动 `agy acp --login`
          （不支援时自动回退 `agy login --no-browser`），全程零触碰系统 Keychain 与运行中终端；
        - Codex / Claude Code：安全暂存原账号凭据 → 后台 PTY 拉起官方浏览器回调登录 → 保存槽位后无损还原原账号。
        """
        req_body = body if isinstance(body, dict) else {}
        ag = normalize_agent_id(req_body.get("agent") or "agy")
        email_hint = str(req_body.get("user") or "").strip()
        if ag == "copilot":
            return 400, {
                "ok": False,
                "error": "GitHub Copilot 无需拉起后台 PTY 浏览器会话：请直接点击「录入本机已登录 GitHub 号」、在「API Key / Token」导入令牌，或通过 Magpie 联动授权。",
            }
        if ag in ("kimi", "deepseek", "pi"):
            return 400, {"ok": False, "error": f"{ag.upper()} 仅支持 API Key 认证，请切换到「API Key / Token」标签页添加。"}

        # 启动新登录会话前：不仅要终止旧登录进程，若上一轮（如 Codex/Claude）曾暂存清空了原号且尚未保存，必须一并无损还原原号！
        self._cleanup_login_proc(remove_temp_home=True, rollback_stash=True)

        if ag == "agy":
            temp_home: Path | None = None
            try:
                adapter = get_adapter("agy")
                cli_bin = adapter.resolve_binary()
                temp_home = make_private_temp_dir("shellkeep-agy-login-")
                iso_env = _isolated_agy_env(temp_home)
                iso_env["AGY_UNIFIED_LOGIN"] = "0"
            except Exception as exc:
                if temp_home is not None:
                    cleanup_private_temp_dir(temp_home)
                return 500, {"ok": False, "error": f"准备 AGY 隔离登录环境失败：{exc}"}

            ansi_re = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]|\x1b\][^\x07]*\x07")
            url_re = re.compile(r"(https://accounts\.google\.com/[^\s\r\n\"'<>]+)")

            def _launch_agy_isolated_attempt(subargs: list[str]) -> tuple[subprocess.Popen[bytes] | None, str, list[str], str]:
                browser_ev = threading.Event()
                early_exit_ev = threading.Event()
                url_holder = [""]
                out_holder = [""]
                try:
                    p = subprocess.Popen(
                        [cli_bin, *subargs],
                        stdin=subprocess.PIPE,
                        stdout=subprocess.PIPE,
                        stderr=subprocess.STDOUT,
                        cwd=str(temp_home),
                        env=iso_env,
                        start_new_session=True,
                        close_fds=True,
                    )
                except Exception as exc_spawn:
                    return None, "", out_holder, str(exc_spawn)

                with self._login_lock:
                    self._login_session_seq += 1
                    seq_now = self._login_session_seq
                    self._login_proc = p
                    self._login_master_fd = None
                    self._login_stdin = p.stdin
                    self._login_temp_home = temp_home
                    self._login_agent = "agy"
                    self._login_output_box = out_holder

                def _pipe_reader() -> None:
                    started_ts = time.time()
                    stdout_pipe = p.stdout
                    stdout_fd = stdout_pipe.fileno() if stdout_pipe is not None else -1
                    try:
                        while time.time() - started_ts < 900.0 and stdout_fd >= 0:
                            try:
                                rlist, _, _ = select.select([stdout_fd], [], [], 0.35)
                            except (OSError, ValueError):
                                break
                            if not rlist:
                                if p.poll() is not None:
                                    break
                                continue
                            try:
                                chunk = os.read(stdout_fd, 4096)
                            except OSError:
                                break
                            if not chunk:
                                break
                            clean_chunk = ansi_re.sub("", chunk.decode("utf-8", errors="ignore"))
                            out_holder[0] = (out_holder[0] + clean_chunk)[-65536:]
                            if not url_holder[0]:
                                m_url = url_re.search(out_holder[0])
                                if m_url:
                                    url_holder[0] = m_url.group(1).strip()
                                    browser_ev.set()
                    finally:
                        early_exit_ev.set()
                        browser_ev.set()
                        timed_out = (time.time() - started_ts) >= 900.0
                        if timed_out:
                            should_clean = False
                            with self._login_lock:
                                if self._login_session_seq == seq_now and self._login_proc is p:
                                    self._login_proc = None
                                    self._login_stdin = None
                                    self._login_temp_home = None
                                    should_clean = True
                            if should_clean:
                                try:
                                    if p.stdin:
                                        p.stdin.close()
                                except Exception:
                                    pass
                                try:
                                    if p.poll() is None:
                                        p.terminate()
                                except Exception:
                                    pass
                                if temp_home is not None:
                                    shutil.rmtree(temp_home, ignore_errors=True)

                def _session_watchdog(bound_seq: int = seq_now) -> None:
                    time.sleep(900.0)
                    self._cleanup_login_proc(remove_temp_home=True, expected_seq=bound_seq)

                threading.Thread(target=_pipe_reader, daemon=True).start()
                threading.Thread(target=_session_watchdog, daemon=True).start()
                browser_ev.wait(timeout=14.0)
                return p, url_holder[0], out_holder, ""

            proc_agy, oauth_url, out_box_agy, spawn_err = _launch_agy_isolated_attempt(["acp", "--login"])
            if spawn_err:
                shutil.rmtree(temp_home, ignore_errors=True)
                return 500, {"ok": False, "error": f"启动官方 AGY 登录失败：{spawn_err}"}
            # 若旧版 agy 不支持 `acp --login`，自动回退到隔离环境下的 `agy login --no-browser`
            if not oauth_url:
                first_out = out_box_agy[0]
                if proc_agy is not None and (
                    proc_agy.poll() is not None
                    or any(k in first_out for k in ("Usage:", "unknown flag", "unknown command", "unexpected argument", "Prompts are read only"))
                ):
                    self._cleanup_login_proc(remove_temp_home=False)
                    proc_agy, oauth_url, out_box_agy, spawn_err = _launch_agy_isolated_attempt(["login", "--no-browser"])
                    if spawn_err:
                        shutil.rmtree(temp_home, ignore_errors=True)
                        return 500, {"ok": False, "error": f"启动官方 AGY 登录失败：{spawn_err}"}

            if not oauth_url:
                self._cleanup_login_proc(remove_temp_home=True)
                self._add_log("account", "warn", "未能获取 Google OAuth 登录链接", "隔离环境 agy 登录启动超时，当前运行中账号未受影响")
                return 504, {
                    "ok": False,
                    "launched": False,
                    "oauth_url": "",
                    "error": "未能自动捕获官方 Google OAuth 登录链接（当前登录账号未受任何影响）。请检查网络或重试。",
                }

            try:
                if sys.platform == "darwin":
                    subprocess.Popen(["open", oauth_url], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                else:
                    webbrowser.open(oauth_url)
            except Exception:
                pass

            self._add_log(
                "account",
                "ok",
                "开始添加 AGY 独立新账号（隔离环境零中断）",
                "已在独立沙箱拉起官方 Google OAuth，不影响当前活跃账号与终端",
            )
            return 200, {
                "ok": True,
                "agent": "agy",
                "launched": True,
                "needs_code": True,
                "oauth_url": oauth_url,
                "message": "已打开 Google 登录页，完成授权后请将页面显示的授权码粘贴到下方（当前活跃账号全程不受影响）。",
            }

        ok, msg = NativeProvider().begin_add_new_account(agent=ag)
        if not ok:
            return 500, {"ok": False, "error": msg}

        master_fd: int | None = None
        slave_fd: int | None = None
        try:
            adapter = get_adapter(ag)
            cli_bin = adapter.resolve_binary()
            if ag == "codex":
                cmd = [cli_bin, "login"]
            else:
                cmd = [cli_bin, "auth", "login"]
                if email_hint and "@" in email_hint:
                    cmd.extend(["--email", email_hint])
            master_fd, slave_fd = pty.openpty()
            # 1024 列宽防止官方 CLI 输出的 OAuth URL 折行截断
            fcntl.ioctl(slave_fd, termios.TIOCSWINSZ, struct.pack("HHHH", 40, 1024, 0, 0))
            proc = subprocess.Popen(
                cmd,
                stdin=slave_fd,
                stdout=slave_fd,
                stderr=slave_fd,
                close_fds=True,
            )
        except Exception as exc:
            if slave_fd is not None:
                try:
                    os.close(slave_fd)
                except OSError:
                    pass
            if master_fd is not None:
                try:
                    os.close(master_fd)
                except OSError:
                    pass
            NativeProvider().cancel_add_new_account(agent=ag)
            return 500, {"ok": False, "error": f"启动官方 {ag.upper()} 登录失败：{exc}"}
        os.close(slave_fd)

        browser_ready = threading.Event()
        oauth_url_box = [""]
        ansi_re = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]|\x1b\][^\x07]*\x07")
        with self._login_lock:
            self._login_session_seq += 1
            session_seq = self._login_session_seq
            self._login_proc = proc
            self._login_master_fd = master_fd
            self._login_stdin = None
            self._login_temp_home = None
            self._login_agent = ag
            self._login_stashed_agent = ag
            self._login_output_box = [""]

        url_re = re.compile(r"(https://(?:auth\.openai\.com|claude\.ai|console\.anthropic\.com)[^\s\r\n\"'<>]+)")

        def _pty_oauth_worker() -> None:
            buf = b""
            started = time.time()
            try:
                while time.time() - started < 300.0:
                    if proc.poll() is not None:
                        break
                    try:
                        rlist, _, _ = select.select([master_fd], [], [], 0.35)
                    except (OSError, ValueError):
                        break
                    if not rlist:
                        continue
                    try:
                        chunk = os.read(master_fd, 4096)
                    except OSError:
                        break
                    if not chunk:
                        break
                    buf = (buf + chunk)[-32768:]
                    txt = ansi_re.sub("", buf.decode("utf-8", errors="ignore"))
                    if not oauth_url_box[0]:
                        m = url_re.search(txt)
                        if m:
                            oauth_url_box[0] = m.group(1).strip()
                            browser_ready.set()
            finally:
                # 仅在超时或 CLI 异常退出（returncode != 0）时自动还原原账号；
                # macOS PTY EOF/EIO 常略早于 proc.poll() 更新，先短等退出码避免漏判非 0 退出！
                timed_out = (time.time() - started) >= 300.0
                rc = proc.poll()
                if rc is None and not timed_out:
                    try:
                        rc = proc.wait(timeout=2.0)
                    except subprocess.TimeoutExpired:
                        rc = proc.poll()
                failed_or_timeout = timed_out or (rc is not None and rc != 0)
                should_rollback = False
                with self._login_lock:
                    still_mine = self._login_session_seq == session_seq and self._login_proc is proc
                    if still_mine and failed_or_timeout:
                        # 在同一把锁内原子接管并清理，杜绝与新并发 begin_standalone_login 的 TOCTOU 竞态
                        old_fd = self._login_master_fd
                        self._login_proc = None
                        self._login_master_fd = None
                        self._login_stashed_agent = ""
                        should_rollback = True
                    else:
                        old_fd = None
                if should_rollback:
                    if old_fd is not None:
                        try:
                            os.close(old_fd)
                        except OSError:
                            pass
                    try:
                        if proc.poll() is None:
                            proc.terminate()
                    except OSError:
                        pass
                    NativeProvider().cancel_add_new_account(agent=ag)

        threading.Thread(target=_pty_oauth_worker, daemon=True).start()
        browser_ready.wait(timeout=5.0)
        oauth_url = oauth_url_box[0]
        # codex login / claude auth login 会由官方 CLI 自动拉起浏览器并走本地回调；若同时抓到 URL 也透传给前端备用
        if proc.poll() is not None and proc.returncode != 0:
            self._cleanup_login_proc(remove_temp_home=True)
            NativeProvider().cancel_add_new_account(agent=ag)
            return 500, {"ok": False, "error": f"官方 {ag.upper()} 登录命令异常退出（退出码 {proc.returncode}），已还原原账号。"}

        self._add_log(
            "account",
            "ok",
            f"开始添加 {ag.upper()} 独立新账号（零中断）",
            f"已暂存原 {ag.upper()} 账号并拉起官方浏览器授权",
        )
        return 200, {
            "ok": True,
            "agent": ag,
            "launched": True,
            "needs_code": False,
            "oauth_url": oauth_url,
            "message": f"已拉起官方 {ag.upper()} 浏览器登录页，请在浏览器中完成授权后点击下方「已完成浏览器登录，保存槽位」。",
        }

    def cancel_standalone_login(self, body: dict[str, Any] | None = None) -> tuple[int, dict[str, Any]]:
        """取消添加新账号：终止临时 OAuth 进程并清理隔离环境（若有暂存原号则无损还原）。"""
        req_body = body if isinstance(body, dict) else {}
        ag = normalize_agent_id(req_body.get("agent") or "agy")
        with self._login_lock:
            had_temp_home = getattr(self, "_login_temp_home", None) is not None
            stashed_ag = getattr(self, "_login_stashed_agent", "")
        self._cleanup_login_proc(remove_temp_home=True, rollback_stash=False)
        if had_temp_home and ag == "agy" and not stashed_ag:
            msg = "已取消添加新账号（隔离登录沙箱已清理，当前活跃账号全程未变动）。"
            ok = True
        else:
            target_rollback = stashed_ag or ag
            with self._login_lock:
                self._login_stashed_agent = ""
            ok, msg = NativeProvider().cancel_add_new_account(agent=target_rollback)
        self._refresh_accounts_after_local_change(ag)
        self._add_log("account", "info", f"取消添加 {ag.upper()} 独立新账号", msg)
        return (200 if ok else 500), {"ok": ok, "message": msg}

    def start_staggered_refresh(self, body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        """手动「刷新全部」防风控逐个错峰刷新（支持 AGY / Codex / Claude Code / GitHub Copilot 的 Magpie 与本地独立槽位）：
        每次仅刷 1 个账号，账号间随机间隔 3~6 秒，边刷边更新缓存。
        """
        ag = normalize_agent_id(body.get("agent") or "agy")
        if ag in ("kimi", "deepseek", "pi"):
            return 400, {"ok": False, "error": f"{ag.upper()} 为纯 API Key 平台，无订阅窗口配额"}
        cfg = ui_config.load_ui_config()
        provider = self._resolve_provider(cfg)

        now = time.time()
        native_slots_ag = [
            s
            for s in (cfg.get("standalone_slots") or [])
            if normalize_agent_id(s.get("cli_agent") or "agy") == ag
            and str(s.get("user") or "").strip()
            and s.get("has_keychain_slot")
        ]
        if not hasattr(provider, "refresh_quota") or (provider.name != "magpie" and len(native_slots_ag) <= 1):
            with self._manual_refresh_lock:
                elapsed = now - self._last_manual_refresh_at
                if self._cached_accounts_by_agent is not None and elapsed < REFRESH_COOLDOWN_SEC:
                    wait = int(REFRESH_COOLDOWN_SEC - elapsed) + 1
                    return 429, {"ok": False, "error": f"冷却中，请 {wait} 秒后再刷新", "cooldown_left": wait}
                self._last_manual_refresh_at = now
            single_slot_user = str(native_slots_ag[0].get("user") or "").strip() if native_slots_ag else None
            if provider.name == "native":
                ok_nat, msg_nat = _call_native_refresh_quota(
                    ag,
                    single_slot_user,
                    detect_tier=(ag == "agy" and bool(single_slot_user)),
                )
            else:
                ok_nat, msg_nat = (
                    provider.refresh_quota(ag, single_slot_user) if hasattr(provider, "refresh_quota") else (True, "已刷新")
                )
            self._record_last_quota_refresh(
                ag,
                "manual_all",
                1 if ok_nat else 0,
                0 if ok_nat else 1,
                user=single_slot_user or "",
                err_code=("" if ok_nat else "error"),
            )
            self._invalidate_accounts_cache(drop_data=False)
            try:
                self._refresh_accounts_sync(ui_config.load_ui_config(), passive=True, only_agent=ag)
            except TypeError:
                self._refresh_accounts_sync(ui_config.load_ui_config())
            if not ok_nat:
                return 502, {"ok": False, "staggered": False, "error": msg_nat}
            return 200, {
                "ok": True,
                "staggered": False,
                "total": 1,
                "cooldown_left": int(REFRESH_COOLDOWN_SEC),
                "message": msg_nat or "已刷新当前账号额度",
            }

        with self._manual_refresh_lock:
            if self._manual_refresh_state.get("active"):
                st = dict(self._manual_refresh_state)
                return 200, {
                    "ok": True,
                    "staggered": True,
                    "already_running": True,
                    "run_id": str(st.get("run_id") or ""),
                    "agent": str(st.get("agent") or ""),
                    "done": st["done"],
                    "total": st["total"],
                    "items": [dict(it) for it in (st.get("items") or [])],
                    "message": f"正在错峰刷新中（{st['done']}/{st['total']}）…",
                }
            elapsed = now - self._last_manual_refresh_at
            if self._cached_accounts_by_agent is not None and elapsed < REFRESH_COOLDOWN_SEC:
                wait = int(REFRESH_COOLDOWN_SEC - elapsed) + 1
                return 429, {"ok": False, "error": f"冷却中，请 {wait} 秒后再刷新", "cooldown_left": wait}
            # 在同一把锁内先占坑，杜绝并发双击启动两个刷新线程
            self._manual_refresh_state = {"active": True, "agent": ag, "done": 0, "total": 0, "ok_count": 0, "fail_count": 0}

        try:
            cached_list = list((self._cached_accounts_by_agent or {}).get(ag) or [])
            if not cached_list and provider.name == "magpie":
                try:
                    self._refresh_accounts_sync(cfg, passive=True, only_agent=ag)
                except TypeError:
                    self._refresh_accounts_sync(cfg)
                cached_list = list((self._cached_accounts_by_agent or {}).get(ag) or [])

            magpie_known_low = {
                str(a.get("user") or "").strip().lower()
                for a in cached_list
                if a.get("source") != "native" and str(a.get("user") or "").strip()
            }
            healthy_slot_lows = {
                str(s.get("user") or "").strip().lower()
                for s in native_slots_ag
                if not s.get("lapsed")
            }

            users: list[tuple[str, bool]] = []
            seen_low: set[str] = set()
            if provider.name == "native":
                # 纯本地多账号模式（四大配额平台通用）：活跃账号优先，逐个无损刷新全部本地槽位
                active_sa_map = cfg.get("standalone_active_users") or {}
                active_sa_u = str(
                    (active_sa_map.get(ag) if isinstance(active_sa_map, dict) else "")
                    or (cfg.get("standalone_active_user") if ag == "agy" else "")
                    or (native_slots_ag[0].get("user") if native_slots_ag else "")
                    or ""
                ).strip().lower()
                ordered_native = sorted(
                    native_slots_ag,
                    key=lambda s: (0 if str(s.get("user") or "").strip().lower() == active_sa_u else 1),
                )
                for s in ordered_native:
                    u = str(s.get("user") or "").strip()
                    if u and u.lower() not in seen_low:
                        seen_low.add(u.lower())
                        users.append((u, True))
            else:
                # 混合池模式：收集 Magpie 账号（若同邮箱在 Magpie 已过期而本地有健康槽位，则改刷本地槽位）+ 所有本地独立槽位
                ordered = sorted(
                    [a for a in cached_list if a.get("source") != "native"],
                    key=lambda a: (0 if a.get("active") else 1),
                )
                for acc in ordered:
                    u = str(acc.get("user") or "").strip()
                    u_low = u.lower()
                    if not u or u_low in seen_low:
                        continue
                    seen_low.add(u_low)
                    prefer_native = bool(acc.get("lapsed")) and (u_low in healthy_slot_lows)
                    users.append((u, prefer_native))
                if ag in ("agy", "codex", "claude", "copilot"):
                    active_sa_map = cfg.get("standalone_active_users") or {}
                    active_sa_u = str(active_sa_map.get(ag) or "").strip() if isinstance(active_sa_map, dict) else ""
                    active_has_slot = any(
                        str(s.get("user") or "").strip().lower() == active_sa_u.lower()
                        for s in native_slots_ag
                    )
                    if active_sa_u and active_has_slot and active_sa_u.lower() not in seen_low:
                        seen_low.add(active_sa_u.lower())
                        users.insert(0, (active_sa_u, True))
                    for s in native_slots_ag:
                        su = str(s.get("user") or "").strip()
                        if su and su.lower() not in seen_low:
                            seen_low.add(su.lower())
                            users.append((su, True))

            if not users:
                with self._manual_refresh_lock:
                    self._manual_refresh_state = {"active": False, "agent": "", "done": 0, "total": 0, "ok_count": 0, "fail_count": 0}
                return 200, {"ok": True, "staggered": False, "total": 0, "message": "当前平台暂无可刷新账号"}

            with self._manual_refresh_lock:
                self._last_manual_refresh_at = now
                run_id = secrets.token_hex(4)
                self._manual_refresh_state = {
                    "active": True,
                    "run_id": run_id,
                    "agent": ag,
                    "done": 0,
                    "total": len(users),
                    "ok_count": 0,
                    "fail_count": 0,
                    "skipped_count": 0,
                    "current_user": "",
                    "started_at": now,
                    "finished_at": 0.0,
                    "items": [{"user": u, "state": "pending", "code": ""} for u, _ in users],
                }
                self._refresh_seq += 1
            self._bump_state_rev()
        except Exception:
            with self._manual_refresh_lock:
                self._manual_refresh_state = {
                    "active": False,
                    "run_id": "",
                    "agent": "",
                    "done": 0,
                    "total": 0,
                    "ok_count": 0,
                    "fail_count": 0,
                    "skipped_count": 0,
                    "current_user": "",
                    "started_at": 0.0,
                    "finished_at": 0.0,
                    "items": [],
                }
                self._refresh_seq += 1
            self._bump_state_rev()
            raise

        def _classify_err_code(raw_msg: str) -> str:
            low_m = str(raw_msg or "").lower()
            if "[busy]" in low_m:
                return "busy"
            if "[rate_limited]" in low_m or "429" in low_m or "限流" in low_m or "rate limit" in low_m:
                return "rate_limited"
            if "expired" in low_m or "过期" in low_m or "401" in low_m:
                return "expired"
            if "timeout" in low_m or "超时" in low_m:
                return "timeout"
            return "error"

        def _mark_batch_item(idx_i: int, st_val: str, code_val: str = "") -> None:
            with self._manual_refresh_lock:
                mr = self._manual_refresh_state
                if str(mr.get("run_id") or "") != run_id:
                    return
                items_list = mr.get("items") or []
                if 0 <= idx_i < len(items_list):
                    items_list[idx_i]["state"] = st_val
                    items_list[idx_i]["code"] = code_val
                if st_val == "running":
                    mr["current_user"] = items_list[idx_i]["user"] if 0 <= idx_i < len(items_list) else ""
                else:
                    mr["done"] = idx_i + 1
                    mr["ok_count"] = sum(1 for it in items_list if it.get("state") == "ok")
                    mr["fail_count"] = sum(1 for it in items_list if it.get("state") == "fail")
                    mr["skipped_count"] = sum(1 for it in items_list if it.get("state") == "skipped")
                self._refresh_seq += 1
            self._bump_state_rev()

        def _worker() -> None:
            import random
            t_start = time.time()
            ok_cnt = 0
            skip_cnt = 0
            fail_msgs: list[str] = []
            try:
                for idx, (user, is_native_target) in enumerate(users):
                    ukey_low = f"{ag}:{user.lower()}"
                    # 切号期间让路：钥匙串由系统全局排队，继续刷新会拖长切号并锁住目标账号
                    while self._switch_window and not self._bg_stop_event.wait(0.5):
                        pass
                    if self._bg_stop_event.is_set() or getattr(self, "_stopping", False):
                        skip_cnt += 1
                        _mark_batch_item(idx, "skipped", "shutdown")
                        continue
                    with self._manual_refresh_lock:
                        already_in = ukey_low in self._refresh_inflight
                        if not already_in:
                            self._refresh_inflight.add(ukey_low)
                    if already_in:
                        skip_cnt += 1
                        _mark_batch_item(idx, "skipped", "busy")
                        continue
                    _mark_batch_item(idx, "running")
                    item_final_state = "fail"
                    item_err_code = "error"
                    try:
                        if is_native_target:
                            ok_u, msg_u = _call_native_refresh_quota(
                                ag,
                                user,
                                detect_tier=(ag == "agy"),
                                also_in_magpie=self._is_also_in_magpie_or_unknown(ag, user.lower(), provider),
                            )
                        else:
                            ok_u, msg_u = provider.refresh_quota(ag, user)
                        if ok_u:
                            ok_cnt += 1
                            item_final_state = "ok"
                            item_err_code = ""
                            with self._auto_quota_lock:
                                for ukey in (f"{ag}:{user}", ukey_low):
                                    self._auto_quota_user_fail_streak.pop(ukey, None)
                                    self._auto_quota_user_backoff_until.pop(ukey, None)
                                self._auto_quota_user_last_at[ukey_low] = time.time()
                        elif str(msg_u or "").startswith("[BUSY]") or str(msg_u or "").startswith("[CO_MANAGED]"):
                            skip_cnt += 1
                            item_final_state = "skipped"
                            item_err_code = "co_managed" if str(msg_u or "").startswith("[CO_MANAGED]") else "busy"
                        else:
                            clean_m = str(msg_u or "").replace("[RATE_LIMITED]", "").strip()
                            fail_msgs.append(f"{user}：{clean_m}")
                            item_final_state = "fail"
                            item_err_code = _classify_err_code(str(msg_u or ""))
                    except Exception as exc:
                        fail_msgs.append(f"{user}：{exc}")
                        item_final_state = "fail"
                        item_err_code = _classify_err_code(str(exc))
                    finally:
                        with self._manual_refresh_lock:
                            self._refresh_inflight.discard(ukey_low)
                    # 每账号刷新后仅局部合并当前平台 ag 的额度缓存并检查自动切号，绝不跨平台主动查询其他无关平台！
                    if not is_native_target and provider.name == "magpie":
                        with self._accounts_lock:
                            cur_ag_items = list((self._cached_accounts_by_agent or {}).get(ag) or [])
                            for item in cur_ag_items:
                                if isinstance(item, dict):
                                    magpie_provider_mod._merge_fresh_quota(ag, item)
                            snap_map = dict(self._cached_accounts_by_agent or {})
                            snap_errs = dict(self._cached_errors_by_agent or {})
                        self._maybe_auto_switch(snap_map, snap_errs, ui_config.load_ui_config(), async_run=True)
                    else:
                        self._invalidate_accounts_cache(drop_data=False)
                        if provider.name == "native":
                            try:
                                self._refresh_accounts_sync(ui_config.load_ui_config(), passive=True, only_agent=ag)
                            except TypeError:
                                self._refresh_accounts_sync(ui_config.load_ui_config())
                        else:
                            with self._accounts_lock:
                                snap_map = dict(self._cached_accounts_by_agent or {})
                                snap_errs = dict(self._cached_errors_by_agent or {})
                            self._maybe_auto_switch(snap_map, snap_errs, ui_config.load_ui_config(), async_run=True)
                    _mark_batch_item(idx, item_final_state, item_err_code)
                    if idx < len(users) - 1:
                        if self._bg_stop_event.wait(random.uniform(3.0, 6.0)):
                            continue
                if provider.name == "magpie" and any(not is_nat for _, is_nat in users):
                    try:
                        self._refresh_accounts_sync(ui_config.load_ui_config(), passive=(ag == "claude"), only_agent=ag)
                    except TypeError:
                        self._refresh_accounts_sync(ui_config.load_ui_config())
                self._invalidate_accounts_cache(drop_data=False)
            finally:
                ms = int((time.time() - t_start) * 1000)
                if fail_msgs:
                    self._add_log(
                        "account",
                        "warn",
                        f"{ag.upper()} 错峰刷新完成（成功 {ok_cnt}/{len(users)}）",
                        "；".join(fail_msgs[:3]),
                        duration_ms=ms,
                    )
                else:
                    skip_note = f"（跳过进行中 {skip_cnt} 个）" if skip_cnt else ""
                    self._add_log(
                        "account",
                        "ok",
                        f"{ag.upper()} 错峰刷新全部完成",
                        f"已逐个刷新 {ok_cnt} 个账号的最新额度{skip_note}",
                        duration_ms=ms,
                    )
                fin_now = time.time()
                with self._manual_refresh_lock:
                    if str(self._manual_refresh_state.get("run_id") or "") == run_id:
                        self._manual_refresh_state["active"] = False
                        self._manual_refresh_state["current_user"] = ""
                        self._manual_refresh_state["finished_at"] = fin_now
                        self._manual_refresh_state["ok_count"] = ok_cnt
                        self._manual_refresh_state["fail_count"] = len(fail_msgs)
                        self._manual_refresh_state["skipped_count"] = skip_cnt
                        self._refresh_seq += 1
                    self._last_manual_refresh_at = fin_now
                self._record_last_quota_refresh(ag, "manual_all", ok_cnt, len(fail_msgs))

        self._spawn_bg_thread(_worker, name=f"sk-staggered-refresh-{ag}")
        return 200, {
            "ok": True,
            "staggered": True,
            "run_id": run_id,
            "done": 0,
            "total": len(users),
            "items": [{"user": u, "state": "pending", "code": ""} for u, _ in users],
            "message": f"开始错峰刷新 {len(users)} 个账号（每账号间隔 3~6 秒，实时更新）…",
        }

    def refresh_account_quota(self, body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        """单个账号的「刷新额度」（支持 AGY / Codex / Claude Code / GitHub Copilot 的激活与非激活本地槽位及 Magpie 账号）。"""
        user = str(body.get("user") or "").strip()
        ag = normalize_agent_id(body.get("agent") or "agy")
        if ag in ("kimi", "deepseek", "pi"):
            return 400, {"ok": False, "error": f"{ag.upper()} 为纯 API Key 平台，无订阅窗口配额"}
        cfg = ui_config.load_ui_config()
        provider = self._resolve_provider(cfg)
        if not hasattr(provider, "refresh_quota"):
            return 400, {"ok": False, "error": "当前模式不支持单账号额度刷新"}
        # 只接受列表里已有的账号（含 Magpie 账号、本地独立槽位及纯独立模式默认官方号），不把任意输入拼进命令
        cached_ag_items = list((self._cached_accounts_by_agent or {}).get(ag, []) or [])
        magpie_known = {
            str(a.get("user") or "").strip().lower()
            for a in cached_ag_items
            if a.get("source") != "native" and str(a.get("user") or "").strip()
        }
        standalone_slots_ag = [
            s
            for s in (cfg.get("standalone_slots") or [])
            if normalize_agent_id(s.get("cli_agent") or "agy") == ag and str(s.get("user") or "").strip()
        ]
        standalone_known = {str(s.get("user") or "").strip().lower() for s in standalone_slots_ag}
        default_native_labels = {"当前官方登录账号", f"当前官方登录账号 ({ag.upper()})"}
        is_default_native = (
            provider.name == "native"
            and not standalone_slots_ag
            and ag in ("agy", "codex", "claude", "copilot")
            and user in default_native_labels
        )
        user_low = user.lower()
        if not user or (user_low not in magpie_known and user_low not in standalone_known and not is_default_native):
            return 400, {"ok": False, "error": "没有找到这个账号，请先刷新列表"}
        key = f"{ag}:{user_low}"
        legacy_key = f"{ag}:{user}"
        now = time.time()
        qr_lock = getattr(self, "_quota_refresh_lock", None)
        if qr_lock is None:
            qr_lock = threading.Lock()
            self._quota_refresh_lock = qr_lock
        mr_lock = getattr(self, "_manual_refresh_lock", None)
        if mr_lock is None:
            mr_lock = threading.Lock()
            self._manual_refresh_lock = mr_lock
        inflight = getattr(self, "_refresh_inflight", None)
        if inflight is None:
            inflight = set()
            self._refresh_inflight = inflight
        with mr_lock:
            mr_cur = getattr(self, "_manual_refresh_state", None) or {}
            in_batch_queue = bool(
                mr_cur.get("active")
                and str(mr_cur.get("agent") or "") == ag
                and any(
                    str(it.get("user") or "").strip().lower() == user_low
                    and it.get("state") in ("pending", "running")
                    for it in (mr_cur.get("items") or [])
                )
            )
            if in_batch_queue or key in inflight:
                return 409, {"ok": False, "code": "busy", "error": "该账号正在刷新队列中，请稍候"}
            inflight.add(key)
        try:
            with qr_lock:
                last = max(self._quota_refresh_at.get(key, 0.0), self._quota_refresh_at.get(legacy_key, 0.0))
                if now - last < REFRESH_COOLDOWN_SEC:
                    wait = int(REFRESH_COOLDOWN_SEC - (now - last)) + 1
                    return 429, {"ok": False, "error": f"刚刷新过，请 {wait} 秒后再试", "cooldown_left": wait}
                prev_at = self._quota_refresh_at.get(key)
                self._quota_refresh_at[key] = now
            t0 = time.time()
            mp_entry = next(
                (a for a in cached_ag_items if a.get("source") != "native" and str(a.get("user") or "").strip().lower() == user_low),
                None,
            )
            mp_lapsed_with_healthy_local = bool(
                mp_entry
                and mp_entry.get("lapsed")
                and any(
                    str(s.get("user") or "").strip().lower() == user_low
                    and s.get("has_keychain_slot")
                    and not s.get("lapsed")
                    for s in standalone_slots_ag
                )
            )
            use_native_refresh = bool(
                is_default_native
                or (user_low in standalone_known and (user_low not in magpie_known or mp_lapsed_with_healthy_local))
            )
            if use_native_refresh:
                try:
                    ok, msg = _call_native_refresh_quota(
                        ag,
                        user,
                        detect_tier=(ag == "agy" and not is_default_native),
                        also_in_magpie=self._is_also_in_magpie_or_unknown(ag, user_low, provider),
                    )
                except Exception as exc:
                    ok, msg = False, f"读取本地账号实时额度失败：{exc}"
            else:
                ok, msg = provider.refresh_quota(ag, user)
            ms = int((time.time() - t0) * 1000)
            is_busy_skip = (not ok) and str(msg or "").startswith("[BUSY]")
            is_co_managed = (not ok) and str(msg or "").startswith("[CO_MANAGED]")
            is_rate_limited = (not ok) and str(msg or "").startswith("[RATE_LIMITED]")
            clean_err_msg = str(msg or "").replace("[BUSY]", "").replace("[CO_MANAGED]", "").replace("[RATE_LIMITED]", "").strip()
            if not ok:
                # 本地锁冲突、共管避让或一般读取错误释放 30s 冷却以便重试；若远端明确返回 429 限流则保留 30s 冷却保护账号！
                if not is_rate_limited:
                    with qr_lock:
                        if prev_at is None:
                            self._quota_refresh_at.pop(key, None)
                        else:
                            self._quota_refresh_at[key] = prev_at
                if not is_busy_skip and not is_co_managed:
                    self._record_last_quota_refresh(ag, "manual_single", 0, 1, user=user, err_code=("rate_limited" if is_rate_limited else "error"))
                    self._add_log("account", "warn" if is_rate_limited else "error", f"刷新 {ag.upper()} 账号额度失败", f"{user}：{clean_err_msg}", duration_ms=ms)
            else:
                aq_lock = getattr(self, "_auto_quota_lock", None)
                if aq_lock is not None:
                    with aq_lock:
                        for k_clr in (key, legacy_key):
                            self._auto_quota_user_fail_streak.pop(k_clr, None)
                            self._auto_quota_user_backoff_until.pop(k_clr, None)
                        self._auto_quota_user_last_at[key] = time.time()
                self._record_last_quota_refresh(ag, "manual_single", 1, 0, user=user)
                self._add_log("account", "ok", f"刷新 {ag.upper()} 账号额度", f"已更新 {user} 的实时额度", duration_ms=ms)
            self._invalidate_accounts_cache(drop_data=False)
            fresh_cfg = ui_config.load_ui_config()
            if use_native_refresh and provider.name == "magpie":
                with self._accounts_lock:
                    snap_map = dict(self._cached_accounts_by_agent or {})
                    snap_errs = dict(self._cached_errors_by_agent or {})
                self._maybe_auto_switch(snap_map, snap_errs, fresh_cfg, async_run=True)
            else:
                try:
                    self._refresh_accounts_sync(
                        fresh_cfg,
                        passive=(provider.name == "native"),
                        only_agent=ag,
                    )
                except TypeError:
                    self._refresh_accounts_sync(fresh_cfg)
            if is_co_managed:
                return 409, {"ok": False, "code": "co_managed", "error": clean_err_msg or "该账号由 Magpie 共管，请稍候通过 Magpie 同步额度"}
            if is_busy_skip or is_rate_limited:
                return 429, {"ok": False, "error": clean_err_msg, **({"cooldown_left": int(REFRESH_COOLDOWN_SEC)} if is_rate_limited else {})}
            return (200 if ok else 502), ({"ok": True, "message": msg} if ok else {"ok": False, "error": clean_err_msg})
        finally:
            with mr_lock:
                inflight.discard(key)

    def delete_standalone_account(self, body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        user = str(body.get("user") or "").strip()
        ag = normalize_agent_id(body.get("agent") or "agy")
        if not user:
            return 400, {"ok": False, "error": "缺少账号标识"}
        ok, msg = NativeProvider().delete_slot(user, agent=ag)
        self._refresh_accounts_after_local_change(ag)
        self._add_log("account", "info", f"移除 {ag.upper()} 独立账号槽位 {user}", msg)
        return (200 if ok else 400), {"ok": ok, "message": msg}

    def launch_add_account(self, mode: str = "magpie", agent: str = "agy") -> tuple[int, dict[str, Any]]:
        """在 macOS 终端中一键拉起官方账号授权命令（支持 agy-cli / codex / claude，不接管任何凭据）。"""
        ag = normalize_agent_id(agent)
        adapter = get_adapter(ag)
        cmd_str = f"magpie accounts add {adapter.magpie_agent}" if mode == "magpie" else adapter.bin_name
        escaped = cmd_str.replace("\\", "\\\\").replace('"', '\\"')
        script = f'tell application "Terminal"\nactivate\ndo script "{escaped}"\nend tell'
        r = subprocess.run(["osascript", "-e", script], capture_output=True, text=True, timeout=6, check=False)
        launched = r.returncode == 0
        self._add_log("account", "ok" if launched else "info", "发起账号授权", f"执行 {cmd_str}")
        return 200, {
            "ok": True,
            "launched": launched,
            "command": cmd_str,
            "message": f"已在 Terminal 中启动 `{cmd_str}`，完成浏览器授权后点击「立即同步」即可。"
            if launched
            else f"请在终端运行 `{cmd_str}` 完成授权。",
        }


class _ReusableThreadingHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True


def create_http_server(
    host: str = "127.0.0.1",
    port: int = 19527,
    token: str | None = None,
    preferred_provider: str | None = None,
    allow_lan: bool = False,
    service: AgyKeepStateService | None = None,
) -> tuple[ThreadingHTTPServer, str, AgyKeepStateService]:
    """创建本地 HTTP 服务：默认严格限制回环地址，仅显式 allow_lan=True 时允许 0.0.0.0。"""
    if host not in ("127.0.0.1", "localhost", "::1") and not (allow_lan and host == "0.0.0.0"):
        raise ValueError("安全限制：默认仅允许监听本机回环地址（127.0.0.1 / localhost），局域网模式需显式开启。")

    cfg = ui_config.load_ui_config()
    if service is None:
        auth_token = token or cfg["web_access"].get("token") or secrets.token_urlsafe(24)
        token_box = [auth_token]
        service = AgyKeepStateService(
            preferred_provider=preferred_provider,
            bound_port=port,
            bound_host=host,
            token_box=token_box,
        )
    else:
        auth_token = service.current_token
        service.bound_host = host
        service.bound_port = port
    index_path = WEB_DIR / "index.html"
    popover_path = WEB_DIR / "popover.html"
    static_cache_lock = threading.Lock()
    static_cache: dict[Path, tuple[int, int, str, bytes, bytes]] = {}

    def _load_static_cached(file_path: Path) -> tuple[str, bytes, bytes]:
        st = file_path.stat()
        mtime_ns = int(st.st_mtime_ns)
        fsize = int(st.st_size)
        with static_cache_lock:
            cached = static_cache.get(file_path)
            if cached is not None and cached[0] == mtime_ns and cached[1] == fsize:
                return cached[2], cached[3], cached[4]
        raw = file_path.read_bytes()
        etag = f'"{mtime_ns:x}-{fsize:x}"'
        gz = gzip.compress(raw, compresslevel=6, mtime=0)
        with static_cache_lock:
            static_cache[file_path] = (mtime_ns, fsize, etag, raw, gz)
        return etag, raw, gz

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        timeout = 15

        def log_message(self, format: str, *args: Any) -> None:
            return

        def _send_json(self, status: int, data: dict[str, Any], *, enable_etag: bool = False) -> None:
            raw = json.dumps(data, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            etag = ""
            if enable_etag and status == 200:
                import hashlib
                etag = '"' + hashlib.sha1(raw).hexdigest()[:16] + '"'
                if self.headers.get("If-None-Match") == etag:
                    self.send_response(HTTPStatus.NOT_MODIFIED)
                    self.send_header("ETag", etag)
                    self.send_header("Cache-Control", "no-cache")
                    self.end_headers()
                    return
            use_gzip = len(raw) >= 2048 and "gzip" in (self.headers.get("Accept-Encoding") or "").lower()
            body = gzip.compress(raw, compresslevel=4) if use_gzip else raw
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            if etag:
                self.send_header("ETag", etag)
            if use_gzip:
                self.send_header("Content-Encoding", "gzip")
                self.send_header("Vary", "Accept-Encoding")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-cache" if etag else "no-store")
            self.end_headers()
            self.wfile.write(body)

        def _check_auth(self) -> bool:
            provided = self.headers.get("X-AgyKeep-Token", "")
            if not _safe_token_equal(provided, service.current_token):
                self._send_json(HTTPStatus.UNAUTHORIZED, {"ok": False, "error": "未授权访问（缺少或已失效的本地访问 Key）。"})
                return False
            return True

        def _read_json_body(self) -> dict[str, Any]:
            length = int(self.headers.get("Content-Length") or "0")
            if length <= 0:
                return {}
            if length > 262144:
                self.close_connection = True
            raw = self.rfile.read(min(length, 262144))
            try:
                data = json.loads(raw.decode("utf-8"))
                return data if isinstance(data, dict) else {}
            except json.JSONDecodeError:
                return {}

        def _check_main_port_ingress(self, *, check_origin: bool = False) -> bool:
            """主管理端口安全防线：
            1) 严禁经 Cloudflare Tunnel 或任何反向代理暴露 19527（一旦检测到代理头立即 403）；
            2) Host 校验防 DNS Rebinding；
            3) 写操作 / /mcp 校验 Origin 防跨站请求伪造。
            """
            for hdr_name in ("Cf-Connecting-Ip", "Cf-Ray", "Forwarded", "X-Forwarded-For", "X-Forwarded-Host"):
                if self.headers.get(hdr_name):
                    self._send_json(
                        HTTPStatus.FORBIDDEN,
                        {"ok": False, "code": "PROXY_BLOCKED", "error": "管理端口禁止经公网隧道或反向代理暴露，请使用专用远程 HTTPS MCP 隧道端口。"},
                    )
                    return False

            def _host_allowed(h: str) -> bool:
                hl = h.strip().lower()
                if hl in ("127.0.0.1", "localhost", "::1"):
                    return True
                if not allow_lan:
                    return False
                if hl.endswith(".local"):
                    return True
                try:
                    ipaddress.ip_address(hl)
                    return True
                except ValueError:
                    return False

            raw_host = (self.headers.get("Host") or "").strip()
            if raw_host:
                if raw_host.startswith("["):
                    h_only = raw_host[1:].split("]", 1)[0]
                else:
                    h_only = raw_host.split(":", 1)[0]
                if h_only and not _host_allowed(h_only):
                    self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "code": "INVALID_HOST", "error": "非法 Host 头。"})
                    return False

            if check_origin:
                raw_origin = (self.headers.get("Origin") or "").strip()
                if raw_origin and raw_origin.lower() != "null":
                    from urllib.parse import urlparse

                    parsed_o = urlparse(raw_origin)
                    o_host = str(parsed_o.hostname or "")
                    if parsed_o.scheme not in ("http", "https") or not o_host or not _host_allowed(o_host):
                        self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "code": "INVALID_ORIGIN", "error": "非法来源 Origin。"})
                        return False
            return True

        def do_OPTIONS(self) -> None:
            if not self._check_main_port_ingress(check_origin=True):
                return
            path = self.path.split("?", 1)[0]
            if path == "/mcp":
                self.send_response(HTTPStatus.NO_CONTENT)
                self.send_header("Allow", "POST, OPTIONS")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            self.send_response(HTTPStatus.NO_CONTENT)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def do_DELETE(self) -> None:
            if not self._check_main_port_ingress(check_origin=True):
                return
            path = self.path.split("?", 1)[0]
            if path == "/mcp":
                self.send_response(HTTPStatus.METHOD_NOT_ALLOWED)
                self.send_header("Allow", "POST, OPTIONS")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            self._send_json(404, {"ok": False, "error": "接口不存在"})

        def do_GET(self) -> None:
            if not self._check_main_port_ingress(check_origin=False):
                return
            path = self.path.split("?", 1)[0]
            if path == "/mcp":
                self.send_response(HTTPStatus.METHOD_NOT_ALLOWED)
                self.send_header("Allow", "POST, OPTIONS")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            if path in ("/", "/index.html", "/popover"):
                target_file = popover_path if path == "/popover" else index_path
                try:
                    etag_st, raw_body, gz_body = _load_static_cached(target_file)
                except OSError:
                    self._send_json(500, {"ok": False, "error": f"缺少 {target_file.name}"})
                    return
                if self.headers.get("If-None-Match") == etag_st:
                    self.send_response(HTTPStatus.NOT_MODIFIED)
                    self.send_header("ETag", etag_st)
                    self.send_header("Cache-Control", "no-cache")
                    self.end_headers()
                    return
                use_gzip = "gzip" in (self.headers.get("Accept-Encoding") or "").lower()
                body = gz_body if use_gzip else raw_body
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("ETag", etag_st)
                if use_gzip:
                    self.send_header("Content-Encoding", "gzip")
                    self.send_header("Vary", "Accept-Encoding")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-cache")
                self.end_headers()
                self.wfile.write(body)
                return

            if path == "/api/badge":
                if not self._check_auth():
                    return
                ag_badge = "agy"
                if "agent=" in self.path:
                    m_b = re.search(r"agent=([a-zA-Z0-9_-]+)", self.path)
                    if m_b:
                        ag_badge = m_b.group(1)
                code_b, etag_b, body_b = service.get_badge_response_cached(
                    req_agent=ag_badge,
                    if_none_match=self.headers.get("If-None-Match"),
                )
                self.send_response(code_b)
                self.send_header("ETag", etag_b)
                self.send_header("Cache-Control", "no-cache")
                if code_b == HTTPStatus.NOT_MODIFIED:
                    self.end_headers()
                    return
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(body_b)))
                self.end_headers()
                self.wfile.write(body_b)
                return

            if path == "/api/status":
                if not self._check_auth():
                    return
                force = "force=1" in self.path
                force_procs = "force_procs=1" in self.path
                lite_mode = "lite=1" in self.path
                ag_param = "agy"
                if "agent=" in self.path:
                    m_ag = re.search(r"agent=([a-zA-Z0-9_-]+)", self.path)
                    if m_ag:
                        ag_param = m_ag.group(1)
                client_local = is_loopback_client(str(self.client_address[0]))
                if not force and not force_procs:
                    accept_gz = "gzip" in (self.headers.get("Accept-Encoding") or "").lower()
                    code_s, etag_s, body_s, is_gz = service.get_status_response_cached(
                        req_agent=ag_param,
                        client_is_local=client_local,
                        if_none_match=self.headers.get("If-None-Match"),
                        accept_gzip=accept_gz,
                        lite=lite_mode,
                    )
                    self.send_response(code_s)
                    self.send_header("ETag", etag_s)
                    self.send_header("Cache-Control", "no-cache")
                    if code_s == HTTPStatus.NOT_MODIFIED:
                        self.end_headers()
                        return
                    self.send_header("Content-Type", "application/json; charset=utf-8")
                    if is_gz:
                        self.send_header("Content-Encoding", "gzip")
                        self.send_header("Vary", "Accept-Encoding")
                    self.send_header("Content-Length", str(len(body_s)))
                    self.end_headers()
                    self.wfile.write(body_s)
                    return

                status_payload = service.get_status(
                    force_accounts=force,
                    force_procs=force_procs,
                    agent=ag_param,
                    include_logs=(not lite_mode),
                    client_is_local=client_local,
                )
                # 页面据此隐藏局域网访问时用不了的按钮（打开终端、升级 agy），不用点了才报错
                status_payload["client_is_local"] = client_local
                status_payload["ui_version"] = web_ui_version()
                self._send_json(200, status_payload, enable_etag=False)
                return

            if path == "/api/session-memory":
                if not self._check_auth():
                    return
                from urllib.parse import parse_qs, urlparse

                qs_m = parse_qs(urlparse(self.path).query)
                proj_q = qs_m.get("project_key", [""])[0]
                ag_q = qs_m.get("agent", [""])[0]
                inc_mem = qs_m.get("include_agux_members", ["0"])[0] in ("1", "true")
                try:
                    lim_q = int(qs_m.get("limit", ["200"])[0])
                except (TypeError, ValueError):
                    lim_q = 200
                client_local = is_loopback_client(str(self.client_address[0]))
                code_m, etag_m, body_m = service.get_session_memory_cached(
                    project_key=proj_q,
                    agent=ag_q,
                    include_agux_members=inc_mem,
                    limit=lim_q,
                    client_is_local=client_local,
                    if_none_match=self.headers.get("If-None-Match"),
                )
                self.send_response(code_m)
                self.send_header("ETag", etag_m)
                self.send_header("Cache-Control", "no-cache")
                if code_m == HTTPStatus.NOT_MODIFIED:
                    self.end_headers()
                    return
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(body_m)))
                self.end_headers()
                self.wfile.write(body_m)
                return

            if path == "/api/progress":
                if not self._check_auth():
                    return
                self._send_json(200, service.get_progress())
                return

            if path == "/api/app/update-progress":
                if not self._check_auth():
                    return
                self._send_json(200, service.get_update_download_progress())
                return

            if path == "/api/app/check-update":
                if not self._check_auth():
                    return
                from urllib.parse import parse_qs, urlparse

                parsed_u = urlparse(self.path)
                qs_u = parse_qs(parsed_u.query)
                beta_q = qs_u.get("beta", [None])[0]
                inc_beta = (beta_q == "1") if beta_q in ("0", "1") else None
                code, res = service.check_app_update(include_beta=inc_beta)
                self._send_json(code, res)
                return

            if path == "/api/ai/clients":
                if not self._check_auth():
                    return
                if not is_loopback_client(str(self.client_address[0])):
                    self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "code": "LOCAL_ONLY", "error": "本机客户端检测只能在这台电脑上操作。"})
                    return
                code_c, res_c = service.get_ai_clients()
                self._send_json(code_c, res_c)
                return

            if path == "/api/migration/export":
                if not self._check_auth():
                    return
                self._send_json(200, {"ok": True, "payload": ui_config.export_light_config()})
                return

            self._send_json(404, {"ok": False, "error": "接口不存在"})

        def do_POST(self) -> None:
            if not self._check_main_port_ingress(check_origin=True):
                return
            path = self.path.split("?", 1)[0]
            if path == "/mcp":
                if not is_loopback_client(str(self.client_address[0])):
                    self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "code": "LOCAL_ONLY", "error": "本机 /mcp 仅允许回环访问。"})
                    return
                ai_tok = ui_config.normalize_ai_access(ui_config.load_ui_config(readonly=True).get("ai_access")).get("ai_token") or ""
                auth_hdr = self.headers.get("Authorization", "")
                bearer_ai = auth_hdr[7:].strip() if auth_hdr.startswith("Bearer ") else ""
                provided_ai = self.headers.get("X-ShellKeep-AI-Token", "") or bearer_ai
                if not _safe_token_equal(provided_ai, ai_tok):
                    self._send_json(HTTPStatus.UNAUTHORIZED, {"ok": False, "code": "UNAUTHORIZED", "error": "缺少或错误的本机 AI 访问令牌。"})
                    return
                mcp_body = self._read_json_body()
                code_m, res_m = service.handle_loopback_mcp_rpc(
                    mcp_body,
                    int(self.client_address[1]),
                    client_ip=str(self.client_address[0]),
                    server_port=int(self.server.server_address[1]),
                    mcp_client=self.headers.get("X-ShellKeep-MCP-Client", ""),
                )
                if code_m == 202 or res_m is None:
                    self.send_response(HTTPStatus.ACCEPTED)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                raw_m = json.dumps(res_m, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
                self.send_response(code_m)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("MCP-Protocol-Version", mcp_server.SUPPORTED_PROTOCOL_VERSIONS[0])
                self.send_header("Content-Length", str(len(raw_m)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(raw_m)
                return
            if not path.startswith("/api/"):
                self._send_json(404, {"ok": False, "error": "接口不存在"})
                return
            if path in AI_BUS_FEDERATION_PATHS:
                if not is_loopback_client(str(self.client_address[0])):
                    self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "code": "LOCAL_ONLY", "error": "联邦总线只允许本机回环访问。"})
                    return
                auth_hdr = self.headers.get("Authorization", "")
                bearer_cap = auth_hdr[7:].strip() if auth_hdr.startswith("Bearer ") else ""
                cap_hdr = self.headers.get("X-ShellKeep-Bus-Cap", "").strip() or bearer_cap
                # 联邦入口严格只接受独立的 v1b.* agux-bus.cap 凭据，绝不接受普通 X-ShellKeep-AI-Token 越权冒充联邦端
                if not service.ai_gateway.bus.verify_agux_bus_cap(cap_hdr):
                    self._send_json(HTTPStatus.UNAUTHORIZED, {"ok": False, "code": "UNAUTHORIZED", "error": "无效的联邦总线 v1b.* 凭据。"})
                    return
                try:
                    fed_body = self._read_json_body()
                except ValueError:
                    self._send_json(400, {"ok": False, "code": "INVALID_PARAMS", "error": "请求体不是合法 JSON。"})
                    return
                action_name = path.rsplit("/", 1)[-1]
                res_fed = service.ai_gateway.handle_federated_bus_request(action_name, fed_body if isinstance(fed_body, dict) else {})
                self._send_json(200, res_fed)
                return
            if path in AI_TOKEN_PATHS:
                if not is_loopback_client(str(self.client_address[0])):
                    self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "code": "LOCAL_ONLY", "error": "AI 接口只允许本机访问。"})
                    return
                ai_tok = ui_config.normalize_ai_access(ui_config.load_ui_config(readonly=True).get("ai_access")).get("ai_token") or ""
                provided_ai = self.headers.get("X-ShellKeep-AI-Token", "")
                if not _safe_token_equal(provided_ai, ai_tok):
                    self._send_json(HTTPStatus.UNAUTHORIZED, {"ok": False, "code": "UNAUTHORIZED", "error": "缺少或错误的 AI 访问令牌。"})
                    return
                try:
                    ai_body = self._read_json_body()
                except ValueError:
                    self._send_json(400, {"ok": False, "code": "INVALID_PARAMS", "error": "请求体不是合法 JSON。"})
                    return
                code_ai, res_ai = service.handle_ai_request(
                    path,
                    ai_body,
                    int(self.client_address[1]),
                    client_ip=str(self.client_address[0]),
                    server_port=int(self.server.server_address[1]),
                    mcp_client=self.headers.get("X-ShellKeep-MCP-Client", ""),
                )
                self._send_json(code_ai, res_ai)
                return
            if not self._check_auth():
                return
            if is_blocked_for_client(path, str(self.client_address[0])):
                self._send_json(
                    HTTPStatus.FORBIDDEN,
                    {"ok": False, "error": "为安全起见，「打开终端」和「升级 agy」只能在这台电脑本机上操作，局域网设备无法使用。"},
                )
                return

            body = self._read_json_body()
            service._bump_state_rev()
            if path == "/api/config":
                # AI 接入权限只能在本机改：局域网来源（明文 HTTP，Key 可能被截获）一律拒绝
                if "ai_access" in body and not is_loopback_client(str(self.client_address[0])):
                    self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "code": "LOCAL_ONLY", "error": "AI 接入设置只能在这台电脑上修改。"})
                    return
                code, res = service.update_config(body)
                self._send_json(code, res)
                return
            if path == "/api/web-access":
                code, res = service.update_web_access(body)
                self._send_json(code, res)
                return
            if path == "/api/switch":
                code, res = service.switch_account(
                    target=body.get("target"),
                    auto_best=bool(body.get("auto_best")),
                    agent=str(body.get("agent") or "agy"),
                    progress_id=str(body.get("progress_id") or ""),
                    busy_policy=body.get("busy_policy"),
                )
                self._send_json(code, res)
                return
            if path == "/api/switch/cancel-wait":
                code, res = service.cancel_pending_switch(agent=body.get("agent"))
                self._send_json(code, res)
                return
            if path == "/api/pause":
                code, res = service.pause_instances(
                    wrap_pid=body.get("wrap_pid"),
                    agent=body.get("agent"),
                    force=bool(body.get("force")),
                )
                self._send_json(code, res)
                return
            if path == "/api/resume":
                code, res = service.resume_instances(
                    wrap_pid=body.get("wrap_pid"),
                    agent=body.get("agent"),
                )
                self._send_json(code, res)
                return
            if path == "/api/terminals/restart":
                raw_pids = body.get("wrap_pids")
                code, res = service.restart_instances(
                    wrap_pids=raw_pids if isinstance(raw_pids, list) else None,
                    agent=str(body.get("agent")) if body.get("agent") else None,
                )
                self._send_json(code, res)
                return
            if path == "/api/snapshot":
                code, res = service.snapshot()
                self._send_json(code, res)
                return
            if path == "/api/upgrade":
                code, res = service.upgrade_agy(
                    progress_id=str(body.get("progress_id") or ""),
                    busy_policy=body.get("busy_policy"),
                )
                self._send_json(code, res)
                return
            if path == "/api/terminal/launch":
                code, res = service.launch_terminal(body)
                self._send_json(code, res)
                return
            if path == "/api/terminal/focus":
                code, res = service.focus_terminal(body)
                self._send_json(code, res)
                return
            if path == "/api/terminal/project":
                code, res = service.set_terminal_project(body)
                self._send_json(code, res)
                return
            if path in ("/api/unmanaged/adopt", "/api/terminal/adopt"):
                code, res = service.adopt_unmanaged(body)
                service._bump_state_rev()
                self._send_json(code, res)
                return
            if path == "/api/session-memory/restore":
                code, res = service.restore_session_memory(body)
                self._send_json(code, res)
                return
            if path == "/api/session-memory/restore-project":
                code, res = service.restore_project_memories(body)
                self._send_json(code, res)
                return
            if path == "/api/session-memory/patch":
                code, res = service.patch_session_memory(body)
                self._send_json(code, res)
                return
            if path == "/api/session-memory/pin-project":
                code, res = service.pin_project_memory(body)
                self._send_json(code, res)
                return
            if path == "/api/session-memory/delete":
                code, res = service.delete_session_memory(body)
                self._send_json(code, res)
                return
            if path == "/api/session-memory/cleanup-project":
                code, res = service.cleanup_project_session_memory(body)
                self._send_json(code, res)
                return
            if path == "/api/session-memory/prune":
                code, res = service.prune_session_memory(body)
                self._send_json(code, res)
                return
            if path == "/api/ai/confirm":
                res = service.ai_gateway.confirm(str(body.get("confirm_id") or ""), str(body.get("decision") or ""))
                self._send_json(200 if res.get("ok") else 404, res)
                return
            if path == "/api/ai/halt":
                want_halt = bool(body.get("halted", True))
                # 暂停（急停）允许局域网紧急触发；恢复通信仅限本机操作
                if not want_halt and not is_loopback_client(str(self.client_address[0])):
                    self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "code": "LOCAL_ONLY", "error": "恢复 AI 通信只能在这台电脑本机操作。"})
                    return
                halt_reason = str(body.get("reason") or "")
                res_h = service.on_ai_bus_halt_changed(True, reason=halt_reason) if want_halt else service.resume_ai_bus(halt_reason)
                self._send_json(200, res_h)
                return
            if path == "/api/ai/master":
                want_on = body.get("enabled")
                if not isinstance(want_on, bool):
                    self._send_json(400, {"ok": False, "code": "INVALID_PARAMS", "error": "enabled 必须是 true 或 false。"})
                    return
                # 关闭允许局域网设备紧急触发；开启会放开发送权限，只能在本机操作
                if want_on and not is_loopback_client(str(self.client_address[0])):
                    self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "code": "LOCAL_ONLY", "error": "开启 AI 接入只能在这台电脑本机操作。"})
                    return
                code_ms, res_ms = service.set_ai_master(want_on, mode=str(body.get("mode") or ""), reason=str(body.get("reason") or ""))
                self._send_json(code_ms, res_ms)
                return
            if path == "/api/ai/thread-stop":
                res_th = service.ai_gateway.bus.stop_thread(str(body.get("thread_id") or ""), halted=bool(body.get("halted", True)))
                self._send_json(200 if res_th.get("ok") else 404, res_th)
                return
            if path == "/api/ai/rotate-token":
                code_rt, res_rt = service.rotate_ai_token()
                self._send_json(code_rt, res_rt)
                return
            if path == "/api/ai/mcp-config":
                code, res = service.handle_mcp_config(body)
                self._send_json(code, res)
                return
            if path == "/api/ai/clients/action":
                code, res = service.handle_ai_clients_action(body)
                self._send_json(code, res)
                return
            if path == "/api/ai/bridge":
                code, res = service.handle_bridge_action(body)
                self._send_json(code, res)
                return
            if path == "/api/ai/tunnel":
                code, res = service.handle_tunnel_action(body)
                self._send_json(code, res)
                return
            if path == "/api/ai/gemini-app":
                code, res = service.handle_gemini_app_action(body)
                self._send_json(code, res)
                return
            if path == "/api/shell-init/enable":
                code, res = service.enable_shell_init()
                self._send_json(code, res)
                return
            if path == "/api/app/download-update":
                code, res = service.download_app_update(body)
                self._send_json(code, res)
                return
            if path == "/api/logs/clear":
                code, res = service.clear_logs()
                self._send_json(code, res)
                return
            if path == "/api/accounts/add":
                code, res = service.launch_add_account(
                    mode=str(body.get("mode") or "magpie"),
                    agent=str(body.get("agent") or "agy"),
                )
                self._send_json(code, res)
                return
            if path == "/api/accounts/standalone/save":
                code, res = service.save_standalone_account(body)
                self._send_json(code, res)
                return
            if path == "/api/accounts/standalone/begin-login":
                code, res = service.begin_standalone_login(body)
                self._send_json(code, res)
                return
            if path == "/api/accounts/standalone/cancel-login":
                code, res = service.cancel_standalone_login(body)
                self._send_json(code, res)
                return
            if path == "/api/accounts/refresh-quota":
                code, res = service.refresh_account_quota(body)
                self._send_json(code, res)
                return
            if path == "/api/accounts/refresh-all":
                code, res = service.start_staggered_refresh(body)
                self._send_json(code, res)
                return
            if path == "/api/accounts/standalone/delete":
                code, res = service.delete_standalone_account(body)
                self._send_json(code, res)
                return
            if path == "/api/ai/clients":
                if not self._check_auth():
                    return
                if not is_loopback_client(str(self.client_address[0])):
                    self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "code": "LOCAL_ONLY", "error": "本机客户端检测只能在这台电脑上操作。"})
                    return
                code_c, res_c = service.get_ai_clients()
                self._send_json(code_c, res_c)
                return

            if path == "/api/migration/export":
                selected = body.get("selected_accounts")
                if selected is not None and not isinstance(selected, list):
                    selected = None
                self._send_json(200, {"ok": True, "payload": ui_config.export_light_config(selected_accounts=selected)})
                return
            if path == "/api/migration/import":
                try:
                    selected = body.get("selected_accounts")
                    if selected is not None and not isinstance(selected, list):
                        selected = None
                    saved = ui_config.import_light_config(
                        body.get("payload") or body,
                        merge_mode=str(body.get("merge_mode") or "merge"),
                        selected_accounts=selected,
                    )
                    service._add_log("config", "ok", "导入配置包成功", "已合并默认预设、策略与所选账号备注")
                    self._send_json(
                        200,
                        {"ok": True, "message": "配置包导入成功。", "config": ui_config.sanitize_config_for_response(saved)},
                    )
                except Exception as exc:
                    self._send_json(400, {"ok": False, "error": str(exc)})
                return

            self._send_json(404, {"ok": False, "error": "接口不存在"})

    server = _ReusableThreadingHTTPServer((host, port), Handler)
    service.bound_port = server.server_address[1]
    service.bound_host = host
    return server, auth_token, service


def _runtime_port_file() -> Path:
    return engine.STATE_ROOT / "runtime_port"


def _write_runtime_port(port: int) -> None:
    """记录本次实际监听端口（0600），MCP 客户端据此自动发现临时 --port；只写端口和本进程 PID。"""
    try:
        engine.ensure_state_dirs()
        engine.write_private_text(_runtime_port_file(), json.dumps({"port": int(port), "pid": os.getpid()}) + "\n")
    except OSError:
        pass


def _clear_runtime_port() -> None:
    """退出时清理：只删除本进程写的那份，避免误删新实例刚写入的端口。"""
    path = _runtime_port_file()
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return
    if isinstance(data, dict) and int(data.get("pid") or 0) == os.getpid():
        try:
            path.unlink()
        except OSError:
            pass


def _try_acquire_ui_server_singleton_lock() -> Any | None:
    """获取 STATE_ROOT/ui.server.lock 排他文件锁，杜绝多个 agy-keep ui 服务实例同时运行导致脑裂双倍探测。"""
    engine.ensure_state_dirs()
    lock_path = engine.STATE_ROOT / "ui.server.lock"
    try:
        fh = open(lock_path, "a+", encoding="utf-8")
        os.chmod(lock_path, 0o600)
        fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        fh.seek(0)
        fh.truncate()
        fh.write(f"{os.getpid()}\n")
        fh.flush()
        return fh
    except OSError:
        try:
            fh.close()  # type: ignore[possibly-undefined]
        except Exception:
            pass
        return None


def serve_ui(
    port: int | None = None,
    open_browser: bool = True,
    preferred_provider: str | None = None,
    lan: bool = False,
    parent_pid: int | None = None,
) -> int:
    # 在改变工作目录之前将所有状态目录、配置路径与二进制环境变量解析为绝对路径，避免相对路径语义分裂
    engine.pin_paths_to_absolute()
    # 服务进程强制切入非桌面安全临时目录（lstat 校验属主与非符号链接，零 realpath 触碰 ~/Desktop），杜绝子进程继承受 TCC 保护的工作目录
    uid = os.getuid()
    for cand_dir in (
        Path(tempfile.gettempdir()) / f"shellkeep-runtime-{uid}",
        Path("/tmp") / f"shellkeep-runtime-{uid}",
    ):
        try:
            if _is_tcc_protected_user_path(str(cand_dir.parent)):
                continue
            cand_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
            st = os.lstat(cand_dir)
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode) or st.st_uid != uid:
                continue
            os.chmod(cand_dir, 0o700)
            os.chdir(cand_dir)
            break
        except OSError:
            continue

    singleton_lock = _try_acquire_ui_server_singleton_lock()
    if singleton_lock is None:
        cfg_existing = ui_config.load_ui_config()
        wa_ex = cfg_existing.get("web_access") or {}
        ex_port = int(wa_ex.get("port") or 19527)
        ex_tok = str(wa_ex.get("token") or "")
        ex_url = f"http://127.0.0.1:{ex_port}/#token={ex_tok}" if ex_tok else f"http://127.0.0.1:{ex_port}/"
        print(f"agy-keep 本地控制台已在运行中（单实例保护生效，复用已有服务）：\n  {ex_url}")
        if open_browser and ex_tok:
            try:
                webbrowser.open(ex_url)
            except Exception:
                pass
        return 0

    cfg = ui_config.load_ui_config()
    wa = cfg["web_access"]
    use_lan = lan or (wa.get("mode") == "lan")
    host = "0.0.0.0" if use_lan else "127.0.0.1"
    target_port = port if port is not None else int(wa.get("port") or 19527)

    service: AgyKeepStateService | None = None
    first_start = True
    pending_rebind: list[tuple[str, int] | None] = [None]

    while True:
        allow_lan_now = host == "0.0.0.0"
        try:
            server, auth_token, service = create_http_server(
                host=host,
                port=target_port,
                preferred_provider=preferred_provider,
                allow_lan=allow_lan_now,
                service=service,
            )
        except OSError as bind_exc:
            print(f"错误：无法绑定本地控制台端口 {host}:{target_port}（{bind_exc}）。请检查端口占用或使用 --port 指定其他端口。", file=sys.stderr)
            return 1

        def _trigger_rebind(new_host: str, new_port: int, _srv: ThreadingHTTPServer = server) -> None:
            pending_rebind[0] = (new_host, new_port)
            try:
                _srv.shutdown()
            except Exception:
                pass

        service._rebind_callback = _trigger_rebind
        # 仅在端口成功绑定后启动后台预热与孤儿探针清理（幂等），避免端口冲突回退时启动两套后台探测线程
        service.start_background_tasks()
        if first_start:
            state_warning = engine.warn_state_root_conflict_once()
            if state_warning:
                service._add_log("config", "warn", "发现两个状态目录", state_warning)

        actual_port = server.server_address[1]
        _write_runtime_port(actual_port)
        url = f"http://127.0.0.1:{actual_port}/#token={auth_token}"
        print(f"agy-keep 本地控制台已启动（监听 {host}:{actual_port}）：\n  {url}")
        if allow_lan_now:
            for ip in detect_lan_ips():
                print(f"  局域网：http://{ip}:{actual_port}/#token={auth_token}")
        if first_start:
            print("按 Ctrl+C 停止控制台服务。")
            def _handle_term_signal(_signum: int, _frame: Any) -> None:
                if service is not None:
                    service.shutdown_background_tasks()
                _clear_runtime_port()
                raise SystemExit(0)
            try:
                signal.signal(signal.SIGTERM, _handle_term_signal)
            except ValueError:
                pass
            if parent_pid is not None and parent_pid > 1:
                def _watch_bound_parent(_ppid: int = parent_pid) -> None:
                    while True:
                        time.sleep(2.0)
                        if os.getppid() != _ppid or not engine.is_pid_alive(_ppid):
                            if service is not None:
                                service.shutdown_background_tasks()
                            _clear_runtime_port()
                            os._exit(0)
                threading.Thread(target=_watch_bound_parent, daemon=True).start()
            if open_browser:
                webbrowser.open(url)
            first_start = False

        try:
            server.serve_forever()
        except (KeyboardInterrupt, SystemExit):
            print("\n已停止 agy-keep 本地控制台。")
            if service is not None:
                service.shutdown_background_tasks()
            server.server_close()
            break
        finally:
            try:
                server.server_close()
            except Exception:
                pass

        if pending_rebind[0] is not None:
            host, target_port = pending_rebind[0]
            pending_rebind[0] = None
            continue
        if service is not None:
            service.shutdown_background_tasks()
        break
    _clear_runtime_port()
    return 0
