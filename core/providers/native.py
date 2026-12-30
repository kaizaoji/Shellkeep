"""无 Magpie 独立后端：支持 AGY / Codex / Claude Code / GitHub Copilot 四大平台本地槽位独立查额、自动续期与一键切换。

安全合规边界：
- 账号凭据仅在 macOS Keychain 内部流转（服务命名空间 agy-keep.*slot.*），通过 `/usr/bin/security -i` 标准输入写入，零命令行参数暴露；
- 非激活本地槽位通过独立 0700 临时目录或官方 OAuth 端点独立查额（受跨进程 `fcntl.flock` 文件锁保护），严禁修改当前运行中的活跃账号凭据；
- 当前活跃账号及同邮箱 Magpie 共管账号在查额时严禁后台抢跑轮换 `refresh_token`，杜绝运行中终端被踢下线。
"""

from __future__ import annotations

import base64
from contextlib import ExitStack, contextmanager, nullcontext
from datetime import datetime, timezone
import fcntl
import getpass
import hashlib
import http.client
import json
import os
from pathlib import Path
import pty
import re
import select
import shutil
import signal
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import termios
import threading
import time
from typing import Any, Iterator
import urllib.error
import urllib.parse
import urllib.request

from .. import config as ui_config, engine
from ..adapters import AGENT_ORDER, normalize_agent_id
from .base import AccountProvider
from .magpie import _safe_subprocess_cwd


_ACTIVE_NATIVE_LOCK = threading.Lock()
_ACTIVE_NATIVE_PROCS: set[subprocess.Popen[Any]] = set()
_ACTIVE_NATIVE_TEMP_DIRS: set[Path] = set()
_EPHEMERAL_TEMP_PREFIXES = (
    "shellkeep-agy-fast-",
    "shellkeep-agy-usage-",
    "shellkeep-agy-login-",
    "shellkeep-tier-ws-",
)


def _private_tmp_root() -> Path:
    root = engine.STATE_ROOT / "tmp"
    root.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        os.chmod(root, 0o700)
    except OSError:
        pass
    return root


def make_private_temp_dir(prefix: str, *, track: bool = True) -> Path:
    """在 0700 私有状态目录（STATE_ROOT/tmp）下创建临时隔离目录并登记，确保异常或 os._exit(0) 前也能统一销毁令牌副本。"""
    base = _private_tmp_root()
    path = Path(tempfile.mkdtemp(prefix=prefix, dir=str(base)))
    try:
        os.chmod(path, 0o700)
    except OSError:
        pass
    if track:
        with _ACTIVE_NATIVE_LOCK:
            _ACTIVE_NATIVE_TEMP_DIRS.add(path)
    return path


def cleanup_private_temp_dir(path: Path | None) -> None:
    if path is None:
        return
    with _ACTIVE_NATIVE_LOCK:
        _ACTIVE_NATIVE_TEMP_DIRS.discard(path)
    shutil.rmtree(path, ignore_errors=True)


def reap_stale_temp_dirs(
    max_age_sec: float = 1200.0,
    active_paths: set[Path] | None = None,
    *,
    include_system_tmp: bool = True,
) -> int:
    """安全收割上次异常退出/强杀遗留的临时隔离目录（仅删本用户拥有、非软链、超期且非活跃目录，避免 OAuth 令牌副本长期滞留磁盘）。"""
    removed = 0
    now = time.time()
    my_uid = os.getuid() if hasattr(os, "getuid") else None
    with _ACTIVE_NATIVE_LOCK:
        protected = {p.resolve() for p in _ACTIVE_NATIVE_TEMP_DIRS}
    if active_paths:
        for p in active_paths:
            try:
                protected.add(Path(p).resolve())
            except OSError:
                pass
    roots: list[Path] = []
    state_tmp = engine.STATE_ROOT / "tmp"
    if state_tmp.is_dir():
        roots.append(state_tmp)
    if include_system_tmp:
        for cand_tmp in (Path(tempfile.gettempdir()), Path("/tmp")):
            if cand_tmp.is_dir():
                try:
                    resolved_c = cand_tmp.resolve()
                except OSError:
                    resolved_c = cand_tmp
                if all(r.resolve() != resolved_c for r in roots):
                    roots.append(cand_tmp)
    for root in roots:
        try:
            entries = list(root.iterdir())
        except OSError:
            continue
        for entry in entries:
            if not any(entry.name.startswith(pref) for pref in _EPHEMERAL_TEMP_PREFIXES):
                continue
            try:
                if entry.is_symlink() or not entry.is_dir():
                    continue
                st = entry.lstat()
                if my_uid is not None and st.st_uid != my_uid:
                    continue
                if (now - st.st_mtime) < max_age_sec:
                    continue
                if entry.resolve() in protected:
                    continue
                shutil.rmtree(entry, ignore_errors=True)
                if not entry.exists():
                    removed += 1
            except OSError:
                continue
    return removed


def sync_magpie_agy_switch_timeline(
    to_email: str,
    from_email: str = "",
    *,
    switches_file: Path | None = None,
) -> bool:
    """若本机已存在 Magpie 的 ~/.config/magpie/agy-switches.jsonl，追加一条标准切号时间线，
    让 Magpie「观测 / 用量 / 请求」里的本地 AGY 会话自动归属到 ShellKeep 最新切换的邮箱。
    不创建不存在的 Magpie 目录，不触碰任何其他 Magpie 配置，失败静默忽略绝不影响切号主流程。
    """
    to_clean = str(to_email or "").strip()
    if not to_clean or "@" not in to_clean:
        return False
    target = switches_file if switches_file is not None else MAGPIE_AGY_SWITCHES_FILE
    # 单测安全护栏：未显式重定向路径时绝不触碰宿主机真实 ~/.config/magpie
    if switches_file is None and "unittest" in sys.modules and target == (Path.home() / ".config" / "magpie" / "agy-switches.jsonl"):
        return False
    try:
        if not target.exists() or target.is_symlink() or not target.is_file():
            return False
        flags = os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(str(target), flags)
        with os.fdopen(fd, "r+", encoding="utf-8", errors="ignore") as fh:
            fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
            try:
                raw_text = fh.read()
                last_to = ""
                for ln in reversed(raw_text.splitlines()):
                    ln_s = ln.strip()
                    if not ln_s:
                        continue
                    try:
                        obj = json.loads(ln_s)
                        if isinstance(obj, dict):
                            last_to = str(obj.get("to") or "").strip()
                    except ValueError:
                        pass
                    break
                if last_to.lower() == to_clean.lower():
                    return False
                from_clean = str(from_email or "").strip()
                if not from_clean or from_clean.lower() == to_clean.lower():
                    from_clean = last_to
                entry: dict[str, str] = {
                    "at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
                }
                if from_clean and from_clean.lower() != to_clean.lower():
                    entry["from"] = from_clean
                entry["to"] = to_clean
                line = json.dumps(entry, ensure_ascii=False, separators=(",", ":")) + "\n"
                prefix = "\n" if raw_text and not raw_text.endswith("\n") else ""
                fh.seek(0, os.SEEK_END)
                fh.write(prefix + line)
                fh.flush()
                return True
            finally:
                try:
                    fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
                except OSError:
                    pass
    except OSError:
        return False


def _terminate_native_pgrp_safely(proc: subprocess.Popen[Any], grace_sec: float = 1.5) -> None:
    """整组安全终止 start_new_session=True 的 Native 探测子进程组（SIGTERM -> 等待 -> 整组 SIGKILL -> wait + 关管道）。"""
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

    # 在补发整组 SIGKILL 前不调用 proc.poll()/wait() 回收组长僵尸态，用未回收的组长在内核中钉住 PGID 防止被新进程复用
    if proc.returncode is None:
        time.sleep(min(max(0.1, grace_sec), 0.35))
        if pgid and pgid > 1:
            try:
                os.killpg(pgid, signal.SIGKILL)
            except OSError:
                pass
        try:
            proc.kill()
        except OSError:
            pass
    try:
        proc.wait(timeout=0.5)
    except Exception:
        pass
    for pipe_obj in (proc.stdout, proc.stderr, proc.stdin):
        if pipe_obj is not None:
            try:
                pipe_obj.close()
            except Exception:
                pass


def shutdown_active_native_probes(grace_sec: float = 0.25) -> int:
    """服务退出时终止所有仍在运行的 Native 探测进程组，并销毁其临时隔离目录（防 os._exit 跳过 finally 留下令牌副本）。"""
    with _ACTIVE_NATIVE_LOCK:
        procs = list(_ACTIVE_NATIVE_PROCS)
        _ACTIVE_NATIVE_PROCS.clear()
        temp_dirs = list(_ACTIVE_NATIVE_TEMP_DIRS)
        _ACTIVE_NATIVE_TEMP_DIRS.clear()
    for p in procs:
        _terminate_native_pgrp_safely(p, grace_sec=grace_sec)
    for td in temp_dirs:
        shutil.rmtree(td, ignore_errors=True)
    return len(procs)


AGY_KEYCHAIN_SERVICE = "gemini"
AGY_KEYCHAIN_ACCOUNT = "antigravity"
AGY_UNIFIED_KEYCHAIN_ACCOUNT = "antigravity-unified"
AGY_OAUTH_TOKEN_FILE = Path.home() / ".gemini" / "antigravity-cli" / "antigravity-oauth-token"
MAGPIE_AGY_SWITCHES_FILE = Path.home() / ".config" / "magpie" / "agy-switches.jsonl"
CLAUDE_KEYCHAIN_SERVICE = "Claude Code-credentials"
CLAUDE_LOCAL_CONFIG_FILE = Path.home() / ".claude.json"
CLAUDE_OAUTH_CLIENT_ID = "9d1c250a-e61b-44d9-88ed-5944d1962f5e"
CLAUDE_OAUTH_TOKEN_URL = "https://platform.claude.com/v1/oauth/token"
CLAUDE_OAUTH_USAGE_URL = "https://api.anthropic.com/api/oauth/usage"
CLAUDE_OAUTH_PROFILE_URL = "https://api.anthropic.com/api/oauth/profile"
CODEX_AUTH_FILE = Path.home() / ".codex" / "auth.json"
CODEX_OAUTH_CLIENT_ID = "app_EMoamEEZ73f0CkXaXp7hrann"
CODEX_OAUTH_TOKEN_URL = "https://auth.openai.com/oauth/token"
CODEX_WHAM_USAGE_URL = "https://chatgpt.com/backend-api/wham/usage"
COPILOT_INTERNAL_USER_URL = "https://api.github.com/copilot_internal/user"
GITHUB_USER_URL = "https://api.github.com/user"
QUOTA_CAPABLE_AGENTS: tuple[str, ...] = ("agy", "codex", "claude", "copilot")
_ALLOWED_HTTPS_HOSTS = frozenset({
    "api.anthropic.com",
    "platform.claude.com",
    "chatgpt.com",
    "auth.openai.com",
    "api.github.com",
})
SLOT_KEYCHAIN_PREFIX = "agy-keep.slot."
STASH_KEYCHAIN_SERVICE = "agy-keep.stash.before_add"
STASH_KEYCHAIN_ACCOUNT = "previous"
_MACOS_SYSTEM_CA_FILE = "/etc/ssl/cert.pem"


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """严禁携带 Authorization 请求头发生任何跨主机/跨路径自动重定向。"""

    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> Any:
        return None


@contextmanager
def _slot_file_lock(agent: str, user_or_label: str, wait_sec: float = 2.5) -> Iterator[bool]:
    """跨进程槽位互斥文件锁（`STATE_ROOT/locks/slot-<ag>-<hash>.lock`）：
    - 获取锁失败或锁目录 I/O 异常一律 fail-closed（`yield False`），严禁无锁放行；
    - 锁获取异常与业务块 `yield` 严格分离，杜绝受保护代码块抛 `OSError` 时触发二次 `yield`。
    """
    ag = normalize_agent_id(agent)
    digest = hashlib.sha256(f"{ag}:{user_or_label.strip().lower()}".encode("utf-8")).hexdigest()[:16]
    locks_dir = engine.STATE_ROOT / "locks"
    fd: int | None = None
    locked = False
    try:
        locks_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(locks_dir, 0o700)
        lock_path = locks_dir / f"slot-{ag}-{digest}.lock"
        fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o600)
        deadline = time.monotonic() + max(0.0, wait_sec)
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                locked = True
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    break
                time.sleep(0.06)
    except OSError:
        locked = False
    try:
        yield locked
    finally:
        if fd is not None:
            if locked:
                try:
                    fcntl.flock(fd, fcntl.LOCK_UN)
                except OSError:
                    pass
            try:
                os.close(fd)
            except OSError:
                pass


@contextmanager
def _multi_slot_file_lock(agent: str, users: list[str], wait_sec: float = 5.0) -> Iterator[bool]:
    """按固定字典序依次获取多个槽位锁（用于切号时原子保护切出与切入两个槽位，零死锁）。"""
    ordered = sorted({u.strip().lower() for u in users if isinstance(u, str) and u.strip()})
    with ExitStack() as stack:
        for u_low in ordered:
            got = stack.enter_context(_slot_file_lock(agent, u_low, wait_sec=wait_sec))
            if not got:
                yield False
                return
        yield True


def _has_forbidden_header_chars(val: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in val)


def _secure_https_json(
    url: str,
    *,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    body_bytes: bytes | None = None,
    timeout_sec: float = 10.0,
    idempotent: bool = True,
) -> tuple[int, dict[str, Any], dict[str, str], str]:
    """零第三方依赖安全 HTTPS JSON 客户端：
    1) 仅放行固定白名单主机且强制 HTTPS、禁止自动重定向转发凭据、拒绝含控制字符的请求头；
    2) 优先使用标准库 `urllib.request`（加载 macOS `/etc/ssl/cert.pem`）；
    3) 对非幂等 OAuth 旋转续期请求（`idempotent=False`），一旦请求可能已发出（超时、远端断开等），严禁换通道重复提交同一单次 `refresh_token`；
       仅在确认请求尚未发出（本地证书加载失败、DNS 解析失败、本地代理拒绝连接）时才允许回退至 `/usr/bin/curl -q --config -`。
    返回 `(status_code, parsed_json_dict, lower_resp_headers, safe_transport_err)`。
    """
    parsed_u = urllib.parse.urlparse(url)
    host = (parsed_u.hostname or "").lower()
    if parsed_u.scheme != "https" or host not in _ALLOWED_HTTPS_HOSTS:
        return 0, {}, {}, f"拒绝访问非白名单主机：{host or url}"
    hdrs = dict(headers or {})
    for hk, hv in hdrs.items():
        if _has_forbidden_header_chars(hk) or _has_forbidden_header_chars(hv):
            return 0, {}, {}, "凭据或请求头包含非法控制字符，已拒绝发送请求"

    def _run_urllib(ssl_ctx: ssl.SSLContext) -> tuple[int, bytes, dict[str, str]]:
        req = urllib.request.Request(url, data=body_bytes, headers=hdrs, method=method.upper())
        opener = urllib.request.build_opener(_NoRedirectHandler(), urllib.request.HTTPSHandler(context=ssl_ctx))
        try:
            with opener.open(req, timeout=timeout_sec) as resp:
                raw_b = resp.read(524288)
                rh = {str(k).lower(): str(v) for k, v in resp.headers.items()}
                return int(resp.status), raw_b, rh
        except urllib.error.HTTPError as he:
            try:
                raw_b = he.read(262144) if he.fp is not None else b""
            except Exception:
                raw_b = b""
            finally:
                try:
                    he.close()
                except Exception:
                    pass
            rh = {str(k).lower(): str(v) for k, v in (he.headers.items() if he.headers else [])}
            return int(he.code), raw_b, rh

    contexts: list[ssl.SSLContext] = []
    if os.path.isfile(_MACOS_SYSTEM_CA_FILE):
        try:
            contexts.append(ssl.create_default_context(cafile=_MACOS_SYSTEM_CA_FILE))
        except Exception:
            pass
    if not contexts or idempotent:
        try:
            contexts.append(ssl.create_default_context())
        except Exception:
            pass

    last_transport_err = ""
    allow_curl_fallback = True
    for ctx in contexts:
        try:
            code_u, raw_u, rh_u = _run_urllib(ctx)
            try:
                obj_u = json.loads(raw_u.decode("utf-8", errors="replace")) if raw_u.strip() else {}
            except Exception:
                obj_u = {}
            return code_u, (obj_u if isinstance(obj_u, dict) else {}), rh_u, ""
        except urllib.error.URLError as ue:
            reason = getattr(ue, "reason", ue)
            reason_s = str(reason)
            confirmed_unsent = isinstance(
                reason,
                (ssl.SSLCertVerificationError, socket.gaierror, ConnectionRefusedError),
            )
            last_transport_err = "TLS 证书校验或网络连接失败" if "CERTIFICATE" in reason_s.upper() else "网络连接超时或不可达"
            if not idempotent:
                allow_curl_fallback = confirmed_unsent
                break
            if isinstance(reason, (TimeoutError, socket.timeout)):
                allow_curl_fallback = False
                break
            continue
        except (TimeoutError, socket.timeout, http.client.RemoteDisconnected):
            last_transport_err = "请求响应超时或连接中断"
            allow_curl_fallback = False
            break
        except Exception:
            last_transport_err = "网络传输异常"
            if not idempotent:
                allow_curl_fallback = False
                break
            continue

    if not allow_curl_fallback:
        return 0, {}, {}, last_transport_err or "请求中断（已跳过重发以保护单次令牌）"

    # 回退至系统 /usr/bin/curl -q --config -（禁用 ~/.curlrc、强制 https、0 重定向、data-raw 防 @文件读取、捕获响应头）
    curl_bin = "/usr/bin/curl" if os.path.isfile("/usr/bin/curl") else (shutil.which("curl") or "")
    if not curl_bin:
        return 0, {}, {}, last_transport_err or "网络连接失败"

    def _esc_curl(s: str) -> str:
        return s.replace("\\", "\\\\").replace('"', '\\"')

    hdr_tmp_path: str | None = None
    p_curl: subprocess.Popen[str] | None = None
    try:
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", prefix="sk-curl-hdr-", delete=False) as htf:
            hdr_tmp_path = htf.name
            os.chmod(hdr_tmp_path, 0o600)
        cfg_lines = [
            f'url = "{_esc_curl(url)}"',
            f'request = "{_esc_curl(method.upper())}"',
            "silent",
            "show-error",
            f"max-time = {max(3, int(timeout_sec))}",
            "connect-timeout = 6",
            "max-filesize = 524288",
            f'dump-header = "{_esc_curl(hdr_tmp_path)}"',
            'write-out = "\\n__SK_HTTP_CODE__:%{http_code}"',
        ]
        for hk, hv in hdrs.items():
            cfg_lines.append(f'header = "{_esc_curl(hk)}: {_esc_curl(hv)}"')
        if body_bytes is not None:
            body_str = body_bytes.decode("utf-8", errors="replace")
            if "\n" in body_str or "\r" in body_str:
                return 0, {}, {}, "请求体包含非法换行字符"
            cfg_lines.append(f'data-raw = "{_esc_curl(body_str)}"')

        p_curl = subprocess.Popen(
            [curl_bin, "-q", "--proto", "=https", "--max-redirs", "0", "--config", "-"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            cwd=_safe_subprocess_cwd(),
            start_new_session=True,
            close_fds=True,
        )
        with _ACTIVE_NATIVE_LOCK:
            _ACTIVE_NATIVE_PROCS.add(p_curl)
        out_c, _err_c = p_curl.communicate(input="\n".join(cfg_lines) + "\n", timeout=timeout_sec + 3.0)
        if p_curl.returncode != 0 or "__SK_HTTP_CODE__:" not in (out_c or ""):
            return 0, {}, {}, last_transport_err or "请求未返回有效响应"
        body_part, _, code_part = out_c.rpartition("\n__SK_HTTP_CODE__:")
        http_code = int(code_part.strip() or "0")
        if http_code <= 0:
            return 0, {}, {}, last_transport_err or "网络连接失败"
        rh_c: dict[str, str] = {}
        if hdr_tmp_path and os.path.isfile(hdr_tmp_path):
            try:
                for hln in Path(hdr_tmp_path).read_text(encoding="utf-8", errors="replace").splitlines():
                    if ":" in hln:
                        k_h, _, v_h = hln.partition(":")
                        rh_c[k_h.strip().lower()] = v_h.strip()
            except OSError:
                pass
        try:
            obj_c = json.loads(body_part[:524288]) if body_part.strip() else {}
        except Exception:
            obj_c = {}
        return http_code, (obj_c if isinstance(obj_c, dict) else {}), rh_c, ""
    except subprocess.TimeoutExpired:
        if p_curl is not None:
            _terminate_native_pgrp_safely(p_curl, grace_sec=0.2)
        return 0, {}, {}, "请求超时"
    except Exception:
        if p_curl is not None:
            _terminate_native_pgrp_safely(p_curl, grace_sec=0.2)
        return 0, {}, {}, last_transport_err or "请求执行异常"
    finally:
        if p_curl is not None:
            with _ACTIVE_NATIVE_LOCK:
                _ACTIVE_NATIVE_PROCS.discard(p_curl)
        if hdr_tmp_path:
            try:
                os.unlink(hdr_tmp_path)
            except OSError:
                pass


def _agy_unified_paths(base_oauth_file: Path | None = None) -> tuple[Path, Path, Path]:
    """根据当前 AGY_OAUTH_TOKEN_FILE 动态推导 agy 1.5.30+ Unified 槽位文件与会话标记路径（单测重定向安全）。"""
    oauth_path = base_oauth_file if base_oauth_file is not None else AGY_OAUTH_TOKEN_FILE
    unified_oauth_file = oauth_path.with_name(f"{oauth_path.name}-unified")
    cli_unified_flag = oauth_path.with_name(f"{oauth_path.name}-unified-session")
    if oauth_path.parent.name == "antigravity-cli" and oauth_path.parent.parent.name == ".gemini":
        home_unified_flag = oauth_path.parent.parent / "antigravity-unified-session"
    else:
        home_unified_flag = oauth_path.parent / "antigravity-unified-session"
    return unified_oauth_file, cli_unified_flag, home_unified_flag


def _decode_agy_stored_json(raw: str) -> str:
    """将 go-keyring 编码值（go-keyring-base64: / go-keyring-encoded:）或原始 JSON 还原为标准 JSON 字符串。"""
    val = (raw or "").strip()
    if not val:
        return ""
    if val.startswith("go-keyring-base64:"):
        try:
            val = base64.b64decode(val[len("go-keyring-base64:") :]).decode("utf-8").strip()
        except Exception:
            return ""
    elif val.startswith("go-keyring-encoded:"):
        try:
            val = bytes.fromhex(val[len("go-keyring-encoded:") :]).decode("utf-8").strip()
        except Exception:
            return ""
    try:
        parsed = json.loads(val)
        if isinstance(parsed, dict):
            return val
    except Exception:
        pass
    return ""


def _encode_go_keyring_secret(json_str: str) -> str:
    val = (json_str or "").strip()
    if not val:
        return ""
    if val.startswith(("go-keyring-base64:", "go-keyring-encoded:")):
        return val
    return "go-keyring-base64:" + base64.b64encode(val.encode("utf-8")).decode("ascii")


def _extract_agy_email_from_raw(raw: str) -> str:
    decoded = _decode_agy_stored_json(raw)
    if not decoded:
        return ""
    try:
        obj = json.loads(decoded)
        if isinstance(obj, dict):
            em = str(obj.get("id_token_email") or obj.get("email") or "").strip()
            if em and "@" in em:
                return em
    except Exception:
        pass
    return ""


def _extract_agy_bundle_oauth_json(secret_value: str) -> tuple[str, bool]:
    """从保存的槽位凭据中提取可用于隔离目录执行的标准 OAuth JSON 及是否为 Unified 凭据。"""
    raw = (secret_value or "").strip()
    if not raw:
        return "", False
    try:
        parsed = json.loads(raw)
    except Exception:
        parsed = None
    if isinstance(parsed, dict) and parsed.get("__sk_agy_bundle_v1__"):
        if parsed.get("unified"):
            u_file = _decode_agy_stored_json(str(parsed.get("unified_oauth_file") or ""))
            if u_file:
                return u_file, True
            u_kc = _decode_agy_stored_json(str(parsed.get("unified_keychain") or ""))
            if u_kc:
                return u_kc, True
        c_file = _decode_agy_stored_json(str(parsed.get("oauth_file") or ""))
        if c_file:
            return c_file, False
        c_kc = _decode_agy_stored_json(str(parsed.get("keychain") or ""))
        if c_kc:
            return c_kc, False
        return "", False
    direct = _decode_agy_stored_json(raw)
    return direct, False


def _agy_credential_fingerprint(secret_value: str) -> str:
    """计算凭据去重指纹：若能提取出 OAuth JSON（含顶层或嵌套 token 下的 refresh_token/access_token），按核心令牌计算避免封装差异漏判。"""
    oauth_json, _ = _extract_agy_bundle_oauth_json(secret_value)
    if oauth_json:
        try:
            obj = json.loads(oauth_json)
            if isinstance(obj, dict):
                tok = obj.get("token")
                tok_src = tok if isinstance(tok, dict) else obj
                core = str(tok_src.get("refresh_token") or tok_src.get("access_token") or "").strip()
                if core:
                    return hashlib.sha256(core.encode("utf-8")).hexdigest()[:16]
        except Exception:
            pass
        return hashlib.sha256(oauth_json.encode("utf-8")).hexdigest()[:16]
    return hashlib.sha256(secret_value.encode("utf-8")).hexdigest()[:16]


def _isolated_agy_env(home_dir: Path) -> dict[str, str]:
    """构造隔离 HOME + SSH_CONNECTION 环境：使官方 agy 仅读写隔离目录内 token 文件，绝不触碰本机 Keychain。"""
    env = os.environ.copy()
    real_home = Path.home()
    tool_defaults = {
        "MISE_CONFIG_DIR": str(real_home / ".config" / "mise"),
        "MISE_STATE_DIR": str(real_home / ".local" / "state" / "mise"),
        "MISE_DATA_DIR": str(real_home / ".local" / "share" / "mise"),
        "MISE_CACHE_DIR": str(real_home / "Library" / "Caches" / "mise"),
        "MISE_TILDE_HOME": str(real_home),
        "ASDF_DATA_DIR": str(real_home / ".asdf"),
        "ASDF_CONFIG_FILE": str(real_home / ".asdfrc"),
        "VOLTA_HOME": str(real_home / ".volta"),
        "PYENV_ROOT": str(real_home / ".pyenv"),
        "RBENV_ROOT": str(real_home / ".rbenv"),
        "NODENV_ROOT": str(real_home / ".nodenv"),
        "RUSTUP_HOME": str(real_home / ".rustup"),
        "CARGO_HOME": str(real_home / ".cargo"),
    }
    for k, v in tool_defaults.items():
        env.setdefault(k, v)
    env["HOME"] = str(home_dir)
    env["SSH_CONNECTION"] = "127.0.0.1 0 127.0.0.1 0"
    env["AGY_CLI_DISABLE_AUTO_UPDATE"] = "true"
    env["TERM"] = "xterm-256color"
    return env


def _read_isolated_agy_credential(home_dir: Path) -> tuple[bool, str]:
    """从隔离临时 HOME 读取新登录生成的 AGY OAuth 凭据，并打包为标准双写槽位结构。"""
    cli_dir = home_dir / ".gemini" / "antigravity-cli"
    classic_file = cli_dir / "antigravity-oauth-token"
    unified_file = cli_dir / "antigravity-oauth-token-unified"
    home_u_flag = home_dir / ".gemini" / "antigravity-unified-session"
    cli_u_flag = cli_dir / "antigravity-oauth-token-unified-session"

    classic_raw = ""
    unified_raw = ""
    try:
        if classic_file.is_file():
            classic_raw = classic_file.read_text(encoding="utf-8").strip()
    except OSError:
        classic_raw = ""
    try:
        if unified_file.is_file():
            unified_raw = unified_file.read_text(encoding="utf-8").strip()
    except OSError:
        unified_raw = ""

    if classic_raw:
        kc_encoded = _encode_go_keyring_secret(classic_raw) if _decode_agy_stored_json(classic_raw) else ""
        return True, json.dumps(
            {"__sk_agy_bundle_v1__": True, "oauth_file": classic_raw, "keychain": kc_encoded},
            ensure_ascii=False,
        )
    if unified_raw:
        kc_encoded = _encode_go_keyring_secret(unified_raw) if _decode_agy_stored_json(unified_raw) else ""
        is_u = bool(home_u_flag.exists() or cli_u_flag.exists() or unified_raw)
        return True, json.dumps(
            {
                "__sk_agy_bundle_v1__": True,
                "oauth_file": "",
                "keychain": "",
                "unified": is_u,
                "unified_oauth_file": unified_raw,
                "unified_keychain": kc_encoded,
            },
            ensure_ascii=False,
        )
    return False, "隔离目录中尚未生成 AGY OAuth 凭据"


def _merge_refreshed_agy_bundle(original_secret: str, tmp_home: Path, is_unified: bool) -> str:
    """仅当隔离目录中的令牌字典实际发生续期变化时，才无损合并回原 bundle（避免仅因 JSON 格式化差异引发无效 Keychain 重写）。"""
    cli_dir = tmp_home / ".gemini" / "antigravity-cli"
    tok_path = cli_dir / ("antigravity-oauth-token-unified" if is_unified else "antigravity-oauth-token")
    if not tok_path.is_file():
        return ""
    try:
        new_raw = tok_path.read_text(encoding="utf-8").strip()
    except OSError:
        return ""
    new_parsed = _decode_agy_stored_json(new_raw)
    if not new_raw or not new_parsed:
        return ""
    old_oauth_json, _ = _extract_agy_bundle_oauth_json(original_secret)
    old_parsed = _decode_agy_stored_json(old_oauth_json) if old_oauth_json else None
    if old_parsed is not None and new_parsed == old_parsed:
        return ""
    new_kc = _encode_go_keyring_secret(new_raw)
    try:
        orig_obj = json.loads(original_secret)
    except Exception:
        orig_obj = None
    if isinstance(orig_obj, dict) and orig_obj.get("__sk_agy_bundle_v1__"):
        merged = dict(orig_obj)
        if is_unified:
            merged["unified"] = True
            merged["unified_oauth_file"] = new_raw
            merged["unified_keychain"] = new_kc
        else:
            merged["oauth_file"] = new_raw
            merged["keychain"] = new_kc
        return json.dumps(merged, ensure_ascii=False)
    return json.dumps(
        {"__sk_agy_bundle_v1__": True, "oauth_file": new_raw, "keychain": new_kc},
        ensure_ascii=False,
    )


def _cleanup_agy_unified_live_state() -> None:
    """切回经典槽位或重置登录态时，同步清理 agy 1.5.30+ Unified 槽位与会话标记，防止 Unified 抢占切号结果。"""
    _delete_keychain_secret(AGY_KEYCHAIN_SERVICE, AGY_UNIFIED_KEYCHAIN_ACCOUNT)
    u_oauth, cli_u_flag, home_u_flag = _agy_unified_paths()
    for p in (u_oauth, cli_u_flag, home_u_flag):
        try:
            if p.exists():
                p.unlink()
        except OSError:
            pass


def detect_live_agy_email(timeout_sec: float = 4.0, home_dir: Path | None = None) -> str:
    """读取真实登录的 Google 邮箱（支持隔离临时 HOME 或本机激活位；优先解析 OAuth JSON id_token_email，其次 agy login --status）。"""
    if home_dir is not None:
        cli_dir = home_dir / ".gemini" / "antigravity-cli"
        for candidate in (cli_dir / "antigravity-oauth-token", cli_dir / "antigravity-oauth-token-unified"):
            try:
                if candidate.is_file():
                    em = _extract_agy_email_from_raw(candidate.read_text(encoding="utf-8"))
                    if em:
                        return em
            except OSError:
                pass
    else:
        u_oauth, cli_u_flag, home_u_flag = _agy_unified_paths()
        unified_active = home_u_flag.exists() or cli_u_flag.exists()
        file_order = (u_oauth, AGY_OAUTH_TOKEN_FILE) if unified_active else (AGY_OAUTH_TOKEN_FILE, u_oauth)
        for candidate in file_order:
            try:
                if candidate.is_file():
                    em = _extract_agy_email_from_raw(candidate.read_text(encoding="utf-8"))
                    if em:
                        return em
            except OSError:
                pass
        kc_order = (
            (AGY_UNIFIED_KEYCHAIN_ACCOUNT, AGY_KEYCHAIN_ACCOUNT)
            if unified_active
            else (AGY_KEYCHAIN_ACCOUNT, AGY_UNIFIED_KEYCHAIN_ACCOUNT)
        )
        for kc_acct in kc_order:
            kc_ok, kc_val = _read_keychain_secret(AGY_KEYCHAIN_SERVICE, kc_acct)
            if kc_ok and kc_val:
                em = _extract_agy_email_from_raw(kc_val)
                if em:
                    return em

    p_stat: subprocess.Popen[str] | None = None
    try:
        agy_bin = engine.resolve_agy_binary()
        env = _isolated_agy_env(home_dir) if home_dir is not None else None
        safe_cwd = str(home_dir) if home_dir is not None else tempfile.gettempdir()
        p_stat = subprocess.Popen(
            [agy_bin, "login", "--status"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=env,
            cwd=safe_cwd,
            start_new_session=True,
            close_fds=True,
        )
        with _ACTIVE_NATIVE_LOCK:
            _ACTIVE_NATIVE_PROCS.add(p_stat)
        try:
            out_s, err_s = p_stat.communicate(timeout=timeout_sec)
        except subprocess.TimeoutExpired:
            _terminate_native_pgrp_safely(p_stat, grace_sec=0.4)
            return ""
        out = (out_s or "") + "\n" + (err_s or "")
        m = re.search(r"Signed in as\s+([^\s()]+@[^\s()]+)", out, re.I)
        if m:
            return m.group(1).strip().rstrip(".")
    except Exception:
        if p_stat is not None:
            _terminate_native_pgrp_safely(p_stat, grace_sec=0.3)
    finally:
        if p_stat is not None:
            with _ACTIVE_NATIVE_LOCK:
                _ACTIVE_NATIVE_PROCS.discard(p_stat)
            for pipe_obj in (p_stat.stdout, p_stat.stderr):
                if pipe_obj is not None:
                    try:
                        pipe_obj.close()
                    except Exception:
                        pass
    return ""


def detect_current_account_tier(timeout_sec: float = 10.0, home_dir: Path | None = None) -> str:
    """通过官方 agy 启动横幅自动识别账号真实套餐（Google AI Ultra / Pro / Free）；支持在隔离 HOME 内零干扰探测。"""
    try:
        agy_bin = engine.resolve_agy_binary()
        master_fd, slave_fd = pty.openpty()
    except Exception:
        return ""
    probe_ws = make_private_temp_dir("shellkeep-tier-ws-")
    try:
        os.chmod(probe_ws, 0o700)
        fcntl.ioctl(slave_fd, termios.TIOCSWINSZ, struct.pack("HHHH", 30, 120, 0, 0))
        if home_dir is not None:
            env = _isolated_agy_env(home_dir)
        else:
            env = os.environ.copy()
            env["TERM"] = "xterm-256color"
            env["AGY_CLI_DISABLE_AUTO_UPDATE"] = "true"
            env.pop("PWD", None)
            env.pop("OLDPWD", None)
        proc = subprocess.Popen(
            [agy_bin],
            stdin=slave_fd,
            stdout=slave_fd,
            stderr=slave_fd,
            env=env,
            cwd=str(probe_ws),
            start_new_session=True,
            close_fds=True,
        )
    except Exception:
        os.close(slave_fd)
        os.close(master_fd)
        cleanup_private_temp_dir(probe_ws)
        return ""
    os.close(slave_fd)
    with _ACTIVE_NATIVE_LOCK:
        _ACTIVE_NATIVE_PROCS.add(proc)

    buf = b""
    detected = ""
    sent_trust_enter = False
    t0 = time.monotonic()
    try:
        while time.monotonic() - t0 < timeout_sec:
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
            if not sent_trust_enter and "trust this folder" in clean.lower():
                sent_trust_enter = True
                try:
                    os.write(master_fd, b"\r")
                except OSError:
                    pass
            m = re.search(r"\(\s*(Google\s+AI\s+(?:Ultra(?:\s*\(\d+x\))?|Pro|Free))\s*\)", clean, re.IGNORECASE)
            if m:
                raw_tier = re.sub(r"\s+", " ", m.group(1)).strip()
                low_t = raw_tier.lower()
                if "ultra" in low_t:
                    mult_m = re.search(r"\(\d+x\)", raw_tier, re.IGNORECASE)
                    detected = f"Google AI Ultra ({mult_m.group(0)[1:-1].lower()})" if mult_m else "Google AI Ultra"
                elif "pro" in low_t:
                    detected = "Google AI Pro"
                elif "free" in low_t:
                    detected = "Google AI Free"
                break
    finally:
        with _ACTIVE_NATIVE_LOCK:
            _ACTIVE_NATIVE_PROCS.discard(proc)
        _terminate_native_pgrp_safely(proc, grace_sec=1.5)
        try:
            os.close(master_fd)
        except OSError:
            pass
        cleanup_private_temp_dir(probe_ws)
    return detected


def parse_agy_usage_json(raw_output: str) -> list[dict[str, Any]]:
    """优先解析官方 `agy usage --json`（v1.5.22+）的高精度浮点 `remaining_fraction` / `remaining_amount` 与 `reset_time`。"""
    text = (raw_output or "").strip()
    if not text or not text.startswith("{"):
        return []
    try:
        root = json.loads(text)
    except Exception:
        return []
    if not isinstance(root, dict):
        return []
    cmd_obj = root.get("command")
    data_obj = cmd_obj.get("data") if isinstance(cmd_obj, dict) else None
    groups = data_obj.get("groups") if isinstance(data_obj, dict) else None
    if not isinstance(groups, list):
        resp_tsv = root.get("response")
        return parse_agy_usage_output(resp_tsv) if isinstance(resp_tsv, str) else []

    windows: list[dict[str, Any]] = []
    for grp in groups:
        if not isinstance(grp, dict):
            continue
        gname = str(grp.get("name") or grp.get("category") or "").strip()
        low_g = gname.lower()
        if "gemini" in low_g:
            pool = "Gemini"
        elif "claude" in low_g or "gpt" in low_g:
            pool = "Claude & GPT"
        else:
            pool = gname or "Antigravity"
        for bkt in grp.get("buckets") or []:
            if not isinstance(bkt, dict) or bkt.get("disabled"):
                continue
            w_raw = str(bkt.get("window") or bkt.get("name") or "").lower()
            if "week" in w_raw or "7d" in w_raw or "7 d" in w_raw:
                win_span = "7 days"
            elif "5h" in w_raw or "five hour" in w_raw or "5 hour" in w_raw:
                win_span = "5 hours"
            elif "month" in w_raw or "30d" in w_raw:
                win_span = "Monthly"
            else:
                win_span = str(bkt.get("name") or bkt.get("window") or "Window").strip()
            rem_frac = bkt.get("remaining_fraction")
            rem_pct: float | None = None
            if isinstance(rem_frac, (int, float)):
                rem_pct = max(0.0, min(100.0, float(rem_frac) * 100.0))
            elif isinstance(bkt.get("remaining_amount"), (int, float)) and isinstance(bkt.get("limit_amount"), (int, float)):
                lim = float(bkt["limit_amount"])
                if lim > 0:
                    rem_pct = max(0.0, min(100.0, (float(bkt["remaining_amount"]) / lim) * 100.0))
            if rem_pct is None:
                continue
            reset_iso = str(bkt.get("reset_time") or "").strip()
            windows.append(
                {
                    "name": f"{pool} · {win_span}",
                    "pool": pool,
                    "remaining": round(rem_pct, 4),
                    "used": round(max(0.0, 100.0 - rem_pct), 4),
                    "resetsAt": reset_iso or None,
                }
            )
    if windows:
        return windows
    resp_tsv2 = root.get("response")
    return parse_agy_usage_output(resp_tsv2) if isinstance(resp_tsv2, str) else []


def parse_agy_usage_output(raw_output: str) -> list[dict[str, Any]]:
    """解析官方 `agy usage`（兼容 `--json` 与 TSV 文本输出）为标准 windows[] 结构。"""
    json_wins = parse_agy_usage_json(raw_output)
    if json_wins:
        return json_wins
    windows: list[dict[str, Any]] = []
    for line in (raw_output or "").splitlines():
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
        remaining = max(0.0, min(100.0, float(m.group(1))))
        low_g = group_raw.lower()
        pool = "Gemini" if "gemini" in low_g else ("Claude & GPT" if ("claude" in low_g or "gpt" in low_g or "models" in low_g) else (group_raw or "Antigravity"))
        low_m = metric_raw.lower()
        win_span = "7 days" if "week" in low_m else ("5 hours" if ("five" in low_m or "5" in low_m or "hour" in low_m) else (metric_raw or "5 hours"))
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


def _recovery_keychain_service(agent: str, user: str) -> str:
    ag = normalize_agent_id(agent)
    digest = hashlib.sha256(user.strip().lower().encode("utf-8")).hexdigest()[:16]
    return f"agy-keep.recovery.{ag}.{digest}"


# 登录钥匙串条目堆积到数千条时，单次读取会从毫秒级涨到 6~8 秒（2026-12-27 实测）；
# 上限必须明显高于该值，否则「读得慢」会被当成「读不到」，导致全部账号同时无法切换。
KEYCHAIN_QUERY_TIMEOUT_SEC = 15
KEYCHAIN_READ_TIMEOUT_SEC = 25
KEYCHAIN_WRITE_TIMEOUT_SEC = 45
# 切号需等待后台查额释放槽位锁，而查额期间可能包含多次慢速钥匙串读取
SLOT_LOCK_SWITCH_WAIT_SEC = 20.0
# 暂停终端之前的等待上限：此时终端仍在正常工作，可以等正在进行的查额（慢钥匙串下约 60 秒）自然结束
SLOT_LOCK_PREPARE_WAIT_SEC = 90.0

_KEYCHAIN_UNAVAILABLE_MARKERS = ("超时", "已锁定", "访问 macOS 钥匙串异常", "读取 Keychain 条目失败")


def _is_keychain_unavailable(ok: bool, reason: str) -> bool:
    """区分「钥匙串暂时读不到」（慢、锁定、异常）与「条目确实不存在/已损坏」：前者绝不能当成没有凭据处理。"""
    return (not ok) and any(m in str(reason or "") for m in _KEYCHAIN_UNAVAILABLE_MARKERS)


def _keychain_unavailable_message(owner: str, reason: str) -> str:
    """钥匙串暂时读不到时的统一提示；server 端按「钥匙串暂时读不到」识别为瞬时故障，不隔离账号。"""
    return f"钥匙串暂时读不到 {owner} 的登录凭据（{reason}）。账号无需重新登录，请稍后重试"


def _live_unavailable_message(agent: str, reason: str) -> str:
    """当前登录读取失败的提示归一：已是统一文案的原样返回，裸原因则包装一次，避免重复套话。"""
    if "钥匙串暂时读不到" in reason:
        return reason
    return _keychain_unavailable_message(f"当前 {agent.upper()} 账号", reason)


def _security_binary() -> str:
    return "/usr/bin/security" if os.path.isfile("/usr/bin/security") else "security"


def _find_keychain_item_status(service: str, account: str = "") -> tuple[str, str]:
    """不带 `-w` 查询 Keychain 条目公开元数据：
    返回 `(state, acct)`，其中 `state` 为 `"found"` | `"not_found"` | `"error"`，用于区分「确实不存在」与「查询异常」。
    """
    cmd = [_security_binary(), "find-generic-password", "-s", service]
    if account:
        cmd.extend(["-a", account])
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=KEYCHAIN_QUERY_TIMEOUT_SEC,
            cwd=_safe_subprocess_cwd(),
            stdin=subprocess.DEVNULL,
            check=False,
        )
    except Exception:
        return "error", ""
    if proc.returncode == 0:
        m = re.search(r'"acct"<blob>="([^"]*)"', proc.stdout or "")
        return "found", (m.group(1) if m else account)
    err_low = (proc.stderr or "").lower()
    if proc.returncode == 44 or "could not be found" in err_low or "itemnotfound" in err_low or "not found" in err_low:
        return "not_found", ""
    return "error", ""


def _resolve_claude_keychain_status() -> tuple[str, str]:
    """Claude Code 与 Magpie 实际读写 `Claude Code-credentials` 时以当前系统用户名（`-a $USER`）为主键。
    先执行一次不带 `-a` 的查询（兼顾单条目机器零额外开销与旧单参 mock 桩兼容）：
    - 若未找到、报错或返回的 `acct` 已是当前系统用户名，直接单次返回；
    - 若返回的 `acct` 不是当前用户名（例如钥匙串中并存残留 `acct="unknown"` 旧条目），再按当前用户名精确复查。
    """
    st, acct = _find_keychain_item_status(CLAUDE_KEYCHAIN_SERVICE)
    if st != "found":
        return st, acct
    candidates: list[str] = []
    for cand in (os.environ.get("USER") or "", getpass.getuser() or ""):
        u = cand.strip()
        if u and u not in candidates:
            candidates.append(u)
    if acct in candidates:
        return "found", acct
    for u in candidates:
        try:
            st_u, acct_u = _find_keychain_item_status(CLAUDE_KEYCHAIN_SERVICE, u)
        except TypeError:
            return "found", acct
        if st_u == "found":
            return "found", (acct_u or u)
        if st_u == "error":
            return "error", ""
    return "found", acct


def _find_keychain_item_account(service: str) -> tuple[bool, str]:
    """不带 `-w` 查询 Keychain 条目是否存在及其 `acct` 属性（仅读公开元数据，后台轮询绝不触发系统授权弹窗）。"""
    st, acct = _find_keychain_item_status(service)
    return (st == "found"), acct


def _read_single_keychain_raw(service: str, account: str = "") -> tuple[bool, str]:
    cmd = [_security_binary(), "find-generic-password", "-s", service]
    if account:
        cmd.extend(["-a", account])
    cmd.append("-w")
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=KEYCHAIN_READ_TIMEOUT_SEC,
            cwd=_safe_subprocess_cwd(),
            stdin=subprocess.DEVNULL,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return False, f"读取 macOS 钥匙串超时（{KEYCHAIN_READ_TIMEOUT_SEC} 秒）"
    except Exception:
        return False, "访问 macOS 钥匙串异常"
    if proc.returncode != 0:
        err_low = (proc.stderr or "").lower()
        if proc.returncode == 44 or "could not be found" in err_low or "itemnotfound" in err_low or "not found" in err_low:
            return False, "未找到 Keychain 条目"
        if "user interaction is not allowed" in err_low or "auth" in err_low:
            return False, "macOS 钥匙串已锁定或未授权访问"
        return False, "读取 Keychain 条目失败"
    return True, (proc.stdout or "").rstrip("\r\n")


def _parse_chunked_manifest(raw_val: str) -> dict[str, Any] | None:
    if raw_val.startswith("__sk_chunked_b64_v1__:"):
        try:
            dec = base64.b64decode(raw_val[len("__sk_chunked_b64_v1__:") :]).decode("utf-8")
            obj = json.loads(dec)
            return obj if isinstance(obj, dict) and obj.get("__sk_chunked_v1__") else None
        except Exception:
            return None
    if raw_val.startswith('{"__sk_chunked_v1__":true'):
        try:
            obj = json.loads(raw_val)
            return obj if isinstance(obj, dict) and obj.get("__sk_chunked_v1__") else None
        except Exception:
            return None
    return None


def _read_keychain_secret(service: str, account: str = "") -> tuple[bool, str]:
    """通过系统 `/usr/bin/security` 读取 Keychain 项：
    - 全程复用 `/usr/bin/security` 统一信任主体，彻底杜绝 `python3` 直接触碰 `agy`/`claude`/历史槽位条目弹出钥匙串授权框；
    - 自动透明还原 `agy-keep.*` 自有命名空间下的单段 Base64 封装（`__sk_b64_v1__:`）与带版本代次的多段超长分片清单（`__sk_chunked_b64_v1__:` + SHA-256 完整性校验），支持 20KB+ 任意长度凭据零截断。
    """
    ok, val = _read_single_keychain_raw(service, account)
    if not ok:
        return False, val
    if val.startswith("__sk_b64_v1__:"):
        try:
            return True, base64.b64decode(val[len("__sk_b64_v1__:") :]).decode("utf-8")
        except Exception:
            return False, "解码 Keychain Base64 凭据失败"
    manifest = _parse_chunked_manifest(val)
    if manifest is not None:
        try:
            part_cnt = int(manifest.get("n") or 0)
            exp_sha = str(manifest.get("sha256") or "")
            ver_tag = str(manifest.get("v") or "")
            if part_cnt <= 0 or part_cnt > 128 or not exp_sha:
                return False, "Keychain 分片清单格式无效"
            b64_parts: list[str] = []
            for idx in range(part_cnt):
                part_svc = f"{service}.__v{ver_tag}p{idx}" if ver_tag else f"{service}.__part{idx}"
                p_ok, p_val = _read_single_keychain_raw(part_svc, account)
                if not p_ok:
                    return False, f"读取 Keychain 凭据分片 {idx} 失败（{p_val}）"
                b64_parts.append(p_val.strip())
            raw_bytes = base64.b64decode("".join(b64_parts))
            if hashlib.sha256(raw_bytes).hexdigest() != exp_sha:
                return False, "Keychain 分片凭据 SHA-256 校验不一致"
            return True, raw_bytes.decode("utf-8")
        except Exception:
            return False, "还原 Keychain 分片凭据失败"
    if len(val) >= 16 and len(val) % 2 == 0 and re.fullmatch(r"[0-9a-f]+", val):
        try:
            raw_hex_b = bytes.fromhex(val)
            if any(b < 0x20 or b >= 0x7F for b in raw_hex_b):
                return True, raw_hex_b.decode("utf-8")
        except Exception:
            pass
    return True, val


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


def _decode_jwt_payload_unverified(jwt_str: str) -> dict[str, Any]:
    """仅做本地展示元数据提取（email / account_id / plan_type），不做信任鉴权。"""
    parts = (jwt_str or "").strip().split(".")
    if len(parts) < 2:
        return {}
    payload_b64 = parts[1]
    pad = "=" * ((4 - len(payload_b64) % 4) % 4)
    try:
        raw = base64.urlsafe_b64decode(payload_b64 + pad).decode("utf-8", errors="replace")
        obj = json.loads(raw)
        return obj if isinstance(obj, dict) else {}
    except Exception:
        return {}


def _format_codex_plan_label(raw_plan: str) -> str:
    low = (raw_plan or "").strip().lower()
    if not low:
        return ""
    mapping = {
        "plus": "ChatGPT Plus",
        "pro": "ChatGPT Pro",
        "team": "ChatGPT Team",
        "business": "ChatGPT Business",
        "enterprise": "ChatGPT Enterprise",
        "edu": "ChatGPT Edu",
        "free": "ChatGPT Free",
    }
    return mapping.get(low, raw_plan.strip())


def _extract_codex_identity_details(raw_auth_json: str) -> tuple[str, str, str, str, str]:
    """从 Codex `auth.json` 提取 `(email, account_id, user_id, refresh_token, plan_label)`。"""
    try:
        obj = json.loads(raw_auth_json)
    except Exception:
        return "", "", "", "", ""
    if not isinstance(obj, dict):
        return "", "", "", "", ""
    toks = obj.get("tokens")
    if not isinstance(toks, dict):
        return "", "", "", "", ""
    account_id = str(toks.get("account_id") or "").strip()
    refresh_tok = str(toks.get("refresh_token") or "").strip()
    email = ""
    user_id = ""
    plan_raw = ""
    for jwt_key in ("id_token", "access_token"):
        claims = _decode_jwt_payload_unverified(str(toks.get(jwt_key) or ""))
        if not claims:
            continue
        if not email:
            em = str(claims.get("email") or "").strip()
            if em and "@" in em:
                email = em
        auth_ns = claims.get("https://api.openai.com/auth")
        if isinstance(auth_ns, dict):
            if not account_id:
                account_id = str(auth_ns.get("chatgpt_account_id") or "").strip()
            if not user_id:
                user_id = str(auth_ns.get("chatgpt_user_id") or auth_ns.get("user_id") or "").strip()
            if not plan_raw:
                plan_raw = str(auth_ns.get("chatgpt_plan_type") or "").strip()
        if not user_id and claims.get("sub"):
            user_id = str(claims.get("sub") or "").strip()
    return email, account_id, user_id, refresh_tok, _format_codex_plan_label(plan_raw)


def _extract_codex_jwt_meta(raw_auth_json: str) -> tuple[str, str, str]:
    """从 Codex `auth.json` 提取 `(email, account_id, plan_label)`。"""
    em, aid, _, _, plan_lbl = _extract_codex_identity_details(raw_auth_json)
    return em, aid, plan_lbl


def _is_same_codex_account_identity(live_raw: str, slot_raw: str, slot_user: str = "") -> bool:
    """严格判定两份 Codex 凭据是否属于同一用户且同一账号空间：
    - 若双方均携带 `account_id` 且不一致（如同一邮箱的 Personal 与 Team 空间），严格视为不同账号（防跨空间误覆盖）；
    - 严禁仅凭共享的 Team `account_id` 判定为同一人（防同 Team 不同成员串号），必须同时具备相同的 `user_id`、`email` 或 `refresh_token`。
    """
    l_em, l_aid, l_uid, l_rt, _ = _extract_codex_identity_details(live_raw)
    s_em, s_aid, s_uid, s_rt, _ = _extract_codex_identity_details(slot_raw)
    if l_aid and s_aid and l_aid != s_aid:
        return False
    if l_rt and s_rt and l_rt == s_rt:
        return True
    if l_uid and s_uid:
        return l_uid == s_uid
    if l_em and s_em:
        return l_em.lower() == s_em.lower()
    if l_em and not s_em and slot_user and "@" in slot_user and not s_aid:
        return l_em.lower() == slot_user.strip().lower()
    return False


def _is_proven_same_claude_identity(live_raw: str, slot_raw: str) -> bool:
    """仅当两份 Claude 凭据拥有相同的 `refreshToken`、`accessToken` 或明确一致的 `accountUuid`/`userUuid`（且组织空间不冲突）时返回 True。"""
    l_oauth, _, _ = _extract_claude_oauth_meta(live_raw)
    s_oauth, _, _ = _extract_claude_oauth_meta(slot_raw)
    if not l_oauth or not s_oauth:
        return False
    l_org = str(l_oauth.get("organizationUuid") or l_oauth.get("organization_uuid") or "").strip()
    s_org = str(s_oauth.get("organizationUuid") or s_oauth.get("organization_uuid") or "").strip()
    if l_org and s_org and l_org != s_org:
        return False
    for id_k in ("accountUuid", "userUuid", "account_uuid", "user_uuid"):
        lv = str(l_oauth.get(id_k) or "").strip()
        sv = str(s_oauth.get(id_k) or "").strip()
        if lv and sv:
            return lv == sv
    if l_oauth.get("refreshToken") and l_oauth.get("refreshToken") == s_oauth.get("refreshToken"):
        return True
    if l_oauth.get("accessToken") and l_oauth.get("accessToken") == s_oauth.get("accessToken"):
        return True
    return False


def _read_local_claude_config_oauth_account() -> tuple[str, str, str]:
    """零钥匙串访问读取本机 `~/.claude.json` 中的 `oauthAccount` 公开元数据 `(email_low, account_uuid, org_uuid)`：
    仅用于未入槽默认缓存指纹隔离及离线空邮箱录入提示，绝不单独作为跨槽位凭据覆盖的信任依据。
    """
    try:
        if not CLAUDE_LOCAL_CONFIG_FILE.is_file():
            return "", "", ""
        obj = json.loads(CLAUDE_LOCAL_CONFIG_FILE.read_text(encoding="utf-8", errors="ignore"))
        oa = obj.get("oauthAccount") if isinstance(obj, dict) else None
        if not isinstance(oa, dict):
            return "", "", ""
        em = str(oa.get("emailAddress") or oa.get("email") or "").strip().lower()
        auid = str(oa.get("accountUuid") or "").strip()
        ouid = str(oa.get("organizationUuid") or "").strip()
        return (em if "@" in em else ""), auid, ouid
    except Exception:
        return "", "", ""


def _fetch_claude_oauth_identity(
    raw_secret: str,
    *,
    allow_network: bool = True,
    status_out: list[int] | None = None,
) -> tuple[str, str, str]:
    """根据 Claude 凭据或其当前 `accessToken` 只读查询 `GET /api/oauth/profile` 提取真实身份 `(email_low, account_uuid, org_uuid)`：
    彻底解决官方 `claude` CLI 自动续期旋转令牌后，新旧令牌字符串不一致导致无法识别同一账号的问题。
    """
    oauth, _, _ = _extract_claude_oauth_meta(raw_secret)
    if not oauth:
        return "", "", ""
    emb_em = str(oauth.get("emailAddress") or oauth.get("email") or "").strip().lower()
    emb_uid = str(oauth.get("accountUuid") or oauth.get("userUuid") or oauth.get("account_uuid") or "").strip()
    emb_org = str(oauth.get("organizationUuid") or oauth.get("organization_uuid") or "").strip()
    if emb_uid and (emb_em or not allow_network):
        if status_out is not None:
            status_out[:] = [200]
        return (emb_em if "@" in emb_em else ""), emb_uid, emb_org
    access_tok = str(oauth.get("accessToken") or "").strip()
    if not allow_network or not access_tok or _has_forbidden_header_chars(access_tok):
        return (emb_em if "@" in emb_em else ""), emb_uid, emb_org
    p_st, p_body, _, _ = _secure_https_json(
        CLAUDE_OAUTH_PROFILE_URL,
        method="GET",
        headers={
            "Authorization": f"Bearer {access_tok}",
            "anthropic-beta": "oauth-2025-04-20",
            "Accept": "application/json",
            "User-Agent": "claude-code/2.1.0",
        },
        timeout_sec=6.0,
        idempotent=True,
    )
    if status_out is not None:
        status_out[:] = [int(p_st)]
    if p_st == 200 and isinstance(p_body, dict):
        acc_d = p_body.get("account") if isinstance(p_body.get("account"), dict) else {}
        org_d = p_body.get("organization") if isinstance(p_body.get("organization"), dict) else {}
        em = str(acc_d.get("email") or emb_em or "").strip().lower()
        uid = str(acc_d.get("uuid") or emb_uid or "").strip()
        org_uid = str(org_d.get("uuid") or emb_org or "").strip()
        return (em if "@" in em else ""), uid, org_uid
    return (emb_em if "@" in emb_em else ""), emb_uid, emb_org


def _verify_claude_live_matches_slot(
    live_raw: str,
    slot_raw: str,
    *,
    slot_user: str = "",
    slot_meta: dict[str, Any] | None = None,
    allow_network: bool = True,
    profile_status_out: list[int] | None = None,
) -> tuple[str, str, str, str]:
    """核验本机当前 Claude 凭据（可能已由官方 CLI 自动续期为第 2/3 代令牌）是否与指定槽位归属同一用户及同一组织空间：
    返回 `(verdict, live_email, live_account_uuid, live_org_uuid)`，其中 `verdict` 为 `"same"` | `"different"` | `"unknown"`。
    """
    l_oauth, _, _ = _extract_claude_oauth_meta(live_raw)
    s_oauth, _, _ = _extract_claude_oauth_meta(slot_raw)
    if not l_oauth or not s_oauth:
        return "unknown", "", "", ""
    meta = slot_meta or {}
    slot_uid = str(
        meta.get("claude_account_uuid")
        or s_oauth.get("accountUuid")
        or s_oauth.get("userUuid")
        or ""
    ).strip()
    slot_org = str(
        meta.get("claude_org_uuid")
        or s_oauth.get("organizationUuid")
        or ""
    ).strip()
    if _is_proven_same_claude_identity(live_raw, slot_raw):
        return "same", "", slot_uid, slot_org

    # 若双方内嵌了明确冲突的组织或账号 UUID，直接判定不同账号
    l_emb_org = str(l_oauth.get("organizationUuid") or l_oauth.get("organization_uuid") or "").strip()
    if slot_org and l_emb_org and slot_org != l_emb_org:
        return "different", "", "", l_emb_org
    l_emb_uid = str(l_oauth.get("accountUuid") or l_oauth.get("userUuid") or "").strip()
    if slot_uid and l_emb_uid:
        return ("same" if slot_uid == l_emb_uid else "different"), "", l_emb_uid, l_emb_org

    if not allow_network:
        return "unknown", "", "", ""
    live_em, live_uid, live_org = _fetch_claude_oauth_identity(
        live_raw,
        allow_network=True,
        status_out=profile_status_out,
    )
    if slot_org and live_org and slot_org != live_org:
        return "different", live_em, live_uid, live_org
    if slot_uid and live_uid:
        return ("same" if slot_uid == live_uid else "different"), live_em, live_uid, live_org
    if not slot_uid and live_em and slot_user and "@" in slot_user:
        return ("same" if live_em == slot_user.strip().lower() else "different"), live_em, live_uid, live_org
    if not slot_uid and live_uid:
        _s_em, s_uid_fetched, s_org_fetched = _fetch_claude_oauth_identity(slot_raw, allow_network=True)
        if s_org_fetched and live_org and s_org_fetched != live_org:
            return "different", live_em, live_uid, live_org
        if s_uid_fetched:
            return ("same" if s_uid_fetched == live_uid else "different"), live_em, live_uid, live_org
    return "unknown", live_em, live_uid, live_org


def _format_claude_plan_label(sub_type: str, rate_tier: str = "") -> str:
    low_s = (sub_type or "").strip().lower()
    low_r = (rate_tier or "").strip().lower()
    if "20x" in low_r:
        return "Claude Max 20x"
    if "5x" in low_r:
        return "Claude Max 5x"
    if low_s in ("max", "claude_max"):
        return "Claude Max"
    if low_s in ("pro", "claude_pro"):
        return "Claude Pro"
    if low_s in ("team", "claude_team"):
        return "Claude Team"
    if low_s in ("enterprise", "claude_enterprise"):
        return "Claude Enterprise"
    if low_s in ("free", "claude_free"):
        return "Claude Free"
    return sub_type.strip()


def _extract_claude_oauth_meta(raw_secret: str) -> tuple[dict[str, Any], dict[str, Any], str]:
    """解析 Claude 凭据 JSON，返回 `(claudeAiOauth_dict, full_dict, plan_label)`。"""
    try:
        full = json.loads(raw_secret)
    except Exception:
        return {}, {}, ""
    if not isinstance(full, dict):
        return {}, {}, ""
    oauth = full.get("claudeAiOauth")
    if not isinstance(oauth, dict):
        if "accessToken" in full:
            oauth = full
        else:
            return {}, full, ""
    plan_lbl = _format_claude_plan_label(
        str(oauth.get("subscriptionType") or ""),
        str(oauth.get("rateLimitTier") or ""),
    )
    return dict(oauth), full, plan_lbl


def _strip_claude_mcp_for_slot(raw_secret: str) -> str:
    """存入账号槽位前剥离与具体 Claude 账号无关的第三方 `mcpOAuth` 块，避免切号覆盖新授权的 MCP 插件。"""
    try:
        full = json.loads(raw_secret)
    except Exception:
        return raw_secret
    if isinstance(full, dict) and "claudeAiOauth" in full and "mcpOAuth" in full:
        cleaned = {k: v for k, v in full.items() if k != "mcpOAuth"}
        return json.dumps(cleaned, ensure_ascii=False, separators=(",", ":"))
    return raw_secret


def _format_copilot_plan_label(raw_plan: str, sku: str = "") -> str:
    low = (raw_plan or "").strip().lower()
    sku_low = (sku or "").strip().lower()
    if "free" in low or "free" in sku_low or "limited" in sku_low:
        return "Copilot Free"
    if low in ("pro_plus", "pro+") or "pro_plus" in sku_low:
        return "Copilot Pro+"
    if low == "business" or "business" in sku_low:
        return "Copilot Business"
    if low == "enterprise" or "enterprise" in sku_low:
        return "Copilot Enterprise"
    if low in ("individual", "individual_pro", "pro") or "individual" in sku_low:
        return "Copilot Pro"
    return f"Copilot {raw_plan.strip().title()}" if raw_plan.strip() else ""


def _validate_copilot_token_format(raw_tok: str) -> tuple[bool, str]:
    """统一校验 GitHub Copilot 令牌类型：拦截经典 `ghp_` PAT 与非 GitHub 令牌格式，杜绝误发至 `api.github.com`。"""
    tok = (raw_tok or "").strip()
    if not tok:
        return False, "GitHub Copilot 令牌为空，请重新导入"
    if _has_forbidden_header_chars(tok) or any(ch.isspace() for ch in tok):
        return False, "GitHub Copilot 令牌包含空白或控制字符，请检查后重试"
    if tok.startswith("ghp_"):
        return (
            False,
            "经典个人访问令牌 (ghp_) 不支持 GitHub Copilot 配额读取与 CLI，请使用「录入本机已登录 GitHub 号」(gho_/ghu_) 或带 Copilot Requests 权限的 Fine-grained PAT (github_pat_)。",
        )
    if not tok.startswith(("gho_", "ghu_", "github_pat_")):
        return (
            False,
            "仅支持 GitHub OAuth / App 令牌 (gho_ / ghu_) 或 Fine-grained PAT (github_pat_)，请检查粘贴的令牌类型。",
        )
    return True, ""


def _decode_raw_copilot_token(raw_val: str) -> str:
    val = (raw_val or "").strip()
    if not val:
        return ""
    if val.startswith("go-keyring-base64:"):
        try:
            val = base64.b64decode(val[len("go-keyring-base64:") :]).decode("utf-8", errors="replace").strip()
        except Exception:
            return ""
    elif val.startswith("go-keyring-encoded:"):
        try:
            val = bytes.fromhex(val[len("go-keyring-encoded:") :]).decode("utf-8", errors="replace").strip()
        except Exception:
            return ""
    if val.startswith("{"):
        try:
            obj = json.loads(val)
            if isinstance(obj, dict):
                tok = str(obj.get("oauth_token") or obj.get("token") or obj.get("access_token") or "").strip()
                if tok:
                    return tok
        except Exception:
            pass
    return val


def _is_github_dot_com_host(raw_host_or_key: str) -> bool:
    """精确匹配 `github.com` 主机（含 `github.com:oauth_app_id` 形式），严格拒绝 `evil-github.com` 与企业私有 GHE 域名。"""
    val = (raw_host_or_key or "").strip().lower().strip("'\"")
    if not val:
        return False
    if "://" in val:
        return (urllib.parse.urlparse(val).hostname or "").lower() == "github.com"
    host_part = val.split("/", 1)[0].split(":", 1)[0].strip()
    return host_part == "github.com"


def _discover_local_copilot_token(*, interactive_user_action: bool = False) -> tuple[bool, str]:
    """探测本机 `github.com` 域名的 GitHub Copilot / GitHub CLI 登录令牌（严格过滤企业私有 GitHub Enterprise 主机）：
    - 后台非交互路径（`interactive_user_action=False`）：仅读取 ShellKeep 自身 `agy-keep.live.copilot` 与本机配置文件，绝不读取第三方 Keychain 以免弹出系统授权框；
    - 用户主动点击「录入本机已登录 GitHub 号」（`interactive_user_action=True`）：额外支持从官方 `copilot-cli` 与 `gh:github.com` Keychain 一键捕获。
    """
    from ..adapters import get_adapter

    cop_adapter = get_adapter("copilot")
    if cop_adapter.keychain_service:
        ok_live, live_val = _read_keychain_secret(cop_adapter.keychain_service, cop_adapter.keychain_account or "default")
        tok_live = _decode_raw_copilot_token(live_val) if ok_live else ""
        if tok_live and _validate_copilot_token_format(tok_live)[0]:
            return True, tok_live

    home = Path.home()
    for json_cfg in (
        home / ".copilot" / "config.json",
        home / ".config" / "github-copilot" / "apps.json",
        home / ".config" / "github-copilot" / "hosts.json",
    ):
        try:
            if json_cfg.is_file():
                obj = json.loads(json_cfg.read_text(encoding="utf-8", errors="ignore"))
                if isinstance(obj, dict):
                    host_field = str(obj.get("host") or obj.get("github_host") or "github.com")
                    direct = str(obj.get("oauth_token") or obj.get("github_token") or "").strip()
                    if direct and _is_github_dot_com_host(host_field) and _validate_copilot_token_format(direct)[0]:
                        return True, direct
                    for host_k, sub_v in obj.items():
                        if not _is_github_dot_com_host(str(host_k)):
                            continue
                        if isinstance(sub_v, dict) and sub_v.get("oauth_token"):
                            cand_t = str(sub_v["oauth_token"]).strip()
                            if _validate_copilot_token_format(cand_t)[0]:
                                return True, cand_t
        except Exception:
            pass

    gh_hosts = home / ".config" / "gh" / "hosts.yml"
    try:
        if gh_hosts.is_file():
            cur_host = ""
            for ln in gh_hosts.read_text(encoding="utf-8", errors="ignore").splitlines():
                if not ln.strip() or ln.lstrip().startswith("#"):
                    continue
                if not ln.startswith((" ", "\t")):
                    m_host = re.match(r"^([^:\s]+)\s*:\s*$", ln.strip())
                    cur_host = (m_host.group(1).strip().strip("'\"").lower() if m_host else "")
                    continue
                if _is_github_dot_com_host(cur_host):
                    m_tok = re.match(r"^\s*oauth_token:\s*(\S+)\s*$", ln)
                    if m_tok and m_tok.group(1).strip():
                        cand_gh = m_tok.group(1).strip().strip("'\"")
                        if _validate_copilot_token_format(cand_gh)[0]:
                            return True, cand_gh
    except Exception:
        pass

    if interactive_user_action:
        for ext_svc in ("gh:github.com", "copilot-cli"):
            ok_ext, raw_ext = _read_keychain_secret(ext_svc, "")
            tok_ext = _decode_raw_copilot_token(raw_ext) if ok_ext else ""
            if tok_ext and _validate_copilot_token_format(tok_ext)[0]:
                return True, tok_ext

    return False, "未检测到本机 github.com 的 GitHub Copilot / gh 有效登录令牌"


def _credential_stable_fingerprint(agent: str, secret_value: str) -> str:
    ag = normalize_agent_id(agent)
    if ag == "agy":
        return _agy_credential_fingerprint(secret_value)
    if ag == "codex":
        em, aid, _ = _extract_codex_jwt_meta(secret_value)
        if em or aid:
            return hashlib.sha256(f"codex:{em.lower()}:{aid}".encode("utf-8")).hexdigest()[:16]
        try:
            obj = json.loads(secret_value)
            toks = obj.get("tokens") if isinstance(obj, dict) else None
            if isinstance(toks, dict):
                core = str(toks.get("refresh_token") or toks.get("access_token") or "")
                if core:
                    return hashlib.sha256(core.encode("utf-8")).hexdigest()[:16]
        except Exception:
            pass
    elif ag == "claude":
        oauth, _, _ = _extract_claude_oauth_meta(secret_value)
        core = str(oauth.get("refreshToken") or oauth.get("accessToken") or "")
        if core:
            return hashlib.sha256(core.encode("utf-8")).hexdigest()[:16]
    elif ag == "copilot":
        tok = _decode_raw_copilot_token(secret_value)
        if tok:
            return hashlib.sha256(tok.encode("utf-8")).hexdigest()[:16]
    return hashlib.sha256(secret_value.encode("utf-8")).hexdigest()[:16]


def _read_live_credential(agent: str = "agy", *, interactive_user_action: bool = False) -> tuple[bool, str]:
    """按 CLI 类型读取当前官方登录态（仅存内存）：
    - agy 同时兼容经典槽位与 agy 1.5.30+ Unified 槽位；
    - claude 读 Keychain，codex 读 ~/.codex/auth.json，copilot 支持探测本机配置与（用户交互时）gh/copilot Keychain。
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
        # 读不到不等于为空：若当成空值打包，残缺凭据会被写回槽位覆盖完整凭据
        if _is_keychain_unavailable(kc_ok, kc_val):
            return False, _keychain_unavailable_message("当前 AGY 账号", kc_val)
        kc_raw = kc_val if (kc_ok and kc_val) else ""

        u_oauth_path, cli_u_flag, home_u_flag = _agy_unified_paths()
        unified_flag_on = home_u_flag.exists() or cli_u_flag.exists()
        u_oauth_raw = ""
        u_kc_raw = ""
        if unified_flag_on or (not oauth_raw and not kc_raw):
            try:
                if u_oauth_path.is_file():
                    u_oauth_raw = u_oauth_path.read_text(encoding="utf-8").strip()
            except OSError:
                u_oauth_raw = ""
            uk_ok, uk_val = _read_keychain_secret(AGY_KEYCHAIN_SERVICE, AGY_UNIFIED_KEYCHAIN_ACCOUNT)
            if _is_keychain_unavailable(uk_ok, uk_val):
                return False, _keychain_unavailable_message("当前 AGY 账号", uk_val)
            u_kc_raw = uk_val if (uk_ok and uk_val) else ""

        if not oauth_raw and not kc_raw and not u_oauth_raw and not u_kc_raw:
            return False, "未找到 AGY OAuth 凭据（antigravity-oauth-token 与 Keychain 均为空）"

        payload: dict[str, Any] = {
            "__sk_agy_bundle_v1__": True,
            "oauth_file": oauth_raw,
            "keychain": kc_raw,
        }
        if (u_oauth_raw or u_kc_raw) and (unified_flag_on or (not oauth_raw and not kc_raw)):
            payload["unified"] = True
            payload["unified_oauth_file"] = u_oauth_raw
            payload["unified_keychain"] = u_kc_raw
        return True, json.dumps(payload, ensure_ascii=False)
    if ag == "claude":
        st_cl, acct_cl = _resolve_claude_keychain_status()
        if st_cl == "error":
            return False, "检测 Claude Keychain 状态失败"
        if st_cl == "not_found":
            return False, "未找到 Keychain 条目"
        return _read_keychain_secret(CLAUDE_KEYCHAIN_SERVICE, acct_cl)
    if ag == "codex":
        try:
            if CODEX_AUTH_FILE.is_file():
                raw = CODEX_AUTH_FILE.read_text(encoding="utf-8").strip()
                if raw:
                    return True, raw
            return False, "未找到 ~/.codex/auth.json 登录态"
        except OSError as exc:
            return False, f"读取 Codex 凭据失败：{exc}"
    if ag == "copilot":
        return _discover_local_copilot_token(interactive_user_action=interactive_user_action)
    from ..adapters import get_adapter
    adapter = get_adapter(ag)
    if adapter.keychain_service:
        return _read_keychain_secret(adapter.keychain_service, adapter.keychain_account or "")
    return False, f"不支持的 CLI 类型：{agent}"


def _agy_live_stamp() -> str:
    """当前 agy 登录的「版本戳」：登录文件内容摘要 + 钥匙串条目修改时间。只读公开元数据，不解密，慢钥匙串下也只需约 1 秒。

    取不到、或条目刚刚被改过（修改时间只精确到秒，无法排除同一秒内再次改动）时返回空串，调用方须退回完整读取。
    """
    try:
        file_raw = AGY_OAUTH_TOKEN_FILE.read_bytes() if AGY_OAUTH_TOKEN_FILE.is_file() else b""
        _u_path, cli_u_flag, home_u_flag = _agy_unified_paths()
        if cli_u_flag.exists() or home_u_flag.exists():
            return ""  # 双槽位登录涉及更多条目，直接走完整读取
        proc = subprocess.run(
            [_security_binary(), "find-generic-password", "-s", AGY_KEYCHAIN_SERVICE, "-a", AGY_KEYCHAIN_ACCOUNT],
            capture_output=True,
            text=True,
            timeout=KEYCHAIN_QUERY_TIMEOUT_SEC,
            cwd=_safe_subprocess_cwd(),
            stdin=subprocess.DEVNULL,
            check=False,
        )
        hit = re.search(r'"mdat"<timedate>=0x[0-9A-Fa-f]+\s+"(\d{14})Z', proc.stdout or "")
        if proc.returncode != 0 or not hit:
            return ""
        changed_at = datetime.strptime(hit.group(1), "%Y%m%d%H%M%S").replace(tzinfo=timezone.utc).timestamp()
        if time.time() - changed_at < 3.0:
            return ""
        return f"{hashlib.sha256(file_raw).hexdigest()}:{hit.group(1)}"
    except (OSError, ValueError, subprocess.SubprocessError):
        return ""


def _write_live_credential(agent: str, secret_value: str, *, known_live: str = "") -> tuple[bool, str]:
    """按 CLI 类型将槽位凭据写回官方激活位置（0600 原子写入或 macOS Keychain）。

    `known_live` 为调用方刚读到的当前登录（仅 agy 使用），供写入失败时回滚，避免再读一次钥匙串。
    """
    ag = normalize_agent_id(agent)
    known_kc: str | None = None
    if ag == "agy" and known_live:
        try:
            known_kc = str(json.loads(known_live).get("keychain") or "") or None
        except Exception:
            known_kc = None
    if ag == "agy":
        try:
            parsed = json.loads(secret_value)
        except Exception:
            parsed = None
        if isinstance(parsed, dict) and parsed.get("__sk_agy_bundle_v1__"):
            if parsed.get("unified") and (parsed.get("unified_keychain") or parsed.get("unified_oauth_file")):
                u_oauth_raw = str(parsed.get("unified_oauth_file") or "")
                u_kc_raw = str(parsed.get("unified_keychain") or "")
                u_oauth_path, _cli_u_flag, home_u_flag = _agy_unified_paths()
                if u_kc_raw:
                    uk_ok, uk_err = _write_keychain_secret(AGY_KEYCHAIN_SERVICE, AGY_UNIFIED_KEYCHAIN_ACCOUNT, u_kc_raw)
                    if not uk_ok:
                        return False, uk_err
                if u_oauth_raw:
                    uf_ok, uf_err = _atomic_write_secret_file(u_oauth_path, u_oauth_raw)
                    if not uf_ok:
                        return False, uf_err
                    if not u_kc_raw:
                        _delete_keychain_secret(AGY_KEYCHAIN_SERVICE, AGY_UNIFIED_KEYCHAIN_ACCOUNT)
                elif u_oauth_path.exists():
                    try:
                        u_oauth_path.unlink()
                    except OSError:
                        pass
                flag_ok, flag_err = _atomic_write_secret_file(home_u_flag, "")
                if not flag_ok:
                    return False, flag_err
                c_oauth = str(parsed.get("oauth_file") or "")
                c_kc = str(parsed.get("keychain") or "")
                if c_kc:
                    ck_ok, ck_err = _write_keychain_secret(AGY_KEYCHAIN_SERVICE, AGY_KEYCHAIN_ACCOUNT, c_kc)
                    if not ck_ok:
                        return False, ck_err
                else:
                    _delete_keychain_secret(AGY_KEYCHAIN_SERVICE, AGY_KEYCHAIN_ACCOUNT)
                if c_oauth:
                    cf_ok, cf_err = _atomic_write_secret_file(AGY_OAUTH_TOKEN_FILE, c_oauth)
                    if not cf_ok:
                        return False, cf_err
                elif AGY_OAUTH_TOKEN_FILE.exists():
                    try:
                        AGY_OAUTH_TOKEN_FILE.unlink()
                    except OSError:
                        pass
                return True, "ok"

            oauth_raw = str(parsed.get("oauth_file") or "")
            kc_raw = str(parsed.get("keychain") or "")
            if oauth_raw and not kc_raw:
                f_ok, f_err = _atomic_write_secret_file(AGY_OAUTH_TOKEN_FILE, oauth_raw)
                if not f_ok:
                    return False, f_err
                _delete_keychain_secret(AGY_KEYCHAIN_SERVICE, AGY_KEYCHAIN_ACCOUNT)
                _cleanup_agy_unified_live_state()
                return True, "ok"
            if kc_raw:
                k_ok, k_err = _write_keychain_secret(
                    AGY_KEYCHAIN_SERVICE, AGY_KEYCHAIN_ACCOUNT, kc_raw, **({"known_previous": known_kc} if known_kc else {})
                )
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
                _cleanup_agy_unified_live_state()
                return True, "ok"
            if AGY_OAUTH_TOKEN_FILE.exists():
                try:
                    AGY_OAUTH_TOKEN_FILE.unlink()
                except OSError:
                    pass
            _delete_keychain_secret(AGY_KEYCHAIN_SERVICE, AGY_KEYCHAIN_ACCOUNT)
            _cleanup_agy_unified_live_state()
            return True, "ok"
        k_ok, k_err = _write_keychain_secret(AGY_KEYCHAIN_SERVICE, AGY_KEYCHAIN_ACCOUNT, secret_value)
        if k_ok:
            _cleanup_agy_unified_live_state()
        return k_ok, k_err
    if ag == "claude":
        preferred_user = (os.environ.get("USER") or getpass.getuser() or "").strip()
        item_state, existing_acct = _resolve_claude_keychain_status()
        if item_state == "error":
            return False, "检测现有 Claude Keychain 状态失败，为保护本机 mcpOAuth 配置已中止覆盖"
        # 已有非 unknown 用户条目时原位更新该账户；若仅存在历史 unknown 条目或首次创建，写回当前系统用户（`-a $USER`）
        write_acct = (
            existing_acct
            if (item_state == "found" and existing_acct and existing_acct != "unknown")
            else (preferred_user or existing_acct or "claude")
        )
        merged_secret = secret_value
        if item_state == "found":
            ok_cur, cur_raw = _read_keychain_secret(CLAUDE_KEYCHAIN_SERVICE, existing_acct)
            if not ok_cur or not cur_raw:
                return False, f"读取现有 Claude Keychain 凭据失败（{cur_raw}），为保护本机 mcpOAuth 配置已中止覆盖"
            try:
                cur_obj = json.loads(cur_raw)
                new_obj = json.loads(secret_value)
            except Exception:
                return False, "解析 Claude Keychain JSON 失败，为保护本机 mcpOAuth 配置已中止覆盖"
            if not isinstance(cur_obj, dict) or not isinstance(new_obj, dict):
                return False, "Claude 凭据格式不受支持，已中止覆盖"
            new_oauth_block = new_obj.get("claudeAiOauth") if isinstance(new_obj.get("claudeAiOauth"), dict) else (
                new_obj if "accessToken" in new_obj else None
            )
            if new_oauth_block is None:
                return False, "目标槽位缺少 claudeAiOauth 字段，已中止覆盖"
            # 严格仅替换主账号 claudeAiOauth，100% 保留当前本机 mcpOAuth 与其余扩展配置字段；
            # 使用 ensure_ascii=True 保持纯 7-bit 可打印 ASCII，避免非 ASCII 字符走 -X hex 导致单行字节数翻倍
            keep_obj = dict(cur_obj)
            keep_obj["claudeAiOauth"] = new_oauth_block
            merged_secret = json.dumps(keep_obj, ensure_ascii=True, separators=(",", ":"))
        return _write_keychain_secret(CLAUDE_KEYCHAIN_SERVICE, write_acct, merged_secret)
    if ag == "codex":
        return _atomic_write_secret_file(CODEX_AUTH_FILE, secret_value)
    from ..adapters import get_adapter
    adapter = get_adapter(ag)
    if adapter.keychain_service:
        return _write_keychain_secret(adapter.keychain_service, adapter.keychain_account or ag, secret_value)
    return False, f"不支持的 CLI 类型：{agent}"


def _delete_single_keychain_item(service: str, account: str) -> None:
    cmd_d = [_security_binary(), "delete-generic-password", "-s", service]
    if account:
        cmd_d.extend(["-a", account])
    try:
        subprocess.run(
            cmd_d,
            capture_output=True,
            text=True,
            timeout=KEYCHAIN_QUERY_TIMEOUT_SEC,
            cwd=_safe_subprocess_cwd(),
            stdin=subprocess.DEVNULL,
            check=False,
        )
    except Exception:
        pass


def _cleanup_manifest_chunks(service: str, account: str, manifest: dict[str, Any] | None) -> None:
    if not isinstance(manifest, dict):
        return
    part_cnt = min(128, max(0, int(manifest.get("n") or 0)))
    ver_tag = str(manifest.get("v") or "")
    for idx in range(part_cnt):
        p_svc = f"{service}.__v{ver_tag}p{idx}" if ver_tag else f"{service}.__part{idx}"
        _delete_single_keychain_item(p_svc, account)


def _write_keychain_secret(
    service: str,
    account: str,
    secret_value: str,
    *,
    _allow_rollback: bool = True,
    known_previous: str | None = None,
) -> tuple[bool, str]:
    """零 argv 暴露、100% 走 `/usr/bin/security -i`（零 python3 跨程序钥匙串弹窗）、带代次原子分片（零 4096B 截断）且强制回读校验的 Keychain 写入：
    1) 全程仅调用 `/usr/bin/security -i`，彻底移除 python3 Security.framework 直写路径，杜绝第三方钥匙串弹窗与 python3 过度授权；
    2) 对 `agy-keep.*`/`shellkeep.*` 自有命名空间：短凭据一律封装为纯 ASCII `__sk_b64_v1__:`（零引号/反斜杠转义歧义）；
       超长凭据（16KB/20KB+）先写入新版本代次分片 `.__v<gen>p<idx>`，最后原子切换 Base64 清单并在回读通过后清理旧代次分片；
    3) 无条件执行单行 <= 4090 字节门禁与写后回读逐字节比对 `rb_val == secret_value`。
    """
    if _has_forbidden_header_chars(service) or _has_forbidden_header_chars(account):
        return False, "Keychain 服务名或账户名包含非法控制字符"

    esc_svc = service.replace("\\", "\\\\").replace('"', '\\"')
    esc_acc = account.replace("\\", "\\\\").replace('"', '\\"')
    is_own_svc = service.startswith(("agy-keep.", "shellkeep."))
    raw_bytes = secret_value.encode("utf-8")
    has_non_printable = (not secret_value) or any(ord(ch) < 0x20 or ord(ch) > 0x7E for ch in secret_value)

    prev_manifest: dict[str, Any] | None = None
    prev_thirdparty_ok = False
    prev_thirdparty_val = ""
    if is_own_svc:
        ok_old, val_old = _read_single_keychain_raw(service, account)
        # 读不到旧值就无法回滚或清理旧分片；此时尚未写入任何内容，直接中止最安全
        if _is_keychain_unavailable(ok_old, val_old):
            return False, f"写入前{val_old}，未改动任何凭据"
        if ok_old and val_old:
            prev_manifest = _parse_chunked_manifest(val_old)
    elif _allow_rollback:
        # 调用方刚读过旧值时直接复用（仅用于失败回滚），少一次慢速读取
        prev_thirdparty_ok, prev_thirdparty_val = (
            (True, known_previous) if known_previous else _read_keychain_secret(service, account)
        )
        if _is_keychain_unavailable(prev_thirdparty_ok, prev_thirdparty_val):
            return False, f"写入前{prev_thirdparty_val}，未改动任何凭据"

    stdin_lines: list[str] = []
    chunk_count = 0
    new_gen_tag = ""

    if is_own_svc:
        if len(raw_bytes) > 2500:
            b64_all = base64.b64encode(raw_bytes).decode("ascii")
            parts = [b64_all[i : i + 2800] for i in range(0, len(b64_all), 2800)]
            chunk_count = len(parts)
            new_gen_tag = f"{int(time.time() * 1000) & 0xFFFFFFFF:08x}{os.urandom(2).hex()}"
            for idx, ch_s in enumerate(parts):
                stdin_lines.append(
                    f'add-generic-password -U -s "{esc_svc}.__v{new_gen_tag}p{idx}" -a "{esc_acc}" -w "{ch_s}"'
                )
            manifest_raw = json.dumps(
                {
                    "__sk_chunked_v1__": True,
                    "v": new_gen_tag,
                    "n": chunk_count,
                    "sha256": hashlib.sha256(raw_bytes).hexdigest(),
                },
                separators=(",", ":"),
            ).encode("utf-8")
            manifest_b64 = "__sk_chunked_b64_v1__:" + base64.b64encode(manifest_raw).decode("ascii")
            stdin_lines.append(f'add-generic-password -U -s "{esc_svc}" -a "{esc_acc}" -w "{manifest_b64}"')
        else:
            b64_one = "__sk_b64_v1__:" + base64.b64encode(raw_bytes).decode("ascii")
            stdin_lines.append(f'add-generic-password -U -s "{esc_svc}" -a "{esc_acc}" -w "{b64_one}"')
    else:
        if has_non_printable:
            stdin_lines.append(f'add-generic-password -U -s "{esc_svc}" -a "{esc_acc}" -X {raw_bytes.hex()}')
        else:
            esc_sec = secret_value.replace("\\", "\\\\").replace('"', '\\"')
            stdin_lines.append(f'add-generic-password -U -s "{esc_svc}" -a "{esc_acc}" -w "{esc_sec}"')
        if len(stdin_lines[0].encode("utf-8")) > 4085:
            return (
                False,
                "目标第三方钥匙串条目（可能携带过多 MCP 插件凭据）超过 4KB 安全写入上限，为避免截断或弹出系统授权框已中止切号，请先精简 MCP 授权后重试",
            )

    for ln_chk in stdin_lines:
        if len(ln_chk.encode("utf-8")) > 4090:
            return False, "Keychain 写入指令超过安全行缓冲上限，已拒绝截断写入"

    try:
        proc = subprocess.run(
            [_security_binary(), "-i"],
            input="\n".join(stdin_lines) + "\n",
            capture_output=True,
            text=True,
            timeout=KEYCHAIN_WRITE_TIMEOUT_SEC + 20 * chunk_count,  # 慢钥匙串每写一段约 7 秒
            cwd=_safe_subprocess_cwd(),
            check=False,
        )
    except subprocess.TimeoutExpired:
        # 超时前可能已写入部分新分片；旧清单仍有效，清掉无主分片，避免反复重试把钥匙串越堆越慢
        if new_gen_tag:
            _cleanup_manifest_chunks(service, account, {"v": new_gen_tag, "n": chunk_count})
        return False, "写入 macOS 钥匙串超时（请检查钥匙串是否处于锁定弹窗状态）"
    except Exception:
        return False, "调用 macOS 钥匙串写入接口失败"
    if proc.returncode != 0:
        if new_gen_tag:
            _cleanup_manifest_chunks(service, account, {"v": new_gen_tag, "n": chunk_count})
        return False, "写入 macOS 钥匙串失败（请检查钥匙串访问权限）"

    rb_ok, rb_val = _read_keychain_secret(service, account)
    if not rb_ok:
        if (not is_own_svc) and _allow_rollback and prev_thirdparty_ok and prev_thirdparty_val != secret_value:
            _write_keychain_secret(service, account, prev_thirdparty_val, _allow_rollback=False)
        return False, f"钥匙串写入后回读校验未通过（{rb_val}）"
    if rb_val != secret_value:
        if (not is_own_svc) and _allow_rollback and prev_thirdparty_ok and prev_thirdparty_val != secret_value:
            _write_keychain_secret(service, account, prev_thirdparty_val, _allow_rollback=False)
        return False, "钥匙串写入后回读一致性校验不匹配，已拒绝确认"
    if prev_manifest is not None and str(prev_manifest.get("v") or "") != new_gen_tag:
        _cleanup_manifest_chunks(service, account, prev_manifest)
    return True, "ok"


def _delete_keychain_secret(service: str, account: str) -> None:
    if service.startswith(("agy-keep.", "shellkeep.")):
        ok_old, val_old = _read_single_keychain_raw(service, account)
        if ok_old and val_old:
            _cleanup_manifest_chunks(service, account, _parse_chunked_manifest(val_old))
    _delete_single_keychain_item(service, account)


def _format_duration_window_name(window_seconds: int | float | None, fallback: str) -> str:
    if not isinstance(window_seconds, (int, float)) or window_seconds <= 0:
        return fallback
    sec = int(round(float(window_seconds)))
    if 17400 <= sec <= 18600:
        return "5 hours"
    if 600000 <= sec <= 610000:
        return "7 days"
    if 2500000 <= sec <= 2700000:
        return "Monthly"
    if sec % 86400 == 0:
        d = sec // 86400
        return f"{d} days" if d > 1 else "1 day"
    if sec % 3600 == 0:
        h = sec // 3600
        return f"{h} hours" if h > 1 else "1 hour"
    m = max(1, sec // 60)
    return f"{m} mins"


def _epoch_or_iso_to_iso(val: Any) -> str | None:
    if isinstance(val, (int, float)) and val > 0:
        ts = float(val) / 1000.0 if float(val) > 1e12 else float(val)
        try:
            return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat()
        except Exception:
            return None
    if isinstance(val, str) and val.strip():
        s = val.strip()
        if s.isdigit():
            return _epoch_or_iso_to_iso(int(s))
        return s
    return None


def _parse_codex_wham_usage(data: dict[str, Any]) -> tuple[list[dict[str, Any]], str]:
    plan_lbl = _format_codex_plan_label(str(data.get("plan_type") or data.get("planType") or ""))
    rl = data.get("rate_limit") if isinstance(data.get("rate_limit"), dict) else data.get("rateLimits")
    if not isinstance(rl, dict):
        return [], plan_lbl
    windows: list[dict[str, Any]] = []
    for key_pair, default_lbl in ((("primary_window", "primary"), "5 hours"), (("secondary_window", "secondary"), "7 days")):
        wobj = None
        for k in key_pair:
            if isinstance(rl.get(k), dict):
                wobj = rl[k]
                break
        if not isinstance(wobj, dict):
            continue
        used_raw = wobj.get("used_percent") if wobj.get("used_percent") is not None else wobj.get("usedPercent")
        rem_raw = wobj.get("remaining_percent")
        if isinstance(rem_raw, (int, float)):
            rem = max(0.0, min(100.0, float(rem_raw)))
            used = max(0.0, 100.0 - rem)
        elif isinstance(used_raw, (int, float)):
            used = max(0.0, min(100.0, float(used_raw)))
            rem = max(0.0, 100.0 - used)
        else:
            continue
        dur_sec = wobj.get("limit_window_seconds")
        if dur_sec is None and isinstance(wobj.get("windowDurationMins"), (int, float)):
            dur_sec = float(wobj["windowDurationMins"]) * 60.0
        w_name = _format_duration_window_name(dur_sec, default_lbl)
        reset_val = wobj.get("reset_at") if wobj.get("reset_at") is not None else wobj.get("resetsAt")
        if reset_val is None and isinstance(wobj.get("reset_after_seconds"), (int, float)):
            reset_val = time.time() + float(wobj["reset_after_seconds"])
        windows.append(
            {
                "name": w_name,
                "remaining": round(rem, 4),
                "used": round(used, 4),
                "resetsAt": _epoch_or_iso_to_iso(reset_val),
            }
        )
    return windows, plan_lbl


def _query_codex_usage_from_secret(
    raw_secret: str,
    *,
    allow_refresh: bool,
) -> tuple[list[dict[str, Any]], str, str, bool, str]:
    """独立读取 Codex 槽位实时额度（仅在唯一托管的非激活槽位上执行单次 OAuth refresh_token 续期）：
    返回 `(windows, rotated_secret_or_empty, detected_plan, is_lapsed, err_msg)`。
    """
    try:
        auth_obj = json.loads(raw_secret)
    except Exception:
        return [], "", "", False, "Codex 凭据 JSON 格式损坏，请重新录入"
    if not isinstance(auth_obj, dict):
        return [], "", "", False, "Codex 凭据格式无效"
    toks = auth_obj.get("tokens")
    if not isinstance(toks, dict) or not str(toks.get("access_token") or "").strip():
        if auth_obj.get("OPENAI_API_KEY"):
            return [], "", "API Key", False, "API Key 登录模式无 ChatGPT 订阅窗口配额"
        return [], "", "", True, "Codex OAuth 令牌缺失，请重新登录"

    _, jwt_aid, jwt_plan = _extract_codex_jwt_meta(raw_secret)
    access_tok = str(toks.get("access_token") or "").strip()
    refresh_tok = str(toks.get("refresh_token") or "").strip()
    account_id = str(toks.get("account_id") or jwt_aid or "").strip()
    rotated_secret = ""

    def _call_wham(at: str, aid: str) -> tuple[int, dict[str, Any], str]:
        hdrs = {
            "Authorization": f"Bearer {at}",
            "Accept": "application/json",
            "User-Agent": "codex-cli/0.118.0",
        }
        if aid:
            hdrs["ChatGPT-Account-Id"] = aid
        c_st, c_json, _, c_err = _secure_https_json(CODEX_WHAM_USAGE_URL, method="GET", headers=hdrs, timeout_sec=10.0)
        return c_st, c_json, c_err

    status_code, data_json, tr_err = _call_wham(access_tok, account_id)
    if status_code == 401 and allow_refresh and refresh_tok:
        ref_body = json.dumps(
            {
                "client_id": CODEX_OAUTH_CLIENT_ID,
                "grant_type": "refresh_token",
                "refresh_token": refresh_tok,
            },
            separators=(",", ":"),
        ).encode("utf-8")
        r_st, r_json, _, _ = _secure_https_json(
            CODEX_OAUTH_TOKEN_URL,
            method="POST",
            headers={"Content-Type": "application/json", "Accept": "application/json", "User-Agent": "codex-cli/0.118.0"},
            body_bytes=ref_body,
            timeout_sec=10.0,
            idempotent=False,
        )
        new_at = str(r_json.get("access_token") or "").strip()
        if r_st == 200 and new_at:
            new_toks = dict(toks)
            new_toks["access_token"] = new_at
            if r_json.get("refresh_token"):
                new_toks["refresh_token"] = str(r_json["refresh_token"]).strip()
            if r_json.get("id_token"):
                new_toks["id_token"] = str(r_json["id_token"]).strip()
            new_auth = dict(auth_obj)
            new_auth["tokens"] = new_toks
            new_auth["last_refresh"] = datetime.now(timezone.utc).isoformat()
            rotated_secret = json.dumps(new_auth, ensure_ascii=False, separators=(",", ":"))
            _, new_aid, new_jwt_plan = _extract_codex_jwt_meta(rotated_secret)
            if new_jwt_plan:
                jwt_plan = new_jwt_plan
            status_code, data_json, tr_err = _call_wham(new_at, account_id or new_aid)
        elif r_st == 429:
            return [], rotated_secret, jwt_plan, False, "[RATE_LIMITED] Codex OAuth 续期接口触发限流，稍后自动重试"
        elif r_st in (400, 401, 403):
            err_obj = r_json.get("error")
            err_code = str(err_obj.get("code") if isinstance(err_obj, dict) else (err_obj or "")).lower()
            if any(
                k in err_code
                for k in ("invalid_grant", "token_revoked", "refresh_token_expired", "refresh_token_reused", "refresh_token_invalidated")
            ) or r_st in (401, 403):
                return [], rotated_secret, jwt_plan, True, "Codex 登录令牌已过期或被吊销，请重新登录该账号"
            return [], rotated_secret, jwt_plan, False, "Codex 令牌续期暂被拒绝，请稍后重试"
        else:
            return [], rotated_secret, jwt_plan, False, "Codex 令牌续期网络超时或中断，稍后自动重试"

    if status_code == 200:
        wins, wham_plan = _parse_codex_wham_usage(data_json)
        eff_plan = wham_plan or jwt_plan
        if wins:
            return wins, rotated_secret, eff_plan, False, ""
        return [], rotated_secret, eff_plan, False, "Codex 额度接口未返回可用配额窗口"
    if status_code == 429:
        return [], rotated_secret, jwt_plan, False, "[RATE_LIMITED] Codex 额度接口触发限流，稍后自动重试"
    if status_code == 401:
        err_obj = data_json.get("error")
        err_code = str(err_obj.get("code") if isinstance(err_obj, dict) else "").lower()
        if not allow_refresh and refresh_tok and "revoked" not in err_code:
            return [], rotated_secret, jwt_plan, False, "[CO_MANAGED] 当前活跃/共管 Codex 令牌待官方 CLI 自动续期后再读取"
        return [], rotated_secret, jwt_plan, True, "Codex 登录已过期或令牌失效，请重新登录该账号"
    if status_code == 403:
        return [], rotated_secret, jwt_plan, False, "该 Codex 账号无订阅配额读取权限"
    return [], rotated_secret, jwt_plan, False, tr_err or f"读取 Codex 额度失败（HTTP {status_code or '网络异常'}）"


def _refresh_claude_secret_once(
    raw_secret: str,
) -> tuple[bool, str, str, str, bool, str]:
    """对非激活独立 Claude 槽位执行单次非幂等 OAuth `refresh_token` 旋转续期：
    返回 `(ok, rotated_secret, new_access_token, refreshed_plan_lbl, is_lapsed, err_msg)`。
    """
    oauth, full_obj, plan_lbl = _extract_claude_oauth_meta(raw_secret)
    access_tok = str(oauth.get("accessToken") or "").strip()
    refresh_tok = str(oauth.get("refreshToken") or "").strip()
    if not refresh_tok:
        return False, "", access_tok, plan_lbl, True, "Claude OAuth 刷新令牌缺失，请重新登录"
    json_payload = json.dumps(
        {
            "grant_type": "refresh_token",
            "refresh_token": refresh_tok,
            "client_id": CLAUDE_OAUTH_CLIENT_ID,
        },
        separators=(",", ":"),
    ).encode("utf-8")
    r_st, r_json, _, _ = _secure_https_json(
        CLAUDE_OAUTH_TOKEN_URL,
        method="POST",
        headers={"Content-Type": "application/json", "Accept": "application/json", "User-Agent": "claude-code/2.1.0"},
        body_bytes=json_payload,
        timeout_sec=10.0,
        idempotent=False,
    )
    if r_st == 415 and not r_json.get("access_token"):
        form_payload = urllib.parse.urlencode(
            {
                "grant_type": "refresh_token",
                "refresh_token": refresh_tok,
                "client_id": CLAUDE_OAUTH_CLIENT_ID,
            }
        ).encode("utf-8")
        r_st, r_json, _, _ = _secure_https_json(
            CLAUDE_OAUTH_TOKEN_URL,
            method="POST",
            headers={"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json", "User-Agent": "claude-code/2.1.0"},
            body_bytes=form_payload,
            timeout_sec=10.0,
            idempotent=False,
        )
    new_at = str(r_json.get("access_token") or r_json.get("accessToken") or "").strip()
    if r_st == 200 and new_at:
        new_oauth = dict(oauth)
        new_oauth["accessToken"] = new_at
        if r_json.get("refresh_token") or r_json.get("refreshToken"):
            new_oauth["refreshToken"] = str(r_json.get("refresh_token") or r_json.get("refreshToken")).strip()
        exp_in = r_json.get("expires_in")
        if isinstance(exp_in, (int, float)) and exp_in > 0:
            new_oauth["expiresAt"] = int((time.time() + float(exp_in)) * 1000)
        for meta_k in ("subscriptionType", "rateLimitTier", "scopes"):
            if r_json.get(meta_k) is not None:
                new_oauth[meta_k] = r_json[meta_k]
        new_full = dict(full_obj) if isinstance(full_obj, dict) and "claudeAiOauth" in full_obj else {"claudeAiOauth": new_oauth}
        if "claudeAiOauth" in new_full:
            new_full["claudeAiOauth"] = new_oauth
        new_full.pop("mcpOAuth", None)
        rotated_secret = json.dumps(new_full, ensure_ascii=False, separators=(",", ":"))
        _, _, refreshed_plan = _extract_claude_oauth_meta(rotated_secret)
        return True, rotated_secret, new_at, (refreshed_plan or plan_lbl), False, ""
    if r_st == 429:
        return False, "", access_tok, plan_lbl, False, "[RATE_LIMITED] Claude OAuth 续期接口触发限流，稍后自动重试"
    err_obj = r_json.get("error")
    err_code = str(err_obj.get("type") if isinstance(err_obj, dict) else (err_obj or "")).lower()
    if r_st in (400, 401, 403) and ("invalid_grant" in err_code or r_st == 401):
        return False, "", access_tok, plan_lbl, True, "Claude 登录已过期或刷新令牌失效，请重新登录该账号"
    return False, "", access_tok, plan_lbl, False, "Claude 令牌续期网络超时或暂未成功，稍后重试"


def _resolve_slot_secret_with_recovery(
    agent: str,
    slot_user: str,
    slot_meta: dict[str, Any] | None = None,
    *,
    allow_rotate_recovery: bool = False,
) -> tuple[bool, str, str, str, str]:
    """统一读取本地槽位凭据并优先核验晋升恢复区 `agy-keep.recovery.<ag>.*`（所有查额与切号入口唯一收敛实现）：
    - 只要恢复区存在条目且未被明确证伪（`verdict != "different"`），绝不回退使用槽位内可能已作废的旧 `refresh_token`（杜绝重放触发令牌族连坐吊销）；
    - 当 Claude 恢复区条目的 8h `accessToken` 已过期导致资料接口无法核验（`unknown`）且允许续期时，先对恢复区令牌执行单次续期并**立即写回恢复区落盘**（杜绝后续限流/断网丢失新令牌），再用新 `accessToken` 核验身份晋升入槽；
    返回 `(ok, resolved_secret_or_err_msg, promoted_fp, claude_uid, claude_org)`。
    """
    ag = normalize_agent_id(agent)
    slot_svc = _slot_keychain_service(slot_user, ag)
    ok_slot, slot_raw = _read_keychain_secret(slot_svc, slot_user)
    if _is_keychain_unavailable(ok_slot, slot_raw):
        return False, f"[BUSY] {_keychain_unavailable_message(slot_user, slot_raw)}", "", "", ""
    if ag not in ("codex", "claude"):
        if not ok_slot or not slot_raw:
            return False, (slot_raw or "未找到 Keychain 凭据"), "", "", ""
        return True, slot_raw, "", "", ""

    rec_svc = _recovery_keychain_service(ag, slot_user)
    ok_rec, rec_raw = _read_keychain_secret(rec_svc, slot_user)
    if not ok_rec or not rec_raw:
        if not ok_rec and rec_raw and "未找到" not in rec_raw and "not found" not in rec_raw.lower():
            return False, f"[BUSY] 读取恢复区钥匙串异常（{rec_raw}），为保护令牌链已跳过回退旧凭据，稍后重试", "", "", ""
        if not ok_slot or not slot_raw:
            return False, (slot_raw or "未找到 Keychain 凭据"), "", "", ""
        return True, slot_raw, "", "", ""

    if ok_slot and slot_raw and rec_raw == slot_raw:
        _delete_keychain_secret(rec_svc, slot_user)
        return True, slot_raw, "", "", ""

    def _promote_to_slot(new_sec: str, cl_uid: str = "", cl_org: str = "") -> tuple[bool, str, str, str, str]:
        wb_ok, wb_err = _write_keychain_secret(slot_svc, slot_user, new_sec)
        if not wb_ok:
            return (
                False,
                f"从恢复区晋升保存账号 {slot_user} 最新令牌至 Keychain 失败（{wb_err}），新令牌仍安全保留在恢复区",
                "",
                "",
                "",
            )
        _delete_keychain_secret(rec_svc, slot_user)
        new_fp = _credential_stable_fingerprint(ag, new_sec)
        target_low = slot_user.strip().lower()

        def _sync_slot_meta(cfg_m: dict[str, Any]) -> None:
            for s_item in cfg_m.get("standalone_slots") or []:
                if (
                    normalize_agent_id(s_item.get("cli_agent") or "agy") == ag
                    and str(s_item.get("user") or "").strip().lower() == target_low
                ):
                    s_item["cred_fingerprint"] = new_fp
                    if cl_uid:
                        s_item["claude_account_uuid"] = cl_uid
                    if cl_org:
                        s_item["claude_org_uuid"] = cl_org

        ui_config.update_ui_config_atomic(_sync_slot_meta)
        return True, new_sec, new_fp, cl_uid, cl_org

    if ag == "codex":
        if ok_slot and slot_raw:
            same_cx = _is_same_codex_account_identity(rec_raw, slot_raw, slot_user=slot_user)
        else:
            r_em, _, _ = _extract_codex_jwt_meta(rec_raw)
            same_cx = bool(r_em and r_em.lower() == slot_user.strip().lower())
        if not same_cx:
            return False, f"账号 {slot_user} 恢复区暂存凭据与槽位身份不一致，已中止回退旧令牌，请核对登录态", "", "", ""
        return _promote_to_slot(rec_raw)

    # Claude 恢复区核验与过期 accessToken 先续期后核验路径
    base_slot_raw = slot_raw if (ok_slot and slot_raw) else rec_raw
    prof_st_box = [0]
    verdict, _em1, r_uid1, r_org1 = _verify_claude_live_matches_slot(
        rec_raw,
        base_slot_raw,
        slot_user=slot_user,
        slot_meta=slot_meta,
        allow_network=True,
        profile_status_out=prof_st_box,
    )
    if verdict == "same" and (ok_slot and slot_raw):
        return _promote_to_slot(rec_raw, r_uid1, r_org1)
    if verdict == "different":
        return False, f"账号 {slot_user} 恢复区暂存令牌经核验属于其他 Claude 账号，为保护令牌链已中止自动覆盖，请重新核对登录", "", "", ""

    # verdict == "unknown"：严禁回退重放槽位旧 RT！仅当资料接口明确返回 401（恢复区 8h accessToken 已过期）且允许续期时才续期恢复区令牌；离线/限流时原样保留恢复区令牌！
    if prof_st_box[0] == 429:
        return False, "[RATE_LIMITED] 恢复区令牌核验接口触发限流，稍后自动重试", "", "", ""
    if not allow_rotate_recovery or prof_st_box[0] != 401:
        return False, "[BUSY] 账号恢复区存在待联网核验的新令牌，请恢复网络后重试（已拒绝使用过期旧凭据）", "", "", ""

    rot_ok, new_rec_sec, _new_at, _new_plan, rot_lapsed, rot_err = _refresh_claude_secret_once(rec_raw)
    if not rot_ok or not new_rec_sec:
        if rot_lapsed:
            return False, (rot_err or f"账号 {slot_user} 恢复区刷新令牌已过期或失效，请重新登录该账号"), "", "", ""
        return False, (rot_err or "[BUSY] 恢复区令牌暂无法联网续期核验，稍后自动重试"), "", "", ""

    # 一旦拿到旋转后的唯一有效新令牌，第一时间写回恢复区落盘，确保即使后续接口限流/断网也 100% 不丢失！
    rec_wb_ok, rec_wb_err = _write_keychain_secret(rec_svc, slot_user, new_rec_sec)
    if not rec_wb_ok:
        return False, f"保存恢复区续期后的 Claude 新令牌失败（{rec_wb_err}），请检查钥匙串状态", "", "", ""

    verdict2, _em2, r_uid2, r_org2 = _verify_claude_live_matches_slot(
        new_rec_sec,
        base_slot_raw,
        slot_user=slot_user,
        slot_meta=slot_meta,
        allow_network=True,
    )
    if verdict2 == "same":
        return _promote_to_slot(new_rec_sec, r_uid2, r_org2)
    if verdict2 == "different":
        return False, f"账号 {slot_user} 恢复区续期令牌经核验属于其他 Claude 账号（新令牌已保留在恢复区），已中止覆盖槽位", "", "", ""
    return False, "[RATE_LIMITED] 恢复区令牌已完成续期并安全落盘，待资料接口恢复后自动核验晋升", "", "", ""


def _query_claude_usage_from_secret(
    raw_secret: str,
    *,
    allow_refresh: bool,
) -> tuple[list[dict[str, Any]], str, str, bool, str]:
    """独立读取 Claude Code 槽位实时额度（零 `claude -p /usage` 子进程、零 TCC 风险）：
    返回 `(windows, rotated_secret_or_empty, detected_plan, is_lapsed, err_msg)`。
    """
    oauth, _full_obj, plan_lbl = _extract_claude_oauth_meta(raw_secret)
    access_tok = str(oauth.get("accessToken") or "").strip()
    refresh_tok = str(oauth.get("refreshToken") or "").strip()
    if not access_tok:
        return [], "", plan_lbl, True, "Claude OAuth 令牌缺失，请重新登录"

    expires_at_ms = oauth.get("expiresAt")
    is_near_expiry = False
    if isinstance(expires_at_ms, (int, float)) and expires_at_ms > 0:
        exp_sec = float(expires_at_ms) / 1000.0 if float(expires_at_ms) > 1e11 else float(expires_at_ms)
        is_near_expiry = (exp_sec - time.time()) < 60.0

    rotated_secret = ""
    refresh_attempted = False

    def _try_refresh_claude() -> tuple[bool, str, bool, str]:
        nonlocal rotated_secret, plan_lbl, refresh_attempted
        if not allow_refresh or not refresh_tok or refresh_attempted:
            return False, access_tok, False, ""
        refresh_attempted = True
        r_ok, rot_s, new_at, new_plan, is_lap, r_err = _refresh_claude_secret_once(raw_secret)
        if r_ok and rot_s:
            rotated_secret = rot_s
            if new_plan:
                plan_lbl = new_plan
            return True, new_at, False, ""
        return False, access_tok, is_lap, r_err

    cur_at = access_tok
    if is_near_expiry and allow_refresh and refresh_tok:
        ref_ok_pre, cur_at, lapsed_now, err_now = _try_refresh_claude()
        if lapsed_now or (not ref_ok_pre and err_now):
            return [], rotated_secret, plan_lbl, lapsed_now, err_now

    def _call_usage(at: str) -> tuple[int, dict[str, Any], str]:
        st, js, _, err = _secure_https_json(
            CLAUDE_OAUTH_USAGE_URL,
            method="GET",
            headers={
                "Authorization": f"Bearer {at}",
                "anthropic-beta": "oauth-2025-04-20",
                "Accept": "application/json",
                "User-Agent": "claude-code/2.1.0",
            },
            timeout_sec=10.0,
        )
        return st, js, err

    u_st, u_json, u_err = _call_usage(cur_at)
    if u_st == 401 and allow_refresh and refresh_tok and not refresh_attempted and not rotated_secret:
        ref_ok, cur_at2, lapsed_now2, err_now2 = _try_refresh_claude()
        if lapsed_now2 or not ref_ok:
            return [], rotated_secret, plan_lbl, lapsed_now2, (err_now2 or "Claude 令牌续期未完成，稍后重试")
        u_st, u_json, u_err = _call_usage(cur_at2)

    if u_st == 200:
        windows: list[dict[str, Any]] = []
        bucket_defs = (
            ("five_hour", "5 hours"),
            ("seven_day", "7 days"),
            ("seven_day_opus", "7 days · Opus"),
            ("seven_day_sonnet", "7 days · Sonnet"),
        )
        for b_key, b_label in bucket_defs:
            b_obj = u_json.get(b_key)
            if not isinstance(b_obj, dict):
                continue
            util = b_obj.get("utilization_precise")
            if not isinstance(util, (int, float)):
                util = b_obj.get("utilization")
            if not isinstance(util, (int, float)):
                continue
            used = max(0.0, min(100.0, float(util)))
            rem = max(0.0, min(100.0, 100.0 - used))
            windows.append(
                {
                    "name": b_label,
                    "remaining": round(rem, 4),
                    "used": round(used, 4),
                    "resetsAt": _epoch_or_iso_to_iso(b_obj.get("resets_at")),
                }
            )
        if windows:
            return windows, rotated_secret, plan_lbl, False, ""
        return [], rotated_secret, plan_lbl, False, "Claude 额度接口未返回配额窗口"
    if u_st == 429:
        return [], rotated_secret, plan_lbl, False, "[RATE_LIMITED] Claude 额度接口触发限流，稍后自动重试"
    if u_st == 403:
        return [], rotated_secret, plan_lbl, False, "该 Claude 凭据权限受限（如长期受限令牌），不支持读取订阅配额窗口"
    if u_st == 401:
        if not allow_refresh and refresh_tok:
            return [], rotated_secret, plan_lbl, False, "[CO_MANAGED] 当前活跃/共管 Claude 令牌待官方 CLI 自动续期后再读取"
        return [], rotated_secret, plan_lbl, True, "Claude 登录已过期，请重新登录该账号"
    return [], rotated_secret, plan_lbl, False, u_err or "读取 Claude 额度暂未成功，请稍后重试"


def _query_copilot_usage_from_token(
    raw_secret: str,
) -> tuple[list[dict[str, Any]], str, str, bool, str]:
    """独立读取 GitHub Copilot 槽位实时月度配额与账号信息：
    返回 `(windows, github_login, detected_plan, is_lapsed, err_msg)`。
    """
    tok = _decode_raw_copilot_token(raw_secret)
    if not tok:
        return [], "", "", True, "GitHub Copilot 令牌为空，请重新导入"
    fmt_ok, fmt_err = _validate_copilot_token_format(tok)
    if not fmt_ok:
        return [], "", "", False, fmt_err

    auth_scheme = f"Bearer {tok}" if tok.startswith("github_pat_") else f"token {tok}"
    st, data, rh, tr_err = _secure_https_json(
        COPILOT_INTERNAL_USER_URL,
        method="GET",
        headers={
            "Authorization": auth_scheme,
            "Accept": "application/json",
            "Editor-Version": "vscode/1.96.0",
            "Editor-Plugin-Version": "copilot-chat/0.24.0",
            "User-Agent": "GitHubCopilotChat/0.24.0",
        },
        timeout_sec=10.0,
    )
    if st == 200:
        login = str(data.get("login") or "").strip()
        plan_lbl = _format_copilot_plan_label(str(data.get("copilot_plan") or ""), str(data.get("access_type_sku") or ""))
        reset_iso = _epoch_or_iso_to_iso(data.get("quota_reset_date_utc") or data.get("quota_reset_date"))
        snaps = data.get("quota_snapshots")
        windows: list[dict[str, Any]] = []
        unlimited_found = False
        if isinstance(snaps, dict):
            for s_key, s_title in (
                ("premium_interactions", "Premium · Monthly"),
                ("chat", "Chat · Monthly"),
                ("completions", "Completions · Monthly"),
            ):
                b = snaps.get(s_key)
                if not isinstance(b, dict):
                    continue
                is_unlim = bool(b.get("unlimited"))
                has_q = bool(b.get("has_quota")) or (isinstance(b.get("entitlement"), (int, float)) and float(b["entitlement"]) > 0)
                if is_unlim:
                    unlimited_found = True
                    continue
                if not has_q:
                    continue
                pct = b.get("percent_remaining")
                if not isinstance(pct, (int, float)):
                    ent = b.get("entitlement")
                    rem_cnt = b.get("remaining") if b.get("remaining") is not None else b.get("quota_remaining")
                    if isinstance(ent, (int, float)) and float(ent) > 0 and isinstance(rem_cnt, (int, float)):
                        pct = (float(rem_cnt) / float(ent)) * 100.0
                if not isinstance(pct, (int, float)):
                    continue
                rem_pct = max(0.0, min(100.0, float(pct)))
                b_reset = _epoch_or_iso_to_iso(b.get("quota_reset_at")) or reset_iso
                windows.append(
                    {
                        "name": s_title,
                        "pool": "GitHub Copilot",
                        "remaining": round(rem_pct, 4),
                        "used": round(max(0.0, 100.0 - rem_pct), 4),
                        "resetsAt": b_reset,
                    }
                )
        if not windows and unlimited_found:
            windows.append(
                {
                    "name": "Copilot · Monthly",
                    "pool": "GitHub Copilot",
                    "remaining": 100.0,
                    "used": 0.0,
                    "resetsAt": reset_iso,
                    "unlimited": True,
                }
            )
        if not login:
            st_u, d_u, _, _ = _secure_https_json(
                GITHUB_USER_URL,
                method="GET",
                headers={"Authorization": auth_scheme, "Accept": "application/vnd.github+json", "User-Agent": "ShellKeep/0.2"},
                timeout_sec=6.0,
            )
            if st_u == 200 and d_u.get("login"):
                login = str(d_u["login"]).strip()
        if windows:
            return windows, login, plan_lbl, False, ""
        return [], login, plan_lbl, False, "该 GitHub 账号未返回可用 Copilot 配额窗口"
    if st == 429 or (st == 403 and (rh.get("x-ratelimit-remaining") == "0" or rh.get("retry-after"))):
        return [], "", "", False, "[RATE_LIMITED] GitHub 接口触发限流，稍后自动重试"
    if st == 401:
        return [], "", "", True, "GitHub 登录令牌已过期或无效，请重新导入"
    if st in (403, 404):
        return [], "", "", False, "该 GitHub 账号未开通 Copilot 订阅或该 Token 无配额读取权限"
    return [], "", "", False, tr_err or "读取 GitHub Copilot 额度暂未成功，请稍后重试"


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
    _RECENT_USAGE_IDENTITY: str = ""
    _RECENT_USAGE_RESULT: tuple[list[dict[str, Any]], str] = ([], "")
    _DEFAULT_QUOTA_LOCK = threading.Lock()
    _DEFAULT_LIVE_QUOTA_CACHE: dict[str, dict[str, Any]] = {}

    @classmethod
    def invalidate_recent_usage_cache(cls) -> None:
        cls._RECENT_USAGE_AT = 0.0
        cls._RECENT_USAGE_IDENTITY = ""
        cls._RECENT_USAGE_RESULT = ([], "")
        with cls._DEFAULT_QUOTA_LOCK:
            cls._DEFAULT_LIVE_QUOTA_CACHE.clear()

    @staticmethod
    def _current_live_agy_identity() -> str:
        """优先直接读取本地 OAuth 文件计算实时 AGY 指纹（零子进程、零钥匙串访问）；仅在文件不存在时回退读取钥匙串。"""
        u_oauth_path, cli_u_flag, home_u_flag = _agy_unified_paths()
        unified_on = home_u_flag.exists() or cli_u_flag.exists()
        order = (u_oauth_path, AGY_OAUTH_TOKEN_FILE) if unified_on else (AGY_OAUTH_TOKEN_FILE, u_oauth_path)
        for p_f in order:
            try:
                if p_f.is_file():
                    raw_f = p_f.read_text(encoding="utf-8").strip()
                    if raw_f:
                        return _agy_credential_fingerprint(raw_f)
            except OSError:
                pass
        ok_live, live_sec = _read_live_credential("agy")
        if not ok_live or not live_sec:
            return ""
        return _agy_credential_fingerprint(live_sec)

    @staticmethod
    def _current_live_non_interactive_fp(ag: str) -> str:
        """无弹窗读取当前激活账号的稳定指纹（仅读本地文件或 ShellKeep 自有 Keychain，绝不读第三方 Keychain 内容）。"""
        if ag == "agy":
            return NativeProvider._current_live_agy_identity()
        if ag == "codex" and CODEX_AUTH_FILE.is_file():
            try:
                raw_cx = CODEX_AUTH_FILE.read_text(encoding="utf-8").strip()
                return _credential_stable_fingerprint("codex", raw_cx) if raw_cx else ""
            except OSError:
                return ""
        if ag == "copilot":
            ok_c, tok_c = _discover_local_copilot_token(interactive_user_action=False)
            return _credential_stable_fingerprint("copilot", tok_c) if (ok_c and tok_c) else ""
        if ag == "claude":
            c_em, c_uid, c_org = _read_local_claude_config_oauth_account()
            if c_uid or c_em:
                return hashlib.sha256(f"claude:{c_uid}:{c_org}:{c_em}".encode("utf-8")).hexdigest()[:16]
        return ""

    def __init__(self) -> None:
        pass

    def _query_current_usage(
        self,
        allow_recent: bool = False,
        home_dir: Path | None = None,
        timeout_sec: float | None = None,
    ) -> tuple[list[dict[str, Any]], str]:
        cur_ident = ""
        if home_dir is None:
            cur_ident = self._current_live_agy_identity()
            if (
                allow_recent
                and NativeProvider._RECENT_USAGE_AT > 0
                and (time.monotonic() - NativeProvider._RECENT_USAGE_AT) < 3.0
                and cur_ident
                and cur_ident == NativeProvider._RECENT_USAGE_IDENTITY
            ):
                return NativeProvider._RECENT_USAGE_RESULT

        # 当 home_dir 为 None（活跃账号查额）且本机存在 OAuth 令牌文件时，优先在 0 会话空隔离目录中运行 `agy usage`：
        # 跳过本机数千条历史会话索引、SQLite 锁竞争与 MCP 插件加载，平均提速 ~3 秒且不打扰正在运行的 agy 终端。
        ephemeral_fast_home: Path | None = None
        if home_dir is None:
            try:
                live_cli_dir = Path.home() / ".gemini" / "antigravity-cli"
                tok_candidates = [
                    fn for fn in ("antigravity-oauth-token-unified", "antigravity-oauth-token")
                    if (live_cli_dir / fn).is_file()
                ]
                if tok_candidates:
                    ephemeral_fast_home = make_private_temp_dir("shellkeep-agy-fast-")
                    fast_cli_dir = ephemeral_fast_home / ".gemini" / "antigravity-cli"
                    fast_cli_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
                    for fn in tok_candidates:
                        shutil.copy2(live_cli_dir / fn, fast_cli_dir / fn)
                        os.chmod(fast_cli_dir / fn, 0o600)
                    uni_marker = Path.home() / ".gemini" / "antigravity-unified-session"
                    if uni_marker.is_file():
                        shutil.copy2(uni_marker, ephemeral_fast_home / ".gemini" / "antigravity-unified-session")
                        os.chmod(ephemeral_fast_home / ".gemini" / "antigravity-unified-session", 0o600)
            except Exception:
                if ephemeral_fast_home is not None:
                    cleanup_private_temp_dir(ephemeral_fast_home)
                    ephemeral_fast_home = None

        run_home = home_dir if home_dir is not None else ephemeral_fast_home

        def _exec_agy_usage(args_tail: list[str]) -> tuple[int, str, str, bool]:
            p_local: subprocess.Popen[str] | None = None
            try:
                agy_bin = engine.resolve_agy_binary()
                env = _isolated_agy_env(run_home) if run_home is not None else None
                safe_cwd = str(run_home) if run_home is not None else _safe_subprocess_cwd()
                p_local = subprocess.Popen(
                    [agy_bin, "usage", *args_tail],
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    env=env,
                    cwd=safe_cwd,
                    start_new_session=True,
                    close_fds=True,
                )
                with _ACTIVE_NATIVE_LOCK:
                    _ACTIVE_NATIVE_PROCS.add(p_local)
                eff_timeout = timeout_sec if timeout_sec is not None else (25 if home_dir is not None else 20)
                try:
                    o_s, e_s = p_local.communicate(timeout=eff_timeout)
                    return int(p_local.returncode or 0), (o_s or ""), (e_s or ""), False
                except subprocess.TimeoutExpired:
                    _terminate_native_pgrp_safely(p_local, grace_sec=0.4)
                    return -1, "", "", True
            finally:
                if p_local is not None:
                    with _ACTIVE_NATIVE_LOCK:
                        _ACTIVE_NATIVE_PROCS.discard(p_local)
                    for pipe_obj in (p_local.stdout, p_local.stderr, p_local.stdin):
                        if pipe_obj is not None:
                            try:
                                pipe_obj.close()
                            except Exception:
                                pass

        try:
            rc, out_s, err_s, timed_out = _exec_agy_usage(["--json"])
            if timed_out:
                return [], "[TIMEOUT] 读取 agy usage 超时，可稍后点击刷新重试。"
            wins = parse_agy_usage_output(out_s) if rc == 0 else []
            if not wins:
                rc2, out_s2, err_s2, timed_out2 = _exec_agy_usage([])
                if timed_out2:
                    return [], "[TIMEOUT] 读取 agy usage 超时，可稍后点击刷新重试。"
                if rc2 == 0:
                    wins = parse_agy_usage_output(out_s2)
                if out_s2 or err_s2 or rc != 0:
                    rc, out_s, err_s = rc2, out_s2, err_s2
            raw = (out_s or "").strip() or (err_s or "").strip()
            res = (wins, raw[:300])
            if home_dir is None and res[0] and cur_ident:
                after_ident = self._current_live_agy_identity()
                if after_ident == cur_ident:
                    NativeProvider._RECENT_USAGE_AT = time.monotonic()
                    NativeProvider._RECENT_USAGE_IDENTITY = cur_ident
                    NativeProvider._RECENT_USAGE_RESULT = res
            return res
        except Exception:
            return [], "无法读取 agy usage"
        finally:
            if ephemeral_fast_home is not None:
                cleanup_private_temp_dir(ephemeral_fast_home)

    def _query_slot_usage_isolated(
        self,
        slot_user: str,
        *,
        detect_tier: bool = False,
    ) -> tuple[list[dict[str, Any]], str, str]:
        """在 0700 临时隔离 HOME 中执行官方 `agy usage` 查询指定非激活本地槽位额度（CAS 安全写回续期令牌，写回失败绝不伪报成功）。"""
        svc_name = _slot_keychain_service(slot_user, "agy")
        ok_kc, secret_val = _read_keychain_secret(svc_name, slot_user)
        if _is_keychain_unavailable(ok_kc, secret_val):
            return [], f"[BUSY] {_keychain_unavailable_message(slot_user, secret_val)}", ""
        if not ok_kc or not secret_val:
            return [], f"槽位 {slot_user} 未保存 Keychain 凭据，请重新登录添加。", ""
        oauth_json, is_unified = _extract_agy_bundle_oauth_json(secret_val)
        if not oauth_json:
            return [], f"槽位 {slot_user} 凭据格式不支持后台独立查额，请重新登录更新。", ""

        tmp_home = make_private_temp_dir("shellkeep-agy-usage-")
        try:
            os.chmod(tmp_home, 0o700)
            cli_dir = tmp_home / ".gemini" / "antigravity-cli"
            cli_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
            tok_name = "antigravity-oauth-token-unified" if is_unified else "antigravity-oauth-token"
            tok_path = cli_dir / tok_name
            w_ok, w_err = _atomic_write_secret_file(tok_path, oauth_json)
            if not w_ok:
                return [], f"准备隔离查额凭据失败：{w_err}", ""
            if is_unified:
                uf_ok, uf_err = _atomic_write_secret_file(tmp_home / ".gemini" / "antigravity-unified-session", "")
                if not uf_ok:
                    return [], f"准备 Unified 查额标记失败：{uf_err}", ""
            windows, raw = self._query_current_usage(allow_recent=False, home_dir=tmp_home)
            detected_tier = ""
            if windows and detect_tier:
                detected_tier = detect_current_account_tier(timeout_sec=7.0, home_dir=tmp_home)
            merged_bundle = _merge_refreshed_agy_bundle(secret_val, tmp_home, is_unified)
            if merged_bundle and merged_bundle != secret_val:
                ok_chk, cur_kc = _read_keychain_secret(svc_name, slot_user)
                if _is_keychain_unavailable(ok_chk, cur_kc):
                    return [], f"[BUSY] {_keychain_unavailable_message(slot_user, cur_kc)}", ""
                if not ok_chk or cur_kc != secret_val:
                    return [], "查额期间槽位凭据已并发变更，已中止旧结果写回", ""
                wb_ok, wb_err = _write_keychain_secret(svc_name, slot_user, merged_bundle)
                if not wb_ok:
                    return [], f"保存续期后的 AGY 令牌失败（{wb_err}），为保护登录态已中止更新", ""
            return windows, raw, detected_tier
        finally:
            cleanup_private_temp_dir(tmp_home)

    @staticmethod
    def _persist_slot_refresh_outcome(
        ag: str,
        target_user: str,
        *,
        windows: list[dict[str, Any]] | None,
        new_tier: str = "",
        new_cred_fp: str = "",
        expected_cred_fp: str = "",
        is_lapsed: bool = False,
        read_error: str = "",
        claude_account_uuid: str = "",
        claude_org_uuid: str = "",
    ) -> None:
        target_low = target_user.strip().lower()
        if not target_low:
            return
        now_ts = time.time()

        def _patch(fresh_cfg: dict[str, Any]) -> None:
            for s in fresh_cfg.get("standalone_slots") or []:
                if (
                    normalize_agent_id(s.get("cli_agent") or "agy") == ag
                    and str(s.get("user") or "").strip().lower() == target_low
                ):
                    cur_fp = str(s.get("cred_fingerprint") or "")
                    if expected_cred_fp and cur_fp and cur_fp != expected_cred_fp and cur_fp != new_cred_fp:
                        return
                    if windows:
                        s["cached_windows"] = windows
                        s["updated_at"] = now_ts
                        s["lapsed"] = False
                        s["read_error"] = ""
                    else:
                        if is_lapsed:
                            s["lapsed"] = True
                        if read_error and not read_error.startswith(("[BUSY]", "[RATE_LIMITED]", "[TIMEOUT]")):
                            s["read_error"] = read_error[:200]
                    if new_tier:
                        s["detected_tier"] = new_tier
                    if new_cred_fp:
                        s["cred_fingerprint"] = new_cred_fp
                    if claude_account_uuid:
                        s["claude_account_uuid"] = claude_account_uuid
                    if claude_org_uuid:
                        s["claude_org_uuid"] = claude_org_uuid

        ui_config.update_ui_config_atomic(_patch)

    def refresh_quota(
        self,
        agent: str = "agy",
        user: str | None = None,
        *,
        detect_tier: bool = False,
        is_background: bool = False,
        also_in_magpie: bool = False,
    ) -> tuple[bool, str]:
        """四大平台（AGY / Codex / Claude Code / GitHub Copilot）本地账号独立查额与安全续期：
        - 激活槽位直接读取经身份核验的最新本机登录态并同步回槽位，既不读旧副本也不抢跑续期；
        - 非激活本地独立槽位在跨进程文件锁保护下独立查额，仅在确认为独占令牌链时才执行单次 OAuth 续期与强制回读校验写回。
        """
        ag = normalize_agent_id(agent)
        if ag not in QUOTA_CAPABLE_AGENTS:
            return False, f"{ag.upper()} 为纯 API Key 平台，无订阅窗口配额"

        cfg_initial = ui_config.load_ui_config(readonly=True)
        slots_initial = [
            s for s in (cfg_initial.get("standalone_slots") or []) if normalize_agent_id(s.get("cli_agent") or "agy") == ag
        ]
        default_labels = {"当前官方登录账号", f"当前官方登录账号 ({ag.upper()})"}
        init_act_map = cfg_initial.get("standalone_active_users") or {}
        init_cfg_act = (
            str(init_act_map.get(ag) or "").strip()
            if (isinstance(init_act_map, dict) and ag in init_act_map)
            else str((cfg_initial.get("standalone_active_user") if ag == "agy" else "") or "").strip()
        )
        req_default_live = False
        lock_user = ""
        if isinstance(user, str) and user.strip():
            u_clean = user.strip()
            if u_clean in default_labels:
                req_default_live = True
                lock_user = "__live__"
            else:
                hit_init = next((s for s in slots_initial if str(s.get("user") or "").strip().lower() == u_clean.lower()), None)
                if hit_init is None:
                    return False, f"未找到 {ag.upper()} 本地独立槽位：{u_clean}"
                lock_user = str(hit_init.get("user") or u_clean).strip()
        else:
            if slots_initial:
                pick_init = init_cfg_act or str(slots_initial[0].get("user") or "").strip()
                hit_init = next((s for s in slots_initial if str(s.get("user") or "").strip().lower() == pick_init.lower()), slots_initial[0])
                lock_user = str(hit_init.get("user") or "").strip()
            else:
                req_default_live = True
                lock_user = "__live__"

        lock_wait = 0.0 if is_background else 2.5
        with _slot_file_lock(ag, lock_user, wait_sec=lock_wait) as got_lock:
            if not got_lock:
                return False, f"[BUSY] 账号 {lock_user} 正在执行额度刷新，已自动跳过重复请求"

            # 获取槽位锁后强制重读最新配置（防等待锁期间并发发生切号导致激活态判断过期！）
            cfg = ui_config.load_ui_config()
            slots = [s for s in (cfg.get("standalone_slots") or []) if normalize_agent_id(s.get("cli_agent") or "agy") == ag]
            active_map = cfg.get("standalone_active_users") or {}
            has_explicit_active = isinstance(active_map, dict) and ag in active_map
            configured_active_user = (
                str(active_map.get(ag) or "").strip()
                if has_explicit_active
                else str((cfg.get("standalone_active_user") if ag == "agy" else "") or "").strip()
            )
            is_default_live = req_default_live
            target_slot: dict[str, Any] | None = None
            if not is_default_live:
                target_slot = next((s for s in slots if str(s.get("user") or "").strip().lower() == lock_user.lower()), None)
                if target_slot is None:
                    return False, f"未找到 {ag.upper()} 本地独立槽位：{lock_user}"
            target_user = str((target_slot or {}).get("user") or f"当前官方登录账号 ({ag.upper()})").strip()
            slot_expected_fp = str((target_slot or {}).get("cred_fingerprint") or "")

            # 1) Antigravity (agy)
            if ag == "agy":
                need_tier = bool(
                    target_slot and (detect_tier or not str(target_slot.get("detected_tier") or "").strip())
                )
                new_tier = ""
                live_agy_fp = self._current_live_agy_identity()
                if target_slot is not None:
                    if not target_slot.get("has_keychain_slot"):
                        msg_no_kc = f"本地槽位 {target_user} 未保存 Keychain 凭据，请重新登录后刷新"
                        self._persist_slot_refresh_outcome(ag, target_user, windows=None, read_error=msg_no_kc)
                        return False, msg_no_kc
                    is_cfg_act_agy = bool(configured_active_user and configured_active_user.lower() == target_user.lower())
                    proven_live_agy = False
                    if slot_expected_fp and live_agy_fp and slot_expected_fp == live_agy_fp:
                        proven_live_agy = True
                    elif is_cfg_act_agy and not slot_expected_fp:
                        live_em_agy = detect_live_agy_email().strip().lower()
                        proven_live_agy = bool(live_em_agy and live_em_agy == target_user.lower())
                    if proven_live_agy:
                        windows, raw = self._query_current_usage(allow_recent=False)
                        if windows and need_tier:
                            new_tier = detect_current_account_tier(timeout_sec=7.0)
                        ok_l, live_bundle = _read_live_credential("agy")
                        if ok_l and live_bundle:
                            bundle_fp = _agy_credential_fingerprint(live_bundle)
                            split_conflict = False
                            try:
                                b_obj = json.loads(live_bundle) if live_bundle.startswith("{") else {}
                                if isinstance(b_obj, dict) and b_obj.get("__sk_agy_bundle_v1__"):
                                    f_part = str(b_obj.get("unified_oauth_file") if b_obj.get("unified") else b_obj.get("oauth_file") or "").strip()
                                    k_part = str(b_obj.get("unified_keychain") if b_obj.get("unified") else b_obj.get("keychain") or "").strip()
                                    if f_part and k_part and _agy_credential_fingerprint(f_part) != _agy_credential_fingerprint(k_part):
                                        split_conflict = True
                            except Exception:
                                pass
                            if (
                                not split_conflict
                                and bundle_fp
                                and (bundle_fp == live_agy_fp or (slot_expected_fp and bundle_fp == slot_expected_fp))
                            ):
                                _write_keychain_secret(_slot_keychain_service(target_user, "agy"), target_user, live_bundle)
                    elif is_cfg_act_agy and not live_agy_fp and not also_in_magpie:
                        return False, "当前活跃 AGY 登录态尚未就绪，请确认官方登录状态后再刷新"
                    else:
                        if also_in_magpie and str(target_slot.get("token_origin") or "") != "isolated_oauth":
                            return False, "[CO_MANAGED] 该账号当前由 Magpie 共管，请使用 Magpie 刷新以免令牌冲突"
                        windows, raw, new_tier = self._query_slot_usage_isolated(target_user, detect_tier=need_tier)
                else:
                    windows, raw = self._query_current_usage(allow_recent=False)
                if not windows:
                    if str(raw or "").startswith("[TIMEOUT]"):
                        # 单次超时保留上次有效额度，绝不写入 read_error 挂红卡或将健康备选账号误踢出智能切号池
                        return False, str(raw)
                    low_raw = (raw or "").lower()
                    lapsed_agy = any(k in low_raw for k in ("not signed in", "not logged in", "invalid_grant", "re-authenticate", "unauthenticated"))
                    safe_raw = bool(
                        raw
                        and len(raw) <= 140
                        and not any(s_tok in low_raw for s_tok in ("token", "bearer", "secret", "refresh_token", "access_token", "{"))
                    )
                    clean_err = (
                        "AGY 登录已过期或未授权，请重新登录该账号"
                        if lapsed_agy
                        else (raw if safe_raw else "未能读取到 AGY 实时额度，请稍后重试")
                    )
                    if raw and "中止" in raw:
                        clean_err = raw[:160]
                    if target_slot is not None:
                        self._persist_slot_refresh_outcome(
                            ag,
                            target_user,
                            windows=None,
                            expected_cred_fp=slot_expected_fp,
                            is_lapsed=lapsed_agy,
                            read_error=clean_err,
                        )
                    else:
                        with NativeProvider._DEFAULT_QUOTA_LOCK:
                            prev_def = dict(NativeProvider._DEFAULT_LIVE_QUOTA_CACHE.get(ag) or {})
                            if prev_def.get("cred_fp") != live_agy_fp:
                                prev_def = {}
                            prev_def["cred_fp"] = live_agy_fp
                            prev_def["lapsed"] = lapsed_agy
                            prev_def["read_error"] = clean_err
                            NativeProvider._DEFAULT_LIVE_QUOTA_CACHE[ag] = prev_def
                    return False, clean_err
                if target_slot is not None:
                    ok_now_kc, now_kc_sec = _read_keychain_secret(_slot_keychain_service(target_user, "agy"), target_user)
                    updated_fp = _agy_credential_fingerprint(now_kc_sec) if (ok_now_kc and now_kc_sec) else ""
                    self._persist_slot_refresh_outcome(
                        ag,
                        target_user,
                        windows=windows,
                        new_tier=new_tier,
                        new_cred_fp=updated_fp,
                        expected_cred_fp=slot_expected_fp,
                    )
                else:
                    with NativeProvider._DEFAULT_QUOTA_LOCK:
                        NativeProvider._DEFAULT_LIVE_QUOTA_CACHE[ag] = {
                            "cred_fp": self._current_live_agy_identity(),
                            "windows": windows,
                            "plan": new_tier,
                            "updated_at": time.time(),
                            "lapsed": False,
                            "read_error": "",
                        }
                if new_tier:
                    return True, f"已刷新本地账号 {target_user} 的实时额度（套餐：{new_tier}）"
                return True, f"已通过官方 agy usage 更新 {target_user} 实时额度"

            # 2) Codex / Claude Code / GitHub Copilot
            slot_svc = _slot_keychain_service(target_user, ag) if target_slot is not None else ""
            if target_slot is not None:
                if not target_slot.get("has_keychain_slot"):
                    msg_no_kc = f"本地槽位 {target_user} 未保存 Keychain 凭据，请重新录入"
                    self._persist_slot_refresh_outcome(ag, target_user, windows=None, read_error=msg_no_kc)
                    return False, msg_no_kc
                ok_sec, raw_sec = _read_keychain_secret(slot_svc, target_user)
                if _is_keychain_unavailable(ok_sec, raw_sec):
                    return False, f"[BUSY] {_keychain_unavailable_message(target_user, raw_sec)}"
                if not ok_sec or not raw_sec:
                    msg_miss = f"未能读取槽位 {target_user} 的 Keychain 凭据（{raw_sec or '条目不存在'}）"
                    self._persist_slot_refresh_outcome(ag, target_user, windows=None, read_error=msg_miss)
                    return False, msg_miss
            else:
                if is_background and ag == "claude":
                    return False, "[BUSY] 后台巡检跳过未入槽第三方钥匙串读取"
                ok_sec, raw_sec = _read_live_credential(ag, interactive_user_action=(not is_background))
                if not ok_sec or not raw_sec:
                    return False, raw_sec or f"未检测到当前 {ag.upper()} 登录凭据"

            slot_origin = str((target_slot or {}).get("token_origin") or "")
            is_live_same = bool(is_default_live)
            if not is_live_same and configured_active_user and configured_active_user.lower() == target_user.lower():
                is_live_same = True

            # 对激活账号或经严格身份核验与本机当前登录同源的槽位：
            # 1) 仅当严格核验为同一用户且同一账号空间时，才采用本机最新凭据查额并同步回槽位（严禁未核验身份时反向覆盖槽位！）；
            # 2) 凡可能与当前活跃终端共享令牌链的场景一律禁止后台抢跑轮换 refresh_token！
            query_sec = raw_sec
            synced_live_fp = ""
            synced_cl_uuid = ""
            synced_cl_org = ""
            if ag == "codex" and CODEX_AUTH_FILE.is_file():
                try:
                    live_cx = CODEX_AUTH_FILE.read_text(encoding="utf-8").strip()
                    if live_cx and _is_same_codex_account_identity(live_cx, raw_sec, slot_user=target_user):
                        is_live_same = True
                        query_sec = live_cx
                        if target_slot is not None and slot_svc and live_cx != raw_sec:
                            if _write_keychain_secret(slot_svc, target_user, live_cx)[0]:
                                synced_live_fp = _credential_stable_fingerprint("codex", live_cx)
                                _delete_keychain_secret(_recovery_keychain_service("codex", target_user), target_user)
                except OSError:
                    pass
            elif ag == "claude" and target_slot is not None:
                is_cfg_active_claude = bool(
                    configured_active_user and configured_active_user.lower() == target_user.lower()
                )
                if not is_background:
                    ok_lcl, live_cl = _read_live_credential("claude")
                    if ok_lcl and live_cl:
                        cl_verdict, _l_em, l_cl_uid, l_cl_org = _verify_claude_live_matches_slot(
                            live_cl,
                            raw_sec,
                            slot_user=target_user,
                            slot_meta=target_slot,
                            allow_network=True,
                        )
                        if cl_verdict == "same":
                            is_live_same = True
                            stripped_live = _strip_claude_mcp_for_slot(live_cl)
                            query_sec = stripped_live
                            synced_cl_uuid = l_cl_uid
                            synced_cl_org = l_cl_org
                            # 仅当该槽位确实是当前配置的激活槽位（或尚未配置显式激活号的非隔离录入槽位）时才把本机共享令牌写回槽位；
                            # 若当前配置激活号是 Y，而用户在外部临时登录了非激活槽位 X，前台仅借用本机令牌只读查额，绝不把正在使用的活跃 RT 写进非激活槽位 X（防后台巡检抢跑轮换）！
                            can_persist_live_to_slot = is_cfg_active_claude or (
                                not configured_active_user and slot_origin != "isolated_oauth"
                            )
                            if can_persist_live_to_slot and slot_svc and stripped_live != raw_sec:
                                if _write_keychain_secret(slot_svc, target_user, stripped_live)[0]:
                                    synced_live_fp = _credential_stable_fingerprint("claude", stripped_live)
                                    _delete_keychain_secret(_recovery_keychain_service("claude", target_user), target_user)
                        elif cl_verdict == "different":
                            # 明确证伪当前本机登录并非该槽位（例如用户在外部 claude /login 切换了账号）：
                            # 严禁用本机凭据覆盖该槽位，且该槽位此时实际处于非激活态，允许按独立槽位查额
                            is_live_same = False
                        elif slot_origin != "isolated_oauth" and not configured_active_user:
                            # 前台路径同样保护：未配置显式激活号且无法证明/证伪身份时，绝不抢跑轮换「录入当前号」的 refresh_token！
                            is_live_same = True
                    elif slot_origin != "isolated_oauth" and not configured_active_user:
                        is_live_same = True
                else:
                    # 后台路径零钥匙串弹窗识别当前本机真实 Claude 登录身份（读取本地 ~/.claude.json oauthAccount）：
                    # 若本机当前登录就是该槽位，强制置 is_live_same=True 严禁后台轮换正在使用的令牌链！
                    cfg_cl_em, cfg_cl_uid, cfg_cl_org = _read_local_claude_config_oauth_account()
                    slot_cl_uid = str(target_slot.get("claude_account_uuid") or "").strip()
                    slot_cl_org = str(target_slot.get("claude_org_uuid") or "").strip()
                    same_by_local_cfg = False
                    if cfg_cl_uid and slot_cl_uid:
                        if not (cfg_cl_org and slot_cl_org and cfg_cl_org != slot_cl_org):
                            same_by_local_cfg = cfg_cl_uid == slot_cl_uid
                    elif cfg_cl_em and "@" in target_user:
                        same_by_local_cfg = cfg_cl_em == target_user.lower()
                    if same_by_local_cfg or (slot_origin != "isolated_oauth" and not configured_active_user):
                        is_live_same = True

            has_independent_grant = slot_origin == "isolated_oauth"
            allow_token_rotation = bool(
                target_slot is not None
                and not is_live_same
                and (not also_in_magpie or has_independent_grant)
            )

            # 对非激活槽位统一经 `_resolve_slot_secret_with_recovery` 收敛读取：
            # 只要恢复区有待晋升令牌（含访问令牌已过期需先续期再核验的情形），一律优先处理恢复区，绝不回退重放槽位旧 refresh_token！
            if target_slot is not None and slot_svc and not is_live_same and ag in ("codex", "claude"):
                res_ok, res_sec_or_err, res_fp, res_cl_uid, res_cl_org = _resolve_slot_secret_with_recovery(
                    ag,
                    target_user,
                    target_slot,
                    allow_rotate_recovery=allow_token_rotation,
                )
                if not res_ok:
                    if not str(res_sec_or_err or "").startswith(("[BUSY]", "[RATE_LIMITED]")):
                        self._persist_slot_refresh_outcome(
                            ag,
                            target_user,
                            windows=None,
                            expected_cred_fp=slot_expected_fp,
                            is_lapsed=("已过期或失效" in str(res_sec_or_err)),
                            read_error=res_sec_or_err,
                        )
                    return False, res_sec_or_err
                raw_sec = res_sec_or_err
                query_sec = res_sec_or_err
                if res_fp:
                    synced_live_fp = res_fp
                    slot_expected_fp = res_fp
                if res_cl_uid:
                    synced_cl_uuid = res_cl_uid
                if res_cl_org:
                    synced_cl_org = res_cl_org

            rotated_sec = ""
            detected_plan = ""
            is_lapsed = False
            err_msg = ""
            windows = []

            if ag == "codex":
                windows, rotated_sec, detected_plan, is_lapsed, err_msg = _query_codex_usage_from_secret(
                    query_sec, allow_refresh=allow_token_rotation
                )
            elif ag == "claude":
                windows, rotated_sec, detected_plan, is_lapsed, err_msg = _query_claude_usage_from_secret(
                    query_sec, allow_refresh=allow_token_rotation
                )
                if not windows and is_background and is_live_same and not str(err_msg or "").startswith("[RATE_LIMITED]"):
                    # 后台不读第三方 Claude Keychain 避免任何系统弹窗；若当前活跃终端已由官方 CLI 续期导致槽位副本过期，返回 [BUSY] 静默跳过，绝不污染卡片报错或触发退避！
                    return False, "[BUSY] 当前活跃 Claude 令牌已在本机续期，待前台刷新或切号时自动同步"
            elif ag == "copilot":
                windows, _gh_login, detected_plan, is_lapsed, err_msg = _query_copilot_usage_from_token(query_sec)

            new_fp = synced_live_fp
            if rotated_sec and target_slot is not None and slot_svc:
                rec_svc = _recovery_keychain_service(ag, target_user)
                fresh_cfg_cas = ui_config.load_ui_config(readonly=True)
                fresh_act_map = fresh_cfg_cas.get("standalone_active_users") or {}
                now_act_u = str(fresh_act_map.get(ag) or "").strip() if isinstance(fresh_act_map, dict) else ""
                if now_act_u and now_act_u.lower() == target_user.lower():
                    rec_w_ok, _ = _write_keychain_secret(rec_svc, target_user, rotated_sec)
                    note_rec = "新令牌已安全暂存至恢复区" if rec_w_ok else "恢复区暂存未成功，请重新刷新或核对登录态"
                    return False, f"刷新期间该账号已被切换为当前活跃账号，{note_rec}"
                ok_cas, cur_kc_now = _read_keychain_secret(slot_svc, target_user)
                if not ok_cas or cur_kc_now != raw_sec:
                    rec_w_ok, _ = _write_keychain_secret(rec_svc, target_user, rotated_sec)
                    note_rec = "新令牌已安全暂存至恢复区" if rec_w_ok else "恢复区暂存未成功，请重新刷新或核对登录态"
                    return False, f"刷新期间槽位凭据已并发变更，{note_rec}"
                w_ok, w_err = _write_keychain_secret(slot_svc, target_user, rotated_sec)
                if not w_ok:
                    rec_w_ok, _ = _write_keychain_secret(rec_svc, target_user, rotated_sec)
                    rec_hint = "（新令牌已暂存至恢复区，钥匙串恢复后再次刷新即可自动找回）" if rec_w_ok else ""
                    persist_err = f"OAuth 新令牌保存至 Keychain 失败（{w_err}）{rec_hint}，请检查钥匙串状态或重新登录该账号"
                    self._persist_slot_refresh_outcome(
                        ag,
                        target_user,
                        windows=None,
                        expected_cred_fp=slot_expected_fp,
                        read_error=persist_err,
                    )
                    return False, persist_err
                new_fp = _credential_stable_fingerprint(ag, rotated_sec)

            def_live_fp = _credential_stable_fingerprint(ag, query_sec) if target_slot is None else ""
            if ag == "claude" and target_slot is None:
                c_cfg_fp = self._current_live_non_interactive_fp("claude")
                if c_cfg_fp:
                    def_live_fp = c_cfg_fp
            if not windows:
                if target_slot is not None:
                    self._persist_slot_refresh_outcome(
                        ag,
                        target_user,
                        windows=None,
                        new_tier=detected_plan,
                        new_cred_fp=new_fp,
                        expected_cred_fp=slot_expected_fp,
                        is_lapsed=is_lapsed,
                        read_error=err_msg,
                        claude_account_uuid=synced_cl_uuid,
                        claude_org_uuid=synced_cl_org,
                    )
                elif not str(err_msg or "").startswith(("[BUSY]", "[RATE_LIMITED]")):
                    with NativeProvider._DEFAULT_QUOTA_LOCK:
                        prev_def = dict(NativeProvider._DEFAULT_LIVE_QUOTA_CACHE.get(ag) or {})
                        if prev_def.get("cred_fp") != def_live_fp:
                            prev_def = {}
                        prev_def["cred_fp"] = def_live_fp
                        if detected_plan:
                            prev_def["plan"] = detected_plan
                        prev_def["lapsed"] = is_lapsed
                        prev_def["read_error"] = err_msg[:200]
                        NativeProvider._DEFAULT_LIVE_QUOTA_CACHE[ag] = prev_def
                return False, err_msg or f"未能读取 {ag.upper()} 实时额度"

            if target_slot is not None:
                self._persist_slot_refresh_outcome(
                    ag,
                    target_user,
                    windows=windows,
                    new_tier=detected_plan,
                    new_cred_fp=new_fp,
                    expected_cred_fp=slot_expected_fp,
                    claude_account_uuid=synced_cl_uuid,
                    claude_org_uuid=synced_cl_org,
                )
            else:
                with NativeProvider._DEFAULT_QUOTA_LOCK:
                    NativeProvider._DEFAULT_LIVE_QUOTA_CACHE[ag] = {
                        "cred_fp": def_live_fp,
                        "windows": windows,
                        "plan": detected_plan,
                        "updated_at": time.time(),
                        "lapsed": False,
                        "read_error": "",
                    }
            plan_suffix = f"（套餐：{detected_plan}）" if detected_plan else ""
            return True, f"已刷新本地 {ag.upper()} 账号 {target_user} 实时额度{plan_suffix}"

    @staticmethod
    def _ts_to_iso(ts_val: Any) -> str:
        if isinstance(ts_val, (int, float)) and ts_val > 0:
            try:
                return datetime.fromtimestamp(float(ts_val), tz=timezone.utc).isoformat()
            except Exception:
                return ""
        return ""

    @staticmethod
    def _has_live_login_non_interactive(ag: str) -> bool:
        """无弹窗轻量探测本机是否存在激活登录态（对第三方 Keychain 仅查公开属性不带 `-w`，杜绝后台弹窗）。"""
        if ag == "agy":
            u_oauth, cli_u_flag, home_u_flag = _agy_unified_paths()
            if AGY_OAUTH_TOKEN_FILE.is_file() or u_oauth.is_file() or home_u_flag.exists() or cli_u_flag.exists():
                return True
            return _find_keychain_item_status(AGY_KEYCHAIN_SERVICE)[0] != "not_found"
        if ag == "codex":
            return CODEX_AUTH_FILE.is_file()
        if ag == "claude":
            return _resolve_claude_keychain_status()[0] != "not_found"  # 查询异常不等于未登录
        if ag == "copilot":
            ok_c, _ = _discover_local_copilot_token(interactive_user_action=False)
            return ok_c
        from ..adapters import get_adapter
        ad = get_adapter(ag)
        return _find_keychain_item_account(ad.keychain_service)[0] if ad.keychain_service else False

    def list_accounts(
        self,
        agent: str = "agy",
        query_usage: bool = True,
        *,
        passive: bool = False,
    ) -> list[dict[str, Any]]:
        """`passive=True` 或 `query_usage=False` 时仅读取本地缓存，不触发外部 CLI / 网络请求。"""
        ag = normalize_agent_id(agent)
        do_live_query = bool(query_usage and not passive)
        cfg = ui_config.load_ui_config()
        all_slots: list[dict[str, Any]] = list(cfg.get("standalone_slots") or [])
        slots = [s for s in all_slots if normalize_agent_id(s.get("cli_agent") or "agy") == ag]
        live_windows, usage_text = self._query_current_usage(allow_recent=True) if (ag == "agy" and do_live_query) else ([], "")
        refreshed_now = time.time() if live_windows else 0.0

        if not slots:
            has_live = self._has_live_login_non_interactive(ag)
            if ag != "agy" and not has_live:
                return []
            with NativeProvider._DEFAULT_QUOTA_LOCK:
                def_cached = dict(NativeProvider._DEFAULT_LIVE_QUOTA_CACHE.get(ag) or {})
            cur_live_fp = self._current_live_non_interactive_fp(ag)
            cached_fp = str(def_cached.get("cred_fp") or "")
            if ag in ("agy", "codex", "claude", "copilot") and cached_fp and cur_live_fp and cached_fp != cur_live_fp:
                def_cached = {}
            eff_wins = live_windows or list(def_cached.get("windows") or [])
            eff_ts = refreshed_now if live_windows else def_cached.get("updated_at")
            return [
                {
                    "agent": f"{ag}-native",
                    "cli_agent": ag,
                    "user": f"当前官方登录账号 ({ag.upper()})" if ag != "agy" else "当前官方登录账号",
                    "active": True,
                    "on": True,
                    "plan": str(def_cached.get("plan") or ""),
                    "windows": eff_wins,
                    "readAt": self._ts_to_iso(eff_ts) if eff_ts else "",
                    "lapsed": False if live_windows else bool(def_cached.get("lapsed", False)),
                    "readError": "" if live_windows else str(def_cached.get("read_error") or ""),
                    "usage_text": usage_text,
                    "source": "native",
                }
            ]

        active_map = cfg.get("standalone_active_users") or {}
        has_explicit_key = isinstance(active_map, dict) and ag in active_map
        active_user = (
            str(active_map.get(ag) or "")
            if has_explicit_key
            else str(
                (cfg.get("standalone_active_user") if ag == "agy" else "")
                or slots[0].get("user")
                or ""
            )
        )
        if not active_user and ag == "agy":
            live_fp = self._current_live_agy_identity()
            if live_fp:
                matched_slot = next((s for s in slots if s.get("cred_fingerprint") and s.get("cred_fingerprint") == live_fp), None)
                if matched_slot:
                    active_user = str(matched_slot.get("user") or "")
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
            is_lapsed = False if (is_active and live_windows) else bool(slot.get("lapsed", False))
            r_err = "" if (is_active and live_windows) else str(slot.get("read_error") or "")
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
                    "usage_text": "",
                    "has_keychain_slot": bool(slot.get("has_keychain_slot", False)),
                    "lapsed": is_lapsed,
                    "readError": r_err,
                    "source": "native",
                }
            )
        if should_persist and live_windows and ag == "agy":
            def _patch_windows(fresh_cfg: dict[str, Any]) -> None:
                for s in fresh_cfg.get("standalone_slots") or []:
                    if (
                        normalize_agent_id(s.get("cli_agent") or "agy") == ag
                        and str(s.get("user") or "").strip().lower() == active_low
                    ):
                        s["cached_windows"] = live_windows
                        s["updated_at"] = refreshed_now
                        s["lapsed"] = False
                        s["read_error"] = ""
            ui_config.update_ui_config_atomic(_patch_windows)
        return result

    def list_all_accounts(
        self,
        query_usage: bool = False,
        *,
        passive: bool = True,
    ) -> tuple[dict[str, list[dict[str, Any]]], dict[str, str]]:
        """默认不主动联网查额，仅返回本地缓存；由自动巡检与手动刷新触发实测。"""
        accounts_map: dict[str, list[dict[str, Any]]] = {}
        errors_map: dict[str, str] = {}
        eff_query = bool(query_usage and not passive)
        for ag in AGENT_ORDER:
            try:
                accounts_map[ag] = self.list_accounts(ag, query_usage=eff_query, passive=(not eff_query))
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
        isolated_home: Path | None = None,
    ) -> tuple[bool, str, dict[str, Any]]:
        """将官方 CLI 登录态（支持 AGY / Codex / Claude / Copilot）或 API Key 登记为独立槽位（仅存 macOS Keychain）。"""
        ag = normalize_agent_id(agent)
        email = user.strip()
        raw_api_key = (api_key or "").strip()
        if raw_api_key and _has_forbidden_header_chars(raw_api_key):
            return False, "输入的密钥或令牌包含非法换行/控制字符，请检查后重试。", {}
        if raw_api_key and ag in ("agy", "claude"):
            return False, f"{ag.upper()} 仅支持官方 OAuth 登录入槽，不支持直接写入裸 API Key。", {}
        if raw_api_key and ag == "copilot":
            fmt_ok_in, fmt_err_in = _validate_copilot_token_format(_decode_raw_copilot_token(raw_api_key))
            if not fmt_ok_in:
                return False, fmt_err_in, {}

        prefetched_windows: list[dict[str, Any]] = []
        prefetched_tier = ""
        prefetched_copilot_tok = ""
        prefetched_claude_uuid = ""
        prefetched_claude_org = ""

        if not email and capture_keychain and not raw_api_key:
            if ag == "agy":
                email = detect_live_agy_email(home_dir=isolated_home).strip()
            elif ag == "codex":
                ok_cx, raw_cx = _read_live_credential("codex")
                if ok_cx and raw_cx:
                    cx_em, _, cx_plan = _extract_codex_jwt_meta(raw_cx)
                    email = cx_em.strip()
                    prefetched_tier = cx_plan
            elif ag == "claude":
                ok_cl_pre, raw_cl_pre = _read_live_credential("claude", interactive_user_action=True)
                if ok_cl_pre and raw_cl_pre:
                    cl_em_pre, cl_uid_pre, cl_org_pre = _fetch_claude_oauth_identity(raw_cl_pre, allow_network=True)
                    if not cl_em_pre:
                        cfg_em_pre, _, _ = _read_local_claude_config_oauth_account()
                        cl_em_pre = cfg_em_pre
                    if cl_em_pre:
                        email = cl_em_pre
                    prefetched_claude_uuid = cl_uid_pre
                    prefetched_claude_org = cl_org_pre
            elif ag == "copilot":
                ok_cp, tok_cp = _discover_local_copilot_token(interactive_user_action=True)
                if ok_cp and tok_cp:
                    prefetched_copilot_tok = tok_cp
                    cp_wins, cp_login, cp_plan, _, cp_err = _query_copilot_usage_from_token(tok_cp)
                    if cp_login:
                        email = cp_login
                    prefetched_windows = cp_wins
                    prefetched_tier = cp_plan
                    if not email and cp_err:
                        return False, cp_err, {}
        elif not email and raw_api_key and ag == "copilot":
            cp_wins, cp_login, cp_plan, _, cp_err = _query_copilot_usage_from_token(raw_api_key)
            if cp_login:
                email = cp_login
            prefetched_windows = cp_wins
            prefetched_tier = cp_plan
            if not email and cp_err:
                return False, cp_err, {}

        if not email and capture_keychain and not raw_api_key and isolated_home is None and ag in ("agy", "claude"):
            chk_ok, chk_reason = _read_live_credential(ag)
            if _is_keychain_unavailable(chk_ok, chk_reason):
                return False, _live_unavailable_message(ag, chk_reason), {}
        if not email:
            return False, "请输入账号邮箱或标识名（AGY / Codex / Claude Code / GitHub Copilot 已登录时可留空自动识别）。", {}

        if "@" in email:
            email = email.lower()
        email_low = email.lower()

        lock_targets_save = [email_low] if (isolated_home is not None or raw_api_key) else ["__live__", email_low]
        with _multi_slot_file_lock(ag, lock_targets_save, wait_sec=5.0) as got_lock:
            if not got_lock:
                return False, f"账号 {email} 当前正在执行额度刷新或切号，请稍后几秒再保存。", {}
            from .magpie import resolve_magpie_binary

            cfg_mode_probe = ui_config.load_ui_config(readonly=True)
            use_magpie_mode = (
                str(cfg_mode_probe.get("provider_mode") or "auto") != "native"
                and bool(resolve_magpie_binary())
                and ag in ("agy", "codex", "claude", "copilot")
            )
            has_kc = False
            kc_note = ""
            cred_fp = ""
            captured_secret = ""
            stash_svc = STASH_KEYCHAIN_SERVICE if ag == "agy" else f"{STASH_KEYCHAIN_SERVICE}.{ag}"
            has_stashed_original = False
            stashed_secret = ""
            stashed_fp = ""
            if isolated_home is None and ag in ("agy", "codex", "claude"):
                ok_stash, stashed_secret = _read_keychain_secret(stash_svc, STASH_KEYCHAIN_ACCOUNT)
                if _is_keychain_unavailable(ok_stash, stashed_secret):
                    return False, _keychain_unavailable_message("暂存区", stashed_secret), {}
                has_stashed_original = bool(ok_stash and stashed_secret)
                if has_stashed_original:
                    stashed_fp = _credential_stable_fingerprint(ag, stashed_secret)

            if raw_api_key:
                if ag == "copilot" and not prefetched_windows and not prefetched_tier:
                    cp_wins2, cp_login2, cp_plan2, cp_lapsed2, cp_err2 = _query_copilot_usage_from_token(raw_api_key)
                    if cp_lapsed2:
                        return False, cp_err2 or "GitHub 令牌无效或已过期", {}
                    if cp_err2 and not cp_login2 and not cp_wins2:
                        return False, cp_err2, {}
                    if cp_login2 and cp_login2.lower() != email_low:
                        return False, f"该令牌实际归属 GitHub 账号 {cp_login2}，与填写的 {email} 不一致（可留空自动识别）。", {}
                    prefetched_windows = cp_wins2
                    prefetched_tier = cp_plan2
                cred_fp = _credential_stable_fingerprint(ag, raw_api_key)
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
                            f"该 {ag.upper()} 凭据与已有槽位「{s.get('user')}」完全相同！",
                            {},
                        )
                w_ok, w_err = _write_keychain_secret(_slot_keychain_service(email, ag), email, raw_api_key)
                if not w_ok:
                    return False, f"写入本机 macOS Keychain 槽位失败：{w_err}", {}
                has_kc = True
                captured_secret = raw_api_key
                # 混合池（Magpie 存在）下添加首个本地 Copilot 槽位时绝不写入 agy-keep.live.copilot，避免覆盖 Magpie 当前选号！
                if (
                    ag in ("kimi", "deepseek", "pi")
                    or (ag == "copilot" and not use_magpie_mode)
                ) and not any(
                    normalize_agent_id(s.get("cli_agent") or "agy") == ag
                    for s in (cfg_check.get("standalone_slots") or [])
                ):
                    _write_live_credential(ag, raw_api_key)
            elif capture_keychain:
                if ag == "agy":
                    real_email = detect_live_agy_email(home_dir=isolated_home)
                    if real_email and real_email.lower() != email_low:
                        return (
                            False,
                            f"浏览器实际登录的是 {real_email}，与你填写的 {email} 不一致！请在浏览器切换为 {email} 重新授权（或留空邮箱自动识别）。",
                            {},
                        )
                if isolated_home is not None and ag == "agy":
                    ok, secret_val = _read_isolated_agy_credential(isolated_home)
                elif ag == "copilot" and prefetched_copilot_tok:
                    ok, secret_val = True, prefetched_copilot_tok
                else:
                    ok, secret_val = _read_live_credential(ag, interactive_user_action=True)
                if ok and secret_val:
                    if ag == "codex":
                        cx_em2, _, cx_plan2 = _extract_codex_jwt_meta(secret_val)
                        if cx_em2 and cx_em2.lower() != email_low:
                            return (
                                False,
                                f"当前 Codex 实际登录的是 {cx_em2}，与你填写的 {email} 不一致（可留空自动识别）。",
                                {},
                            )
                        if cx_plan2 and not prefetched_tier:
                            prefetched_tier = cx_plan2
                    elif ag == "claude":
                        secret_val = _strip_claude_mcp_for_slot(secret_val)
                        cl_em_chk, cl_uid_chk, cl_org_chk = _fetch_claude_oauth_identity(secret_val, allow_network=True)
                        if cl_em_chk and "@" in email_low and cl_em_chk.lower() != email_low:
                            return (
                                False,
                                f"当前 Claude 实际登录的是 {cl_em_chk}，与你填写的 {email} 不一致（可留空自动识别）。",
                                {},
                            )
                        if cl_uid_chk:
                            prefetched_claude_uuid = cl_uid_chk
                        if cl_org_chk:
                            prefetched_claude_org = cl_org_chk
                    elif ag == "copilot":
                        dec_cp_cap = _decode_raw_copilot_token(secret_val)
                        fmt_ok_cap, fmt_err_cap = _validate_copilot_token_format(dec_cp_cap)
                        if not fmt_ok_cap:
                            return False, fmt_err_cap, {}
                        secret_val = dec_cp_cap
                        if not prefetched_windows and not prefetched_tier:
                            cp_wins3, cp_login3, cp_plan3, cp_lapsed3, cp_err3 = _query_copilot_usage_from_token(secret_val)
                            if cp_lapsed3:
                                return False, cp_err3 or "本机 GitHub Copilot 令牌已失效，请重新登录后再录入", {}
                            if cp_login3 and cp_login3.lower() != email_low:
                                return (
                                    False,
                                    f"本机实际登录的 GitHub 账号为 {cp_login3}，与你填写的 {email} 不一致（可留空自动识别）。",
                                    {},
                                )
                            prefetched_windows = cp_wins3
                            prefetched_tier = cp_plan3

                    captured_secret = secret_val
                    cred_fp = _credential_stable_fingerprint(ag, secret_val)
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
                                f"该 {ag.upper()} 登录凭据与已有槽位「{s.get('user')}」完全相同，请勿重复添加同一账号！",
                                {},
                            )
                    w_ok, w_err = _write_keychain_secret(_slot_keychain_service(email, ag), email, secret_val)
                    if not w_ok:
                        return False, f"写入本机 macOS Keychain 槽位失败：{w_err}", {}
                    if ag in ("codex", "claude"):
                        _delete_keychain_secret(_recovery_keychain_service(ag, email), email)
                    has_kc = True
                elif _is_keychain_unavailable(ok, secret_val):
                    return False, _live_unavailable_message(ag, secret_val), {}
                else:
                    return (
                        False,
                        f"未检测到已授权的官方 {ag.upper()} 登录态（{secret_val}），请先完成官方登录后再保存。",
                        {},
                    )

            if (
                isolated_home is None
                and ag == "agy"
                and capture_keychain
                and not raw_api_key
                and AGY_OAUTH_TOKEN_FILE.is_file()
            ):
                _delete_keychain_secret(AGY_KEYCHAIN_SERVICE, AGY_KEYCHAIN_ACCOUNT)

            live_windows: list[dict[str, Any]] = list(prefetched_windows)
            detected_tier = prefetched_tier
            if ag == "agy" and not raw_api_key and capture_keychain:
                live_windows, _ = self._query_current_usage(home_dir=isolated_home)
                detected_tier = detect_current_account_tier(home_dir=isolated_home)
                if isolated_home is not None and has_kc and captured_secret:
                    merged_after_probe = _merge_refreshed_agy_bundle(
                        captured_secret,
                        isolated_home,
                        bool(json.loads(captured_secret).get("unified")) if captured_secret.startswith("{") else False,
                    )
                    if merged_after_probe and merged_after_probe != captured_secret:
                        if _write_keychain_secret(_slot_keychain_service(email, ag), email, merged_after_probe)[0]:
                            captured_secret = merged_after_probe
                            cred_fp = _credential_stable_fingerprint(ag, merged_after_probe)
            elif ag == "codex" and captured_secret and not raw_api_key:
                cx_wins, _, cx_plan_live, _, _ = _query_codex_usage_from_secret(captured_secret, allow_refresh=False)
                if cx_wins:
                    live_windows = cx_wins
                if cx_plan_live:
                    detected_tier = cx_plan_live
            elif ag == "claude" and captured_secret and not raw_api_key:
                cl_wins, _, cl_plan_live, _, _ = _query_claude_usage_from_secret(captured_secret, allow_refresh=False)
                if cl_wins:
                    live_windows = cl_wins
                if cl_plan_live:
                    detected_tier = cl_plan_live

            explicit_tier = "" if tier in ("", "auto") else tier.strip()[:40]
            cfg_before = ui_config.load_ui_config()
            token_origin = (
                "isolated_oauth"
                if (isolated_home is not None or has_stashed_original)
                else ("api_token" if raw_api_key else "captured_live")
            )
            activate_first_isolated = False
            has_live_now = False
            if isolated_home is not None and ag == "agy" and not use_magpie_mode and captured_secret:
                has_live_now, live_reason = _read_live_credential("agy")
                if _is_keychain_unavailable(has_live_now, live_reason):
                    has_live_now = True  # 无法确认时按「已有登录」处理，绝不覆盖当前账号
                existing_ag_slots = [
                    s for s in (cfg_before.get("standalone_slots") or []) if normalize_agent_id(s.get("cli_agent") or "agy") == "agy"
                ]
                if not has_live_now and not existing_ag_slots:
                    act_ok, act_err = _write_live_credential("agy", captured_secret)
                    if not act_ok:
                        return False, f"激活首个本地 AGY 账号失败：{act_err}", {}
                    activate_first_isolated = True
                    self.invalidate_recent_usage_cache()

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
                same_identity = bool(
                    existing
                    and cred_fp
                    and existing.get("cred_fingerprint") == cred_fp
                )
                if live_windows:
                    eff_windows = live_windows
                    eff_updated_at = time.time()
                elif same_identity and existing and existing.get("cached_windows"):
                    eff_windows = existing.get("cached_windows") or []
                    eff_updated_at = float(existing.get("updated_at") or 0.0)
                else:
                    eff_windows = []
                    eff_updated_at = 0.0

                slot_obj = {
                    "cli_agent": ag,
                    "user": email,
                    "has_keychain_slot": has_kc or bool(existing and existing.get("has_keychain_slot")),
                    "cred_fingerprint": cred_fp or (existing.get("cred_fingerprint") if existing else ""),
                    "token_origin": token_origin,
                    "detected_tier": detected_tier or (existing.get("detected_tier") if existing else ""),
                    "cached_windows": eff_windows,
                    "updated_at": eff_updated_at,
                    "lapsed": False,
                    "read_error": "",
                }
                if ag == "claude":
                    eff_cl_uid = prefetched_claude_uuid or (str(existing.get("claude_account_uuid") or "") if existing else "")
                    eff_cl_org = prefetched_claude_org or (str(existing.get("claude_org_uuid") or "") if existing else "")
                    if eff_cl_uid:
                        slot_obj["claude_account_uuid"] = eff_cl_uid
                    if eff_cl_org:
                        slot_obj["claude_org_uuid"] = eff_cl_org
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
                if not use_magpie_mode and not has_stashed_original:
                    active_users = cfg.setdefault("standalone_active_users", {})
                    if isolated_home is not None:
                        if activate_first_isolated:
                            active_users[ag] = email
                            if ag == "agy":
                                cfg["standalone_active_user"] = email
                        elif ag not in active_users:
                            active_users[ag] = ""
                    else:
                        if (capture_keychain and not raw_api_key) or not active_users.get(ag):
                            active_users[ag] = email
                        if ag == "agy" and ((capture_keychain and not raw_api_key) or not cfg.get("standalone_active_user")):
                            cfg["standalone_active_user"] = email
                meta_root = cfg.setdefault("account_meta", {})
                scoped_key = f"{ag}:{email}"
                meta = meta_root.setdefault(scoped_key, {}) if ag != "agy" else meta_root.setdefault(email, {})
                if alias:
                    meta["alias"] = alias.strip()[:40]
                if explicit_tier:
                    meta["tier"] = explicit_tier
                slot_obj_box.append(slot_obj)

            ui_config.update_ui_config_atomic(_commit)
            if ag == "agy" and not use_magpie_mode and not has_stashed_original:
                if activate_first_isolated or (isolated_home is None and capture_keychain and not raw_api_key):
                    sync_magpie_agy_switch_timeline(to_email=email)

            if has_stashed_original and stashed_secret:
                r_ok, r_err = _write_live_credential(ag, stashed_secret)
                if not r_ok:
                    return (
                        False,
                        f"新槽位 {email} 已写入，但还原原 {ag.upper()} 登录态失败（{r_err}），原凭据仍安全保留在暂存区，请点击取消/重试恢复。",
                        slot_obj_box[0] if slot_obj_box else {},
                    )
                _delete_keychain_secret(stash_svc, STASH_KEYCHAIN_ACCOUNT)
            self.invalidate_recent_usage_cache()
            tier_note = f" · 实测套餐：{detected_tier}" if detected_tier else ""
            safe_slot_view = {
                k: v
                for k, v in (slot_obj_box[0] if slot_obj_box else {}).items()
                if k != "cred_fingerprint"
            }
            return (
                True,
                f"已保存 {ag.upper()} 独立账号槽位 {email}{tier_note}（运行中终端保持不变）{kc_note}",
                safe_slot_view,
            )

    def begin_add_new_account(self, agent: str = "agy") -> tuple[bool, str]:
        """暂存当前官方登录态并清空激活槽位，使启动官方 CLI 登录流程时直接弹出浏览器 OAuth 登录页（支持 agy/codex/claude）。"""
        ag = normalize_agent_id(agent)
        if ag not in ("agy", "codex", "claude"):
            return False, f"{ag.upper()} 不支持本地浏览器 OAuth 登录。"
        stash_svc = STASH_KEYCHAIN_SERVICE if ag == "agy" else f"{STASH_KEYCHAIN_SERVICE}.{ag}"
        # 若已存在未清理的 stash，保护原账号不被二次点击覆盖
        has_stash, stash_reason = _read_keychain_secret(stash_svc, STASH_KEYCHAIN_ACCOUNT)
        if _is_keychain_unavailable(has_stash, stash_reason):
            return False, f"{_keychain_unavailable_message('暂存区', stash_reason)}（当前账号未改动）"
        if not has_stash:
            ok, cur_secret = _read_live_credential(ag)
            # 下方会清空当前登录；读不到就无法暂存，必须中止，否则原账号登录态会永久丢失
            if _is_keychain_unavailable(ok, cur_secret):
                return False, f"无法暂存当前 {ag.upper()} 账号，已中止且未改动：{cur_secret}"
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
            _cleanup_agy_unified_live_state()
        elif ag == "claude":
            _delete_keychain_secret(CLAUDE_KEYCHAIN_SERVICE, getpass.getuser() or "claude")
            _delete_keychain_secret(CLAUDE_KEYCHAIN_SERVICE, "")
        elif ag == "codex":
            try:
                if CODEX_AUTH_FILE.exists():
                    CODEX_AUTH_FILE.unlink()
            except OSError:
                pass
        self.invalidate_recent_usage_cache()
        return True, f"已安全暂存原 {ag.upper()} 账号并准备拉起官方浏览器登录新账号。"

    def cancel_add_new_account(self, agent: str = "agy") -> tuple[bool, str]:
        """取消添加新账号，将暂存的原账号凭据无损写回官方激活位置。"""
        ag = normalize_agent_id(agent)
        stash_svc = STASH_KEYCHAIN_SERVICE if ag == "agy" else f"{STASH_KEYCHAIN_SERVICE}.{ag}"
        ok, stashed = _read_keychain_secret(stash_svc, STASH_KEYCHAIN_ACCOUNT)
        if _is_keychain_unavailable(ok, stashed):
            return False, f"原账号凭据仍在暂存区但暂时无法还原：{_keychain_unavailable_message('暂存区', stashed)}"
        if ok and stashed:
            w_ok, w_err = _write_live_credential(ag, stashed)
            if not w_ok:
                return False, f"还原原 {ag.upper()} 账号凭据失败：{w_err}"
            _delete_keychain_secret(stash_svc, STASH_KEYCHAIN_ACCOUNT)
            self.invalidate_recent_usage_cache()
            return True, f"已取消添加，并无损还原原 {ag.upper()} 账号登录态。"
        self.invalidate_recent_usage_cache()
        return True, "已取消添加。"

    def delete_slot(self, user: str, agent: str = "agy") -> tuple[bool, str]:
        ag = normalize_agent_id(agent)
        email = user.strip()
        email_low = email.lower()
        with _multi_slot_file_lock(ag, ["__live__", email_low], wait_sec=5.0) as got_lock:
            if not got_lock:
                return False, f"账号 {email} 当前正在执行额度刷新或切号，请稍后重试。"
            canonical_box = [email]
            was_active_box = [False]
            live_fp = self._current_live_agy_identity() if ag == "agy" else ""

            def _del(cfg: dict[str, Any]) -> None:
                kept: list[dict[str, Any]] = []
                for s in cfg.get("standalone_slots") or []:
                    if (
                        normalize_agent_id(s.get("cli_agent") or "agy") == ag
                        and str(s.get("user") or "").strip().lower() == email_low
                    ):
                        canonical_box[0] = str(s.get("user") or email).strip()
                        continue
                    kept.append(s)
                cfg["standalone_slots"] = kept
                same_ag = [s for s in kept if normalize_agent_id(s.get("cli_agent") or "agy") == ag]
                # 删除当前激活槽位时，由于并未切换底层官方登录凭据，仅当剩余槽位指纹确实匹配当前真实登录态时才标为激活，否则置空（防虚假激活与额度串写）
                matched_live_user = ""
                if live_fp:
                    hit = next((s for s in same_ag if s.get("cred_fingerprint") and s.get("cred_fingerprint") == live_fp), None)
                    if hit:
                        matched_live_user = str(hit.get("user") or "")
                active_users = cfg.setdefault("standalone_active_users", {})
                if str(active_users.get(ag) or "").strip().lower() == email_low:
                    was_active_box[0] = True
                    active_users[ag] = matched_live_user
                if ag == "agy" and str(cfg.get("standalone_active_user") or "").strip().lower() == email_low:
                    cfg["standalone_active_user"] = matched_live_user

            ui_config.update_ui_config_atomic(_del)
            _delete_keychain_secret(_slot_keychain_service(canonical_box[0], ag), canonical_box[0])
            if ag in ("codex", "claude"):
                _delete_keychain_secret(_recovery_keychain_service(ag, canonical_box[0]), canonical_box[0])
            if canonical_box[0] != email:
                _delete_keychain_secret(_slot_keychain_service(email, ag), email)
                if ag in ("codex", "claude"):
                    _delete_keychain_secret(_recovery_keychain_service(ag, email), email)
            if ag == "copilot" and was_active_box[0]:
                from ..adapters import get_adapter
                cop_ad = get_adapter("copilot")
                if cop_ad.keychain_service:
                    _delete_keychain_secret(cop_ad.keychain_service, cop_ad.keychain_account or "default")
            self.invalidate_recent_usage_cache()
            return True, f"已移除 {ag.upper()} 独立账号槽位 {canonical_box[0]}"

    def preflight_slot_secret(self, target: str, agent: str = "agy") -> tuple[bool, str]:
        """暂停终端前先确认目标槽位凭据读得出来（只读），避免先停掉全部终端才发现切不过去。"""
        ok, msg, _secret = self._load_target_secret(target, agent)
        return ok, msg

    @staticmethod
    def _load_target_secret(target: str, agent: str) -> tuple[bool, str, str]:
        """读取切号目标的槽位凭据，返回 `(ok, 错误说明, 凭据)`。"""
        ag = normalize_agent_id(agent)
        user = target.strip()
        ok, val = _read_keychain_secret(_slot_keychain_service(user, ag), user)
        if _is_keychain_unavailable(ok, val):
            return False, _keychain_unavailable_message(user, val), ""
        if ok and val:
            return True, "", val
        if ag in ("codex", "claude"):
            # 槽位缺失但恢复区可能仍有最新凭据，交由正式切号流程核验晋升
            return True, "", ""
        return False, f"槽位 {user} 未保存本机 Keychain 凭据（{val or '条目为空'}），请先用该账号登录官方 {ag.upper()} 后点击「录入当前已登录号」。", ""

    def _save_departing_slot(
        self,
        ag: str,
        prev_active_u: str,
        slot_user: str,
        slots: list[dict[str, Any]],
        prep: dict[str, Any],
    ) -> tuple[bool, str]:
        """切走前把当前登录保存回原账号槽位。`prep` 记录已读到/已保存的内容（仅存内存），供暂停终端后复核时跳过重复的慢速读写。"""
        # 切离原本地槽位前：仅在严格验证本机当前凭据确实归属原账号（且空间一致）时才写回原槽位；
        # 若确属原账号且凭据已续期更新，但写回 Keychain 失败，必须 fail-closed 中止切号以防覆盖丢失唯一有效新令牌！
        if prev_active_u and prev_active_u.lower() != slot_user.lower() and ag in ("agy", "codex", "claude"):
            prev_slot = next((s for s in slots if str(s.get("user") or "").strip().lower() == prev_active_u.lower()), None)
            if prev_slot and prev_slot.get("has_keychain_slot"):
                p_svc = _slot_keychain_service(prev_active_u, ag)
                p_acc_name = str(prev_slot.get("user") or prev_active_u)
                stamp_now = _agy_live_stamp() if (ag == "agy" and prep.get("agent")) else ""
                if stamp_now and prep.get("saved_live") and prep.get("live_stamp") == stamp_now:
                    return True, ""  # 暂停前已保存过，且登录文件与钥匙串条目此后都没有改动
                if prep.get("prev_raw"):
                    ok_prev_kc, prev_slot_raw = True, str(prep["prev_raw"])
                else:
                    ok_prev_kc, prev_slot_raw = _read_keychain_secret(p_svc, p_acc_name)
                ok_live_prev, live_prev_sec = _read_live_credential(ag)
                # 读不到就无法判断原账号凭据是否已续期；继续切号可能用旧凭据顶掉唯一有效的新凭据
                for chk_ok, chk_val in ((ok_prev_kc, prev_slot_raw), (ok_live_prev, live_prev_sec)):
                    if _is_keychain_unavailable(chk_ok, chk_val):
                        return False, f"切号前保存原账号 {p_acc_name} 时钥匙串暂时读不到（{chk_val}），已中止且未改动凭据，请稍后重试"
                prep["live_raw"] = live_prev_sec if ok_live_prev else ""
                if ok_live_prev and live_prev_sec and prep.get("saved_live") == live_prev_sec:
                    return True, ""  # 暂停前已保存过，且当前登录此后没有变化
                if ok_prev_kc and prev_slot_raw and ok_live_prev and live_prev_sec:
                    should_sync_prev = False
                    sync_payload = live_prev_sec
                    sync_cl_uid = ""
                    sync_cl_org = ""
                    if ag == "codex":
                        should_sync_prev = _is_same_codex_account_identity(live_prev_sec, prev_slot_raw, slot_user=p_acc_name)
                    elif ag == "agy":
                        p_agy_em = detect_live_agy_email().strip().lower()
                        should_sync_prev = bool(p_agy_em and p_agy_em == prev_active_u.lower())
                    elif ag == "claude":
                        sync_payload = _strip_claude_mcp_for_slot(live_prev_sec)
                        cl_v, _cl_em, sync_cl_uid, sync_cl_org = _verify_claude_live_matches_slot(
                            live_prev_sec,
                            prev_slot_raw,
                            slot_user=p_acc_name,
                            slot_meta=prev_slot,
                            allow_network=True,
                        )
                        if cl_v == "same":
                            should_sync_prev = True
                        elif cl_v == "unknown" and sync_payload != prev_slot_raw:
                            # 离线或接口不可达导致无法证明/证伪身份，且本机令牌已变更：覆盖前必须先安全备份到恢复区，备份失败则中止切号！
                            rec_sw_svc = _recovery_keychain_service("claude", p_acc_name)
                            rec_sw_ok, rec_sw_err = _write_keychain_secret(rec_sw_svc, p_acc_name, sync_payload)
                            if not rec_sw_ok:
                                return (
                                    False,
                                    f"离线切号前备份原 Claude 账号 {p_acc_name} 当前凭据至恢复区失败（{rec_sw_err}），为防止登录令牌丢失已中止切号。",
                                )
                    if should_sync_prev and sync_payload != prev_slot_raw:
                        sync_ok, sync_err = _write_keychain_secret(p_svc, p_acc_name, sync_payload)
                        if not sync_ok:
                            return (
                                False,
                                f"保存原活跃账号 {p_acc_name} 最新续期凭据失败（{sync_err}），为防止登录令牌丢失已中止切号。",
                            )
                        if ag in ("codex", "claude"):
                            _delete_keychain_secret(_recovery_keychain_service(ag, p_acc_name), p_acc_name)
                        new_prev_fp = _credential_stable_fingerprint(ag, sync_payload)

                        def _sync_prev_fp(c_p: dict[str, Any]) -> None:
                            for slot_item in c_p.get("standalone_slots") or []:
                                if (
                                    normalize_agent_id(slot_item.get("cli_agent") or "agy") == ag
                                    and str(slot_item.get("user") or "").strip().lower() == prev_active_u.lower()
                                ):
                                    slot_item["cred_fingerprint"] = new_prev_fp
                                    if sync_cl_uid:
                                        slot_item["claude_account_uuid"] = sync_cl_uid
                                    if sync_cl_org:
                                        slot_item["claude_org_uuid"] = sync_cl_org

                        ui_config.update_ui_config_atomic(_sync_prev_fp)
                    if should_sync_prev:
                        prep["prev_raw"] = sync_payload
                        prep["saved_live"] = live_prev_sec
                        prep["live_stamp"] = stamp_now  # 取自读取之前：读取期间若被改动，下次比对必然不同
                    elif ok_prev_kc and prev_slot_raw:
                        prep["prev_raw"] = prev_slot_raw
        return True, ""

    @contextmanager
    def prepare_switch(self, target: str, agent: str = "agy") -> Iterator[tuple[bool, str, dict[str, Any]]]:
        """暂停终端之前完成切号的慢速准备，并一直持有槽位锁到退出上下文：

        等待进行中的查额结束 → 读出目标凭据 → 把当前登录保存回原账号。
        终端暂停后 `switch_account(prepared=...)` 只需复核当前登录并写入，缩短终端停顿时间。
        """
        ag = normalize_agent_id(agent)
        target_low = target.strip().lower()

        def _locate() -> tuple[dict[str, Any] | None, list[dict[str, Any]], str]:
            cfg = ui_config.load_ui_config()
            slots = [
                s for s in (cfg.get("standalone_slots") or []) if normalize_agent_id(s.get("cli_agent") or "agy") == ag
            ]
            slot = next((s for s in slots if str(s.get("user") or "").strip().lower() == target_low), None)
            amap = cfg.get("standalone_active_users") or {}
            prev_u = str(
                (amap.get(ag) if isinstance(amap, dict) else "")
                or (cfg.get("standalone_active_user") if ag == "agy" else "")
                or ""
            ).strip()
            return slot, slots, prev_u

        slot0, _, prev0 = _locate()
        if not slot0:
            yield False, f"未找到 {ag.upper()} 独立账号槽位：{target.strip()}", {}
            return
        slot_user = str(slot0.get("user") or target).strip()
        with _multi_slot_file_lock(ag, ["__live__", prev0, slot_user], wait_sec=SLOT_LOCK_PREPARE_WAIT_SEC) as got_lock:
            if not got_lock:
                yield False, f"账号 {slot_user} 当前正在执行额度刷新或切号，请等待几秒后重试。", {}
                return
            slot, slots, prev_u = _locate()
            if not slot or prev_u.lower() != prev0.lower():
                yield False, "账号激活状态并发变更，请稍后几秒后重试。", {}
                return
            pre_ok, pre_msg, target_secret = self._load_target_secret(slot_user, ag)
            if not pre_ok:
                yield False, pre_msg, {}
                return
            prep: dict[str, Any] = {"agent": ag, "target": slot_user.lower(), "prev": prev_u.lower()}
            if ag == "agy":
                # codex / claude 的目标凭据还要核验恢复区，仍由正式切号流程读取
                prep["target_secret"] = target_secret
            saved_ok, saved_err = self._save_departing_slot(ag, prev_u, slot_user, slots, prep)
            if not saved_ok:
                yield False, saved_err, {}
                return
            try:
                yield True, "", prep
            finally:
                prep.clear()

    def switch_account(
        self, target: str, agent: str = "agy", *, prepared: dict[str, Any] | None = None
    ) -> tuple[bool, str]:
        ag = normalize_agent_id(agent)
        email = target.strip()
        email_low = email.lower()
        for lock_attempt in range(2):
            cfg_pre = ui_config.load_ui_config(readonly=True)
            slots_pre = [
                s
                for s in (cfg_pre.get("standalone_slots") or [])
                if normalize_agent_id(s.get("cli_agent") or "agy") == ag
            ]
            slot_pre = next((s for s in slots_pre if str(s.get("user") or "").strip().lower() == email_low), None)
            if not slot_pre:
                return False, f"未找到 {ag.upper()} 独立账号槽位：{email}"
            slot_user_pre = str(slot_pre.get("user") or email).strip()
            act_pre = cfg_pre.get("standalone_active_users") or {}
            prev_u_pre = str(
                (act_pre.get(ag) if isinstance(act_pre, dict) else "")
                or (cfg_pre.get("standalone_active_user") if ag == "agy" else "")
                or ""
            ).strip()

            # prepared 与本次切号完全对应时，槽位锁已由 prepare_switch 持有（flock 不可重入，不能再取一次）
            prep: dict[str, Any] = {}
            if prepared:
                if (prepared.get("agent"), prepared.get("target"), prepared.get("prev")) != (
                    ag, slot_user_pre.lower(), prev_u_pre.lower()
                ):
                    return False, "账号激活状态并发变更，请稍后几秒后重试。"
                prep = prepared
            lock_ctx = (
                nullcontext(True)
                if prep
                else _multi_slot_file_lock(ag, ["__live__", prev_u_pre, slot_user_pre], wait_sec=SLOT_LOCK_SWITCH_WAIT_SEC)
            )
            with lock_ctx as got_lock:
                if not got_lock:
                    return False, f"账号 {slot_user_pre} 当前正在执行额度刷新或切号，请等待几秒后重试。"

                cfg = ui_config.load_ui_config()
                slots = [
                    s
                    for s in (cfg.get("standalone_slots") or [])
                    if normalize_agent_id(s.get("cli_agent") or "agy") == ag
                ]
                slot = next((s for s in slots if str(s.get("user") or "").strip().lower() == email_low), None)
                if not slot:
                    return False, f"未找到 {ag.upper()} 独立账号槽位：{email}"
                slot_user = str(slot.get("user") or email).strip()
                active_map = cfg.get("standalone_active_users") or {}
                prev_active_u = str(
                    (active_map.get(ag) if isinstance(active_map, dict) else "")
                    or (cfg.get("standalone_active_user") if ag == "agy" else "")
                    or ""
                ).strip()
                if prev_active_u.lower() != prev_u_pre.lower():
                    if lock_attempt == 0:
                        continue
                    return False, "账号激活状态并发变更，请稍后几秒后重试。"

                if prep.get("target_secret"):
                    ok, secret_val = True, str(prep["target_secret"])
                else:
                    ok, secret_val, _, _, _ = _resolve_slot_secret_with_recovery(
                        ag,
                        slot_user,
                        slot,
                        allow_rotate_recovery=(prev_active_u.lower() != slot_user.lower()),
                    )
                if _is_keychain_unavailable(ok, secret_val):
                    return False, re.sub(r"^\[BUSY\]\s*", "", secret_val)
                if not ok or not secret_val:
                    if secret_val and (
                        "恢复区" in secret_val
                        or "已过期" in secret_val
                        or "失效" in secret_val
                        or secret_val.startswith(("[BUSY]", "[RATE_LIMITED]"))
                    ):
                        clean_sw_err = re.sub(r"^\[(BUSY|RATE_LIMITED)\]\s*", "", secret_val).strip()
                        return False, f"切换账号 {slot_user} 已中止：{clean_sw_err}"
                    return (
                        False,
                        f"槽位 {slot_user} 未保存本机 Keychain 凭据，请先用该账号登录官方 {ag.upper()} 后点击「录入当前已登录号」。",
                    )
                if ag == "copilot":
                    dec_cp_sw = _decode_raw_copilot_token(secret_val)
                    fmt_ok_sw, fmt_err_sw = _validate_copilot_token_format(dec_cp_sw)
                    if not fmt_ok_sw:
                        return False, fmt_err_sw
                    secret_val = dec_cp_sw

                saved_ok, saved_err = self._save_departing_slot(ag, prev_active_u, slot_user, slots, prep)
                if not saved_ok:
                    return False, saved_err

                # 切号前后强制清空 3 秒实时额度缓存，杜绝前一个账号的额度在切号后被误写入新账号
                self.invalidate_recent_usage_cache()
                live_known = str(prep.get("live_raw") or "") if prep.get("agent") else ""
                w_ok, w_err = _write_live_credential(ag, secret_val, **({"known_live": live_known} if live_known else {}))
                if not w_ok:
                    return False, f"写入 {ag.upper()} 官方登录槽位失败：{w_err}"
                self.invalidate_recent_usage_cache()

                def _mark_active(c: dict[str, Any]) -> None:
                    c.setdefault("standalone_active_users", {})[ag] = slot_user
                    if ag == "agy":
                        c["standalone_active_user"] = slot_user

                ui_config.update_ui_config_atomic(_mark_active)
                if ag == "agy":
                    sync_magpie_agy_switch_timeline(to_email=slot_user, from_email=prev_active_u)
                return True, f"已通过独立槽位将 {ag.upper()} 切换到 {slot_user}"
        return False, "账号切换并发冲突，请重试。"
