"""无 Magpie 独立后端：解析官方 agy usage 额度 + 本机 macOS Keychain 独立槽位保存与切换。

安全合规边界：
- 仅使用官方 agy usage 查询当前登录账号额度，绝不逆向调用未公开接口轮询未激活账号；
- 账号凭据仅在 macOS Keychain 内部流转（服务命名空间 agy-keep.slot.*），绝不落盘明文文件或写入日志；
- 仅在用户主动点击切换且全机受管 agy 进程归零后执行槽位替换。
"""

from __future__ import annotations

import base64
import fcntl
import getpass
import hashlib
import json
import os
from pathlib import Path
import pty
import re
import select
import shutil
import signal
import struct
import subprocess
import tempfile
import termios
import threading
import time
from typing import Any

from .. import config as ui_config, engine
from ..adapters import AGENT_ORDER, normalize_agent_id
from .base import AccountProvider


_ACTIVE_NATIVE_LOCK = threading.Lock()
_ACTIVE_NATIVE_PROCS: set[subprocess.Popen[Any]] = set()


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
    """服务退出时终止所有仍在运行的 Native 探测进程组。"""
    with _ACTIVE_NATIVE_LOCK:
        procs = list(_ACTIVE_NATIVE_PROCS)
        _ACTIVE_NATIVE_PROCS.clear()
    for p in procs:
        _terminate_native_pgrp_safely(p, grace_sec=grace_sec)
    return len(procs)


AGY_KEYCHAIN_SERVICE = "gemini"
AGY_KEYCHAIN_ACCOUNT = "antigravity"
AGY_UNIFIED_KEYCHAIN_ACCOUNT = "antigravity-unified"
AGY_OAUTH_TOKEN_FILE = Path.home() / ".gemini" / "antigravity-cli" / "antigravity-oauth-token"
CLAUDE_KEYCHAIN_SERVICE = "Claude Code-credentials"
CODEX_AUTH_FILE = Path.home() / ".codex" / "auth.json"
SLOT_KEYCHAIN_PREFIX = "agy-keep.slot."
STASH_KEYCHAIN_SERVICE = "agy-keep.stash.before_add"
STASH_KEYCHAIN_ACCOUNT = "previous"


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
    """计算凭据去重指纹：若能提取出 OAuth JSON（含 refresh_token/access_token），按核心令牌计算避免封装差异漏判。"""
    oauth_json, _ = _extract_agy_bundle_oauth_json(secret_value)
    if oauth_json:
        try:
            obj = json.loads(oauth_json)
            tok = obj.get("token") if isinstance(obj, dict) else None
            if isinstance(tok, dict):
                core = str(tok.get("refresh_token") or tok.get("access_token") or "").strip()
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
        is_u = home_u_flag.exists() or cli_u_flag.exists() or True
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
    probe_ws = Path(tempfile.mkdtemp(prefix="shellkeep-tier-ws-"))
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
        shutil.rmtree(probe_ws, ignore_errors=True)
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
        shutil.rmtree(probe_ws, ignore_errors=True)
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
    """通过 macOS 原生 security CLI 读取 Keychain 项（捕获并脱敏所有子进程异常，不暴露任何参数）。"""
    cmd = ["security", "find-generic-password", "-s", service]
    if account:
        cmd.extend(["-a", account])
    cmd.append("-w")
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=5,
            cwd=tempfile.gettempdir(),
            stdin=subprocess.DEVNULL,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return False, "读取 macOS Keychain 超时（5 秒）"
    except Exception:
        return False, "调用 macOS Keychain 异常"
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
    - agy 同时兼容经典槽位（antigravity-oauth-token + Keychain gemini/antigravity）
      与 agy 1.5.30+ Unified 槽位（antigravity-oauth-token-unified + Keychain gemini/antigravity-unified）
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
                # 若原 bundle 同时携带了经典槽位则同步还原并校验返回值，否则清空旧经典槽位防串号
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
                # agy 启动优先读 macOS Keychain(gemini/antigravity)；当使用纯 antigravity-oauth-token 槽位时清空旧 Keychain
                _delete_keychain_secret(AGY_KEYCHAIN_SERVICE, AGY_KEYCHAIN_ACCOUNT)
                _cleanup_agy_unified_live_state()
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
    """通过 macOS 原生 security CLI 写入/更新 Keychain 项。
    安全红线：必须在函数边界内吞掉 TimeoutExpired / SubprocessError 的原始异常对象（其 self.cmd 含 secret_value），
    仅返回脱敏错误描述，绝不让凭据通过异常传播进运行日志或 HTTP 响应！
    """
    try:
        proc = subprocess.run(
            ["security", "add-generic-password", "-U", "-s", service, "-a", account, "-w", secret_value],
            capture_output=True,
            text=True,
            timeout=5,
            cwd=tempfile.gettempdir(),
            stdin=subprocess.DEVNULL,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return False, "写入 macOS Keychain 超时（5 秒，请检查钥匙串是否处于锁定弹窗状态）"
    except Exception:
        return False, "调用 macOS Keychain 写入接口失败"
    if proc.returncode != 0:
        return False, (proc.stderr or "写入 Keychain 失败").strip()
    return True, "ok"


def _delete_keychain_secret(service: str, account: str) -> None:
    try:
        subprocess.run(
            ["security", "delete-generic-password", "-s", service, "-a", account],
            capture_output=True,
            text=True,
            timeout=5,
            cwd=tempfile.gettempdir(),
            stdin=subprocess.DEVNULL,
            check=False,
        )
    except Exception:
        pass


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

    @classmethod
    def invalidate_recent_usage_cache(cls) -> None:
        cls._RECENT_USAGE_AT = 0.0
        cls._RECENT_USAGE_IDENTITY = ""
        cls._RECENT_USAGE_RESULT = ([], "")

    @staticmethod
    def _current_live_agy_identity() -> str:
        ok_live, live_sec = _read_live_credential("agy")
        if not ok_live or not live_sec:
            return ""
        return _agy_credential_fingerprint(live_sec)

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
        p: subprocess.Popen[str] | None = None
        try:
            agy_bin = engine.resolve_agy_binary()
            env = _isolated_agy_env(home_dir) if home_dir is not None else None
            safe_cwd = str(home_dir) if home_dir is not None else tempfile.gettempdir()
            p = subprocess.Popen(
                [agy_bin, "usage"],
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
                _ACTIVE_NATIVE_PROCS.add(p)
            eff_timeout = timeout_sec if timeout_sec is not None else (12 if home_dir is not None else 8)
            try:
                out_s, err_s = p.communicate(timeout=eff_timeout)
            except subprocess.TimeoutExpired:
                _terminate_native_pgrp_safely(p, grace_sec=0.4)
                return [], "读取 agy usage 超时，可稍后点击刷新重试。"
            raw = (out_s or err_s or "").strip()
            res = (parse_agy_usage_output(raw), raw)
            if home_dir is None and res[0] and cur_ident:
                # 写缓存前二次确认期间账号未发生切换
                after_ident = self._current_live_agy_identity()
                if after_ident == cur_ident:
                    NativeProvider._RECENT_USAGE_AT = time.monotonic()
                    NativeProvider._RECENT_USAGE_IDENTITY = cur_ident
                    NativeProvider._RECENT_USAGE_RESULT = res
            return res
        except Exception as exc:
            if p is not None:
                _terminate_native_pgrp_safely(p, grace_sec=0.3)
            return [], f"无法读取 agy usage：{exc}"
        finally:
            if p is not None:
                with _ACTIVE_NATIVE_LOCK:
                    _ACTIVE_NATIVE_PROCS.discard(p)
                for pipe_obj in (p.stdout, p.stderr, p.stdin):
                    if pipe_obj is not None:
                        try:
                            pipe_obj.close()
                        except Exception:
                            pass

    def _query_slot_usage_isolated(
        self,
        slot_user: str,
        *,
        detect_tier: bool = False,
    ) -> tuple[list[dict[str, Any]], str, str]:
        """在 0700 临时隔离 HOME 中执行官方 `agy usage` 查询指定本地槽位额度（可选同步补测缺失套餐），无需切号且零触碰本机活跃 Keychain。"""
        ok_kc, secret_val = _read_keychain_secret(_slot_keychain_service(slot_user, "agy"), slot_user)
        if not ok_kc or not secret_val:
            return [], f"槽位 {slot_user} 未保存 Keychain 凭据，请重新登录添加。", ""
        oauth_json, is_unified = _extract_agy_bundle_oauth_json(secret_val)
        if not oauth_json:
            return [], f"槽位 {slot_user} 凭据格式不支持后台独立查额，切入该账号后可自动刷新。", ""

        tmp_home = Path(tempfile.mkdtemp(prefix="shellkeep-agy-usage-"))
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
            # 若官方 agy usage 自动续期了 access_token，同步回写至该槽位 Keychain
            if windows and tok_path.is_file():
                ok_new, refreshed_bundle = _read_isolated_agy_credential(tmp_home)
                if ok_new and refreshed_bundle and refreshed_bundle != secret_val:
                    _write_keychain_secret(_slot_keychain_service(slot_user, "agy"), slot_user, refreshed_bundle)
            return windows, raw, detected_tier
        finally:
            shutil.rmtree(tmp_home, ignore_errors=True)

    def refresh_quota(
        self,
        agent: str = "agy",
        user: str | None = None,
        *,
        detect_tier: bool = False,
    ) -> tuple[bool, str]:
        """独立模式单账号/当前池刷新：支持通过官方 `agy usage` 刷新当前激活账号或任意已保存的本地 AGY 槽位（隔离 HOME 零干扰）。"""
        ag = normalize_agent_id(agent)
        if ag != "agy":
            return False, "独立模式暂仅支持通过官方 agy usage 刷新 Antigravity 额度"
        cfg = ui_config.load_ui_config()
        all_slots: list[dict[str, Any]] = list(cfg.get("standalone_slots") or [])
        slots = [s for s in all_slots if normalize_agent_id(s.get("cli_agent") or "agy") == ag]
        active_user = ""
        target_slot: dict[str, Any] | None = None
        if slots:
            active_map = cfg.get("standalone_active_users") or {}
            active_user = str(
                (active_map.get(ag) if isinstance(active_map, dict) else "")
                or (cfg.get("standalone_active_user") if ag == "agy" else "")
                or slots[0].get("user")
                or ""
            )
            req_low = user.strip().lower() if isinstance(user, str) and user.strip() else active_user.strip().lower()
            target_slot = next((s for s in slots if str(s.get("user") or "").strip().lower() == req_low), None)
            if user is not None and user != "当前官方登录账号" and target_slot is None:
                return False, f"未找到独立槽位：{user}"
        elif user is not None and user != "当前官方登录账号":
            return False, "独立模式仅支持刷新当前激活账号"

        target_user = str((target_slot or {}).get("user") or active_user or "").strip()
        is_target_active = not target_slot or (target_user.lower() == active_user.strip().lower())
        # 若刷新非当前激活的本地槽位（或混合池下本机当前登录的是其他 Magpie 账号），走隔离 HOME 查该槽位自身真实额度，杜绝串读！
        use_isolated = False
        if target_slot and target_slot.get("has_keychain_slot"):
            if not is_target_active:
                use_isolated = True
            else:
                live_em = detect_live_agy_email()
                if live_em and live_em.lower() != target_user.lower():
                    use_isolated = True

        need_tier = bool(
            target_slot
            and (detect_tier or not str(target_slot.get("detected_tier") or "").strip())
        )
        new_tier = ""
        if use_isolated and target_user:
            res_iso = self._query_slot_usage_isolated(target_user, detect_tier=need_tier)
            if len(res_iso) == 3:
                windows, raw, new_tier = res_iso
            else:
                windows, raw = res_iso[0], res_iso[1]
        else:
            windows, raw = self._query_current_usage(allow_recent=False)
            if windows and need_tier:
                new_tier = detect_current_account_tier(timeout_sec=7.0, home_dir=None)
        if not windows:
            return False, raw or "未能从 agy usage 读取到额度"
        if slots and target_user:
            now_ts = time.time()
            target_low = target_user.lower()

            def _patch_windows(fresh_cfg: dict[str, Any]) -> None:
                for s in fresh_cfg.get("standalone_slots") or []:
                    if (
                        normalize_agent_id(s.get("cli_agent") or "agy") == ag
                        and str(s.get("user") or "").strip().lower() == target_low
                    ):
                        s["cached_windows"] = windows
                        s["updated_at"] = now_ts
                        if new_tier:
                            s["detected_tier"] = new_tier

            ui_config.update_ui_config_atomic(_patch_windows)
        if new_tier:
            return True, f"已刷新本地账号 {target_user} 的实时额度（套餐：{new_tier}）"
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
        isolated_home: Path | None = None,
    ) -> tuple[bool, str, dict[str, Any]]:
        """将官方 CLI 登录态（支持隔离 HOME 零污染导入或本机当前登录态）或 API Key 登记为独立槽位（仅存 macOS Keychain）。"""
        ag = normalize_agent_id(agent)
        email = user.strip()
        raw_api_key = (api_key or "").strip()
        if not email and ag == "agy" and capture_keychain and not raw_api_key:
            email = detect_live_agy_email(home_dir=isolated_home).strip()
        if not email:
            return False, "请输入账号邮箱或标识名（或先完成 Google OAuth 授权以自动识别邮箱）。", {}

        has_kc = False
        kc_note = ""
        cred_fp = ""
        captured_secret = ""
        # 先读取暂存原账号用于后续防重校验与还原（隔离 HOME 登录无需动本机原号，因此无 stash）
        stash_svc = STASH_KEYCHAIN_SERVICE if ag == "agy" else f"{STASH_KEYCHAIN_SERVICE}.{ag}"
        has_stashed_original = False
        stashed_secret = ""
        stashed_fp = ""
        if isolated_home is None and ag in ("agy", "codex", "claude"):
            ok_stash, stashed_secret = _read_keychain_secret(stash_svc, STASH_KEYCHAIN_ACCOUNT)
            has_stashed_original = bool(ok_stash and stashed_secret)
            if has_stashed_original:
                stashed_fp = (
                    _agy_credential_fingerprint(stashed_secret)
                    if ag == "agy"
                    else hashlib.sha256(stashed_secret.encode("utf-8")).hexdigest()[:16]
                )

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
            if not w_ok:
                return False, f"写入本机 macOS Keychain 槽位失败：{w_err}", {}
            has_kc = True
            # 仅对原生 API Key 平台（kimi/deepseek）初始化激活位；绝不用裸 API Key 覆盖 OAuth 平台的 ~/.codex/auth.json 或 Keychain！
            if ag in ("kimi", "deepseek") and not any(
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
            else:
                ok, secret_val = _read_live_credential(ag)
            if ok and secret_val:
                captured_secret = secret_val
                cred_fp = (
                    _agy_credential_fingerprint(secret_val)
                    if ag == "agy"
                    else hashlib.sha256(secret_val.encode("utf-8")).hexdigest()[:16]
                )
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
                has_kc = True
            else:
                return (
                    False,
                    f"未检测到已授权的官方 {ag.upper()} 登录态（{secret_val}），请先完成官方登录后再保存。",
                    {},
                )

        # 仅在非隔离本机捕获且为 AGY 时清理旧 Keychain；隔离 HOME 模式下全程不碰本机活跃凭据，直接对隔离目录实测新号额度与套餐
        if (
            isolated_home is None
            and ag == "agy"
            and capture_keychain
            and not raw_api_key
            and AGY_OAUTH_TOKEN_FILE.is_file()
        ):
            _delete_keychain_secret(AGY_KEYCHAIN_SERVICE, AGY_KEYCHAIN_ACCOUNT)
        live_windows, _ = (
            self._query_current_usage(home_dir=isolated_home)
            if (ag == "agy" and not raw_api_key and capture_keychain)
            else ([], "")
        )
        detected_tier = (
            detect_current_account_tier(home_dir=isolated_home)
            if (capture_keychain and not raw_api_key and ag == "agy")
            else ""
        )
        explicit_tier = "" if tier in ("", "auto") else tier.strip()[:40]

        # 纯独立模式（无 Magpie 或手动指定 native）下：
        # - 若通过隔离 HOME 添加新账号且本机此前尚未登录任何 AGY 账号，则自动将该首个账号同步激活到本机登录位；
        # - 若本机已有活跃账号，则隔离添加第 2/3/N 个账号时绝不抢夺当前 active 标记，运行中终端 100% 保持原账号。
        from .magpie import resolve_magpie_binary

        cfg_before = ui_config.load_ui_config()
        use_magpie_mode = (
            str(cfg_before.get("provider_mode") or "auto") != "native"
            and bool(resolve_magpie_binary())
            and ag in ("agy", "codex", "claude", "copilot")
        )
        activate_first_isolated = False
        has_live_now = False
        if isolated_home is not None and ag == "agy" and not use_magpie_mode and captured_secret:
            has_live_now, _ = _read_live_credential("agy")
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
            if not use_magpie_mode and not has_stashed_original:
                active_users = cfg.setdefault("standalone_active_users", {})
                if isolated_home is not None:
                    # 若本机已有其他登录账号（has_live_now=True 且未激活新槽位），即使之前未登记过任何槽位，
                    # 也必须将 standalone_active_users[ag] 显式置为空串（未绑定槽位），绝不能把未切入的备用号误标为 active！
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
            # 仅当用户手动选择了具体套餐时才写入手动覆写，否则保持为空以实时跟随 slot.detected_tier 自动同步升降级
            if explicit_tier:
                meta["tier"] = explicit_tier
            slot_obj_box.append(slot_obj)

        ui_config.update_ui_config_atomic(_commit)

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
        canonical_box = [email]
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
                active_users[ag] = matched_live_user
            if ag == "agy" and str(cfg.get("standalone_active_user") or "").strip().lower() == email_low:
                cfg["standalone_active_user"] = matched_live_user

        ui_config.update_ui_config_atomic(_del)
        _delete_keychain_secret(_slot_keychain_service(canonical_box[0], ag), canonical_box[0])
        if canonical_box[0] != email:
            _delete_keychain_secret(_slot_keychain_service(email, ag), email)
        self.invalidate_recent_usage_cache()
        return True, f"已移除 {ag.upper()} 独立账号槽位 {canonical_box[0]}"

    def switch_account(self, target: str, agent: str = "agy") -> tuple[bool, str]:
        ag = normalize_agent_id(agent)
        email = target.strip()
        email_low = email.lower()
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

        ok, secret_val = _read_keychain_secret(_slot_keychain_service(slot_user, ag), slot_user)
        if not ok or not secret_val:
            return (
                False,
                f"槽位 {slot_user} 未保存本机 Keychain 凭据，请先用该账号登录官方 {ag.upper()} 后点击「录入当前已登录号」。",
            )
        # 切号前后强制清空 3 秒实时额度缓存，杜绝前一个账号的额度在切号后被误写入新账号
        self.invalidate_recent_usage_cache()
        w_ok, w_err = _write_live_credential(ag, secret_val)
        if not w_ok:
            return False, f"写入 {ag.upper()} 官方登录槽位失败：{w_err}"
        self.invalidate_recent_usage_cache()

        def _mark_active(c: dict[str, Any]) -> None:
            c.setdefault("standalone_active_users", {})[ag] = slot_user
            if ag == "agy":
                c["standalone_active_user"] = slot_user

        ui_config.update_ui_config_atomic(_mark_active)
        return True, f"已通过独立槽位将 {ag.upper()} 切换到 {slot_user}"
