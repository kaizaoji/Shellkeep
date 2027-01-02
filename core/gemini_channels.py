"""ShellKeep 外部 AI 双通道引擎（零第三方依赖，纯 Python 3.11+ 标准库）：

1. 通道 A · `GeminiOAuthTunnelManager`（标准远程 HTTPS OAuth 2.1 MCP 连接器）：
   - 物理端口硬隔离：独立 `McpPublicTunnelServer` 仅监听回环随机专用端口，绝对不注册任何 `/api/*` 管理接口或控制台网页；
   - 标准 OAuth 2.1（PKCE `S256`）+ RFC 7591 动态客户端注册（DCR）+ RFC 9728 / RFC 8414 元数据 + 无状态 Streamable HTTP `POST /mcp`；
   - 5 分钟配对窗口 + 单请求 6 位一次性配对码（仅本机控制台可见，单请求 5 次/窗口 20 次上限）+ 本机二次点击「允许」防钓鱼；
   - 1 小时访问令牌 + 自动轮换刷新令牌（磁盘 0600 仅存 SHA-256 哈希）；急停时返回 `503` 不杀隧道保持临时域名稳定。
2. 通道 B · `FolderBridgeWatcher`（通用本地 `.bridge/` 共享文件夹桥接，统一协议 `bridge.v2`）：
   - 纯本地免网 `.bridge/` 共享目录收发队列（默认关闭且路径留空，仅用户手动选定目录并开启后才创建监听）；
   - 与 Agux 共用永不 unlink/replace 的 `.consumer.lock`（`O_RDWR|O_CREAT|O_NOFOLLOW|O_CLOEXEC` + `flock(LOCK_EX|LOCK_NB)` + `fstat==lstat` inode 校验）实现零冲突单消费者选主与故障 2 秒内自动接管；
   - 双向请求 JSON 全兼容（`id`/`req_id`、`body`/`text`/`message`/`prompt`、`consult`/`ask_terminal`/`notify`/`status`/`inspect`/`wait`/`read`/`reply`、`if_busy=queue` 按目标 FIFO 排队 + 共享 deadline）；
   - 统一唯一落盘 `outbox/<req_id>.json`（含 `schema: "bridge.v2"` 与双向字段别名）+ 原子更新 `LATEST_REPLY.md`。
"""

from __future__ import annotations

import base64
from collections import OrderedDict
import errno
import fcntl
import hashlib
import hmac
import html as html_lib
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import signal
import socket
import stat
import subprocess
import tempfile
import threading
import time
from typing import Any, Callable
import urllib.parse

from . import __version__, ai_bus, ai_gateway, config as ui_config, engine, mcp_server


REMOTE_ALLOWED_TOOLS: frozenset[str] = frozenset({"whoami", "list_terminals", "ask_terminal", "wait_for_reply"})
PAIRING_WINDOW_SEC = 300.0
PIN_TTL_SEC = 120.0
AUTH_CODE_TTL_SEC = 60.0
ACCESS_TOKEN_TTL_SEC = 3600.0
REFRESH_TOKEN_TTL_SEC = 30 * 86400.0
MAX_PIN_FAILS_PER_REQ = 5
MAX_PIN_FAILS_PER_WINDOW = 20
MAX_UNAPPROVED_DCR_CLIENTS = 16
MAX_TUNNEL_CONCURRENCY = 24
MAX_MCP_HTTP_BODY = 64 * 1024
MAX_OAUTH_HTTP_BODY = 16 * 1024
_TRYCF_URL_RE = re.compile(r"https://[a-z0-9-]+\.trycloudflare\.com\b", re.IGNORECASE)
_REQ_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_BRIDGE_MAX_FILE_BYTES = 32 * 1024
_BRIDGE_REPLY_MAX_WAIT_SEC = 180.0
_BRIDGE_RETENTION_SEC = 24 * 3600.0
_BRIDGE_MSG_MAP_MAX = 200
# 首轮等待超时后，Agux 侧目标不会主动通知本机，需低频补查；只查最近 2 小时的，避免一直打扰对方
_BRIDGE_AGUX_POLL_SEC = 10.0
_BRIDGE_AGUX_POLL_WINDOW_SEC = 2 * 3600.0
_BRIDGE_AGUX_POLL_BATCH = 3
# 最终结果没写成功（磁盘满、权限等）时的重试间隔
_BRIDGE_SETTLE_RETRY_SEC = 5.0
# outbox 里出现这些状态即为最终结果，不允许再被等待中 / 超时等中间态覆盖
_BRIDGE_TERMINAL_STATUSES = ("replied", "failed", "stopped", "interrupted")


def _sha256_hex(raw: str) -> str:
    return hashlib.sha256(str(raw or "").encode("utf-8")).hexdigest()


def _pkce_s256(verifier: str) -> str:
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def _validate_redirect_uri(uri: str) -> tuple[bool, str]:
    s = str(uri or "").strip()
    if not s or len(s) > 512 or "#" in s or "*" in s or any(ch in s for ch in (" ", "\t", "\r", "\n")):
        return False, "回调地址格式非法"
    try:
        parsed = urllib.parse.urlparse(s)
    except ValueError:
        return False, "回调地址无法解析"
    scheme = (parsed.scheme or "").lower()
    host = (parsed.hostname or "").lower()
    if not host:
        return False, "回调地址缺少主机名"
    if scheme == "http":
        if host in ("localhost", "127.0.0.1", "::1"):
            return True, ""
        return False, "HTTP 回调仅允许本机回环地址（RFC 8252）"
    if scheme != "https":
        return False, "回调地址必须使用 https://"
    try:
        ip = ipaddress.ip_address(host)
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved:
            return False, "HTTPS 回调不允许指向私网 IP"
    except ValueError:
        if host.endswith((".local", ".internal", ".localhost")):
            return False, "HTTPS 回调不允许指向本机保留域名"
    return True, ""


def _parse_basic_auth(header_val: str) -> tuple[str, str]:
    if not header_val or not header_val.startswith("Basic "):
        return "", ""
    try:
        raw = base64.b64decode(header_val[6:].strip()).decode("utf-8")
        cid, sep, secret = raw.partition(":")
        return (urllib.parse.unquote(cid), urllib.parse.unquote(secret)) if sep else ("", "")
    except Exception:
        return "", ""


class _TunnelThreadingHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True


# =====================================================================
# 通道 A：远程 HTTPS Streamable HTTP MCP + OAuth 2.1 DCR + Cloudflare Tunnel
# =====================================================================

class GeminiOAuthTunnelManager:
    """专用隔离端口 HTTPS MCP 服务器 + OAuth 2.1 DCR 状态机 + `cloudflared` 生命周期管理。"""

    def __init__(self, gateway: ai_gateway.AiGateway, *, service: Any = None) -> None:
        self.gateway = gateway
        self.service = service
        self._lock = threading.RLock()
        self._concurrency_sem = threading.BoundedSemaphore(MAX_TUNNEL_CONCURRENCY)

        self._httpd: _TunnelThreadingHTTPServer | None = None
        self._http_thread: threading.Thread | None = None
        self._local_port: int = 0

        self._cf_proc: subprocess.Popen[str] | None = None
        self._cf_thread: threading.Thread | None = None
        self._tunnel_mode: str = "quick"
        self._public_origin: str = ""
        self._tunnel_state: str = "stopped"  # stopped | starting | running | error
        self._tunnel_error: str = ""
        self._started_at: float = 0.0

        # 5 分钟配对窗口 + 未批准 DCR 临时环 + 待确认 OAuth 授权请求
        self._pairing_until: float = 0.0
        self._pairing_window_fails: int = 0
        self._dcr_pending: OrderedDict[str, dict[str, Any]] = OrderedDict()
        self._auth_requests: OrderedDict[str, dict[str, Any]] = OrderedDict()
        self._auth_codes: OrderedDict[str, dict[str, Any]] = OrderedDict()

        # 已持久化批准的客户端与令牌（磁盘 0600 仅存哈希）
        self._clients: dict[str, dict[str, Any]] = {}
        self._access_tokens: dict[str, dict[str, Any]] = {}
        self._refresh_tokens: dict[str, dict[str, Any]] = {}
        self._loaded_root: str = ""

    def _bump(self) -> None:
        if self.service is not None and hasattr(self.service, "_bump_state_rev"):
            try:
                self.service._bump_state_rev()
            except Exception:
                pass

    def _log(self, level: str, title: str, detail: str) -> None:
        if self.service is not None and hasattr(self.service, "_add_log"):
            try:
                self.service._add_log("ai", level, title, detail)
            except Exception:
                pass

    def _store_file(self) -> Path:
        return engine.STATE_ROOT / "gemini_oauth_grants.json"

    def _ensure_loaded_locked(self) -> None:
        cur_root = str(engine.STATE_ROOT)
        if self._loaded_root == cur_root:
            return
        self._loaded_root = cur_root
        self._clients.clear()
        self._access_tokens.clear()
        self._refresh_tokens.clear()
        loaded = engine._read_private_owner_file(self._store_file(), max_bytes=1024 * 1024)
        if loaded is None:
            return
        try:
            doc = json.loads(loaded[1])
        except ValueError:
            return
        if not isinstance(doc, dict):
            return
        now = time.time()
        for cid, cobj in (doc.get("clients") or {}).items():
            if isinstance(cobj, dict):
                self._clients[str(cid)] = dict(cobj)
        for th, tobj in (doc.get("access_tokens") or {}).items():
            if isinstance(tobj, dict) and float(tobj.get("expires_at") or 0.0) > now:
                self._access_tokens[str(th)] = dict(tobj)
        for rh, robj in (doc.get("refresh_tokens") or {}).items():
            if isinstance(robj, dict) and float(robj.get("expires_at") or 0.0) > now:
                self._refresh_tokens[str(rh)] = dict(robj)

    def _persist_locked(self) -> None:
        now = time.time()
        self._access_tokens = {k: v for k, v in self._access_tokens.items() if float(v.get("expires_at") or 0.0) > now}
        self._refresh_tokens = {k: v for k, v in self._refresh_tokens.items() if float(v.get("expires_at") or 0.0) > now}
        doc = {
            "schema": "shellkeep.gemini_oauth.v1",
            "updated_at": round(now, 3),
            "clients": self._clients,
            "access_tokens": self._access_tokens,
            "refresh_tokens": self._refresh_tokens,
        }
        try:
            engine.ensure_state_dirs()
            engine.write_private_json(self._store_file(), doc)
        except OSError:
            pass

    def _prune_ephemeral_locked(self) -> None:
        now = time.time()
        for k in [k for k, v in self._dcr_pending.items() if now - float(v.get("created_at") or 0.0) > 900.0]:
            self._dcr_pending.pop(k, None)
        for k in [k for k, v in self._auth_requests.items() if float(v.get("expires_at") or 0.0) < now]:
            self._auth_requests.pop(k, None)
        for k in [k for k, v in self._auth_codes.items() if float(v.get("expires_at") or 0.0) < now]:
            self._auth_codes.pop(k, None)

    def _is_pairing_armed_locked(self) -> bool:
        return time.time() < self._pairing_until

    def arm_pairing(self, duration_sec: float = PAIRING_WINDOW_SEC) -> dict[str, Any]:
        with self._lock:
            self._ensure_loaded_locked()
            self._pairing_until = time.time() + max(60.0, min(600.0, float(duration_sec)))
            self._pairing_window_fails = 0
        self._bump()
        self._log("info", "开启远程连接器配对窗口", "已开放 5 分钟 OAuth 配对窗口，请在远程连接器完成添加并在本机核对确认。")
        return self.public_status(client_is_local=True)

    def disarm_pairing(self) -> dict[str, Any]:
        with self._lock:
            self._pairing_until = 0.0
            self._auth_requests.clear()
        self._bump()
        return self.public_status(client_is_local=True)

    def decide_auth_request(self, req_id: str, decision: str) -> dict[str, Any]:
        allow = str(decision or "").strip().lower() in ("allow", "approve")
        with self._lock:
            self._prune_ephemeral_locked()
            req = self._auth_requests.get(str(req_id or "").strip())
            if req is None:
                return {"ok": False, "code": "NOT_FOUND", "error": "该配对请求不存在或已过期。"}
            if allow:
                req["local_approved"] = True
                req["denied"] = False
            else:
                req["denied"] = True
                req["local_approved"] = False
        self._bump()
        self._log("ok" if allow else "warn", "远程连接器配对决定", f"{'已批准' if allow else '已拒绝'} {req.get('client_name')}（{req.get('redirect_host')}）")
        return {"ok": True, "approved": allow, "status": self.public_status(client_is_local=True)}

    def revoke_all(self, *, client_id: str = "") -> dict[str, Any]:
        with self._lock:
            self._ensure_loaded_locked()
            if client_id:
                self._clients.pop(client_id, None)
                self._access_tokens = {k: v for k, v in self._access_tokens.items() if v.get("client_id") != client_id}
                self._refresh_tokens = {k: v for k, v in self._refresh_tokens.items() if v.get("client_id") != client_id}
            else:
                self._clients.clear()
                self._access_tokens.clear()
                self._refresh_tokens.clear()
            self._auth_codes.clear()
            self._auth_requests.clear()
            self._persist_locked()
        self.gateway.revoke_external_grants(principal_kind="remote_oauth_mcp")
        self._bump()
        self._log("warn", "撤销远程连接器授权", "已撤销全部远程 OAuth 访问令牌并清理在途确认记录。")
        return {"ok": True, "status": self.public_status(client_is_local=True)}

    # ---------- 专用端口 HTTP 服务器（物理隔离：无任何管理接口） ----------
    def ensure_local_listener(self, *, pinned_origin: str = "") -> int:
        """启动或复用独立隔离端口的 Streamable HTTP + OAuth 2.1 本地监听服务（仅 127.0.0.1）。"""
        with self._lock:
            if pinned_origin:
                self._public_origin = pinned_origin.rstrip("/")
            if self._httpd is not None and self._local_port > 0:
                return self._local_port
            mgr = self

            class TunnelMcpHandler(BaseHTTPRequestHandler):
                protocol_version = "HTTP/1.1"
                timeout = 15

                def log_message(self, format: str, *args: Any) -> None:
                    return

                def setup(self) -> None:
                    super().setup()
                    try:
                        self.request.settimeout(15.0)
                    except OSError:
                        pass

                def _origin(self) -> str:
                    with mgr._lock:
                        if mgr._public_origin:
                            return mgr._public_origin
                    return f"http://127.0.0.1:{mgr._local_port}"

                def _send_cors_headers(self) -> None:
                    self.send_header("Access-Control-Allow-Origin", "*")
                    self.send_header("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS")
                    self.send_header("Access-Control-Allow-Headers", "Authorization, Content-Type, Accept, Mcp-Session-Id, MCP-Protocol-Version, Last-Event-ID")
                    self.send_header("Access-Control-Expose-Headers", "Mcp-Session-Id, WWW-Authenticate, MCP-Protocol-Version")

                def _send_bytes(self, status: int, body: bytes, content_type: str, extra_headers: dict[str, str] | None = None) -> None:
                    # 强制关闭短连接：防止 401/413/503 未读请求体或 cloudflared 连接复用造成 HTTP/1.1 帧错位
                    self.close_connection = True
                    self.send_response(status)
                    self.send_header("Connection", "close")
                    self.send_header("Content-Type", content_type)
                    self.send_header("Content-Length", str(len(body)))
                    self.send_header("Cache-Control", "no-store")
                    self._send_cors_headers()
                    for k, v in (extra_headers or {}).items():
                        self.send_header(k, v)
                    self.end_headers()
                    if body:
                        self.wfile.write(body)

                def _send_json(self, status: int, data: dict[str, Any], extra_headers: dict[str, str] | None = None) -> None:
                    raw = json.dumps(data, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
                    self._send_bytes(status, raw, "application/json; charset=utf-8", extra_headers=extra_headers)

                def _read_limited(self, limit: int) -> bytes | None:
                    if self.headers.get("Transfer-Encoding"):
                        return None
                    raw_len = self.headers.get("Content-Length") or "0"
                    if not raw_len.isdigit():
                        return None
                    length = int(raw_len)
                    if length < 0 or length > limit:
                        return None
                    return self.rfile.read(length) if length > 0 else b""

                def do_OPTIONS(self) -> None:
                    self.close_connection = True
                    self.send_response(HTTPStatus.NO_CONTENT)
                    self.send_header("Connection", "close")
                    self._send_cors_headers()
                    self.send_header("Content-Length", "0")
                    self.end_headers()

                def do_DELETE(self) -> None:
                    path = self.path.split("?", 1)[0]
                    if path == "/mcp":
                        self._send_bytes(HTTPStatus.METHOD_NOT_ALLOWED, b"", "text/plain; charset=utf-8", extra_headers={"Allow": "POST, OPTIONS"})
                        return
                    self._send_json(404, {"error": "not_found"})

                def do_GET(self) -> None:
                    if not mgr._concurrency_sem.acquire(blocking=False):
                        self._send_json(503, {"error": "server_busy"})
                        return
                    try:
                        self._handle_get()
                    finally:
                        mgr._concurrency_sem.release()

                def do_POST(self) -> None:
                    if not mgr._concurrency_sem.acquire(blocking=False):
                        self._send_json(503, {"error": "server_busy"})
                        return
                    try:
                        self._handle_post()
                    finally:
                        mgr._concurrency_sem.release()

                def _handle_get(self) -> None:
                    parsed = urllib.parse.urlparse(self.path)
                    path = parsed.path
                    qs = urllib.parse.parse_qs(parsed.query)
                    origin = self._origin()

                    if path in ("/.well-known/oauth-protected-resource", "/.well-known/oauth-protected-resource/mcp"):
                        self._send_json(200, {
                            "resource": f"{origin}/mcp",
                            "authorization_servers": [origin],
                            "bearer_methods_supported": ["header"],
                            "scopes_supported": ["mcp:tools"],
                        })
                        return

                    if path in ("/.well-known/oauth-authorization-server", "/.well-known/openid-configuration"):
                        self._send_json(200, {
                            "issuer": origin,
                            "authorization_endpoint": f"{origin}/oauth/authorize",
                            "token_endpoint": f"{origin}/oauth/token",
                            "registration_endpoint": f"{origin}/oauth/register",
                            "response_types_supported": ["code"],
                            "grant_types_supported": ["authorization_code", "refresh_token"],
                            "code_challenge_methods_supported": ["S256"],
                            "token_endpoint_auth_methods_supported": ["none", "client_secret_post", "client_secret_basic"],
                            "scopes_supported": ["mcp:tools"],
                            "authorization_response_iss_parameter_supported": True,
                        })
                        return

                    if path == "/oauth/authorize":
                        st_code, html_body, extra_hdr = mgr._handle_authorize_get(qs, origin)
                        self._send_bytes(st_code, html_body.encode("utf-8"), "text/html; charset=utf-8", extra_headers={
                            "X-Frame-Options": "DENY",
                            "Content-Security-Policy": "default-src 'none'; connect-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'",
                            **extra_hdr,
                        })
                        return

                    if path == "/oauth/authorize/status":
                        req_id = (qs.get("req_id") or [""])[0]
                        res_st = mgr._handle_authorize_status(req_id, origin)
                        self._send_json(200, res_st)
                        return

                    if path == "/mcp":
                        self._send_bytes(HTTPStatus.METHOD_NOT_ALLOWED, b"", "text/plain; charset=utf-8", extra_headers={"Allow": "POST, OPTIONS"})
                        return

                    if path == "/health":
                        self._send_json(200, {"ok": True, "service": "shellkeep-mcp-tunnel", "version": __version__})
                        return

                    self._send_json(404, {"error": "not_found"})

                def _handle_post(self) -> None:
                    path = self.path.split("?", 1)[0]
                    origin = self._origin()

                    if path == "/oauth/register":
                        raw = self._read_limited(MAX_OAUTH_HTTP_BODY)
                        if raw is None:
                            self._send_json(413, {"error": "invalid_client_metadata", "error_description": "Payload too large"})
                            return
                        try:
                            body = json.loads(raw.decode("utf-8") or "{}")
                        except ValueError:
                            self._send_json(400, {"error": "invalid_client_metadata"})
                            return
                        code, resp = mgr._handle_dcr_register(body if isinstance(body, dict) else {})
                        self._send_json(code, resp)
                        return

                    if path == "/oauth/authorize":
                        raw = self._read_limited(MAX_OAUTH_HTTP_BODY)
                        if raw is None:
                            self._send_json(413, {"error": "invalid_request"})
                            return
                        form = urllib.parse.parse_qs(raw.decode("utf-8", errors="ignore"))
                        cookie_hdr = self.headers.get("Cookie") or ""
                        code, ctype, content, extra_hdr = mgr._handle_authorize_post(form, cookie_hdr, origin)
                        self._send_bytes(code, content.encode("utf-8"), ctype, extra_headers={
                            "X-Frame-Options": "DENY",
                            "Content-Security-Policy": "default-src 'none'; connect-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'",
                            **extra_hdr,
                        })
                        return

                    if path == "/oauth/token":
                        raw = self._read_limited(MAX_OAUTH_HTTP_BODY)
                        if raw is None:
                            self._send_json(413, {"error": "invalid_request"})
                            return
                        ct = (self.headers.get("Content-Type") or "").lower()
                        if "application/json" in ct:
                            try:
                                raw_j = json.loads(raw.decode("utf-8") or "{}")
                                form_d = {str(k): str(v) for k, v in raw_j.items()} if isinstance(raw_j, dict) else {}
                            except ValueError:
                                form_d = {}
                        else:
                            qs_f = urllib.parse.parse_qs(raw.decode("utf-8", errors="ignore"))
                            form_d = {k: (v[0] if v else "") for k, v in qs_f.items()}
                        basic_id, basic_sec = _parse_basic_auth(self.headers.get("Authorization") or "")
                        code, resp = mgr._handle_token_post(form_d, basic_id, basic_sec, origin)
                        self._send_json(code, resp)
                        return

                    if path == "/mcp":
                        auth_hdr = self.headers.get("Authorization") or ""
                        bearer = auth_hdr[7:].strip() if auth_hdr.startswith("Bearer ") else ""
                        if not bearer:
                            www = f'Bearer realm="shellkeep", resource_metadata="{origin}/.well-known/oauth-protected-resource/mcp", scope="mcp:tools"'
                            self._send_json(401, {"error": "unauthorized", "error_description": "Bearer token required"}, extra_headers={"WWW-Authenticate": www})
                            return
                        grant = mgr._verify_access_token(bearer, expected_resource=f"{origin}/mcp")
                        if grant is None:
                            www = (
                                f'Bearer realm="shellkeep", resource_metadata="{origin}/.well-known/oauth-protected-resource/mcp", '
                                f'scope="mcp:tools", error="invalid_token", error_description="Access token expired or invalid"'
                            )
                            self._send_json(401, {"error": "invalid_token"}, extra_headers={"WWW-Authenticate": www})
                            return
                        if mgr.gateway.bus.is_halted():
                            self._send_json(503, {"jsonrpc": "2.0", "id": None, "error": {"code": -32000, "message": "BUS_HALTED: AI 通信已急停暂停"}})
                            return
                        proto_hdr = (self.headers.get("MCP-Protocol-Version") or "").strip()
                        if proto_hdr and proto_hdr not in mcp_server.SUPPORTED_PROTOCOL_VERSIONS:
                            self._send_json(400, {"error": "unsupported_protocol_version"})
                            return
                        raw = self._read_limited(MAX_MCP_HTTP_BODY)
                        if raw is None:
                            self._send_json(413, {"error": "payload_too_large"})
                            return
                        try:
                            rpc_msg = json.loads(raw.decode("utf-8"))
                        except ValueError:
                            self._send_json(400, {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}})
                            return
                        if isinstance(rpc_msg, list):
                            self._send_json(400, {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Batch requests are not supported"}})
                            return
                        if not isinstance(rpc_msg, dict):
                            self._send_json(400, {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid JSON-RPC request"}})
                            return
                        st_mcp, resp_mcp = mgr._handle_mcp_rpc(rpc_msg, grant)
                        if st_mcp == 202:
                            self._send_bytes(202, b"", "application/json; charset=utf-8")
                        else:
                            self._send_json(st_mcp, resp_mcp or {})
                        return

                    self._send_json(404, {"error": "not_found"})

            httpd = _TunnelThreadingHTTPServer(("127.0.0.1", 0), TunnelMcpHandler)
            port = int(httpd.server_address[1])
            t = threading.Thread(target=httpd.serve_forever, name="shellkeep-mcp-tunnel-http", daemon=True)
            t.start()
            self._httpd = httpd
            self._http_thread = t
            self._local_port = port
            return port

    def _handle_dcr_register(self, body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        with self._lock:
            self._ensure_loaded_locked()
            self._prune_ephemeral_locked()
            if not self._is_pairing_armed_locked():
                return 403, {"error": "registration_closed", "error_description": "请在 ShellKeep「AI 接入中心 → 远程与桥接」先点击开启 5 分钟配对窗口。"}
            raw_uris = body.get("redirect_uris")
            if not isinstance(raw_uris, list) or not raw_uris or len(raw_uris) > 8:
                return 400, {"error": "invalid_redirect_uri", "error_description": "redirect_uris 必须为非空数组"}
            clean_uris: list[str] = []
            for u in raw_uris:
                ok_u, err_u = _validate_redirect_uri(str(u or ""))
                if not ok_u:
                    return 400, {"error": "invalid_redirect_uri", "error_description": err_u}
                clean_uris.append(str(u).strip())
            auth_method = str(body.get("token_endpoint_auth_method") or "client_secret_basic").strip()
            if auth_method not in ("none", "client_secret_post", "client_secret_basic"):
                auth_method = "client_secret_basic"
            cname = ai_gateway.clean_display_text(body.get("client_name") or "远程连接器", 48)
            cid = "skc_" + secrets.token_urlsafe(12)
            csecret = "" if auth_method == "none" else ("sks_" + secrets.token_urlsafe(24))
            now = int(time.time())
            rec = {
                "client_id": cid,
                "client_secret_hash": _sha256_hex(csecret) if csecret else "",
                "client_name": cname,
                "redirect_uris": clean_uris,
                "token_endpoint_auth_method": auth_method,
                "created_at": now,
            }
            self._dcr_pending[cid] = rec
            while len(self._dcr_pending) > MAX_UNAPPROVED_DCR_CLIENTS:
                self._dcr_pending.popitem(last=False)
            resp: dict[str, Any] = {
                "client_id": cid,
                "client_id_issued_at": now,
                "client_name": cname,
                "redirect_uris": clean_uris,
                "grant_types": ["authorization_code", "refresh_token"],
                "response_types": ["code"],
                "token_endpoint_auth_method": auth_method,
            }
            if csecret:
                resp["client_secret"] = csecret
                resp["client_secret_expires_at"] = 0
            return 201, resp

    def _lookup_client_locked(self, client_id: str) -> dict[str, Any] | None:
        return self._clients.get(client_id) or self._dcr_pending.get(client_id)

    def _handle_authorize_get(self, qs: dict[str, list[str]], origin: str) -> tuple[int, str, dict[str, str]]:
        client_id = (qs.get("client_id") or [""])[0].strip()
        redirect_uri = (qs.get("redirect_uri") or [""])[0].strip()
        response_type = (qs.get("response_type") or [""])[0].strip()
        state = (qs.get("state") or [""])[0]
        challenge = (qs.get("code_challenge") or [""])[0].strip()
        ch_method = (qs.get("code_challenge_method") or [""])[0].strip()
        resource = (qs.get("resource") or [f"{origin}/mcp"])[0].strip().rstrip("/")

        with self._lock:
            self._ensure_loaded_locked()
            self._prune_ephemeral_locked()
            if not self._is_pairing_armed_locked():
                return 403, self._render_simple_page("配对窗口未开启", "请先在 Mac 上的 ShellKeep「AI 接入中心 → 远程与桥接」点击「开启 5 分钟配对」，然后刷新本页。"), {}
            client = self._lookup_client_locked(client_id)
            if client is None:
                return 400, self._render_simple_page("未知客户端", "client_id 未注册或配对已过期，请在外部连接器重新发起添加。"), {}
            if redirect_uri not in (client.get("redirect_uris") or []):
                return 400, self._render_simple_page("回调地址不匹配", "redirect_uri 与注册记录不一致，已拦截。"), {}
            if response_type != "code" or ch_method != "S256" or len(challenge) < 32:
                return 400, self._render_simple_page("缺少 PKCE S256 参数", "OAuth 2.1 强制要求 response_type=code 与 PKCE S256。"), {}
            req_id = "ar_" + secrets.token_urlsafe(12)
            pin = f"{secrets.randbelow(1_000_000):06d}"
            csrf_tok = secrets.token_urlsafe(18)
            r_host = urllib.parse.urlparse(redirect_uri).hostname or ""
            now = time.time()
            self._auth_requests[req_id] = {
                "req_id": req_id,
                "client_id": client_id,
                "client_name": client.get("client_name") or "远程连接器",
                "redirect_uri": redirect_uri,
                "redirect_host": r_host,
                "state": state,
                "code_challenge": challenge,
                "resource": resource,
                "pin": pin,
                "csrf_hash": _sha256_hex(csrf_tok),
                "fails": 0,
                "pin_verified": False,
                "local_approved": False,
                "denied": False,
                "code_issued": "",
                "created_at": now,
                "expires_at": now + PIN_TTL_SEC,
            }
            while len(self._auth_requests) > 16:
                self._auth_requests.popitem(last=False)

        self._bump()
        cookie = f"sk_oauth_csrf={csrf_tok}; HttpOnly; SameSite=Lax; Path=/oauth/authorize" + ("; Secure" if origin.startswith("https://") else "")
        cname_h = html_lib.escape(str(client.get("client_name") or "远程连接器"))
        host_h = html_lib.escape(r_host)
        html_page = f"""<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>ShellKeep 授权配对</title>
<style>body{{font-family:-apple-system,BlinkMacSystemFont,sans-serif;background:#0e1c39;color:#edf5ff;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0;padding:20px}}
.card{{max-width:420px;width:100%;background:rgba(255,255,255,.07);border:1px solid rgba(160,210,255,.22);border-radius:20px;padding:26px;box-sizing:border-box}}
h1{{font-size:18px;margin:0 0 8px}}p{{font-size:13px;color:#b8cbe6;line-height:1.55;margin:0 0 14px}}
.meta{{background:rgba(0,0,0,.22);border-radius:12px;padding:10px 12px;font-size:12px;margin-bottom:16px}}
input{{width:100%;box-sizing:border-box;font-size:24px;letter-spacing:6px;text-align:center;padding:12px;border-radius:12px;border:1px solid rgba(160,210,255,.35);background:rgba(0,0,0,.28);color:#fff;font-family:ui-monospace,Menlo,monospace}}
button{{width:100%;margin-top:14px;padding:12px;border-radius:12px;border:0;background:linear-gradient(125deg,#a7f8f0,#81d6ff,#99b6ff);color:#072644;font-weight:700;font-size:14px;cursor:pointer}}</style></head>
<body><div class="card"><h1>ShellKeep 远程连接器配对</h1>
<p>应用 <strong>{cname_h}</strong> 正在请求连接你的 Mac ShellKeep 总线。</p>
<div class="meta">回调域名：<strong>{host_h}</strong><br>权限范围：<code>mcp:tools</code>（仅限你在本机勾选的项目）</div>
<form method="POST" action="/oauth/authorize">
<input type="hidden" name="req_id" value="{html_lib.escape(req_id)}">
<input type="hidden" name="csrf" value="{html_lib.escape(csrf_tok)}">
<label for="pin" style="display:block;font-size:12px;color:#b8cbe6;margin-bottom:6px">请输入本机 ShellKeep 窗口显示的 6 位配对码：</label>
<input id="pin" name="pin" inputmode="numeric" pattern="[0-9]{{6}}" maxlength="6" autocomplete="one-time-code" required autofocus placeholder="000000">
<button type="submit">验证配对码</button>
</form></div></body></html>"""
        return 200, html_page, {"Set-Cookie": cookie}

    def _issue_auth_code_locked(self, req: dict[str, Any], origin: str) -> str:
        if req.get("code_issued"):
            return str(req["code_issued"])
        code = "skac_" + secrets.token_urlsafe(24)
        cid = str(req["client_id"])
        # 客户端经用户双确认后正式持久化
        if cid in self._dcr_pending and cid not in self._clients:
            self._clients[cid] = dict(self._dcr_pending.pop(cid))
            self._persist_locked()
        self._auth_codes[code] = {
            "client_id": cid,
            "client_name": req.get("client_name") or "远程连接器",
            "redirect_uri": req["redirect_uri"],
            "code_challenge": req["code_challenge"],
            "resource": req.get("resource") or f"{origin}/mcp",
            "expires_at": time.time() + AUTH_CODE_TTL_SEC,
            "used": False,
        }
        req["code_issued"] = code
        return code

    def _build_callback_url(self, req: dict[str, Any], code: str, origin: str) -> str:
        params: dict[str, str] = {"code": code, "iss": origin}
        if req.get("state"):
            params["state"] = str(req["state"])
        sep = "&" if "?" in str(req["redirect_uri"]) else "?"
        return f"{req['redirect_uri']}{sep}{urllib.parse.urlencode(params)}"

    def _handle_authorize_post(self, form: dict[str, list[str]], cookie_hdr: str, origin: str) -> tuple[int, str, str, dict[str, str]]:
        req_id = (form.get("req_id") or [""])[0].strip()
        csrf_form = (form.get("csrf") or [""])[0].strip()
        pin_in = re.sub(r"\s+", "", (form.get("pin") or [""])[0])

        cookie_csrf = ""
        for part in cookie_hdr.split(";"):
            k, _, v = part.strip().partition("=")
            if k == "sk_oauth_csrf":
                cookie_csrf = v.strip()

        approved_cb = ""
        pin_failed = False
        with self._lock:
            self._prune_ephemeral_locked()
            req = self._auth_requests.get(req_id)
            if req is None or req.get("denied"):
                return 400, "text/html; charset=utf-8", self._render_simple_page("配对请求已失效", "该授权请求已过期或被拒绝，请重新发起连接。"), {}
            if not csrf_form or not cookie_csrf or not hmac.compare_digest(csrf_form, cookie_csrf) or not hmac.compare_digest(_sha256_hex(csrf_form), str(req.get("csrf_hash") or "")):
                return 403, "text/html; charset=utf-8", self._render_simple_page("安全校验失败", "CSRF 校验未通过，请刷新重新发起授权。"), {}
            if not hmac.compare_digest(pin_in, str(req.get("pin") or "")):
                req["fails"] = int(req.get("fails") or 0) + 1
                self._pairing_window_fails += 1
                if req["fails"] >= MAX_PIN_FAILS_PER_REQ:
                    self._auth_requests.pop(req_id, None)
                if self._pairing_window_fails >= MAX_PIN_FAILS_PER_WINDOW:
                    self._pairing_until = 0.0
                    self._auth_requests.clear()
                pin_failed = True
            else:
                req["pin_verified"] = True
                if req.get("local_approved"):
                    code = self._issue_auth_code_locked(req, origin)
                    approved_cb = self._build_callback_url(req, code, origin)
                    self._auth_requests.pop(req_id, None)

        self._bump()
        if pin_failed:
            return 403, "text/html; charset=utf-8", self._render_simple_page("配对码错误", "配对码不匹配，请核对本机 ShellKeep 窗口显示的 6 位数字。"), {}
        if approved_cb:
            # 用 200 + location.replace 跳转，避免 Chrome 对表单提交后的 302 执行 form-action 'self' 拦截
            redir_html = (
                '<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><title>授权成功</title></head>'
                '<body><p>授权成功，正在返回连接器…</p>'
                f'<script>window.location.replace({json.dumps(approved_cb)});</script></body></html>'
            )
            return 200, "text/html; charset=utf-8", redir_html, {}
        wait_html = f"""<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>等待本机确认</title>
<style>body{{font-family:-apple-system,BlinkMacSystemFont,sans-serif;background:#0e1c39;color:#edf5ff;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0;padding:20px}}
.card{{max-width:420px;width:100%;background:rgba(255,255,255,.07);border:1px solid rgba(160,210,255,.22);border-radius:20px;padding:26px;text-align:center}}</style></head>
<body><div class="card"><h1 style="font-size:18px;margin:0 0 10px">配对码已验证 ✓</h1>
<p style="font-size:13px;color:#b8cbe6;line-height:1.6">请回到 Mac 上的 ShellKeep 窗口，核对回调域名后点击<strong>「允许」</strong>完成授权，本页会自动跳转。</p></div>
<script>
const rid={json.dumps(req_id)};
async function poll(){{
  try{{
    const r=await fetch('/oauth/authorize/status?req_id='+encodeURIComponent(rid));
    const d=await r.json();
    if(d.redirect_url){{ window.location.replace(d.redirect_url); return; }}
    if(d.status==='denied'||d.status==='expired'){{ document.body.innerHTML='<div class="card"><h1>授权已取消或过期</h1></div>'; return; }}
  }}catch(_e){{}}
  setTimeout(poll,1000);
}}
setTimeout(poll,700);
</script></body></html>"""
        return 200, "text/html; charset=utf-8", wait_html, {}

    def _handle_authorize_status(self, req_id: str, origin: str) -> dict[str, Any]:
        cb = ""
        with self._lock:
            self._prune_ephemeral_locked()
            req = self._auth_requests.get(str(req_id or "").strip())
            if req is None:
                return {"status": "expired"}
            if req.get("denied"):
                return {"status": "denied"}
            if req.get("pin_verified") and req.get("local_approved"):
                code = self._issue_auth_code_locked(req, origin)
                cb = self._build_callback_url(req, code, origin)
                self._auth_requests.pop(req_id, None)
        if cb:
            self._bump()
            return {"status": "approved", "redirect_url": cb}
        return {"status": "waiting_local_approval"}

    def _handle_token_post(
        self,
        form: dict[str, str],
        basic_id: str,
        basic_sec: str,
        origin: str,
    ) -> tuple[int, dict[str, Any]]:
        grant_type = str(form.get("grant_type") or "").strip()
        client_id = (basic_id or form.get("client_id") or "").strip()
        client_secret = (basic_sec or form.get("client_secret") or "").strip()

        with self._lock:
            self._ensure_loaded_locked()
            self._prune_ephemeral_locked()
            client = self._clients.get(client_id)
            if client is None:
                return 401, {"error": "invalid_client"}
            auth_method = str(client.get("token_endpoint_auth_method") or "none")
            if auth_method != "none":
                expected_hash = str(client.get("client_secret_hash") or "")
                if not client_secret or not hmac.compare_digest(_sha256_hex(client_secret), expected_hash):
                    return 401, {"error": "invalid_client"}

            now = time.time()
            if grant_type == "authorization_code":
                code = str(form.get("code") or "").strip()
                redirect_uri = str(form.get("redirect_uri") or "").strip()
                verifier = str(form.get("code_verifier") or "").strip()
                rec = self._auth_codes.get(code)
                if rec is None or rec.get("used"):
                    # 授权码重放：撤销该客户端令牌
                    if rec is not None and rec.get("used"):
                        self._access_tokens = {k: v for k, v in self._access_tokens.items() if v.get("client_id") != client_id}
                        self._refresh_tokens = {k: v for k, v in self._refresh_tokens.items() if v.get("client_id") != client_id}
                        self._persist_locked()
                    return 400, {"error": "invalid_grant"}
                if rec.get("client_id") != client_id or rec.get("redirect_uri") != redirect_uri:
                    return 400, {"error": "invalid_grant"}
                if not verifier or not hmac.compare_digest(_pkce_s256(verifier), str(rec.get("code_challenge") or "")):
                    return 400, {"error": "invalid_grant", "error_description": "PKCE verification failed"}
                rec["used"] = True
                res_aud = (form.get("resource") or rec.get("resource") or f"{origin}/mcp").strip().rstrip("/")
                status_t, resp_t, log_name = self._mint_token_pair_locked(client, res_aud, now)
            elif grant_type == "refresh_token":
                rt_raw = str(form.get("refresh_token") or "").strip()
                rt_hash = _sha256_hex(rt_raw)
                rt_rec = self._refresh_tokens.pop(rt_hash, None)
                if rt_rec is None or rt_rec.get("client_id") != client_id or float(rt_rec.get("expires_at") or 0.0) <= now:
                    return 400, {"error": "invalid_grant"}
                res_aud = (form.get("resource") or rt_rec.get("resource") or f"{origin}/mcp").strip().rstrip("/")
                status_t, resp_t, log_name = self._mint_token_pair_locked(client, res_aud, now)
            else:
                return 400, {"error": "unsupported_grant_type"}

        self._bump()
        self._log("ok", "远程连接器已授权", f"已为 {log_name} 签发 OAuth 2.1 访问令牌（1 小时有效，支持自动续期）。")
        return status_t, resp_t

    def _mint_token_pair_locked(self, client: dict[str, Any], resource: str, now: float) -> tuple[int, dict[str, Any], str]:
        access_tok = "sk_at_" + secrets.token_urlsafe(32)
        refresh_tok = "sk_rt_" + secrets.token_urlsafe(32)
        grant_id = "gr_" + secrets.token_hex(6)
        cid = str(client["client_id"])
        cname = str(client.get("client_name") or "远程连接器")
        self._access_tokens[_sha256_hex(access_tok)] = {
            "grant_id": grant_id,
            "client_id": cid,
            "client_name": cname,
            "resource": resource,
            "issued_at": round(now, 3),
            "expires_at": round(now + ACCESS_TOKEN_TTL_SEC, 3),
            "last_used_at": round(now, 3),
        }
        self._refresh_tokens[_sha256_hex(refresh_tok)] = {
            "grant_id": grant_id,
            "client_id": cid,
            "client_name": cname,
            "resource": resource,
            "issued_at": round(now, 3),
            "expires_at": round(now + REFRESH_TOKEN_TTL_SEC, 3),
        }
        self._persist_locked()
        return 200, {
            "access_token": access_tok,
            "token_type": "Bearer",
            "expires_in": int(ACCESS_TOKEN_TTL_SEC),
            "refresh_token": refresh_tok,
            "scope": "mcp:tools",
        }, cname

    def _verify_access_token(self, token: str, *, expected_resource: str = "") -> dict[str, Any] | None:
        th = _sha256_hex(token)
        now = time.time()
        with self._lock:
            self._ensure_loaded_locked()
            rec = self._access_tokens.get(th)
            if rec is None or float(rec.get("expires_at") or 0.0) <= now:
                return None
            rec_res = str(rec.get("resource") or "").rstrip("/")
            exp_res = str(expected_resource or "").rstrip("/")
            if exp_res and rec_res and rec_res != exp_res:
                return None
            rec["last_used_at"] = round(now, 3)
            return dict(rec)

    def _handle_mcp_rpc(self, msg: dict[str, Any], grant: dict[str, Any]) -> tuple[int, dict[str, Any] | None]:
        is_req = "id" in msg
        mid = msg.get("id")
        if msg.get("jsonrpc") != "2.0":
            return (400, {"jsonrpc": "2.0", "id": mid, "error": {"code": -32600, "message": "Invalid JSON-RPC version"}}) if is_req else (202, None)
        method = msg.get("method")
        if not isinstance(method, str) or not method:
            return (400, {"jsonrpc": "2.0", "id": mid, "error": {"code": -32600, "message": "Missing method"}}) if is_req else (202, None)
        if not is_req:
            return 202, None

        cname = str(grant.get("client_name") or "远程连接器")
        caller = ai_gateway.make_external_principal(
            kind="remote_oauth_mcp",
            principal_id=str(grant.get("client_id") or "gemini"),
            display_label=f"{cname} (HTTPS MCP)",
            transport="remote_oauth_mcp",
            grant_id=str(grant.get("grant_id") or ""),
            client_key="gemini_remote",
        )
        ai_gateway.record_client_seen("gemini_remote", client_name=cname, transport="https_oauth")

        def _direct_daemon(path: str, payload: dict[str, Any]) -> dict[str, Any]:
            insts = self.gateway.snapshot_terminals()
            if path == "/api/ai/whoami":
                return self.gateway.whoami(caller)
            if path == "/api/ai/terminals":
                return self.gateway.list_terminals(
                    caller,
                    scope="all",
                    project=str(payload.get("project") or ""),
                    agent=str(payload.get("agent") or ""),
                    instances=insts,
                )
            if path == "/api/ai/ask":
                return self.gateway.ask_terminal(
                    target=str(payload.get("target") or ""),
                    project=str(payload.get("project") or ""),
                    agent=str(payload.get("agent") or ""),
                    note_contains=str(payload.get("note_contains") or ""),
                    text=str(payload.get("text") or ""),
                    reason=str(payload.get("reason") or "remote_oauth_mcp"),
                    expect_reply=bool(payload.get("expect_reply", True)),
                    wait_sec=float(payload.get("wait_sec") if payload.get("wait_sec") is not None else 15.0),
                    dry_run=payload.get("dry_run") is True,
                    idempotency_key=str(payload.get("idempotency_key") or ""),
                    if_busy=str(payload.get("if_busy") or "reject"),
                    caller=caller,
                    instances=insts,
                )
            if path == "/api/ai/wait":
                return self.gateway.wait_for_reply(
                    str(payload.get("msg_id") or ""),
                    wait_sec=float(payload.get("wait_sec") if payload.get("wait_sec") is not None else 15.0),
                    caller=caller,
                )
            return {"ok": False, "code": "FORBIDDEN_TOOL", "error": "远程连接器未开放此工具"}

        srv = mcp_server.McpServer(
            daemon=_direct_daemon,
            default_scope="all",
            allowed_tools=set(REMOTE_ALLOWED_TOOLS),
        )
        reply = srv.handle(msg)
        return 200, reply

    @staticmethod
    def _render_simple_page(title: str, message: str) -> str:
        return (
            f"<!doctype html><html lang='zh-CN'><head><meta charset='utf-8'><title>{html_lib.escape(title)}</title>"
            "<style>body{font-family:-apple-system,sans-serif;background:#0e1c39;color:#edf5ff;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0;padding:20px}"
            ".card{max-width:420px;background:rgba(255,255,255,.07);border:1px solid rgba(160,210,255,.22);border-radius:20px;padding:26px}</style></head>"
            f"<body><div class='card'><h1 style='font-size:18px;margin:0 0 10px'>{html_lib.escape(title)}</h1><p style='font-size:13px;color:#b8cbe6;line-height:1.6'>{html_lib.escape(message)}</p></div></body></html>"
        )

    # ---------- cloudflared 隧道控制 ----------
    @staticmethod
    def find_cloudflared() -> str:
        return shutil.which("cloudflared") or ("/opt/homebrew/bin/cloudflared" if Path("/opt/homebrew/bin/cloudflared").is_file() else "")

    def start_tunnel(
        self,
        *,
        mode: str = "quick",
        named_token: str = "",
        custom_domain: str = "",
        arm_pairing_window: bool = True,
    ) -> dict[str, Any]:
        cf_bin = self.find_cloudflared()
        if not cf_bin:
            return {"ok": False, "code": "CLOUDFLARED_NOT_FOUND", "error": "本机未检测到 cloudflared（可通过 brew install cloudflared 安装），未自动下载第三方程序。"}
        eff_mode = "named" if str(mode or "").strip().lower() == "named" else "quick"
        clean_domain = ui_config._normalize_https_origin(custom_domain)
        if eff_mode == "named" and (not named_token.strip() or not clean_domain):
            return {"ok": False, "code": "INVALID_PARAMS", "error": "固定域名模式需要填写 Tunnel Token 与自定义 https:// 域名。"}

        self.stop_tunnel(keep_grants=True)
        local_port = self.ensure_local_listener(pinned_origin=clean_domain if eff_mode == "named" else "")
        env = os.environ.copy()
        if eff_mode == "named":
            env["TUNNEL_TOKEN"] = named_token.strip()
            cmd = [cf_bin, "tunnel", "--no-autoupdate", "--config", "/dev/null", "--protocol", "http2", "run"]
        else:
            cmd = [cf_bin, "tunnel", "--no-autoupdate", "--config", "/dev/null", "--protocol", "http2", "--url", f"http://127.0.0.1:{local_port}"]

        with self._lock:
            self._tunnel_mode = eff_mode
            self._tunnel_state = "starting"
            self._tunnel_error = ""
            self._started_at = time.time()
            self._public_origin = clean_domain if eff_mode == "named" else ""
            if arm_pairing_window:
                self._pairing_until = time.time() + PAIRING_WINDOW_SEC
                self._pairing_window_fails = 0

        try:
            proc = subprocess.Popen(
                cmd,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
                text=True,
                env=env,
                start_new_session=True,
            )
        except OSError as exc:
            with self._lock:
                self._tunnel_state = "error"
                self._tunnel_error = f"启动 cloudflared 失败：{exc}"
            self._bump()
            return {"ok": False, "error": self._tunnel_error}

        ready_ev = threading.Event()

        def _watch_stderr() -> None:
            registered = False
            try:
                assert proc.stderr is not None
                for line in proc.stderr:
                    m = _TRYCF_URL_RE.search(line)
                    if m and eff_mode == "quick":
                        url_found = m.group(0).rstrip("/")
                        with self._lock:
                            self._public_origin = url_found
                            self._tunnel_state = "running"
                            self._tunnel_error = ""
                        if registered:
                            ready_ev.set()
                        self._bump()
                    if "Registered tunnel connection" in line or ("Connection " in line and "registered" in line.lower()):
                        registered = True
                        with self._lock:
                            if eff_mode == "named" or self._public_origin:
                                self._tunnel_state = "running"
                                self._tunnel_error = ""
                                ready_ev.set()
                        self._bump()
            except Exception:
                pass
            rc = proc.poll()
            with self._lock:
                if self._cf_proc is proc:
                    if self._tunnel_state != "stopped":
                        self._tunnel_state = "error" if (rc not in (0, None)) else "stopped"
                        if rc not in (0, None) and not self._tunnel_error:
                            self._tunnel_error = f"cloudflared 已退出（exit={rc}）"
                    self._cf_proc = None
            ready_ev.set()
            self._bump()

        with self._lock:
            self._cf_proc = proc
            self._cf_thread = threading.Thread(target=_watch_stderr, name="shellkeep-cloudflared-watch", daemon=True)
            self._cf_thread.start()

        ready_ev.wait(timeout=12.0)
        with self._lock:
            if eff_mode == "named" and self._cf_proc is proc and proc.poll() is None:
                self._tunnel_state = "running"
            st = self.public_status(client_is_local=True)
        self._log("ok" if st["running"] else "warn", "启动远程 HTTPS MCP 隧道", st.get("mcp_url") or st.get("error") or "等待分配公网地址")
        if st["state"] in ("error", "stopped"):
            return {**st, "ok": False, "code": "TUNNEL_START_FAILED", "error": st.get("error") or "cloudflared 启动后立即退出，隧道未建立。"}
        return {"ok": True, **st}

    def stop_tunnel(self, *, keep_grants: bool = True) -> dict[str, Any]:
        proc_to_stop: subprocess.Popen[str] | None = None
        with self._lock:
            proc_to_stop = self._cf_proc
            self._cf_proc = None
            self._tunnel_state = "stopped"
            self._public_origin = ""
            self._tunnel_error = ""
            self._pairing_until = 0.0
            self._auth_requests.clear()
        if proc_to_stop is not None:
            try:
                os.killpg(os.getpgid(proc_to_stop.pid), signal.SIGTERM)
                proc_to_stop.wait(timeout=3.0)
            except Exception:
                try:
                    os.killpg(os.getpgid(proc_to_stop.pid), signal.SIGKILL)
                except Exception:
                    try:
                        proc_to_stop.kill()
                    except Exception:
                        pass
        if not keep_grants:
            self.revoke_all()
        self._bump()
        return {"ok": True, "status": self.public_status(client_is_local=True)}

    def shutdown(self) -> None:
        self.stop_tunnel(keep_grants=True)
        with self._lock:
            httpd = self._httpd
            self._httpd = None
            self._local_port = 0
        if httpd is not None:
            try:
                httpd.shutdown()
                httpd.server_close()
            except Exception:
                pass

    def public_status(self, *, client_is_local: bool = True) -> dict[str, Any]:
        """返回隧道与 OAuth 配对状态。非本机来源（局域网）绝对不下发任何 6 位配对码！"""
        now = time.time()
        with self._lock:
            self._ensure_loaded_locked()
            self._prune_ephemeral_locked()
            running = bool(self._tunnel_state == "running" and self._public_origin)
            pairing_left = max(0, int(self._pairing_until - now))
            pending_auths: list[dict[str, Any]] = []
            if client_is_local:
                for rid, r in self._auth_requests.items():
                    if r.get("denied"):
                        continue
                    pending_auths.append({
                        "req_id": rid,
                        "client_name": r.get("client_name") or "远程连接器",
                        "redirect_host": r.get("redirect_host") or "",
                        "pin": str(r.get("pin") or ""),
                        "pin_verified": bool(r.get("pin_verified")),
                        "local_approved": bool(r.get("local_approved")),
                        "expires_in": max(0, int(float(r.get("expires_at") or 0.0) - now)),
                    })
            grants_pub: list[dict[str, Any]] = []
            for cid, cobj in self._clients.items():
                last_used = max(
                    [float(t.get("last_used_at") or 0.0) for t in self._access_tokens.values() if t.get("client_id") == cid]
                    or [float(cobj.get("created_at") or 0.0)]
                )
                grants_pub.append({
                    "client_id": cid,
                    "client_name": cobj.get("client_name") or "远程连接器",
                    "last_used_at": last_used,
                })
            return {
                "cloudflared_installed": bool(self.find_cloudflared()),
                "state": self._tunnel_state,
                "running": running,
                "mode": self._tunnel_mode,
                "local_port": self._local_port,
                "public_origin": self._public_origin if client_is_local else "",
                "mcp_url": f"{self._public_origin}/mcp" if (self._public_origin and client_is_local) else "",
                "error": self._tunnel_error,
                "pairing_armed": pairing_left > 0,
                "pairing_expires_in": pairing_left,
                "pending_auth_requests": pending_auths,
                "authorized_clients": grants_pub,
            }


# =====================================================================
# 通道 B：纯本地免网 `.bridge/` 共享目录收发队列（与 Agux 单消费者零冲突协同）
# =====================================================================

class FolderBridgeWatcher:
    """监听用户选定的本地共享目录（`.bridge/`），
    通过永不替换的 `.consumer.lock`（`O_CLOEXEC` + `flock` + inode 校验）与 Agux 零冲突选主，执行统一协议 `bridge.v2`。"""

    def __init__(
        self,
        gateway: ai_gateway.AiGateway,
        *,
        service: Any = None,
        settle_sec: float = 0.45,
        reply_wait_sec: float = _BRIDGE_REPLY_MAX_WAIT_SEC,
    ) -> None:
        self.gateway = gateway
        self.service = service
        self.settle_sec = float(settle_sec)
        self.reply_wait_sec = float(reply_wait_sec)
        self._lock = threading.RLock()
        self._lifecycle_lock = threading.Lock()
        self._stop_ev = threading.Event()
        self._wake_ev = threading.Event()
        self._force_refresh: bool = False
        self._thread: threading.Thread | None = None
        self._bridge_dir: Path | None = None
        self._lock_fd: int | None = None
        self._role: str = "stopped"  # stopped | leader | standby | error
        self._peer_consumer: str = ""
        self._last_error: str = ""
        self._last_heartbeat_at: float = 0.0
        self._last_request_at: float = 0.0
        self._last_reply_at: float = 0.0
        self._processed_count: int = 0
        self._last_status_sig: str = ""
        self._file_stability: dict[str, tuple[int, int, float]] = {}
        self._seen_file_map: dict[str, dict[str, Any]] = {}
        self._inflight_req_ids: set[str] = set()
        self._workers: set[threading.Thread] = set()
        self._target_locks: dict[str, threading.Lock] = {}
        # msg_id -> {req_id, target_label, created_at, ...}：首轮等待结束后，迟到的回复 / 失败仍能找到要回写的 outbox 文件。
        # 映射读写与终态落盘共用 _settle_lock，保证等待线程的中间态不会覆盖已写好的最终结果（锁序：_settle_lock → _lock）
        self._settle_lock = threading.RLock()
        self._msg_req_map: dict[str, dict[str, Any]] = {}
        # 总线已有最终结果、但两份回执没写全的消息，由监听循环定期重试
        self._settle_retry: set[str] = set()
        # 代际编号：每次启动 / 停止递增（同时持 _settle_lock 与 _lock 修改）。监听线程与工作线程各自绑定启动时的
        # 编号和目录，停止超时后才退出的旧线程发现编号已变，就不得再碰新一代的消费锁、目录映射与状态
        self._gen: int = 0
        self._agux_poll_thread: threading.Thread | None = None
        gateway.bus.add_settlement_listener(self._on_message_settled)

    def _bump(self) -> None:
        if self.service is not None and hasattr(self.service, "_bump_state_rev"):
            try:
                self.service._bump_state_rev()
            except Exception:
                pass

    def _log(self, level: str, title: str, detail: str) -> None:
        if self.service is not None and hasattr(self.service, "_add_log"):
            try:
                self.service._add_log("ai", level, title, detail)
            except Exception:
                pass

    def _gen_current(self, gen: int | None) -> bool:
        """调用方所属的代际是否仍然有效；None 表示不属于任何一代（同步直接调用）。"""
        return gen is None or gen == self._gen

    def start(self, bridge_dir: str | Path) -> dict[str, Any]:
        norm_s = ui_config.normalize_bridge_dir(str(bridge_dir))
        if not norm_s:
            return {"ok": False, "code": "BRIDGE_DIR_INVALID", "error": "本地桥接目录路径无效，请重新选择有效文件夹。", **self.public_status(client_is_local=True)}
        target = Path(norm_s).resolve()
        with self._lifecycle_lock:
            with self._lock:
                if self._thread is not None and self._thread.is_alive() and self._bridge_dir == target and self._role in ("leader", "standby"):
                    self._force_refresh = True
                    self._wake_ev.set()
                    return {"ok": True, **self.public_status(client_is_local=True)}
            self._stop_unlocked()
            gen_stop = threading.Event()
            gen_wake = threading.Event()
            with self._settle_lock, self._lock:
                self._gen += 1
                self._bridge_dir = target
                self._settle_retry.clear()
                self._stop_ev = gen_stop
                self._wake_ev = gen_wake
                self._force_refresh = True
                self._last_error = ""
                self._last_status_sig = ""
                self._file_stability.clear()
                self._seen_file_map.clear()
                self._inflight_req_ids.clear()
                self._role = "starting"
                self._thread = threading.Thread(target=self._run_loop, args=(gen_stop, gen_wake, self._gen, target), name="shellkeep-folder-bridge", daemon=True)
                self._thread.start()
            # 等待首轮锁检测完成（最多 1s）
            for _ in range(20):
                with self._lock:
                    if self._role in ("leader", "standby", "error"):
                        break
                time.sleep(0.05)
        self._bump()
        st = self.public_status(client_is_local=True)
        if st.get("role") == "error":
            return {"ok": False, "error": st.get("error") or "无法初始化本地文件夹桥接目录。", **st}
        return {"ok": True, **st}

    def _stop_unlocked(self) -> None:
        self._stop_ev.set()
        self._wake_ev.set()
        t = self._thread
        if t is not None and t.is_alive():
            t.join(timeout=3.0)
        # 严格等待全部已认领的工作线程退出后才释放 .consumer.lock，避免新老消费者重叠写 outbox/seen.json
        with self._lock:
            workers = [w for w in self._workers if w.is_alive()]
        for w in workers:
            w.join(timeout=3.0)
        with self._settle_lock, self._lock:
            # 先作废代际再放锁：等待超时仍未退出的旧线程从此不能再写任何共享状态
            self._gen += 1
            self._workers = {w for w in self._workers if w.is_alive()}
            self._release_lock_locked()
            self._thread = None
            self._role = "stopped"
            self._peer_consumer = ""

    def stop(self) -> dict[str, Any]:
        with self._lifecycle_lock:
            self._stop_unlocked()
        self._bump()
        return {"ok": True, **self.public_status(client_is_local=True)}

    def wake(self, *, force_refresh: bool = True) -> None:
        """毫秒级唤醒监听线程（仅设置标志与事件，由监听线程自行刷新，杜绝跨线程字典竞态）。"""
        with self._lock:
            if force_refresh:
                self._force_refresh = True
            self._wake_ev.set()

    def kick_resume(self, bridge_dir: str | Path | None = None) -> dict[str, Any]:
        """总线从暂停恢复时调用：若监听线程已死/停止/异常或目录不一致则重新拉起并抢锁；
        若仍在运行则毫秒级唤醒并强制重刷 status.json 与立即补扫 inbox/ 积压请求。"""
        want_dir = ui_config.normalize_bridge_dir(str(bridge_dir)) if bridge_dir else ""
        with self._lifecycle_lock:
            with self._lock:
                alive = bool(self._thread is not None and self._thread.is_alive())
                cur_dir = self._bridge_dir
                cur_role = self._role
            target_dir = Path(want_dir).resolve() if want_dir else cur_dir
            if target_dir is None:
                return {"ok": False, "error": "未配置桥接目录", **self.public_status(client_is_local=True)}
            if alive and cur_dir == target_dir and cur_role in ("leader", "standby"):
                with self._lock:
                    self._force_refresh = True
                    self._wake_ev.set()
                return {"ok": True, "restarted": False, **self.public_status(client_is_local=True)}
        res = self.start(target_dir)
        return {**res, "restarted": True}

    def _release_lock_locked(self) -> None:
        if self._lock_fd is not None:
            try:
                fcntl.flock(self._lock_fd, fcntl.LOCK_UN)
            except OSError:
                pass
            try:
                os.close(self._lock_fd)
            except OSError:
                pass
            self._lock_fd = None

    def _try_acquire_leader(self, root: Path, gen: int | None = None) -> bool:
        with self._lock:
            if not self._gen_current(gen):
                return False
            if self._lock_fd is not None:
                return True
        try:
            root.mkdir(parents=True, exist_ok=True)
            for sub in ("inbox", "outbox", ".inflight", "processed", ".state"):
                (root / sub).mkdir(exist_ok=True)
            lock_p = root / ".consumer.lock"
            flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
            fd = os.open(str(lock_p), flags, 0o600)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError as exc:
                os.close(fd)
                if exc.errno in (errno.EWOULDBLOCK, errno.EAGAIN):
                    return False
                raise
            # 抢锁后严格校对 fstat == lstat (st_dev, st_ino)，防异常替换锁文件引发双消费者
            try:
                st_fd = os.fstat(fd)
                st_path = os.lstat(lock_p)
                if (st_fd.st_dev, st_fd.st_ino) != (st_path.st_dev, st_path.st_ino) or stat.S_ISLNK(st_path.st_mode):
                    fcntl.flock(fd, fcntl.LOCK_UN)
                    os.close(fd)
                    return False
            except OSError:
                try:
                    fcntl.flock(fd, fcntl.LOCK_UN)
                except OSError:
                    pass
                os.close(fd)
                return False
            # 先换上本目录的映射再宣布持锁：监听回调以持锁为准，不会拿旧目录的映射写新目录
            with self._settle_lock, self._lock:
                if not self._gen_current(gen):
                    # 抢锁期间桥接已停止或换代：只放掉自己刚拿到的锁
                    try:
                        fcntl.flock(fd, fcntl.LOCK_UN)
                    except OSError:
                        pass
                    os.close(fd)
                    return False
                self._load_msg_map(root)
                self._load_seen(root)
                self._lock_fd = fd
                # 同在临界区内写：避免刚放锁交给别的消费者，又被标回 shellkeep
                self._write_consumer_status(root, "shellkeep")
                self._write_readme(root)
            self._recover_orphaned_inflight(root, gen)
            # 未持锁期间（重启、待机、停止）发生的终态没有回写过，抢到锁后统一补上
            for msg_id in self._mapped_msg_ids():
                self._reconcile_message(root, msg_id, gen)
            return self._gen_current(gen)
        except PermissionError as exc:
            self._mark_error(gen, f"无权限访问桥接目录（可能受 macOS 桌面文件夹 TCC 限制）：{exc}")
            return False
        except OSError as exc:
            self._mark_error(gen, f"桥接目录初始化失败：{exc}")
            return False

    def _mark_error(self, gen: int | None, message: str) -> None:
        with self._lock:
            if self._gen_current(gen):
                self._role = "error"
                self._last_error = message

    @staticmethod
    def _atomic_write_text(dest: Path, text: str, mode: int = 0o644) -> None:
        parent = dest.parent
        parent.mkdir(parents=True, exist_ok=True)
        # 严格校验写入父目录与目标本身非符号链接且归属当前用户，防软链接逃逸写任意文件
        dir_fd = os.open(str(parent), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            st_d = os.fstat(dir_fd)
            if not stat.S_ISDIR(st_d.st_mode) or st_d.st_uid != os.getuid():
                raise OSError("桥接目标目录属主校验失败")
            if dest.is_symlink():
                raise OSError("拒绝覆盖符号链接目标文件")
        finally:
            os.close(dir_fd)
        fd, tmp_name = tempfile.mkstemp(prefix=f".{dest.name}.sk.", suffix=".tmp", dir=str(parent))
        tmp_p = Path(tmp_name)
        try:
            os.fchmod(fd, mode)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(text)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp_p, dest)
        except Exception:
            try:
                tmp_p.unlink(missing_ok=True)
            except OSError:
                pass
            raise

    def _write_consumer_status(self, root: Path, consumer_name: str) -> None:
        doc = {
            "schema": "bridge.v2",
            "consumer": consumer_name,
            "pid": os.getpid(),
            "updated_at": round(time.time(), 3),
        }
        try:
            self._atomic_write_text(root / ".consumer_status.json", json.dumps(doc, ensure_ascii=False, indent=2) + "\n", mode=0o600)
        except OSError:
            pass

    def _read_peer_consumer(self, root: Path) -> str:
        try:
            doc = json.loads((root / ".consumer_status.json").read_text(encoding="utf-8"))
            if isinstance(doc, dict) and doc.get("consumer"):
                return str(doc["consumer"])
        except Exception:
            pass
        return "其他守护进程（如 Agux）"

    def _write_readme(self, root: Path) -> None:
        readme = """# ShellKeep × Agux 本地 AI 会商桥接目录（.bridge · 协议 bridge.v2）

任何支持本地目录读写的桌面 AI 客户端或脚本，都可以通过本目录与本机终端里的 AI Agent（如 `#K87`、Claude Code、Codex、AGY、Pi 及 Agux 会话）双向通信：

1. **查看在线终端**：先读 `status.json`（只含用户已授权的项目；若 `updated_at` 超过 60 秒未更新，请提醒用户确认 ShellKeep / Agux 桥接已开启）。
2. **发起提问或通知**：在 `inbox/` 新建一个 JSON 文件（如 `inbox/req_001.json`），兼容两种写法：
   ```json
   {
     "req_id": "req_001",
     "action": "ask_terminal",
     "target": "#K87",
     "text": "请帮我核查当前分支的构建状态并回复摘要",
     "if_busy": "reject",
     "wait_sec": 60
   }
   ```
   也兼容 `id` / `body` / `message` / `prompt`，动作支持 `consult` / `ask_terminal` / `notify` / `send` / `list` / `status` / `inspect` / `resolve` / `wait` / `read` / `reply`；目标忙碌时可传 `"if_busy": "queue"` 按目标串行排队。
3. **查看回复**：
   - 结果统一写入 `outbox/<req_id>.json`，最新一条已完成回复同时镜像到单文件 `LATEST_REPLY.md`。
   - 若 `outbox/<req_id>.json` 中 `status` 为 `waiting_reply` / `queued` / `held_confirm`，**切勿连续循环重读**！请先告知用户已发出，待用户说「查看回复」后再读 `LATEST_REPLY.md` 或 `outbox/<req_id>.json`。
   - 即使已显示 `timeout`，对方稍后回复时同一个 `outbox/<req_id>.json` 与 `LATEST_REPLY.md` 会自动更新，无需重发。
4. **安全说明**：仅限用户已放行的项目，绝不触碰普通 Shell 与高危免审批终端；默认直接投递，若用户开启了「首次发送确认」，需其在宿主机 2 分钟内点击「允许」，否则返回 `CONFIRM_TIMEOUT`。
   - 返回 `EXTERNAL_PROJECT_NOT_ALLOWED` 时，请改用 `candidates` 里的终端，或请用户放行 `blocked_project`。
"""
        try:
            self._atomic_write_text(root / "README.md", readme, mode=0o644)
        except OSError:
            pass

    def _bridge_principal(self) -> dict[str, Any]:
        return ai_gateway.make_external_principal(
            kind="folder_bridge",
            principal_id="local_folder",
            display_label="本地文件夹桥接",
            transport="folder_bridge",
            client_key="local_folder_bridge",
        )

    def _refresh_status_snapshot(
        self,
        root: Path,
        *,
        force: bool = False,
        force_halted_fallback: bool = False,
        gen: int | None = None,
    ) -> None:
        caller = self._bridge_principal()
        bus_halted = bool(self.gateway.bus.is_halted())
        lst: dict[str, Any] | None = None
        try:
            lst = self.gateway.list_terminals(caller, scope="all")
        except Exception:
            if not force_halted_fallback:
                return
            lst = {
                "mode": ui_config.normalize_ai_access(ui_config.load_ui_config(readonly=True).get("ai_access")).get("mode") or "off",
                "bus_halted": bus_halted,
                "terminals": [],
            }
        now_ts = round(time.time(), 1)
        terms = lst.get("terminals") if isinstance(lst.get("terminals"), list) else []
        eff_halted = bool(lst.get("bus_halted") or bus_halted)
        compact_sig = json.dumps([lst.get("mode"), eff_halted, terms], ensure_ascii=False, sort_keys=True)
        if not force and compact_sig == self._last_status_sig and (root / "status.json").is_file():
            # 每 15 秒心跳刷新一次 updated_at
            try:
                if (time.time() - (root / "status.json").stat().st_mtime) < 15.0:
                    return
            except OSError:
                pass
        snap = {
            "schema": "bridge.v2",
            "protocol": "bridge.v2",
            "daemon_online": True,
            "active_consumer": "shellkeep",
            "consumer": "shellkeep",
            "mode": lst.get("mode") or "off",
            "bus_halted": eff_halted,
            "updated_at": now_ts,
            "terminals": terms,
            "hint": (
                "当前 AI 通信已暂停：inbox/ 新请求将原位保留，点击「恢复通信」后自动补扫执行。"
                if eff_halted
                else (lst.get("hint") or "在 inbox/<req_id>.json 写入 JSON 请求，结果见 outbox/<req_id>.json 或 LATEST_REPLY.md。")
            ),
        }
        payload = json.dumps(snap, ensure_ascii=False, indent=2) + "\n"
        with self._settle_lock:
            # 列终端可能较慢，写之前再确认仍是当前代际，避免旧线程把已交出的目录标成在线
            if not self._gen_current(gen):
                return
            self._last_status_sig = compact_sig
            try:
                self._atomic_write_text(root / "status.json", payload, mode=0o644)
                self._atomic_write_text(root / "terminals.json", payload, mode=0o644)
                with self._lock:
                    self._last_heartbeat_at = time.time()
            except OSError:
                pass

    def _load_seen(self, root: Path) -> None:
        seen_p = root / ".state" / "seen.json"
        self._seen_file_map = {}
        try:
            if seen_p.is_file() and not seen_p.is_symlink():
                doc = json.loads(seen_p.read_text(encoding="utf-8"))
                if isinstance(doc, dict):
                    self._seen_file_map = {str(k): dict(v) for k, v in doc.items() if isinstance(v, dict)}
        except Exception:
            self._seen_file_map = {}

    def _save_seen(self, root: Path) -> None:
        now = time.time()
        trimmed = {
            k: v for k, v in self._seen_file_map.items()
            if (now - float(v.get("at") or 0.0)) <= _BRIDGE_RETENTION_SEC
        }
        if len(trimmed) > 256:
            ordered = sorted(trimmed.items(), key=lambda kv: float(kv[1].get("at") or 0.0))
            trimmed = dict(ordered[-256:])
        self._seen_file_map = trimmed
        try:
            self._atomic_write_text(root / ".state" / "seen.json", json.dumps(trimmed, ensure_ascii=False, indent=2) + "\n", mode=0o600)
        except OSError:
            pass

    # ---------- 迟到回复 / 终态回写 ----------
    def _load_msg_map(self, root: Path) -> None:
        self._msg_req_map = {}
        raw, _ = self._safe_read_regular_file(root / ".state", "msg_req_map.json", max_bytes=1024 * 1024)
        if raw is None:
            return
        try:
            doc = json.loads(raw.decode("utf-8"))
        except ValueError:
            return
        if isinstance(doc, dict):
            self._msg_req_map = {
                str(k): dict(v) for k, v in doc.items()
                if isinstance(v, dict) and _REQ_ID_RE.match(str(v.get("req_id") or ""))
            }

    def _save_msg_map_locked(self, root: Path) -> None:
        now = time.time()
        alive = [(k, v) for k, v in self._msg_req_map.items() if (now - float(v.get("created_at") or 0.0)) <= _BRIDGE_RETENTION_SEC]
        alive.sort(key=lambda kv: float(kv[1].get("created_at") or 0.0))
        self._msg_req_map = dict(alive[-_BRIDGE_MSG_MAP_MAX:])
        try:
            self._atomic_write_text(root / ".state" / "msg_req_map.json", json.dumps(self._msg_req_map, ensure_ascii=False, indent=2) + "\n", mode=0o600)
        except OSError:
            pass

    def _mapped_msg_ids(self) -> list[str]:
        with self._settle_lock:
            return list(self._msg_req_map.keys())

    def _register_msg(
        self,
        root: Path,
        msg_id: str,
        *,
        req_id: str,
        target_label: str,
        reply_ext: str,
        compat: bool,
        gen: int | None = None,
    ) -> None:
        with self._settle_lock:
            if not self._gen_current(gen):
                return
            self._msg_req_map[msg_id] = {
                "req_id": req_id,
                "target_label": target_label,
                "created_at": round(time.time(), 3),
                "reply_ext": reply_ext,
                "compat": bool(compat),
                "settled": "",
            }
            self._save_msg_map_locked(root)
        # 登记之前消息可能已经有结果（用户秒批、目标秒回），立即对账一次
        self._reconcile_message(root, msg_id, gen)

    def _is_msg_settled(self, msg_id: str) -> bool:
        with self._settle_lock:
            return bool((self._msg_req_map.get(msg_id) or {}).get("settled"))

    def _outbox_terminal_status(self, root: Path, req_id: str, msg_id: str = "") -> str:
        """outbox 里这条请求已落盘的最终状态，没有则返回空串；给出 msg_id 时要求是同一条消息（req_id 可能被复用）。"""
        raw, _ = self._safe_read_regular_file(root / "outbox", f"{req_id}.json", max_bytes=256 * 1024)
        if raw is None:
            return ""
        try:
            doc = json.loads(raw.decode("utf-8"))
        except ValueError:
            return ""
        if not isinstance(doc, dict) or (msg_id and str(doc.get("msg_id") or "") not in ("", msg_id)):
            return ""
        status = str(doc.get("status") or "")
        return status if status in _BRIDGE_TERMINAL_STATUSES else ""

    def _write_unless_settled(
        self,
        msg_id: str,
        write: Callable[[dict[str, Any]], bool],
        doc: dict[str, Any],
        *,
        root: Path | None = None,
        req_id: str = "",
        gen: int | None = None,
    ) -> bool:
        """所有中间态（等待中 / 超时等）的统一写入口。总线已有结果就直接落最终结果；
        总线、映射或 outbox 任一处已是终态都放弃写入，绝不把答复覆盖回「等待中」。"""
        if msg_id and root is not None and self._reconcile_message(root, msg_id, gen):
            return False
        with self._settle_lock:
            if not self._gen_current(gen):
                return False
            if msg_id and (self._is_msg_settled(msg_id) or (root is not None and self._outbox_terminal_status(root, req_id, msg_id))):
                return False
            return write(doc)

    def _on_message_settled(self, rec: dict[str, Any]) -> None:
        """总线终态回调：当前实例持有消费锁时立即回写；未持锁的由抢锁后的对账补上。"""
        with self._settle_lock:
            root = self._bridge_dir
            if self._lock_fd is None or root is None:
                return
            self._apply_settlement_locked(root, rec)

    def _reconcile_message(self, root: Path, msg_id: str, gen: int | None = None) -> bool:
        """按总线记录补写最终结果；返回这条已登记的消息在总线上是否已有最终结果。"""
        # 先在锁外取总线记录：总线锁必须先于 _settle_lock，反向获取会死锁
        rec = self.gateway.bus.get_message(msg_id)
        if rec is None or not ai_bus.is_settled_record(rec):
            return False
        with self._settle_lock:
            entry = self._msg_req_map.get(msg_id)
            if entry is None or not self._gen_current(gen):
                return False
            if entry.get("settled") != rec.get("status"):
                self._apply_settlement_locked(root, rec)
            return True

    def _retry_failed_settlements(self, root: Path, gen: int | None = None) -> None:
        with self._settle_lock:
            pending = list(self._settle_retry) if self._gen_current(gen) else []
        for msg_id in pending:
            if not self._reconcile_message(root, msg_id, gen):
                with self._settle_lock:
                    if self._gen_current(gen):
                        self._settle_retry.discard(msg_id)

    def _apply_settlement_locked(self, root: Path, rec: dict[str, Any]) -> None:
        msg_id = str(rec.get("msg_id") or "")
        status = str(rec.get("status") or "")
        entry = self._msg_req_map.get(msg_id)
        # 已拿到真实回复后，不允许更早的失败记录倒灌覆盖
        if entry is None or (entry.get("settled") == "replied" and status != "replied"):
            return
        req_id = str(entry["req_id"])
        target = rec.get("target") or {}
        now = time.time()
        doc: dict[str, Any] = {
            "ok": status in ("replied", "delivered"),
            "req_id": req_id,
            "status": status if status in ("replied", "delivered", "interrupted") else "failed",
            "msg_id": msg_id,
            "thread_id": rec.get("thread_id") or "",
            "hop": rec.get("hop"),
            "target": {k: target.get(k) or "" for k in ("project", "agent", "short_id")},
            "elapsed_sec": round(max(0.0, now - float(entry.get("created_at") or now)), 1),
            "updated_at": round(now, 3),
        }
        reply_text = str(rec.get("reply_text") or "")
        if status == "replied":
            doc.update({
                "replied": True,
                "reply_text": reply_text,
                "reply_source": rec.get("reply_source") or "explicit_reply",
                "replied_at": rec.get("replied_at") or 0.0,
                "message": "对方已完成处理并回传答复。",
            })
        elif status == "delivered":
            doc["message"] = "通知已送达目标终端。"
        else:
            doc.update({
                "code": str(rec.get("error_code") or "DELIVERY_FAILED"),
                "error": str(rec.get("error_detail") or "消息未送达或目标会话已中断。"),
                "ai_instruction": "请查看 error 字段向用户说明，切勿盲目重试。",
            })
        wrote = self._write_outbox_response(
            root,
            req_id,
            doc,
            also_responses_dir=bool(entry.get("compat")),
            reply_ext=str(entry.get("reply_ext") or ""),
        )
        if wrote and status == "replied":
            wrote = self._write_latest_reply_md(root, req_id, str(entry.get("target_label") or ""), reply_text, "replied")
        if not wrote:
            # 两份回执没写全就不标记已结算，由监听循环定期重试，重启后抢锁对账也会再补
            if msg_id not in self._settle_retry:
                self._settle_retry.add(msg_id)
                self._log("warn", "桥接结果写入失败", f"请求 {req_id} 的结果没有完整写入桥接目录，将自动重试，请检查磁盘空间与目录权限。")
            return
        self._settle_retry.discard(msg_id)
        if status == "replied":
            with self._lock:
                self._last_reply_at = now
        entry["settled"] = status
        self._save_msg_map_locked(root)
        self._bump()

    def _poll_late_agux_replies(self) -> None:
        """首轮等待已结束的 Agux 目标：在独立线程里低频补查，避免网络慢时拖住收件扫描。"""
        if self._agux_poll_thread is not None and self._agux_poll_thread.is_alive():
            return
        now = time.time()
        with self._settle_lock, self._lock:
            cand = [
                mid for mid, e in self._msg_req_map.items()
                if not e.get("settled")
                and (now - float(e.get("created_at") or 0.0)) <= _BRIDGE_AGUX_POLL_WINDOW_SEC
                and e.get("req_id") not in self._inflight_req_ids
            ]
        due = []
        for mid in reversed(cand):
            rec = self.gateway.bus.get_message(mid)
            if rec is not None and (rec.get("target") or {}).get("owner_bus") == "agux" and rec.get("status") in ("delivered", "processing"):
                due.append(mid)
            if len(due) >= _BRIDGE_AGUX_POLL_BATCH:
                break
        if not due:
            return

        def _poll() -> None:
            for mid in due:
                try:
                    self.gateway.bus.try_auto_advance_message(mid)
                except Exception as exc:
                    self._log("warn", "补查 Agux 迟到回复失败", str(exc)[:200])

        self._agux_poll_thread = threading.Thread(target=_poll, name="shellkeep-bridge-agux-poll", daemon=True)
        self._agux_poll_thread.start()

    def _recover_orphaned_inflight(self, root: Path, gen: int | None = None) -> None:
        """重启或接管锁后发现上次崩溃遗留在 `.inflight/` 的请求：绝不自动重投敲第二次回车。
        已登记过总线消息的说明确实发出或挂起过，继续等它的结果；其余统一标为 SEND_RESULT_UNKNOWN 并持久化防重。"""
        inflight_dir = root / ".inflight"
        if not inflight_dir.is_dir():
            return
        with self._settle_lock:
            mapped = {str(e["req_id"]): (mid, dict(e)) for mid, e in self._msg_req_map.items()}
        for fp in list(inflight_dir.iterdir()):
            if not self._gen_current(gen):
                return
            if fp.is_symlink() or not fp.is_file():
                continue
            parts = fp.name.rsplit(".", 3)
            stem = parts[0] if len(parts) == 4 else fp.stem
            req_id = stem if _REQ_ID_RE.match(stem) else f"orphan_{secrets.token_hex(3)}"
            raw_hash = ""
            try:
                raw_b = fp.read_bytes()[:_BRIDGE_MAX_FILE_BYTES]
                req_obj, _ = self._parse_lenient_request(raw_b.decode("utf-8", errors="replace"), req_id)
                if req_obj is not None:
                    req_id = req_obj["req_id"]
                    raw_hash = _sha256_hex(json.dumps(req_obj, ensure_ascii=False, sort_keys=True))
            except OSError:
                pass
            if req_id in mapped:
                msg_id, entry = mapped[req_id]
                if not entry.get("settled"):
                    compat = bool(entry.get("compat"))
                    ext = str(entry.get("reply_ext") or "")
                    self._write_unless_settled(
                        msg_id,
                        lambda doc, rid=req_id, also=compat, rext=ext: self._write_outbox_response(
                            root, rid, doc, also_responses_dir=also, reply_ext=rext
                        ),
                        {
                            "ok": True,
                            "req_id": req_id,
                            "msg_id": msg_id,
                            "status": "waiting_reply",
                            "message": "桥接服务重启过，请求此前已提交，仍在等待结果；有结果后本文件会自动更新。",
                            "updated_at": round(time.time(), 3),
                        },
                        root=root,
                        req_id=req_id,
                        gen=gen,
                    )
                self._mark_done(root, fp, req_id, raw_hash or "orphan", gen)
                continue
            if self._outbox_settled_after_claim(root, req_id, fp):
                # 结果已写好、只差归档时退出：保留已有结果，不改写成「结果未知」
                self._mark_done(root, fp, req_id, raw_hash or "orphan", gen)
                continue
            with self._settle_lock:
                if not self._gen_current(gen):
                    return
                wrote = self._write_outbox_response(root, req_id, {
                    "ok": False,
                    "req_id": req_id,
                    "status": "unknown_result",
                    "code": "SEND_RESULT_UNKNOWN",
                    "error": "上次守护进程退出或切换时该请求处于投递中，无法确认是否已送达，为防止重复执行已停止自动重投。请先查看目标终端再决定是否改用新 req_id 重发。",
                    "updated_at": round(time.time(), 3),
                })
                if wrote:
                    with self._lock:
                        self._seen_file_map[req_id] = {"hash": raw_hash or "orphan", "status": "unknown_result", "at": round(time.time(), 3)}
                        self._save_seen(root)
                    try:
                        os.replace(fp, root / "processed" / f"{fp.name}.recovered")
                    except OSError:
                        pass

    def _outbox_settled_after_claim(self, root: Path, req_id: str, inflight_path: Path) -> bool:
        """outbox 的最终结果是否写于本次认领之后；更早的属于复用同一 req_id 的旧请求，不能当成这次的结果。"""
        if not self._outbox_terminal_status(root, req_id):
            return False
        try:
            # 认领靠改名完成，改名会刷新 ctime
            return (root / "outbox" / f"{req_id}.json").stat().st_mtime_ns >= inflight_path.stat().st_ctime_ns
        except OSError:
            return False

    @staticmethod
    def _normalize_v2_response(req_id: str, data: dict[str, Any]) -> dict[str, Any]:
        doc = dict(data)
        doc["schema"] = "bridge.v2"
        doc["consumer"] = str(doc.get("consumer") or "shellkeep")
        doc["id"] = str(doc.get("id") or req_id)
        doc["req_id"] = str(doc.get("req_id") or req_id)
        code = str(doc.get("code") or doc.get("error_code") or "").strip()
        if code:
            doc["code"] = code
            doc["error_code"] = code
        err = str(doc.get("error") or "").strip()
        msg = str(doc.get("message") or "").strip()
        if err and not msg:
            doc["message"] = err
        elif msg and not err and doc.get("ok") is False:
            doc["error"] = msg
        rep = str(doc.get("reply_text") or doc.get("reply") or "")
        if rep:
            doc["reply_text"] = rep
            doc["reply"] = rep
        if "updated_at" not in doc:
            doc["updated_at"] = round(time.time(), 3)
        return doc

    def _write_outbox_response(
        self,
        root: Path,
        req_id: str,
        data: dict[str, Any],
        *,
        also_responses_dir: bool = False,
        reply_ext: str = "",
    ) -> bool:
        safe_id = req_id if _REQ_ID_RE.match(req_id) else "invalid_req"
        norm = self._normalize_v2_response(safe_id, data)
        text = json.dumps(norm, ensure_ascii=False, indent=2) + "\n"
        try:
            self._atomic_write_text(root / "outbox" / f"{safe_id}.json", text, mode=0o644)
            if reply_ext == ".reply.json":
                self._atomic_write_text(root / "outbox" / f"{safe_id}.reply.json", text, mode=0o644)
            if also_responses_dir or (root / "responses").is_dir():
                self._atomic_write_text(root / "responses" / f"{safe_id}.json", text, mode=0o644)
            return True
        except OSError:
            return False

    def _write_latest_reply_md(self, root: Path, req_id: str, target_label: str, reply_text: str, status: str) -> bool:
        ts = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime())
        md = (
            f"# 最新终端回复（`{req_id}`）\n\n"
            f"- **目标终端**：{target_label}\n"
            f"- **状态**：`{status}`\n"
            f"- **更新时间**：{ts}\n\n"
            f"---\n\n{reply_text}\n"
        )
        try:
            self._atomic_write_text(root / "LATEST_REPLY.md", md, mode=0o644)
            return True
        except OSError:
            return False

    @staticmethod
    def _parse_lenient_request(raw_text: str, fallback_stem: str) -> tuple[dict[str, Any] | None, str]:
        s = raw_text.lstrip("\ufeff").strip()
        if s.startswith("```"):
            lines = s.splitlines()
            if len(lines) >= 2 and lines[-1].strip() == "```":
                s = "\n".join(lines[1:-1]).strip()
        try:
            obj = json.loads(s)
        except ValueError as exc:
            return None, f"JSON 格式错误：{exc}"
        if not isinstance(obj, dict):
            return None, "请求内容必须是 JSON 对象"
        req_id = str(obj.get("req_id") or obj.get("id") or fallback_stem).strip()
        if not _REQ_ID_RE.match(req_id):
            return None, "req_id 只允许字母、数字、点、下划线和连字符（≤64 字符）"
        raw_action = str(obj.get("action") or obj.get("tool") or obj.get("op") or "").strip().lower()
        target = str(obj.get("target") or obj.get("locator") or "").strip()
        text = str(obj.get("body") or obj.get("text") or obj.get("message") or obj.get("prompt") or "").strip()
        if not raw_action:
            raw_action = "ask_terminal" if (target or text) else "list_terminals"

        has_explicit_expect = "expect_reply" in obj and isinstance(obj.get("expect_reply"), bool)
        if raw_action in ("consult", "ask", "ask_terminal"):
            action = "ask_terminal"
            expect_reply = bool(obj.get("expect_reply")) if has_explicit_expect else True
        elif raw_action in ("notify", "send", "send_to_terminal"):
            action = "ask_terminal"
            expect_reply = bool(obj.get("expect_reply")) if has_explicit_expect else False
        elif raw_action in ("list", "list_terminals", "terminals", "status"):
            action = "list_terminals"
            expect_reply = False
        elif raw_action in ("inspect", "resolve", "resolve_target"):
            action = "resolve_target"
            expect_reply = False
        elif raw_action in ("wait", "wait_for_reply"):
            action = "wait_for_reply"
            expect_reply = False
        elif raw_action in ("read", "read_message"):
            action = "read_message"
            expect_reply = False
        elif raw_action in ("reply", "reply_message", "reply_terminal"):
            action = "reply_message"
            expect_reply = False
        else:
            return None, (
                f"不支持的 action：{raw_action}"
                "（支持 consult/ask_terminal/notify/send/list/status/inspect/resolve/wait/read/reply）"
            )

        if_busy = str(obj.get("if_busy") or "reject").strip().lower()
        if if_busy not in ("reject", "queue"):
            if_busy = "reject"

        raw_wait = obj.get("wait_sec") if obj.get("wait_sec") is not None else obj.get("timeout_seconds")
        wait_sec: float | None = None
        if raw_wait is not None and not isinstance(raw_wait, bool):
            try:
                wait_sec = max(5.0, min(_BRIDGE_REPLY_MAX_WAIT_SEC, float(raw_wait)))
            except (TypeError, ValueError):
                wait_sec = None

        reply_ext = str(obj.get("reply_ext") or "").strip()
        if reply_ext not in ("", ".reply.json"):
            reply_ext = ""

        return {
            "req_id": req_id,
            "action": action,
            "raw_action": raw_action,
            "target": target,
            "project": str(obj.get("project") or "").strip(),
            "agent": str(obj.get("agent") or "").strip(),
            "text": text,
            "msg_id": str(obj.get("msg_id") or "").strip(),
            "expect_reply": expect_reply,
            "if_busy": if_busy,
            "wait_sec": wait_sec,
            "final": bool(obj.get("final", True)),
            "reply_ext": reply_ext,
            "reason": str(obj.get("reason") or "folder_bridge").strip()[:60],
        }, ""

    def _safe_read_regular_file(self, dir_path: Path, fname: str, *, max_bytes: int = _BRIDGE_MAX_FILE_BYTES) -> tuple[bytes | None, str]:
        """使用 `dir_fd` + `O_NOFOLLOW | O_NONBLOCK` 防止软链接/FIFO/硬链接穿越与超限读取。"""
        dir_fd = -1
        file_fd = -1
        try:
            dir_fd = os.open(str(dir_path), os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0))
            flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
            file_fd = os.open(fname, flags, dir_fd=dir_fd)
            st = os.fstat(file_fd)
            if not stat.S_ISREG(st.st_mode):
                return None, "只允许普通文件（拒绝目录/管道/设备）"
            if st.st_uid != os.getuid():
                return None, "文件属主不匹配"
            if st.st_nlink != 1:
                return None, "拒绝硬链接文件"
            if st.st_size <= 0 or st.st_size > max_bytes:
                return None, f"文件大小必须在 1 ~ {max_bytes} 字节之间"
            chunks: list[bytes] = []
            total = 0
            while True:
                part = os.read(file_fd, 4096)
                if not part:
                    break
                total += len(part)
                if total > max_bytes:
                    return None, f"文件超过 {max_bytes // 1024}KB 上限"
                chunks.append(part)
            return b"".join(chunks), ""
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                return None, "拒绝符号链接文件"
            return None, f"安全打开失败：{exc}"
        finally:
            if file_fd >= 0:
                try:
                    os.close(file_fd)
                except OSError:
                    pass
            if dir_fd >= 0:
                try:
                    os.close(dir_fd)
                except OSError:
                    pass

    def _scan_inbox_once(
        self,
        root: Path,
        *,
        immediate: bool = False,
        gen: int | None = None,
        stop_ev: threading.Event | None = None,
    ) -> None:
        if self.gateway.bus.is_halted():
            return
        now = time.monotonic()
        scan_dirs: list[tuple[Path, bool]] = [(root / "inbox", False)]
        if (root / "requests").is_dir() and not (root / "requests").is_symlink():
            scan_dirs.append((root / "requests", True))

        active_keys: set[str] = set()
        for q_dir, is_compat_req in scan_dirs:
            if not q_dir.is_dir() or q_dir.is_symlink():
                continue
            try:
                entries = sorted(q_dir.iterdir(), key=lambda p: p.name)
            except OSError:
                continue
            for entry in entries[:32]:
                if not self._gen_current(gen) or self.gateway.bus.is_halted():
                    return
                name = entry.name
                if name.startswith(".") or not name.lower().endswith((".json", ".md", ".txt")):
                    continue
                fkey = f"{q_dir.name}/{name}"
                active_keys.add(fkey)
                try:
                    st = os.lstat(entry)
                except OSError:
                    continue
                if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                    continue
                # 写稳防抖：确保 GUI 客户端已完成写入而非半截文件；若刚从暂停恢复且文件 mtime 已静置超过 settle_sec，直接免等立即消费
                if immediate and (time.time() - st.st_mtime) >= max(0.25, self.settle_sec):
                    self._file_stability.pop(fkey, None)
                    self._consume_one_file(root, q_dir, name, is_compat_req=is_compat_req, gen=gen, stop_ev=stop_ev)
                    continue
                prev = self._file_stability.get(fkey)
                if prev is None or prev[0] != st.st_size or prev[1] != st.st_mtime_ns:
                    self._file_stability[fkey] = (st.st_size, st.st_mtime_ns, now)
                    continue
                if (now - prev[2]) < self.settle_sec:
                    continue
                self._file_stability.pop(fkey, None)
                self._consume_one_file(root, q_dir, name, is_compat_req=is_compat_req, gen=gen, stop_ev=stop_ev)

        if not self._gen_current(gen):
            return
        for old_k in list(self._file_stability.keys()):
            if old_k not in active_keys:
                self._file_stability.pop(old_k, None)

    def _consume_one_file(
        self,
        root: Path,
        q_dir: Path,
        fname: str,
        *,
        is_compat_req: bool = False,
        gen: int | None = None,
        stop_ev: threading.Event | None = None,
    ) -> None:
        # 必须用本代自己的停止信号：换代后 self._stop_ev 已是新一代的，旧线程看不到自己被要求停止
        ev = stop_ev or self._stop_ev
        if ev.is_set() or self.gateway.bus.is_halted():
            return
        # 换代必须先拿到 _settle_lock：认领到派发全程持锁，旧线程不可能在换代之后才搬走文件或查写新一代的去重表
        with self._settle_lock:
            if not self._gen_current(gen):
                return
            dispatched = self._claim_and_dispatch_locked(root, q_dir, fname, is_compat_req=is_compat_req, gen=gen, stop_ev=ev)
        if dispatched:
            self._bump()

    def _claim_and_dispatch_locked(
        self,
        root: Path,
        q_dir: Path,
        fname: str,
        *,
        is_compat_req: bool,
        gen: int | None,
        stop_ev: threading.Event,
    ) -> bool:
        """认领一个请求文件并派发工作线程（调用方须持有 _settle_lock）；返回是否已派发。"""
        stem = Path(fname).stem
        # 消除防抖后与认领间的 TOCTOU 竞态：先对源路径校验非软链/常规文件后立刻原子 rename 至 .inflight/，再从私有认领文件安全读取解析
        src_path = q_dir / fname
        try:
            st0 = os.lstat(src_path)
            if stat.S_ISLNK(st0.st_mode) or not stat.S_ISREG(st0.st_mode):
                return False
        except OSError:
            return False
        nonce = secrets.token_hex(4)
        safe_stem = stem if _REQ_ID_RE.match(stem) else f"req_{secrets.token_hex(4)}"
        claimed_path = root / ".inflight" / f"{safe_stem}.{os.getpid()}.{nonce}.json"
        try:
            os.replace(src_path, claimed_path)
        except OSError:
            return False

        raw_bytes, read_err = self._safe_read_regular_file(root / ".inflight", claimed_path.name)
        if raw_bytes is None:
            self._write_outbox_response(root, stem, {
                "ok": False,
                "req_id": stem,
                "status": "failed",
                "code": "INVALID_FILE",
                "error": read_err,
            }, also_responses_dir=is_compat_req)
            try:
                os.replace(claimed_path, root / "processed" / f"{fname}.rejected")
            except OSError:
                pass
            return False

        req, parse_err = self._parse_lenient_request(raw_bytes.decode("utf-8", errors="replace"), stem)
        if req is None:
            self._write_outbox_response(root, stem, {
                "ok": False,
                "req_id": stem,
                "status": "failed",
                "code": "INVALID_JSON",
                "error": parse_err,
                "example": {"req_id": "req_001", "action": "ask_terminal", "target": "#K87", "text": "你的问题"},
            }, also_responses_dir=is_compat_req)
            try:
                os.replace(claimed_path, root / "processed" / f"{fname}.invalid")
            except OSError:
                pass
            return False

        req_id = req["req_id"]
        payload_hash = _sha256_hex(json.dumps(req, ensure_ascii=False, sort_keys=True))
        with self._lock:
            if req_id in self._inflight_req_ids:
                self._write_outbox_response(root, req_id, {
                    "ok": False,
                    "req_id": req_id,
                    "status": "waiting_reply",
                    "code": "REQ_ID_INFLIGHT",
                    "error": f"请求 {req_id} 正在处理中，请使用新的 req_id 或等待当前回复完成。",
                }, also_responses_dir=is_compat_req)
                try:
                    os.replace(claimed_path, root / "processed" / f"{fname}.dup_inflight")
                except OSError:
                    pass
                return False
            seen_prev = self._seen_file_map.get(req_id)
            if seen_prev and (seen_prev.get("hash") == payload_hash or seen_prev.get("status") == "unknown_result"):
                # 完全相同请求（或崩溃恢复标为 unknown_result 的 req_id）幂等跳过，绝不二次敲回车
                try:
                    os.replace(claimed_path, root / "processed" / f"{fname}.idem")
                except OSError:
                    pass
                return False

        inflight_path = root / ".inflight" / f"{req_id}.{os.getpid()}.{nonce}.json"
        if inflight_path != claimed_path:
            try:
                os.replace(claimed_path, inflight_path)
            except OSError:
                inflight_path = claimed_path

        t = threading.Thread(
            target=self._execute_claimed_request,
            args=(root, inflight_path, req, payload_hash, is_compat_req, stop_ev, gen),
            name=f"shellkeep-bridge-{req_id[:16]}",
            daemon=True,
        )
        with self._lock:
            self._inflight_req_ids.add(req_id)
            self._last_request_at = time.time()
            self._processed_count += 1
            self._workers = {w for w in self._workers if w.is_alive()}
            self._workers.add(t)
            # 登记与启动同在锁内，停止流程清点存活线程时不会漏掉刚派发的这一个
            t.start()
        return True

    def _get_target_lock(self, req: dict[str, Any]) -> threading.Lock:
        raw_k = str(req.get("target") or f"{req.get('project') or ''}:{req.get('agent') or ''}").strip().lower() or "__default__"
        with self._lock:
            lk = self._target_locks.get(raw_k)
            if lk is None:
                if len(self._target_locks) > 128:
                    self._target_locks = {k: v for k, v in self._target_locks.items() if v.locked()}
                lk = threading.Lock()
                self._target_locks[raw_k] = lk
            return lk

    def _execute_claimed_request(
        self,
        root: Path,
        inflight_path: Path,
        req: dict[str, Any],
        payload_hash: str,
        is_compat_req: bool,
        stop_ev: threading.Event | None = None,
        gen: int | None = None,
    ) -> None:
        ev = stop_ev or self._stop_ev
        req_id = req["req_id"]
        reply_ext = str(req.get("reply_ext") or "")
        wait_budget = float(req.get("wait_sec") or self.reply_wait_sec)
        queue_wait = min(max(wait_budget, ai_gateway.QUEUE_WAIT_MIN_SEC), ai_gateway.QUEUE_WAIT_MAX_SEC)
        msg_id = ""
        caller = self._bridge_principal()
        ai_gateway.record_client_seen("local_folder_bridge", client_name="本地文件夹桥接", transport="folder_bridge")

        def _write(doc: dict[str, Any]) -> bool:
            with self._settle_lock:
                if not self._gen_current(gen):
                    return False
                return self._write_outbox_response(
                    root,
                    req_id,
                    doc,
                    also_responses_dir=is_compat_req,
                    reply_ext=reply_ext,
                )

        def _write_interim(doc: dict[str, Any]) -> bool:
            return self._write_unless_settled(msg_id, _write, doc, root=root, req_id=req_id, gen=gen)

        def _done() -> None:
            self._mark_done(root, inflight_path, req_id, payload_hash, gen)

        try:
            action = req["action"]
            if action == "list_terminals":
                res = self.gateway.list_terminals(caller, scope="all", project=req["project"], agent=req["agent"])
                out_doc = {
                    **res,
                    "req_id": req_id,
                    "status": "completed",
                    "bridge_role": self._role,
                    "active_consumer": "shellkeep",
                    "updated_at": round(time.time(), 3),
                }
                _write(out_doc)
                _done()
                return

            if action == "resolve_target":
                res = self.gateway.resolve_target(
                    project=req["project"],
                    agent=req["agent"],
                    caller=caller,
                    locator=req["target"],
                )
                out_doc = {**res, "req_id": req_id, "status": "completed", "updated_at": round(time.time(), 3)}
                _write(out_doc)
                _done()
                return

            if action == "wait_for_reply":
                res = self.gateway.wait_for_reply(req["msg_id"], wait_sec=min(15.0, wait_budget), caller=caller)
                out_doc = {**res, "req_id": req_id, "updated_at": round(time.time(), 3)}
                _write(out_doc)
                _done()
                return

            if action == "read_message":
                res = self.gateway.read_message(req["msg_id"], caller=caller)
                out_doc = {**res, "req_id": req_id, "status": "completed" if res.get("ok") else "failed", "updated_at": round(time.time(), 3)}
                _write(out_doc)
                _done()
                return

            if action == "reply_message":
                res = self.gateway.reply_terminal(req["msg_id"], req["text"], final=bool(req.get("final", True)), caller=caller)
                out_doc = {**res, "req_id": req_id, "status": "replied" if res.get("ok") else "failed", "updated_at": round(time.time(), 3)}
                _write(out_doc)
                _done()
                return

            # ask_terminal：按 target 建单目标 FIFO 互斥锁，避免同目标并发抢投；支持 if_busy=queue 串行排队
            if_busy = str(req.get("if_busy") or "reject")
            target_lock = self._get_target_lock(req)
            if if_busy == "queue" and target_lock.locked():
                _write({
                    "ok": True,
                    "req_id": req_id,
                    "status": "queued",
                    "ai_instruction": "同目标已有前序消息处理中，已加入排队，切勿重复创建新请求。",
                    "updated_at": round(time.time(), 3),
                })

            acquired = False
            lock_deadline = time.monotonic() + max(wait_budget, queue_wait)
            while not ev.is_set():
                if target_lock.acquire(timeout=0.35):
                    acquired = True
                    break
                if if_busy != "queue" or time.monotonic() >= lock_deadline:
                    break
            if ev.is_set():
                if acquired:
                    target_lock.release()
                # 还没开始投递，确定未送出：退回收件队列，桥接重新开启后自动执行
                self._requeue_request(root, inflight_path, req_id, is_compat_req, "QUEUE_CANCELLED", _write, gen)
                return
            if not acquired:
                _write({
                    "ok": False,
                    "req_id": req_id,
                    "status": "failed",
                    "code": "TARGET_BUSY_TIMEOUT" if if_busy == "queue" else "TARGET_BUSY",
                    "error": "等待同目标前序消息排队超时，目标仍处于忙碌状态。" if if_busy == "queue" else "目标终端当前正忙，请稍后重试或设置 if_busy=queue。",
                    "updated_at": round(time.time(), 3),
                })
                _done()
                return

            try:
                _write({
                    "ok": True,
                    "req_id": req_id,
                    "status": "delivering",
                    "ai_instruction": "请求已受理正在投递。切勿连续循环重读本文件！",
                    "updated_at": round(time.time(), 3),
                })

                def _on_queued(info: dict[str, Any]) -> None:
                    _write({
                        "ok": True,
                        "req_id": req_id,
                        "msg_id": info.get("msg_id") or "",
                        "status": "queued",
                        "code": str(info.get("code") or "TARGET_BUSY"),
                        "message": "目标终端暂时不能接收，消息已排队，会自动送达，不要重发。",
                        "ai_instruction": "消息已排队，会自动送达，不要重发；切勿重复创建新请求或连续循环重读。",
                        "updated_at": round(time.time(), 3),
                    })

                # 哪些情况值得排队由网关统一裁决（正常忙碌、用户输入中、短暂未知态），这里不再自带重试循环
                ask_res = self.gateway.ask_terminal(
                    target=req["target"],
                    project=req["project"],
                    agent=req["agent"],
                    text=req["text"],
                    reason=req["reason"],
                    expect_reply=req["expect_reply"],
                    wait_sec=0,
                    idempotency_key=f"bridge:{req_id}:{payload_hash[:16]}",
                    caller=caller,
                    if_busy=if_busy,
                    queue_wait_sec=queue_wait,
                    cancel_event=ev,
                    on_queued=_on_queued,
                )
            finally:
                target_lock.release()

            ask_code = str(ask_res.get("code") or "")
            if not ask_res.get("ok") and ask_code in ("BUS_HALTED", "QUEUE_CANCELLED") and not ask_res.get("thread_id"):
                # 尚未真正投递：退回原收件队列且不写入 seen.json，恢复后自动补扫执行
                self._requeue_request(root, inflight_path, req_id, is_compat_req, ask_code, _write, gen)
                return

            if not ask_res.get("ok"):
                code = str(ask_res.get("code") or "DELIVERY_FAILED")
                is_confirm = code == "CONFIRM_REQUIRED"
                out_doc = {
                    **ask_res,
                    "req_id": req_id,
                    "status": "held_confirm" if is_confirm else "failed",
                    "ai_instruction": (
                        "消息已暂扣，请告知用户在 Mac 上的 ShellKeep 窗口 2 分钟内点击「允许」，之后自动投递，切勿重复创建新请求。"
                        if is_confirm
                        else "请求未送达，请查看 error 字段向用户说明，切勿盲目重试。"
                    ),
                    "updated_at": round(time.time(), 3),
                }
                held_id = str(ask_res.get("msg_id") or "") if is_confirm else ""
                if not held_id:
                    _write(out_doc)
                    _done()
                    return
                msg_id = held_id
                target_lbl = req["target"] or f"{req['project']}/{req['agent']}"
                self._register_msg(root, msg_id, req_id=req_id, target_label=target_lbl, reply_ext=reply_ext, compat=is_compat_req, gen=gen)
                _write_interim(out_doc)
                if not req["expect_reply"]:
                    # 单向通知不占线程等待：批准后的送达、拒绝或超时由终态回调回写
                    _done()
                    return
            else:
                msg_id = str(ask_res.get("msg_id") or "")
                tgt_o = ask_res.get("target") or {}
                target_lbl = f"{tgt_o.get('project') or ''}/{tgt_o.get('agent') or ''} #{tgt_o.get('short_id') or tgt_o.get('keep_id') or ''}".strip()
                if ask_res.get("queued"):
                    self._register_msg(root, msg_id, req_id=req_id, target_label=target_lbl, reply_ext=reply_ext, compat=is_compat_req, gen=gen)
                    _write_interim({
                        **ask_res,
                        "req_id": req_id,
                        "status": "queued",
                        "ai_instruction": "消息已排队，会自动送达，不要重发；禁止连续循环重读本文件。",
                        "updated_at": round(time.time(), 3),
                    })
                    if not req["expect_reply"]:
                        # 单向通知已入持久队列，送达或超时失败由终态回调自动回写 outbox
                        _done()
                        return
                elif ask_res.get("replied") or not req["expect_reply"]:
                    reply_txt = str(ask_res.get("reply_text") or "")
                    out_doc = {**ask_res, "req_id": req_id, "status": "replied" if ask_res.get("replied") else "delivered", "updated_at": round(time.time(), 3)}
                    with self._settle_lock:
                        saved = _write(out_doc)
                        if saved and reply_txt:
                            saved = self._write_latest_reply_md(root, req_id, target_lbl, reply_txt, "replied")
                            with self._lock:
                                self._last_reply_at = time.time()
                    if not saved and msg_id:
                        # 没写全：登记映射后走统一结算，由它负责重试
                        self._register_msg(root, msg_id, req_id=req_id, target_label=target_lbl, reply_ext=reply_ext, compat=is_compat_req, gen=gen)
                    _done()
                    return
                else:
                    self._register_msg(root, msg_id, req_id=req_id, target_label=target_lbl, reply_ext=reply_ext, compat=is_compat_req, gen=gen)
                    _write_interim({
                        **ask_res,
                        "req_id": req_id,
                        "status": "waiting_reply",
                        "elapsed_sec": 0,
                        "ai_instruction": f"已送达目标终端 {target_lbl}（msg_id={msg_id}）。禁止连续循环重读本文件！请先告知用户请求已发出，待用户说「查看回复」后再读取 LATEST_REPLY.md 或 outbox/{req_id}.json。",
                        "updated_at": round(time.time(), 3),
                    })

            # 首轮等待：只负责推进状态与刷新中间态，按 1 秒切片响应停机信号；最终结果一律由终态回调落盘。
            # 等待时长从投递（或挂起）之后起算，不被前面的排队时间吃掉
            t_start = time.monotonic()
            deadline_m = t_start + wait_budget
            last_hb = t_start
            doc_status = "held_confirm" if ask_code == "CONFIRM_REQUIRED" else ("queued" if ask_res.get("queued") else "waiting_reply")
            while not ev.is_set() and time.monotonic() < deadline_m:
                rem_w = max(0.2, deadline_m - time.monotonic())
                w_res = self.gateway.wait_for_reply(msg_id, wait_sec=min(1.0, rem_w), caller=caller)
                elapsed = round(time.monotonic() - t_start, 1)
                if self._reconcile_message(root, msg_id, gen) or self._is_msg_settled(msg_id):
                    _done()
                    return
                if not w_res.get("ok"):
                    halted = w_res.get("code") == "BUS_HALTED"
                    _write_interim({
                        **w_res,
                        "req_id": req_id,
                        "msg_id": msg_id,
                        "status": "paused" if halted else "failed",
                        "error": "AI 通信已暂停；消息此前已提交，恢复通信后对方的回复仍会自动写回本文件。" if halted else w_res.get("error") or "",
                        "elapsed_sec": elapsed,
                        "updated_at": round(time.time(), 3),
                    })
                    _done()
                    return
                now_m = time.monotonic()
                new_status = "held_confirm" if w_res.get("status") == "held_confirm" else "waiting_reply"
                if new_status != doc_status or (now_m - last_hb) >= 10.0:
                    last_hb = now_m
                    doc_status = new_status
                    _write_interim({
                        "ok": True,
                        "req_id": req_id,
                        "msg_id": msg_id,
                        "status": doc_status,
                        "elapsed_sec": elapsed,
                        "ai_instruction": (
                            f"仍在等待用户在 ShellKeep 窗口点击「允许」（已等 {int(elapsed)}s）。禁止连续循环重读本文件！"
                            if doc_status == "held_confirm"
                            else f"仍在等待 {target_lbl} 回复（已耗时 {int(elapsed)}s，msg_id={msg_id}）。禁止连续循环重读本文件！"
                        ),
                        "updated_at": round(time.time(), 3),
                    })
            if ev.is_set():
                # 映射已持久化，重新开启桥接后会继续回写结果
                return

            _write_interim({
                "ok": False,
                "req_id": req_id,
                "msg_id": msg_id,
                "status": "timeout",
                "code": "REPLY_TIMEOUT",
                "error": f"等待目标终端回复超过 {int(wait_budget)} 秒；对方稍后回复时本文件会自动更新，无需重发（msg_id={msg_id}）。",
                "updated_at": round(time.time(), 3),
            })
            _done()
        except Exception as exc:
            _write_interim({
                "ok": False,
                "req_id": req_id,
                "status": "failed",
                "code": "INTERNAL_ERROR",
                "error": str(exc)[:200],
                "updated_at": round(time.time(), 3),
            })
            _done()
        finally:
            with self._lock:
                if self._gen_current(gen):
                    self._inflight_req_ids.discard(req_id)

    def _requeue_request(
        self,
        root: Path,
        inflight_path: Path,
        req_id: str,
        is_compat_req: bool,
        code: str,
        write: Callable[[dict[str, Any]], bool],
        gen: int | None = None,
    ) -> None:
        """确定未投递的请求原子退回收件队列，不记入 seen.json，等恢复后自动补扫执行。"""
        halted = code == "BUS_HALTED"
        # 先写状态、撤销在途标记，最后才放回队列：顺序反了会被恢复后的扫描当成重复请求丢弃
        write({
            "ok": True,
            "req_id": req_id,
            "status": "paused",
            "code": code,
            "message": (
                "AI 通信已暂停，请求已保留在收件队列，点击「恢复通信」后将自动执行。"
                if halted
                else "本地桥接已停止，请求已保留在收件队列，重新开启桥接后将自动执行。"
            ),
            "ai_instruction": "当前已暂停，请待用户恢复后查看结果，切勿重复创建新请求。",
            "updated_at": round(time.time(), 3),
        })
        with self._lock:
            if self._gen_current(gen):
                self._inflight_req_ids.discard(req_id)
        restore_path = root / ("requests" if is_compat_req else "inbox") / f"{req_id}.json"
        try:
            if inflight_path.exists() and not restore_path.exists():
                os.replace(inflight_path, restore_path)
        except OSError as exc:
            self._log("warn", "桥接请求退回收件队列失败", str(exc)[:200])

    def _mark_done(self, root: Path, inflight_path: Path, req_id: str, payload_hash: str, gen: int | None = None) -> None:
        with self._settle_lock, self._lock:
            if not self._gen_current(gen):
                # 归档与去重记录归当前持锁方管；遗留的在途文件由它按崩溃恢复流程处理
                return
            self._seen_file_map[req_id] = {"hash": payload_hash, "at": round(time.time(), 3)}
            self._save_seen(root)
        try:
            if inflight_path.exists():
                os.replace(inflight_path, root / "processed" / inflight_path.name)
        except OSError:
            pass
        self._bump()

    def _run_loop(
        self,
        stop_ev: threading.Event | None = None,
        wake_ev: threading.Event | None = None,
        gen: int | None = None,
        root: Path | None = None,
    ) -> None:
        """监听循环。目录与代际在启动时绑定，全程不再读 self._bridge_dir；换代后立即退出，且从不自己释放消费锁。"""
        ev = stop_ev or self._stop_ev
        wev = wake_ev or self._wake_ev
        my_gen = self._gen if gen is None else gen
        root = root or self._bridge_dir
        if root is None:
            return
        last_cleanup = 0.0
        last_agux_poll = last_settle_retry = time.monotonic()
        while not ev.is_set() and self._gen_current(my_gen):
            wev.clear()
            if ev.is_set():
                break
            try:
                with self._lock:
                    if not self._gen_current(my_gen):
                        break
                    want_force = bool(self._force_refresh)
                    self._force_refresh = False
                    if want_force:
                        self._last_status_sig = ""
                        self._file_stability.clear()

                got_lock = self._try_acquire_leader(root, my_gen)
                if not got_lock:
                    with self._lock:
                        if not self._gen_current(my_gen):
                            break
                        if self._role != "error":
                            self._role = "standby"
                            self._peer_consumer = self._read_peer_consumer(root)
                    wev.wait(2.0)
                    continue
                with self._lock:
                    if not self._gen_current(my_gen):
                        break
                    if self._role != "leader":
                        self._role = "leader"
                        self._peer_consumer = ""
                        self._last_error = ""
                        self._bump()
                is_halted = bool(self.gateway.bus.is_halted())
                self._refresh_status_snapshot(root, force=want_force, force_halted_fallback=is_halted, gen=my_gen)
                if not self._gen_current(my_gen):
                    break
                if self._settle_retry and (time.monotonic() - last_settle_retry) >= _BRIDGE_SETTLE_RETRY_SEC:
                    last_settle_retry = time.monotonic()
                    self._retry_failed_settlements(root, my_gen)
                if not is_halted:
                    self._scan_inbox_once(root, immediate=want_force, gen=my_gen, stop_ev=ev)
                    if not self._gen_current(my_gen):
                        break
                    if (time.monotonic() - last_agux_poll) >= _BRIDGE_AGUX_POLL_SEC:
                        last_agux_poll = time.monotonic()
                        self._poll_late_agux_replies()
                now = time.time()
                if now - last_cleanup > 600.0:
                    last_cleanup = now
                    self._cleanup_old_files(root)
                wev.wait(0.6)
            except Exception as exc:
                with self._lock:
                    if not self._gen_current(my_gen):
                        break
                    self._last_error = f"本地桥接循环异常：{str(exc)[:180]}"
                self._log("warn", "本地文件夹桥接异常已自动兜底", str(exc)[:200])
                self._bump()
                wev.wait(1.0)

    @staticmethod
    def _cleanup_old_files(root: Path) -> None:
        now = time.time()
        for sub in ("outbox", "responses", "processed"):
            d = root / sub
            if not d.is_dir() or d.is_symlink():
                continue
            try:
                for fp in d.iterdir():
                    if fp.is_symlink() or not fp.is_file():
                        continue
                    if (now - fp.stat().st_mtime) > _BRIDGE_RETENTION_SEC:
                        fp.unlink(missing_ok=True)
            except OSError:
                pass

    def public_status(self, *, client_is_local: bool = False) -> dict[str, Any]:
        with self._lock:
            bdir = str(self._bridge_dir) if self._bridge_dir else ""
            alive = bool(self._thread is not None and self._thread.is_alive())
            eff_role = self._role if alive else ("error" if self._role == "error" else "stopped")
            return {
                "enabled": alive and eff_role in ("leader", "standby", "starting"),
                "alive": alive,
                "role": eff_role,
                "active_consumer": "shellkeep" if eff_role == "leader" else (self._peer_consumer if eff_role == "standby" else ""),
                "bridge_dir": bdir if client_is_local else "",
                "tcc_protected": (ui_config.is_tcc_protected_bridge_path(bdir) if bdir else False) if client_is_local else False,
                "error": self._last_error,
                "heartbeat_at": self._last_heartbeat_at,
                "processed_count": self._processed_count,
                "last_request_at": self._last_request_at,
                "last_reply_at": self._last_reply_at,
            }
