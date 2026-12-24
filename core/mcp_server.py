"""ShellKeep 零依赖 Stdio MCP Server（JSON-RPC 2.0，纯标准库）。

- 同时支持 LSP 风格 `Content-Length` 帧与逐行 JSON 帧，按客户端第一条消息自动识别并原样回应；
- 只做薄客户端：所有裁决都交给本机守护进程 `127.0.0.1:<port>/api/ai/*`（X-ShellKeep-AI-Token 鉴权）；
- 守护进程不在时：whoami / list_terminals 降级直读本地状态文件并标 stale=true；
  resolve_target / send_to_terminal 一律返回 DAEMON_UNAVAILABLE，绝不绕过网关直接调 ighostvt-cli；
- stdout 只写协议消息，诊断信息只写 stderr。
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import socket
import sys
from typing import Any, BinaryIO, Callable

from . import __version__
from .state_paths import resolve_default_state_root

DEFAULT_PROTOCOL_VERSION = "2025-06-18"
RESOURCE_URI = "shellkeep://project/current/terminals"
# Stdio 帧上限：单行 ≤64KB、头部总长 ≤16KB、消息体 1 字节 ~ 2MB
MAX_LINE_BYTES = 64 * 1024
MAX_HEADER_BYTES = 16 * 1024
MAX_BODY_BYTES = 2 * 1024 * 1024
# 只转发这些调用方环境变量给守护进程，其余（含密钥、代理设置）一律不发
CALLER_ENV_KEYS = (
    "SHELLKEEP_WRAP_ID",
    "SHELLKEEP_KEEP_ID",
    "SHELLKEEP_AGENT",
    "SHELLKEEP_PROJECT",
    "SHELLKEEP_TTY",
    "SHELLKEEP_TERMINAL_APP",
)
SEND_TIMEOUT_SEC = 15.0
DEFAULT_TIMEOUT_SEC = 8.0

SERVER_INSTRUCTIONS = (
    "ShellKeep 管理着这台电脑上多个 AI CLI 终端（agy / claude / codex）。使用规则：\n"
    "1. 涉及「哪个终端」「把任务派给另一个终端」之前，必须先实时调用 list_terminals，"
    "禁止凭对话记忆或猜测编号（#K 号、iGhostVT 编号、TTY 都可能已变化）。\n"
    "2. 只能通过 resolve_target（项目名 + 工具 + 可选备注关键词）拿到一次性 target_ref，"
    "再调用 send_to_terminal；target_ref 60 秒内有效且只能用一次，过期就重新 resolve。\n"
    "3. 收到跨项目的派活指令时，先停下，告诉用户目标不在当前项目，并推荐当前项目内正确的目标终端，等用户确认。\n"
    "4. 返回 CONFIRM_REQUIRED 时，请用户在 ShellKeep 控制台点「允许本会话」后再重新发送；"
    "返回 BUSY / USER_TYPING / AWAITING_APPROVAL / UNKNOWN_STATE / RATE_LIMITED 时不要自动重试，告知用户即可。\n"
    "5. 发送内容不能以 / 或 ! 开头，不超过 4096 字节；不要转发密钥或敏感信息。"
)

TOOLS: list[dict[str, Any]] = [
    {
        "name": "whoami",
        "description": "返回你自己所在的 ShellKeep 受管终端：#K 编号、工具、项目、终端位置。",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "list_terminals",
        "description": "实时列出终端（默认只列当前项目，标出 self / same_project）。不含屏幕或聊天内容。",
        "inputSchema": {
            "type": "object",
            "properties": {
                "scope": {"type": "string", "enum": ["current_project", "all"], "default": "current_project"},
                "project": {"type": "string", "description": "按项目名过滤（可选）"},
                "agent": {"type": "string", "description": "按工具过滤：agy / claude / codex（可选）"},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "resolve_target",
        "description": "按项目名 + 工具 + 备注关键词解析唯一目标终端，签发 60 秒一次性 target_ref；多命中返回 AMBIGUOUS。",
        "inputSchema": {
            "type": "object",
            "properties": {
                "project": {"type": "string", "description": "目标项目名（不接受裸编号或 TTY）"},
                "agent": {"type": "string", "description": "目标工具：agy / claude / codex"},
                "note_contains": {"type": "string", "description": "目标终端备注里包含的关键词（可选）"},
            },
            "required": ["project", "agent"],
            "additionalProperties": False,
        },
    },
    {
        "name": "send_to_terminal",
        "description": "在目标空闲时向其输入框转发一句话（带防伪头）。需 AI 接入设为「同项目受保护发送」，仅限同项目。",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target_ref": {"type": "string"},
                "expected_project": {"type": "string", "description": "你认为目标所属的项目名，用于二次核对"},
                "expected_agent": {"type": "string", "description": "你认为目标运行的工具，用于二次核对"},
                "text": {"type": "string", "description": "要转发的内容（≤4096 字节，不能以 / 或 ! 开头）"},
                "reason": {"type": "string", "description": "转发原因（写入审计摘要）"},
                "dry_run": {"type": "boolean", "default": False, "description": "只预检不发送"},
            },
            "required": ["target_ref", "expected_project", "expected_agent", "text"],
            "additionalProperties": False,
        },
    },
]

_TOOL_PATHS = {
    "whoami": "/api/ai/whoami",
    "list_terminals": "/api/ai/terminals",
    "resolve_target": "/api/ai/resolve",
    "send_to_terminal": "/api/ai/send",
}


def _log(msg: str) -> None:
    sys.stderr.write(f"[shellkeep-mcp] {msg}\n")
    sys.stderr.flush()


_PINNED_STATE_ROOT: Path | None = None


def _state_root() -> Path:
    """不主动导入 core.engine（省去 2400+ 行与 adapters 内存开销）；若单元测试已加载 engine 则复用其 STATE_ROOT。"""
    eng = sys.modules.get("core.engine")
    if eng is not None and hasattr(eng, "STATE_ROOT"):
        return Path(eng.STATE_ROOT)
    if _PINNED_STATE_ROOT is not None:
        return _PINNED_STATE_ROOT
    return resolve_default_state_root()[0].resolve()


def _config_file() -> Path:
    cfg_mod = sys.modules.get("core.config")
    if cfg_mod is not None and hasattr(cfg_mod, "get_config_file"):
        return Path(cfg_mod.get_config_file())
    return _state_root() / "ui_config.json"


def _read_config_json() -> dict[str, Any]:
    cfg_mod = sys.modules.get("core.config")
    if cfg_mod is not None and hasattr(cfg_mod, "peek_ui_config_readonly"):
        try:
            data = cfg_mod.peek_ui_config_readonly()
            return data if isinstance(data, dict) else {}
        except Exception:
            pass
    try:
        raw = json.loads(_config_file().read_text(encoding="utf-8"))
        return raw if isinstance(raw, dict) else {}
    except (OSError, ValueError):
        return {}


def _is_pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
        return True
    except PermissionError:
        return True
    except OSError:
        return False


def _runtime_port() -> int:
    """读取守护进程启动时登记的实际端口（临时 --port 也能自动发现）；登记进程已退出则忽略。"""
    try:
        data = json.loads((_state_root() / "runtime_port").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return 0
    if not isinstance(data, dict):
        return 0
    port = data.get("port")
    pid = data.get("pid")
    if not isinstance(port, int) or not (1 <= port <= 65535) or not isinstance(pid, int) or pid <= 1:
        return 0
    return port if _is_pid_alive(pid) else 0


def _daemon_port() -> int:
    raw = os.environ.get("SHELLKEEP_UI_PORT") or ""
    if raw.isdigit() and 1 <= int(raw) <= 65535:
        return int(raw)
    port = _runtime_port()
    if port:
        return port
    try:
        port_cfg = (_read_config_json().get("web_access") or {}).get("port")
        return int(port_cfg) if isinstance(port_cfg, int) and 1 <= port_cfg <= 65535 else 19527
    except Exception:
        return 19527


def _caller_env() -> dict[str, str]:
    return {k: os.environ[k] for k in CALLER_ENV_KEYS if isinstance(os.environ.get(k), str)}


class DaemonUnavailable(Exception):
    pass


class DaemonTimeout(Exception):
    """守护进程连上了但在超时内没有回应：结果未知（可能已经发出），绝不能自动重试。"""


def call_daemon(path: str, payload: dict[str, Any], timeout: float | None = None) -> dict[str, Any]:
    """直连本机回环 http.client.HTTPConnection：天然绕过系统代理与重定向，且不加载 ssl / email / _scproxy。"""
    import http.client

    try:
        token = str((_read_config_json().get("ai_access") or {}).get("ai_token") or "")
    except Exception:
        token = ""
    body = json.dumps({**payload, "caller_env": _caller_env()}, ensure_ascii=False).encode("utf-8")
    wait = timeout if timeout is not None else (SEND_TIMEOUT_SEC if path == "/api/ai/send" else DEFAULT_TIMEOUT_SEC)
    conn = http.client.HTTPConnection("127.0.0.1", _daemon_port(), timeout=wait)
    try:
        conn.request(
            "POST",
            path,
            body=body,
            headers={
                "Content-Type": "application/json",
                "Content-Length": str(len(body)),
                "X-ShellKeep-AI-Token": token,
                "Connection": "close",
            },
        )
        resp = conn.getresponse()
        raw_resp = resp.read().decode("utf-8", errors="replace")
        if 200 <= resp.status < 300:
            data = json.loads(raw_resp or "{}")
            return data if isinstance(data, dict) else {"ok": False, "code": "BAD_RESPONSE", "error": "守护进程返回的内容无法解析。"}
        # 含被拒绝跟随的重定向（3xx）与 4xx/5xx：只认守护进程返回的 JSON 对象，其余一律按 HTTP 错误处理
        try:
            data = json.loads(raw_resp or "null")
        except ValueError:
            data = None
        if isinstance(data, dict) and data:
            return data
        return {"ok": False, "code": "HTTP_ERROR", "error": f"守护进程返回 HTTP {resp.status}"}
    except (TimeoutError, socket.timeout) as exc:
        raise DaemonTimeout(str(exc)) from exc
    except (http.client.HTTPException, ConnectionError, OSError) as exc:
        raise DaemonUnavailable(str(exc)) from exc
    except ValueError:
        return {"ok": False, "code": "BAD_RESPONSE", "error": "守护进程返回的内容无法解析。"}
    finally:
        try:
            conn.close()
        except Exception:
            pass


def _local_fallback(tool: str, args: dict[str, Any]) -> dict[str, Any]:
    """守护进程不可用时的只读降级：直接读状态文件，并标 stale（按需延迟导入重模块）。"""
    if tool in ("resolve_target", "send_to_terminal"):
        return {
            "ok": False,
            "code": "DAEMON_UNAVAILABLE",
            "error": "ShellKeep 后台服务没有运行，无法解析或发送。请让用户打开 ShellKeep 菜单栏 App 或运行 shellkeep ui --no-open。",
        }
    from . import ai_gateway, config as ui_config

    gw = ai_gateway.AiGateway(service=None)
    # 离线降级零写入：不补令牌、不分配 #K 号、不写配置；全部终端 can_send=False
    gw.offline = True
    gw.config_loader = ui_config.peek_ui_config_readonly
    insts = gw.snapshot_terminals()
    # 本地降级时进程链由本进程自己回溯（就在调用方进程树里），同样可信
    caller = gw.resolve_caller_identity(caller_pid=os.getpid(), caller_env=_caller_env(), instances=insts)
    if tool == "whoami":
        res = gw.whoami(caller)
    else:
        res = gw.list_terminals(
            caller,
            scope=str(args.get("scope") or "current_project"),
            project=str(args.get("project") or ""),
            agent=str(args.get("agent") or ""),
            instances=insts,
        )
    res["stale"] = True
    res["note"] = "ShellKeep 后台服务未运行，以下为本地状态文件快照，可能不是最新。"
    return res


def run_tool(name: str, args: dict[str, Any], daemon: Callable[[str, dict[str, Any]], dict[str, Any]] | None = None) -> dict[str, Any]:
    if name not in _TOOL_PATHS:
        return {"ok": False, "code": "UNKNOWN_TOOL", "error": f"未知工具：{name}"}
    caller = daemon or call_daemon
    try:
        return caller(_TOOL_PATHS[name], dict(args or {}))
    except DaemonTimeout as exc:
        _log(f"守护进程响应超时：{exc}")
        if name == "send_to_terminal":
            return {
                "ok": False,
                "code": "SEND_RESULT_UNKNOWN",
                "error": "发送请求已发出，但在 15 秒内没有收到结果，消息可能已经送达。切勿自动重试，请先让用户查看目标终端。",
            }
        return {"ok": False, "code": "DAEMON_TIMEOUT", "error": "ShellKeep 后台服务响应超时，请稍后再试。"}
    except DaemonUnavailable as exc:
        _log(f"守护进程不可用：{exc}")
        return _local_fallback(name, dict(args or {}))


class McpServer:
    def __init__(self, daemon: Callable[[str, dict[str, Any]], dict[str, Any]] | None = None) -> None:
        self.daemon = daemon

    def handle(self, msg: dict[str, Any]) -> dict[str, Any] | None:
        is_request = "id" in msg
        msg_id = msg.get("id")
        if is_request and not (msg_id is None or isinstance(msg_id, (str, int)) and not isinstance(msg_id, bool)):
            return {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "id 只能是字符串或整数"}}
        if msg.get("jsonrpc") != "2.0":
            return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": -32600, "message": "jsonrpc 必须为 2.0"}} if is_request else None
        method = msg.get("method")
        if not isinstance(method, str) or not method:
            return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": -32600, "message": "缺少 method"}} if is_request else None
        if not is_request:
            # 只允许 notifications/* 作为通知；没有 id 的 tools/call 等一律不执行
            if not method.startswith("notifications/"):
                _log(f"忽略无 id 的非通知消息：{method[:60]}")
            return None
        raw_params = msg.get("params", {})
        if raw_params is None:
            raw_params = {}
        if not isinstance(raw_params, dict):
            return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": -32602, "message": "params 必须是对象"}}
        try:
            result = self._dispatch(method, raw_params)
        except _RpcError as exc:
            return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": exc.code, "message": exc.message}}
        except Exception as exc:  # 兜底：协议层不崩
            _log(f"处理 {method} 出错：{exc!r}")
            return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": -32603, "message": "内部错误"}}
        return {"jsonrpc": "2.0", "id": msg_id, "result": result}

    def _dispatch(self, method: str, params: dict[str, Any]) -> Any:
        if method == "initialize":
            client_ver = str(params.get("protocolVersion") or DEFAULT_PROTOCOL_VERSION)
            return {
                "protocolVersion": client_ver,
                "capabilities": {"tools": {"listChanged": False}, "resources": {"listChanged": False, "subscribe": False}},
                "serverInfo": {"name": "shellkeep", "version": __version__},
                "instructions": SERVER_INSTRUCTIONS,
            }
        if method.startswith("notifications/"):
            return None
        if method == "ping":
            return {}
        if method == "tools/list":
            return {"tools": TOOLS}
        if method == "tools/call":
            name = params.get("name")
            if not isinstance(name, str) or not name:
                raise _RpcError(-32602, "tools/call 缺少工具名 name")
            raw_args = params.get("arguments", {})
            if raw_args is None:
                raw_args = {}
            if not isinstance(raw_args, dict):
                raise _RpcError(-32602, "arguments 必须是对象")
            if name in _TOOL_PATHS:
                err = _validate_tool_args(name, raw_args)
                if err:
                    raise _RpcError(-32602, err)
            res = run_tool(name, raw_args, self.daemon)
            return {
                "content": [{"type": "text", "text": json.dumps(res, ensure_ascii=False, indent=2)}],
                "structuredContent": res,
                "isError": not bool(res.get("ok")),
            }
        if method == "resources/list":
            return {
                "resources": [
                    {
                        "uri": RESOURCE_URI,
                        "name": "当前项目的终端列表",
                        "description": "与 list_terminals(scope=current_project) 相同的实时结果",
                        "mimeType": "application/json",
                    }
                ]
            }
        if method == "resources/templates/list":
            return {"resourceTemplates": []}
        if method == "resources/read":
            if str(params.get("uri") or "") != RESOURCE_URI:
                raise _RpcError(-32602, "未知资源")
            res = run_tool("list_terminals", {"scope": "current_project"}, self.daemon)
            return {"contents": [{"uri": RESOURCE_URI, "mimeType": "application/json", "text": json.dumps(res, ensure_ascii=False, indent=2)}]}
        if method == "prompts/list":
            return {"prompts": []}
        raise _RpcError(-32601, f"不支持的方法：{method}")


def _validate_tool_args(name: str, args: dict[str, Any]) -> str:
    """按 inputSchema 校验参数：必填、类型（字符串 / 布尔）、不允许多余字段、枚举取值。返回空串表示合法。"""
    schema = next((t["inputSchema"] for t in TOOLS if t["name"] == name), None)
    if schema is None:
        return ""
    props: dict[str, Any] = schema.get("properties") or {}
    for key in schema.get("required") or []:
        if key not in args:
            return f"缺少必填参数 {key}"
    for key, val in args.items():
        spec = props.get(key)
        if spec is None:
            return f"不支持的参数 {key}"
        typ = spec.get("type")
        if typ == "string" and not isinstance(val, str):
            return f"参数 {key} 必须是字符串"
        if typ == "boolean" and not isinstance(val, bool):
            return f"参数 {key} 必须是布尔值 true / false"
        if "enum" in spec and val not in spec["enum"]:
            return f"参数 {key} 只能是 {' / '.join(spec['enum'])}"
    return ""


class _RpcError(Exception):
    def __init__(self, code: int, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


class _FrameError(Exception):
    """帧结构非法（超长、负长度、半包）：无法安全定位下一条消息，只能断开连接。"""


def _readline_limited(stream: BinaryIO, limit: int) -> bytes:
    line = stream.readline(limit + 1)
    if len(line) > limit:
        raise _FrameError("单行超过长度上限")
    return line


def _read_exact(stream: BinaryIO, length: int) -> bytes:
    chunks: list[bytes] = []
    remaining = length
    while remaining > 0:
        part = stream.read(remaining)
        if not part:
            raise _FrameError("消息体被截断")
        chunks.append(part)
        remaining -= len(part)
    return b"".join(chunks)


def _read_message(stream: BinaryIO) -> tuple[Any, str | None, bool]:
    """读一条消息，返回 (消息, 帧类型 'lsp'|'line', 是否 EOF)。坏 JSON 返回 (None, 帧类型, False)。
    帧结构非法（超长行 / 头部过大 / Content-Length 非法 / 半包）抛 _FrameError，由调用方断开连接。"""
    while True:
        line = _readline_limited(stream, MAX_LINE_BYTES)
        if not line:
            return None, None, True
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.lower().startswith(b"content-length:"):
            raw_len = stripped.split(b":", 1)[1].strip()
            if not raw_len.isdigit() or len(raw_len) > 8:
                raise _FrameError("Content-Length 非法")
            length = int(raw_len)
            if not (1 <= length <= MAX_BODY_BYTES):
                raise _FrameError("Content-Length 超出范围")
            header_total = len(line)
            # 读掉剩余头部直到空行（头部总长受限）
            while True:
                hdr = _readline_limited(stream, MAX_LINE_BYTES)
                header_total += len(hdr)
                if header_total > MAX_HEADER_BYTES:
                    raise _FrameError("头部过大")
                if not hdr:
                    raise _FrameError("头部被截断")
                if not hdr.strip():
                    break
            body = _read_exact(stream, length)
            try:
                return json.loads(body.decode("utf-8")), "lsp", False
            except (ValueError, UnicodeDecodeError):
                return None, "lsp", False
        try:
            return json.loads(stripped.decode("utf-8")), "line", False
        except (ValueError, UnicodeDecodeError):
            return None, "line", False


def _write_message(stream: BinaryIO, msg: dict[str, Any], framing: str) -> None:
    raw = json.dumps(msg, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if framing == "lsp":
        stream.write(f"Content-Length: {len(raw)}\r\n\r\n".encode("ascii") + raw)
    else:
        stream.write(raw + b"\n")
    stream.flush()


def serve(stdin: BinaryIO, stdout: BinaryIO, daemon: Callable[[str, dict[str, Any]], dict[str, Any]] | None = None) -> int:
    server = McpServer(daemon=daemon)
    framing = "line"
    while True:
        try:
            msg, frame, eof = _read_message(stdin)
        except _FrameError as exc:
            _log(f"收到非法帧，断开连接：{exc}")
            return 1
        if eof:
            return 0
        if frame:
            framing = frame
        if msg is None:
            _write_message(stdout, {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "JSON 解析失败"}}, framing)
            continue
        batch = msg if isinstance(msg, list) else [msg]
        replies: list[dict[str, Any]] = []
        for one_msg in batch[:64]:
            if isinstance(one_msg, dict):
                reply = server.handle(one_msg)
            else:
                reply = {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "无效请求"}}
            if reply is not None:
                replies.append(reply)
        if isinstance(msg, list):
            if replies:
                _write_message(stdout, replies, framing)  # type: ignore[arg-type]
        elif replies:
            _write_message(stdout, replies[0], framing)


def run_stdio_server() -> int:
    global _PINNED_STATE_ROOT
    eng = sys.modules.get("core.engine")
    if eng is not None and hasattr(eng, "pin_paths_to_absolute"):
        eng.pin_paths_to_absolute()
        eng.warn_state_root_conflict_once()
    else:
        _PINNED_STATE_ROOT = _state_root()
        state_warning = resolve_default_state_root()[1]
        if state_warning:
            _log(f"警告：{state_warning}")
    _log(f"ShellKeep MCP v{__version__} 已启动（守护进程端口 {_daemon_port()}）")
    try:
        return serve(sys.stdin.buffer, sys.stdout.buffer)
    except KeyboardInterrupt:
        return 0
