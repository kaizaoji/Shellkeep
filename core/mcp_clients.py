"""ShellKeep 本机全 AI 客户端自动发现、免 TCC 独立启动器、一键挂载/修复与真实握手体检（纯标准库）。

核心设计：
1. 免 `~/Desktop` TCC 独立启动器（`~/.local/share/shellkeep/mcp_stdio_entry.py`）：
   - 严格兼容 Python 3.9+ 纯标准库（无 `tomllib` / `match` / 运行时 `X | Y` 联合类型），零 `~/Desktop` 源码依赖；
   - 附带连接建立前 `ECONNREFUSED` 自动故障转移（ShellKeep 19527 -> Agux 18791，一旦请求发出绝不重投，`wait_for_reply` 粘性路由回签发方）；
   - 将 `initialize.clientInfo` 与 `--client` 传给守护进程，让绿灯严格反映真实客户端连接而非假自检。
2. 全客户端原子合并挂载与一键修复：
   - 支持 Antigravity (`agy`)、Claude Desktop、Claude Code、Codex、Pi、Gemini CLI、Cursor；
   - 逐级 `os.path.realpath()` 识别软链穿透至 `~/Desktop` / `~/Documents` / `~/Downloads` / iCloud 等 TCC 受限目录；
   - 全流程按目标路径加锁（读 → 合并 → 校验 → 原子替换），保留其他 MCP 服务与注释。
3. 安全自检探针：
   - 仅运行 ShellKeep 自有已验证启动器（绝不执行配置文件里读出的未知命令），使用极简 macOS GUI `PATH` 真实验证 `initialize` + `tools/list`。
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import tomllib
from typing import Any, Callable

from . import __version__, ai_gateway, engine, state_paths


_TCC_PROTECTED_SUBS: tuple[str, ...] = (
    "Desktop",
    "Documents",
    "Downloads",
    "Library/Mobile Documents",
)

_STDIO_LAUNCHER_TEMPLATE = r'''#!/usr/bin/env python3
"""ShellKeep Zero-TCC Standalone MCP Stdio Bridge (Python 3.9+ stdlib only).

Synced automatically by ShellKeep v__SHELLKEEP_VERSION__.
No dependency on ~/Desktop source trees; safe for launchd GUI clients (Claude Desktop, Cursor, etc.).
"""

import http.client
import json
import os
import socket
import sys

VERSION = "__SHELLKEEP_VERSION__"
DEFAULT_PROTOCOL_VERSION = "2025-06-18"
SUPPORTED_VERSIONS = ("2025-11-25", "2025-06-18", "2025-03-26")
RESOURCE_URI = "shellkeep://project/current/terminals"
MAX_LINE_BYTES = 64 * 1024
MAX_HEADER_BYTES = 16 * 1024
MAX_BODY_BYTES = 2 * 1024 * 1024
CALLER_ENV_KEYS = (
    "SHELLKEEP_WRAP_ID",
    "SHELLKEEP_KEEP_ID",
    "SHELLKEEP_AGENT",
    "SHELLKEEP_PROJECT",
    "SHELLKEEP_TTY",
    "SHELLKEEP_OUTER_TTY",
    "SHELLKEEP_TERMINAL_APP",
    "AGUX_SURFACE_ID",
    "AGUX_TERMINAL_ID",
)
TOOL_PATHS = {
    "whoami": "/api/ai/whoami",
    "list_terminals": "/api/ai/terminals",
    "resolve_target": "/api/ai/resolve",
    "send_to_terminal": "/api/ai/send",
    "ask_terminal": "/api/ai/ask",
    "read_message": "/api/ai/read",
    "reply_terminal": "/api/ai/reply",
    "wait_for_reply": "/api/ai/wait",
    "ask_gemini_app": "/api/ai/gemini/ask",
    "gemini_app_gc": "/api/ai/gemini/gc",
}
GEMINI_TARGET_NAMES = ("#g1", "g1", "gemini.app", "gemini_app", "shellkeep:gemini_app:main")
GC_ANN = {"readOnlyHint": False, "destructiveHint": True, "idempotentHint": True, "openWorldHint": False}
CONV_PROPS = {
    "conv_id": {"type": "string", "description": "仅 #G1：要接着聊的对话编号，取自上一次返回的 conv_id"},
    "conv_action": {"type": "string", "enum": ["new", "followup", "steer"], "default": "new", "description": "仅 #G1：new 新建；followup 追问；steer 中途调整"},
    "auto_gc": {"type": "boolean", "default": False, "description": "仅 #G1：拿到回复后自动删除这次新建的临时对话"},
}
READONLY_ANN ={"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False}
ACTION_ANN = {"readOnlyHint": False, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False}


def _log(msg):
    try:
        sys.stderr.write("[shellkeep-mcp] " + str(msg) + "\n")
        sys.stderr.flush()
    except Exception:
        pass


def _state_root():
    for k in ("SHELLKEEP_STATE_DIR", "AGY_KEEP_STATE_DIR"):
        v = (os.environ.get(k) or "").strip()
        if v:
            return os.path.abspath(os.path.expanduser(v))
    home = os.path.expanduser("~")
    new_dir = os.path.join(home, ".local", "state", "shellkeep")
    old_dir = os.path.join(home, ".local", "state", "agy-switch")
    if os.path.isfile(os.path.join(new_dir, "ui_config.json")):
        return new_dir
    if os.path.isdir(old_dir):
        return old_dir
    return new_dir


def _read_json(path):
    try:
        with open(path, "r", encoding="utf-8") as fh:
            d = json.load(fh)
        return d if isinstance(d, dict) else {}
    except Exception:
        return {}


def _is_pid_alive(pid):
    if not isinstance(pid, int) or pid <= 1:
        return False
    try:
        os.kill(pid, 0)
        return True
    except PermissionError:
        return True
    except OSError:
        return False


def _daemon_port():
    raw = (os.environ.get("SHELLKEEP_UI_PORT") or "").strip()
    if raw.isdigit() and 1 <= int(raw) <= 65535:
        return int(raw)
    root = _state_root()
    rt = _read_json(os.path.join(root, "runtime_port"))
    port = rt.get("port")
    pid = rt.get("pid")
    if isinstance(port, int) and 1 <= port <= 65535 and _is_pid_alive(pid):
        return port
    cfg = _read_json(os.path.join(root, "ui_config.json"))
    wa = cfg.get("web_access") if isinstance(cfg.get("web_access"), dict) else {}
    p_cfg = wa.get("port")
    if isinstance(p_cfg, int) and 1 <= p_cfg <= 65535:
        return p_cfg
    return 19527


def _read_mode_and_halt():
    root = _state_root()
    cfg = _read_json(os.path.join(root, "ui_config.json"))
    acc = cfg.get("ai_access") if isinstance(cfg.get("ai_access"), dict) else {}
    mode = str(acc.get("mode") or "off").strip()
    if mode in ("cross_project_send", "all_projects", "all"):
        mode = "all_agent_bus"
    if mode not in ("all_agent_bus", "same_project_send", "read_only", "off"):
        mode = "off"
    halt_path = os.path.join(root, "ai_bus_halt.json")
    halted = False
    try:
        st = os.lstat(halt_path)
        if os.path.islink(halt_path) or not os.path.isfile(halt_path) or st.st_uid != os.getuid():
            halted = True
        else:
            hd = _read_json(halt_path)
            halted = bool(hd.get("halted")) if isinstance(hd.get("halted"), bool) else True
    except FileNotFoundError:
        halted = False
    except Exception:
        halted = True
    return mode, halted, str(acc.get("ai_token") or "")


def _build_instructions(mode, halted):
    banners = {
        "all_agent_bus": "当前 AI 接入模式：all_agent_bus（跨项目全互通总线已开启，允许跨项目、跨终端直接向 can_send=true 的 AI 会话发起通信）。",
        "same_project_send": "当前 AI 接入模式：same_project_send（同项目受保护发送；实际权限以 list_terminals 返回的 mode 与 can_send 为准）。",
        "read_only": "当前 AI 接入模式：read_only（只读观测模式）。",
        "off": "当前 AI 接入模式：off（AI 接入已关闭，需在 ShellKeep 控制台开启）。",
    }
    h_note = "【急停提示】当前总线处于全局急停（bus_halted=true），恢复前请勿发送。\n" if halted else ""
    return (
        "ShellKeep 管理着这台电脑上多个 AI CLI 终端（agy / claude / codex / pi）与 Agux 跨项目总线。"
        + banners.get(mode, banners["off"]) + "\n" + h_note +
        "1. 发起提问前先调用 list_terminals(scope='all') 获取实时列表，以返回的 mode 与 can_send 为唯一准绳。\n"
        "2. 跨终端/跨项目提问首选 ask_terminal(target='#K32', text='...', wait_sec=15)，超时可调 wait_for_reply(msg_id=...)。\n"
        "3. 收到【AI总线来信 #m_xxx】门铃直接调用 read_message(msg_id='m_xxx') 并用 reply_terminal(msg_id='m_xxx', text='...') 回复。\n"
        "4. 返回 TARGET_STALLED / UNKNOWN_STATE / BUS_HALTED / CYCLE_DETECTED / USER_TYPING / SEND_RESULT_UNKNOWN 时切勿自动重试。\n"
        "5. 内容不能以 / 或 ! 开头；不要转发密钥或敏感凭据。\n"
        "6. 本机 Gemini.app 是双向节点 #G1：需要会商、求拍板或借用算力时可直接调用 ask_gemini_app(text='...') 或 ask_terminal(target='#G1', text='...')，"
        "用返回的 conv_id 加 conv_action='followup' 可连续追问，没答完就用 wait_for_reply 继续取，长回复用 read_message 的 offset 分页读取。"
    )


def _build_tools(mode):
    scope_note = (
        "当前为 all_agent_bus（跨项目全互通），支持跨项目与同项目投递；实际可发送性以 list_terminals 返回的 mode 与 can_send 为准。"
        if mode == "all_agent_bus"
        else "实际是否允许跨项目发送一律以实时 list_terminals 返回的 mode（all_agent_bus 允许跨项目）与 can_send 为准。"
    )
    return [
        {"name": "whoami", "description": "返回当前会话或桌面端身份、实时 mode 与总线状态。", "annotations": READONLY_ANN, "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False}},
        {"name": "list_terminals", "description": "实时列出受管终端与 Agux 联邦会话（传 scope='all' 查看全部可见项目会话与单一真源 can_send / activity）。", "annotations": READONLY_ANN, "inputSchema": {"type": "object", "properties": {"scope": {"type": "string", "enum": ["current_project", "all"], "default": "all"}, "project": {"type": "string"}, "agent": {"type": "string"}}, "additionalProperties": False}},
        {"name": "resolve_target", "description": "解析唯一目标终端并签发 60 秒一次性 target_ref（支持 locator 如 '#K32' 或 project + agent）。" + scope_note, "annotations": READONLY_ANN, "inputSchema": {"type": "object", "properties": {"project": {"type": "string"}, "agent": {"type": "string"}, "note_contains": {"type": "string"}, "locator": {"type": "string"}, "endpoint_id": {"type": "string"}}, "additionalProperties": False}},
        {"name": "ask_terminal", "description": "【推荐】向另一个 AI 会话提问或发送多行消息（短门铃 + 0600 信箱），自动触发执行并在 wait_sec 内闭环等待答复。" + scope_note, "annotations": ACTION_ANN, "inputSchema": {"type": "object", "properties": {"target": {"type": "string"}, "target_ref": {"type": "string"}, "project": {"type": "string"}, "agent": {"type": "string"}, "note_contains": {"type": "string"}, "text": {"type": "string"}, "reason": {"type": "string"}, "expect_reply": {"type": "boolean", "default": True}, "wait_sec": {"type": "number", "default": 15}, "if_busy": {"type": "string", "enum": ["reject", "queue"], "default": "reject"}, "dry_run": {"type": "boolean", "default": False}, "idempotency_key": {"type": "string"}, **CONV_PROPS}, "required": ["text"], "additionalProperties": False}},
        {"name": "read_message", "description": "读取【AI总线来信 #m_xxx】门铃对应的 0600 信箱完整正文与来源身份。", "annotations": READONLY_ANN, "inputSchema": {"type": "object", "properties": {"msg_id": {"type": "string"}, "offset": {"type": "integer", "default": 0}, "limit": {"type": "integer", "default": 32768}, "reply_token": {"type": "string"}}, "required": ["msg_id"], "additionalProperties": False}},
        {"name": "reply_terminal", "description": "向【AI总线来信 #m_xxx】发起方精准回传答复（直接写入信箱不敲对方屏幕）。", "annotations": ACTION_ANN, "inputSchema": {"type": "object", "properties": {"msg_id": {"type": "string"}, "text": {"type": "string"}, "final": {"type": "boolean", "default": True}, "reply_token": {"type": "string"}}, "required": ["msg_id", "text"], "additionalProperties": False}},
        {"name": "wait_for_reply", "description": "继续等待某条已发出消息（msg_id）的回复（单次最长 20 秒）。", "annotations": READONLY_ANN, "inputSchema": {"type": "object", "properties": {"msg_id": {"type": "string"}, "wait_sec": {"type": "number", "default": 15}}, "required": ["msg_id"], "additionalProperties": False}},
        {"name": "send_to_terminal", "description": "兼容接口：凭 resolve_target 返回的 target_ref 向目标空闲终端发送消息。" + scope_note, "annotations": ACTION_ANN, "inputSchema": {"type": "object", "properties": {"target_ref": {"type": "string"}, "expected_project": {"type": "string"}, "expected_agent": {"type": "string"}, "text": {"type": "string"}, "reason": {"type": "string"}, "dry_run": {"type": "boolean", "default": False}}, "required": ["target_ref", "expected_project", "expected_agent", "text"], "additionalProperties": False}},
        {"name": "ask_gemini_app", "description": "向本机 Gemini.app（#G1）后台静默提问、多轮追问或借用算力执行子任务，不抢窗口焦点，返回完整回复与 conv_id。没答完时用 wait_for_reply 继续取，不要重发。", "annotations": ACTION_ANN, "inputSchema": {"type": "object", "properties": {"text": {"type": "string"}, **CONV_PROPS, "wait_sec": {"type": "number", "default": 90}, "if_busy": {"type": "string", "enum": ["reject", "queue"], "default": "queue"}}, "required": ["text"], "additionalProperties": False}},
        {"name": "gemini_app_gc", "description": "预览或清理由 ShellKeep 在 Gemini.app 新建的临时对话，绝不触碰用户自己的对话；默认只预览。", "annotations": GC_ANN, "inputSchema": {"type": "object", "properties": {"dry_run": {"type": "boolean", "default": True}, "keep_recent": {"type": "integer", "default": 5}, "conv_ids": {"type": "array", "items": {"type": "string"}, "default": []}}, "additionalProperties": False}},
    ]


class _ConnectRefused(Exception):
    pass


class _InFlightDrop(Exception):
    pass


def _caller_env():
    return {k: os.environ[k] for k in CALLER_ENV_KEYS if isinstance(os.environ.get(k), str)}


def _request_timeout(path, payload):
    """HTTP 等待时长必须覆盖后台排队、拉起 Gemini.app 与等待回复三段，否则会把仍在进行的请求误报为结果未知。"""
    payload = payload if isinstance(payload, dict) else {}
    if path == "/api/ai/send":
        return 15.0
    if path == "/api/ai/gemini/gc":
        return 8.0 if payload.get("dry_run", True) else 300.0
    if path not in ("/api/ai/ask", "/api/ai/wait", "/api/ai/gemini/ask"):
        return 8.0
    direct = path == "/api/ai/gemini/ask"
    to_gemini = direct or (path == "/api/ai/ask" and str(payload.get("target") or "").strip().lower() in GEMINI_TARGET_NAMES)
    raw_ws = payload.get("wait_sec", 90 if direct else 15)
    ws = float(raw_ws) if isinstance(raw_ws, (int, float)) and not isinstance(raw_ws, bool) else 15.0
    wait = max(15.0, min(180.0 if to_gemini else 20.0, max(0.0, ws)) + 10.0)
    if to_gemini:
        wait += 50.0
    if path != "/api/ai/wait" and payload.get("if_busy", "queue" if direct else "reject") == "queue":
        wait += max(15.0, min(60.0, ws))
    return wait


def _call_shellkeep(path, payload, client_hint):
    _, _, token = _read_mode_and_halt()
    req_obj = dict(payload or {})
    req_obj["caller_env"] = _caller_env()
    if client_hint:
        req_obj["mcp_client"] = client_hint
    body = json.dumps(req_obj, ensure_ascii=False).encode("utf-8")
    wait = _request_timeout(path, payload)
    headers = {
        "Content-Type": "application/json",
        "Content-Length": str(len(body)),
        "X-ShellKeep-AI-Token": token,
        "Connection": "close",
    }
    if client_hint:
        headers["X-ShellKeep-MCP-Client"] = client_hint
    conn = http.client.HTTPConnection("127.0.0.1", _daemon_port(), timeout=wait)
    sent = False
    try:
        conn.connect()
        sent = True
        conn.request("POST", path, body=body, headers=headers)
        resp = conn.getresponse()
        raw = resp.read().decode("utf-8", errors="replace")
        try:
            data = json.loads(raw or "{}")
            if isinstance(data, dict):
                return data
        except ValueError:
            pass
        return {"ok": False, "code": "HTTP_ERROR", "error": "ShellKeep 守护进程返回 HTTP " + str(resp.status)}
    except (TimeoutError, socket.timeout) as exc:
        raise _InFlightDrop(str(exc))
    except (ConnectionRefusedError, FileNotFoundError) as exc:
        if sent:
            raise _InFlightDrop(str(exc))
        raise _ConnectRefused(str(exc))
    except (http.client.HTTPException, ConnectionError, OSError) as exc:
        if sent and path in ("/api/ai/send", "/api/ai/ask", "/api/ai/gemini/ask"):
            raise _InFlightDrop(str(exc))
        raise _ConnectRefused(str(exc))
    finally:
        try:
            conn.close()
        except Exception:
            pass


def _call_agux_fallback(tool_name, args):
    """仅当 ShellKeep 未运行（连接建立前被拒）时尝试连接本机 Agux 原生 Streamable HTTP MCP（127.0.0.1:18791/mcp）。"""
    agux_port = int(os.environ.get("AGUX_MCP_PORT") or "18791")
    rpc = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": tool_name, "arguments": dict(args or {})}}
    body = json.dumps(rpc, ensure_ascii=False).encode("utf-8")
    conn = http.client.HTTPConnection("127.0.0.1", agux_port, timeout=20.0)
    sent = False
    try:
        conn.connect()
        sent = True
        conn.request("POST", "/mcp", body=body, headers={"Content-Type": "application/json", "Accept": "application/json", "Connection": "close"})
        resp = conn.getresponse()
        raw = resp.read().decode("utf-8", errors="replace")
        if 200 <= resp.status < 300:
            doc = json.loads(raw or "{}")
            res = doc.get("result") if isinstance(doc, dict) else None
            if isinstance(res, dict):
                if isinstance(res.get("structuredContent"), dict):
                    return res["structuredContent"]
                content = res.get("content")
                if isinstance(content, list) and content and isinstance(content[0], dict):
                    txt = content[0].get("text") or ""
                    try:
                        parsed = json.loads(txt)
                        if isinstance(parsed, dict):
                            return parsed
                    except ValueError:
                        return {"ok": not bool(res.get("isError")), "text": txt}
        raise _ConnectRefused("Agux HTTP " + str(resp.status))
    except (TimeoutError, socket.timeout) as exc:
        raise _InFlightDrop(str(exc))
    except (http.client.HTTPException, ConnectionError, OSError, ValueError) as exc:
        if sent and tool_name in ("ask_terminal", "send_to_terminal"):
            raise _InFlightDrop(str(exc))
        raise _ConnectRefused(str(exc))
    finally:
        try:
            conn.close()
        except Exception:
            pass


class _Bridge:
    def __init__(self, cli_client_tag):
        self.cli_client_tag = cli_client_tag
        self.client_info_name = ""
        self.negotiated_version = DEFAULT_PROTOCOL_VERSION
        self.msg_issuer = {}

    def _effective_client(self):
        return (self.cli_client_tag or self.client_info_name or os.environ.get("SHELLKEEP_MCP_CLIENT") or "").strip()[:64]

    def _run_tool(self, name, args):
        if name not in TOOL_PATHS:
            return {"ok": False, "code": "UNKNOWN_TOOL", "error": "未知工具：" + str(name)}
        # wait_for_reply 严格粘性路由回签发该 msg_id 的守护进程
        mid_arg = str((args or {}).get("msg_id") or "").strip().lstrip("#")
        if name == "wait_for_reply" and mid_arg and self.msg_issuer.get(mid_arg) == "agux":
            try:
                return _call_agux_fallback(name, args)
            except _InFlightDrop:
                return {"ok": False, "code": "DAEMON_TIMEOUT", "error": "Agux 守护进程响应超时。"}
            except _ConnectRefused:
                return {"ok": False, "code": "DAEMON_UNAVAILABLE", "error": "签发该消息的 Agux 服务当前不可用。"}
        try:
            res = _call_shellkeep(TOOL_PATHS[name], args, self._effective_client())
            if isinstance(res, dict) and res.get("msg_id"):
                self.msg_issuer[str(res["msg_id"])] = "shellkeep"
            return res
        except _InFlightDrop:
            if name in ("send_to_terminal", "ask_terminal", "ask_gemini_app"):
                return {"ok": False, "code": "SEND_RESULT_UNKNOWN", "error": "发送请求已发出但连接超时/中断，消息可能已送达，绝不自动重试。"}
            return {"ok": False, "code": "DAEMON_TIMEOUT", "error": "ShellKeep 后台服务响应超时，请稍后再试。"}
        except _ConnectRefused:
            # 仅在连接建立前被拒（ShellKeep 未运行）时回退至 Agux 本地 MCP
            if name in ("whoami", "list_terminals", "resolve_target", "ask_terminal", "read_message", "reply_terminal", "wait_for_reply"):
                try:
                    res_a = _call_agux_fallback(name, args)
                    if isinstance(res_a, dict) and res_a.get("msg_id"):
                        self.msg_issuer[str(res_a["msg_id"])] = "agux"
                    return res_a
                except _InFlightDrop:
                    return {"ok": False, "code": "SEND_RESULT_UNKNOWN", "error": "Agux 守护进程在发送后中断，切勿自动重试。"}
                except _ConnectRefused:
                    pass
            return {"ok": False, "code": "DAEMON_UNAVAILABLE", "error": "ShellKeep 后台服务未运行，请打开 ShellKeep 菜单栏应用或运行 shellkeep ui --no-open。"}

    def handle(self, msg):
        is_req = "id" in msg
        mid = msg.get("id")
        if msg.get("jsonrpc") != "2.0":
            return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32600, "message": "jsonrpc must be 2.0"}} if is_req else None
        method = msg.get("method")
        if not isinstance(method, str) or not method:
            return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32600, "message": "missing method"}} if is_req else None
        if not is_req:
            return None
        params = msg.get("params") if isinstance(msg.get("params"), dict) else {}
        if method == "initialize":
            req_v = str(params.get("protocolVersion") or "").strip()
            self.negotiated_version = req_v if req_v in SUPPORTED_VERSIONS else DEFAULT_PROTOCOL_VERSION
            ci = params.get("clientInfo")
            if isinstance(ci, dict) and isinstance(ci.get("name"), str):
                self.client_info_name = ci["name"].strip()[:64]
            mode, halted, _ = _read_mode_and_halt()
            # 真实客户端握手上报（忽略探针与离线错误）
            eff_c = self._effective_client()
            if eff_c and eff_c != "shellkeep_probe":
                try:
                    _call_shellkeep("/api/ai/whoami", {}, eff_c)
                except Exception:
                    pass
            return {
                "jsonrpc": "2.0",
                "id": mid,
                "result": {
                    "protocolVersion": self.negotiated_version,
                    "capabilities": {"tools": {"listChanged": False}, "resources": {"listChanged": False, "subscribe": False}},
                    "serverInfo": {"name": "shellkeep", "version": VERSION},
                    "instructions": _build_instructions(mode, halted),
                },
            }
        if method == "ping":
            return {"jsonrpc": "2.0", "id": mid, "result": {}}
        if method == "tools/list":
            mode, _, _ = _read_mode_and_halt()
            return {"jsonrpc": "2.0", "id": mid, "result": {"tools": _build_tools(mode)}}
        if method == "tools/call":
            tname = params.get("name")
            targs = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}
            if not isinstance(tname, str) or not tname:
                return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32602, "message": "missing tool name"}}
            res = self._run_tool(tname, targs)
            is_err = not bool(res.get("ok"))
            result = {"content": [{"type": "text", "text": json.dumps(res, ensure_ascii=False, indent=2)}], "isError": is_err}
            if not is_err and self.negotiated_version >= "2025-06-18":
                result["structuredContent"] = res
            return {"jsonrpc": "2.0", "id": mid, "result": result}
        if method == "resources/list":
            return {"jsonrpc": "2.0", "id": mid, "result": {"resources": [{"uri": RESOURCE_URI, "name": "可见终端列表", "mimeType": "application/json"}]}}
        if method == "resources/templates/list":
            return {"jsonrpc": "2.0", "id": mid, "result": {"resourceTemplates": []}}
        if method == "resources/read":
            if str(params.get("uri") or "") != RESOURCE_URI:
                return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32602, "message": "unknown resource"}}
            res = self._run_tool("list_terminals", {"scope": "all"})
            return {"jsonrpc": "2.0", "id": mid, "result": {"contents": [{"uri": RESOURCE_URI, "mimeType": "application/json", "text": json.dumps(res, ensure_ascii=False, indent=2)}]}}
        if method == "prompts/list":
            return {"jsonrpc": "2.0", "id": mid, "result": {"prompts": []}}
        return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": "Method not found: " + method}}


def _readline_lim(stream, limit):
    line = stream.readline(limit + 1)
    if len(line) > limit:
        raise ValueError("line too long")
    return line


def _read_exact(stream, length):
    buf = []
    rem = length
    while rem > 0:
        chunk = stream.read(rem)
        if not chunk:
            raise ValueError("eof")
        buf.append(chunk)
        rem -= len(chunk)
    return b"".join(buf)


def _read_msg(stream):
    while True:
        line = _readline_lim(stream, MAX_LINE_BYTES)
        if not line:
            return None, None, True
        s = line.strip()
        if not s:
            continue
        if s.lower().startswith(b"content-length:"):
            raw_len = s.split(b":", 1)[1].strip()
            if not raw_len.isdigit() or len(raw_len) > 8:
                raise ValueError("bad content-length")
            length = int(raw_len)
            if not (1 <= length <= MAX_BODY_BYTES):
                raise ValueError("content-length out of range")
            htotal = len(line)
            while True:
                hdr = _readline_lim(stream, MAX_LINE_BYTES)
                htotal += len(hdr)
                if htotal > MAX_HEADER_BYTES or not hdr:
                    raise ValueError("bad header")
                if not hdr.strip():
                    break
            body = _read_exact(stream, length)
            try:
                return json.loads(body.decode("utf-8")), "lsp", False
            except Exception:
                return None, "lsp", False
        try:
            return json.loads(s.decode("utf-8")), "line", False
        except Exception:
            return None, "line", False


def _write_msg(stream, msg, framing):
    raw = json.dumps(msg, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if framing == "lsp":
        stream.write(("Content-Length: " + str(len(raw)) + "\r\n\r\n").encode("ascii") + raw)
    else:
        stream.write(raw + b"\n")
    stream.flush()


def main():
    cli_tag = ""
    argv = sys.argv[1:]
    idx = 0
    while idx < len(argv):
        if argv[idx] == "--client" and idx + 1 < len(argv):
            cli_tag = argv[idx + 1]
            idx += 2
        elif argv[idx].startswith("--client="):
            cli_tag = argv[idx].split("=", 1)[1]
            idx += 1
        else:
            idx += 1
    bridge = _Bridge(cli_tag)
    framing = "line"
    stdin_b = sys.stdin.buffer
    stdout_b = sys.stdout.buffer
    while True:
        try:
            msg, fr, eof = _read_msg(stdin_b)
        except Exception as exc:
            _log("frame error: " + str(exc))
            return 1
        if eof:
            return 0
        if fr:
            framing = fr
        if msg is None:
            _write_msg(stdout_b, {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}}, framing)
            continue
        if isinstance(msg, list):
            if bridge.negotiated_version >= "2025-06-18":
                _write_msg(stdout_b, {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Batch requests not supported"}}, framing)
                continue
            replies = [r for r in (bridge.handle(x) for x in msg[:32] if isinstance(x, dict)) if r is not None]
            if replies:
                _write_msg(stdout_b, replies, framing)
            continue
        if isinstance(msg, dict):
            rep = bridge.handle(msg)
            if rep is not None:
                _write_msg(stdout_b, rep, framing)


if __name__ == "__main__":
    raise SystemExit(main())
'''


_SYNC_LOCK = threading.Lock()
_PY_CACHE_LOCK = threading.Lock()
_CACHED_NON_TCC_PYTHON: tuple[float, str] | None = None


def is_path_tcc_protected(raw_path: str, home: Path | None = None) -> tuple[bool, str]:
    """逐级解析符号链接（realpath），检测路径是否落在 macOS TCC 受限目录或外接卷中。"""
    s = str(raw_path or "").strip()
    if not s:
        return False, ""
    base = (home or Path.home()).expanduser()
    try:
        expanded = os.path.abspath(os.path.expanduser(s))
        resolved = os.path.realpath(expanded)
    except OSError:
        expanded = s
        resolved = s
    protected_roots: list[tuple[str, str]] = [
        (os.path.realpath(str(base / sub)), f"~/{sub}") for sub in _TCC_PROTECTED_SUBS
    ]
    protected_roots.append(("/Volumes", "/Volumes"))
    for check_p in (expanded, resolved):
        for root_real, label in protected_roots:
            if check_p == root_real or check_p.startswith(root_real + os.sep):
                via = f"（软链指向 {label}）" if check_p == resolved and resolved != expanded else f"（位于 {label}）"
                return True, via
    return False, ""


def launcher_script_path(home: Path | None = None) -> Path:
    base = (home or Path.home()).expanduser()
    return base / ".local" / "share" / "shellkeep" / "mcp_stdio_entry.py"


def resolve_non_tcc_python(home: Path | None = None) -> str:
    """寻找不受 TCC 限制且可无弹窗直接运行的 Python 解释器（优先 3.11+，安全兜底 Python 3.9+）。"""
    global _CACHED_NON_TCC_PYTHON
    now = time.monotonic()
    with _PY_CACHE_LOCK:
        if _CACHED_NON_TCC_PYTHON is not None and (now - _CACHED_NON_TCC_PYTHON[0]) < 120.0 and Path(_CACHED_NON_TCC_PYTHON[1]).exists():
            return _CACHED_NON_TCC_PYTHON[1]

    candidates: list[str] = []
    for cand in (
        sys.executable,
        "/Library/Frameworks/Python.framework/Versions/3.13/bin/python3",
        "/Library/Frameworks/Python.framework/Versions/3.12/bin/python3",
        "/Library/Frameworks/Python.framework/Versions/3.11/bin/python3",
        "/opt/homebrew/bin/python3.13",
        "/opt/homebrew/bin/python3.12",
        "/opt/homebrew/bin/python3.11",
        "/opt/homebrew/bin/python3",
        "/usr/local/bin/python3",
        shutil.which("python3") or "",
        "/usr/bin/python3",
    ):
        if cand and cand not in candidates:
            candidates.append(cand)

    best_fallback = ""
    for cand in candidates:
        try:
            if not Path(cand).is_file() or not os.access(cand, os.X_OK):
                continue
        except OSError:
            continue
        is_tcc, _ = is_path_tcc_protected(cand, home=home)
        if is_tcc:
            continue
        try:
            proc = subprocess.run(
                [cand, "-c", "import sys; print(f'{sys.version_info[0]}.{sys.version_info[1]}')"],
                capture_output=True,
                text=True,
                timeout=3.0,
                check=False,
                stdin=subprocess.DEVNULL,
            )
            if proc.returncode != 0:
                continue
            ver_s = (proc.stdout or "").strip()
            parts = ver_s.split(".")
            major, minor = int(parts[0]), int(parts[1])
            if major == 3 and minor >= 11:
                resolved = os.path.realpath(cand)
                if not is_path_tcc_protected(resolved, home=home)[0]:
                    with _PY_CACHE_LOCK:
                        _CACHED_NON_TCC_PYTHON = (now, cand)
                    return cand
            if major == 3 and minor >= 9 and not best_fallback:
                best_fallback = cand
        except Exception:
            continue

    chosen = best_fallback or sys.executable or "/usr/bin/python3"
    with _PY_CACHE_LOCK:
        _CACHED_NON_TCC_PYTHON = (now, chosen)
    return chosen


def ensure_zero_tcc_launcher(home: Path | None = None) -> tuple[str, Path]:
    """同步写入免 `~/Desktop` TCC 的独立 Python 3.9+ MCP 启动脚本，返回 `(python_bin, script_path)`。"""
    py_bin = resolve_non_tcc_python(home=home)
    script_path = launcher_script_path(home=home)
    content = _STDIO_LAUNCHER_TEMPLATE.replace("__SHELLKEEP_VERSION__", __version__)
    with _SYNC_LOCK:
        script_path.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
        need_write = True
        if script_path.is_file() and not script_path.is_symlink():
            try:
                if script_path.read_text(encoding="utf-8") == content and (script_path.stat().st_mode & 0o111):
                    need_write = False
            except OSError:
                need_write = True
        if need_write:
            fd, tmp_name = tempfile.mkstemp(prefix=".mcp_stdio_entry.", suffix=".tmp", dir=str(script_path.parent))
            tmp_p = Path(tmp_name)
            try:
                os.fchmod(fd, 0o755)
                with os.fdopen(fd, "w", encoding="utf-8") as fh:
                    fh.write(content)
                    fh.flush()
                    os.fsync(fh.fileno())
                os.replace(tmp_p, script_path)
            except Exception:
                try:
                    tmp_p.unlink(missing_ok=True)
                except OSError:
                    pass
                raise
    return py_bin, script_path


def zero_tcc_mcp_command(client_key: str, home: Path | None = None) -> list[str]:
    py_bin, script_path = ensure_zero_tcc_launcher(home=home)
    ck = re.sub(r"[^a-z0-9_-]", "", str(client_key or "").lower()) or "local"
    return [py_bin, str(script_path), "--client", ck]


# ---------- 本机全客户端清单、检测、挂载与修复 ----------

CLIENT_SPECS: tuple[dict[str, Any], ...] = (
    {
        "key": "antigravity",
        "name": "Antigravity (agy)",
        "kind": "cli",
        "format": "json_mcpServers",
        "rel_path": ".gemini/config/mcp_config.json",
        "app_paths": ("/Applications/Antigravity.app",),
        "bins": ("agy",),
    },
    {
        "key": "claude_desktop",
        "name": "Claude Desktop",
        "kind": "gui",
        "format": "json_mcpServers",
        "rel_path": "Library/Application Support/Claude/claude_desktop_config.json",
        "app_paths": ("/Applications/Claude.app",),
        "bins": (),
    },
    {
        "key": "claude_code",
        "name": "Claude Code",
        "kind": "cli",
        "format": "claude_cli",
        "rel_path": ".claude.json",
        "app_paths": (),
        "bins": ("claude",),
    },
    {
        "key": "codex",
        "name": "Codex",
        "kind": "cli",
        "format": "codex_toml",
        "rel_path": ".codex/config.toml",
        "app_paths": ("/Applications/Codex.app",),
        "bins": ("codex",),
    },
    {
        "key": "pi",
        "name": "Pi Coding Agent",
        "kind": "cli",
        "format": "pi_json",
        "rel_path": ".pi/agent/mcp.json",
        "app_paths": (),
        "bins": ("pi",),
    },
    {
        "key": "gemini_cli",
        "name": "Gemini CLI",
        "kind": "cli",
        "format": "gemini_cli_json",
        "rel_path": ".gemini/settings.json",
        "app_paths": (),
        "bins": ("gemini",),
    },
    {
        "key": "cursor",
        "name": "Cursor",
        "kind": "gui",
        "format": "json_mcpServers",
        "rel_path": ".cursor/mcp.json",
        "app_paths": ("/Applications/Cursor.app",),
        "bins": ("cursor",),
    },
)

CLIENT_ALIASES: dict[str, str] = {
    "antigravity": "antigravity",
    "agy": "antigravity",
    "claude": "claude_code",
    "claude-code": "claude_code",
    "claude_code": "claude_code",
    "claude-desktop": "claude_desktop",
    "claude_desktop": "claude_desktop",
    "codex": "codex",
    "pi": "pi",
    "gemini": "gemini_cli",
    "gemini-cli": "gemini_cli",
    "gemini_cli": "gemini_cli",
    "cursor": "cursor",
}


def resolve_client_spec(raw_key: str) -> dict[str, Any]:
    norm = CLIENT_ALIASES.get(str(raw_key or "").strip().lower(), "")
    for spec in CLIENT_SPECS:
        if spec["key"] == norm:
            return spec
    raise ValueError(f"不支持的客户端：{raw_key}（支持：{', '.join(s['key'] for s in CLIENT_SPECS)}）")


def _detect_client_installed(spec: dict[str, Any], home: Path) -> bool:
    for ap in spec.get("app_paths") or ():
        if Path(ap).exists() or (home / "Applications" / Path(ap).name).exists():
            return True
    for bn in spec.get("bins") or ():
        if shutil.which(bn):
            return True
        if (home / ".local" / "bin" / bn).exists() or (home / ".npm-global" / "bin" / bn).exists():
            return True
    cfg_p = home / spec["rel_path"]
    if cfg_p.exists():
        return True
    if spec["key"] == "cursor" and (home / "Library" / "Application Support" / "Cursor").is_dir():
        return True
    if spec["key"] == "claude_desktop" and (home / "Library" / "Application Support" / "Claude").is_dir():
        return True
    return False


def _inspect_client_entry(spec: dict[str, Any], home: Path) -> dict[str, Any]:
    cfg_p = home / spec["rel_path"]
    if not cfg_p.is_file():
        return {"configured": False, "entry": None, "parse_error": ""}
    fmt = spec["format"]
    try:
        raw_txt = cfg_p.read_text(encoding="utf-8")
    except OSError as exc:
        return {"configured": False, "entry": None, "parse_error": f"读取失败：{exc}"}
    if fmt == "codex_toml":
        try:
            doc = tomllib.loads(raw_txt or "")
        except tomllib.TOMLDecodeError as exc:
            return {"configured": False, "entry": None, "parse_error": f"TOML 解析失败：{exc}"}
        servers = doc.get("mcp_servers")
        entry = servers.get("shellkeep") if isinstance(servers, dict) else None
        return {"configured": isinstance(entry, dict), "entry": entry if isinstance(entry, dict) else None, "parse_error": ""}
    try:
        doc = json.loads(raw_txt or "{}")
    except ValueError as exc:
        return {"configured": False, "entry": None, "parse_error": f"JSON 解析失败：{exc}"}
    servers = doc.get("mcpServers") if isinstance(doc, dict) else None
    entry = servers.get("shellkeep") if isinstance(servers, dict) else None
    return {"configured": isinstance(entry, dict), "entry": entry if isinstance(entry, dict) else None, "parse_error": ""}


def _analyze_entry_health(spec: dict[str, Any], entry: dict[str, Any] | None, home: Path) -> tuple[bool, bool, str]:
    """返回 `(tcc_risk, needs_repair, reason)`。"""
    if not isinstance(entry, dict):
        return False, False, ""
    cmd = str(entry.get("command") or "").strip()
    args = entry.get("args") if isinstance(entry.get("args"), list) else []
    url = str(entry.get("url") or entry.get("httpUrl") or entry.get("serverUrl") or "").strip()
    if url:
        return False, False, ""
    if not cmd:
        return False, True, "缺少 command 配置"
    # 检查 command 与每个路径形参数（含 realpath 软链穿透检查）
    for tok in [cmd, *(str(a) for a in args)]:
        if tok.startswith(("/", "~")) or os.sep in tok:
            is_tcc, via = is_path_tcc_protected(tok, home=home)
            if is_tcc:
                return True, True, f"启动路径受 macOS 沙盒限制{via}，桌面客户端可能被拦截"
    if cmd.startswith("~"):
        return False, True, "配置使用了 ~ 缩写路径，部分桌面端无法展开"
    # 检查启动文件与脚本参数是否存在
    if cmd.startswith("/") and not Path(cmd).exists():
        return False, True, f"可执行文件不存在：{cmd}"
    for a in args:
        a_s = str(a)
        if a_s.startswith("/") and a_s.endswith((".py", ".sh", ".js")) and not Path(a_s).exists():
            return False, True, f"启动脚本不存在：{a_s}"
    expected_script = str(launcher_script_path(home=home))
    if spec["key"] == "pi" and str(entry.get("exposure") or "") != "direct":
        return False, True, "Pi 默认 exposure=codemode，需设为 direct 才能直接看到通信工具"
    if expected_script not in [str(a) for a in args]:
        return False, True, "建议迁移到免沙盒独立启动器"
    return False, False, ""


def scan_all_clients(home: Path | None = None, *, daemon_running: bool = True) -> dict[str, Any]:
    """扫描本机全部 7 类主流 AI 客户端的安装、配置、TCC 风险与真实连通状态。"""
    base = (home or Path.home()).expanduser()
    seen_map = ai_gateway.load_clients_seen()
    now_ts = time.time()
    clients: list[dict[str, Any]] = []
    connected_count = 0
    needs_action_count = 0
    installed_count = 0

    for spec in CLIENT_SPECS:
        key = spec["key"]
        installed = _detect_client_installed(spec, base)
        if installed:
            installed_count += 1
        cfg_p = base / spec["rel_path"]
        info = _inspect_client_entry(spec, base)
        configured = bool(info["configured"])
        parse_err = str(info["parse_error"] or "")
        tcc_risk, needs_repair, issue_reason = _analyze_entry_health(spec, info["entry"], base)

        seen_info = seen_map.get(key) or {}
        last_seen = float(seen_info.get("last_seen_at") or 0.0)
        cfg_mtime = 0.0
        try:
            if cfg_p.is_file():
                cfg_mtime = float(cfg_p.stat().st_mtime)
        except OSError:
            cfg_mtime = 0.0
        # 只有真实连上过、且在最近一次改配置之后（允许 3 秒误差）仍有连接才亮真绿灯
        has_live_conn = bool(configured and last_seen > 0 and (last_seen >= cfg_mtime - 3.0))
        stale_conn = bool(has_live_conn and (now_ts - last_seen) > 7 * 86400)

        if not installed and not configured:
            status = "not_installed"
            status_text = "未安装"
            action = ""
        elif parse_err:
            status = "needs_repair"
            status_text = parse_err
            action = "preview"
            needs_action_count += 1
        elif not configured:
            status = "not_configured"
            status_text = "未接入"
            action = "write"
            needs_action_count += 1
        elif tcc_risk or needs_repair:
            status = "needs_repair"
            status_text = issue_reason or "路径受限，需要修复"
            action = "repair"
            needs_action_count += 1
        elif has_live_conn and not stale_conn:
            status = "connected"
            connected_count += 1
            age_m = int(max(0, now_ts - last_seen) // 60)
            status_text = "已连通 · 刚刚" if age_m < 1 else (f"已连通 · {age_m} 分钟前" if age_m < 60 else f"已连通 · {age_m // 60} 小时前")
            action = "more"
        elif has_live_conn and stale_conn:
            status = "previously_connected"
            dt_s = time.strftime("%m月%d日", time.localtime(last_seen))
            status_text = f"上次连通 {dt_s}（超过 7 天未活跃）"
            action = "recheck"
        else:
            status = "pending_restart"
            status_text = "已写入，重启该工具后自动亮绿灯" if daemon_running else "已写入，等待后台服务启动"
            action = "recheck"
            needs_action_count += 1

        clients.append({
            "key": key,
            "name": spec["name"],
            "label": spec["name"],
            "kind": spec["kind"],
            "installed": installed,
            "configured": configured,
            "config_path": "~/" + spec["rel_path"],
            "tcc_risk": tcc_risk,
            "needs_repair": needs_repair,
            "issue_reason": issue_reason or parse_err,
            "status": status,
            "status_text": status_text,
            "action": action,
            "last_connected_at": last_seen,
            "transport": str(seen_info.get("transport") or "stdio"),
        })

    return {
        "ok": True,
        "clients": clients,
        "installed_count": installed_count,
        "connected_count": connected_count,
        "needs_action_count": needs_action_count,
        "summary": {
            "installed_count": installed_count,
            "connected_count": connected_count,
            "needs_action_count": needs_action_count,
        },
        "launcher_path": str(launcher_script_path(home=base)).replace(str(base), "~", 1),
    }


# ---------- 本机 Gemini.app（#G1）：连接组件安装与接入状态 ----------
NATIVE_BINARIES: tuple[tuple[str, str], ...] = (
    # (安装包内的文件名, 安装到命令目录后的名字)
    ("shellkeep-mcp", "shellkeep-mcp"),
    ("gemini-ax-driver", "shellkeep-gemini-ax"),
)
GEMINI_HANDSHAKE_FRESH_SEC = 86400.0
GEMINI_HANDSHAKE_VALID_SEC = 7 * 86400.0
_GEMINI_DB_SCAN_TTL_SEC = 60.0
_GEMINI_DB_SCAN_MAX_BYTES = 64 * 1024 * 1024
_GEMINI_DB_CACHE: tuple[float, str, bool] | None = None
_NATIVE_INSTALL_LOCK = threading.Lock()


def record_client_seen(client_key: str, *, transport: str = "stdio", client_name: str = "", pid: int = 0) -> None:
    """登记一次真实客户端连接；唯一实现在网关，这里只做转发。"""
    ai_gateway.record_client_seen(client_key, client_name=client_name, transport=transport, pid=pid)


def native_bin_dir() -> Path:
    override = state_paths.first_env(state_paths.BIN_DIR_ENV_KEYS)
    return Path(override).expanduser() if override else Path(engine.BIN_DIR)


def _is_executable_file(path: Path) -> bool:
    return path.is_file() and os.access(path, os.X_OK)


def _file_contains(path: Path, needle: bytes) -> bool:
    """以只读方式分块查找字节串；跨块边界保留重叠，超过上限的部分不再读。"""
    tail = b""
    scanned = 0
    with open(path, "rb") as handle:
        while scanned < _GEMINI_DB_SCAN_MAX_BYTES:
            chunk = handle.read(1024 * 1024)
            if not chunk:
                return False
            if needle in tail + chunk:
                return True
            tail = chunk[-len(needle):]
            scanned += len(chunk)
    return False


def gemini_db_configured(home: Path | None = None) -> bool:
    """Gemini.app 是否已经添加过 shellkeep-mcp。
    只读字节、不用 SQLite 打开：即使以只读模式打开，WAL 库仍可能生成 -shm 文件，等于写进了别人的数据目录。"""
    global _GEMINI_DB_CACHE
    root = (home or Path.home()).expanduser() / "Library" / "Application Support" / "com.google.GeminiMacOS"
    now = time.monotonic()
    cached = _GEMINI_DB_CACHE
    if cached is not None and cached[1] == str(root) and now - cached[0] < _GEMINI_DB_SCAN_TTL_SEC:
        return cached[2]
    found = False
    try:
        for pattern in ("*", "*/*"):
            for path in sorted(root.glob(pattern))[:200]:
                name = path.name.lower()
                is_store = name.endswith((".sqlite", ".sqlite-wal", ".db", ".db-wal", ".store", ".store-wal", ".json", ".plist"))
                if is_store and path.is_file() and not path.is_symlink() and _file_contains(path, b"shellkeep-mcp"):
                    found = True
                    break
            if found:
                break
    except OSError:
        found = False
    _GEMINI_DB_CACHE = (now, str(root), found)
    return found


def _gemini_last_seen() -> float:
    """Gemini.app 经原生组件最近一次连上的时刻；其他通道留下的记录证明不了原生组件可用，不算数。"""
    row = ai_gateway.load_clients_seen().get("gemini_desktop") or {}
    if row.get("transport") != "native_binary":
        return 0.0
    try:
        return float(row.get("last_seen_at") or 0.0)
    except (TypeError, ValueError):
        return 0.0


def gemini_handshake_active() -> bool:
    """Gemini.app 近一天内是否真的连上过本机工具；只有这时才值得在提问里附回信码。"""
    last_seen = _gemini_last_seen()
    return last_seen > 0 and time.time() - last_seen <= GEMINI_HANDSHAKE_FRESH_SEC


def gemini_forward_mcp_status(*, bridge_fallback_active: bool = False, home: Path | None = None) -> dict[str, Any]:
    """「Gemini.app → ShellKeep」方向的接入状态；是否就绪以真实连接记录为准，不凭配置猜测。
    `ready` 只说明原生组件近期真的连通过；文件夹桥接在线单独由 `bridge_fallback_active` 表示，两者互不代替。"""
    binary = native_bin_dir() / "shellkeep-mcp"
    installed = _is_executable_file(binary)
    last_seen = _gemini_last_seen()
    handshake = last_seen > 0 and time.time() - last_seen <= GEMINI_HANDSHAKE_VALID_SEC
    return {
        "binary_installed": installed,
        "binary_path": str(binary),
        "db_configured": gemini_db_configured(home),
        "handshake_seen": handshake,
        "last_seen_at": last_seen,
        "bridge_fallback_active": bool(bridge_fallback_active),
        "ready": bool(installed and handshake),
    }


def _find_native_binary(name: str) -> Path | None:
    here = Path(__file__).resolve()
    dirs = [
        Path("/Applications/ShellKeep.app/Contents/MacOS"),
        Path.home() / "Applications" / "ShellKeep.app" / "Contents" / "MacOS",
        here.parents[1] / "macos-menubar" / "ShellKeep.app" / "Contents" / "MacOS",
    ]
    if len(here.parents) > 3 and here.parents[2].name == "Resources":
        dirs.insert(0, here.parents[3] / "MacOS")
    return next((folder / name for folder in dirs if _is_executable_file(folder / name)), None)


# 与 macos-menubar/build_app.sh 使用的源码位置一致，改动须两边同步
_SWIFT_SOURCES = {"shellkeep-mcp": "ShellKeepMCP.swift", "gemini-ax-driver": "GeminiAX/*.swift"}


def _compile_native_binary(name: str, out_dir: Path) -> Path:
    sources = sorted((Path(__file__).resolve().parents[1] / "macos-menubar").glob(_SWIFT_SOURCES[name]))
    swiftc = shutil.which("swiftc")
    if not sources or not swiftc:
        raise ValueError("没有找到已编译好的连接组件，本机也无法现场编译。请安装最新版 ShellKeep 后重试。")
    out = out_dir / name
    # 驱动的入口是 main.swift 里的 @main 类型；不加这个参数，编译器会把 main.swift 当脚本而与 @main 冲突
    entry_flags = ["-parse-as-library"] if name == "gemini-ax-driver" else []
    try:
        proc = subprocess.run(
            [swiftc, "-O", *entry_flags, "-framework", "AppKit", "-framework", "ApplicationServices", *(str(s) for s in sources), "-o", str(out)],
            capture_output=True,
            text=True,
            timeout=240,
            check=False,
            stdin=subprocess.DEVNULL,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ValueError("编译连接组件超时或无法启动编译器，请稍后重试。") from exc
    if proc.returncode != 0 or not _is_executable_file(out):
        lines = (proc.stderr or "").strip().splitlines()
        raise ValueError(f"编译连接组件失败：{(lines[-1] if lines else '编译器没有给出原因')[:160]}")
    return out


def _atomic_install(source: Path, dest: Path) -> None:
    fd, staging_name = tempfile.mkstemp(prefix=f".{dest.name}.", suffix=".tmp", dir=str(dest.parent))
    os.close(fd)
    staging = Path(staging_name)
    try:
        shutil.copyfile(source, staging)
        os.chmod(staging, 0o755)
        # 直接换掉目录项：正在运行的旧进程继续用旧文件，不会被改写到一半
        os.replace(staging, dest)
    except OSError:
        staging.unlink(missing_ok=True)
        raise


def install_native_binaries() -> dict[str, Any]:
    """把 Gemini.app 所需的两个连接组件安装到命令目录；优先用安装包里已签名的，没有才现场编译。"""
    dest_dir = native_bin_dir()
    with _NATIVE_INSTALL_LOCK, tempfile.TemporaryDirectory(prefix="shellkeep-native-") as build_dir:
        try:
            # 两个都备齐再动手安装，避免只装上一半
            ready = [(_find_native_binary(name) or _compile_native_binary(name, Path(build_dir)), dest_dir / link) for name, link in NATIVE_BINARIES]
            dest_dir.mkdir(parents=True, exist_ok=True)
            for source, dest in ready:
                _atomic_install(source, dest)
        except ValueError as exc:
            return {"ok": False, "code": "NATIVE_BINARY_UNAVAILABLE", "error": str(exc)}
        except OSError as exc:
            return {"ok": False, "code": "INSTALL_FAILED", "error": f"安装连接组件时写入失败：{exc.strerror or '磁盘或权限问题'}。"}
    return {
        "ok": True,
        "binary_path": str(dest_dir / "shellkeep-mcp"),
        "message": "连接组件已安装。请在 Gemini.app 的 MCP 设置里添加它，并在系统设置中允许 ShellKeep 使用「辅助功能」。",
    }


def _strip_shellkeep_codex_toml_sections(text: str) -> str:
    """精确剥离 `[mcp_servers.shellkeep]` / `[mcp_servers."shellkeep"]` 及其子表，
    同时正确识别普通 `[table]` 与数组表 `[[array_table]]` 边界，绝不误删紧随其后的其他数组表或注释。"""
    lines = text.splitlines(keepends=True)
    out_lines: list[str] = []
    skipping = False
    header_re = re.compile(r"^\s*\[{1,2}\s*([^\[\]]+?)\s*\]{1,2}\s*(?:#.*)?$")
    for ln in lines:
        m = header_re.match(ln)
        if m:
            is_array = ln.lstrip().startswith("[[")
            tbl = m.group(1).strip()
            norm_parts = [p.strip().strip('"').strip("'") for p in tbl.split(".")]
            is_sk = (not is_array) and len(norm_parts) >= 2 and norm_parts[0] == "mcp_servers" and norm_parts[1] == "shellkeep"
            skipping = is_sk
            if skipping:
                continue
        if not skipping:
            out_lines.append(ln)
    return "".join(out_lines)


def _verify_codex_toml_siblings_unchanged(before_doc: dict[str, Any], after_doc: dict[str, Any]) -> None:
    """深度校验除 `mcp_servers.shellkeep` 外的所有配置表与数组表均与修改前完全一致。"""
    import copy

    b_copy = copy.deepcopy(before_doc)
    a_copy = copy.deepcopy(after_doc)
    for d in (b_copy, a_copy):
        ms = d.get("mcp_servers")
        if isinstance(ms, dict):
            ms.pop("shellkeep", None)
            if not ms:
                d.pop("mcp_servers", None)
    if b_copy != a_copy:
        raise ValueError("config.toml 合并校验发现非 shellkeep 配置发生变化，已安全放弃写入。")


def _replace_or_append_codex_toml(text: str, new_block: str) -> str:
    """保留用户注释与其他配置的前提下，原地替换 `[mcp_servers.shellkeep]` 及其子表，或追加到末尾。"""
    cleaned = _strip_shellkeep_codex_toml_sections(text).rstrip()
    sep = "\n\n" if cleaned else ""
    return cleaned + sep + new_block.strip() + "\n"


def build_client_plan(client_key: str, home: Path | None = None) -> dict[str, Any]:
    spec = resolve_client_spec(client_key)
    base = (home or Path.home()).expanduser()
    cmd = zero_tcc_mcp_command(spec["key"], home=base)
    path = base / spec["rel_path"]
    fmt = spec["format"]
    if fmt == "pi_json":
        entry_obj: dict[str, Any] = {
            "command": cmd[0],
            "args": cmd[1:],
            "exposure": "direct",
            "timeout": 60,
            "description": "ShellKeep 跨终端跨项目 AI 直连总线（列终端、提问、读信与回复）",
        }
        snippet = json.dumps({"mcpServers": {"shellkeep": entry_obj}}, ensure_ascii=False, indent=2)
    elif fmt == "gemini_cli_json":
        entry_obj = {
            "command": cmd[0],
            "args": cmd[1:],
            "timeout": 60000,
        }
        snippet = json.dumps({"mcpServers": {"shellkeep": entry_obj}}, ensure_ascii=False, indent=2)
    elif fmt == "json_mcpServers":
        entry_obj = {"command": cmd[0], "args": cmd[1:]}
        snippet = json.dumps({"mcpServers": {"shellkeep": entry_obj}}, ensure_ascii=False, indent=2)
    elif fmt == "codex_toml":
        entry_obj = {"command": cmd[0], "args": cmd[1:], "tool_timeout_sec": 60}
        args_toml = ", ".join(json.dumps(a, ensure_ascii=False) for a in cmd[1:])
        snippet = (
            f"[mcp_servers.shellkeep]\n"
            f"command = {json.dumps(cmd[0], ensure_ascii=False)}\n"
            f"args = [{args_toml}]\n"
            f"tool_timeout_sec = 60\n"
        )
    else:
        entry_obj = {"command": cmd[0], "args": cmd[1:]}
        snippet = shlex.join(["claude", "mcp", "add", "--scope", "user", "shellkeep", "--", *cmd])
    return {
        "client": spec["key"],
        "name": spec["name"],
        "path": path,
        "display_path": "~/" + spec["rel_path"],
        "format": fmt,
        "command": cmd,
        "entry": entry_obj,
        "snippet": snippet,
    }


def _atomic_write_locked(path: Path, content: str) -> None:
    target = Path(path)
    if target.is_symlink():
        target = Path(os.path.realpath(target))
    target.parent.mkdir(parents=True, exist_ok=True)
    mode = 0o600
    if target.exists():
        try:
            mode = target.stat().st_mode & 0o777
        except OSError:
            mode = 0o600
    fd, tmp_name = tempfile.mkstemp(prefix=f".{target.name}.shellkeep.", suffix=".tmp", dir=str(target.parent))
    tmp = Path(tmp_name)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, target)
    except Exception:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def mount_or_repair_client(
    client_key: str,
    *,
    repair: bool = True,
    home: Path | None = None,
    runner: Callable[..., Any] | None = None,
) -> dict[str, Any]:
    """合并写入或一键修复指定客户端的 ShellKeep MCP 配置（全程按文件锁保护，绝不破坏其他 MCP 服务）。"""
    plan = build_client_plan(client_key, home=home)
    path: Path = plan["path"]
    fmt = plan["format"]
    lock = ai_gateway._atomic_path_lock(path)

    if fmt in ("json_mcpServers", "pi_json", "gemini_cli_json"):
        with lock:
            data: dict[str, Any] = {}
            if path.exists():
                try:
                    data = json.loads(path.read_text(encoding="utf-8") or "{}")
                except ValueError as exc:
                    raise ValueError(f"{path.name} 不是合法 JSON，为避免损坏未做修改") from exc
                if not isinstance(data, dict):
                    raise ValueError(f"{path.name} 顶层结构异常，未做修改")
            servers = data.setdefault("mcpServers", {})
            if not isinstance(servers, dict):
                raise ValueError(f"{path.name} 的 mcpServers 结构异常，未做修改")
            existing = servers.get("shellkeep")
            if existing == plan["entry"]:
                return {
                    "ok": True,
                    "client": plan["client"],
                    "path": plan["display_path"],
                    "written": False,
                    "repaired": False,
                    "already": True,
                    "snippet": plan["snippet"],
                    "message": f"{plan['name']} 已使用最新免沙盒配置，无需改动。",
                }
            if existing is not None and not repair:
                return {
                    "ok": True,
                    "client": plan["client"],
                    "path": plan["display_path"],
                    "written": False,
                    "repaired": False,
                    "already": True,
                    "snippet": plan["snippet"],
                    "message": f"{plan['name']} 已配置过 ShellKeep。",
                }
            was_existing = existing is not None
            servers["shellkeep"] = dict(plan["entry"])
            _atomic_write_locked(path, json.dumps(data, ensure_ascii=False, indent=2) + "\n")
            return {
                "ok": True,
                "client": plan["client"],
                "path": plan["display_path"],
                "written": True,
                "repaired": was_existing,
                "already": False,
                "snippet": plan["snippet"],
                "message": (
                    f"已将 {plan['name']} 的 ShellKeep 配置迁移至免沙盒独立启动器，重启后生效。"
                    if was_existing
                    else f"已写入 {plan['name']} 的 MCP 配置，重启后生效。"
                ),
            }

    if fmt == "codex_toml":
        with lock:
            text = path.read_text(encoding="utf-8") if path.exists() else ""
            try:
                parsed = tomllib.loads(text)
            except tomllib.TOMLDecodeError as exc:
                raise ValueError(f"{path.name} 不是合法 TOML，为避免损坏未做修改") from exc
            servers_t = parsed.get("mcp_servers")
            if servers_t is not None and not isinstance(servers_t, dict):
                raise ValueError(f"{path.name} 的 mcp_servers 结构异常，未做修改")
            existing_t = servers_t.get("shellkeep") if isinstance(servers_t, dict) else None
            if isinstance(existing_t, dict) and existing_t.get("command") == plan["command"][0] and existing_t.get("args") == plan["command"][1:]:
                return {
                    "ok": True,
                    "client": plan["client"],
                    "path": plan["display_path"],
                    "written": False,
                    "repaired": False,
                    "already": True,
                    "snippet": plan["snippet"],
                    "message": "Codex 已使用最新免沙盒配置，无需改动。",
                }
            if existing_t is not None and not repair:
                return {
                    "ok": True,
                    "client": plan["client"],
                    "path": plan["display_path"],
                    "written": False,
                    "repaired": False,
                    "already": True,
                    "snippet": plan["snippet"],
                    "message": "Codex 已配置过 ShellKeep。",
                }
            # 如果用户原来显式配过 [mcp_servers.shellkeep.tools.*] 审批块，替换后一并保留
            preserved_tools = ""
            if isinstance(existing_t, dict) and isinstance(existing_t.get("tools"), dict):
                blocks = []
                for t_name, t_cfg in existing_t["tools"].items():
                    if isinstance(t_cfg, dict) and t_cfg.get("approval_mode"):
                        blocks.append(f'\n[mcp_servers.shellkeep.tools.{t_name}]\napproval_mode = {json.dumps(str(t_cfg["approval_mode"]))}\n')
                preserved_tools = "".join(blocks)
            new_text = _replace_or_append_codex_toml(text, plan["snippet"] + preserved_tools)
            try:
                check = tomllib.loads(new_text)
            except tomllib.TOMLDecodeError as exc:
                raise ValueError(f"{path.name} 更新后 TOML 校验失败，已放弃写入") from exc
            new_servers = check.get("mcp_servers") if isinstance(check.get("mcp_servers"), dict) else {}
            entry_chk = new_servers.get("shellkeep") if isinstance(new_servers, dict) else None
            if (
                not isinstance(entry_chk, dict)
                or entry_chk.get("command") != plan["command"][0]
                or entry_chk.get("args") != plan["command"][1:]
                or (isinstance(servers_t, dict) and any(k not in new_servers for k in servers_t))
            ):
                raise ValueError(f"{path.name} 合并校验失败，已放弃写入")
            _verify_codex_toml_siblings_unchanged(parsed, check)
            _atomic_write_locked(path, new_text)
            return {
                "ok": True,
                "client": plan["client"],
                "path": plan["display_path"],
                "written": True,
                "repaired": existing_t is not None,
                "already": False,
                "snippet": plan["snippet"],
                "message": (
                    "已修复 Codex 的 ShellKeep 配置为免沙盒路径，重启 codex 后生效。"
                    if existing_t is not None
                    else "已追加到 Codex 的 config.toml，重启 codex 后生效。"
                ),
            }

    # Claude Code：对真实 HOME 走官方 `claude mcp` 命令（修复时先 remove 再 add，避免直接覆盖运行中的 ~/.claude.json）；
    # 对隔离测试 home（home != Path.home()）且未传 runner 时直接原子写隔离目录下的 .claude.json，绝不污染真实用户配置
    if home is not None and Path(home).expanduser().resolve() != Path.home().resolve() and runner is None:
        with lock:
            existing_c: dict[str, Any] = {}
            if path.is_file():
                try:
                    raw_c = json.loads(path.read_text(encoding="utf-8") or "{}")
                    if isinstance(raw_c, dict):
                        existing_c = raw_c
                except ValueError:
                    existing_c = {}
            servers_c = existing_c.setdefault("mcpServers", {})
            if not isinstance(servers_c, dict):
                servers_c = {}
                existing_c["mcpServers"] = servers_c
            had_c = "shellkeep" in servers_c
            servers_c["shellkeep"] = {"type": "stdio", "command": plan["command"][0], "args": plan["command"][1:], "env": {}}
            _atomic_write_locked(path, json.dumps(existing_c, ensure_ascii=False, indent=2) + "\n")
            return {
                "ok": True,
                "client": plan["client"],
                "path": plan["display_path"],
                "written": True,
                "repaired": had_c,
                "already": False,
                "snippet": plan["snippet"],
                "message": "已写入 Claude Code 隔离配置。",
            }
    claude_bin = shutil.which("claude") or str((home or Path.home()) / ".local" / "bin" / "claude")
    if not Path(claude_bin).exists():
        raise ValueError("未找到 claude 命令，请复制配置命令后手动执行。")
    run = runner or subprocess.run
    if repair:
        try:
            run(
                [claude_bin, "mcp", "remove", "--scope", "user", "shellkeep"],
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
                stdin=subprocess.DEVNULL,
            )
        except Exception:
            pass
    try:
        proc = run(
            [claude_bin, "mcp", "add", "--scope", "user", "shellkeep", "--", *plan["command"]],
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
            stdin=subprocess.DEVNULL,
        )
    except subprocess.TimeoutExpired as exc:
        raise ValueError("claude mcp add 超时，请复制命令手动执行。") from exc
    except OSError as exc:
        raise ValueError(f"无法执行 claude 命令：{exc}") from exc
    out = f"{getattr(proc, 'stdout', '')}\n{getattr(proc, 'stderr', '')}".lower()
    if getattr(proc, "returncode", 1) != 0:
        if "already exists" in out:
            return {
                "ok": True,
                "client": plan["client"],
                "path": plan["display_path"],
                "written": False,
                "repaired": False,
                "already": True,
                "snippet": plan["snippet"],
                "message": "Claude Code 已配置过 ShellKeep。",
            }
        raise ValueError("claude mcp add 执行失败，请复制配置命令手动执行。")
    return {
        "ok": True,
        "client": plan["client"],
        "path": plan["display_path"],
        "written": True,
        "repaired": bool(repair),
        "already": False,
        "snippet": plan["snippet"],
        "message": "已通过 claude mcp add 写入免沙盒用户级配置，重启 Claude Code 后生效。",
    }


def remove_client_config(
    client_key: str,
    *,
    home: Path | None = None,
    runner: Callable[..., Any] | None = None,
) -> dict[str, Any]:
    spec = resolve_client_spec(client_key)
    base = (home or Path.home()).expanduser()
    path = base / spec["rel_path"]
    fmt = spec["format"]
    if fmt == "claude_cli" and (home is None or base.resolve() == Path.home().resolve() or runner is not None):
        claude_bin = shutil.which("claude") or str(base / ".local" / "bin" / "claude")
        if not Path(claude_bin).exists():
            raise ValueError("未找到 claude 命令。")
        run = runner or subprocess.run
        run([claude_bin, "mcp", "remove", "--scope", "user", "shellkeep"], capture_output=True, text=True, timeout=15, check=False, stdin=subprocess.DEVNULL)
        return {"ok": True, "client": spec["key"], "removed": True, "message": "已从 Claude Code 移除 ShellKeep MCP。"}
    if not path.is_file():
        return {"ok": True, "client": spec["key"], "removed": False, "message": f"{spec['name']} 尚未配置 ShellKeep。"}
    lock = ai_gateway._atomic_path_lock(path)
    with lock:
        if fmt == "codex_toml":
            text = path.read_text(encoding="utf-8")
            parsed = tomllib.loads(text)
            if not isinstance(parsed.get("mcp_servers"), dict) or "shellkeep" not in parsed["mcp_servers"]:
                return {"ok": True, "client": spec["key"], "removed": False, "message": "Codex 未配置 ShellKeep。"}
            new_text = _strip_shellkeep_codex_toml_sections(text).rstrip() + "\n"
            after_parsed = tomllib.loads(new_text)
            _verify_codex_toml_siblings_unchanged(parsed, after_parsed)
            _atomic_write_locked(path, new_text)
            return {"ok": True, "client": spec["key"], "removed": True, "message": "已从 Codex 移除 ShellKeep MCP。"}
        data = json.loads(path.read_text(encoding="utf-8") or "{}")
        servers = data.get("mcpServers") if isinstance(data, dict) else None
        if not isinstance(servers, dict) or "shellkeep" not in servers:
            return {"ok": True, "client": spec["key"], "removed": False, "message": f"{spec['name']} 未配置 ShellKeep。"}
        servers.pop("shellkeep", None)
        _atomic_write_locked(path, json.dumps(data, ensure_ascii=False, indent=2) + "\n")
        return {"ok": True, "client": spec["key"], "removed": True, "message": f"已从 {spec['name']} 移除 ShellKeep MCP。"}


def mount_all_installed(
    *,
    client_keys: list[str] | None = None,
    home: Path | None = None,
) -> dict[str, Any]:
    """一键批量挂载或修复全部已安装客户端（单一项失败绝不中断其余客户端）。"""
    base = (home or Path.home()).expanduser()
    scan = scan_all_clients(home=base)
    results: list[dict[str, Any]] = []
    allowed_set = {CLIENT_ALIASES.get(k.lower(), k.lower()) for k in (client_keys or [])} if client_keys else None
    for item in scan["clients"]:
        key = item["key"]
        if allowed_set is not None:
            if key not in allowed_set:
                continue
        else:
            if not item["installed"]:
                continue
            if item["status"] in ("connected", "pending_restart"):
                continue
        try:
            res = mount_or_repair_client(key, repair=True, home=base)
            results.append(res)
        except Exception as exc:
            results.append({"ok": False, "client": key, "error": str(exc)})
    ok_cnt = sum(1 for r in results if r.get("ok"))
    return {
        "ok": True,
        "results": results,
        "succeeded": ok_cnt,
        "failed": len(results) - ok_cnt,
        "scan": scan_all_clients(home=base),
    }


def probe_stdio_launcher(home: Path | None = None) -> dict[str, Any]:
    """在极简 macOS GUI PATH 下对 ShellKeep 自有免沙盒启动器执行真实 `initialize` + `tools/list` 握手探针。
    绝不执行用户配置文件中扫描到的任意外部命令，且探针标识为 shellkeep_probe 绝不冒充真实客户端连通。"""
    base = (home or Path.home()).expanduser()
    t0 = time.monotonic()
    py_bin, script_path = ensure_zero_tcc_launcher(home=base)
    env = {
        "PATH": "/usr/bin:/bin:/usr/sbin:/sbin",
        "HOME": str(base),
        "SHELLKEEP_STATE_DIR": str(engine.STATE_ROOT),
        "SHELLKEEP_MCP_CLIENT": "shellkeep_probe",
    }
    if os.environ.get("SHELLKEEP_UI_PORT"):
        env["SHELLKEEP_UI_PORT"] = os.environ["SHELLKEEP_UI_PORT"]
    payload = (
        json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "clientInfo": {"name": "shellkeep_probe", "version": __version__}}}) + "\n"
        + json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n"
        + json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}) + "\n"
    )
    proc: subprocess.Popen[str] | None = None
    try:
        proc = subprocess.Popen(
            [py_bin, str(script_path), "--client", "shellkeep_probe"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=env,
            start_new_session=True,
        )
        out, err = proc.communicate(input=payload, timeout=5.0)
        latency_ms = round((time.monotonic() - t0) * 1000.0, 1)
        replies = []
        for ln in (out or "").splitlines():
            ln_s = ln.strip()
            if not ln_s:
                continue
            try:
                replies.append(json.loads(ln_s))
            except ValueError:
                pass
        by_id = {r.get("id"): r for r in replies if isinstance(r, dict)}
        init_res = (by_id.get(1) or {}).get("result") or {}
        tools_res = (by_id.get(2) or {}).get("result") or {}
        tools = tools_res.get("tools") if isinstance(tools_res.get("tools"), list) else []
        ok = bool(init_res.get("protocolVersion") and len(tools) >= 4)
        return {
            "ok": ok,
            "python_path": py_bin,
            "launcher_path": str(script_path),
            "protocol_version": str(init_res.get("protocolVersion") or ""),
            "tool_count": len(tools),
            "latency_ms": latency_ms,
            "error": "" if ok else ((err or out or "握手响应异常").strip()[:240]),
        }
    except subprocess.TimeoutExpired:
        if proc is not None:
            try:
                os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass
        return {"ok": False, "python_path": py_bin, "launcher_path": str(script_path), "error": "启动器握手超时（>5s）"}
    except Exception as exc:
        return {"ok": False, "python_path": py_bin, "launcher_path": str(script_path), "error": str(exc)[:240]}
