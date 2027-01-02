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
SUPPORTED_PROTOCOL_VERSIONS: tuple[str, ...] = ("2025-11-25", "2025-06-18", "2025-03-26")
RESOURCE_URI = "shellkeep://project/current/terminals"


def negotiate_protocol_version(requested: Any) -> str:
    req = str(requested or "").strip()
    if req in SUPPORTED_PROTOCOL_VERSIONS:
        return req
    return DEFAULT_PROTOCOL_VERSION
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
    "SHELLKEEP_OUTER_TTY",
    "SHELLKEEP_TERMINAL_APP",
    "AGUX_SURFACE_ID",
    "AGUX_TERMINAL_ID",
)
SEND_TIMEOUT_SEC = 15.0
DEFAULT_TIMEOUT_SEC = 8.0

_READONLY_LOCAL_ANNOTATIONS: dict[str, Any] = {
    "readOnlyHint": True,
    "destructiveHint": False,
    "idempotentHint": True,
    "openWorldHint": False,
}
_BUS_ACTION_ANNOTATIONS: dict[str, Any] = {
    "readOnlyHint": False,
    "destructiveHint": False,
    "idempotentHint": True,
    "openWorldHint": False,
}
_GC_ANNOTATIONS: dict[str, Any] = {**_BUS_ACTION_ANNOTATIONS, "destructiveHint": True}
# Gemini.app 写长文常超过 20 秒，发给它的提问允许单次等更久；与网关 GEMINI_WAIT_MAX_SEC 保持一致
GEMINI_WAIT_MAX_SEC = 180.0
GEMINI_TARGET_NAMES = ("#g1", "g1", "gemini.app", "gemini_app", "shellkeep:gemini_app:main")


def _normalize_mode_name(raw_mode: Any, *, fallback: str = "off") -> str:
    m = str(raw_mode or "").strip()
    if m in ("cross_project_send", "all_projects", "all"):
        return "all_agent_bus"
    if m in ("all_agent_bus", "same_project_send", "read_only", "off"):
        return m
    return fallback


def build_server_instructions(mode: str = "all_agent_bus", *, bus_halted: bool = False) -> str:
    norm = _normalize_mode_name(mode)
    mode_banner = {
        "all_agent_bus": "当前 AI 接入模式：all_agent_bus（跨项目全互通总线已开启，允许跨项目、跨终端直接向 can_send=true 的 AI 会话发起通信）。",
        "same_project_send": "当前 AI 接入模式：same_project_send（同项目受保护发送，仅向同项目 can_send=true 会话直接发送；若用户随后在控制台热切换为 all_agent_bus 则自动放开跨项目）。",
        "read_only": "当前 AI 接入模式：read_only（只读观测模式，可列出终端，发送需用户在控制台切换至 all_agent_bus 或 same_project_send）。",
        "off": "当前 AI 接入模式：off（AI 接入已关闭，需用户在 ShellKeep 顶栏或设置中开启）。",
    }[norm]
    halt_note = "【急停提示】当前总线处于全局急停（bus_halted=true），恢复前请勿发送。\n" if bus_halted else ""
    return (
        f"ShellKeep 管理着这台电脑上多个 AI CLI 终端（agy / claude / codex / pi）与 Agux 跨项目总线。{mode_banner}\n"
        f"{halt_note}"
        "权限由用户在 ShellKeep「AI 通信总开关 + 三档权限（只读 / 仅同项目 / 全互通）」统一控制；默认免逐终端人工确认，"
        "已放行项目与本机受管终端直接投递、不弹窗，无需先请用户逐条批准。外部客户端（桌面 AI、远程连接器、文件夹桥接）需处于全互通档，其中远程连接器与文件夹桥接还限于用户已勾选的项目。\n"
        "使用规则：\n"
        "1. 主动向其他终端发起提问或派活前，先实时调用 list_terminals(scope='all') 查看当前可用会话，禁止凭旧记忆猜测编号（#K 号、Agux 编号、TTY 都可能变化）。"
        "由于用户可在运行中热切换权限模式，实际是否允许跨项目发送及目标当前是否可投递，一律以 list_terminals 实时返回的 mode 与目标条目的 can_send 为唯一准绳："
        "mode='all_agent_bus' 且目标 can_send=true 时允许直接跨项目调用 ask_terminal / send_to_terminal；mode='same_project_send' 时限同项目；can_send=false（如 activity 为 unknown / stalled_background 或忙碌）时切勿盲发，"
        "唯一例外：目标只是短暂忙碌或刚回完消息时，可用 ask_terminal(..., if_busy='queue') 排队投递。\n"
        "2. 发起跨终端或跨项目提问首选一步调用 ask_terminal(target='#K32', text='...', wait_sec=15)："
        "全文（支持多行代码与中文，≤8192 字节）安全存入本机 0600 信箱，目标终端空闲时自动触发执行并闭环拿回答复；"
        "若对方仍在处理，继续调用 wait_for_reply(msg_id=...) 获取结果。\n"
        "3. 被动收到【AI总线来信 #m_xxx】门铃提示时，无需先调 list_terminals，直接调用 read_message(msg_id='m_xxx') 读取完整来信，"
        "处理完毕后调用 reply_terminal(msg_id='m_xxx', text='你的答复') 将结果精准回传给提问方（不反向敲对方屏幕）。\n"
        "4. 旧接口 resolve_target + send_to_terminal 继续兼容。失败时先看 code 再自行纠正，不要原样重试：\n"
        "- CROSS_PROJECT_DENIED：提醒用户在 ShellKeep 顶栏/设置中切换为「跨项目全互通（all_agent_bus）」；AI_ACCESS_DISABLED / SEND_DISABLED：提醒用户打开总开关或调高权限档位。\n"
        "- CONFIRM_REQUIRED：仅在用户主动开启「首次发送需本机确认」时出现，提醒用户在「最近动态」点击「允许」即可，暂扣消息会自动送出，不要重发，"
        "可用返回的 msg_id 调用 wait_for_reply 跟进；120 秒无人处理会自动结算为 CONFIRM_TIMEOUT（消息未送出），先问用户是否仍需要再重发。\n"
        "- EXTERNAL_PROJECT_NOT_ALLOWED：目标项目未放行。candidates 中有符合用户意图的终端就改用它，否则把 blocked_project 告诉用户，请其在「远程与桥接 → 放行项目」勾选，不要换写法绕过。\n"
        "- NOT_FOUND / TARGET_MOVED / STALE_TARGET / AMBIGUOUS：重新调用 list_terminals(scope='all')，结合 candidates 核对后改用准确的 #K 编号，最多自纠一次；仍不确定就问用户，不要随意挑一个。\n"
        "- NOT_AGENT_FOREGROUND：目标前台是普通命令行或其他程序，消息未送达；改选正在运行 AI 的终端，或请用户先在该终端启动 AI。\n"
        "- TARGET_STALLED（目标终端后台任务挂起或长时间无输出）或 UNKNOWN_STATE：绝不轮询重试，直接告知用户需在目标终端按一次回车或执行 --resume 重启会话释放锁。\n"
        "- TARGET_BUSY（仅 if_busy='reject' 时出现）：目标正在执行任务，本次消息未送出；如需等空闲后自动送达，请改用 if_busy='queue' 写入持久队列（返回 queued=true 后会自动送达，切勿重复发送，用 wait_for_reply 查询结果）。\n"
        "- BUS_HALTED / CYCLE_DETECTED / HOP_LIMIT_EXCEEDED / USER_TYPING / SEND_RESULT_UNKNOWN：绝不自动重试，向用户说明原因。\n"
        "5. 发送内容不能以 / 或 ! 开头；不要转发密钥或敏感凭据。\n"
        "6. 本机 Gemini.app 已作为双向节点 #G1 接入（安装后出现在 list_terminals(scope='all') 中）：需要会商、求拍板或借用算力时，"
        "可直接调用 ask_gemini_app(text='...') 或 ask_terminal(target='#G1', text='...')，它在后台作答，不抢用户窗口焦点。"
        "返回的 conv_id 配合 conv_action='followup' 可连续追问；还没答完就用 wait_for_reply(msg_id=...) 继续取，"
        "回复很长时按 reply_page_hint 用 read_message(msg_id=..., offset=...) 分页读完。#G1 背后是云端模型，不要发送密钥或用户未同意外发的机密内容。"
    )


_GEMINI_CONV_PROPS: dict[str, Any] = {
    "conv_id": {"type": "string", "description": "仅 #G1（本机 Gemini.app）：要接着聊的对话编号，取自上一次返回的 conv_id"},
    "conv_action": {
        "type": "string",
        "enum": ["new", "followup", "steer"],
        "default": "new",
        "description": "仅 #G1：new 新建对话；followup 在 conv_id 对话里追问；steer 在它还没答完时中途调整",
    },
    "auto_gc": {"type": "boolean", "default": False, "description": "仅 #G1：拿到回复后自动删除这次新建的临时对话（删除后不能再追问）"},
}
_REPLY_TOKEN_PROP: dict[str, Any] = {"type": "string", "description": "可选：来信提示里附带的一次性回信码（只有 Gemini.app 会用到）"}


def _gemini_tools_schema() -> list[dict[str, Any]]:
    """本机 Gemini.app（#G1）专用的两个高语义工具。"""
    return [
        {
            "name": "ask_gemini_app",
            "description": (
                "向本机 Gemini.app（#G1）后台静默提问、多轮追问，或并发借用它的算力执行子任务；不抢用户窗口焦点，返回完整回复与 conv_id。"
                "wait_sec 内没答完时返回 replied=false，用 wait_for_reply(msg_id) 继续取，不要重发。若你的客户端工具调用时限较短，请传更小的 wait_sec。"
            ),
            "annotations": _BUS_ACTION_ANNOTATIONS,
            "inputSchema": {
                "type": "object",
                "properties": {
                    "text": {"type": "string", "description": "完整提问正文（≤8192 字节，不能以 / 或 ! 开头）"},
                    **_GEMINI_CONV_PROPS,
                    "wait_sec": {"type": "number", "default": 90, "description": "同步等待回复的秒数（0~180）"},
                    "if_busy": {
                        "type": "string",
                        "enum": ["reject", "queue"],
                        "default": "queue",
                        "description": "用户正在使用 Gemini.app 或并发已满时：queue 排队等待；reject 立即返回",
                    },
                },
                "required": ["text"],
                "additionalProperties": False,
            },
        },
        {
            "name": "gemini_app_gc",
            "description": "预览或清理由 ShellKeep 在 Gemini.app 里新建的临时对话。只处理账本中登记过的对话，绝不触碰用户自己的对话；默认只预览。",
            "annotations": _GC_ANNOTATIONS,
            "inputSchema": {
                "type": "object",
                "properties": {
                    "dry_run": {"type": "boolean", "default": True, "description": "true 只预览；false 才真正删除"},
                    "keep_recent": {"type": "integer", "default": 5, "description": "未指定 conv_ids 时，保留最近几条"},
                    "conv_ids": {"type": "array", "items": {"type": "string"}, "description": "可选：只处理这些对话编号；省略时按 keep_recent 自动筛选；不是 ShellKeep 新建的会被拒绝"},
                },
                "additionalProperties": False,
            },
        },
    ]


def build_tools_schema(mode: str = "all_agent_bus") -> list[dict[str, Any]]:
    norm = _normalize_mode_name(mode)
    if norm == "all_agent_bus":
        scope_note = "当前为 all_agent_bus（跨项目全互通），支持跨项目与同项目投递；实际可发送性以 list_terminals 返回的 mode 与 can_send 为准。"
    elif norm == "same_project_send":
        scope_note = "当前快照为 same_project_send（同项目发送）；若用户热切换至 all_agent_bus 则支持跨项目投递，一律以实时 list_terminals 返回的 mode 与 can_send 为准。"
    else:
        scope_note = f"当前快照模式为 {norm}；实际是否允许同项目或跨项目发送一律以实时 list_terminals 返回的 mode（all_agent_bus 允许跨项目）与 can_send 为准。"
    return [
        {
            "name": "whoami",
            "description": "返回你自己所在的 ShellKeep / Agux 受管会话身份：#K 编号、工具、项目、终端位置与实时 mode / bus_halted 状态。",
            "annotations": _READONLY_LOCAL_ANNOTATIONS,
            "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
        },
        {
            "name": "list_terminals",
            "description": "实时列出受管终端与 Agux 联邦会话（传 scope='all' 可查看全部跨项目会话，返回当前 mode、bus_halted 与每个终端的单一真源 can_send / activity）。发起提问前先调用；收到 NOT_FOUND / STALE_TARGET 后也用它重新核对编号。远程连接器与文件夹桥接只能看到用户已放行的项目，列表为空时按返回的 hint 提醒用户勾选。",
            "annotations": _READONLY_LOCAL_ANNOTATIONS,
            "inputSchema": {
                "type": "object",
                "properties": {
                    "scope": {"type": "string", "enum": ["current_project", "all"], "default": "current_project"},
                    "project": {"type": "string", "description": "按项目名过滤（可选）"},
                    "agent": {"type": "string", "description": "按工具过滤：agy / claude / codex / pi（可选）"},
                },
                "additionalProperties": False,
            },
        },
        {
            "name": "resolve_target",
            "description": f"解析唯一目标终端并签发 60 秒一次性 target_ref（支持跨项目或同项目解析，传 locator 如 '#K32' 或 project + agent）。{scope_note}",
            "annotations": _READONLY_LOCAL_ANNOTATIONS,
            "inputSchema": {
                "type": "object",
                "properties": {
                    "project": {"type": "string", "description": "目标项目名（不接受裸编号；按编号寻址请用 locator）"},
                    "agent": {"type": "string", "description": "目标工具：agy / claude / codex / pi"},
                    "note_contains": {"type": "string", "description": "目标终端备注关键词（可选）"},
                    "locator": {"type": "string", "description": "目标定位符：如 '#K32'、'Agux #12'、'/dev/ttys011' 或控制台复制位置全文（可选）"},
                    "endpoint_id": {"type": "string", "description": "精确 endpoint_id（从 list_terminals 获取，可选）"},
                },
                "additionalProperties": False,
            },
        },
        {
            "name": "ask_terminal",
            "description": (
                f"【推荐】向另一个 AI 会话提问或发送多行消息（短门铃 + 0600 信箱），自动触发执行并在 wait_sec 内闭环等待对方答复。{scope_note}"
                "默认免人工确认直接投递；仅当用户开启「首次发送需本机确认」时返回 CONFIRM_REQUIRED，消息暂扣至用户点「允许」，120 秒无人处理结算为 CONFIRM_TIMEOUT，期间不要重发。"
                "目标短暂忙碌或刚回完消息时可传 if_busy='queue' 排队。"
                "失败时按 code 自纠：EXTERNAL_PROJECT_NOT_ALLOWED 看 blocked_project 与 candidates，NOT_FOUND 重新 list_terminals，NOT_AGENT_FOREGROUND 换一个正在运行 AI 的终端。"
            ),
            "annotations": _BUS_ACTION_ANNOTATIONS,
            "inputSchema": {
                "type": "object",
                "properties": {
                    "target": {"type": "string", "description": "目标定位符：如 '#K32'、'Agux #12'、'agux:free:...' 或复制位置全文"},
                    "target_ref": {"type": "string", "description": "可选：已由 resolve_target 签发的一次性 target_ref"},
                    "project": {"type": "string", "description": "可选：目标项目名（未传 target 时与 agent 配合使用）"},
                    "agent": {"type": "string", "description": "可选：目标工具名（agy / claude / codex / pi）"},
                    "note_contains": {"type": "string", "description": "可选：目标备注关键词"},
                    "text": {"type": "string", "description": "完整提问或消息正文（支持多行 Markdown 与代码块，≤8192 字节，不能以 / 或 ! 开头）"},
                    "reason": {"type": "string", "description": "通信目的简述（写入审计记录）"},
                    "expect_reply": {"type": "boolean", "default": True, "description": "是否需要对方回复（纯通知可设为 false）"},
                    "wait_sec": {"type": "number", "default": 15, "description": "本次同步等待回复的秒数（0~20，目标为 #G1 时可到 180；超时后可调 wait_for_reply 继续取回）"},
                    "if_busy": {
                        "type": "string",
                        "enum": ["reject", "queue"],
                        "default": "reject",
                        "description": "目标忙碌时的处理：reject 立即返回 TARGET_BUSY；queue 写入持久队列并返回 queued=true（已排队，会自动送达，不要重发），等目标空闲后自动送达一次，可用 wait_for_reply(msg_id) 查询结果",
                    },
                    "dry_run": {"type": "boolean", "default": False, "description": "只做安全预检不实际投递"},
                    "idempotency_key": {"type": "string", "description": "可选幂等键（300 秒内防重发）"},
                    **_GEMINI_CONV_PROPS,
                },
                "required": ["text"],
                "additionalProperties": False,
            },
        },
        {
            "name": "read_message",
            "description": "读取【AI总线来信 #m_xxx】门铃对应的 0600 信箱完整正文与已校验发送方身份。",
            "annotations": _READONLY_LOCAL_ANNOTATIONS,
            "inputSchema": {
                "type": "object",
                "properties": {
                    "msg_id": {"type": "string", "description": "来信编号，如 'm_7f3a9c'"},
                    "offset": {"type": "integer", "default": 0, "description": "读取长回复时从第几个字开始（配合返回的 reply_next_offset）"},
                    "limit": {"type": "integer", "default": 32768, "description": "本次最多返回多少字的回复原文"},
                    "reply_token": _REPLY_TOKEN_PROP,
                },
                "required": ["msg_id"],
                "additionalProperties": False,
            },
        },
        {
            "name": "reply_terminal",
            "description": "向【AI总线来信 #m_xxx】的发起方精准回传答复（直接写入信箱唤醒等待方，不敲击对方终端屏幕）。",
            "annotations": _BUS_ACTION_ANNOTATIONS,
            "inputSchema": {
                "type": "object",
                "properties": {
                    "msg_id": {"type": "string", "description": "要回复的来信编号，如 'm_7f3a9c'"},
                    "text": {"type": "string", "description": "完整答复正文（≤8192 字节）"},
                    "final": {"type": "boolean", "default": True, "description": "是否为本轮最终回复"},
                    "reply_token": _REPLY_TOKEN_PROP,
                },
                "required": ["msg_id", "text"],
                "additionalProperties": False,
            },
        },
        {
            "name": "wait_for_reply",
            "description": "继续等待某条已发出消息（msg_id）的回复（单次最长 20 秒，支持主动回传与会话日志双保险提取）。replied=false 表示对方仍在处理，可继续等待，不要重发原消息；status 为 held_confirm 表示在等用户点「允许」，返回 CONFIRM_TIMEOUT 表示超过 120 秒无人确认、消息未送出。",
            "annotations": _READONLY_LOCAL_ANNOTATIONS,
            "inputSchema": {
                "type": "object",
                "properties": {
                    "msg_id": {"type": "string", "description": "ask_terminal 返回的 msg_id"},
                    "wait_sec": {"type": "number", "default": 15, "description": "本次等待秒数（0~20）"},
                },
                "required": ["msg_id"],
                "additionalProperties": False,
            },
        },
        {
            "name": "send_to_terminal",
            "description": f"兼容接口：凭 resolve_target 返回的 target_ref 向目标空闲终端发送消息。{scope_note}",
            "annotations": _BUS_ACTION_ANNOTATIONS,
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
        *_gemini_tools_schema(),
    ]


SERVER_INSTRUCTIONS = build_server_instructions("all_agent_bus")
TOOLS: list[dict[str, Any]] = build_tools_schema("all_agent_bus")

_TOOL_PATHS = {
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


def _read_live_mode_and_halt() -> tuple[str, bool]:
    cfg = _read_config_json()
    raw_acc = cfg.get("ai_access") if isinstance(cfg.get("ai_access"), dict) else {}
    raw_mode = raw_acc.get("mode") if isinstance(raw_acc, dict) else ""
    mode = _normalize_mode_name(raw_mode, fallback="off")
    halt_path = _state_root() / "ai_bus_halt.json"
    halted = False
    try:
        st = os.lstat(halt_path)
        if not os.path.isfile(halt_path) or os.path.islink(halt_path) or st.st_uid != os.getuid():
            halted = True
        else:
            bus_st = json.loads(halt_path.read_text(encoding="utf-8"))
            if not isinstance(bus_st, dict) or not isinstance(bus_st.get("halted"), bool):
                halted = True
            else:
                halted = bool(bus_st.get("halted"))
    except FileNotFoundError:
        halted = False
    except (OSError, ValueError):
        halted = True
    return mode, halted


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


def call_daemon(
    path: str,
    payload: dict[str, Any],
    timeout: float | None = None,
    *,
    client_hint: str = "",
) -> dict[str, Any]:
    """直连本机回环 http.client.HTTPConnection：天然绕过系统代理与重定向，且不加载 ssl / email / _scproxy。"""
    import http.client

    try:
        token = str((_read_config_json().get("ai_access") or {}).get("ai_token") or "")
    except Exception:
        token = ""
    eff_client = (client_hint or os.environ.get("SHELLKEEP_MCP_CLIENT") or "").strip()[:64]
    req_obj: dict[str, Any] = {**payload, "caller_env": _caller_env()}
    if eff_client:
        req_obj["mcp_client"] = eff_client
    body = json.dumps(req_obj, ensure_ascii=False).encode("utf-8")
    is_gemini_ask = path == "/api/ai/gemini/ask" or (
        path == "/api/ai/ask" and str(payload.get("target") or "").strip().lower() in GEMINI_TARGET_NAMES
    )
    if timeout is not None:
        wait = timeout
    elif path in ("/api/ai/ask", "/api/ai/wait", "/api/ai/gemini/ask"):
        default_ws = 90.0 if path == "/api/ai/gemini/ask" else 15.0
        raw_ws = payload.get("wait_sec", default_ws)
        ws_val = float(raw_ws) if isinstance(raw_ws, (int, float)) and not isinstance(raw_ws, bool) else default_ws
        wait = max(SEND_TIMEOUT_SEC, min(GEMINI_WAIT_MAX_SEC if is_gemini_ask else 20.0, max(0.0, ws_val)) + 10.0)
        if is_gemini_ask:
            # 可能要先拉起 Gemini.app 再派发，这段时间不算在等待回复里
            wait += 50.0
        default_busy = "queue" if path == "/api/ai/gemini/ask" else "reject"
        if path != "/api/ai/wait" and payload.get("if_busy", default_busy) == "queue":
            # 网关先排队（15~60 秒）再等回复，超时必须覆盖两段，否则会把仍在排队的消息误报成「结果未知」
            wait += max(15.0, min(60.0, ws_val))
    elif path == "/api/ai/gemini/gc":
        # 真正删除时每批最多 5 条、逐批操作界面，耗时远长于普通查询
        wait = DEFAULT_TIMEOUT_SEC if payload.get("dry_run", True) else 300.0
    elif path == "/api/ai/send":
        wait = SEND_TIMEOUT_SEC
    else:
        wait = DEFAULT_TIMEOUT_SEC
    headers = {
        "Content-Type": "application/json",
        "Content-Length": str(len(body)),
        "X-ShellKeep-AI-Token": token,
        "Connection": "close",
    }
    if eff_client:
        headers["X-ShellKeep-MCP-Client"] = eff_client
    conn = http.client.HTTPConnection("127.0.0.1", _daemon_port(), timeout=wait)
    sent_request = False
    try:
        conn.connect()
        sent_request = True
        conn.request("POST", path, body=body, headers=headers)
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
        if sent_request and path in ("/api/ai/send", "/api/ai/ask", "/api/ai/gemini/ask"):
            # 请求可能已写入回环套接字后连接中断：按结果未知处理，严禁上层故障转移重投敲两次回车
            raise DaemonTimeout(f"请求发出后连接中断: {exc}") from exc
        raise DaemonUnavailable(str(exc)) from exc
    except ValueError:
        return {"ok": False, "code": "BAD_RESPONSE", "error": "守护进程返回的内容无法解析。"}
    finally:
        try:
            conn.close()
        except Exception:
            pass


def _local_fallback(tool: str, args: dict[str, Any]) -> dict[str, Any]:
    """守护进程不可用时的只读降级：仅白名单只读工具直读状态文件并标 stale，其余写/状态工具一律拒绝。"""
    if tool not in ("whoami", "list_terminals"):
        return {
            "ok": False,
            "code": "DAEMON_UNAVAILABLE",
            "error": "ShellKeep 后台服务没有运行，无法执行总线通信或解析。请让用户打开 ShellKeep 菜单栏 App 或运行 shellkeep ui --no-open。",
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
        if name in ("send_to_terminal", "ask_terminal", "ask_gemini_app"):
            return {
                "ok": False,
                "code": "SEND_RESULT_UNKNOWN",
                "error": "发送请求已发出，但在超时时间内没有收到最终结果，消息可能已经送达。切勿自动重试，请先查看目标终端或调用 list_terminals。",
            }
        return {"ok": False, "code": "DAEMON_TIMEOUT", "error": "ShellKeep 后台服务响应超时，请稍后再试。"}
    except DaemonUnavailable as exc:
        _log(f"守护进程不可用：{exc}")
        return _local_fallback(name, dict(args or {}))


class McpServer:
    def __init__(
        self,
        daemon: Callable[[str, dict[str, Any]], dict[str, Any]] | None = None,
        *,
        default_scope: str = "current_project",
        allowed_tools: set[str] | None = None,
        mode_override: str = "",
    ) -> None:
        self.daemon = daemon
        self.negotiated_version = DEFAULT_PROTOCOL_VERSION
        self.client_info_name = ""
        self.default_scope = default_scope
        self.allowed_tools = allowed_tools
        self.mode_override = mode_override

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
            negotiated = negotiate_protocol_version(params.get("protocolVersion"))
            self.negotiated_version = negotiated
            cinfo = params.get("clientInfo")
            if isinstance(cinfo, dict) and isinstance(cinfo.get("name"), str):
                self.client_info_name = cinfo["name"].strip()[:64]
            live_mode, live_halted = _read_live_mode_and_halt()
            if self.mode_override:
                live_mode = _normalize_mode_name(self.mode_override)
            # 顺带向在线守护进程异步Ping一次 whoami 记录真实客户端握手（忽略离线错误）
            if self.daemon is None and (self.client_info_name or os.environ.get("SHELLKEEP_MCP_CLIENT")):
                try:
                    call_daemon("/api/ai/whoami", {}, timeout=1.2, client_hint=self.client_info_name)
                except Exception:
                    pass
            return {
                "protocolVersion": negotiated,
                "capabilities": {"tools": {"listChanged": False}, "resources": {"listChanged": False, "subscribe": False}},
                "serverInfo": {"name": "shellkeep", "version": __version__},
                "instructions": build_server_instructions(live_mode, bus_halted=live_halted),
            }
        if method.startswith("notifications/"):
            return None
        if method == "ping":
            return {}
        if method == "tools/list":
            live_mode, _ = _read_live_mode_and_halt()
            if self.mode_override:
                live_mode = _normalize_mode_name(self.mode_override)
            tools = build_tools_schema(live_mode)
            if self.allowed_tools is not None:
                tools = [t for t in tools if t["name"] in self.allowed_tools]
            return {"tools": tools}
        if method == "tools/call":
            name = params.get("name")
            if not isinstance(name, str) or not name:
                raise _RpcError(-32602, "tools/call 缺少工具名 name")
            if self.allowed_tools is not None and name not in self.allowed_tools:
                raise _RpcError(-32601, f"当前连接通道未开放工具：{name}")
            raw_args = params.get("arguments", {})
            if raw_args is None:
                raw_args = {}
            if not isinstance(raw_args, dict):
                raise _RpcError(-32602, "arguments 必须是对象")
            if name in _TOOL_PATHS:
                err = _validate_tool_args(name, raw_args)
                if err:
                    raise _RpcError(-32602, err)
            eff_daemon = self.daemon
            if eff_daemon is None and self.client_info_name:
                eff_daemon = lambda p, pl: call_daemon(p, pl, client_hint=self.client_info_name)
            res = run_tool(name, raw_args, eff_daemon)
            is_err = not bool(res.get("ok"))
            out_call: dict[str, Any] = {
                "content": [{"type": "text", "text": json.dumps(res, ensure_ascii=False, indent=2)}],
                "isError": is_err,
            }
            if not is_err:
                out_call["structuredContent"] = res
            return out_call
        if method == "resources/list":
            return {
                "resources": [
                    {
                        "uri": RESOURCE_URI,
                        "name": "当前可见的终端列表",
                        "description": f"与 list_terminals(scope={self.default_scope}) 相同的实时结果",
                        "mimeType": "application/json",
                    }
                ]
            }
        if method == "resources/templates/list":
            return {"resourceTemplates": []}
        if method == "resources/read":
            if str(params.get("uri") or "") != RESOURCE_URI:
                raise _RpcError(-32602, "未知资源")
            res = run_tool("list_terminals", {"scope": self.default_scope}, self.daemon)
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
        if typ == "integer" and (isinstance(val, bool) or not isinstance(val, int)):
            return f"参数 {key} 必须是整数"
        if typ == "number" and (isinstance(val, bool) or not isinstance(val, (int, float))):
            return f"参数 {key} 必须是数字"
        if typ == "array" and (not isinstance(val, list) or not all(isinstance(item, str) for item in val)):
            return f"参数 {key} 必须是字符串列表"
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
