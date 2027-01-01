"""agy-keep 本地配置持久化：恢复命令预设、智能切号策略、账号备注、单终端覆写与浏览器访问配置。

所有配置以 0600 权限原子存储在 STATE_ROOT/ui_config.json，不包含任何明文密码或 OAuth 令牌。
"""

from __future__ import annotations

import copy
import json
import os
from pathlib import Path
import re
import secrets
import shlex
import threading
from typing import Any, Callable

from . import engine

_CONFIG_LOCK = threading.RLock()
_CONFIG_CACHE_KEY: tuple[str, int, int, int] | None = None
_CONFIG_CACHE_DATA: dict[str, Any] | None = None
_CONFIG_CACHE_JSON: str = ""
_CONFIG_ENSURED_ROOT: str = ""


CONFIG_FILE = engine.STATE_ROOT / "ui_config.json"

BUILTIN_PRESETS: list[dict[str, Any]] = [
    {
        "id": "preserve-original",
        "name": "保持原终端参数",
        "risk": "adaptive",
        "risk_label": "自适应",
        "template": "跟随各终端最初启动参数",
        "flags": [],
        "preserve_original": True,
        "desc": "恢复时完整沿用每个终端启动时自带的原始参数，不统一覆盖。",
        "builtin": True,
    },
    {
        "id": "standard",
        "name": "标准确认模式",
        "risk": "safe",
        "risk_label": "安全",
        "template": "agy --conversation {id}",
        "flags": [],
        "preserve_original": False,
        "desc": "保持 agy 默认交互式权限确认；文件编辑与命令执行前均逐项弹窗确认。",
        "builtin": True,
    },
    {
        "id": "accept-edits",
        "name": "自动编辑模式",
        "risk": "balanced",
        "risk_label": "平衡",
        "template": "agy --conversation {id} --mode accept-edits",
        "flags": ["--mode", "accept-edits"],
        "preserve_original": False,
        "desc": "自动批准文件读写编辑，终端 Shell 命令仍需人工确认。",
        "builtin": True,
    },
    {
        "id": "auto",
        "name": "智能自动模式",
        "risk": "balanced",
        "risk_label": "平衡",
        "template": "agy --conversation {id} --mode auto",
        "flags": ["--mode", "auto"],
        "preserve_original": False,
        "desc": "由 Agent 在官方安全边界内自动决策常规工具调用。",
        "builtin": True,
    },
    {
        "id": "sandbox",
        "name": "终端沙盒模式",
        "risk": "sandbox",
        "risk_label": "沙盒",
        "template": "agy --conversation {id} --sandbox",
        "flags": ["--sandbox"],
        "preserve_original": False,
        "desc": "启用官方终端沙盒限制，隔离越界路径与高危系统命令。",
        "builtin": True,
    },
    {
        "id": "skip-perms",
        "name": "跳过权限模式",
        "risk": "danger",
        "risk_label": "高风险",
        "template": "agy --conversation {id} --dangerously-skip-permissions",
        "flags": ["--dangerously-skip-permissions"],
        "preserve_original": False,
        "desc": "跳过所有工具权限确认弹窗（高风险，仅限完全信任的隔离本地项目）。",
        "builtin": True,
    },
]

RISK_LABELS = {
    "safe": "安全",
    "balanced": "平衡",
    "sandbox": "沙盒",
    "danger": "高风险",
    "adaptive": "自适应",
}

def default_bridge_dir(home: Path | None = None) -> str:
    """本地文件夹桥接默认留空，严禁硬编码个人目录或自动创建监听目录。"""
    return ""


def normalize_bridge_dir(raw_path: Any) -> str:
    """规范化本地文件夹桥接目录（单一真源）：
    - 无论用户选的是父目录、已有的 `.bridge` 目录、还是 `.bridge` 内任意层级的子目录，都归一到单一 `<parent>/.bridge`；
    - 路径里一旦出现 `.bridge` 就截断到第一个，结果幂等，杜绝 `.bridge/.bridge` 与 `.bridge/xxx/.bridge` 套娃；
    - 拒绝根目录 `/` 或超长路径（>360 字符），绝不中途截断破坏目录名。"""
    s = str(raw_path or "").strip()
    if not s:
        return ""
    try:
        expanded = os.path.abspath(os.path.expanduser(s))
    except OSError:
        return ""
    p = Path(expanded)
    if p == p.parent:
        return ""
    parts = p.parts
    p = Path(*parts[: parts.index(".bridge") + 1]) if ".bridge" in parts else p / ".bridge"
    norm = str(p)
    if len(norm) > 360:
        return ""
    return norm


def is_tcc_protected_bridge_path(raw_path: str, home: Path | None = None) -> bool:
    p = str(raw_path or "").strip()
    if not p:
        return False
    base = (home or Path.home()).expanduser()
    try:
        expanded = os.path.abspath(os.path.expanduser(p))
    except OSError:
        expanded = p
    protected_prefixes = (
        str(base / "Desktop"),
        str(base / "Documents"),
        str(base / "Downloads"),
        str(base / "Library" / "Mobile Documents"),
        "/Volumes/",
    )
    return any(expanded == pref.rstrip("/") or expanded.startswith(pref.rstrip("/") + os.sep) for pref in protected_prefixes)


DEFAULT_CONFIG: dict[str, Any] = {
    "theme": "light",
    "provider_mode": "auto",
    "update_channel": "stable",
    "default_preset_id": "preserve-original",
    "custom_presets": [],
    "switch_policy": {
        "strategy": "max-remaining",
        "dimension": "combined",
        "low_quota_threshold": 10,
        "auto_switch_enabled": False,
        "auto_switch_cooldown_sec": 300,
        "auto_switch_max_defer_sec": 900,
        "auto_switch_hard_floor_pct": 1.5,
        "quota_auto_refresh_minutes": 30,
        "auto_continue_interrupted": True,
        "wild_policy": "block",
    },
    "account_meta": {},
    "standalone_slots": [],
    "standalone_active_user": "",
    "standalone_active_users": {},
    "conversation_overrides": {},
    "web_access": {
        "mode": "local",
        "port": 19527,
        "token": "",
    },
    # AI 接入（MCP / CLI / HTTP 统一网关）。ai_token 与管理端 web_access.token 严格分离，导出配置时绝不包含
    "ai_access": {
        "mode": "off",
        # 总开关关闭前最后一次使用的档位，重新打开总开关时据此恢复
        "last_active_mode": "all_agent_bus",
        "ai_token": "",
        # 首次发送确认的唯一开关；external_require_confirm 只是旧字段名的镜像
        "require_first_send_confirm": False,
        "flash_on_send": True,
        "blocked_projects": [],
        "max_hops": 6,
        "external_allowed_projects": [],
        "external_require_confirm": False,
        "external_allow_danger_targets": False,
        "bridge_enabled": False,
        "bridge_dir": "",
        "tunnel_mode": "quick",
        "tunnel_custom_domain": "",
        # 本机 Gemini.app 双向节点 #G1：同时在后台生成的任务数上限、任务完成后是否自动清理自建会话
        "gemini_app_max_concurrent": 3,
        "gemini_app_auto_gc": False,
    },
}

AI_ACCESS_MODES = ("off", "read_only", "same_project_send", "all_agent_bus")
AI_ACTIVE_MODES = ("read_only", "same_project_send", "all_agent_bus")
DEFAULT_ACTIVE_MODE = "all_agent_bus"
TUNNEL_MODES = ("quick", "named")


_AI_TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{24,128}$")


def is_valid_ai_token(tok: Any) -> bool:
    """AI 令牌只接受 ASCII URL-safe 字符（token_urlsafe 字符集），长度 24–128；非 ASCII 字母数字一律不认。"""
    return isinstance(tok, str) and bool(_AI_TOKEN_RE.fullmatch(tok))


def _normalize_clean_str_list(raw_list: Any, *, max_items: int = 128, max_len: int = 120) -> list[str]:
    out: list[str] = []
    if isinstance(raw_list, list):
        for item in raw_list:
            s = str(item or "").strip()
            if s and s not in out and len(out) < max_items:
                out.append(s[:max_len])
    return out


def _normalize_https_origin(raw_url: Any) -> str:
    s = str(raw_url or "").strip().rstrip("/")
    if not s:
        return ""
    if not s.startswith("https://"):
        return ""
    rest = s[len("https://") :]
    host_part = rest.split("/", 1)[0].strip().lower()
    if not host_part or any(ch in host_part for ch in (" ", "\t", "\r", "\n", "@", "?", "#")):
        return ""
    return f"https://{host_part}"


def normalize_ai_mode(raw_mode: Any, *, fallback: str = "off") -> str:
    """AI 接入档位归一：兼容旧档位名，非法值返回 fallback。"""
    mode = str(raw_mode or "").strip()
    if mode in ("cross_project_send", "all_projects", "all"):
        return "all_agent_bus"
    return mode if mode in AI_ACCESS_MODES else fallback


def normalize_ai_access(raw: Any) -> dict[str, Any]:
    src = raw if isinstance(raw, dict) else {}
    mode = normalize_ai_mode(src.get("mode"))
    last_active = mode if mode != "off" else normalize_ai_mode(src.get("last_active_mode"), fallback=DEFAULT_ACTIVE_MODE)
    if last_active not in AI_ACTIVE_MODES:
        last_active = DEFAULT_ACTIVE_MODE
    # 确认开关单一真源：新字段只要存在就以它为准，旧的 external_require_confirm 仅在新字段缺失时兜底
    if "require_first_send_confirm" in src:
        require_confirm = bool(src.get("require_first_send_confirm"))
    else:
        require_confirm = bool(src.get("external_require_confirm", False))
    tok = src.get("ai_token")
    blocked = _normalize_clean_str_list(src.get("blocked_projects"))
    ext_projects = _normalize_clean_str_list(src.get("external_allowed_projects"))
    raw_hops = src.get("max_hops", 6)
    try:
        max_hops = max(1, min(10, int(raw_hops))) if not isinstance(raw_hops, bool) else 6
    except (TypeError, ValueError):
        max_hops = 6
    raw_gemini_conc = src.get("gemini_app_max_concurrent", 3)
    try:
        gemini_conc = max(1, min(8, int(raw_gemini_conc))) if not isinstance(raw_gemini_conc, bool) else 3
    except (TypeError, ValueError):
        gemini_conc = 3
    norm_bridge_dir = normalize_bridge_dir(src.get("bridge_dir"))
    t_mode = str(src.get("tunnel_mode") or "quick").strip().lower()
    if t_mode not in TUNNEL_MODES:
        t_mode = "quick"
    return {
        "mode": mode,
        "last_active_mode": last_active,
        # 令牌被改坏（非 ASCII、长度不对）时置空，由 load/save 重新生成
        "ai_token": tok if is_valid_ai_token(tok) else "",
        "require_first_send_confirm": require_confirm,
        "flash_on_send": bool(src.get("flash_on_send", True)),
        "blocked_projects": blocked,
        "max_hops": max_hops,
        "external_allowed_projects": ext_projects,
        "external_require_confirm": require_confirm,
        "external_allow_danger_targets": bool(src.get("external_allow_danger_targets", False)),
        "bridge_enabled": bool(src.get("bridge_enabled", False)),
        "bridge_dir": norm_bridge_dir,
        "tunnel_mode": t_mode,
        "tunnel_custom_domain": _normalize_https_origin(src.get("tunnel_custom_domain")),
        "gemini_app_max_concurrent": gemini_conc,
        "gemini_app_auto_gc": src.get("gemini_app_auto_gc") is True,
    }


def get_config_file() -> Path:
    return engine.STATE_ROOT / "ui_config.json"


def get_config_stamp() -> tuple[str, int, int, int]:
    """轻量单次 os.stat 获取配置文件唯一签名 `(path, st_ino, st_mtime_ns, st_size)`，供 HTTP 响应缓存 O(1) 校验。"""
    p_str = str(get_config_file())
    try:
        st = os.stat(p_str)
        return (p_str, int(st.st_ino), int(st.st_mtime_ns), int(st.st_size))
    except OSError:
        return (p_str, 0, 0, 0)


def _normalize_preset(item: dict[str, Any]) -> dict[str, Any]:
    template = str(item.get("template") or "").strip()
    flags = item.get("flags")
    if not isinstance(flags, list):
        # 从 template 提取 {id} 之后的额外参数
        cleaned = template.replace("agy", "", 1).replace("--conversation", "").replace("{id}", "").strip()
        try:
            flags = shlex.split(cleaned) if cleaned else []
        except ValueError:
            flags = cleaned.split()

    risk = str(item.get("risk") or "balanced")
    if risk not in RISK_LABELS:
        risk = "balanced"
    # 安全校验：凡包含 --dangerously-skip-permissions 强制锁定为 danger，严禁降标
    if "--dangerously-skip-permissions" in flags or "--dangerously-skip-permissions" in template:
        risk = "danger"

    return {
        "id": str(item.get("id") or f"custom-{secrets.token_hex(4)}"),
        "name": str(item.get("name") or "自定义预设").strip()[:40],
        "risk": risk,
        "risk_label": RISK_LABELS[risk],
        "template": template or ("agy --conversation {id} " + " ".join(flags)).strip(),
        "flags": [str(f) for f in flags],
        "preserve_original": bool(item.get("preserve_original", False)),
        "desc": str(item.get("desc") or "用户自定义恢复命令预设").strip()[:160],
        "builtin": False,
    }


def _store_config_cache(stamp: tuple[str, int, int, int], cfg: dict[str, Any]) -> None:
    global _CONFIG_CACHE_KEY, _CONFIG_CACHE_DATA, _CONFIG_CACHE_JSON
    if stamp[1] == 0:
        return
    _CONFIG_CACHE_KEY = stamp
    _CONFIG_CACHE_JSON = json.dumps(cfg, ensure_ascii=False, separators=(",", ":"))
    _CONFIG_CACHE_DATA = json.loads(_CONFIG_CACHE_JSON)


def load_ui_config(*, readonly: bool = False) -> dict[str, Any]:
    global _CONFIG_ENSURED_ROOT
    with _CONFIG_LOCK:
        stamp = get_config_stamp()
        if (
            stamp[1] != 0
            and _CONFIG_CACHE_KEY == stamp
            and _CONFIG_CACHE_DATA is not None
            and _CONFIG_CACHE_JSON
        ):
            _CONFIG_ENSURED_ROOT = str(engine.STATE_ROOT)
            return _CONFIG_CACHE_DATA if readonly else json.loads(_CONFIG_CACHE_JSON)
        root_str = str(engine.STATE_ROOT)
        if _CONFIG_ENSURED_ROOT != root_str or not engine.STATE_ROOT.is_dir():
            engine.ensure_state_dirs()
            _CONFIG_ENSURED_ROOT = root_str
        cfg_path = get_config_file()

        raw = engine.read_json(cfg_path, {})
        cfg = copy.deepcopy(DEFAULT_CONFIG)

        if isinstance(raw.get("theme"), str) and raw["theme"] in ("light", "dark"):
            cfg["theme"] = raw["theme"]

        if isinstance(raw.get("provider_mode"), str) and raw["provider_mode"] in ("auto", "magpie", "native"):
            cfg["provider_mode"] = raw["provider_mode"]

        if isinstance(raw.get("update_channel"), str) and raw["update_channel"] in ("stable", "beta"):
            cfg["update_channel"] = raw["update_channel"]

        if isinstance(raw.get("default_preset_id"), str) and raw["default_preset_id"]:
            cfg["default_preset_id"] = raw["default_preset_id"]

        if isinstance(raw.get("custom_presets"), list):
            cfg["custom_presets"] = [_normalize_preset(p) for p in raw["custom_presets"] if isinstance(p, dict)]

        if isinstance(raw.get("switch_policy"), dict):
            sp = cfg["switch_policy"]
            for key in ("strategy", "dimension", "low_quota_threshold"):
                if key in raw["switch_policy"]:
                    sp[key] = raw["switch_policy"][key]
            if "auto_switch_enabled" in raw["switch_policy"]:
                sp["auto_switch_enabled"] = bool(raw["switch_policy"]["auto_switch_enabled"])
            if "auto_switch_cooldown_sec" in raw["switch_policy"]:
                try:
                    sp["auto_switch_cooldown_sec"] = max(60, min(3600, int(raw["switch_policy"]["auto_switch_cooldown_sec"])))
                except (TypeError, ValueError):
                    sp["auto_switch_cooldown_sec"] = 300
            if "auto_switch_max_defer_sec" in raw["switch_policy"]:
                try:
                    sp["auto_switch_max_defer_sec"] = max(60, min(3600, int(raw["switch_policy"]["auto_switch_max_defer_sec"])))
                except (TypeError, ValueError):
                    sp["auto_switch_max_defer_sec"] = 900
            if "auto_switch_hard_floor_pct" in raw["switch_policy"]:
                try:
                    sp["auto_switch_hard_floor_pct"] = round(max(0.5, min(5.0, float(raw["switch_policy"]["auto_switch_hard_floor_pct"]))), 2)
                except (TypeError, ValueError):
                    sp["auto_switch_hard_floor_pct"] = 1.5
            if "quota_auto_refresh_minutes" in raw["switch_policy"]:
                sp["quota_auto_refresh_minutes"] = _safe_quota_refresh_minutes(raw["switch_policy"]["quota_auto_refresh_minutes"])
            if "auto_continue_interrupted" in raw["switch_policy"]:
                sp["auto_continue_interrupted"] = bool(raw["switch_policy"]["auto_continue_interrupted"])
            # 野生进程策略强制锁定为 block，防止并发写 Keychain
            sp["wild_policy"] = "block"

        if isinstance(raw.get("account_meta"), dict):
            cfg["account_meta"] = raw["account_meta"]

        if isinstance(raw.get("standalone_slots"), list):
            cfg["standalone_slots"] = [s for s in raw["standalone_slots"] if isinstance(s, dict) and s.get("user")]

        if isinstance(raw.get("standalone_active_user"), str):
            cfg["standalone_active_user"] = raw["standalone_active_user"]

        if isinstance(raw.get("standalone_active_users"), dict):
            cfg["standalone_active_users"] = {
                str(k): str(v)
                for k, v in raw["standalone_active_users"].items()
                if isinstance(k, str) and isinstance(v, str) and v.strip()
            }

        if isinstance(raw.get("conversation_overrides"), dict):
            cfg["conversation_overrides"] = raw["conversation_overrides"]

        if isinstance(raw.get("web_access"), dict):
            wa = cfg["web_access"]
            mode = str(raw["web_access"].get("mode") or "local")
            wa["mode"] = mode if mode in ("off", "local", "lan") else "local"
            port = raw["web_access"].get("port")
            if isinstance(port, int) and 1024 <= port <= 65535:
                wa["port"] = port
            tok = str(raw["web_access"].get("token") or "")
            wa["token"] = tok

        cfg["ai_access"] = normalize_ai_access(raw.get("ai_access"))
        # AI 令牌必须与管理端 Key 严格不同，相同视为失效并重新生成
        if cfg["ai_access"]["ai_token"] and cfg["ai_access"]["ai_token"] == cfg["web_access"]["token"]:
            cfg["ai_access"]["ai_token"] = ""

        if not cfg["web_access"]["token"] or not cfg["ai_access"]["ai_token"]:
            if not cfg["web_access"]["token"]:
                cfg["web_access"]["token"] = secrets.token_urlsafe(24)
            if not cfg["ai_access"]["ai_token"]:
                cfg["ai_access"]["ai_token"] = secrets.token_urlsafe(32)
            cfg = save_ui_config(cfg)
            return _CONFIG_CACHE_DATA if (readonly and _CONFIG_CACHE_DATA is not None) else cfg

        new_stamp = get_config_stamp()
        _store_config_cache(new_stamp, cfg)
        return (_CONFIG_CACHE_DATA if (readonly and _CONFIG_CACHE_DATA is not None) else cfg)


def _safe_threshold(val: Any, default: int = 10) -> int:
    if val is None or isinstance(val, bool):
        return default
    try:
        num = int(val)
    except (TypeError, ValueError):
        return default
    return max(0, min(90, num))


def _safe_quota_refresh_minutes(val: Any, default: int = 30) -> int:
    if val is None or isinstance(val, bool):
        return default
    try:
        num = int(val)
    except (TypeError, ValueError):
        return default
    if num <= 0:
        return 0
    return max(15, min(240, num))


def save_ui_config(cfg: dict[str, Any]) -> dict[str, Any]:
    with _CONFIG_LOCK:
        engine.ensure_state_dirs()
        sp = cfg.get("switch_policy") or {}
        out = {
            "theme": cfg.get("theme") if cfg.get("theme") in ("light", "dark") else "light",
            "provider_mode": cfg.get("provider_mode") if cfg.get("provider_mode") in ("auto", "magpie", "native") else "auto",
            "update_channel": cfg.get("update_channel") if cfg.get("update_channel") in ("stable", "beta") else "stable",
            "default_preset_id": cfg.get("default_preset_id") or "preserve-original",
            "custom_presets": [_normalize_preset(p) for p in (cfg.get("custom_presets") or []) if not p.get("builtin")],
            "switch_policy": {
                "strategy": sp.get("strategy") or "max-remaining",
                "dimension": sp.get("dimension") or "combined",
                "low_quota_threshold": _safe_threshold(sp.get("low_quota_threshold"), 10),
                "auto_switch_enabled": bool(sp.get("auto_switch_enabled", False)),
                "auto_switch_cooldown_sec": max(60, min(3600, int(sp.get("auto_switch_cooldown_sec") or 300))),
                "quota_auto_refresh_minutes": _safe_quota_refresh_minutes(sp.get("quota_auto_refresh_minutes"), 30),
                "auto_continue_interrupted": bool(sp.get("auto_continue_interrupted", True)),
                "wild_policy": "block",
            },
            "account_meta": cfg.get("account_meta") or {},
            "standalone_slots": cfg.get("standalone_slots") or [],
            "standalone_active_user": str(cfg.get("standalone_active_user") or ""),
            "standalone_active_users": cfg.get("standalone_active_users") if isinstance(cfg.get("standalone_active_users"), dict) else {},
            "conversation_overrides": cfg.get("conversation_overrides") or {},
            "web_access": {
                "mode": (cfg.get("web_access") or {}).get("mode") or "local",
                "port": int((cfg.get("web_access") or {}).get("port") or 19527),
                "token": (cfg.get("web_access") or {}).get("token") or secrets.token_urlsafe(24),
            },
            "ai_access": normalize_ai_access(cfg.get("ai_access")),
        }
        while not out["ai_access"]["ai_token"] or out["ai_access"]["ai_token"] == out["web_access"]["token"]:
            out["ai_access"]["ai_token"] = secrets.token_urlsafe(32)
        engine.write_private_json(get_config_file(), out)
        _store_config_cache(get_config_stamp(), out)
        return out


def update_ui_config_atomic(mutator: Callable[[dict[str, Any]], None]) -> dict[str, Any]:
    """在互斥锁内执行 读 -> 改 -> 写，防止并发后台线程用旧快照覆盖最新配置；内容无变化时跳过落盘避免磁盘抖动与缓存失效。"""
    with _CONFIG_LOCK:
        cfg_file = get_config_file()
        cfg = load_ui_config()
        before_json = json.dumps(cfg, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        mutator(cfg)
        after_json = json.dumps(cfg, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        if cfg_file.exists() and before_json == after_json:
            return cfg
        return save_ui_config(cfg)


def sanitize_config_for_response(cfg: dict[str, Any], *, client_is_local: bool = True) -> dict[str, Any]:
    """返回给 HTTP 响应的安全配置视图（剥离 web_access.token 与 standalone_slots 指纹）。"""
    return {
        "theme": cfg.get("theme", "light"),
        "provider_mode": cfg.get("provider_mode", "auto"),
        "default_preset_id": cfg.get("default_preset_id", "preserve-original"),
        "switch_policy": cfg.get("switch_policy") or {},
        "ai_access": public_ai_access(cfg, client_is_local=client_is_local),
    }


def public_ai_access(cfg: dict[str, Any], *, client_is_local: bool = False) -> dict[str, Any]:
    """对外（HTTP 响应 / 页面）展示的 AI 接入摘要，绝不含明文 ai_token 或隧道凭据；非本机来源隐藏本机路径与自定义域名。"""
    aa = normalize_ai_access(cfg.get("ai_access"))
    eff_bridge_dir = aa["bridge_dir"]
    return {
        "mode": aa["mode"],
        "last_active_mode": aa["last_active_mode"],
        "require_first_send_confirm": aa["require_first_send_confirm"],
        "flash_on_send": aa["flash_on_send"],
        "blocked_projects": list(aa.get("blocked_projects") or []),
        "max_hops": int(aa.get("max_hops") or 6),
        "external_allowed_projects": list(aa.get("external_allowed_projects") or []),
        "external_require_confirm": aa["external_require_confirm"],
        "external_allow_danger_targets": bool(aa.get("external_allow_danger_targets", False)),
        "bridge_enabled": bool(aa.get("bridge_enabled", False)),
        "bridge_dir": eff_bridge_dir if client_is_local else "",
        "bridge_dir_tcc_protected": is_tcc_protected_bridge_path(eff_bridge_dir) if client_is_local else False,
        "tunnel_mode": aa.get("tunnel_mode") or "quick",
        "tunnel_custom_domain": (aa.get("tunnel_custom_domain") or "") if client_is_local else "",
        "gemini_app_max_concurrent": aa["gemini_app_max_concurrent"],
        "gemini_app_auto_gc": aa["gemini_app_auto_gc"],
        "token_configured": bool(aa["ai_token"]),
        "mcp_command": "shellkeep mcp",
    }


def get_all_presets(cfg: dict[str, Any] | None = None) -> list[dict[str, Any]]:
    c = cfg if cfg is not None else load_ui_config()
    return [*copy.deepcopy(BUILTIN_PRESETS), *copy.deepcopy(c.get("custom_presets") or [])]


def find_preset(preset_id: str, cfg: dict[str, Any] | None = None) -> dict[str, Any]:
    presets = get_all_presets(cfg)
    for item in presets:
        if item["id"] == preset_id:
            return item
    return copy.deepcopy(BUILTIN_PRESETS[0])


def peek_ui_config_readonly() -> dict[str, Any]:
    """零副作用读取（离线只读降级专用）：只读配置文件里 AI 接入与会话备注两项，
    不补令牌、不写文件、不更新缓存；文件不存在或损坏时按 AI 接入关闭处理。"""
    raw = engine.read_json(get_config_file(), {})
    if not isinstance(raw, dict):
        raw = {}
    overrides = raw.get("conversation_overrides")
    return {
        "ai_access": normalize_ai_access(raw.get("ai_access")),
        "conversation_overrides": overrides if isinstance(overrides, dict) else {},
    }


def get_override_for_session(
    cfg: dict[str, Any],
    conversation_id: str | None,
    cwd: str | None = None,
) -> dict[str, Any]:
    overrides = cfg.get("conversation_overrides") or {}
    if conversation_id and conversation_id in overrides:
        return dict(overrides[conversation_id])
    if cwd and f"cwd:{cwd}" in overrides:
        return dict(overrides[f"cwd:{cwd}"])
    return {}


def build_preset_index(cfg: dict[str, Any] | None = None) -> tuple[list[dict[str, Any]], dict[str, dict[str, Any]]]:
    """一次性构造预设列表与 ID 索引，避免对 N 个受管终端重复执行 23 次 deepcopy(BUILTIN_PRESETS)。"""
    c = cfg if cfg is not None else load_ui_config(readonly=True)
    all_list = [*BUILTIN_PRESETS, *(c.get("custom_presets") or [])]
    idx: dict[str, dict[str, Any]] = {}
    for item in all_list:
        pid = item.get("id")
        if isinstance(pid, str) and pid:
            idx.setdefault(pid, item)
    return all_list, idx


def resolve_effective_preset(
    cfg: dict[str, Any],
    conversation_id: str | None,
    cwd: str | None = None,
    *,
    preset_index: dict[str, dict[str, Any]] | None = None,
) -> tuple[dict[str, Any], bool]:
    """返回 (生效 preset, 是否来自单终端覆写)。当传入 preset_index 时走 O(1) 零拷贝快路径。"""
    ov = get_override_for_session(cfg, conversation_id, cwd)
    override_id = ov.get("override_preset_id")
    if override_id and override_id != "follow-default":
        oid = str(override_id)
        if preset_index is not None:
            return preset_index.get(oid, BUILTIN_PRESETS[0]), True
        return find_preset(oid, cfg), True
    default_id = str(cfg.get("default_preset_id") or "preserve-original")
    if preset_index is not None:
        return preset_index.get(default_id, BUILTIN_PRESETS[0]), False
    return find_preset(default_id, cfg), False


def export_light_config(
    cfg: dict[str, Any] | None = None,
    selected_accounts: list[str] | None = None,
) -> dict[str, Any]:
    """导出轻量脱敏配置包（不含任何凭据或本地访问 Token）；支持按需勾选要导出的账号信息。"""
    c = cfg if cfg is not None else load_ui_config()
    raw_meta = c.get("account_meta") or {}
    if selected_accounts is not None:
        allow = {str(u).strip() for u in selected_accounts if str(u).strip()}
        filtered_meta = {k: v for k, v in raw_meta.items() if k in allow}
        # 即使账号尚未填过备注，也在 accounts_selected 中保留所选账号列表（纯邮箱/标识，不含凭据）
        for u in allow:
            filtered_meta.setdefault(u, {})
    else:
        filtered_meta = dict(raw_meta)
    return {
        "schema": "agy-keep.config.v1",
        "contains_credentials": False,
        "default_preset_id": c["default_preset_id"],
        "custom_presets": c["custom_presets"],
        "switch_policy": c["switch_policy"],
        "account_meta": filtered_meta,
        "conversation_overrides": c["conversation_overrides"],
    }


def import_light_config(
    payload: dict[str, Any],
    merge_mode: str = "merge",
    selected_accounts: list[str] | None = None,
) -> dict[str, Any]:
    """导入轻量配置包并原子落盘；支持按需勾选要合并的账号元数据。"""
    if not isinstance(payload, dict) or not payload:
        raise ValueError("配置包格式无效或内容为空")
    known_keys = {"schema", "default_preset_id", "custom_presets", "switch_policy", "account_meta", "conversation_overrides"}
    if not (set(payload.keys()) & known_keys):
        raise ValueError("未识别到有效的 agy-keep 配置字段")

    builtin_ids = {p["id"] for p in BUILTIN_PRESETS}
    allow = (
        {str(u).strip() for u in selected_accounts if str(u).strip()}
        if selected_accounts is not None
        else None
    )

    def _apply(cfg: dict[str, Any]) -> None:
        if merge_mode == "overwrite":
            cfg["custom_presets"] = []
            cfg["account_meta"] = {}
            cfg["conversation_overrides"] = {}
        if isinstance(payload.get("switch_policy"), dict):
            sp = payload["switch_policy"]
            if sp.get("strategy") in ("max-remaining", "priority-first", "round-robin"):
                cfg["switch_policy"]["strategy"] = sp["strategy"]
            if sp.get("dimension") in ("combined", "gemini-5h", "claude-5h"):
                cfg["switch_policy"]["dimension"] = sp["dimension"]
            if "low_quota_threshold" in sp:
                cfg["switch_policy"]["low_quota_threshold"] = _safe_threshold(sp.get("low_quota_threshold"), 10)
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
            if "auto_continue_interrupted" in sp:
                cfg["switch_policy"]["auto_continue_interrupted"] = bool(sp["auto_continue_interrupted"])
            cfg["switch_policy"]["wild_policy"] = "block"
        if isinstance(payload.get("custom_presets"), list):
            existing_ids = {p["id"] for p in cfg["custom_presets"]} | builtin_ids
            for item in payload["custom_presets"]:
                if isinstance(item, dict):
                    norm = _normalize_preset(item)
                    if norm["id"] not in existing_ids:
                        cfg["custom_presets"].append(norm)
                        existing_ids.add(norm["id"])
        # 默认预设只在「覆盖」时替换：合并的意思是保留本机设置、只补充新内容。
        # 放在预设导入之后，并确认这个预设真的存在，避免默认预设指向一个不存在的 ID
        incoming_default = payload.get("default_preset_id")
        if merge_mode == "overwrite" and isinstance(incoming_default, str) and incoming_default.strip():
            available_ids = builtin_ids | {preset["id"] for preset in cfg["custom_presets"]}
            if incoming_default.strip() in available_ids:
                cfg["default_preset_id"] = incoming_default.strip()
        if isinstance(payload.get("account_meta"), dict):
            for k, v in payload["account_meta"].items():
                key = str(k).strip()
                if not key or not isinstance(v, dict):
                    continue
                if allow is not None and key not in allow:
                    continue
                cur = cfg["account_meta"].setdefault(key, {})
                for field in ("alias", "tier", "enabled", "priority", "auto_refresh"):
                    if field in v:
                        if field == "auto_refresh":
                            cur[field] = "force" if v[field] == "force" else bool(v[field])
                        else:
                            cur[field] = v[field]
        if isinstance(payload.get("conversation_overrides"), dict):
            for k, v in payload["conversation_overrides"].items():
                key = str(k).strip()
                if key and isinstance(v, dict):
                    cur = cfg["conversation_overrides"].setdefault(key, {})
                    if "note" in v:
                        cur["note"] = str(v.get("note") or "").strip()[:40]
                    if "override_preset_id" in v:
                        cur["override_preset_id"] = str(v.get("override_preset_id") or "follow-default")

    return update_ui_config_atomic(_apply)
