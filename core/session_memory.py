"""按项目组织的终端会话持久化记忆引擎（零第三方依赖、0600 私有存储、零聊天内容）。

核心职责：
1. 以 `project_key`（Git 公共目录 / AGENTS.md 根目录 / 目录路径）为一等公民聚合各 CLI 会话元数据；
2. 通过独立旁路锁 `.session_memory.lock` (`fcntl.flock`) + 进程内 `RLock` + `write_private_json` 原子替换，
   保证多终端关窗并发归档与后台服务刷新零竞态、零损毁；
3. 基于 `(st_ino, st_mtime_ns, st_size)` 文件签名提供微秒级内存缓存读取，绝不拖慢 `/api/status?lite=1`；
4. 入库前严格执行参数白名单清洗（`sanitize_argv_for_memory`），100% 剥离初始位置提示词与敏感注入参数。
"""

from __future__ import annotations

import copy
import errno
import fcntl
import hashlib
import os
from pathlib import Path
import re
import shlex
import stat
import subprocess
import sys
import threading
import time
from typing import Any, Callable

from . import config as ui_config, engine
from .adapters import AGENT_ORDER, get_adapter, normalize_agent_id
from .state_paths import same_physical


SCHEMA_VERSION = "shellkeep.session_memory.v1"
RETENTION_DAYS_DEFAULT = 30
MAX_SESSIONS_PER_PROJECT = 50
MAX_AGUX_MEMBER_SESSIONS_PER_PROJECT = 15
MAX_PROJECTS = 100
MAX_TOTAL_SESSIONS = 500
MAX_MEMORY_FILE_BYTES = 2 * 1024 * 1024
ACTIVE_HEARTBEAT_MIN_WRITE_SEC = 120.0

RESUMABLE_AGENTS: frozenset[str] = frozenset({"agy", "claude", "codex"})
UUID_STRICT_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
MEMORY_ID_RE = re.compile(r"^sm_[0-9a-f]{16}$")

UNEXPECTED_END_REASONS: frozenset[str] = frozenset({
    "window_closed",
    "sigkill_or_crash",
    "system_reboot",
    "closed_while_paused",
    "nonzero_exit",
})

# 允许保存到记忆并在恢复时复用的纯配置型参数白名单（严禁保存任何位置 Prompt 或命令执行类 Flag）
_SAFE_VALUE_FLAGS: dict[str, frozenset[str]] = {
    "agy": frozenset({"--model", "-m", "--mode", "--effort", "--add-dir", "--profile"}),
    "claude": frozenset({"--model", "-m", "--permission-mode", "--effort", "--add-dir"}),
    "codex": frozenset({"--model", "-m", "--sandbox", "-s", "--ask-for-approval", "-a", "--profile", "--add-dir"}),
}
_SAFE_BOOL_FLAGS: dict[str, frozenset[str]] = {
    "agy": frozenset({"--sandbox", "--dangerously-skip-permissions", "--verbose"}),
    "claude": frozenset({"--dangerously-skip-permissions", "--verbose"}),
    "codex": frozenset({"--full-auto", "--dangerously-bypass-approvals-and-sandbox"}),
}
# 解析时需要连带跳过下一个 value token 的已知带值参数（防止其值被误判或残留）
_KNOWN_SKIP_VALUE_FLAGS: frozenset[str] = frozenset({
    "--conversation", "--resume", "-r", "--session-id",
    "-i", "--prompt", "--prompt-interactive", "-p", "--print",
    "--system-prompt", "--system-prompt-file",
    "--append-system-prompt", "--append-system-prompt-file",
    "--settings", "--setting-sources", "--config", "-c",
    "--mcp-config", "--agents", "--output-format", "--input-format",
    "--max-turns", "--worktree", "-w", "-C", "--cd",
})

_FORBIDDEN_CWD_ROOTS: frozenset[str] = frozenset({
    "/", "/System", "/Library", "/bin", "/sbin", "/usr", "/etc", "/private", "/private/etc", "/dev", "/var",
})

_MEM_THREAD_LOCK = threading.RLock()
_MEM_CACHE_STAMP: tuple[str, int, int, int] | None = None
_MEM_CACHE_DOC: dict[str, Any] | None = None
_BOOT_TIME_CACHE: float | None = None


def supports_session_resume(agent: str | None) -> bool:
    return normalize_agent_id(agent) in RESUMABLE_AGENTS


def validate_conversation_id(cid: Any, agent: str | None = "agy") -> str | None:
    """严格校验并归一化会话 ID（仅接受标准 UUID，彻底杜绝参数注入与半截脏字符串）。"""
    if not isinstance(cid, str):
        return None
    val = cid.strip()
    if not val or len(val) > 64:
        return None
    if not supports_session_resume(agent):
        return None
    if UUID_STRICT_RE.fullmatch(val):
        return val.lower()
    return None


def make_memory_id(project_key: str, agent: str, conversation_id: str) -> str:
    """仅由 (agent, conversation_id) 派生稳定 ID：项目合并或目录迁移后 memory_id 保持不变，已打开页面不会 404。"""
    raw = f"{normalize_agent_id(agent)}:{conversation_id.strip().lower()}"
    return "sm_" + hashlib.sha1(raw.encode("utf-8", errors="ignore")).hexdigest()[:16]


def _make_legacy_memory_id(project_key: str, agent: str, conversation_id: str) -> str:
    raw = f"{project_key.strip()}:{normalize_agent_id(agent)}:{conversation_id.strip().lower()}"
    return "sm_" + hashlib.sha1(raw.encode("utf-8", errors="ignore")).hexdigest()[:16]


def is_valid_memory_id(memory_id: Any) -> bool:
    return isinstance(memory_id, str) and bool(MEMORY_ID_RE.fullmatch(memory_id.strip()))


def resolve_memory_state_root(root: Path | None = None) -> tuple[Path, str]:
    """将 agux-members/<member_id> 子状态目录自动收敛回主 STATE_ROOT，同时保留 member_id 来源标记。"""
    base = Path(root) if root is not None else Path(engine.STATE_ROOT)
    expanded = Path(os.path.abspath(os.path.expanduser(str(base))))
    if expanded.parent.name == "agux-members":
        return expanded.parent.parent, expanded.name
    return expanded, ""


def get_session_memory_file(root: Path | None = None) -> Path:
    main_root, _ = resolve_memory_state_root(root)
    return main_root / "session_memory.json"


def get_session_memory_lock_file(root: Path | None = None) -> Path:
    main_root, _ = resolve_memory_state_root(root)
    return main_root / ".session_memory.lock"


def get_system_boot_time() -> float:
    """读取本机本次开机时间戳（进程内只查一次并缓存），用于判定死实例是否源于系统重启/关机。"""
    global _BOOT_TIME_CACHE
    if _BOOT_TIME_CACHE is not None:
        return _BOOT_TIME_CACHE
    boot_ts = 0.0
    try:
        proc = subprocess.run(
            ["/usr/sbin/sysctl", "-n", "kern.boottime"],
            capture_output=True,
            text=True,
            timeout=1.5,
            check=False,
        )
        m = re.search(r"sec\s*=\s*(\d+)", proc.stdout or "")
        if m:
            boot_ts = float(int(m.group(1)))
    except Exception:
        boot_ts = 0.0
    _BOOT_TIME_CACHE = boot_ts
    return boot_ts


def _clean_control_chars(text: Any, max_len: int = 160) -> str:
    raw = str(text or "")
    cleaned = "".join(ch for ch in raw if ch >= " " and ch != "\x7f").strip()
    return cleaned[:max_len]


def sanitize_argv_for_memory(argv: list[str] | Any, agent: str = "agy") -> list[str]:
    """严格白名单清洗启动参数：
    - 100% 剥离会话 ID 参数、一次性 `-i` / `--prompt`、宿主注入长 prompt；
    - 100% 剥离所有非选项位置参数（杜绝聊天文本落盘与恢复时重复发送首条指令）；
    - 仅保留该 CLI 白名单内的模型、推理强度、权限/沙箱模式参数。
    """
    if not isinstance(argv, list):
        return []
    ag = normalize_agent_id(agent)
    val_allow = _SAFE_VALUE_FLAGS.get(ag, frozenset())
    bool_allow = _SAFE_BOOL_FLAGS.get(ag, frozenset())
    out: list[str] = []
    idx = 0
    n = len(argv)
    while idx < n and len(out) < 32:
        raw_tok = argv[idx]
        if not isinstance(raw_tok, str):
            idx += 1
            continue
        tok = raw_tok.strip()
        if not tok or any(ord(c) < 32 for c in tok):
            idx += 1
            continue
        if tok == "--":
            # `--` 之后全部视为位置参数（可能含初始提问），一律丢弃
            break
        if tok in val_allow:
            if idx + 1 < n and isinstance(argv[idx + 1], str):
                val = argv[idx + 1].strip()
                if val and not val.startswith("-") and not any(ord(c) < 32 for c in val) and len(val) <= 256:
                    out.extend([tok, val])
                idx += 2
                continue
            idx += 1
            continue
        matched_eq = False
        for vf in val_allow:
            if vf.startswith("--") and tok.startswith(f"{vf}="):
                val = tok[len(vf) + 1:].strip()
                if val and not any(ord(c) < 32 for c in val) and len(val) <= 256:
                    out.extend([vf, val])
                matched_eq = True
                break
        if matched_eq:
            idx += 1
            continue
        if tok in bool_allow:
            out.append(tok)
            idx += 1
            continue
        if tok in _KNOWN_SKIP_VALUE_FLAGS:
            idx += 2
            continue
        if tok == "resume" and ag == "codex":
            idx += 1
            if idx < n and isinstance(argv[idx], str) and (
                argv[idx] == "--last" or UUID_STRICT_RE.fullmatch(argv[idx].strip())
            ):
                idx += 1
            continue
        # 其余未知选项或位置参数一律丢弃
        idx += 1
    return out


def validate_restore_cwd(raw_cwd: Any, *, fallback_root: str = "") -> tuple[bool, str, str, bool]:
    """校验恢复工作目录安全性（TCC 安全，不跨权限触碰用户隐私目录）：
    返回 `(ok, chosen_cwd, warning_code, used_fallback_root)`。
    """
    def _norm_candidate(val: Any) -> str:
        s = str(val or "").strip()
        if not s or len(s) > 4096 or any(ord(c) < 32 or ord(c) == 127 for c in s):
            return ""
        expanded = os.path.expanduser(s)
        if not os.path.isabs(expanded):
            return ""
        normed = os.path.normpath(expanded)
        if normed in _FORBIDDEN_CWD_ROOTS:
            return ""
        return normed

    primary = _norm_candidate(raw_cwd)
    fallback = _norm_candidate(fallback_root)
    if not primary and not fallback:
        return False, "", "invalid_cwd", False

    target = primary or fallback
    used_fb = (not primary) and bool(fallback)
    # TCC 受保护目录在守护进程内不做 stat/is_dir，交由目标终端自身 cd
    if engine.is_tcc_protected_user_path(target):
        return True, target, "", used_fb
    if Path(target).is_dir():
        return True, target, "", used_fb
    if fallback and fallback != target:
        if engine.is_tcc_protected_user_path(fallback) or Path(fallback).is_dir():
            return True, fallback, "cwd_fallback_to_project_root", True
    return False, target, "cwd_missing", False


def build_resume_commands(
    agent: str,
    conversation_id: str,
    base_argv: list[str] | None = None,
    preset: dict[str, Any] | None = None,
) -> tuple[list[str], str, str]:
    """生成受管恢复参数列表、`*-wrap` 恢复命令与原生 CLI 恢复命令。"""
    ag = normalize_agent_id(agent)
    adapter = get_adapter(ag)
    safe_base = sanitize_argv_for_memory(base_argv or [], ag)
    final_argv = engine.apply_preset_to_argv(safe_base, conversation_id, preset, agent=ag)
    quoted_args = " ".join(shlex.quote(str(x)) for x in final_argv) if final_argv else ""
    wrap_cmd = f"{adapter.wrap_cmd} {quoted_args}".strip()
    cli_cmd = f"{adapter.bin_name} {quoted_args}".strip()
    return final_argv, wrap_cmd, cli_cmd


def _empty_doc() -> dict[str, Any]:
    return {
        "schema": SCHEMA_VERSION,
        "version": 1,
        "updated_at": 0.0,
        "projects": {},
    }


def _file_stamp(path: Path) -> tuple[str, int, int, int]:
    try:
        st = path.stat()
        return (str(path), int(st.st_ino), int(st.st_mtime_ns), int(st.st_size))
    except OSError:
        return (str(path), 0, 0, -1)


def _is_polluted_unpinned_entry(entry: dict[str, Any], proj_root: str = "") -> bool:
    """严格识别历史遗留的临时探针/自动化测试污染条目：
    凡用户置顶、含备注、曾被手动恢复过、或正常受管用户目录中的记录一律永不自动删除。"""
    if entry.get("pinned"):
        return False
    if str(entry.get("note") or "").strip():
        return False
    if int(entry.get("restore_count") or 0) > 0:
        return False
    cwd_s = str(entry.get("cwd") or proj_root or "")
    is_managed = bool(entry.get("managed", True))
    scope, _ = engine.classify_cli_process_scope("", cwd_s, managed=is_managed)
    if scope in ("internal_probe", "agux_test"):
        return True
    if not is_managed and entry.get("origin") == "wild":
        canon = engine._canon_path_str(cwd_s) if cwd_s else ""
        if (canon.startswith("/private/var/folders/") and "/T/" in canon) or "/.agux/worktrees/" in canon:
            return True
    return False


_HASH_PROJECT_KEY_RE = re.compile(r"^[0-9a-f]{8}:")


def _normalize_loaded_doc(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, dict):
        return _empty_doc()
    projects_raw = raw.get("projects")
    if not isinstance(projects_raw, dict):
        projects_raw = {}
    clean_projects: dict[str, dict[str, Any]] = {}
    root_to_pk: dict[str, str] = {}

    for pkey, pval in projects_raw.items():
        if not isinstance(pkey, str) or not pkey.strip() or len(pkey) > 200 or not isinstance(pval, dict):
            continue
        p_disp = _clean_control_chars(pval.get("project_display") or pkey, 120)
        p_root = _clean_control_chars(pval.get("project_root") or "", 4096)
        p_pinned = bool(pval.get("pinned", False))
        # 归并旧 `.git` Key 与同根目录分裂项目（零文件系统调用，100% TCC 安全）
        canon_root = engine._canon_path_str(p_root) if p_root else ""
        m_wt = re.match(r"^(.*?)/\.agux/worktrees/([^/]+)(?:/.*)?$", canon_root)
        if m_wt and m_wt.group(1):
            canon_root = m_wt.group(1)
            p_root = canon_root
            p_disp = Path(canon_root).name or p_disp
        canon_pk = engine.canonicalize_project_key(pkey, p_root, p_disp)
        if canon_root and _HASH_PROJECT_KEY_RE.match(canon_pk):
            if canon_root in root_to_pk:
                canon_pk = root_to_pk[canon_root]
            else:
                root_to_pk[canon_root] = canon_pk

        sessions_raw = pval.get("sessions")
        if not isinstance(sessions_raw, dict):
            sessions_raw = {}
        clean_sessions: dict[str, dict[str, Any]] = {}
        for skey, sval in sessions_raw.items():
            if not isinstance(sval, dict):
                continue
            ag = normalize_agent_id(sval.get("agent") or "agy")
            cid = validate_conversation_id(sval.get("conversation_id"), ag)
            if not cid:
                continue
            if not p_pinned and _is_polluted_unpinned_entry(sval, p_root):
                continue
            canon_skey = f"{ag}:{cid}"
            entry = dict(sval)
            entry["agent"] = ag
            entry["conversation_id"] = cid
            entry["memory_id"] = make_memory_id(canon_pk, ag, cid)
            entry["project_key"] = canon_pk
            entry["base_argv"] = sanitize_argv_for_memory(entry.get("base_argv") or [], ag)
            entry["pinned"] = bool(entry.get("pinned", False))
            entry["note"] = _clean_control_chars(entry.get("note") or "", 160)
            if m_wt:
                entry["origin"] = "agux_member"
                entry["is_worktree"] = True
                entry["worktree_branch"] = entry.get("worktree_branch") or m_wt.group(2)
            clean_sessions[canon_skey] = entry
        if not clean_sessions and not p_pinned:
            continue

        known_r = [
            _clean_control_chars(r, 4096)
            for r in (pval.get("known_roots") or [])
            if isinstance(r, str) and r.strip()
        ]
        if p_root and p_root not in known_r:
            known_r.insert(0, p_root)

        existing = clean_projects.get(canon_pk)
        if existing is None:
            clean_projects[canon_pk] = {
                "project_key": canon_pk,
                "project_display": p_disp,
                "project_root": p_root,
                "known_roots": known_r[:16],
                "pinned": p_pinned,
                "first_seen_at": float(pval.get("first_seen_at") or 0.0),
                "last_active_at": float(pval.get("last_active_at") or 0.0),
                "sessions": clean_sessions,
            }
        else:
            existing["pinned"] = bool(existing.get("pinned") or p_pinned)
            if p_disp and (not existing.get("project_display") or existing.get("project_display") == "project_unknown"):
                existing["project_display"] = p_disp
            if p_root and not existing.get("project_root"):
                existing["project_root"] = p_root
            for kr in known_r:
                if kr not in existing["known_roots"]:
                    existing["known_roots"].append(kr)
            existing["known_roots"] = existing["known_roots"][:16]
            fs_a = float(existing.get("first_seen_at") or 0.0)
            fs_b = float(pval.get("first_seen_at") or 0.0)
            if fs_b > 0 and (fs_a <= 0 or fs_b < fs_a):
                existing["first_seen_at"] = fs_b
            existing["last_active_at"] = max(float(existing.get("last_active_at") or 0.0), float(pval.get("last_active_at") or 0.0))
            ex_sess = existing["sessions"]
            for ck, ent in clean_sessions.items():
                prev_e = ex_sess.get(ck)
                if prev_e is None:
                    ex_sess[ck] = ent
                else:
                    newer, older = (
                        (ent, prev_e)
                        if float(ent.get("last_seen_at") or 0.0) >= float(prev_e.get("last_seen_at") or 0.0)
                        else (prev_e, ent)
                    )
                    merged_e = dict(newer)
                    merged_e["pinned"] = bool(newer.get("pinned") or older.get("pinned"))
                    merged_e["note"] = newer.get("note") or older.get("note") or ""
                    merged_e["managed"] = bool(newer.get("managed") or older.get("managed"))
                    merged_e["restore_count"] = max(int(newer.get("restore_count") or 0), int(older.get("restore_count") or 0))
                    merged_e["project_key"] = canon_pk
                    merged_e["memory_id"] = make_memory_id(canon_pk, merged_e["agent"], merged_e["conversation_id"])
                    ex_sess[ck] = merged_e
    return {
        "schema": SCHEMA_VERSION,
        "version": max(1, int(raw.get("version") or 1)),
        "updated_at": float(raw.get("updated_at") or 0.0),
        "projects": clean_projects,
    }


def _read_doc_from_disk(mem_file: Path) -> dict[str, Any]:
    try:
        if not mem_file.exists() or mem_file.is_symlink():
            return _empty_doc()
        st = mem_file.stat()
        if st.st_size <= 0:
            return _empty_doc()
        if st.st_size > MAX_MEMORY_FILE_BYTES:
            return _empty_doc()
        raw = engine.read_json(mem_file)
        return _normalize_loaded_doc(raw)
    except Exception:
        return _empty_doc()


def _write_compact_private_json(path: Path, payload: dict[str, Any]) -> None:
    import json
    import tempfile

    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        path.parent.chmod(0o700)
    except OSError:
        pass
    content = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(content)
        os.replace(tmp_path, path)
        os.chmod(path, 0o600)
    finally:
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)


def load_session_memory(*, readonly: bool = False, root: Path | None = None) -> dict[str, Any]:
    """O(1) stat 签名缓存读取项目会话记忆。readonly=True 时直接返回缓存只读引用（零深拷贝开销）。"""
    global _MEM_CACHE_STAMP, _MEM_CACHE_DOC
    mem_file = get_session_memory_file(root)
    stamp = _file_stamp(mem_file)
    with _MEM_THREAD_LOCK:
        if _MEM_CACHE_DOC is not None and _MEM_CACHE_STAMP == stamp:
            return _MEM_CACHE_DOC if readonly else copy.deepcopy(_MEM_CACHE_DOC)
        doc = _read_doc_from_disk(mem_file)
        _MEM_CACHE_DOC = doc
        _MEM_CACHE_STAMP = _file_stamp(mem_file)
        return doc if readonly else copy.deepcopy(doc)


def _prune_doc(doc: dict[str, Any], now: float | None = None, retention_days: int = RETENTION_DAYS_DEFAULT) -> None:
    ts = now if now is not None else time.time()
    cutoff = ts - max(1, int(retention_days)) * 86400.0
    projects: dict[str, dict[str, Any]] = doc.get("projects") or {}

    # 1) 单项目内 TTL + agux_member 独立子配额 + 单项目总配额裁剪
    for pkey in list(projects.keys()):
        proj = projects[pkey]
        sessions: dict[str, dict[str, Any]] = proj.get("sessions") or {}
        # TTL 过期清理（豁免置顶与当前 active 会话）
        for skey in list(sessions.keys()):
            s = sessions[skey]
            if s.get("pinned") or s.get("lifecycle") == "active":
                continue
            last_ts = float(s.get("ended_at") or s.get("last_seen_at") or 0.0)
            if last_ts > 0 and last_ts < cutoff:
                sessions.pop(skey, None)

        # agux_member 独立子配额（最多 15 条未置顶非在线记录，绝不挤占用户主会话）
        member_keys = [
            (float(sessions[k].get("last_seen_at") or 0.0), k)
            for k in sessions
            if sessions[k].get("origin") == "agux_member"
            and not sessions[k].get("pinned")
            and sessions[k].get("lifecycle") != "active"
        ]
        if len(member_keys) > MAX_AGUX_MEMBER_SESSIONS_PER_PROJECT:
            member_keys.sort(key=lambda item: item[0])
            for _, drop_k in member_keys[: len(member_keys) - MAX_AGUX_MEMBER_SESSIONS_PER_PROJECT]:
                sessions.pop(drop_k, None)

        # 单项目总上限（上限 50 条，优先淘汰未置顶非在线最旧条目）
        if len(sessions) > MAX_SESSIONS_PER_PROJECT:
            evictable = [
                (
                    1 if sessions[k].get("origin") == "agux_member" else 2,
                    float(sessions[k].get("last_seen_at") or 0.0),
                    k,
                )
                for k in sessions
                if not sessions[k].get("pinned") and sessions[k].get("lifecycle") != "active"
            ]
            evictable.sort(key=lambda item: (item[0], item[1]))
            need_drop = len(sessions) - MAX_SESSIONS_PER_PROJECT
            for _, _, drop_k in evictable[:need_drop]:
                sessions.pop(drop_k, None)

        if not sessions and not proj.get("pinned"):
            projects.pop(pkey, None)

    # 2) 全局会话总数上限（500 条）
    all_entries: list[tuple[int, float, str, str]] = []
    total_count = 0
    for pkey, proj in projects.items():
        p_pinned = bool(proj.get("pinned"))
        for skey, s in (proj.get("sessions") or {}).items():
            total_count += 1
            if s.get("pinned") or p_pinned or s.get("lifecycle") == "active":
                continue
            tier = 0 if s.get("origin") == "agux_member" else 1
            all_entries.append((tier, float(s.get("last_seen_at") or 0.0), pkey, skey))
    if total_count > MAX_TOTAL_SESSIONS and all_entries:
        all_entries.sort(key=lambda item: (item[0], item[1]))
        for _, _, pkey, skey in all_entries[: total_count - MAX_TOTAL_SESSIONS]:
            proj = projects.get(pkey)
            if proj and isinstance(proj.get("sessions"), dict):
                proj["sessions"].pop(skey, None)
                if not proj["sessions"] and not proj.get("pinned"):
                    projects.pop(pkey, None)

    # 3) 全局项目数上限（100 个）
    if len(projects) > MAX_PROJECTS:
        evict_projs = [
            (float(p.get("last_active_at") or 0.0), pk)
            for pk, p in projects.items()
            if not p.get("pinned")
            and not any(s.get("pinned") or s.get("lifecycle") == "active" for s in (p.get("sessions") or {}).values())
        ]
        evict_projs.sort(key=lambda item: item[0])
        for _, pk in evict_projs[: len(projects) - MAX_PROJECTS]:
            projects.pop(pk, None)


def _is_real_host_memory_file(mem_file: Path) -> bool:
    """判断目标是否就是宿主机真实记忆文件（新旧默认目录均算，含经软链指向的情况）。"""
    target = mem_file.resolve(strict=False)
    for state_root in (engine.NEW_DEFAULT_STATE_ROOT, engine.LEGACY_DEFAULT_STATE_ROOT):
        real_file = state_root / "session_memory.json"
        if mem_file == real_file or target == real_file.resolve(strict=False):
            return True
        # 大小写不敏感文件系统上字符串可能不同，再按 inode 核对父目录
        if same_physical(mem_file.parent, state_root):
            return True
    return False


def update_session_memory_atomic(
    mutator: Callable[[dict[str, Any]], bool | None],
    *,
    root: Path | None = None,
    timeout_sec: float = 1.5,
    prune: bool = True,
) -> tuple[bool, dict[str, Any]]:
    """跨进程 `fcntl.flock` + 线程锁 + 脏检查原子更新 `session_memory.json`。
    `mutator(doc)` 返回 `False` 时表示无实质变更，直接跳过落盘（0 磁盘写）。
    返回 `(wrote_disk, latest_doc)`。
    """
    global _MEM_CACHE_STAMP, _MEM_CACHE_DOC
    mem_file = get_session_memory_file(root)
    # 单测安全护栏：无论 root 是否显式传入、是否经软链绕行，绝不写宿主机真实的新旧状态目录
    if "unittest" in sys.modules and _is_real_host_memory_file(mem_file):
        return False, _empty_doc()
    lock_file = get_session_memory_lock_file(root)
    lock_file.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        lock_file.parent.chmod(0o700)
    except OSError:
        pass
    if lock_file.is_symlink():
        return False, load_session_memory(readonly=False, root=root)

    with _MEM_THREAD_LOCK:
        open_flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(str(lock_file), open_flags, 0o600)
        except OSError:
            return False, load_session_memory(readonly=False, root=root)
        locked = False
        try:
            st_lock = os.fstat(fd)
            if not stat.S_ISREG(st_lock.st_mode):
                return False, load_session_memory(readonly=False, root=root)
            try:
                os.fchmod(fd, 0o600)
            except OSError:
                pass
            deadline = time.monotonic() + max(0.05, timeout_sec)
            sleep_step = 0.003
            while True:
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    locked = True
                    break
                except OSError as exc:
                    if exc.errno not in (errno.EACCES, errno.EAGAIN):
                        raise
                    if time.monotonic() >= deadline:
                        return False, load_session_memory(readonly=False, root=root)
                    time.sleep(sleep_step)
                    sleep_step = min(0.025, sleep_step * 1.7)

            doc = _read_doc_from_disk(mem_file)
            should_save = mutator(doc)
            if should_save is False:
                _MEM_CACHE_DOC = copy.deepcopy(doc)
                _MEM_CACHE_STAMP = _file_stamp(mem_file)
                return False, doc

            now = time.time()
            if prune:
                _prune_doc(doc, now=now)
            doc["version"] = int(doc.get("version") or 1) + 1
            doc["updated_at"] = now
            _write_compact_private_json(mem_file, doc)
            _MEM_CACHE_DOC = copy.deepcopy(doc)
            _MEM_CACHE_STAMP = _file_stamp(mem_file)
            return True, doc
        finally:
            if locked:
                try:
                    fcntl.flock(fd, fcntl.LOCK_UN)
                except OSError:
                    pass
            try:
                os.close(fd)
            except OSError:
                pass


def _resolve_project_meta_from_inputs(
    cwd: str,
    project_key: str = "",
    project_display: str = "",
    project_root: str = "",
    *,
    allow_fs: bool = False,
    known_projects: dict[str, dict[str, Any]] | None = None,
) -> tuple[str, str, str]:
    pk = _clean_control_chars(project_key, 200)
    pd = _clean_control_chars(project_display, 120)
    pr = _clean_control_chars(project_root, 4096)
    clean_cwd = _clean_control_chars(cwd, 4096)

    # 先统一升级旧 `.git` Key，确保同仓库永远落入同一 canonical project_key
    if pk and pk != "project_unknown":
        pk = engine.canonicalize_project_key(pk, pr or clean_cwd, pd)

    # 若 known_projects 里已有同规范化 project_root 的标准哈希项目，直接归并到其 canonical key
    canon_pr = engine._canon_path_str(pr or clean_cwd) if (pr or clean_cwd) else ""
    can_merge_by_root = (not pk or pk == "project_unknown" or bool(_HASH_PROJECT_KEY_RE.match(pk)))
    if canon_pr and known_projects and can_merge_by_root:
        for kp_key, kp_val in known_projects.items():
            if kp_key == "project_unknown":
                continue
            if pk and pk != "project_unknown" and not _HASH_PROJECT_KEY_RE.match(kp_key):
                continue
            kp_r = engine._canon_path_str(str(kp_val.get("project_root") or "")) if kp_val.get("project_root") else ""
            if kp_r and kp_r == canon_pr:
                pk = kp_key
                pd = pd or str(kp_val.get("project_display") or "")
                pr = str(kp_val.get("project_root") or pr)
                break

    if (not pk or pk == "project_unknown") and clean_cwd and known_projects:
        known_list: list[dict[str, Any]] = []
        for kp_key, kp_val in known_projects.items():
            if kp_key == "project_unknown":
                continue
            for kr in [kp_val.get("project_root", ""), *(kp_val.get("known_roots") or [])]:
                if kr:
                    known_list.append({
                        "project_key": kp_key,
                        "project_display": kp_val.get("project_display") or "",
                        "project_root": kr,
                        "main_root": kp_val.get("project_root") or kr,
                    })
        hit = engine.match_project_by_known_roots(clean_cwd, known_list)
        if hit and hit.get("project_key"):
            pk = str(hit["project_key"])
            pd = pd or str(hit.get("project_display") or "")
            pr = pr or str(hit.get("project_root") or "")

    if (not pk or pk == "project_unknown") and clean_cwd:
        can_fs = allow_fs and not engine.is_tcc_protected_user_path(clean_cwd)
        pinfo = engine.normalize_project_identity(clean_cwd, allow_fs=can_fs)
        if pinfo.get("project_key") and pinfo.get("project_key") != "project_unknown":
            pk = str(pinfo["project_key"])
            pd = pd or str(pinfo.get("project_display") or "")
            pr = pr or str(pinfo.get("main_root") or pinfo.get("project_root") or "")
        elif clean_cwd:
            canon_c = engine._canon_path_str(clean_cwd)
            base_name = Path(canon_c).name or canon_c
            pk = engine._project_key_for(canon_c, base_name)
            pd = pd or base_name
            pr = pr or canon_c

    if not pk:
        pk = "project_unknown"
    if not pd:
        pd = Path(clean_cwd).name if clean_cwd else "未知项目"
    if not pr and clean_cwd:
        pr = engine._canon_path_str(clean_cwd)
    return pk, pd, pr


def upsert_session_memory(
    *,
    agent: str,
    conversation_id: str | None,
    cwd: str = "",
    project_key: str = "",
    project_display: str = "",
    project_root: str = "",
    worktree_branch: str = "",
    is_worktree: bool = False,
    argv: list[str] | None = None,
    managed: bool = True,
    origin: str = "main",
    agux_member_id: str = "",
    keep_id: str = "",
    wrap_pid: int | None = None,
    started_at_ms: int | None = None,
    app: str = "",
    native_terminal_id: str = "",
    tty: str = "",
    lifecycle: str = "active",
    end_reason: str = "running",
    exit_code: int | None = None,
    note: str = "",
    allow_fs: bool = False,
    root: Path | None = None,
) -> bool:
    """新增或更新一条项目级会话记忆（幂等去重、脏检查抑制、自动继承 `cwd:<path>` 临时备注）。"""
    ag = normalize_agent_id(agent)
    cid = validate_conversation_id(conversation_id, ag)
    if not cid:
        return False

    clean_cwd = _clean_control_chars(cwd, 4096)
    proc_scope, scope_member = engine.classify_cli_process_scope("", clean_cwd, managed=managed)
    if proc_scope in ("internal_probe", "agux_test", "ephemeral_wild_tmp"):
        return False

    _, detected_member = resolve_memory_state_root(root)
    eff_member = _clean_control_chars(agux_member_id or detected_member or scope_member, 80)
    eff_origin = "agux_member" if (eff_member or proc_scope == "agux_member") else (origin if origin in ("main", "wild", "agux_member") else "main")
    safe_argv = sanitize_argv_for_memory(argv or [], ag)
    clean_app = _clean_control_chars(app, 64)
    clean_tty = _clean_control_chars(tty, 64)
    clean_keep = _clean_control_chars(keep_id, 24)
    clean_nid = _clean_control_chars(native_terminal_id, 64)
    term_label = engine.format_terminal_label(clean_app, clean_nid) if clean_app else ""

    # 尝试从 ui_config 读取备注（若存在 cwd:<path> 临时备注且 cid 尚无专属备注，顺手晋升绑定到 cid）
    resolved_note = _clean_control_chars(note, 160)
    promote_note_to_cid = False
    try:
        cfg = ui_config.peek_ui_config_readonly()
        ov_map = cfg.get("conversation_overrides") or {}
        cid_ov = ov_map.get(cid) if isinstance(ov_map, dict) else None
        cwd_ov = ov_map.get(f"cwd:{clean_cwd}") if (isinstance(ov_map, dict) and clean_cwd) else None
        if not resolved_note:
            if isinstance(cid_ov, dict) and cid_ov.get("note"):
                resolved_note = _clean_control_chars(cid_ov.get("note"), 160)
            elif isinstance(cwd_ov, dict) and cwd_ov.get("note"):
                resolved_note = _clean_control_chars(cwd_ov.get("note"), 160)
                if not (isinstance(cid_ov, dict) and cid_ov.get("note")):
                    promote_note_to_cid = True
    except Exception:
        pass

    if promote_note_to_cid and resolved_note:
        try:
            ui_config.update_ui_config_atomic(
                lambda c: c.setdefault("conversation_overrides", {}).setdefault(cid, {}).__setitem__("note", resolved_note[:60])
            )
        except Exception:
            pass

    now = time.time()
    skey = f"{ag}:{cid}"

    def _mutate(doc: dict[str, Any]) -> bool:
        projects = doc.setdefault("projects", {})
        pk, pd, pr = _resolve_project_meta_from_inputs(
            clean_cwd,
            project_key,
            project_display,
            project_root,
            allow_fs=allow_fs,
            known_projects=projects,
        )

        # 若该 (agent, cid) 之前暂存在 project_unknown 或旧移动目录，合并继承其历史置顶、计数与创建时间
        inherited: dict[str, Any] = {}
        for other_pk in list(projects.keys()):
            if other_pk == pk:
                continue
            other_sessions = (projects[other_pk].get("sessions") or {})
            if skey in other_sessions:
                if other_pk == "project_unknown" or pk != "project_unknown":
                    old_entry = other_sessions.pop(skey)
                    inherited = old_entry if isinstance(old_entry, dict) else {}
                    if not other_sessions and not projects[other_pk].get("pinned"):
                        projects.pop(other_pk, None)
                    break

        proj = projects.get(pk)
        if proj is None:
            proj = {
                "project_key": pk,
                "project_display": pd,
                "project_root": pr,
                "known_roots": [pr] if pr else [],
                "pinned": False,
                "first_seen_at": now,
                "last_active_at": now,
                "sessions": {},
            }
            projects[pk] = proj
        else:
            if pd and (not proj.get("project_display") or proj.get("project_display") == "project_unknown"):
                proj["project_display"] = pd
            if pr and not proj.get("project_root"):
                proj["project_root"] = pr
            if pr and pr not in (proj.get("known_roots") or []):
                proj.setdefault("known_roots", []).append(pr)
                proj["known_roots"] = proj["known_roots"][-16:]

        sessions = proj.setdefault("sessions", {})
        prev = sessions.get(skey) or inherited
        is_existing = skey in sessions

        eff_cwd = clean_cwd or str(prev.get("cwd") or pr or "")
        eff_argv = safe_argv if safe_argv else list(prev.get("base_argv") or [])
        eff_app = clean_app or str(prev.get("last_app") or "")
        eff_label = term_label or str(prev.get("last_terminal_label") or eff_app or "")
        eff_tty = clean_tty or str(prev.get("last_tty") or "")
        eff_keep = clean_keep or str(prev.get("last_keep_id") or "")
        eff_note = resolved_note or str(prev.get("note") or "")
        eff_wt_branch = _clean_control_chars(worktree_branch, 120) or str(prev.get("worktree_branch") or "")
        eff_is_wt = bool(is_worktree) if worktree_branch else bool(prev.get("is_worktree", False))

        # 稳态脏写抑制：已处于 active 且核心属性无变化、距上次心跳 < 120s 时，跳过写盘
        if (
            is_existing
            and lifecycle == "active"
            and prev.get("lifecycle") == "active"
            and prev.get("cwd") == eff_cwd
            and prev.get("base_argv") == eff_argv
            and prev.get("last_app") == eff_app
            and prev.get("last_keep_id") == eff_keep
            and prev.get("note") == eff_note
            and (now - float(prev.get("last_seen_at") or 0.0)) < ACTIVE_HEARTBEAT_MIN_WRITE_SEC
        ):
            return False

        # 若某实例已被 wrap 精确归档为 exited/unexpected_exit，避免稍后 cleanup_stale 用泛化原因覆盖精确原因
        eff_lifecycle = lifecycle
        eff_reason = end_reason
        eff_exit_code = exit_code if exit_code is not None else prev.get("last_exit_code")
        if (
            is_existing
            and lifecycle != "active"
            and prev.get("lifecycle") in ("exited", "unexpected_exit")
            and int(started_at_ms or 0) > 0
            and int(prev.get("last_started_at_ms") or 0) == int(started_at_ms or 0)
            and prev.get("end_reason") not in ("", "running")
            and end_reason == "sigkill_or_crash"
        ):
            return False

        entry: dict[str, Any] = {
            "memory_id": make_memory_id(pk, ag, cid),
            "project_key": pk,
            "agent": ag,
            "conversation_id": cid,
            "cwd": eff_cwd,
            "worktree_branch": eff_wt_branch,
            "is_worktree": eff_is_wt,
            "base_argv": eff_argv,
            "managed": bool(managed or prev.get("managed", False)),
            "origin": "main" if (eff_origin == "main" or prev.get("origin") == "main") else eff_origin,
            "agux_member_id": "" if (eff_origin == "main" or prev.get("origin") == "main") else eff_member,
            "last_keep_id": eff_keep,
            "last_wrap_pid": int(wrap_pid) if wrap_pid else int(prev.get("last_wrap_pid") or 0),
            "last_started_at_ms": int(started_at_ms) if started_at_ms else int(prev.get("last_started_at_ms") or 0),
            "last_app": eff_app,
            "last_terminal_label": eff_label,
            "last_tty": eff_tty,
            "lifecycle": eff_lifecycle,
            "end_reason": eff_reason,
            "last_exit_code": eff_exit_code,
            "created_at": float(prev.get("created_at") or now),
            "last_seen_at": now,
            "ended_at": (
                0.0
                if eff_lifecycle == "active"
                else float(now if prev.get("lifecycle") == "active" or not prev.get("ended_at") else prev.get("ended_at") or now)
            ),
            "last_restored_at": float(prev.get("last_restored_at") or 0.0),
            "restore_count": int(prev.get("restore_count") or 0),
            "pinned": bool(prev.get("pinned", False)),
            "note": eff_note,
        }
        if eff_lifecycle != "active":
            entry["ended_at"] = now
        sessions[skey] = entry
        proj["last_active_at"] = max(float(proj.get("last_active_at") or 0.0), now)
        return True

    wrote, _ = update_session_memory_atomic(_mutate, root=root)
    return wrote


def _entry_matches_memory_id(
    pkey: str,
    proj: dict[str, Any],
    entry: dict[str, Any],
    target_id: str,
) -> bool:
    if entry.get("memory_id") == target_id:
        return True
    e_ag = str(entry.get("agent") or "agy")
    e_cid = str(entry.get("conversation_id") or "")
    if _make_legacy_memory_id(pkey, e_ag, e_cid) == target_id:
        return True
    p_root = str(proj.get("project_root") or "")
    canon_r = engine._canon_path_str(p_root) if p_root else ""
    if canon_r:
        git_h = hashlib.sha1(f"{canon_r}/.git".encode("utf-8", errors="ignore")).hexdigest()[:8]
        suffix = pkey.split(":", 1)[1] if ":" in pkey else (Path(canon_r).name or "project")
        if _make_legacy_memory_id(f"{git_h}:{suffix}", e_ag, e_cid) == target_id:
            return True
    return False


def find_memory_entry(
    memory_id: str,
    *,
    doc: dict[str, Any] | None = None,
    root: Path | None = None,
) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    """按 `memory_id` 查找 `(project_dict, session_entry_dict)`（同时兼容旧版含 project_key 派生的 ID）。"""
    if not is_valid_memory_id(memory_id):
        return None, None
    target = memory_id.strip()
    cur_doc = doc if doc is not None else load_session_memory(readonly=False, root=root)
    for pkey, proj in (cur_doc.get("projects") or {}).items():
        for entry in (proj.get("sessions") or {}).values():
            if _entry_matches_memory_id(pkey, proj, entry, target):
                return proj, entry
    return None, None


def patch_memory_entry(
    memory_id: str,
    *,
    pinned: bool | None = None,
    note: str | None = None,
    mark_restored: bool = False,
    root: Path | None = None,
) -> tuple[bool, dict[str, Any] | None]:
    """修改单条会话记忆的置顶、备注或恢复计数（同步更新 `conversation_overrides[cid]` 备注）。"""
    if not is_valid_memory_id(memory_id):
        return False, None
    found_box: list[dict[str, Any]] = []

    def _mutate(doc: dict[str, Any]) -> bool:
        _, entry = find_memory_entry(memory_id, doc=doc)
        if entry is None:
            return False
        changed = False
        if pinned is not None and bool(entry.get("pinned")) != bool(pinned):
            entry["pinned"] = bool(pinned)
            changed = True
        if note is not None:
            clean_n = _clean_control_chars(note, 160)
            if str(entry.get("note") or "") != clean_n:
                entry["note"] = clean_n
                changed = True
        if mark_restored:
            entry["last_restored_at"] = time.time()
            entry["restore_count"] = int(entry.get("restore_count") or 0) + 1
            changed = True
        found_box.append(dict(entry))
        return changed

    _, _ = update_session_memory_atomic(_mutate, root=root)
    if not found_box:
        return False, None
    updated_entry = found_box[0]
    if note is not None:
        cid = str(updated_entry.get("conversation_id") or "")
        clean_n = _clean_control_chars(note, 160)
        if cid:
            try:
                def _sync_ov(c: dict[str, Any]) -> None:
                    ovs = c.setdefault("conversation_overrides", {})
                    if clean_n:
                        ovs.setdefault(cid, {})["note"] = clean_n[:60]
                    elif cid in ovs and isinstance(ovs[cid], dict):
                        ovs[cid].pop("note", None)
                        if not ovs[cid]:
                            ovs.pop(cid, None)

                ui_config.update_ui_config_atomic(_sync_ov)
            except Exception:
                pass
    return True, updated_entry


def set_project_pinned(project_key: str, pinned: bool, *, root: Path | None = None) -> bool:
    pk = _clean_control_chars(project_key, 200)
    if not pk:
        return False
    hit_box: list[bool] = []

    def _mutate(doc: dict[str, Any]) -> bool:
        proj = (doc.get("projects") or {}).get(pk)
        if not isinstance(proj, dict):
            return False
        hit_box.append(True)
        if bool(proj.get("pinned")) == bool(pinned):
            return False
        proj["pinned"] = bool(pinned)
        return True

    update_session_memory_atomic(_mutate, root=root)
    return bool(hit_box)


def delete_memory_entry(
    memory_id: str,
    *,
    force_unpin: bool = False,
    root: Path | None = None,
) -> tuple[bool, str, dict[str, Any] | None]:
    """移除单条会话记忆（默认保护已置顶条目，除非 force_unpin=True）。"""
    if not is_valid_memory_id(memory_id):
        return False, "invalid_id", None
    removed_box: list[dict[str, Any]] = []
    reason_box: list[str] = ["not_found"]

    def _mutate(doc: dict[str, Any]) -> bool:
        target = memory_id.strip()
        projects = doc.get("projects") or {}
        for pkey, proj in list(projects.items()):
            sessions = proj.get("sessions") or {}
            for skey, entry in list(sessions.items()):
                if _entry_matches_memory_id(pkey, proj, entry, target):
                    if entry.get("pinned") and not force_unpin:
                        reason_box[0] = "pinned_protected"
                        return False
                    removed = sessions.pop(skey)
                    removed_box.append(dict(removed))
                    reason_box[0] = "ok"
                    if not sessions and not proj.get("pinned"):
                        projects.pop(pkey, None)
                    return True
        return False

    update_session_memory_atomic(_mutate, root=root)
    if removed_box:
        return True, "ok", removed_box[0]
    return False, reason_box[0], None


def delete_memory_entries(
    memory_ids: list[str],
    *,
    force_unpin: bool = False,
    live_cids: set[tuple[str, str]] | None = None,
    root: Path | None = None,
) -> dict[str, Any]:
    """原子批量移除多条会话记忆（默认跳过当前在线会话与已置顶保护条目，force_unpin=True 时一并移除已置顶条目）。"""
    seen: set[str] = set()
    targets: list[str] = []
    invalid_ids: list[str] = []
    for raw in (memory_ids or []):
        s = str(raw or "").strip()
        if not s:
            continue
        if not is_valid_memory_id(s):
            invalid_ids.append(s)
            continue
        if s not in seen:
            seen.add(s)
            targets.append(s)
        if len(targets) >= MAX_TOTAL_SESSIONS:
            break

    if not targets:
        return {
            "deleted": 0,
            "deleted_ids": [],
            "skipped_pinned": [],
            "skipped_live": [],
            "not_found": [],
            "invalid_ids": invalid_ids,
        }

    active_set = live_cids or set()
    target_set = set(targets)
    deleted_ids: list[str] = []
    skipped_pinned: list[str] = []
    skipped_live: list[str] = []
    matched_set: set[str] = set()

    def _mutate(doc: dict[str, Any]) -> bool:
        projects = doc.get("projects") or {}
        changed = False
        for pkey, proj in list(projects.items()):
            if not isinstance(proj, dict):
                continue
            sessions = proj.get("sessions") or {}
            for skey, entry in list(sessions.items()):
                ag = normalize_agent_id(entry.get("agent") or "agy")
                cid = str(entry.get("conversation_id") or "").strip().lower()
                if not cid:
                    continue
                cand_id = make_memory_id(pkey, ag, cid)
                leg_id = _make_legacy_memory_id(pkey, ag, cid)
                hit_id = cand_id if cand_id in target_set else (leg_id if leg_id in target_set else "")
                if not hit_id:
                    continue
                matched_set.add(hit_id)
                if (ag, cid) in active_set:
                    skipped_live.append(hit_id)
                    continue
                if entry.get("pinned") and not force_unpin:
                    skipped_pinned.append(hit_id)
                    continue
                sessions.pop(skey, None)
                deleted_ids.append(hit_id)
                changed = True
            if not sessions and (force_unpin or not proj.get("pinned")):
                projects.pop(pkey, None)
                changed = True
        return changed

    update_session_memory_atomic(_mutate, root=root)
    not_found = [mid for mid in targets if mid not in matched_set]
    return {
        "deleted": len(deleted_ids),
        "deleted_ids": deleted_ids,
        "skipped_pinned": skipped_pinned,
        "skipped_live": skipped_live,
        "not_found": not_found,
        "invalid_ids": invalid_ids,
    }


def cleanup_project_memory(
    project_key: str,
    *,
    include_pinned: bool = False,
    live_cids: set[tuple[str, str]] | None = None,
    root: Path | None = None,
) -> tuple[bool, int, int]:
    """按项目清理已断开记忆（默认保留置顶会话与当前在线会话）。返回 `(found_project, deleted_count, kept_count)`。"""
    pk = _clean_control_chars(project_key, 200)
    if not pk:
        return False, 0, 0
    active_set = live_cids or set()
    stats = [False, 0, 0]

    def _mutate(doc: dict[str, Any]) -> bool:
        projects = doc.get("projects") or {}
        proj = projects.get(pk)
        if not isinstance(proj, dict):
            return False
        stats[0] = True
        sessions = proj.get("sessions") or {}
        deleted = 0
        for skey in list(sessions.keys()):
            entry = sessions[skey]
            ag = normalize_agent_id(entry.get("agent") or "agy")
            cid = str(entry.get("conversation_id") or "").lower()
            if (ag, cid) in active_set:
                continue
            if entry.get("pinned") and not include_pinned:
                continue
            sessions.pop(skey, None)
            deleted += 1
        stats[1] = deleted
        stats[2] = len(sessions)
        if not sessions and (include_pinned or not proj.get("pinned")):
            projects.pop(pk, None)
        return deleted > 0

    update_session_memory_atomic(_mutate, root=root)
    return stats[0], stats[1], stats[2]


def prune_expired_memories(
    *,
    older_than_days: int = RETENTION_DAYS_DEFAULT,
    keep_pinned: bool = True,
    dry_run: bool = True,
    live_cids: set[tuple[str, str]] | None = None,
    root: Path | None = None,
) -> dict[str, int]:
    """清理超过指定天数的历史会话记忆（支持 dry_run 预览）。"""
    days = max(1, min(3650, int(older_than_days)))
    cutoff = time.time() - days * 86400.0
    active_set = live_cids or set()
    result = {"deleted": 0, "kept": 0}

    if dry_run:
        doc = load_session_memory(readonly=True, root=root)
        for proj in (doc.get("projects") or {}).values():
            p_pin = bool(proj.get("pinned")) and keep_pinned
            for entry in (proj.get("sessions") or {}).values():
                ag = normalize_agent_id(entry.get("agent") or "agy")
                cid = str(entry.get("conversation_id") or "").lower()
                last_ts = float(entry.get("ended_at") or entry.get("last_seen_at") or 0.0)
                if (ag, cid) in active_set or (keep_pinned and (entry.get("pinned") or p_pin)):
                    result["kept"] += 1
                elif last_ts > 0 and last_ts < cutoff:
                    result["deleted"] += 1
                else:
                    result["kept"] += 1
        return result

    def _mutate(doc: dict[str, Any]) -> bool:
        projects = doc.get("projects") or {}
        deleted = 0
        kept = 0
        for pkey in list(projects.keys()):
            proj = projects[pkey]
            p_pin = bool(proj.get("pinned")) and keep_pinned
            sessions = proj.get("sessions") or {}
            for skey in list(sessions.keys()):
                entry = sessions[skey]
                ag = normalize_agent_id(entry.get("agent") or "agy")
                cid = str(entry.get("conversation_id") or "").lower()
                last_ts = float(entry.get("ended_at") or entry.get("last_seen_at") or 0.0)
                if (ag, cid) in active_set or (keep_pinned and (entry.get("pinned") or p_pin)):
                    kept += 1
                    continue
                if last_ts > 0 and last_ts < cutoff:
                    sessions.pop(skey, None)
                    deleted += 1
                else:
                    kept += 1
            if not sessions and not (keep_pinned and proj.get("pinned")):
                projects.pop(pkey, None)
        result["deleted"] = deleted
        result["kept"] = kept
        return deleted > 0

    update_session_memory_atomic(_mutate, root=root)
    return result


def build_memory_view(
    *,
    live_instances: list[dict[str, Any]] | None = None,
    unmanaged_procs: list[dict[str, Any]] | None = None,
    cfg: dict[str, Any] | None = None,
    project_filter: str = "",
    agent_filter: str = "",
    include_agux_members: bool = False,
    limit: int = 200,
    root: Path | None = None,
    shell_init_enabled: bool = True,
) -> dict[str, Any]:
    """构建实时去重后的按项目分组视图与轻量摘要（0 磁盘写、0 外部子进程调用）。

    去重规则：凡 `(agent, cid_lower)` 当前已在 `live_instances` 或 `unmanaged_procs` 中在线运行，
    自动从「可恢复断开列表」中隐藏，杜绝重影与重复拉起。
    """
    doc = load_session_memory(readonly=True, root=root)
    ui_cfg = cfg if cfg is not None else ui_config.peek_ui_config_readonly()
    _, preset_idx = ui_config.build_preset_index(ui_cfg)
    ov_map = ui_cfg.get("conversation_overrides") or {}

    live_pairs: set[tuple[str, str]] = set()
    live_count_by_proj: dict[str, int] = {}
    for inst in (live_instances or []):
        ag_i = normalize_agent_id(inst.get("agent") or "agy")
        cid_i = str(inst.get("last_conversation_id") or "").strip().lower()
        if cid_i:
            live_pairs.add((ag_i, cid_i))
        pk_i = str(inst.get("project_key") or "")
        if pk_i and pk_i != "project_unknown":
            live_count_by_proj[pk_i] = live_count_by_proj.get(pk_i, 0) + 1
    for unm in (unmanaged_procs or []):
        ag_u = normalize_agent_id(unm.get("agent") or "agy")
        cid_u = str(unm.get("conversation_id") or "").strip().lower()
        if cid_u:
            live_pairs.add((ag_u, cid_u))

    norm_ag_filter = normalize_agent_id(agent_filter) if agent_filter else ""
    now = time.time()
    recent_unexpected_window = 1800.0  # 30 分钟内意外断开计入高频提醒

    projects_out: list[dict[str, Any]] = []
    recoverable_total = 0
    unexpected_total = 0
    recent_unexpected_total = 0
    pinned_total = 0
    agux_hidden_total = 0

    for pkey, proj in (doc.get("projects") or {}).items():
        if project_filter and pkey != project_filter:
            continue
        items_out: list[dict[str, Any]] = []
        proj_agux_hidden = 0
        for entry in (proj.get("sessions") or {}).values():
            ag = normalize_agent_id(entry.get("agent") or "agy")
            if norm_ag_filter and ag != norm_ag_filter:
                continue
            cid = str(entry.get("conversation_id") or "").strip().lower()
            if not cid or (ag, cid) in live_pairs:
                continue
            if entry.get("origin") == "agux_member" and not include_agux_members:
                agux_hidden_total += 1
                proj_agux_hidden += 1
                continue

            eff_cwd = str(entry.get("cwd") or proj.get("project_root") or "")
            eff_preset, preset_src = ui_config.resolve_effective_preset(
                ui_cfg, cid, eff_cwd, preset_index=preset_idx
            )
            final_argv_v, wrap_cmd, cli_cmd = build_resume_commands(
                ag, cid, entry.get("base_argv") or [], eff_preset
            )
            has_danger_flag = any(
                f in ("--dangerously-skip-permissions", "--dangerously-bypass-approvals-and-sandbox")
                for f in final_argv_v
            )
            eff_risk = "danger" if (eff_preset.get("risk") == "danger" or has_danger_flag) else str(eff_preset.get("risk") or "safe")
            copy_cmd_base = cli_cmd if shell_init_enabled else wrap_cmd
            full_cmd = f"cd {shlex.quote(eff_cwd)} && {copy_cmd_base}" if eff_cwd else copy_cmd_base

            ov_item = ov_map.get(cid) if isinstance(ov_map, dict) else None
            live_note = (
                _clean_control_chars(ov_item.get("note"), 160)
                if isinstance(ov_item, dict) and ov_item.get("note")
                else str(entry.get("note") or "")
            )
            end_reason = str(entry.get("end_reason") or "")
            # 若记录仍停留在 running（说明进程退出时未经过 finally 且尚未执行 cleanup_stale 归档），实时视同异常断开
            if end_reason in ("", "running"):
                boot_ts = get_system_boot_time()
                seen_ts = float(entry.get("last_seen_at") or 0.0)
                end_reason = "system_reboot" if (boot_ts > 0 and 0 < seen_ts < boot_ts) else "sigkill_or_crash"
            is_unexpected = end_reason in UNEXPECTED_END_REASONS
            ended_ts = float(entry.get("ended_at") or entry.get("last_seen_at") or 0.0)
            is_recent_unexpected = is_unexpected and ended_ts > 0 and (now - ended_ts) <= recent_unexpected_window
            is_pinned = bool(entry.get("pinned", False))

            recoverable_total += 1
            if is_unexpected:
                unexpected_total += 1
            if is_recent_unexpected:
                recent_unexpected_total += 1
            if is_pinned:
                pinned_total += 1

            items_out.append({
                "memory_id": str(entry.get("memory_id") or make_memory_id(pkey, ag, cid)),
                "project_key": pkey,
                "project_display": str(proj.get("project_display") or pkey),
                "project_root": str(proj.get("project_root") or ""),
                "agent": ag,
                "conversation_id": cid,
                "cwd": eff_cwd,
                "worktree_branch": str(entry.get("worktree_branch") or ""),
                "is_worktree": bool(entry.get("is_worktree", False)),
                "origin": str(entry.get("origin") or "main"),
                "managed": bool(entry.get("managed", True)),
                "last_keep_id": str(entry.get("last_keep_id") or ""),
                "last_app": str(entry.get("last_app") or ""),
                "last_terminal_label": str(entry.get("last_terminal_label") or entry.get("last_app") or ""),
                "last_tty": str(entry.get("last_tty") or ""),
                "end_reason": end_reason,
                "is_unexpected": is_unexpected,
                "is_recent_unexpected": is_recent_unexpected,
                "last_exit_code": entry.get("last_exit_code"),
                "created_at": float(entry.get("created_at") or 0.0),
                "last_seen_at": float(entry.get("last_seen_at") or 0.0),
                "ended_at": ended_ts,
                "last_restored_at": float(entry.get("last_restored_at") or 0.0),
                "restore_count": int(entry.get("restore_count") or 0),
                "pinned": is_pinned,
                "note": live_note,
                "effective_preset_id": str(eff_preset.get("id") or ""),
                "effective_preset_name": str(eff_preset.get("name") or ""),
                "effective_preset_risk": eff_risk,
                "preset_source": preset_src,
                "wrap_resume_command": wrap_cmd,
                "cli_resume_command": cli_cmd,
                "full_resume_command": full_cmd,
            })

        if not items_out and not proj.get("pinned"):
            continue

        items_out.sort(
            key=lambda x: (
                1 if x["pinned"] else 0,
                1 if x["is_recent_unexpected"] else 0,
                float(x["ended_at"] or x["last_seen_at"] or 0.0),
            ),
            reverse=True,
        )
        latest_item_ts = max((float(x["ended_at"] or x["last_seen_at"] or 0.0) for x in items_out), default=float(proj.get("last_active_at") or 0.0))
        projects_out.append({
            "project_key": pkey,
            "project_display": str(proj.get("project_display") or pkey),
            "project_root": str(proj.get("project_root") or ""),
            "pinned": bool(proj.get("pinned", False)),
            "live_count": live_count_by_proj.get(pkey, 0),
            "recoverable_count": len(items_out),
            "unexpected_count": sum(1 for x in items_out if x["is_unexpected"]),
            "recent_unexpected_count": sum(1 for x in items_out if x["is_recent_unexpected"]),
            "agux_member_hidden_count": proj_agux_hidden,
            "last_active_at": latest_item_ts,
            "items": items_out,
        })

    projects_out.sort(
        key=lambda p: (
            1 if p["pinned"] else 0,
            1 if p["live_count"] > 0 else 0,
            1 if p["recent_unexpected_count"] > 0 else 0,
            float(p["last_active_at"] or 0.0),
        ),
        reverse=True,
    )

    # 全局条数裁剪（按项目顺序保留最多 limit 条，不截断顶层计数摘要）
    if limit > 0 and recoverable_total > limit:
        rem = limit
        trimmed_projects: list[dict[str, Any]] = []
        for proj in projects_out:
            if rem <= 0:
                if proj["pinned"]:
                    proj_copy = dict(proj, items=[])
                    trimmed_projects.append(proj_copy)
                continue
            slice_items = proj["items"][:rem]
            rem -= len(slice_items)
            trimmed_projects.append(dict(proj, items=slice_items))
        projects_out = trimmed_projects

    summary = {
        "version": int(doc.get("version") or 1),
        "updated_at": float(doc.get("updated_at") or 0.0),
        "project_count": sum(1 for p in projects_out if p["recoverable_count"] > 0),
        "recoverable_count": recoverable_total,
        "unexpected_count": unexpected_total,
        "recent_unexpected_count": recent_unexpected_total,
        "pinned_count": pinned_total,
        "agux_member_hidden_count": agux_hidden_total,
    }
    return {
        "ok": True,
        "version": summary["version"],
        "summary": summary,
        "projects": projects_out,
    }


def build_memory_summary(
    *,
    live_instances: list[dict[str, Any]] | None = None,
    unmanaged_procs: list[dict[str, Any]] | None = None,
    include_agux_members: bool = False,
    root: Path | None = None,
) -> dict[str, Any]:
    """超轻量摘要计算（零命令拼接、零预设遍历、零磁盘写），专供 `/api/status` 与 MCP 计数高频读取。"""
    doc = load_session_memory(readonly=True, root=root)
    projects = doc.get("projects") or {}
    if not projects:
        return {
            "version": int(doc.get("version") or 1),
            "project_count": 0,
            "recoverable_count": 0,
            "unexpected_count": 0,
            "recent_unexpected_count": 0,
            "pinned_count": 0,
        }

    live_pairs: set[tuple[str, str]] = set()
    for inst in (live_instances or []):
        cid_i = str(inst.get("last_conversation_id") or "").strip().lower()
        if cid_i:
            live_pairs.add((normalize_agent_id(inst.get("agent") or "agy"), cid_i))
    for unm in (unmanaged_procs or []):
        cid_u = str(unm.get("conversation_id") or "").strip().lower()
        if cid_u:
            live_pairs.add((normalize_agent_id(unm.get("agent") or "agy"), cid_u))

    now = time.time()
    boot_ts: float | None = None
    proj_count = 0
    rec_count = 0
    unexp_count = 0
    recent_unexp = 0
    pin_count = 0
    for proj in projects.values():
        proj_has_rec = False
        for entry in (proj.get("sessions") or {}).values():
            if entry.get("origin") == "agux_member" and not include_agux_members:
                continue
            ag = normalize_agent_id(entry.get("agent") or "agy")
            cid = str(entry.get("conversation_id") or "").strip().lower()
            if not cid or (ag, cid) in live_pairs:
                continue
            proj_has_rec = True
            rec_count += 1
            if entry.get("pinned"):
                pin_count += 1
            reason = str(entry.get("end_reason") or "")
            if reason in ("", "running"):
                if boot_ts is None:
                    boot_ts = get_system_boot_time()
                seen_ts = float(entry.get("last_seen_at") or 0.0)
                reason = "system_reboot" if (boot_ts > 0 and 0 < seen_ts < boot_ts) else "sigkill_or_crash"
            if reason in UNEXPECTED_END_REASONS:
                unexp_count += 1
                ended_ts = float(entry.get("ended_at") or entry.get("last_seen_at") or 0.0)
                if ended_ts > 0 and (now - ended_ts) <= 1800.0:
                    recent_unexp += 1
        if proj_has_rec:
            proj_count += 1
    return {
        "version": int(doc.get("version") or 1),
        "project_count": proj_count,
        "recoverable_count": rec_count,
        "unexpected_count": unexp_count,
        "recent_unexpected_count": recent_unexp,
        "pinned_count": pin_count,
    }
