#!/usr/bin/env python3
"""把本机的 agy-keep 旧命名一次性切到 shellkeep（零第三方依赖，仅 macOS / APFS）。

用法：
  --selftest [--tmp-base DIR]         在临时目录里真实演练切流与回滚，不碰任何真实数据
  --dry-run  [--app-bundle APP]       只核验并列出计划，零写入
  --execute  [--app-bundle APP]       核验、备份、切流、事后核对；中途失败自动回滚
  --rollback BACKUP_DIR               按备份回滚

零空窗的做法：先建一个占位软链 `shellkeep -> shellkeep`，再用 RENAME_SWAP 与旧目录原子互换。
互换后新名是原来的实目录，旧名是指向 `shellkeep` 的相对软链，运行中的终端继续用旧路径也不会断。
"""

from __future__ import annotations

import argparse
from contextlib import contextmanager
import copy
import ctypes
from dataclasses import dataclass, field
import errno
import fcntl
import hashlib
import json
import os
from pathlib import Path
import plistlib
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time
import tomllib
from typing import Any, Callable, Iterable

# 演练与 --dry-run 要求零写入，不能在源码目录留下 __pycache__
sys.dont_write_bytecode = True
REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import agy_keep  # noqa: E402
from core import engine, session_memory  # noqa: E402
from core.adapters.claude import _encode_claude_project_dir  # noqa: E402
from core.state_paths import LEGACY_STATE_RELPATH, NEW_STATE_RELPATH, STATE_DIR_ENV_KEYS, first_env, same_physical  # noqa: E402

MANIFEST_SCHEMA = "shellkeep.migration.v1"
BACKUP_PREFIX = "shellkeep-migration-backup-"
MAX_BACKUPS = 4
APP_BUNDLE_ID = "dev.shellkeep.menubar"
RENAME_SWAP = 0x00000002
OWN_ENV_PREFIXES = ("SHELLKEEP_", "AGY_KEEP_", "AGY_SWITCH_")


class MigrationError(Exception):
    """可直接展示给用户的失败原因。"""


def say(message: str = "") -> None:
    print(message, flush=True)


# ---------- 路径布局 ----------
@dataclass(frozen=True)
class Layout:
    """全部路径都由 home 推导，自测时换成临时 home 即可走同一套代码。"""

    home: Path
    installed_app: Path = Path("/Applications/ShellKeep.app")
    verify_codesign: bool = True
    projects_dir_override: Path | None = None

    @property
    def old_state(self) -> Path:
        return self.home / LEGACY_STATE_RELPATH

    @property
    def new_state(self) -> Path:
        return self.home / NEW_STATE_RELPATH

    @property
    def projects_dir(self) -> Path:
        if self.projects_dir_override is not None:
            return self.projects_dir_override
        env_p = os.environ.get("SHELLKEEP_PROJECTS_DIR", "").strip()
        if env_p:
            return Path(env_p).expanduser()
        script_parent = Path(__file__).resolve().parents[2]
        try:
            script_parent.relative_to(self.home)
            return script_parent
        except ValueError:
            return self.home / "Projects"

    @property
    def old_project(self) -> Path:
        return self.projects_dir / "agy-keep"

    @property
    def new_project(self) -> Path:
        return self.projects_dir / "shellkeep"

    @property
    def bin_dir(self) -> Path:
        return self.home / ".local/bin"

    @property
    def bin_target(self) -> Path:
        return self.new_project / "agy_keep.py"

    @property
    def zshrc(self) -> Path:
        return self.home / ".zshrc"

    @property
    def claude_json(self) -> Path:
        return self.home / ".claude.json"

    @property
    def codex_toml(self) -> Path:
        return self.home / ".codex/config.toml"

    @property
    def gemini_settings(self) -> Path:
        return self.home / ".gemini/antigravity-cli/settings.json"

    @property
    def old_claude_history(self) -> Path:
        return self.home / ".claude/projects" / _encode_claude_project_dir(str(self.old_project))

    @property
    def new_claude_history(self) -> Path:
        return self.home / ".claude/projects" / _encode_claude_project_dir(str(self.new_project))

    @property
    def backup_parent(self) -> Path:
        return self.home / ".local/state"


# ---------- 系统探测 ----------
class SystemProbe:
    """查询运行中的进程；查询失败一律抛错，由前置核验按「不通过」处理，不能当成没有进程。"""

    def app_pids(self) -> list[int]:
        proc = subprocess.run(
            ["/bin/ps", "-axo", "pid=,command="], capture_output=True, text=True, timeout=15, check=False, stdin=subprocess.DEVNULL
        )
        if proc.returncode != 0 or not proc.stdout.strip():
            raise MigrationError("无法读取进程列表")
        pids: list[int] = []
        for line in proc.stdout.splitlines():
            pid_text, _, command = line.strip().partition(" ")
            if pid_text.isdigit() and re.match(r"\S.*?/ShellKeep\.app/Contents/MacOS/ShellKeep(?:\s|$)", command.strip()):
                pids.append(int(pid_text))
        return pids

    def processes_inside(self, roots: Iterable[Path]) -> list[tuple[int, str, str]]:
        """返回工作目录位于 roots 内的进程 (pid, 命令名, 工作目录)，不含本进程。"""
        proc = subprocess.run(
            ["/usr/sbin/lsof", "-w", "-n", "-P", "-a", "-u", str(os.getuid()), "-d", "cwd", "-Fpcn"],
            capture_output=True, text=True, errors="replace", timeout=60, check=False, stdin=subprocess.DEVNULL,
        )
        if proc.returncode != 0 or not proc.stdout.strip():
            raise MigrationError(f"无法读取各进程的工作目录（lsof 退出码 {proc.returncode}）")
        root_list = list(roots)
        found: list[tuple[int, str, str]] = []
        pid, command = 0, ""
        for line in proc.stdout.splitlines():
            tag, value = line[:1], line[1:]
            if tag == "p":
                pid, command = int(value), ""
            elif tag == "c":
                command = value
            elif tag == "n" and pid != os.getpid() and any(is_inside(value, root) for root in root_list):
                found.append((pid, command, value))
        return found


def is_inside(path: Path | str, root: Path) -> bool:
    """macOS 文件系统默认不区分大小写，按真实路径小写比较，避免 desktop/Desktop 写法绕过。"""
    real_path = os.path.realpath(path).casefold()
    real_root = os.path.realpath(root).casefold()
    return real_path == real_root or real_path.startswith(real_root + os.sep)


# ---------- 原子文件操作 ----------
def rename_swap(first: Path, second: Path) -> None:
    """renamex_np(RENAME_SWAP)：内核一步交换两个目录项，两个名字始终都存在。"""
    libc = ctypes.CDLL(None, use_errno=True)
    func = libc.renamex_np
    func.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint]
    func.restype = ctypes.c_int
    if func(os.fsencode(first), os.fsencode(second), RENAME_SWAP) != 0:
        code = ctypes.get_errno()
        raise OSError(code, f"原子互换失败：{os.strerror(code)}", str(first), None, str(second))


def pair_status(old: Path, new: Path) -> str:
    """pending=待迁移；done=已迁移；missing=旧目录不存在；conflict=新路径被占用。"""
    if new.is_symlink():
        # 自指占位（上次中断留下）或回滚后保留的反向兼容软链，都可以安全继续
        if os.readlink(new) in (new.name, old.name) and old.is_dir() and not old.is_symlink():
            return "pending"
        return "conflict"
    if new.is_dir():
        return "done" if old.is_symlink() and same_physical(old, new) else "conflict"
    if os.path.lexists(new):
        return "conflict"
    return "pending" if old.is_dir() and not old.is_symlink() else "missing"


def swap_to_new_name(old: Path, new: Path) -> None:
    if pair_status(old, new) == "done":
        return
    if pair_status(old, new) != "pending":
        raise MigrationError(f"无法迁移 {old} → {new}：路径状态已变化")
    agy_keep.replace_symlink_atomic(new.name, new)
    try:
        rename_swap(old, new)
    except OSError:
        if new.is_symlink():
            new.unlink()
        raise
    if pair_status(old, new) != "done" or os.readlink(old) != new.name:
        raise MigrationError(f"互换后状态不符合预期：{old}")


def swap_to_old_name(old: Path, new: Path, *, keep_alias: bool) -> None:
    """回滚互换。keep_alias：切流后启动的终端仍在用新路径，需留一条反向软链，否则它们会另建出第二份目录。

    只有正向切流是零空窗。反向互换时，正沿旧软链解析路径的进程可能在微秒级窗口内遇到自指软链而失败一次，
    软链内容会随互换换位，这一点无法避免，所以回滚前要求 App 已退出、没有进行中的切号。
    """
    if pair_status(old, new) == "done":
        rename_swap(old, new)
    if new.is_symlink() and old.is_dir() and not old.is_symlink():
        if keep_alias:
            agy_keep.replace_symlink_atomic(old.name, new)
        else:
            new.unlink()


def write_atomic(path: Path, data: bytes, mode: int) -> None:
    tmp_path = path.with_name(f".{path.name}.{os.getpid()}.{time.time_ns()}.tmp")
    fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            os.fchmod(handle.fileno(), mode)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, path)
    finally:
        tmp_path.unlink(missing_ok=True)


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def rewrite_file(path: Path, transform: Callable[[str], str], on_original: Callable[[bytes], None]) -> str:
    """乐观并发改写：先落盘并 fsync 临时文件，再在 os.replace 前一瞬二次核对 stat 与原文，
    将并发窗口压缩到单次 rename 级别。返回新内容哈希，无需改动返回空串。

    写到软链的真实目标上，避免把用户 dotfiles 仓库里的软链替换成普通文件。
    """
    real_path = path.resolve()
    for _ in range(8):
        st_before = real_path.stat()
        original = real_path.read_bytes()
        updated = transform(original.decode("utf-8")).encode("utf-8")
        if updated == original:
            return ""
        on_original(original)
        tmp_path = real_path.with_name(f".{real_path.name}.{os.getpid()}.{time.time_ns()}.tmp")
        fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(updated)
                os.fchmod(handle.fileno(), stat.S_IMODE(st_before.st_mode))
                handle.flush()
                os.fsync(handle.fileno())
            st_check = real_path.stat()
            if (st_check.st_ino, st_check.st_mtime_ns, st_check.st_size) != (st_before.st_ino, st_before.st_mtime_ns, st_before.st_size) or real_path.read_bytes() != original:
                tmp_path.unlink(missing_ok=True)
                time.sleep(0.05)
                continue
            os.replace(tmp_path, real_path)
            return sha256(updated)
        finally:
            tmp_path.unlink(missing_ok=True)
    raise MigrationError(f"{path} 正被其他程序频繁改写，请稍后重试")


# ---------- 配置改写（纯函数：输入原文，输出新文） ----------
def remap_path(value: Any, old: Path, new: Path) -> str | None:
    """仅当 value 恰为旧路径或其子路径时返回对应新路径，`agy-keep-backup` 这类同前缀目录不会误伤。"""
    if not isinstance(value, str):
        return None
    for prefix in ("", "file://"):
        base = f"{prefix}{old}"
        if value == base or value.startswith(base + "/"):
            return f"{prefix}{new}{value[len(base):]}"
    return None


def _dump_json_like(data: Any, original: str) -> str:
    compact = "\n" not in original.strip()
    options: dict[str, Any] = {"separators": (",", ":")} if compact else {"indent": 2}
    text = json.dumps(data, ensure_ascii=False, **options)
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        text = json.dumps(data, ensure_ascii=True, **options)
    return text + ("\n" if original.endswith("\n") else "")


def _is_superset(before: Any, after: Any) -> bool:
    """核对改写只增不减：原有键值全部保留，原有列表元素保持原顺序。"""
    if isinstance(before, dict):
        return isinstance(after, dict) and all(key in after and _is_superset(val, after[key]) for key, val in before.items())
    if isinstance(before, list):
        if not isinstance(after, list):
            return False
        remaining = iter(after)
        return all(any(_is_superset(item, candidate) for candidate in remaining) for item in before)
    return type(before) is type(after) and before == after


def _add_dict_keys(mapping: dict[str, Any], old: Path, new: Path) -> None:
    for key in list(mapping):
        new_key = remap_path(key, old, new)
        if new_key and new_key not in mapping:
            mapping[new_key] = copy.deepcopy(mapping[key])


def _add_list_items(items: list[Any], old: Path, new: Path) -> None:
    for item in list(items):
        new_item = remap_path(item, old, new)
        if new_item and new_item not in items:
            items.insert(items.index(item) + 1, new_item)


def _finish_json(before: Any, after: Any, original: str) -> str:
    if after == before:
        return original
    if not _is_superset(before, after):
        raise MigrationError("配置改写结果丢失了原有条目，已放弃")
    return _dump_json_like(after, original)


def transform_claude_json(text: str, old: Path, new: Path) -> str:
    before = json.loads(text)
    after = copy.deepcopy(before)
    if isinstance(after, dict):
        if isinstance(after.get("projects"), dict):
            _add_dict_keys(after["projects"], old, new)
        repo_paths = after.get("githubRepoPaths")
        if isinstance(repo_paths, dict):
            for paths in repo_paths.values():
                if isinstance(paths, list):
                    _add_list_items(paths, old, new)
    return _finish_json(before, after, text)


# 命令参数里的路径多加一个会改变命令含义，不能当成「信任目录列表」处理；只扩展已确认的工作区列表键
_COMMAND_KEYS = frozenset({"args", "argv", "command", "commands"})
_GEMINI_WORKSPACE_LIST_KEYS = frozenset({
    "trustedWorkspaces", "trustedFolders", "workspaces", "workspaceFolders", "projects", "allowedDirectories",
})


def _looks_like_path(value: Any) -> bool:
    return isinstance(value, str) and value.startswith(("/", "~", "file://"))


def transform_gemini_settings(text: str, old: Path, new: Path) -> str:
    """只扩展「以旧项目路径为键的字典」和已确认的工作区路径列表键，避免误改未知字段语义。"""
    before = json.loads(text)
    after = copy.deepcopy(before)

    def walk(node: Any, parent_key: str = "") -> None:
        if isinstance(node, dict):
            for key, child in list(node.items()):
                if key not in _COMMAND_KEYS:
                    walk(child, key)
            _add_dict_keys(node, old, new)
        elif isinstance(node, list):
            for child in node:
                walk(child, parent_key)
            if parent_key in _GEMINI_WORKSPACE_LIST_KEYS and node and all(_looks_like_path(item) for item in node):
                _add_list_items(node, old, new)

    walk(after)
    return _finish_json(before, after, text)


def transform_codex_toml(text: str, old: Path, new: Path) -> str:
    """标准库只能读 TOML 不能写，所以在文末追加新表，再整体解析核对「原内容 + 新条目」完全一致。"""
    before = tomllib.loads(text)
    projects = before.get("projects")
    if not isinstance(projects, dict):
        return text
    expected = copy.deepcopy(before)
    _add_dict_keys(expected["projects"], old, new)
    added = [key for key in expected["projects"] if key not in projects]
    if not added:
        return text
    blocks: list[str] = []
    for key in added:
        if not isinstance(expected["projects"][key], dict):
            raise MigrationError(f"Codex 配置里 {key} 的写法无法识别")
        lines = [f"[projects.{json.dumps(key, ensure_ascii=False)}]"]
        for name, value in expected["projects"][key].items():
            if not isinstance(value, (str, bool, int)):
                raise MigrationError(f"Codex 配置里 {key} 含有无法自动复制的字段 {name}")
            lines.append(f"{json.dumps(name, ensure_ascii=False)} = {json.dumps(value, ensure_ascii=False)}")
        blocks.append("\n".join(lines) + "\n")
    updated = text + ("" if text.endswith("\n") else "\n") + "\n" + "\n".join(blocks)
    try:
        parsed = tomllib.loads(updated)
    except tomllib.TOMLDecodeError as exc:
        raise MigrationError(f"Codex 配置写法特殊，无法安全追加新条目：{exc}") from exc
    if parsed != expected:
        raise MigrationError("Codex 配置追加后内容与预期不一致，已放弃")
    return updated


def transform_zshrc(text: str) -> str:
    return re.sub(r"(?<![\w-])agy-keep(\s+)shell-init(?![\w-])", r"shellkeep\1shell-init", text)


def revert_zshrc(text: str, changed_lines: list[list[Any]] | None = None) -> str:
    """仅精准还原本次切流替换过的行（优先按原行号精确回退，绝不误伤迁移前原有的 shellkeep shell-init 行）。"""
    if not changed_lines:
        return text
    lines = text.splitlines(keepends=True)
    for item in changed_lines:
        if len(item) == 3:
            line_idx, old_ln, new_ln = int(item[0]), str(item[1]), str(item[2])
            if 0 <= line_idx < len(lines) and lines[line_idx] == new_ln:
                lines[line_idx] = old_ln
                continue
        else:
            old_ln, new_ln = str(item[0]), str(item[1])
        for idx, line in enumerate(lines):
            if line == new_ln:
                lines[idx] = old_ln
                break
    return "".join(lines)


def config_jobs(layout: Layout) -> list[tuple[str, Path, Callable[[str], str]]]:
    old, new = layout.old_project, layout.new_project
    return [
        ("zshrc", layout.zshrc, transform_zshrc),
        ("claude.json", layout.claude_json, lambda text: transform_claude_json(text, old, new)),
        ("codex-config.toml", layout.codex_toml, lambda text: transform_codex_toml(text, old, new)),
        ("gemini-settings.json", layout.gemini_settings, lambda text: transform_gemini_settings(text, old, new)),
    ]


# ---------- 会话记忆迁移 ----------
def _merge_project(target: dict[str, Any], incoming: dict[str, Any]) -> None:
    target["pinned"] = bool(target.get("pinned") or incoming.get("pinned"))
    for root in incoming.get("known_roots") or []:
        if root not in target.setdefault("known_roots", []):
            target["known_roots"].append(root)
    target["known_roots"] = target["known_roots"][:16]
    first_seen = [float(p.get("first_seen_at") or 0.0) for p in (target, incoming)]
    target["first_seen_at"] = min((ts for ts in first_seen if ts > 0), default=0.0)
    target["last_active_at"] = max(float(p.get("last_active_at") or 0.0) for p in (target, incoming))
    sessions = target.setdefault("sessions", {})
    for key, entry in (incoming.get("sessions") or {}).items():
        existing = sessions.get(key)
        if existing is None:
            sessions[key] = entry
            continue
        newer, older = sorted((existing, entry), key=lambda s: float(s.get("last_seen_at") or 0.0), reverse=True)
        merged = dict(newer)
        merged["pinned"] = bool(newer.get("pinned") or older.get("pinned"))
        merged["note"] = newer.get("note") or older.get("note") or ""
        merged["restore_count"] = max(int(newer.get("restore_count") or 0), int(older.get("restore_count") or 0))
        sessions[key] = merged


def remap_session_doc(doc: dict[str, Any], old: Path, new: Path) -> bool:
    """把记忆文档里旧项目路径改到新路径并重算 project_key；memory_id、置顶、备注、恢复次数都不动。"""
    changed = False
    projects: dict[str, dict[str, Any]] = doc.get("projects") or {}
    for old_key in list(projects):
        project = projects[old_key]
        new_key = old_key
        new_root = remap_path(project.get("project_root"), old, new)
        if new_root:
            changed = True
            display = str(project.get("project_display") or "")
            if display == old.name:
                display = new.name
            project["project_root"] = new_root
            project["project_display"] = display
            if old_key != "project_unknown":
                new_key = engine._project_key_for(engine._canon_path_str(new_root), display)
            project["project_key"] = new_key

        roots: list[str] = []
        for root in project.get("known_roots") or []:
            # 新路径排前；旧路径留作别名，兼容软链下按旧路径登记的终端仍能归到同一项目
            for candidate in (remap_path(root, old, new), root):
                if candidate and candidate not in roots:
                    roots.append(candidate)
        if roots != list(project.get("known_roots") or []):
            changed = True
            project["known_roots"] = roots[:16]

        for entry in (project.get("sessions") or {}).values():
            entry["project_key"] = new_key
            new_cwd = remap_path(entry.get("cwd"), old, new)
            if new_cwd:
                entry["cwd"] = new_cwd
                changed = True
            argv = entry.get("base_argv")
            if isinstance(argv, list):
                entry["base_argv"] = [remap_path(token, old, new) or token for token in argv]
                changed = changed or entry["base_argv"] != argv

        if new_key != old_key:
            projects.pop(old_key)
            if new_key in projects:
                _merge_project(projects[new_key], project)
            else:
                projects[new_key] = project
    return changed


def _session_keys(doc: dict[str, Any]) -> set[str]:
    return {key for project in (doc.get("projects") or {}).values() for key in (project.get("sessions") or {})}


def update_memory(state_dir: Path, mutate: Callable[[dict[str, Any]], bool]) -> int:
    """经 update_session_memory_atomic(prune=False) 改写：迁移与回滚期间绝不附带裁剪过期会话。"""
    called = False

    def guarded(doc: dict[str, Any]) -> bool:
        nonlocal called
        called = True
        return mutate(doc)

    _, latest = session_memory.update_session_memory_atomic(guarded, root=state_dir, timeout_sec=10.0, prune=False)
    if not called:
        raise MigrationError("会话记忆文件被占用或不允许写入，未能更新")
    return int(latest.get("version") or 0)


def migrate_memory(state_dir: Path, old: Path, new: Path) -> int:
    memory_file = state_dir / "session_memory.json"
    raw_doc = json.loads(memory_file.read_text(encoding="utf-8"))
    raw_has_sessions = bool(_session_keys(session_memory._normalize_loaded_doc(raw_doc)))

    def mutate(doc: dict[str, Any]) -> bool:
        before = _session_keys(doc)
        if raw_has_sessions and not before:
            # 读取端遇到超限或损坏会返回空文档，此时落盘等于清空用户数据
            raise MigrationError("会话记忆读取结果为空，为防止清空数据已停止")
        changed = remap_session_doc(doc, old, new)
        if _session_keys(doc) != before:
            raise MigrationError("会话记忆迁移前后条目不一致，已停止")
        return changed

    return update_memory(state_dir, mutate)


# ---------- 前置核验 ----------
@dataclass
class Gate:
    name: str
    ok: bool
    detail: str = ""


@dataclass
class Preflight:
    gates: list[Gate] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    plan: list[str] = field(default_factory=list)
    wraps: list[dict[str, int]] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return all(gate.ok for gate in self.gates)

    def add(self, name: str, ok: bool, detail: str = "") -> None:
        self.gates.append(Gate(name, ok, detail))

    def run(self, name: str, check: Callable[[], str]) -> None:
        """check 返回空串为通过，返回文字为未通过原因；探测本身出错也按未通过处理。"""
        try:
            problem = check()
        except (MigrationError, OSError, ValueError, subprocess.SubprocessError) as exc:
            problem = f"核验失败：{exc}"
        self.add(name, not problem, problem)


def active_state_dir(layout: Layout) -> Path:
    return layout.new_state if pair_status(layout.old_state, layout.new_state) == "done" else layout.old_state


def check_switch_idle(state_dir: Path) -> str:
    busy: list[str] = []
    for path in [*state_dir.glob("switch*.json"), *state_dir.glob("agux-members/*/switch*.json")]:
        data = json.loads(path.read_text(encoding="utf-8"))
        state_name = data.get("state") if isinstance(data, dict) else None
        if state_name != "idle":
            busy.append(f"{path.relative_to(state_dir)}={state_name}")
    return f"有切号正在进行：{'、'.join(busy)}" if busy else ""


def collect_live_wraps(state_dir: Path) -> list[dict[str, int]]:
    wraps: dict[int, dict[str, int]] = {}
    for path in [*state_dir.glob("instances/*.json"), *state_dir.glob("agux-members/*/instances/*.json")]:
        pid = int(engine.read_json(path).get("wrap_pid") or 0)
        if pid > 1 and engine.is_pid_alive(pid):
            wraps[pid] = {"pid": pid, "start_ms": engine.get_kernel_proc_start_ms(pid)}
    return [wraps[pid] for pid in sorted(wraps)]


def _check_location(layout: Layout) -> str:
    places = {"当前目录": os.getcwd(), "终端 PWD": os.environ.get("PWD") or os.getcwd(), "脚本自身": str(Path(__file__).resolve())}
    bad = [name for name, path in places.items() if is_inside(path, layout.old_project) or is_inside(path, layout.new_project)]
    if not bad:
        return ""
    return f"{'、'.join(bad)}位于将被改名的项目目录内。请先 cd ~，并从另一份代码副本运行本脚本"


def _check_ui_server(state_dir: Path) -> str:
    lock_file = state_dir / "ui.server.lock"
    if not lock_file.is_file():
        return ""
    # 只读打开并立即释放，不改动锁文件内容
    fd = os.open(lock_file, os.O_RDONLY)
    try:
        fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
    except OSError:
        return "本地控制台服务仍在运行，请先退出 ShellKeep.app 或停止 shellkeep ui"
    finally:
        os.close(fd)
    return ""


def add_runtime_gates(result: Preflight, layout: Layout, probe: SystemProbe) -> None:
    """切流与回滚共用的「此刻可以动手」核验。"""
    state_dir = active_state_dir(layout)

    def app_exited() -> str:
        pids = probe.app_pids()
        return f"ShellKeep.app 仍在运行（PID {pids}），请先退出" if pids else ""

    def project_unused() -> str:
        users = probe.processes_inside([layout.old_project, layout.new_project])
        listing = "；".join(f"PID {pid} {command}（{cwd}）" for pid, command, cwd in users[:8])
        return f"有程序停留在项目目录：{listing}" if users else ""

    result.run("脚本不在项目目录内运行", lambda: _check_location(layout))
    result.run("ShellKeep.app 已退出", app_exited)
    result.run("本地控制台服务已停止", lambda: _check_ui_server(state_dir))
    result.run("没有终端停留在项目目录", project_unused)
    result.run("没有进行中的切号", lambda: check_switch_idle(state_dir))


def _check_pair(old: Path, new: Path, *, optional: bool = False) -> str:
    status = pair_status(old, new)
    if status == "conflict":
        return f"{new} 已存在且不是本脚本的迁移结果，请先人工核对"
    if status == "missing" and not optional:
        return f"找不到 {old}"
    return ""


def _check_app_bundle(layout: Layout, bundle: Path) -> str:
    plist_path = bundle / "Contents/Info.plist"
    if bundle.is_symlink() or not plist_path.is_file():
        return f"{bundle} 不是有效的 App"
    with plist_path.open("rb") as handle:
        if plistlib.load(handle).get("CFBundleIdentifier") != APP_BUNDLE_ID:
            return f"{bundle} 不是 ShellKeep"
    if not (bundle / "Contents/Resources/runtime/core/state_paths.py").is_file():
        return "App 内置的运行时是旧版，请用本版代码重新构建"
    if same_physical(bundle, layout.installed_app):
        return "指定的 App 就是当前已安装的那一份"
    if layout.verify_codesign:
        proc = subprocess.run(
            ["/usr/bin/codesign", "--verify", "--deep", "--strict", str(bundle)],
            capture_output=True, text=True, timeout=120, check=False, stdin=subprocess.DEVNULL,
        )
        if proc.returncode != 0:
            return "App 签名校验未通过"
    return ""


def _memory_needs_update(layout: Layout, state_dir: Path) -> bool:
    memory_file = state_dir / "session_memory.json"
    if not memory_file.is_file():
        return False
    if memory_file.is_symlink() or memory_file.stat().st_size > session_memory.MAX_MEMORY_FILE_BYTES:
        raise MigrationError("会话记忆文件是软链或超过大小上限")
    doc = session_memory._normalize_loaded_doc(json.loads(memory_file.read_text(encoding="utf-8")))
    return remap_session_doc(doc, layout.old_project, layout.new_project)


def preflight(layout: Layout, probe: SystemProbe, app_bundle: Path | None) -> Preflight:
    result = Preflight()
    add_runtime_gates(result, layout, probe)
    pairs = [
        ("状态目录", layout.old_state, layout.new_state, False),
        ("项目目录", layout.old_project, layout.new_project, False),
        ("Claude 历史目录", layout.old_claude_history, layout.new_claude_history, True),
    ]
    for label, old, new, optional in pairs:
        result.run(f"{label}可以迁移", lambda old=old, new=new, optional=optional: _check_pair(old, new, optional=optional))
        if pair_status(old, new) == "pending":
            result.plan.append(f"原子互换{label}：{old} → {new}，旧名变为相对软链")

    state_dir = active_state_dir(layout)

    def memory_ready() -> str:
        if _memory_needs_update(layout, state_dir):
            result.plan.append("更新会话记忆 session_memory.json 里的项目路径和项目标识")
        return ""

    result.run("会话记忆可以读取", memory_ready)

    def bins_ready() -> str:
        blocked: list[str] = []
        for name in agy_keep.COMMAND_NAMES:
            link = layout.bin_dir / name
            if os.path.lexists(link) and not link.is_symlink():
                blocked.append(name)
            elif not link.is_symlink() or os.readlink(link) != str(layout.bin_target):
                result.plan.append(f"命令链接 {link} → {layout.bin_target}")
        return f"这些命令不是软链，不能自动替换：{'、'.join(blocked)}" if blocked else ""

    result.run("6 个命令链接可以重指", bins_ready)

    for label, path, transform in config_jobs(layout):
        def config_ready(label: str = label, path: Path = path, transform: Callable[[str], str] = transform) -> str:
            if path.is_file():
                text = path.read_text(encoding="utf-8")
                if transform(text) != text:
                    how = "改用 shellkeep shell-init" if label == "zshrc" else "增加新路径条目，保留旧条目"
                    result.plan.append(f"{path}：{how}")
            return ""

        result.run(f"{path.name} 可以安全改写", config_ready)

    if app_bundle is not None:
        result.run("待安装的 App 有效", lambda: _check_app_bundle(layout, app_bundle))
        result.plan.append(f"备份并替换 {layout.installed_app} ← {app_bundle}")

    def backup_room() -> str:
        existing = sorted(layout.backup_parent.glob(f"{BACKUP_PREFIX}*"))
        return f"切流备份已有 {len(existing)} 份（上限 {MAX_BACKUPS}），请人工清理后再执行" if len(existing) >= MAX_BACKUPS else ""

    result.run("备份数量未到上限", backup_room)
    result.wraps = collect_live_wraps(state_dir) if state_dir.is_dir() else []

    if first_env(STATE_DIR_ENV_KEYS):
        result.notes.append("当前终端用环境变量指定了状态目录；本脚本只迁移默认目录，不处理该自定义目录。")
    if layout.old_project.is_dir() and not (layout.old_project / "core/state_paths.py").is_file():
        result.notes.append("项目目录里还是旧版代码（阶段 1 未合入）；迁移后靠兼容软链运行，建议先合入阶段 1。")
    return result


def print_preflight(result: Preflight) -> None:
    say("前置核验：")
    for gate in result.gates:
        say(f"  {'通过' if gate.ok else '未通过'}  {gate.name}{'：' + gate.detail if gate.detail else ''}")
    say(f"  正在运行的受管终端：{len(result.wraps)} 个，PID {[w['pid'] for w in result.wraps]}")
    for note in result.notes:
        say(f"  提示：{note}")
    say("变更计划：" if result.plan else "变更计划：无，已全部完成。")
    for index, item in enumerate(result.plan, start=1):
        say(f"  {index}. {item}")


# ---------- 备份与执行记录 ----------
class Journal:
    """备份目录 + 执行记录。每步动手前先记「开始」，进程中途被杀也能按记录回滚。"""

    def __init__(self, backup_dir: Path, manifest: dict[str, Any]) -> None:
        self.backup_dir = backup_dir
        self.manifest = manifest

    @classmethod
    def create(cls, layout: Layout, wraps: list[dict[str, int]]) -> "Journal":
        stamp = time.strftime("%Y%m%d-%H%M%S")
        for suffix in ("", *(f"-{index}" for index in range(2, 100))):
            backup_dir = layout.backup_parent / f"{BACKUP_PREFIX}{stamp}{suffix}"
            try:
                backup_dir.mkdir(mode=0o700)
                break
            except FileExistsError:
                continue
        else:
            raise MigrationError("无法创建备份目录")
        bin_links: dict[str, str | None] = {}
        for name in agy_keep.COMMAND_NAMES:
            link = layout.bin_dir / name
            bin_links[name] = os.readlink(link) if link.is_symlink() else None
        journal = cls(backup_dir, {
            "schema": MANIFEST_SCHEMA, "created_at": time.time(), "home": str(layout.home),
            "wraps": wraps, "bin_links": bin_links, "steps": {},
        })
        for label, path, _ in config_jobs(layout):
            if path.is_file():
                journal.save_file(label, path.read_bytes())
        memory_file = active_state_dir(layout) / "session_memory.json"
        if memory_file.is_file():
            journal.save_file("session_memory.json", memory_file.read_bytes())
        journal.save()
        return journal

    @classmethod
    def load(cls, layout: Layout, backup_dir: Path) -> "Journal":
        manifest_file = backup_dir / "manifest.json"
        if backup_dir.is_symlink() or not manifest_file.is_file() or backup_dir.stat().st_uid != os.getuid():
            raise MigrationError(f"{backup_dir} 不是有效的切流备份")
        # 严格限定备份目录位于 layout.backup_parent 下且前缀匹配，防止加载伪造目录
        resolved_backup = backup_dir.resolve(strict=True)
        resolved_parent = layout.backup_parent.resolve(strict=False)
        if resolved_backup.parent != resolved_parent or not resolved_backup.name.startswith(BACKUP_PREFIX):
            raise MigrationError(f"备份目录不在预期位置：{backup_dir}")
        manifest = json.loads(manifest_file.read_text(encoding="utf-8"))
        if not isinstance(manifest, dict) or manifest.get("schema") != MANIFEST_SCHEMA or manifest.get("home") != str(layout.home):
            raise MigrationError("备份记录的格式或所属用户目录不匹配")
        return cls(resolved_backup, manifest)

    def save(self) -> None:
        write_atomic(self.backup_dir / "manifest.json", json.dumps(self.manifest, ensure_ascii=False, indent=2).encode("utf-8"), 0o600)

    def save_file(self, label: str, data: bytes) -> None:
        write_atomic(self.backup_dir / label, data, 0o600)

    def step(self, name: str) -> dict[str, Any] | None:
        return self.manifest["steps"].get(name)

    def run(self, name: str, action: Callable[[dict[str, Any]], None]) -> None:
        record: dict[str, Any] = {"status": "started"}
        self.manifest["steps"][name] = record
        self.save()
        action(record)
        record["status"] = "done"
        self.save()
        say(f"  完成：{name}")

    def undo(self, name: str, action: Callable[[dict[str, Any]], None]) -> None:
        record = self.step(name)
        if record is None or record.get("status") == "rolled_back":
            return
        action(record)
        record["status"] = "rolled_back"
        self.save()
        say(f"  已回滚：{name}")


# ---------- App 替换 ----------
def _copy_app(source: Path, target: Path) -> None:
    subprocess.run(["/usr/bin/ditto", str(source), str(target)], check=True, capture_output=True, timeout=300, stdin=subprocess.DEVNULL)


def _inode(path: Path) -> int | None:
    try:
        return path.stat().st_ino
    except OSError:
        return None


def _app_fingerprint(app_path: Path) -> str:
    """计算整个 App Contents/ 下全部普通文件的完整性指纹，确保任意 Python/Web/二进制更新都能被识别，防止旧回滚覆盖新版本。"""
    if not app_path.is_dir() or app_path.is_symlink():
        return ""
    contents_dir = app_path / "Contents"
    if not contents_dir.is_dir():
        return ""
    h = hashlib.sha256()
    all_files: list[Path] = []
    for root, dirs, files in os.walk(contents_dir, followlinks=False):
        dirs.sort()
        for fname in sorted(files):
            fpath = Path(root) / fname
            if fpath.is_file() and not fpath.is_symlink():
                all_files.append(fpath)
    for fpath in all_files:
        rel = str(fpath.relative_to(app_path))
        h.update(rel.encode("utf-8"))
        h.update(b"\0")
        h.update(fpath.read_bytes())
        h.update(b"\0")
    return h.hexdigest()


def _validate_staging_path(layout: Layout, raw_staging: Any) -> Path | None:
    if not isinstance(raw_staging, str) or not raw_staging:
        return None
    staging = Path(raw_staging)
    expected_prefix = f".{layout.installed_app.name}.staging-"
    if staging.is_symlink():
        return None
    if staging.parent.resolve(strict=False) != layout.installed_app.parent.resolve(strict=False):
        return None
    if not staging.name.startswith(expected_prefix):
        return None
    return staging


def install_app(layout: Layout, journal: Journal, bundle: Path, record: dict[str, Any]) -> None:
    installed = layout.installed_app
    staging = installed.with_name(f".{installed.name}.staging-{os.getpid()}")
    record.update({"old_inode": _inode(installed), "staging": str(staging)})
    journal.save()
    _copy_app(bundle, staging)
    new_fp = _app_fingerprint(staging)
    record["installed_fingerprint"] = new_fp
    journal.save()
    if record["old_inode"] is None:
        os.rename(staging, installed)
        return
    rename_swap(staging, installed)
    shutil.move(str(staging), str(journal.backup_dir / "ShellKeep.app.old"))


def rollback_app(layout: Layout, journal: Journal, record: dict[str, Any]) -> None:
    """被换下的 App 一律移进备份目录，不直接删除；若检测到用户后续已升级为更新版本，拒绝覆盖。"""
    installed = layout.installed_app
    replaced = journal.backup_dir / "ShellKeep.app.replaced"
    old_inode = record.get("old_inode")
    staging = _validate_staging_path(layout, record.get("staging"))
    if staging is None:
        return
    expected_fp = str(record.get("installed_fingerprint") or "")
    if expected_fp and installed.is_dir() and _app_fingerprint(installed) != expected_fp:
        say(f"  跳过 App 回滚：{installed} 已在切流后被更新，为防止覆盖新版本已保留现状。")
        if staging.exists():
            shutil.move(str(staging), str(replaced))
        return
    if old_inode is None:
        source = installed if installed.exists() else staging
        if source.exists():
            shutil.move(str(source), str(replaced))
        return
    if _inode(installed) != old_inode:
        if _inode(staging) != old_inode:
            old_backup_app = journal.backup_dir / "ShellKeep.app.old"
            if not old_backup_app.is_dir():
                return
            _copy_app(old_backup_app, staging)
        rename_swap(staging, installed)
    if staging.exists():
        shutil.move(str(staging), str(replaced))


@contextmanager
def migration_lock(layout: Layout):
    """跨进程互斥锁：防止两个切流或回滚进程并发交叉修改目录与备份。"""
    layout.backup_parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    lock_path = layout.backup_parent / ".shellkeep-migration.lock"
    if lock_path.is_symlink():
        raise MigrationError(f"互斥锁路径非法（是软链）：{lock_path}")
    flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(lock_path, flags, 0o600)
    locked = False
    try:
        st_lock = os.fstat(fd)
        if not stat.S_ISREG(st_lock.st_mode):
            raise MigrationError(f"互斥锁路径不是普通文件：{lock_path}")
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            locked = True
        except OSError as exc:
            raise MigrationError("已有另一个切流或回滚进程正在执行，请等待其结束。") from exc
        yield
    finally:
        if locked:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            except OSError:
                pass
        os.close(fd)


# ---------- 执行 ----------
def apply_steps(layout: Layout, journal: Journal, app_bundle: Path | None) -> None:
    problem = check_switch_idle(active_state_dir(layout))
    if problem:
        raise MigrationError(problem)
    if pair_status(layout.old_state, layout.new_state) == "pending":
        journal.run("状态目录", lambda _r: swap_to_new_name(layout.old_state, layout.new_state))

    if _memory_needs_update(layout, layout.new_state):
        def memory_step(record: dict[str, Any]) -> None:
            record["version"] = migrate_memory(layout.new_state, layout.old_project, layout.new_project)

        journal.run("会话记忆", memory_step)

    if pair_status(layout.old_project, layout.new_project) == "pending":
        journal.run("项目目录", lambda _r: swap_to_new_name(layout.old_project, layout.new_project))
    journal.run("命令链接", lambda _r: agy_keep.install_symlinks(layout.bin_dir, layout.bin_target) and None)

    for label, path, transform in config_jobs(layout):
        if not path.is_file():
            continue

        def config_step(record: dict[str, Any], label: str = label, path: Path = path, transform: Callable[[str], str] = transform) -> None:
            def _capture(original: bytes) -> None:
                journal.save_file(label, original)
                if label == "zshrc":
                    orig_txt = original.decode("utf-8")
                    old_lines = orig_txt.splitlines(keepends=True)
                    new_lines = transform(orig_txt).splitlines(keepends=True)
                    record["changed_lines"] = [[idx, o, n] for idx, (o, n) in enumerate(zip(old_lines, new_lines)) if o != n]
                    journal.save()

            record["sha256"] = rewrite_file(path, transform, _capture)

        journal.run(label, config_step)

    if pair_status(layout.old_claude_history, layout.new_claude_history) == "pending":
        journal.run("Claude 历史目录", lambda _r: swap_to_new_name(layout.old_claude_history, layout.new_claude_history))
    if app_bundle is not None:
        journal.run("App", lambda record: install_app(layout, journal, app_bundle, record))


def verify(layout: Layout, wraps: list[dict[str, int]]) -> list[Gate]:
    result = Preflight()

    def links_valid() -> str:
        bad = [str(old) for old, new in ((layout.old_state, layout.new_state), (layout.old_project, layout.new_project)) if pair_status(old, new) != "done"]
        return f"不是有效的兼容软链：{'、'.join(bad)}" if bad else ""

    def bins_valid() -> str:
        bad = [name for name in agy_keep.COMMAND_NAMES if not (layout.bin_dir / name).is_symlink() or os.readlink(layout.bin_dir / name) != str(layout.bin_target)]
        return f"未指向新目录：{'、'.join(bad)}" if bad else ""

    def help_works() -> str:
        env = {key: value for key, value in os.environ.items() if not key.startswith(OWN_ENV_PREFIXES)}
        env.update({"HOME": str(layout.home), "PYTHONDONTWRITEBYTECODE": "1"})
        proc = subprocess.run(
            [str(layout.bin_dir / "shellkeep"), "--help"], cwd=layout.home, env=env,
            capture_output=True, text=True, timeout=30, check=False, stdin=subprocess.DEVNULL,
        )
        return "" if proc.returncode == 0 and "ShellKeep" in proc.stdout else f"返回码 {proc.returncode}：{proc.stderr.strip()[-300:]}"

    def wraps_alive() -> str:
        gone = [
            wrap["pid"] for wrap in wraps
            if not engine.is_pid_alive(wrap["pid"]) or engine.get_kernel_proc_start_ms(wrap["pid"]) != wrap["start_ms"]
        ]
        return f"这些终端已不在：PID {gone}（若是你自己关闭的可忽略）" if gone else ""

    def memory_valid() -> str:
        return "仍有未更新的旧路径" if _memory_needs_update(layout, layout.new_state) else ""

    result.run("两个旧路径都是有效软链", links_valid)
    result.run("6 个命令链接指向新目录", bins_valid)
    result.run("shellkeep --help 正常", help_works)
    result.run(f"事前记录的 {len(wraps)} 个受管终端仍在运行", wraps_alive)
    result.run("会话记忆可正常读取且路径已更新", memory_valid)
    return result.gates


def print_gates(title: str, gates: list[Gate]) -> bool:
    say(title)
    for gate in gates:
        say(f"  {'通过' if gate.ok else '未通过'}  {gate.name}{'：' + gate.detail if gate.detail else ''}")
    return all(gate.ok for gate in gates)


def run_dry_run(layout: Layout, probe: SystemProbe, app_bundle: Path | None = None) -> int:
    result = preflight(layout, probe, app_bundle)
    print_preflight(result)
    say("演练结束，未写入任何内容。" if result.ok else "核验未通过，未写入任何内容。")
    return 0 if result.ok else 1


def run_execute(layout: Layout, probe: SystemProbe, app_bundle: Path | None = None) -> tuple[int, Path | None]:
    """返回 (退出码, 备份目录)。步骤出错自动回滚；仅事后核对不通过时保留现场，由用户决定是否回滚。"""
    with migration_lock(layout):
        result = preflight(layout, probe, app_bundle)
        print_preflight(result)
        if not result.ok:
            say("核验未通过，未做任何改动。")
            return 1, None
        if not result.plan:
            return (0 if print_gates("事后核对：", verify(layout, result.wraps)) else 1), None

        journal = Journal.create(layout, result.wraps)
        say(f"备份目录：{journal.backup_dir}")
        try:
            apply_steps(layout, journal, app_bundle)
        except BaseException as exc:
            say(f"切流失败：{exc}")
            say("正在自动回滚…")
            undo_steps(layout, journal)
            if not isinstance(exc, Exception):
                raise
            return 1, journal.backup_dir
        ok = print_gates("事后核对：", verify(layout, result.wraps))
        say("切流完成。" if ok else "切流已执行，但有核对项未通过，请查看上面的说明。")
        say(f"如需回滚：python3 {Path(__file__).resolve()} --rollback {journal.backup_dir}")
        return (0 if ok else 1), journal.backup_dir


# ---------- 回滚 ----------
def undo_steps(layout: Layout, journal: Journal) -> None:
    state_dir = active_state_dir(layout)
    keep_alias = bool(collect_live_wraps(state_dir)) if state_dir.is_dir() else False

    def undo_config(record: dict[str, Any], label: str, path: Path) -> None:
        backup_file = journal.backup_dir / label
        if not path.is_file() or not backup_file.is_file() or record.get("sha256") == "":
            return
        current = path.read_bytes()
        original = backup_file.read_bytes()
        if current == original:
            return
        if sha256(current) == record.get("sha256"):
            # 用乐观并发复核写回，防止在 sha256 检查与替换间有并发改动
            rewrite_file(path, lambda cur: original.decode("utf-8") if sha256(cur.encode("utf-8")) == record.get("sha256") else cur, lambda _o: None)
        elif label == "zshrc":
            cl = record.get("changed_lines")
            if isinstance(cl, list) and cl:
                rewrite_file(path, lambda t: revert_zshrc(t, cl), lambda _original: None)
            else:
                say(f"  {path} 无行级变更记录：保留现状，原始备份在 {backup_file}")
        else:
            # 切流后其他程序又写过该文件，整份覆盖会丢掉新内容；新增条目本身无害，保留即可
            say(f"  {path} 在切流后又有改动：保留现状，旧条目原本就没动过。原始备份在 {backup_file}")

    def undo_bins(_record: dict[str, Any]) -> None:
        for name, target in journal.manifest["bin_links"].items():
            if name not in agy_keep.COMMAND_NAMES:
                continue
            link = layout.bin_dir / name
            if os.path.lexists(link) and not link.is_symlink():
                say(f"  跳过命令回滚（不是软链，不覆盖普通文件）：{link}")
                continue
            if target is not None:
                agy_keep.replace_symlink_atomic(target, link)
            elif link.is_symlink() and os.readlink(link) == str(layout.bin_target):
                link.unlink()

    def undo_memory(record: dict[str, Any]) -> None:
        original = session_memory._normalize_loaded_doc(
            json.loads((journal.backup_dir / "session_memory.json").read_text(encoding="utf-8"))
        )
        migrated_version = int(record.get("version") or 0)

        def mutate(doc: dict[str, Any]) -> bool:
            # 每次写入版本号加一：备份版本 + 1 == 迁移后版本 == 当前版本，才说明前后都没有别的终端写过
            if migrated_version == int(original["version"]) + 1 == int(doc.get("version") or 0):
                doc["projects"] = original["projects"]
                return True
            # 期间有新会话写入：只把路径改回去，保留新记录
            return remap_session_doc(doc, layout.new_project, layout.old_project)

        update_memory(state_dir, mutate)

    journal.undo("App", lambda record: rollback_app(layout, journal, record))
    journal.undo("Claude 历史目录", lambda _r: swap_to_old_name(layout.old_claude_history, layout.new_claude_history, keep_alias=False))
    for label, path, _ in reversed(config_jobs(layout)):
        journal.undo(label, lambda record, label=label, path=path: undo_config(record, label, path))
    journal.undo("命令链接", undo_bins)
    journal.undo("项目目录", lambda _r: swap_to_old_name(layout.old_project, layout.new_project, keep_alias=keep_alias))
    journal.undo("会话记忆", undo_memory)
    journal.undo("状态目录", lambda _r: swap_to_old_name(layout.old_state, layout.new_state, keep_alias=keep_alias))
    if keep_alias:
        say("  仍有受管终端在运行：保留了 shellkeep → 旧目录的软链，等这些终端关闭后可手动删除。")


def run_rollback(layout: Layout, probe: SystemProbe, backup_dir: Path) -> int:
    with migration_lock(layout):
        journal = Journal.load(layout, backup_dir)
        result = Preflight()
        add_runtime_gates(result, layout, probe)
        if not print_gates("回滚前核验：", result.gates):
            say("核验未通过，未做任何改动。")
            return 1
        undo_steps(layout, journal)
        restored = all(
            old.is_dir() and not old.is_symlink()
            for name, old in (("状态目录", layout.old_state), ("项目目录", layout.old_project))
            if journal.step(name)
        )
        say("回滚完成，备份目录已保留。" if restored else "回滚后目录状态不符合预期，请人工检查。")
        return 0 if restored else 1


# ---------- 自测 ----------
def check(condition: Any, message: str) -> None:
    if not condition:
        raise MigrationError(f"自测未通过：{message}")


class SelftestProbe(SystemProbe):
    """自测用临时 home，与真实 App 无关，只替换这一项；工作目录仍用真实 lsof 查询。"""

    def app_pids(self) -> list[int]:
        return []


class ConcurrentWriter:
    """始终经旧路径读写的并发线程，模拟切流期间仍在运行的终端。"""

    def __init__(self, base: Path, threads: int = 4) -> None:
        self.base = base
        self.errors: list[str] = []
        self.counts = [0] * threads
        self._stop = threading.Event()
        self._threads = [threading.Thread(target=self._loop, args=(index,), daemon=True) for index in range(threads)]

    def _loop(self, index: int) -> None:
        while not self._stop.is_set():
            try:
                number = self.counts[index]
                engine.write_private_json(self.base / f"writer-{index}.json", {"n": number})
                with open(self.base / f"writer-{index}.log", "a", encoding="utf-8") as handle:
                    handle.write(f"{number}\n")
                os.stat(self.base / "ui_config.json")
                self.counts[index] = number + 1
            except OSError as exc:
                self.errors.append(repr(exc))

    def __enter__(self) -> "ConcurrentWriter":
        for thread in self._threads:
            thread.start()
        deadline = time.monotonic() + 10
        while not all(self.counts) and not self.errors and time.monotonic() < deadline:
            time.sleep(0.005)
        return self

    def __exit__(self, *_exc: Any) -> None:
        time.sleep(0.05)
        self._stop.set()
        for thread in self._threads:
            thread.join(timeout=10)

    def assert_clean(self, real_dir: Path) -> None:
        check(not self.errors, f"并发写入出错 {self.errors[:3]}")
        check(all(self.counts), "并发写入线程没有真正写入")
        for index, count in enumerate(self.counts):
            lines = (real_dir / f"writer-{index}.log").read_text(encoding="utf-8").splitlines()
            check(len(lines) == count, f"线程 {index} 写了 {count} 行，实际只有 {len(lines)} 行")
        for name in ("agy-switch", "shellkeep"):
            check(not os.path.lexists(real_dir / name), f"出现嵌套目录 {name}")


def _tree_snapshot(root: Path, *, with_mtime: bool = False) -> dict[str, tuple[Any, ...]]:
    """目录树快照；跳过备份目录和语义上单独比较的会话记忆。"""
    snapshot: dict[str, tuple[Any, ...]] = {}
    for current, dirs, files in os.walk(root):
        dirs[:] = [name for name in dirs if not name.startswith(BACKUP_PREFIX)]
        for name in [*dirs, *files]:
            path = Path(current) / name
            relative = str(path.relative_to(root))
            info = path.lstat()
            extra: tuple[Any, ...] = (info.st_mtime_ns,) if with_mtime else ()
            if path.is_symlink():
                snapshot[relative] = ("link", os.readlink(path), *extra)
            elif path.is_dir():
                snapshot[relative] = ("dir", stat.S_IMODE(info.st_mode), *extra)
            elif with_mtime or name not in ("session_memory.json", ".session_memory.lock"):
                snapshot[relative] = ("file", stat.S_IMODE(info.st_mode), sha256(path.read_bytes()), *extra)
    return snapshot


def _memory_projects(state_dir: Path) -> dict[str, Any]:
    return session_memory._normalize_loaded_doc(json.loads((state_dir / "session_memory.json").read_text(encoding="utf-8")))["projects"]


SELFTEST_CID = "11111111-2222-4333-8444-555555555555"


def _session_entry(cwd: Path, cid: str, now: float, **extra: Any) -> dict[str, Any]:
    return {
        "memory_id": session_memory.make_memory_id("", "claude", cid), "agent": "claude", "conversation_id": cid, "cwd": str(cwd),
        "base_argv": [], "managed": True, "origin": "main", "lifecycle": "exited", "end_reason": "normal_exit",
        "created_at": now, "last_seen_at": now, "ended_at": now, "pinned": False, "note": "", "restore_count": 0, **extra,
    }


def build_fake_home(home: Path) -> Layout:
    """造一个与真实布局一致的临时 home，项目目录放真实代码，切流后 `shellkeep --help` 能真的跑起来。"""
    layout = Layout(home=home, installed_app=home / "Applications/ShellKeep.app", verify_codesign=False)
    now = time.time()
    (layout.old_state / "instances").mkdir(parents=True, mode=0o700)
    os.chmod(layout.old_state, 0o700)
    engine.write_private_json(layout.old_state / "ui_config.json", {"theme": "light"})
    for name in ("switch.state.json", "switch_state_codex.json"):
        engine.write_private_json(layout.old_state / name, {"state": "idle", "generation": 3})

    layout.old_project.mkdir(parents=True)
    shutil.copy2(REPO_ROOT / "agy_keep.py", layout.old_project / "agy_keep.py")
    os.chmod(layout.old_project / "agy_keep.py", 0o755)
    shutil.copytree(REPO_ROOT / "core", layout.old_project / "core", ignore=shutil.ignore_patterns("__pycache__"))

    other_project = layout.projects_dir / "agy-keep-notes"
    other_project.mkdir()
    main_key = engine._project_key_for(engine._canon_path_str(str(layout.old_project)), "agy-keep")
    other_key = engine._project_key_for(engine._canon_path_str(str(other_project)), "agy-keep-notes")
    other_cid = "99999999-2222-4333-8444-555555555555"
    engine.write_private_json(layout.old_state / "session_memory.json", {
        "schema": session_memory.SCHEMA_VERSION, "version": 7, "updated_at": now,
        "projects": {
            main_key: {
                "project_key": main_key, "project_display": "agy-keep", "project_root": str(layout.old_project),
                "known_roots": [str(layout.old_project)], "pinned": True, "first_seen_at": now, "last_active_at": now,
                "sessions": {f"claude:{SELFTEST_CID}": _session_entry(
                    layout.old_project / "core", SELFTEST_CID, now, pinned=True, note="重要会话", restore_count=4)},
            },
            other_key: {
                "project_key": other_key, "project_display": "agy-keep-notes", "project_root": str(other_project),
                "known_roots": [str(other_project)], "pinned": True, "first_seen_at": now, "last_active_at": now,
                "sessions": {f"claude:{other_cid}": _session_entry(other_project, other_cid, now, note="别的项目")},
            },
        },
    })

    agy_keep.install_symlinks(layout.bin_dir, layout.old_project / "agy_keep.py")
    old_path = str(layout.old_project)
    layout.zshrc.write_text('export FOO=1\neval "$(agy-keep shell-init)"\n', encoding="utf-8")
    layout.claude_json.write_text(json.dumps({
        "numStartups": 3, "projects": {old_path: {"hasTrustDialogAccepted": True, "说明": "中文"}, f"{old_path}-notes": {}},
        "githubRepoPaths": {"kaizaoji/shellkeep": [old_path]},
    }, ensure_ascii=False, indent=2), encoding="utf-8")
    layout.codex_toml.parent.mkdir()
    layout.codex_toml.write_text(f'model = "x"\n\n[projects."{old_path}"]\ntrust_level = "trusted"\n\n[tui]\ntheme = "dark"\n', encoding="utf-8")
    layout.gemini_settings.parent.mkdir(parents=True)
    layout.gemini_settings.write_text(json.dumps({
        "trustedWorkspaces": [old_path], "hooks": {"args": ["--dir", old_path]},
    }, indent=2), encoding="utf-8")
    layout.old_claude_history.mkdir(parents=True)
    (layout.old_claude_history / f"{SELFTEST_CID}.jsonl").write_text(json.dumps({"cwd": old_path}) + "\n", encoding="utf-8")
    return layout


def start_fake_wrap(layout: Layout, *, tolerate_errors: bool = False) -> subprocess.Popen[bytes]:
    """独立进程，持续经旧路径写心跳；切流期间任何一次写失败都会让它退出，从而被自测发现。

    tolerate_errors 仅用于回滚场景（反向互换允许微秒级失败，见 swap_to_old_name）。
    """
    code = (
        "import json, os, sys, time\n"
        "path = os.path.join(sys.argv[1], 'instances', f'{os.getpid()}.json')\n"
        "while True:\n"
        "    tmp = path + '.tmp'\n"
        "    try:\n"
        "        with open(tmp, 'w') as handle:\n"
        "            json.dump({'wrap_pid': os.getpid(), 'state': 'running', 'beat': time.time()}, handle)\n"
        "        os.replace(tmp, path)\n"
        "    except OSError:\n"
        "        if sys.argv[2] != 'tolerate':\n"
        "            raise\n"
        "    time.sleep(0.002)\n"
    )
    proc = subprocess.Popen(
        [sys.executable, "-c", code, str(layout.old_state), "tolerate" if tolerate_errors else "strict"],
        cwd=layout.home, stdin=subprocess.DEVNULL,
    )
    instance_file = layout.old_state / "instances" / f"{proc.pid}.json"
    deadline = time.monotonic() + 10
    while not instance_file.is_file():
        check(proc.poll() is None and time.monotonic() < deadline, "模拟终端没有启动")
        time.sleep(0.01)
    return proc


def stop_process(proc: subprocess.Popen[bytes]) -> None:
    if proc.poll() is None:
        proc.kill()
    proc.wait(timeout=10)


def selftest_primitives(work: Path) -> None:
    old, new = work / "agy-switch", work / "shellkeep"
    old.mkdir()
    (old / "ui_config.json").write_text("{}", encoding="utf-8")
    inode = old.stat().st_ino
    rounds, total_writes = 20, 0
    for _ in range(rounds):
        # 并发写只覆盖正向切流：零空窗承诺只针对这个方向
        with ConcurrentWriter(old) as writer:
            swap_to_new_name(old, new)
        writer.assert_clean(new)
        total_writes += sum(writer.counts)
        check(new.stat().st_ino == inode and not new.is_symlink(), "新名不是原来的实目录")
        check(os.readlink(old) == "shellkeep", "旧名不是相对软链")
        swap_to_old_name(old, new, keep_alias=False)
        check(old.stat().st_ino == inode and not os.path.lexists(new), "换回后状态不对")
        for log_file in old.glob("writer-*.log"):
            log_file.unlink()
    say(f"  通过  目录原子互换 {rounds} 轮，并发写入 {total_writes} 次，0 错误、0 嵌套目录")

    targets = [work / "target-a", work / "target-b"]
    for target in targets:
        target.write_text(target.name, encoding="utf-8")
    link = work / "command"
    agy_keep.replace_symlink_atomic(targets[0], link)
    missing: list[str] = []
    stop = threading.Event()

    def reader() -> None:
        while not stop.is_set():
            try:
                if not link.is_symlink():
                    missing.append("not_symlink")
                    continue
                link.read_text(encoding="utf-8")
            except OSError as exc:
                # APFS 在极高频并发 rename(symlink) 回收旧 vnode 时 open() 偶发 EINVAL(22)，但绝不可出现 ENOENT(2) 消失空窗
                if exc.errno != errno.EINVAL:
                    missing.append(repr(exc))

    thread = threading.Thread(target=reader, daemon=True)
    thread.start()
    for index in range(500):
        agy_keep.replace_symlink_atomic(targets[index % 2], link)
    stop.set()
    thread.join(timeout=10)
    check(not missing, f"替换命令链接时出现空窗 {missing[:3]}")
    say("  通过  命令链接原子替换 500 次，0 次 ENOENT 空窗")


def selftest_gates(layout: Layout, probe: SystemProbe) -> None:
    before = _tree_snapshot(layout.home, with_mtime=True)
    check(run_dry_run(layout, probe) == 0, "--dry-run 应当通过")
    check(_tree_snapshot(layout.home, with_mtime=True) == before, "--dry-run 写入了内容")

    switch_file = layout.old_state / "switch_state_codex.json"
    original = switch_file.read_bytes()
    switch_file.write_text('{"state": "draining"}', encoding="utf-8")
    check(run_execute(layout, probe) == (1, None), "切号进行中应当拒绝")
    switch_file.write_bytes(original)

    layout.new_state.mkdir()
    check(run_execute(layout, probe) == (1, None), "目标目录已存在应当拒绝")
    layout.new_state.rmdir()

    squatter = subprocess.Popen(["/bin/sleep", "60"], cwd=layout.old_project, stdin=subprocess.DEVNULL)
    try:
        check(run_execute(layout, probe) == (1, None), "有终端停在项目目录应当拒绝")
    finally:
        stop_process(squatter)
    check(not list(layout.backup_parent.glob(f"{BACKUP_PREFIX}*")), "被拒绝时不应产生备份")
    say("  通过  演练零写入；切号中、目标被占用、终端停在项目目录均被拒绝")


def _assert_migrated(layout: Layout, original_projects: dict[str, Any], history_hash: str) -> None:
    old_path, new_path = str(layout.old_project), str(layout.new_project)
    projects = _memory_projects(layout.new_state)
    new_key = engine._project_key_for(engine._canon_path_str(new_path), "shellkeep")
    old_key = engine._project_key_for(engine._canon_path_str(old_path), "agy-keep")
    check(new_key in projects and old_key not in projects, "会话记忆的项目标识没有更新")
    project = projects[new_key]
    check((project["project_display"], project["project_root"]) == ("shellkeep", new_path), "项目名或根目录不对")
    check(project["known_roots"][0] == new_path and project["pinned"], "已知目录或项目置顶不对")
    entry = project["sessions"][f"claude:{SELFTEST_CID}"]
    before = original_projects[old_key]["sessions"][f"claude:{SELFTEST_CID}"]
    for name in ("memory_id", "pinned", "note", "restore_count"):
        check(entry[name] == before[name], f"会话字段 {name} 被改动")
    check(entry["cwd"] == f"{new_path}/core" and entry["project_key"] == new_key, "会话目录没有更新")
    for key, value in original_projects.items():
        check(key == old_key or projects.get(key) == value, "无关项目被改动")

    claude = json.loads(layout.claude_json.read_text(encoding="utf-8"))
    check(claude["projects"][new_path] == claude["projects"][old_path], "Claude 项目条目没有新增")
    check(f"{new_path}-notes" not in claude["projects"], "误改了同前缀的其他项目")
    check(claude["githubRepoPaths"]["kaizaoji/shellkeep"] == [old_path, new_path], "仓库路径没有新增")
    codex = tomllib.loads(layout.codex_toml.read_text(encoding="utf-8"))
    check(codex["projects"] == {old_path: {"trust_level": "trusted"}, new_path: {"trust_level": "trusted"}}, "Codex 条目不对")
    gemini = json.loads(layout.gemini_settings.read_text(encoding="utf-8"))
    check(gemini["trustedWorkspaces"] == [old_path, new_path], "agy 信任目录没有新增")
    check(gemini["hooks"]["args"] == ["--dir", old_path], "误改了命令参数")
    check('eval "$(shellkeep shell-init)"' in layout.zshrc.read_text(encoding="utf-8"), "zshrc 没有更新")
    history = layout.new_claude_history / f"{SELFTEST_CID}.jsonl"
    check(sha256(history.read_bytes()) == history_hash and layout.old_claude_history.is_symlink(), "Claude 历史目录不对")


def selftest_full_cycle(layout: Layout, probe: SystemProbe) -> None:
    original_tree = _tree_snapshot(layout.home)
    original_projects = _memory_projects(layout.old_state)
    history_hash = sha256((layout.old_claude_history / f"{SELFTEST_CID}.jsonl").read_bytes())

    wrap = start_fake_wrap(layout)
    try:
        with ConcurrentWriter(layout.old_state) as writer:
            code, backup_dir = run_execute(layout, probe)
        check(code == 0 and backup_dir is not None, "切流应当成功")
        writer.assert_clean(layout.new_state)
        check(wrap.poll() is None, "切流后模拟终端退出了")
        _assert_migrated(layout, original_projects, history_hash)
        check(run_execute(layout, probe) == (0, None), "重复执行应当直接判定已完成")
    finally:
        stop_process(wrap)
    say(f"  通过  完整切流：并发写入 {sum(writer.counts)} 次 0 错误，运行中的终端未受影响，重复执行无副作用")

    for leftover in (layout.new_state / "instances").glob(f"{wrap.pid}.json*"):
        leftover.unlink()
    for index in range(len(writer.counts)):
        for suffix in ("json", "log"):
            (layout.new_state / f"writer-{index}.{suffix}").unlink()
    check(run_rollback(layout, probe, backup_dir) == 0, "回滚应当成功")
    check(_tree_snapshot(layout.home) == original_tree, "回滚后文件与切流前不一致")
    check(_memory_projects(layout.old_state) == original_projects, "回滚后会话记忆与切流前不一致")
    say("  通过  回滚后全部文件、链接与会话记忆恢复原样")


def selftest_drifted_rollback(layout: Layout, probe: SystemProbe) -> None:
    """切流后文件又被别的程序写过、且仍有终端在跑：回滚不能丢新内容，也不能让新路径断掉。"""
    code, backup_dir = run_execute(layout, probe)
    check(code == 0 and backup_dir is not None, "第二次切流应当成功")
    claude = json.loads(layout.claude_json.read_text(encoding="utf-8"))
    claude["numStartups"] = 99
    layout.claude_json.write_text(json.dumps(claude, ensure_ascii=False, indent=2), encoding="utf-8")
    layout.zshrc.write_text(layout.zshrc.read_text(encoding="utf-8") + "export BAR=2\n", encoding="utf-8")
    new_cid = "77777777-2222-4333-8444-555555555555"
    session_memory.upsert_session_memory(
        agent="claude", conversation_id=new_cid, cwd=str(layout.new_project), project_root=str(layout.new_project),
        project_display="shellkeep", root=layout.new_state,
        project_key=engine._project_key_for(engine._canon_path_str(str(layout.new_project)), "shellkeep"),
    )
    wrap = start_fake_wrap(layout, tolerate_errors=True)
    try:
        check(run_rollback(layout, probe, backup_dir) == 0, "有改动时回滚也应当成功")
        check(wrap.poll() is None, "回滚后模拟终端退出了")
        check(os.readlink(layout.new_state) == "agy-switch", "有终端在跑时应保留反向软链")
    finally:
        stop_process(wrap)
    check(json.loads(layout.claude_json.read_text(encoding="utf-8"))["numStartups"] == 99, "回滚丢失了切流后的新内容")
    zshrc = layout.zshrc.read_text(encoding="utf-8")
    check("agy-keep shell-init" in zshrc and "export BAR=2" in zshrc, "zshrc 回滚不对")
    old_key = engine._project_key_for(engine._canon_path_str(str(layout.old_project)), "agy-keep")
    sessions = _memory_projects(layout.old_state)[old_key]["sessions"]
    check({f"claude:{SELFTEST_CID}", f"claude:{new_cid}"} <= set(sessions), "回滚丢失了会话")
    check(run_execute(layout, probe)[0] == 0, "从反向软链状态应能再次切流")
    say("  通过  切流后又有改动时，回滚保留新内容；之后可再次切流")


def selftest_app_and_failure(layout: Layout, probe: SystemProbe) -> None:
    def make_app(path: Path, version: str) -> None:
        (path / "Contents/Resources/runtime/core").mkdir(parents=True)
        (path / "Contents/Resources/runtime/core/state_paths.py").write_text(version, encoding="utf-8")
        with (path / "Contents/Info.plist").open("wb") as handle:
            plistlib.dump({"CFBundleIdentifier": APP_BUNDLE_ID, "CFBundleVersion": version}, handle)

    def installed_version() -> str:
        return (layout.installed_app / "Contents/Resources/runtime/core/state_paths.py").read_text(encoding="utf-8")

    make_app(layout.installed_app, "old")
    bundle = layout.home / "build/ShellKeep.app"
    make_app(bundle, "new")
    code, backup_dir = run_execute(layout, probe, bundle)
    check(code == 0 and backup_dir is not None and installed_version() == "new", "App 没有替换")
    check((backup_dir / "ShellKeep.app.old").is_dir(), "旧 App 没有备份")
    check(run_rollback(layout, probe, backup_dir) == 0 and installed_version() == "old", "App 没有回滚")

    # 最后一步故意失败，确认前面已完成的步骤会自动撤回
    before = _tree_snapshot(layout.home)
    real_copy = globals()["_copy_app"]

    def broken_copy(_source: Path, _target: Path) -> None:
        raise MigrationError("自测注入的故障")

    globals()["_copy_app"] = broken_copy
    try:
        code, _ = run_execute(layout, probe, bundle)
    finally:
        globals()["_copy_app"] = real_copy
    check(code == 1 and _tree_snapshot(layout.home) == before, "中途失败后没有自动恢复原样")
    say("  通过  App 备份、替换与回滚；中途失败自动恢复原样")


def run_selftest(tmp_base: Path | None = None) -> int:
    if tmp_base is not None and not tmp_base.is_dir():
        say(f"目录不存在：{tmp_base}")
        return 1
    probe = SelftestProbe()
    work = Path(tempfile.mkdtemp(prefix="shellkeep-migrate-selftest-", dir=tmp_base)).resolve()
    say(f"自测目录：{work}")
    # 会话记忆模块会顺带读取 engine.STATE_ROOT 下的界面配置；自测期间指到临时目录，连读都不碰真实状态
    saved_roots = (engine.STATE_ROOT, engine.INSTANCES_DIR)
    engine.STATE_ROOT = work / "engine-state"
    engine.INSTANCES_DIR = engine.STATE_ROOT / "instances"
    try:
        (work / "primitives").mkdir()
        selftest_primitives(work / "primitives")
        cycle_home = build_fake_home(work / "home")
        selftest_gates(cycle_home, probe)
        selftest_full_cycle(cycle_home, probe)
        selftest_drifted_rollback(cycle_home, probe)
        selftest_app_and_failure(build_fake_home(work / "home-app"), probe)
    except (MigrationError, OSError, ValueError, KeyError, subprocess.SubprocessError) as exc:
        say(f"自测失败：{type(exc).__name__}: {exc}")
        return 1
    finally:
        engine.STATE_ROOT, engine.INSTANCES_DIR = saved_roots
        shutil.rmtree(work, ignore_errors=True)
    say("自测全部通过。")
    return 0


# ---------- 入口 ----------
def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="把本机 agy-keep 旧命名原子切换到 shellkeep")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--selftest", action="store_true", help="在临时目录真实演练，不碰真实数据")
    mode.add_argument("--dry-run", action="store_true", help="只核验并列出计划，零写入")
    mode.add_argument("--execute", action="store_true", help="正式切流")
    mode.add_argument("--rollback", metavar="BACKUP_DIR", type=Path, help="按备份目录回滚")
    parser.add_argument("--tmp-base", type=Path, help="自测临时目录的上级目录（可指定与真实数据同盘的位置）")
    parser.add_argument("--app-bundle", type=Path, help="同时替换 /Applications/ShellKeep.app 的预构建 App")
    args = parser.parse_args(argv)
    if sys.platform != "darwin":
        say("本脚本只支持 macOS。")
        return 1
    if args.tmp_base and not args.selftest:
        parser.error("--tmp-base 只能与 --selftest 一起使用")
    if args.app_bundle and not (args.dry_run or args.execute):
        parser.error("--app-bundle 只能与 --dry-run 或 --execute 一起使用")
    if args.selftest:
        return run_selftest(args.tmp_base)

    layout = Layout(home=Path.home())
    probe = SystemProbe()
    bundle = Path(os.path.abspath(args.app_bundle.expanduser())) if args.app_bundle else None
    try:
        if args.dry_run:
            return run_dry_run(layout, probe, bundle)
        os.umask(0o077)
        if args.execute:
            return run_execute(layout, probe, bundle)[0]
        return run_rollback(layout, probe, Path(os.path.abspath(args.rollback.expanduser())))
    except (MigrationError, OSError, ValueError) as exc:
        say(f"失败：{exc}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
