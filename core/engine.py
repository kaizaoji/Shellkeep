"""跨终端 agy 会话托管与信号协调引擎（零外部依赖，仅使用 Python 标准库）。"""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
import shlex
import shutil
import signal
import subprocess
import sys
import termios
import time
from typing import Any

from .adapters import AGENT_ORDER, get_adapter, list_adapters, normalize_agent_id


HOME = Path.home()
# 默认沿用 ~/.local/state/agy-switch 以便与已有运行中的 agy-wrap 终端 100% 无缝衔接，
# 同时支持通过 AGY_KEEP_STATE_DIR 覆盖。
DEFAULT_STATE_ROOT = HOME / ".local/state/agy-switch"
STATE_ROOT = Path(
    os.environ.get("AGY_KEEP_STATE_DIR")
    or os.environ.get("AGY_SWITCH_STATE_DIR")
    or str(DEFAULT_STATE_ROOT)
)
INSTANCES_DIR = STATE_ROOT / "instances"
SWITCH_STATE_FILE = STATE_ROOT / "switch.state.json"
SNAPSHOT_FILE = STATE_ROOT / "last_snapshot.txt"
BIN_DIR = Path(
    os.environ.get("AGY_KEEP_BIN_DIR")
    or os.environ.get("AGY_SWITCH_BIN_DIR")
    or str(HOME / ".local/bin")
)


def pin_paths_to_absolute() -> None:
    """在服务执行 os.chdir() 切入安全临时目录前，将所有状态路径与环境变量指定的二进制路径固定为绝对路径。"""
    global STATE_ROOT, INSTANCES_DIR, SWITCH_STATE_FILE, SNAPSHOT_FILE, BIN_DIR
    STATE_ROOT = STATE_ROOT.expanduser().resolve()
    INSTANCES_DIR = INSTANCES_DIR.expanduser().resolve()
    SWITCH_STATE_FILE = SWITCH_STATE_FILE.expanduser().resolve()
    SNAPSHOT_FILE = SNAPSHOT_FILE.expanduser().resolve()
    BIN_DIR = BIN_DIR.expanduser().resolve()
    for env_key in ("AGY_REAL_BIN", "AGY_BIN", "CODEX_BIN", "CLAUDE_BIN", "MAGPIE_BIN", "AGY_KEEP_STATE_DIR", "AGY_SWITCH_STATE_DIR"):
        raw_val = os.environ.get(env_key)
        if raw_val:
            try:
                os.environ[env_key] = str(Path(raw_val).expanduser().resolve())
            except OSError:
                pass

PRESENCE_LOCK_RE = re.compile(
    r"presence/([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})\.lock$"
)
CONVERSATION_DB_RE = re.compile(
    r"conversations/([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})\.db(?:-wal|-shm)?$"
)

CONVERSATION_VALUE_FLAGS = {"--conversation", "-r", "--resume"}
CONVERSATION_BOOL_FLAGS = {"-c", "--continue"}
ONESHOT_VALUE_FLAGS = {"-i", "--prompt-interactive"}


def ensure_state_dirs() -> None:
    STATE_ROOT.mkdir(parents=True, exist_ok=True, mode=0o700)
    INSTANCES_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        os.chmod(STATE_ROOT, 0o700)
        os.chmod(INSTANCES_DIR, 0o700)
    except OSError:
        pass


def write_private_text(path: Path, content: str) -> None:
    """以 0600 权限原子写入文本文件。"""
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    tmp_path = path.with_name(f".{path.name}.{os.getpid()}.{time.time_ns()}.tmp")
    fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(content)
        os.replace(tmp_path, path)
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def write_private_json(path: Path, data: dict[str, Any]) -> None:
    write_private_text(path, json.dumps(data, ensure_ascii=False, indent=2) + "\n")


def read_json(path: Path, default: dict[str, Any] | None = None) -> dict[str, Any]:
    if not path.exists():
        return dict(default or {})
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return dict(default or {})


def is_pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def resolve_agy_binary() -> str:
    env_bin = os.environ.get("AGY_REAL_BIN")
    if env_bin:
        p = Path(env_bin).expanduser()
        if p.is_file():
            return str(p.resolve())

    candidates = [
        HOME / ".local/bin/agy",
        HOME / ".gemini/antigravity-cli/bin/agy",
    ]
    which_agy = shutil.which("agy")
    if which_agy:
        candidates.append(Path(which_agy))

    for candidate in candidates:
        if candidate.exists():
            return str(candidate.resolve())
    raise FileNotFoundError("未找到可用的 agy 可执行文件，请确认 ~/.local/bin/agy 存在或设置 AGY_REAL_BIN。")


def extract_conversation_id_from_argv(argv: list[str]) -> str | None:
    i = 0
    while i < len(argv):
        arg = argv[i]
        if arg in CONVERSATION_VALUE_FLAGS:
            if i + 1 < len(argv) and argv[i + 1]:
                return argv[i + 1]
            i += 2
            continue
        for flag in CONVERSATION_VALUE_FLAGS:
            prefix = f"{flag}="
            if arg.startswith(prefix) and len(arg) > len(prefix):
                return arg[len(prefix):]
        i += 1
    return None


def parse_conversation_id_from_lsof(lsof_output: str) -> str | None:
    """从 lsof 输出提取当前进程打开的 conversation_id（优先 presence/*.lock）。"""
    db_matches: list[str] = []
    for line in lsof_output.splitlines():
        text = line.strip()
        if not text:
            continue
        path_part = text[1:] if text.startswith("n/") else text.split()[-1]
        m_lock = PRESENCE_LOCK_RE.search(path_part)
        if m_lock:
            return m_lock.group(1)
        m_db = CONVERSATION_DB_RE.search(path_part)
        if m_db:
            cid = m_db.group(1)
            if cid not in db_matches:
                db_matches.append(cid)
    return db_matches[0] if db_matches else None


def detect_conversation_id(
    child_pid: int | None,
    fallback_argv: list[str],
    agent: str = "agy",
    cwd: str | None = None,
    started_after: float = 0.0,
) -> str | None:
    adapter = get_adapter(agent)
    if child_pid and is_pid_alive(child_pid):
        try:
            proc = subprocess.run(
                ["lsof", "-p", str(child_pid), "-Fn"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=3,
                check=False,
            )
            cid = (
                parse_conversation_id_from_lsof(proc.stdout)
                if adapter.agent_id == "agy"
                else adapter.parse_cid_from_lsof(proc.stdout)
            )
            if cid:
                return cid
        except (OSError, subprocess.SubprocessError):
            pass
    cid_argv = (
        extract_conversation_id_from_argv(fallback_argv)
        if adapter.agent_id == "agy"
        else adapter.extract_cid_from_argv(fallback_argv)
    )
    if cid_argv:
        return cid_argv
    if adapter.agent_id != "agy":
        return adapter.fallback_cid_from_disk(cwd=cwd, started_after=started_after)
    return None


def rebuild_resume_argv(base_argv: list[str], conversation_id: str | None) -> list[str]:
    """重组恢复参数：保留全部配置项、替换会话 ID、剔除一次性初始提示词参数。"""
    cleaned: list[str] = []
    i = 0
    while i < len(base_argv):
        arg = base_argv[i]
        if arg in CONVERSATION_BOOL_FLAGS:
            i += 1
            continue
        if arg in CONVERSATION_VALUE_FLAGS or arg in ONESHOT_VALUE_FLAGS:
            i += 2
            continue
        if any(arg.startswith(f"{flag}=") for flag in (*CONVERSATION_VALUE_FLAGS, *ONESHOT_VALUE_FLAGS)):
            i += 1
            continue
        cleaned.append(arg)
        i += 1

    if conversation_id:
        return ["--conversation", conversation_id, *cleaned]
    return cleaned


PERMISSION_BOOL_FLAGS = {"--dangerously-skip-permissions", "--sandbox"}
PERMISSION_VALUE_FLAGS = {"--mode"}
AGY_CLI_HOME = Path(os.environ.get("AGY_CLI_HOME", str(HOME / ".gemini/antigravity-cli")))


def strip_permission_flags(argv: list[str]) -> list[str]:
    """移除 argv 中的权限模式参数，便于按预设统一替换。"""
    cleaned: list[str] = []
    i = 0
    while i < len(argv):
        arg = argv[i]
        if arg in PERMISSION_BOOL_FLAGS:
            i += 1
            continue
        if arg in PERMISSION_VALUE_FLAGS:
            i += 2
            continue
        if any(arg.startswith(f"{flag}=") for flag in PERMISSION_VALUE_FLAGS):
            i += 1
            continue
        cleaned.append(arg)
        i += 1
    return cleaned


def apply_preset_to_argv(
    base_argv: list[str],
    conversation_id: str | None,
    preset: dict[str, Any] | None,
    agent: str = "agy",
) -> list[str]:
    """结合恢复预设与 conversation_id 组装最终 CLI 启动参数（支持 agy / codex / claude）。"""
    ag = normalize_agent_id(agent)
    if ag != "agy":
        return get_adapter(ag).apply_preset_to_argv(base_argv, conversation_id, preset)
    rebuilt = rebuild_resume_argv(base_argv, conversation_id)
    if not preset or preset.get("preserve_original"):
        return rebuilt
    without_perm = strip_permission_flags(rebuilt)
    extra_flags = [str(f) for f in (preset.get("flags") or [])]
    return [*without_perm, *extra_flags]


_TERMINAL_APP_CACHE: dict[int, str] = {}
_PID_CID_CACHE: dict[int, tuple[str | None, float]] = {}
_PID_CWD_CACHE: dict[int, tuple[str, float]] = {}


def detect_terminal_app(pid: int | None) -> str:
    """沿父进程链尽力识别终端宿主名称（iTerm2 / Terminal / Ghostty / agux / tmux），按 PID 内存缓存。"""
    if not pid or pid <= 1:
        return "Terminal"
    cached = _TERMINAL_APP_CACHE.get(pid)
    if cached is not None:
        return cached
    cur = pid
    detected = "Terminal"
    for _ in range(10):
        try:
            proc = subprocess.run(
                ["ps", "-o", "ppid=,comm=", "-p", str(cur)],
                capture_output=True,
                text=True,
                timeout=1.5,
                check=False,
            )
        except (OSError, subprocess.SubprocessError):
            break
        line = proc.stdout.strip()
        if not line:
            break
        parts = line.split(None, 1)
        if len(parts) < 2:
            break
        try:
            ppid = int(parts[0])
        except ValueError:
            break
        comm = Path(parts[1].strip()).name
        low = comm.lower()
        if "iterm" in low:
            detected = "iTerm2"
            break
        if "ghostty" in low or "ighost" in low:
            detected = "ighostvt"
            break
        if "agux" in low:
            detected = "agux"
            break
        if "terminal" in low:
            detected = "Terminal"
            break
        if "tmux" in low:
            detected = "tmux"
            break
        if ppid <= 1 or ppid == cur:
            break
        cur = ppid
    if len(_TERMINAL_APP_CACHE) > 256:
        _TERMINAL_APP_CACHE.clear()
    _TERMINAL_APP_CACHE[pid] = detected
    return detected


def format_resume_command(argv: list[str], agent: str = "agy") -> str:
    return get_adapter(agent).format_resume_command(argv)


def _clean_ps_env() -> dict[str, str]:
    env = os.environ.copy()
    env.pop("COLUMNS", None)
    env["LC_ALL"] = "C"
    env["LANG"] = "C"
    return env


def list_live_processes_checked(agent: str | None = "agy") -> tuple[bool, list[dict[str, Any]]]:
    """扫描当前活跃的 CLI 进程并返回 `(scan_ok, processes)` 三态语义，避免 ps 超时被切号/升级误判为 0 活跃进程。"""
    if list_live_processes is not _DEFAULT_LIST_LIVE_PROCESSES:
        try:
            return True, list_live_processes(agent=agent)
        except TypeError:
            return True, list_live_processes()  # type: ignore[call-arg]
        except (OSError, subprocess.SubprocessError, RuntimeError):
            return False, []
    try:
        proc = subprocess.run(
            ["ps", "-ww", "-axo", "pid=,ppid=,stat=,tty=,comm=,args="],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=5,
            env=_clean_ps_env(),
            stdin=subprocess.DEVNULL,
            check=False,
        )
        if proc.returncode != 0 and not (proc.stdout or "").strip():
            return False, []
    except (OSError, subprocess.SubprocessError):
        return False, []

    target_adapters = list_adapters() if agent is None else [get_adapter(agent)]
    found: list[dict[str, Any]] = []
    non_empty_lines = 0
    parsed_rows = 0
    for line in proc.stdout.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        non_empty_lines += 1
        parts = stripped.split(None, 5)
        if len(parts) < 6:
            continue
        try:
            pid = int(parts[0])
            ppid = int(parts[1])
        except ValueError:
            continue
        parsed_rows += 1
        stat, tty, comm, args = parts[2], parts[3], parts[4], parts[5]
        # 跳过僵尸进程 Z 与无终端（tty 为 ?? / ?）的后台探针/无头子进程，不误拦交互式切号
        if stat.startswith("Z") or tty in ("??", "?"):
            continue
        for adapter in target_adapters:
            if adapter.matches_process(comm, args):
                found.append({"pid": pid, "ppid": ppid, "tty": tty, "comm": comm, "args": args, "agent": adapter.agent_id})
                break
    if non_empty_lines > 0 and parsed_rows == 0:
        return False, []
    return True, found


def list_live_processes(agent: str | None = "agy") -> list[dict[str, Any]]:
    """扫描当前活跃的 CLI 进程（含 ppid，自动过滤僵尸进程 Z）；agent=None 时一次 ps 扫描全部三端。"""
    _, found = list_live_processes_checked(agent=agent)
    return found


_DEFAULT_LIST_LIVE_PROCESSES = list_live_processes


def list_live_agy_processes() -> list[dict[str, Any]]:
    return list_live_processes("agy")


def _detect_cid_cached(
    pid: int | None,
    argv: list[str],
    ttl: float = 12.0,
    agent: str = "agy",
    cwd: str | None = None,
) -> str | None:
    if not pid or pid <= 1:
        return detect_conversation_id(pid, argv, agent=agent, cwd=cwd)
    now = time.time()
    hit = _PID_CID_CACHE.get(pid)
    if hit is not None and (now - hit[1]) < ttl:
        return hit[0]
    cid = detect_conversation_id(pid, argv, agent=agent, cwd=cwd)
    if len(_PID_CID_CACHE) > 256:
        _PID_CID_CACHE.clear()
    _PID_CID_CACHE[pid] = (cid, now)
    return cid


def _iter_instance_dirs() -> list[Path]:
    """返回主实例目录及 Agux 隔离工作树子目录（STATE_ROOT/agux-members/*/instances）。"""
    dirs: list[Path] = [INSTANCES_DIR]
    members_root = STATE_ROOT / "agux-members"
    try:
        if members_root.is_dir():
            for sub in sorted(members_root.iterdir()):
                inst_dir = sub / "instances"
                if inst_dir.is_dir():
                    dirs.append(inst_dir)
    except OSError:
        pass
    return dirs


def _find_instance_file(wrap_pid: int) -> Path | None:
    for inst_dir in _iter_instance_dirs():
        candidate = inst_dir / f"{wrap_pid}.json"
        if candidate.is_file():
            return candidate
    return None


def load_live_instances(
    cleanup_stale: bool = True,
    refresh_cid: bool = False,
    agent: str | None = None,
) -> list[dict[str, Any]]:
    """读取全部活跃受管终端（含 agux-members 隔离目录；支持按 agent=agy|codex|claude 过滤，None 返回全部）。"""
    ensure_state_dirs()
    filter_agent = normalize_agent_id(agent) if agent is not None else None
    instances: list[dict[str, Any]] = []
    seen_pids: set[int] = set()
    for inst_dir in _iter_instance_dirs():
        is_member_dir = inst_dir != INSTANCES_DIR
        try:
            files = sorted(inst_dir.glob("*.json"))
        except OSError:
            continue
        for file_path in files:
            data = read_json(file_path)
            wrap_pid = int(data.get("wrap_pid") or 0)
            if not is_pid_alive(wrap_pid):
                if cleanup_stale:
                    try:
                        file_path.unlink(missing_ok=True)
                    except OSError:
                        pass
                _TERMINAL_APP_CACHE.pop(wrap_pid, None)
                _PID_CID_CACHE.pop(wrap_pid, None)
                continue
            if wrap_pid in seen_pids:
                continue
            seen_pids.add(wrap_pid)
            inst_agent = normalize_agent_id(data.get("agent") or "agy")
            data["agent"] = inst_agent
            if is_member_dir:
                data["state_root"] = str(inst_dir.parent)
            if filter_agent is not None and inst_agent != filter_agent:
                continue
            if refresh_cid and data.get("state") == "running":
                cid = _detect_cid_cached(
                    data.get("child_pid"),
                    data.get("argv") or [],
                    agent=inst_agent,
                    cwd=data.get("cwd"),
                )
                if cid:
                    data["last_conversation_id"] = cid
                    adapter = get_adapter(inst_agent)
                    rebuilt = (
                        rebuild_resume_argv(data.get("argv") or [], cid)
                        if inst_agent == "agy"
                        else adapter.rebuild_resume_argv(data.get("argv") or [], cid)
                    )
                    data["resume_command"] = adapter.format_resume_command(rebuilt)
            instances.append(data)
    return instances


def _detect_pid_cwd_cached(pid: int | None, ttl: float = 30.0) -> str:
    """通过 lsof -a -d cwd 获取任意 agy 进程的工作目录（按 PID 缓存 30s）。"""
    if not pid or pid <= 1:
        return ""
    now = time.time()
    hit = _PID_CWD_CACHE.get(pid)
    if hit is not None and (now - hit[1]) < ttl:
        return hit[0]
    cwd = ""
    try:
        proc = subprocess.run(
            ["lsof", "-a", "-d", "cwd", "-p", str(pid), "-Fn"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=2.0,
            check=False,
        )
        for line in proc.stdout.splitlines():
            if line.startswith("n/"):
                cwd = line[1:].strip()
                break
    except (OSError, subprocess.SubprocessError):
        cwd = ""
    if len(_PID_CWD_CACHE) > 256:
        _PID_CWD_CACHE.clear()
    _PID_CWD_CACHE[pid] = (cwd, now)
    return cwd


_ADOPT_STRIP_FLAGS = frozenset({
    "--append-system-prompt",
    "--append-system-prompt-file",
    "--system-prompt",
    "--system-prompt-file",
    "--settings",
    "--setting-sources",
})


def _compact_adopt_argv(argv: list[str]) -> list[str]:
    """剥离冗长的宿主注入参数（如几 KB 的 system prompt 或网关 config），保留干净可复用的接管参数。"""
    cleaned: list[str] = []
    idx = 0
    while idx < len(argv):
        arg = argv[idx]
        if arg in _ADOPT_STRIP_FLAGS:
            idx += 2
            continue
        if any(arg.startswith(f"{f}=") for f in _ADOPT_STRIP_FLAGS):
            idx += 1
            continue
        if arg == "-c" and idx + 1 < len(argv) and len(argv[idx + 1]) > 120:
            idx += 2
            continue
        if len(arg) > 200:
            idx += 1
            continue
        cleaned.append(arg)
        idx += 1
    return cleaned


def get_unmanaged_processes(
    instances: list[dict[str, Any]] | None = None,
    agent: str | None = None,
) -> list[dict[str, Any]]:
    """检测未通过 wrap 启动的野生 CLI 进程（agent=None 扫描多端，指定 agent 仅扫描该 CLI）。"""
    if instances is None:
        instances = load_live_instances(cleanup_stale=True, agent=agent)
    managed_wrap_pids = {int(inst["wrap_pid"]) for inst in instances if inst.get("wrap_pid")}
    managed_child_pids = {int(inst["child_pid"]) for inst in instances if inst.get("child_pid")}
    managed_tree_pids = managed_wrap_pids | managed_child_pids
    # 沿进程祖先链向上最多追溯 6 层，避免受管 wrap/agy 派生的孙子进程被误判为未纳管
    ppid_map: dict[int, int] = {}
    if managed_tree_pids:
        try:
            ps_tree = subprocess.run(
                ["ps", "-ww", "-axo", "pid=,ppid="],
                capture_output=True,
                text=True,
                timeout=3,
                env=_clean_ps_env(),
                stdin=subprocess.DEVNULL,
                check=False,
            )
            for ln in ps_tree.stdout.splitlines():
                toks = ln.split()
                if len(toks) == 2 and toks[0].isdigit() and toks[1].isdigit():
                    ppid_map[int(toks[0])] = int(toks[1])
        except (OSError, subprocess.SubprocessError):
            pass

    def _in_managed_tree(pid_val: int, ppid_val: int) -> bool:
        if pid_val in managed_tree_pids or ppid_val in managed_tree_pids:
            return True
        cur = ppid_val
        for _ in range(6):
            if cur <= 1:
                return False
            nxt = ppid_map.get(cur, 0)
            if nxt in managed_tree_pids:
                return True
            if nxt == cur or nxt <= 1:
                return False
            cur = nxt
        return False

    unmanaged: list[dict[str, Any]] = []
    for p in list_live_processes(agent=agent):
        if _in_managed_tree(int(p["pid"]), int(p.get("ppid") or 0)):
            continue
        item = dict(p)
        ag = normalize_agent_id(p.get("agent") or agent or "agy")
        adapter = get_adapter(ag)
        item["agent"] = ag
        raw_args_str = str(p.get("args") or "")
        try:
            raw_parts = shlex.split(raw_args_str or adapter.bin_name) if raw_args_str else [adapter.bin_name]
        except ValueError:
            raw_parts = (raw_args_str or adapter.bin_name).split()
        extra_args = raw_parts[1:] if len(raw_parts) > 1 else []
        cwd = _detect_pid_cwd_cached(p["pid"])
        cid = _detect_cid_cached(p["pid"], extra_args, agent=ag, cwd=cwd)
        item["conversation_id"] = cid
        item["cwd"] = cwd
        item["project"] = Path(cwd).name if cwd else ""
        item["app"] = detect_terminal_app(p["pid"])
        # 截断超长 args 摘要，防止数十 KB 的 system prompt 拖垮 /api/status 内存与网络传输
        if len(raw_args_str) > 200:
            item["args"] = raw_args_str[:197] + "..."
        compact_extra = _compact_adopt_argv(extra_args)
        rebuilt = (
            rebuild_resume_argv(compact_extra, cid)
            if ag == "agy"
            else adapter.rebuild_resume_argv(compact_extra, cid)
        )
        adopt_cmd = " ".join([adapter.wrap_cmd, *(shlex.quote(a) for a in rebuilt)])
        if len(adopt_cmd) > 260:
            minimal = adapter.rebuild_resume_argv([], cid) if ag != "agy" else rebuild_resume_argv([], cid)
            adopt_cmd = " ".join([adapter.wrap_cmd, *(shlex.quote(a) for a in minimal)])
        item["adopt_command"] = adopt_cmd
        unmanaged.append(item)
    return unmanaged


def get_unmanaged_agy_processes(instances: list[dict[str, Any]] | None = None) -> list[dict[str, Any]]:
    return get_unmanaged_processes(instances=instances, agent="agy")


def _switch_state_file(agent: str = "agy", root: Path | None = None) -> Path:
    ag = normalize_agent_id(agent)
    if root is None:
        if ag == "agy":
            return SWITCH_STATE_FILE
        return STATE_ROOT / f"switch_state_{ag}.json"
    if ag == "agy":
        return root / "switch.state.json"
    return root / f"switch_state_{ag}.json"


def read_switch_state(agent: str = "agy", root: Path | None = None) -> dict[str, Any]:
    return read_json(_switch_state_file(agent, root=root), {"state": "idle", "generation": 0})


def write_switch_state(
    state: str,
    generation: int,
    reason: str = "",
    agent: str = "agy",
    root: Path | None = None,
) -> None:
    write_private_json(
        _switch_state_file(agent, root=root),
        {
            "state": state,
            "generation": generation,
            "reason": reason,
            "updated_at": time.time(),
            "controller_pid": os.getpid(),
        },
    )


def write_snapshot(instances: list[dict[str, Any]]) -> Path:
    lines = [
        f"# agy-keep 会话快照（生成时间：{time.strftime('%Y-%m-%d %H:%M:%S')}）",
        "# 若某个终端意外关闭，可直接复制下面对应命令恢复对话：",
        "",
    ]
    for idx, inst in enumerate(instances, start=1):
        cid = inst.get("last_conversation_id") or "（尚未产生会话ID）"
        cmd = inst.get("resume_command") or format_resume_command(inst.get("argv") or [])
        cwd = inst.get("cwd") or ""
        tty = inst.get("tty") or ""
        lines.append(f"# [{idx}] 目录: {cwd}  终端: {tty}  会话: {cid}")
        lines.append(cmd)
        lines.append("")
    write_private_text(SNAPSHOT_FILE, "\n".join(lines))
    return SNAPSHOT_FILE


def pause_all_instances(timeout: float = 18.0, agent: str | None = "agy") -> tuple[int, list[dict[str, Any]]]:
    """向指定 CLI（或全部）受管 wrap 发送 SIGUSR1 并等待其全部进入 paused 状态（按 CLI 分池隔离）。"""
    ag = normalize_agent_id(agent) if agent is not None else None
    instances = load_live_instances(cleanup_stale=True, agent=ag)
    target_agents = (ag,) if ag is not None else AGENT_ORDER
    base_gen = max(int(read_switch_state(a).get("generation") or 0) for a in target_agents)
    if not instances:
        return base_gen, []

    member_roots: set[Path] = {
        Path(str(inst["state_root"]))
        for inst in instances
        if inst.get("state_root")
    }
    for a in target_agents:
        a_gen = int(read_switch_state(a).get("generation") or 0)
        write_switch_state("draining", a_gen, reason="switch_start", agent=a)
        for mroot in member_roots:
            m_gen = int(read_switch_state(a, root=mroot).get("generation") or 0)
            write_switch_state("draining", m_gen, reason="switch_start", agent=a, root=mroot)
    for inst in instances:
        wrap_pid = int(inst["wrap_pid"])
        if is_pid_alive(wrap_pid):
            try:
                os.kill(wrap_pid, signal.SIGUSR1)
            except OSError:
                pass

    deadline = time.time() + timeout
    while time.time() < deadline:
        refreshed = load_live_instances(cleanup_stale=True, agent=ag)
        still_running = [i for i in refreshed if i.get("state") in ("running", "pausing")]
        if not still_running:
            instances = refreshed
            break
        time.sleep(0.15)

    instances = load_live_instances(cleanup_stale=True, agent=ag)
    write_snapshot(load_live_instances(cleanup_stale=True, agent=None))
    return base_gen, instances


def pause_single_instance(wrap_pid: int, timeout: float = 12.0) -> dict[str, Any] | None:
    """仅暂停单个受管 agy-wrap 终端（不影响其他终端），发信号前校验受管记录文件存在。"""
    inst_file = _find_instance_file(wrap_pid)
    if not inst_file or not is_pid_alive(wrap_pid):
        return None
    try:
        os.kill(wrap_pid, signal.SIGUSR1)
    except OSError:
        return None
    deadline = time.time() + timeout
    while time.time() < deadline:
        data = read_json(inst_file)
        if data.get("state") == "paused":
            return data
        if data.get("state") == "stop_failed":
            return data
        time.sleep(0.15)
    return read_json(inst_file)


def wake_single_instance(wrap_pid: int) -> bool:
    """仅唤醒单个处于暂停状态的 agy-wrap 终端，发信号前校验受管记录文件存在。"""
    inst_file = _find_instance_file(wrap_pid)
    if not inst_file or not is_pid_alive(wrap_pid):
        return False
    try:
        os.kill(wrap_pid, signal.SIGUSR2)
        return True
    except OSError:
        return False


def wake_all_instances(
    new_generation: int | None = None,
    reason: str = "resume",
    agent: str | None = "agy",
) -> list[dict[str, Any]]:
    ag = normalize_agent_id(agent) if agent is not None else None
    instances = load_live_instances(cleanup_stale=True, agent=ag)
    target_agents = (ag,) if ag is not None else AGENT_ORDER
    member_roots: set[Path] = {
        Path(str(inst["state_root"]))
        for inst in instances
        if inst.get("state_root")
    }
    for a in target_agents:
        cur = read_switch_state(a)
        next_gen = (int(cur.get("generation") or 0) + 1) if new_generation is None else new_generation
        write_switch_state("idle", next_gen, reason=reason, agent=a)
        for mroot in member_roots:
            m_cur = read_switch_state(a, root=mroot)
            m_next = max(int(m_cur.get("generation") or 0) + 1, next_gen)
            write_switch_state("idle", m_next, reason=reason, agent=a, root=mroot)
    for inst in instances:
        wrap_pid = int(inst.get("wrap_pid") or 0)
        if is_pid_alive(wrap_pid):
            try:
                os.kill(wrap_pid, signal.SIGUSR2)
            except OSError:
                pass
    return instances


def save_terminal_attrs() -> list[Any] | None:
    if not sys.stdin.isatty():
        return None
    try:
        return termios.tcgetattr(sys.stdin.fileno())
    except termios.error:
        return None


def restore_terminal_attrs(attrs: list[Any] | None) -> None:
    if attrs is None or not sys.stdin.isatty():
        return
    try:
        termios.tcsetattr(sys.stdin.fileno(), termios.TCSADRAIN, attrs)
    except termios.error:
        pass


def set_terminal_title(title: str) -> None:
    """通过标准 OSC 0 转义序列设置终端标签页标题（仅在 TTY 时生效）。"""
    if sys.stdout.isatty():
        try:
            sys.stdout.write(f"\033]0;{title}\007")
            sys.stdout.flush()
        except OSError:
            pass


def force_stop_child(child: subprocess.Popen[Any], kill_wait: float = 5.0) -> bool:
    """温和结束失败后的兜底：SIGKILL 并有限等待。返回子进程是否已退出。
    不能无限 child.wait()：agy 卡死时 wrap 会跟着永远卡住，暂停、恢复、退出全部失灵。"""
    if child.poll() is not None:
        return True
    try:
        child.kill()
    except OSError:
        pass
    try:
        child.wait(timeout=kill_wait)
        return True
    except subprocess.TimeoutExpired:
        return False


def run_wrap_loop(argv: list[str], agent: str = "agy") -> int:
    """多 CLI 通用主循环（agy-wrap / codex-wrap / claude-wrap）：前台托管子进程，支持按 CLI 分池暂停与原位自动恢复。"""
    ensure_state_dirs()
    adapter = get_adapter(agent)
    override_bin = (os.environ.get("AGY_KEEP_WRAP_BIN") or "").strip()
    if override_bin:
        resolved_override = shutil.which(override_bin) or override_bin
        cli_bin = resolved_override
    else:
        cli_bin = resolve_agy_binary() if adapter.agent_id == "agy" else adapter.resolve_binary()
    child_env = os.environ.copy()
    child_env["AGY_KEEP_WRAPPED"] = "1"
    child_env.pop("AGY_KEEP_WRAP_BIN", None)
    wrap_pid = os.getpid()
    instance_file = INSTANCES_DIR / f"{wrap_pid}.json"
    cwd = os.getcwd()
    project_name = Path(cwd).name or cwd
    tty_name = os.ttyname(sys.stdin.fileno()) if sys.stdin.isatty() else "none"
    terminal_app = detect_terminal_app(wrap_pid)
    saved_tty_attrs = save_terminal_attrs()

    pause_requested = False
    resume_signaled = False
    terminate_requested = False

    def on_sigusr1(_signum: int, _frame: Any) -> None:
        nonlocal pause_requested
        pause_requested = True

    def on_sigusr2(_signum: int, _frame: Any) -> None:
        nonlocal resume_signaled
        resume_signaled = True

    def on_sigterm(_signum: int, _frame: Any) -> None:
        nonlocal terminate_requested
        terminate_requested = True

    signal.signal(signal.SIGUSR1, on_sigusr1)
    signal.signal(signal.SIGUSR2, on_sigusr2)
    signal.signal(signal.SIGTERM, on_sigterm)
    signal.signal(signal.SIGINT, signal.SIG_IGN)

    current_argv = list(argv)
    pending_interrupted_continue = False
    pending_interrupted_at = 0.0
    try:
        engine_mtime = Path(__file__).stat().st_mtime
    except OSError:
        engine_mtime = 0.0
    last_conversation_id = (
        extract_conversation_id_from_argv(current_argv)
        if adapter.agent_id == "agy"
        else adapter.extract_cid_from_argv(current_argv)
    )

    def update_instance(state: str, child_pid: int | None, conv_id: str | None) -> None:
        rebuilt = (
            rebuild_resume_argv(current_argv, conv_id)
            if adapter.agent_id == "agy"
            else adapter.rebuild_resume_argv(current_argv, conv_id)
        )
        write_private_json(
            instance_file,
            {
                "agent": adapter.agent_id,
                "wrap_pid": wrap_pid,
                "child_pid": child_pid,
                "cwd": cwd,
                "tty": tty_name,
                "app": terminal_app,
                "argv": current_argv,
                "state": state,
                "last_conversation_id": conv_id,
                "resume_command": adapter.format_resume_command(rebuilt),
                "updated_at": time.time(),
            },
        )

    try:
        while True:
            pause_requested = False
            resume_signaled = False
            launch_ts = time.time()
            set_terminal_title(f"{project_name} · {adapter.bin_name}")
            child = subprocess.Popen([cli_bin, *current_argv], cwd=cwd, env=child_env)
            update_instance("running", child.pid, last_conversation_id)

            while True:
                rc = child.poll()
                if rc is not None:
                    break
                if terminate_requested:
                    try:
                        child.terminate()
                    except OSError:
                        pass
                    try:
                        child.wait(timeout=8)
                    except subprocess.TimeoutExpired:
                        force_stop_child(child)
                    return 0
                if pause_requested:
                    # 在暂停开始瞬间记录当前代数，防止切号先完成导致漏唤醒竞态
                    paused_gen = int(read_switch_state(adapter.agent_id).get("generation") or 0)
                    detected = detect_conversation_id(
                        child.pid,
                        current_argv,
                        agent=adapter.agent_id,
                        cwd=cwd,
                        started_after=launch_ts,
                    )
                    if detected:
                        last_conversation_id = detected
                    was_generating = (
                        adapter.agent_id == "agy"
                        and bool(last_conversation_id)
                        and adapter.detect_activity(last_conversation_id, active_window_sec=120.0) == "generating"
                    )
                    if was_generating:
                        pending_interrupted_continue = True
                        pending_interrupted_at = time.time()
                    update_instance("pausing", child.pid, last_conversation_id)

                    try:
                        child.terminate()
                    except OSError:
                        pass
                    exited = False
                    for _ in range(35):
                        if child.poll() is not None:
                            exited = True
                            break
                        time.sleep(0.1)
                    if not exited:
                        try:
                            child.terminate()
                        except OSError:
                            pass
                        for _ in range(15):
                            if child.poll() is not None:
                                exited = True
                                break
                            time.sleep(0.1)
                    if not exited:
                        exited = force_stop_child(child)
                    if not exited:
                        update_instance("stop_failed", child.pid, last_conversation_id)
                        sys.stderr.write(
                            f"\n[agy-keep] 警告：子进程 {child.pid} 强制结束后仍未退出，为避免同一终端重复拉起，将继续等待该进程退出。\n"
                        )
                        sys.stderr.flush()
                        # 子进程仍存活时绝不跳出循环去拉起第二个并发子进程；复位 pause_requested 并等待其自然退出或下次信号
                        pause_requested = False
                        resume_signaled = False
                        continue
                    break
                time.sleep(0.45)

            restore_terminal_attrs(saved_tty_attrs)

            if not pause_requested:
                return int(child.returncode or 0)

            if child.poll() is not None:
                update_instance("paused", None, last_conversation_id)

            cid_label = last_conversation_id or "新会话"
            set_terminal_title(f"{project_name} · {adapter.bin_name} (等待切号)")
            sys.stderr.write(
                f"\n[{project_name} · {adapter.short_label}] 已暂停等待切号（会话：{cid_label}，目录：{cwd}）。"
                f"终端保持打开，切号完成后将自动恢复...\n"
            )
            sys.stderr.flush()

            while True:
                if terminate_requested:
                    return 0
                cur_sw = read_switch_state(adapter.agent_id)
                cur_gen = int(cur_sw.get("generation") or 0)
                cur_state = str(cur_sw.get("state") or "idle")
                if resume_signaled:
                    break
                if cur_state == "idle" and cur_gen > paused_gen:
                    break
                # 控制端租约自愈：若发起暂停的控制端进程意外崩溃/被杀且状态超期停留在非 idle，自行回滚恢复，绝不无限挂起用户终端
                ctrl_pid = int(cur_sw.get("controller_pid") or 0)
                updated_at = float(cur_sw.get("updated_at") or 0.0)
                if (
                    cur_state != "idle"
                    and ctrl_pid > 1
                    and not is_pid_alive(ctrl_pid)
                    and updated_at > 0
                    and (time.time() - updated_at) > 5.0
                ):
                    write_switch_state(
                        "idle",
                        max(cur_gen, paused_gen) + 1,
                        reason="ui_switch_rollback",
                        agent=adapter.agent_id,
                    )
                    sys.stderr.write(
                        f"\n[{project_name} · {adapter.short_label}] 检测到切号控制端已退出（PID {ctrl_pid}），正在自动原位恢复当前会话...\n"
                    )
                    sys.stderr.flush()
                    break
                time.sleep(0.2)

            # 重组参数（优先读取 ui_config.json 中的单会话覆写 > 全局默认预设 > 原参数）
            preset_name = "原参数"
            try:
                from . import config as ui_config

                cfg = ui_config.load_ui_config()
                effective_preset, _ = ui_config.resolve_effective_preset(cfg, last_conversation_id, cwd)
                preset_name = str(effective_preset.get("name") or preset_name)
                current_argv = apply_preset_to_argv(
                    current_argv,
                    last_conversation_id,
                    effective_preset,
                    agent=adapter.agent_id,
                )
                wake_reason = str(read_switch_state(adapter.agent_id).get("reason") or "")
                is_switch_ok = wake_reason in ("ui_switch_complete", "ui_resume", "ui_wake")
                still_pending = pending_interrupted_continue and (time.time() - pending_interrupted_at) <= 600.0
                auto_continue = bool((cfg.get("switch_policy") or {}).get("auto_continue_interrupted", True))
                if adapter.agent_id == "agy" and is_switch_ok and (was_generating or still_pending) and auto_continue and last_conversation_id:
                    # 在切号成功或手动暂停恢复（绝不在失败回滚 ui_switch_rollback 时触发）且中断前处于「生成中」时注入一次性 -i 续跑
                    current_argv = [
                        *current_argv,
                        "-i",
                        "继续未完成任务：账号已切换并恢复会话，请检查中断前正在执行的任务及子智能体（subagents / swarm）状态，自动唤醒未完成的子智能体并继续推进之前未结束的工作。",
                    ]
                    pending_interrupted_continue = False
                    pending_interrupted_at = 0.0
                elif not is_switch_ok and not still_pending:
                    pending_interrupted_continue = False
            except Exception:
                current_argv = (
                    rebuild_resume_argv(current_argv, last_conversation_id)
                    if adapter.agent_id == "agy"
                    else adapter.rebuild_resume_argv(current_argv, last_conversation_id)
                )
            update_instance("resuming", None, last_conversation_id)
            set_terminal_title(f"{project_name} · {adapter.bin_name}")
            sys.stderr.write(
                f"[{project_name} · {adapter.short_label}] 切号完成，正在恢复（{preset_name}）："
                f"{adapter.format_resume_command(current_argv)}\n"
            )
            sys.stderr.flush()
            # 若磁盘上的托管引擎代码已更新，且当前不处于回滚记忆态，则用 os.execv 原地自重载，
            # 保持原 PID、原终端标签页与会话参数不变，自动加载新版托管逻辑（覆盖 agy / codex / claude）。
            try:
                cur_mtime = Path(__file__).stat().st_mtime
                entry_path = Path(sys.argv[0])
                if (
                    engine_mtime > 0.0
                    and cur_mtime != engine_mtime
                    and not pending_interrupted_continue
                    and entry_path.exists()
                    and entry_path.name.endswith("-wrap")
                ):
                    restore_terminal_attrs(saved_tty_attrs)
                    sys.stderr.write(f"[{project_name} · {adapter.short_label}] 检测到 ShellKeep 托管引擎已更新，正在原地热重载…\n")
                    sys.stderr.flush()
                    os.execv(sys.executable, [sys.executable, str(entry_path), *current_argv])
            except OSError:
                pass
    finally:
        restore_terminal_attrs(saved_tty_attrs)
        try:
            instance_file.unlink(missing_ok=True)
        except OSError:
            pass
