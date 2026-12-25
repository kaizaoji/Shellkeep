"""Magpie 后端适配器：统一复用本机官方 magpie CLI 管理 agy-cli / codex / claude 多账号与实时额度。

防雪崩安全架构（v0.2.17+）：
1. 独立进程组 + 安全工作目录 + 活跃探针登记表：所有 magpie 子进程在 start_new_session=True 与安全临时目录（/tmp）下启动，
   超时、异常或服务关闭时整组 os.killpg(SIGTERM -> SIGKILL)，绝不继承 ~/Desktop 触发 macOS TCC 桌面目录风暴。
2. 严苛归属验证的跨会话孤儿探针管理：
   - 源头避让（Fail-Closed）：拉起任何 Claude 列表/额度探测前扫描无控制终端的 `claude (-p|--print) /usage` 进程；
     若 `ps` 扫描自身超时/失败，或发现已有存活探针（无论主动或被动查询），一律源头避让绝不叠加！
   - 零误杀归属收割：仅收割同时满足 `tty` 无控制终端、`ppid == 1`（父进程已死，绝不误杀 Magpie.app 正在等待的正常探针）、
     `lsof` 证实 `cwd` 位于 `magpie-claude-*` / `.config/magpie` 专属目录、且属于本轮超时窗口新派生（或超期 ≥120s 僵死）的孤儿，
     并在 SIGTERM 与 SIGKILL 前双重核验 `(pid, lstart)` 进程启动时间，100% 杜绝误杀用户后台任务与 PID 复用风险。
3. 单飞互斥（Single-Flight 有界等待）+ 独立单调时钟退避（列表与刷额分离，60s -> 120s -> 300s -> 600s）。
4. 轮询低频缓存优先：后台常规轮询对 Claude 走 ≥10 分钟缓存门控。
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import signal
import stat
import subprocess
import tempfile
import threading
import time
from typing import Any

from ..adapters import AGENT_ORDER, get_adapter, normalize_agent_id
from .. import engine
from .base import AccountProvider


HOME = Path.home()
_FRESH_QUOTA_LOCK = threading.Lock()
_FRESH_QUOTA_CACHE: dict[tuple[str, str], dict[str, Any]] = {}
_FRESH_QUOTA_LOADED_PATH: Path | None = None

# 活跃子进程组登记表（用于服务收到 SIGTERM / 退出时统一清理，防止遗留独立会话子进程）
_ACTIVE_PGRP_LOCK = threading.Lock()
_ACTIVE_PGRP_PROCS: set[subprocess.Popen[Any]] = set()

# 单飞锁与连续失败指数退避状态（全部采用 time.monotonic() 单调时钟，列表查询与额度刷新退避独立管理）
_AGENT_STATE_LOCK = threading.Lock()
_AGENT_FLIGHT_LOCKS: dict[str, threading.Lock] = {}
_AGENT_LIST_FAIL_STREAK: dict[str, int] = {}
_AGENT_LIST_BACKOFF_UNTIL: dict[str, float] = {}
_AGENT_LIST_LAST_ERROR: dict[str, str] = {}
_AGENT_REFRESH_FAIL_STREAK: dict[str, int] = {}
_AGENT_REFRESH_BACKOFF_UNTIL: dict[str, float] = {}
_AGENT_REFRESH_LAST_ERROR: dict[str, str] = {}
_AGENT_LAST_ACCOUNTS: dict[str, list[dict[str, Any]]] = {}
_AGENT_LAST_LIST_MONO: dict[str, float] = {}

# 兼容旧测试访问名（与 _AGENT_LIST_* 同步镜像）
_AGENT_FAIL_STREAK = _AGENT_LIST_FAIL_STREAK
_AGENT_BACKOFF_UNTIL = _AGENT_LIST_BACKOFF_UNTIL
_AGENT_LAST_ERROR = _AGENT_LIST_LAST_ERROR
_AGENT_LAST_LIST_AT = _AGENT_LAST_LIST_MONO

_BACKOFF_SCHEDULE_SEC = (60.0, 120.0, 300.0, 600.0)
CLAUDE_PASSIVE_LIST_MIN_INTERVAL_SEC = 600.0
CLAUDE_STALE_ORPHAN_MIN_AGE_SEC = 120.0


def _get_agent_flight_lock(ag: str) -> threading.Lock:
    with _AGENT_STATE_LOCK:
        lk = _AGENT_FLIGHT_LOCKS.get(ag)
        if lk is None:
            lk = threading.Lock()
            _AGENT_FLIGHT_LOCKS[ag] = lk
        return lk


def _clean_subprocess_env(*, force_c_locale: bool = False) -> dict[str, str]:
    """清理子进程环境变量：剥离 PWD/OLDPWD/COLUMNS；对 ps/lsof 等解析类调用强制 LC_ALL=C 杜绝中文本地化导致列解析失明。"""
    env = os.environ.copy()
    env.pop("PWD", None)
    env.pop("OLDPWD", None)
    env.pop("COLUMNS", None)
    if force_c_locale:
        env["LC_ALL"] = "C"
        env["LANG"] = "C"
    return env


def _is_tcc_sensitive_path_str(path_str: str) -> bool:
    norm = os.path.normpath(path_str)
    home_norm = os.path.normpath(str(HOME))
    for sub in ("Desktop", "Documents", "Downloads", "Library/Mobile Documents"):
        pref = os.path.join(home_norm, sub)
        if norm == pref or norm.startswith(pref + os.sep):
            return True
    return False


def _safe_subprocess_cwd() -> str:
    """返回绝对不位于 ~/Desktop / ~/Documents / ~/Downloads 下且经 lstat 校验属主与非符号链接的安全 0700 工作目录。"""
    uid = os.getuid()
    candidates = [
        Path(tempfile.gettempdir()) / f"shellkeep-probe-{uid}",
        Path("/tmp") / f"shellkeep-probe-{uid}",
    ]
    for base in candidates:
        try:
            parent_norm = os.path.normpath(str(base.parent))
            if _is_tcc_sensitive_path_str(parent_norm):
                continue
            base.mkdir(parents=True, exist_ok=True, mode=0o700)
            st = os.lstat(base)
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode) or st.st_uid != uid:
                continue
            os.chmod(base, 0o700)
            return str(base)
        except OSError:
            continue
    return "/tmp"


def _parse_ps_etime_seconds(raw_etime: str) -> int:
    """将 macOS `ps -o etime=` 输出（如 `02:15`、`01:02:03`、`2-03:04:05`）解析为秒数。"""
    s = raw_etime.strip()
    if not s:
        return 0
    days = 0
    if "-" in s:
        d_part, s = s.split("-", 1)
        try:
            days = int(d_part)
        except ValueError:
            days = 0
    parts = s.split(":")
    try:
        nums = [int(x) for x in parts]
    except ValueError:
        return 0
    if len(nums) == 2:
        return days * 86400 + nums[0] * 60 + nums[1]
    if len(nums) == 3:
        return days * 86400 + nums[0] * 3600 + nums[1] * 60 + nums[2]
    return 0


def _is_claude_usage_probe_cmdline(cmdline: str) -> bool:
    """严格判定命令行是否为非交互式 `claude (-p|--print) /usage` 额度探针：
    - 可执行文件必须精确为 `claude`、`.../claude/versions/<ver>` 或 `node .../claude.../cli.js`（拒绝 `claude-job` 等无关程序）；
    - `-p` 或 `--print` 之后必须紧邻独立的 `/usage` 参数（拒绝 `claude -p fix bug in /usage docs` 等正常用户任务）。
    """
    if not cmdline:
        return False
    try:
        tokens = shlex.split(cmdline)
    except ValueError:
        tokens = cmdline.split()
    if not tokens:
        return False

    exe_path = tokens[0].lower()
    exe_name = os.path.basename(exe_path)
    arg_start = 1
    if exe_name in ("node", "nodejs") and len(tokens) > 1:
        script_low = tokens[1].lower()
        script_base = os.path.basename(script_low)
        if "claude" in script_low and script_base in ("claude", "cli.js", "claude.js", "claude.mjs"):
            is_claude_bin = True
            arg_start = 2
        else:
            is_claude_bin = False
    else:
        is_claude_bin = (
            exe_name == "claude"
            or bool(re.search(r"/claude/versions/[^/]+$", exe_path))
        )
    if not is_claude_bin:
        return False

    for idx in range(arg_start, len(tokens) - 1):
        if tokens[idx] in ("-p", "--print") and tokens[idx + 1] == "/usage":
            return True
    return False


def _read_pid_lstart(pid: int) -> str:
    """读取指定 PID 的内核精确启动时间字符串（强制 LC_ALL=C，用于信号发送前防 PID 复用核验）。"""
    try:
        p = subprocess.run(
            ["ps", "-ww", "-p", str(pid), "-o", "lstart="],
            capture_output=True,
            text=True,
            timeout=2,
            cwd=_safe_subprocess_cwd(),
            env=_clean_subprocess_env(force_c_locale=True),
            stdin=subprocess.DEVNULL,
            check=False,
        )
        if p.returncode != 0:
            return ""
        return " ".join((p.stdout or "").split())
    except Exception:
        return ""


def _snapshot_descendants(root_pid: int) -> list[tuple[int, str]]:
    """在终止父进程（如 magpie）之前，沿 ppid 树拍下其全部后代（含已调用 setsid 脱离进程组的孙进程）的 `(pid, lstart)` 血统快照。"""
    if root_pid <= 1:
        return []
    try:
        ps_p = subprocess.run(
            ["ps", "-ww", "-U", str(os.getuid()), "-o", "pid=,ppid=,lstart="],
            capture_output=True,
            text=True,
            timeout=2.5,
            cwd=_safe_subprocess_cwd(),
            env=_clean_subprocess_env(force_c_locale=True),
            stdin=subprocess.DEVNULL,
            check=False,
        )
        if ps_p.returncode != 0:
            return []
    except Exception:
        return []
    row_re = re.compile(r"^\s*(\d+)\s+(\d+)\s+([A-Za-z]{3}\s+[A-Za-z]{3}\s+\d+\s+\d{2}:\d{2}:\d{2}\s+\d{4})\s*$")
    children_map: dict[int, list[tuple[int, str]]] = {}
    for ln in (ps_p.stdout or "").splitlines():
        m = row_re.match(ln)
        if not m:
            continue
        pid_v = int(m.group(1))
        ppid_v = int(m.group(2))
        lst_v = " ".join(m.group(3).split())
        if pid_v != os.getpid():
            children_map.setdefault(ppid_v, []).append((pid_v, lst_v))

    descendants: list[tuple[int, str]] = []
    queue = [root_pid]
    seen = {root_pid}
    while queue:
        cur = queue.pop(0)
        for child_pid, child_lst in children_map.get(cur, ()):
            if child_pid in seen or child_pid <= 1:
                continue
            seen.add(child_pid)
            descendants.append((child_pid, child_lst))
            queue.append(child_pid)
    return descendants


def _reap_captured_descendants(descendants: list[tuple[int, str]], grace_sec: float = 0.25) -> list[int]:
    """按预先拍下的后代血统快照 `(pid, lstart)` 逐个核验启动时间后终止，彻底收割 setsid 逃逸孙进程且零误伤。"""
    if not descendants:
        return []
    signaled: list[tuple[int, str]] = []
    for pid, expected_lst in descendants:
        cur_lst = _read_pid_lstart(pid)
        if not cur_lst or cur_lst != expected_lst:
            continue
        try:
            os.kill(pid, signal.SIGTERM)
            signaled.append((pid, expected_lst))
        except OSError:
            continue
    if signaled:
        time.sleep(min(max(0.08, grace_sec), 0.4))
        for pid, expected_lst in signaled:
            cur_lst = _read_pid_lstart(pid)
            if not cur_lst or cur_lst != expected_lst:
                continue
            try:
                os.kill(pid, signal.SIGKILL)
            except OSError:
                pass
    return [p for p, _ in signaled]


def _batch_magpie_owned_claude_probe_cwds(pids: list[int]) -> set[int]:
    """一次批量 `lsof -a -p p1,p2,... -d cwd -Fn` 校验哪些 PID 的工作目录位于 Magpie 专属隔离目录（总耗时有界 ≤3s）。"""
    if not pids:
        return set()
    pid_csv = ",".join(str(p) for p in pids)
    try:
        lsof_p = subprocess.run(
            ["lsof", "-a", "-p", pid_csv, "-d", "cwd", "-Fn"],
            capture_output=True,
            text=True,
            timeout=3,
            cwd=_safe_subprocess_cwd(),
            env=_clean_subprocess_env(force_c_locale=True),
            stdin=subprocess.DEVNULL,
            check=False,
        )
        if lsof_p.returncode != 0 and not (lsof_p.stdout or "").strip():
            return set()
        owned: set[int] = set()
        cur_pid: int | None = None
        for ln in (lsof_p.stdout or "").splitlines():
            if ln.startswith("p") and ln[1:].isdigit():
                cur_pid = int(ln[1:])
            elif ln.startswith("n") and cur_pid is not None:
                path_val = ln[1:]
                if ("magpie-claude-" in path_val) or ("/.config/magpie/" in path_val):
                    owned.add(cur_pid)
        return owned
    except Exception:
        return set()


def _is_magpie_owned_claude_probe_cwd(pid: int) -> bool:
    return pid in _batch_magpie_owned_claude_probe_cwds([pid])


def inspect_or_reap_claude_usage_probes(
    *,
    reap_older_than_sec: float | None = None,
    owned_only_not_in: set[tuple[int, str]] | None = None,
) -> dict[str, Any]:
    """扫描当前用户的非交互 `claude -p /usage` 探针进程：
    - 返回 `{"active": [...], "killed": [...], "snapshots": {(pid, lstart), ...}, "scan_failed": bool}`；
    - 若 `ps` 超时或非 0 退出，标记 `scan_failed=True`（调用方按 Fail-Closed 停止新增探测）；
    - 收割条件（零误杀铁律）：
      1) 必须无控制终端（`tty` 为 `??`/`?`/`-`）；
      2) 必须已孤儿化（`ppid == 1`，即启动它的 `magpie` 父进程已经退出/死亡，绝不误杀 Magpie.app 仍在等待的正常探针）；
      3) 必须经 `lsof -d cwd` 证实工作目录位于 `magpie-claude-*` 或 `/.config/magpie/`（绝不触碰用户自己的后台脚本）；
      4) 若提供了 `owned_only_not_in`（本轮启动前快照），仅收割不在启动前快照中的本轮新遗留孤儿（即使刚存活几秒也能精准回收）；
         否则必须存活时长 >= `max(120s, reap_older_than_sec)`；
      5) 发送 SIGTERM 与 SIGKILL 前均复核 `lstart`，彻底杜绝 PID 复用误伤。
    """
    uid = os.getuid()
    try:
        ps_proc = subprocess.run(
            ["ps", "-ww", "-U", str(uid), "-o", "pid=,ppid=,pgid=,tty=,etime=,lstart=,command="],
            capture_output=True,
            text=True,
            timeout=4,
            cwd=_safe_subprocess_cwd(),
            env=_clean_subprocess_env(force_c_locale=True),
            stdin=subprocess.DEVNULL,
            check=False,
        )
        if ps_proc.returncode != 0 and not (ps_proc.stdout or "").strip():
            return {"active": [], "active_details": [], "killed": [], "snapshots": set(), "scan_failed": True}
    except Exception:
        return {"active": [], "active_details": [], "killed": [], "snapshots": set(), "scan_failed": True}

    active_pids: list[int] = []
    active_details: list[str] = []
    killed_pids: list[int] = []
    kill_targets: list[tuple[int, str]] = []
    snapshots: set[tuple[int, str]] = set()
    # 强制 LC_ALL=C 后 lstart 恒为 5 列英文时间: Sun Dec 13 18:35:00 2026
    line_re = re.compile(
        r"^\s*(\d+)\s+(\d+)\s+(\d+)\s+(\S+)\s+(\S+)\s+([A-Za-z]{3}\s+[A-Za-z]{3}\s+\d+\s+\d{2}:\d{2}:\d{2}\s+\d{4})\s+(.*)$"
    )
    min_stale_age = (
        max(0.0, float(reap_older_than_sec or 0.0))
        if owned_only_not_in is not None
        else (max(CLAUDE_STALE_ORPHAN_MIN_AGE_SEC, float(reap_older_than_sec)) if reap_older_than_sec is not None else None)
    )

    raw_lines = [ln for ln in (ps_proc.stdout or "").splitlines() if ln.strip()]
    parsed_rows = 0
    reap_candidates: list[tuple[int, str]] = []

    for raw_line in raw_lines:
        m = line_re.match(raw_line)
        if not m:
            continue
        parsed_rows += 1
        pid = int(m.group(1))
        ppid = int(m.group(2))
        tty = m.group(4).strip()
        etime_raw = m.group(5).strip()
        etime_sec = _parse_ps_etime_seconds(etime_raw)
        lstart = " ".join(m.group(6).split())
        cmd = m.group(7).strip()
        if pid == os.getpid() or not _is_claude_usage_probe_cmdline(cmd):
            continue
        if tty not in ("??", "?", "-"):
            continue
        ident = (pid, lstart)
        snapshots.add(ident)
        active_pids.append(pid)
        owner_hint = "孤儿" if ppid == 1 else f"父PID {ppid}"
        active_details.append(f"PID {pid}({owner_hint}, {etime_raw})")

        should_consider_reap = False
        if owned_only_not_in is not None:
            if ident not in owned_only_not_in and etime_sec >= (min_stale_age or 0.0):
                should_consider_reap = True
        elif min_stale_age is not None and etime_sec >= min_stale_age:
            should_consider_reap = True

        # 仅收割父进程已退出（ppid == 1）的候选孤儿，随后统一批量跑一次 lsof 校验 Magpie 专属工作目录
        if should_consider_reap and ppid == 1:
            reap_candidates.append(ident)

    # 自检门禁：若 ps 有输出但 0 行匹配正则（如未知系统格式变更），立即判定 scan_failed=True（Fail-Closed）绝不盲放行
    if raw_lines and parsed_rows == 0:
        return {"active": [], "active_details": [], "killed": [], "snapshots": set(), "scan_failed": True}

    if reap_candidates:
        owned_pids = _batch_magpie_owned_claude_probe_cwds([p for p, _ in reap_candidates])
        for pid, lstart in reap_candidates:
            if pid not in owned_pids:
                continue
            cur_lstart = _read_pid_lstart(pid)
            if not cur_lstart or cur_lstart != lstart:
                continue
            try:
                os.kill(pid, signal.SIGTERM)
                kill_targets.append((pid, lstart))
                killed_pids.append(pid)
            except ProcessLookupError:
                if pid in active_pids:
                    active_pids.remove(pid)
            except PermissionError:
                continue

    if kill_targets:
        time.sleep(0.35)
        for pid, expected_lstart in kill_targets:
            cur_lstart = _read_pid_lstart(pid)
            if not cur_lstart:
                if pid in active_pids:
                    active_pids.remove(pid)
                continue
            if cur_lstart != expected_lstart:
                # PID 已被新进程复用，绝对禁止发 SIGKILL
                if pid in active_pids:
                    active_pids.remove(pid)
                continue
            try:
                os.kill(pid, signal.SIGKILL)
                if pid in active_pids:
                    active_pids.remove(pid)
            except OSError:
                pass

    return {
        "active": active_pids,
        "active_details": active_details,
        "killed": killed_pids,
        "snapshots": snapshots,
        "scan_failed": False,
    }


def _kill_process_group_safely(proc: subprocess.Popen[Any], grace_sec: float = 0.4) -> None:
    """整组+全血统终止 start_new_session=True 的子进程树：
    1) 在杀组长之前先沿 ppid 拍下全部后代血统快照（抓获已调用 setsid 逃出进程组的孙进程）；
    2) 对进程组发 SIGTERM，期间不提前调用 proc.poll()/wait() 回收组长僵尸态（钉住 PGID 防止复用），随后补发整组 SIGKILL 并 wait；
    3) 按血统快照逐一复核 lstart 后清理残余 setsid 后代。
    """
    descendants = _snapshot_descendants(proc.pid)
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

    if proc.returncode is None:
        time.sleep(min(max(0.1, grace_sec), 0.45))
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
    if descendants:
        _reap_captured_descendants(descendants, grace_sec=min(0.25, grace_sec))


def shutdown_active_magpie_probes(grace_sec: float = 0.25) -> int:
    """服务优雅关闭时终止所有仍在运行中的 magpie 探测进程组及其 setsid 后代。"""
    with _ACTIVE_PGRP_LOCK:
        procs = list(_ACTIVE_PGRP_PROCS)
        _ACTIVE_PGRP_PROCS.clear()
    for p in procs:
        _kill_process_group_safely(p, grace_sec=grace_sec)
    return len(procs)


def _run_cmd_in_pgrp(
    cmd: list[str],
    *,
    timeout: float,
    reap_claude_probes_on_timeout: bool = False,
    pre_claude_snapshots: set[tuple[int, str]] | None = None,
) -> subprocess.CompletedProcess[str]:
    """在独立会话/进程组（start_new_session=True）与非桌面安全目录中执行外部命令；
    超时、异常中断或关闭时通过后代血统快照 + 进程组信号 + 归属兜底三重收割，彻底杜绝 setsid 孤儿泄漏。
    """
    if reap_claude_probes_on_timeout and pre_claude_snapshots is None:
        pre_scan = inspect_or_reap_claude_usage_probes()
        if not pre_scan.get("scan_failed"):
            pre_claude_snapshots = set(pre_scan.get("snapshots") or set())

    safe_cwd = _safe_subprocess_cwd()
    proc = subprocess.Popen(
        cmd,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        cwd=safe_cwd,
        env=_clean_subprocess_env(force_c_locale=False),
        start_new_session=True,
        close_fds=True,
    )
    with _ACTIVE_PGRP_LOCK:
        _ACTIVE_PGRP_PROCS.add(proc)
    try:
        stdout_data, stderr_data = proc.communicate(timeout=timeout)
        return subprocess.CompletedProcess(cmd, proc.returncode, stdout_data or "", stderr_data or "")
    except subprocess.TimeoutExpired:
        _kill_process_group_safely(proc, grace_sec=0.45)
        if reap_claude_probes_on_timeout and pre_claude_snapshots is not None:
            inspect_or_reap_claude_usage_probes(
                reap_older_than_sec=0.0,
                owned_only_not_in=pre_claude_snapshots,
            )
        raise subprocess.TimeoutExpired(cmd, timeout, output="", stderr="")
    except BaseException:
        _kill_process_group_safely(proc, grace_sec=0.35)
        if reap_claude_probes_on_timeout and pre_claude_snapshots is not None:
            inspect_or_reap_claude_usage_probes(
                reap_older_than_sec=0.0,
                owned_only_not_in=pre_claude_snapshots,
            )
        raise
    finally:
        with _ACTIVE_PGRP_LOCK:
            _ACTIVE_PGRP_PROCS.discard(proc)


def _record_list_success(ag: str, items: list[dict[str, Any]]) -> None:
    with _AGENT_STATE_LOCK:
        _AGENT_LIST_FAIL_STREAK.pop(ag, None)
        _AGENT_LIST_BACKOFF_UNTIL.pop(ag, None)
        _AGENT_LIST_LAST_ERROR.pop(ag, None)
        _AGENT_LAST_ACCOUNTS[ag] = [dict(x) for x in items if isinstance(x, dict)]
        _AGENT_LAST_LIST_MONO[ag] = time.monotonic()


def _record_list_failure(ag: str, err_msg: str) -> float:
    now_mono = time.monotonic()
    with _AGENT_STATE_LOCK:
        streak = _AGENT_LIST_FAIL_STREAK.get(ag, 0) + 1
        _AGENT_LIST_FAIL_STREAK[ag] = streak
        idx = min(streak - 1, len(_BACKOFF_SCHEDULE_SEC) - 1)
        backoff_sec = _BACKOFF_SCHEDULE_SEC[idx]
        until = now_mono + backoff_sec
        _AGENT_LIST_BACKOFF_UNTIL[ag] = until
        _AGENT_LIST_LAST_ERROR[ag] = f"{err_msg}（已触发保护退避 {int(backoff_sec)}s）"
        return until


def _record_refresh_success(ag: str) -> None:
    with _AGENT_STATE_LOCK:
        _AGENT_REFRESH_FAIL_STREAK.pop(ag, None)
        _AGENT_REFRESH_BACKOFF_UNTIL.pop(ag, None)
        _AGENT_REFRESH_LAST_ERROR.pop(ag, None)


def _record_refresh_failure(ag: str, err_msg: str) -> float:
    now_mono = time.monotonic()
    with _AGENT_STATE_LOCK:
        streak = _AGENT_REFRESH_FAIL_STREAK.get(ag, 0) + 1
        _AGENT_REFRESH_FAIL_STREAK[ag] = streak
        idx = min(streak - 1, len(_BACKOFF_SCHEDULE_SEC) - 1)
        backoff_sec = _BACKOFF_SCHEDULE_SEC[idx]
        until = now_mono + backoff_sec
        _AGENT_REFRESH_BACKOFF_UNTIL[ag] = until
        _AGENT_REFRESH_LAST_ERROR[ag] = f"{err_msg}（已触发保护退避 {int(backoff_sec)}s）"
        return until


def _get_cached_accounts_with_fresh_quota(ag: str) -> list[dict[str, Any]] | None:
    with _AGENT_STATE_LOCK:
        cached = _AGENT_LAST_ACCOUNTS.get(ag)
        if cached is None:
            return None
        cloned = [dict(x) for x in cached]
    for item in cloned:
        item["cli_agent"] = ag
        _merge_fresh_quota(ag, item)
    return cloned


def reset_magpie_runtime_guards_for_tests() -> None:
    with _AGENT_STATE_LOCK:
        _AGENT_LIST_FAIL_STREAK.clear()
        _AGENT_LIST_BACKOFF_UNTIL.clear()
        _AGENT_LIST_LAST_ERROR.clear()
        _AGENT_REFRESH_FAIL_STREAK.clear()
        _AGENT_REFRESH_BACKOFF_UNTIL.clear()
        _AGENT_REFRESH_LAST_ERROR.clear()
        _AGENT_LAST_ACCOUNTS.clear()
        _AGENT_LAST_LIST_MONO.clear()


def _quota_cache_path() -> Path:
    return engine.STATE_ROOT / "quota_cache.json"


def _ensure_quota_cache_loaded_locked() -> None:
    global _FRESH_QUOTA_LOADED_PATH
    path = _quota_cache_path()
    if _FRESH_QUOTA_LOADED_PATH == path:
        return
    _FRESH_QUOTA_CACHE.clear()
    _FRESH_QUOTA_LOADED_PATH = path
    try:
        if not path.exists():
            return
        raw = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            return
        for k, val in raw.items():
            if not isinstance(k, str) or ":" not in k or not isinstance(val, dict):
                continue
            ag, user = k.split(":", 1)
            u_clean = user.strip().lower()
            if ag and u_clean and isinstance(val.get("windows"), list):
                prev_v = _FRESH_QUOTA_CACHE.get((ag, u_clean))
                if prev_v and _parse_iso_ts(prev_v.get("readAt")) > _parse_iso_ts(val.get("readAt")):
                    continue
                _FRESH_QUOTA_CACHE[(ag, u_clean)] = val
    except Exception:
        pass


def _save_quota_cache_locked() -> None:
    path = _quota_cache_path()
    try:
        payload = {f"{ag}:{user}": val for (ag, user), val in _FRESH_QUOTA_CACHE.items()}
        engine.write_private_json(path, payload)
    except Exception:
        pass


def _parse_iso_ts(raw: Any) -> float:
    if not isinstance(raw, str) or not raw.strip():
        return 0.0
    try:
        return datetime.fromisoformat(raw.strip().replace("Z", "+00:00")).timestamp()
    except Exception:
        return 0.0


def _record_fresh_cards(ag: str, cards: list[dict[str, Any]], *, fallback_now_iso: bool = False) -> None:
    updated_users_low: set[str] = set()
    now_iso = datetime.now(timezone.utc).isoformat() if fallback_now_iso else ""
    with _FRESH_QUOTA_LOCK:
        _ensure_quota_cache_loaded_locked()
        changed = False
        for card in cards:
            if not isinstance(card, dict) or card.get("error") or card.get("readError"):
                continue
            user = str(card.get("user") or card.get("account") or "").strip()
            if not user:
                continue
            user_low = user.lower()
            windows = card.get("windows")
            if not isinstance(windows, list) or not windows:
                continue
            read_at = str(card.get("readAt") or card.get("asOf") or "").strip()
            if not read_at and now_iso:
                read_at = now_iso
            new_ts = _parse_iso_ts(read_at)
            key = (ag, user_low)
            prev = _FRESH_QUOTA_CACHE.get(key)
            prev_ts = _parse_iso_ts(prev.get("readAt")) if prev else 0.0
            if prev and prev_ts > 0 and (new_ts <= 0 or prev_ts > new_ts):
                continue
            _FRESH_QUOTA_CACHE[key] = {
                "readAt": read_at,
                "asOf": str(card.get("asOf") or read_at),
                "windows": windows,
                "plan": card.get("plan"),
                "lapsed": card.get("lapsed"),
            }
            updated_users_low.add(user_low)
            changed = True
        if changed:
            _save_quota_cache_locked()

    if updated_users_low:
        with _AGENT_STATE_LOCK:
            cached_items = _AGENT_LAST_ACCOUNTS.get(ag)
            if cached_items:
                for item in cached_items:
                    if isinstance(item, dict) and str(item.get("user") or "").strip().lower() in updated_users_low:
                        _merge_fresh_quota(ag, item)


def _merge_fresh_quota(ag: str, item: dict[str, Any]) -> None:
    user = str(item.get("user") or "").strip()
    if not user:
        return
    user_low = user.lower()
    with _FRESH_QUOTA_LOCK:
        _ensure_quota_cache_loaded_locked()
        fresh = _FRESH_QUOTA_CACHE.get((ag, user_low)) or _FRESH_QUOTA_CACHE.get((ag, user))
    if not fresh:
        return
    item_ts = _parse_iso_ts(item.get("readAt") or item.get("asOf"))
    fresh_ts = _parse_iso_ts(fresh.get("readAt"))
    if fresh_ts > item_ts or (fresh_ts > 0 and not item.get("windows") and fresh.get("windows")):
        item["windows"] = fresh["windows"]
        item["readAt"] = fresh["readAt"]
        if fresh.get("asOf"):
            item["asOf"] = fresh["asOf"]
        if fresh.get("plan"):
            item["plan"] = fresh["plan"]
        if fresh.get("lapsed") is not None:
            item["lapsed"] = fresh["lapsed"]


def parse_magpie_accounts_json(raw_output: str) -> list[dict[str, Any]]:
    """解析 magpie accounts <agent> --json 输出（自动跳过前置插件日志行）。"""
    text = raw_output.strip()
    if not text:
        return []
    start = text.find("[")
    end = text.rfind("]")
    if start == -1 or end == -1 or end < start:
        raise ValueError(f"无法从 magpie 输出解析账号 JSON：{text[:200]}")
    data = json.loads(text[start : end + 1])
    if not isinstance(data, list):
        raise ValueError("magpie 账号输出格式不是数组")
    return data


def resolve_magpie_binary() -> str | None:
    env_bin = os.environ.get("MAGPIE_BIN")
    if env_bin:
        p = Path(env_bin).expanduser()
        if p.is_file():
            return str(p.resolve())
    for candidate in (
        shutil.which("magpie"),
        str(HOME / ".local/bin/magpie"),
        "/Applications/magpie.app/Contents/MacOS/magpie",
    ):
        if candidate and Path(candidate).exists():
            return str(Path(candidate).resolve())
    return None


class MagpieProvider(AccountProvider):
    name = "magpie"
    display_name = "Magpie（三端多账号池 + 实时额度）"
    supports_direct_switch = True
    supports_multi_quota = True

    def is_available(self) -> bool:
        return resolve_magpie_binary() is not None

    def list_accounts(self, agent: str = "agy", *, passive: bool = False) -> list[dict[str, Any]]:
        ag = normalize_agent_id(agent)
        if ag in ("kimi", "deepseek", "pi"):
            from .native import NativeProvider
            return NativeProvider().list_accounts(ag, query_usage=False)
        magpie_bin = resolve_magpie_binary()
        if not magpie_bin:
            raise FileNotFoundError("未找到 magpie 命令")

        now_mono = time.monotonic()
        # 1) 后台常规轮询对 Claude 优先复用缓存（10 分钟内不重复拉起 magpie accounts claude）
        if passive and ag == "claude":
            with _AGENT_STATE_LOCK:
                last_mono = _AGENT_LAST_LIST_MONO.get(ag, 0.0)
            if last_mono > 0 and (now_mono - last_mono) < CLAUDE_PASSIVE_LIST_MIN_INTERVAL_SEC:
                cached = _get_cached_accounts_with_fresh_quota(ag)
                if cached is not None:
                    return cached

        # 2) 连续超时/失败退避期检查
        with _AGENT_STATE_LOCK:
            backoff_until = _AGENT_LIST_BACKOFF_UNTIL.get(ag, 0.0)
            last_err = _AGENT_LIST_LAST_ERROR.get(ag, "")
        if passive and now_mono < backoff_until:
            cached = _get_cached_accounts_with_fresh_quota(ag)
            if cached is not None:
                return cached
            left = int(backoff_until - now_mono) + 1
            raise RuntimeError(f"{last_err or 'Magpie 查询退避保护中'}（剩余 {left}s）")

        flight_lock = _get_agent_flight_lock(ag)
        acquired = flight_lock.acquire(blocking=False) if passive else flight_lock.acquire(timeout=12.0)
        if not acquired:
            cached = _get_cached_accounts_with_fresh_quota(ag)
            if cached is not None:
                return cached
            if passive:
                return []
            raise RuntimeError(f"{get_adapter(ag).short_label} 账号状态正在后台同步中，请稍候再试")

        try:
            pre_snapshots: set[tuple[int, str]] | None = None
            if ag == "claude":
                probe_state = inspect_or_reap_claude_usage_probes(reap_older_than_sec=CLAUDE_STALE_ORPHAN_MIN_AGE_SEC)
                if probe_state.get("scan_failed"):
                    _record_list_failure(ag, "系统进程表扫描超时，已暂停新增 Claude 探测")
                    cached = _get_cached_accounts_with_fresh_quota(ag)
                    if cached is not None:
                        return cached
                    raise RuntimeError("系统进程扫描繁忙，已自动暂停新增 Claude 探测以保护系统稳定")
                if probe_state["active"]:
                    # 无论 passive=True 还是 passive=False（含首次无缓存），只要本机已有运行中的 Claude /usage 探针，一律禁止叠加！
                    cached = _get_cached_accounts_with_fresh_quota(ag)
                    if cached is not None:
                        return cached
                    if passive:
                        return []
                    detail_txt = "、".join((probe_state.get("active_details") or [])[:3])
                    suffix = f"（{detail_txt}）" if detail_txt else ""
                    raise RuntimeError(f"检测到后台已有运行中的 Claude /usage 探针{suffix}，已自动避让以防进程堆积；若为外部 Magpie 卡住可先退出对应探针")
                pre_snapshots = set(probe_state.get("snapshots") or set())

            adapter = get_adapter(ag)
            try:
                proc = _run_cmd_in_pgrp(
                    [magpie_bin, "accounts", adapter.magpie_agent, "--json"],
                    timeout=25.0,
                    reap_claude_probes_on_timeout=(ag == "claude"),
                    pre_claude_snapshots=pre_snapshots,
                )
            except subprocess.TimeoutExpired as exc:
                msg = f"查询 Magpie ({adapter.short_label}) 账号超时（25 秒）"
                _record_list_failure(ag, msg)
                cached = _get_cached_accounts_with_fresh_quota(ag)
                if passive and cached is not None:
                    return cached
                raise RuntimeError(msg) from exc

            if proc.returncode != 0:
                err = (proc.stderr or proc.stdout).strip()
                msg = f"查询 Magpie ({adapter.short_label}) 账号失败（退出码 {proc.returncode}）：{err}"
                _record_list_failure(ag, msg)
                raise RuntimeError(msg)

            try:
                items = parse_magpie_accounts_json(proc.stdout)
            except ValueError as exc:
                msg = f"解析 Magpie ({adapter.short_label}) 账号列表失败：{exc}"
                _record_list_failure(ag, msg)
                raise RuntimeError(msg) from exc

            _record_fresh_cards(ag, items, fallback_now_iso=False)
            for item in items:
                if isinstance(item, dict):
                    item["cli_agent"] = ag
                    _merge_fresh_quota(ag, item)
            _record_list_success(ag, items)
            return items
        finally:
            flight_lock.release()

    def list_all_accounts(self, *, passive: bool = True) -> tuple[dict[str, list[dict[str, Any]]], dict[str, str]]:
        """并发查询多平台账号列表（每平台独立 Single-Flight 单飞锁、独立退避保护与独立进程组）。"""
        accounts_map: dict[str, list[dict[str, Any]]] = {ag: [] for ag in AGENT_ORDER}
        errors_map: dict[str, str] = {ag: "" for ag in AGENT_ORDER}

        def _fetch(ag: str) -> tuple[str, list[dict[str, Any]], str]:
            try:
                return ag, self.list_accounts(ag, passive=passive), ""
            except Exception as exc:
                return ag, [], str(exc)

        with ThreadPoolExecutor(max_workers=len(AGENT_ORDER)) as pool:
            for ag, items, err in pool.map(_fetch, AGENT_ORDER):
                accounts_map[ag] = items
                errors_map[ag] = err
        return accounts_map, errors_map

    def refresh_quota(self, agent: str = "agy", user: str | None = None) -> tuple[bool, str]:
        """让 Magpie 立即重新读额度（magpie quota refresh）。"""
        ag = normalize_agent_id(agent)
        if ag in ("kimi", "deepseek", "pi"):
            return True, "已同步本地 Keychain 槽位"
        magpie_bin = resolve_magpie_binary()
        if not magpie_bin:
            return False, "未找到 magpie 命令"
        adapter = get_adapter(ag)

        flight_lock = _get_agent_flight_lock(ag)
        # 有界等待最多 4 秒：若恰好后台快速列表查询即将结束可平滑衔接；若仍在执行重型任务则返回 [BUSY] 标记（不计入外部失败退避）
        if not flight_lock.acquire(timeout=4.0):
            return False, f"[BUSY] {adapter.short_label} 正在执行另一项账号/额度探测，请稍候再试"

        try:
            pre_snapshots: set[tuple[int, str]] | None = None
            if ag == "claude":
                probe_state = inspect_or_reap_claude_usage_probes(reap_older_than_sec=CLAUDE_STALE_ORPHAN_MIN_AGE_SEC)
                if probe_state.get("scan_failed"):
                    _record_refresh_failure(ag, "系统进程表扫描超时，已暂停新增 Claude 额度探测")
                    return False, "系统进程扫描繁忙，已暂停新增 Claude 额度探测以保护系统稳定"
                if probe_state["active"]:
                    detail_txt = "、".join((probe_state.get("active_details") or [])[:3])
                    suffix = f"（{detail_txt}）" if detail_txt else ""
                    return False, f"[BUSY] 检测到后台已有运行中的 Claude /usage 额度探针{suffix}，已自动跳过本轮重复刷新"
                pre_snapshots = set(probe_state.get("snapshots") or set())

            cmd = [magpie_bin, "quota", "refresh", adapter.magpie_agent]
            if user:
                cmd.append(user)
            cmd.append("--json")
            timeout_sec = 45.0 if ag == "claude" else 65.0
            try:
                proc = _run_cmd_in_pgrp(
                    cmd,
                    timeout=timeout_sec,
                    reap_claude_probes_on_timeout=(ag == "claude"),
                    pre_claude_snapshots=pre_snapshots,
                )
            except subprocess.TimeoutExpired:
                _record_refresh_failure(ag, f"Magpie 读取 {adapter.short_label} 额度超时")
                return False, f"Magpie 读取额度超时（{int(timeout_sec)} 秒，已自动清理子进程组），请稍后再试"

            if proc.returncode != 0:
                _record_refresh_failure(ag, f"Magpie 读取 {adapter.short_label} 额度失败（退出码 {proc.returncode}）")
                return False, f"Magpie 读取 {adapter.short_label} 额度失败（退出码 {proc.returncode}）"

            try:
                cards = parse_magpie_accounts_json(proc.stdout or "[]")
            except ValueError:
                _record_refresh_failure(ag, f"Magpie 返回 {adapter.short_label} 额度 JSON 格式异常")
                return False, f"Magpie 返回的 {adapter.short_label} 额度数据格式异常"

            _record_fresh_cards(ag, cards, fallback_now_iso=True)
            req_user_low = user.strip().lower() if isinstance(user, str) and user.strip() else ""
            if req_user_low:
                matched_cards = [
                    c
                    for c in cards
                    if isinstance(c, dict)
                    and str(c.get("user") or c.get("account") or "").strip().lower() == req_user_low
                ]
                check_cards = matched_cards if matched_cards else cards
            else:
                check_cards = [c for c in cards if isinstance(c, dict)]
            errors = [
                str(c.get("error") or c.get("readError"))
                for c in check_cards
                if isinstance(c, dict) and (c.get("error") or c.get("readError"))
            ]
            if errors:
                raw_err = errors[0]
                _record_refresh_failure(ag, raw_err[:120])
                if "not eligible for Antigravity" in raw_err or "Eligibility" in raw_err:
                    return False, "该新 AGY 账号尚未完成 Google 首次资格验证：切入后在终端打开验证链接完成认证，再点「重启」即可恢复额度读取。"
                if "temporarily unavailable" in raw_err.lower():
                    return False, f"官方额度接口暂时不可用，沿用上次缓存（{raw_err[:120]}）"
                return False, f"部分账号额度读取失败：{raw_err[:160]}"
            _record_refresh_success(ag)
            return True, "已刷新"
        finally:
            flight_lock.release()

    def switch_account(self, target: str, agent: str = "agy") -> tuple[bool, str]:
        ag = normalize_agent_id(agent)
        if ag in ("kimi", "deepseek", "pi"):
            from .native import NativeProvider
            return NativeProvider().switch_account(target, agent=ag)
        magpie_bin = resolve_magpie_binary()
        if not magpie_bin:
            return False, "未找到 magpie 命令"
        adapter = get_adapter(ag)
        flight_lock = _get_agent_flight_lock(ag)
        if not flight_lock.acquire(timeout=20.0):
            return False, f"Magpie 正在执行 {adapter.short_label} 后台探测，请稍候几秒再试"
        try:
            pre_snapshots: set[tuple[int, str]] | None = None
            if ag == "claude":
                ps_st = inspect_or_reap_claude_usage_probes(reap_older_than_sec=CLAUDE_STALE_ORPHAN_MIN_AGE_SEC)
                if not ps_st.get("scan_failed"):
                    pre_snapshots = set(ps_st.get("snapshots") or set())
            try:
                sw = _run_cmd_in_pgrp(
                    [magpie_bin, "accounts", "switch", adapter.magpie_agent, target],
                    timeout=30.0,
                    reap_claude_probes_on_timeout=(ag == "claude"),
                    pre_claude_snapshots=pre_snapshots,
                )
            except subprocess.TimeoutExpired:
                return False, f"Magpie 切换 {adapter.short_label} 超时（30 秒），请核对当前账号状态后重试"
        finally:
            flight_lock.release()

        if sw.returncode != 0:
            raw_err = (sw.stderr or sw.stdout or "").strip()
            clean_lines = [
                ln.strip()
                for ln in raw_err.splitlines()
                if ln.strip()
                and "plugin: host starts with no proxy" not in ln
                and "plugin: Please provide a form" not in ln
            ]
            err = "\n".join(clean_lines) or raw_err
            return False, f"Magpie 切换 {adapter.short_label} 失败（退出码 {sw.returncode}）：{err}"
        # 切号成功后同步更新内存缓存的 active 标记并重置列表时间戳，防止返回旧 active
        target_low = target.strip().lower()
        with _AGENT_STATE_LOCK:
            _AGENT_LAST_LIST_MONO.pop(ag, None)
            cached_list = _AGENT_LAST_ACCOUNTS.get(ag)
            if cached_list:
                for item in cached_list:
                    item["active"] = str(item.get("user") or "").strip().lower() == target_low
        return True, f"已通过 Magpie 将 {adapter.short_label} 切换到 {target}"
