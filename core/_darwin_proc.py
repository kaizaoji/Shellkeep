"""macOS 原生 libSystem (libproc + sysctl) 零子进程进程表读取器（零第三方依赖、零 vnode/TCC 触碰）。

安全边界：
- 仅读取内核 `struct proc` 内存元数据（`PROC_PIDTBSDINFO`: pid/ppid/status/comm/e_tdev/start_tvsec）
  与用户栈启动参数（`sysctl CTL_KERN.KERN_PROCARGS2`），完全不调用任何 vnode 接口（如 `PROC_PIDVNODEPATHINFO`），
  100% 杜绝触发 macOS `mac_vnode_check_*` / TCC 隐私目录校验。
- 模块加载时自动对当前进程 `os.getpid()` 执行 ABI 与字段偏移自检；若未来 macOS 内核结构体变更导致自检不通过，
  自动置 `DARWIN_FAST_PROC_AVAILABLE = False`，无缝回退至 `ps` 子进程路径。
"""

from __future__ import annotations

import ctypes
import os
import sys
import time
from typing import Any


_MAXCOMLEN = 16
_PROC_ALL_PIDS = 1
_PROC_UID_ONLY = 4
_PROC_PIDTBSDINFO = 3
_SZOMB = 5
_NODEV = 0xFFFFFFFF
_S_IFCHR = 0o020000
_CTL_KERN = 1
_KERN_PROCARGS2 = 49


class _ProcBsdInfo(ctypes.Structure):
    _fields_ = [
        ("pbi_flags", ctypes.c_uint32),
        ("pbi_status", ctypes.c_uint32),
        ("pbi_xstatus", ctypes.c_uint32),
        ("pbi_pid", ctypes.c_uint32),
        ("pbi_ppid", ctypes.c_uint32),
        ("pbi_uid", ctypes.c_uint32),
        ("pbi_gid", ctypes.c_uint32),
        ("pbi_ruid", ctypes.c_uint32),
        ("pbi_rgid", ctypes.c_uint32),
        ("pbi_svuid", ctypes.c_uint32),
        ("pbi_svgid", ctypes.c_uint32),
        ("rfu_1", ctypes.c_uint32),
        ("pbi_comm", ctypes.c_char * _MAXCOMLEN),
        ("pbi_name", ctypes.c_char * (2 * _MAXCOMLEN)),
        ("pbi_nfiles", ctypes.c_uint32),
        ("pbi_pgid", ctypes.c_uint32),
        ("pbi_pjobc", ctypes.c_uint32),
        ("e_tdev", ctypes.c_uint32),
        ("e_tpgid", ctypes.c_uint32),
        ("pbi_nice", ctypes.c_int32),
        ("pbi_start_tvsec", ctypes.c_uint64),
        ("pbi_start_tvusec", ctypes.c_uint64),
    ]


_LIBC: Any = None
_TTY_DEV_CACHE: dict[int, str] = {}
_CMDLINE_CACHE: dict[tuple[int, int, str], tuple[str, str]] = {}


def _init_darwin_libc() -> tuple[Any, bool]:
    if sys.platform != "darwin" or ctypes.sizeof(_ProcBsdInfo) != 136:
        return None, False
    try:
        lib = ctypes.CDLL("/usr/lib/libSystem.B.dylib", use_errno=True)
        lib.proc_listpids.argtypes = [ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p, ctypes.c_int]
        lib.proc_listpids.restype = ctypes.c_int
        lib.proc_pidinfo.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_uint64, ctypes.c_void_p, ctypes.c_int]
        lib.proc_pidinfo.restype = ctypes.c_int
        lib.devname.argtypes = [ctypes.c_int32, ctypes.c_uint16]
        lib.devname.restype = ctypes.c_char_p
        lib.sysctl.argtypes = [
            ctypes.POINTER(ctypes.c_int),
            ctypes.c_uint,
            ctypes.c_void_p,
            ctypes.POINTER(ctypes.c_size_t),
            ctypes.c_void_p,
            ctypes.c_size_t,
        ]
        lib.sysctl.restype = ctypes.c_int

        # 启动期针对本进程自身做一次真实 ABI 自检
        info = _ProcBsdInfo()
        my_pid = os.getpid()
        ret = lib.proc_pidinfo(my_pid, _PROC_PIDTBSDINFO, 0, ctypes.byref(info), 136)
        if ret != 136 or int(info.pbi_pid) != my_pid or int(info.pbi_ppid) != os.getppid():
            return None, False
        return lib, True
    except Exception:
        return None, False


_LIBC, DARWIN_FAST_PROC_AVAILABLE = _init_darwin_libc()


def read_pid_pgid_tpgid(pid: int) -> tuple[int, int, int, str] | None:
    """零 fork 读取单个 PID 的 `(pbi_pgid, e_tpgid, e_tdev, comm)`，用于微秒级核验 TTY 前台进程组。"""
    if not DARWIN_FAST_PROC_AVAILABLE or _LIBC is None or pid <= 0:
        return None
    info = _ProcBsdInfo()
    ret = _LIBC.proc_pidinfo(int(pid), _PROC_PIDTBSDINFO, 0, ctypes.byref(info), 136)
    if ret != 136 or int(info.pbi_status) == _SZOMB:
        return None
    raw_name = bytes(info.pbi_name) or bytes(info.pbi_comm)
    comm = raw_name.split(b"\x00", 1)[0].decode("utf-8", errors="replace").strip()
    if not comm:
        comm = bytes(info.pbi_comm).split(b"\x00", 1)[0].decode("utf-8", errors="replace").strip()
    return (
        int(info.pbi_pgid),
        int(info.e_tpgid),
        int(info.e_tdev),
        comm,
    )


def list_tty_processes_fast(tty_short: str) -> list[dict[str, Any]] | None:
    """零子进程列出当前用户挂在指定 TTY（如 'ttys011'）上的全部存活进程（含 shell/vim/ssh，不做 _DEFINITE_NON_CLI_COMMS 过滤）。"""
    if not DARWIN_FAST_PROC_AVAILABLE or _LIBC is None:
        return None
    target_short = str(tty_short or "").strip()
    if target_short.startswith("/dev/"):
        target_short = target_short[5:]
    if not target_short:
        return []
    uid = os.getuid()
    byte_est = _LIBC.proc_listpids(_PROC_UID_ONLY, uid, None, 0)
    if byte_est <= 0:
        return None
    max_count = (byte_est // 4) + 64
    pid_arr = (ctypes.c_int * max_count)()
    actual_bytes = _LIBC.proc_listpids(_PROC_UID_ONLY, uid, pid_arr, max_count * 4)
    if actual_bytes <= 0:
        return None
    count = min(actual_bytes // 4, max_count)
    info = _ProcBsdInfo()
    shared_buf = ctypes.create_string_buffer(16384)
    rows: list[dict[str, Any]] = []
    for idx in range(count):
        pid = int(pid_arr[idx])
        if pid <= 0:
            continue
        ret = _LIBC.proc_pidinfo(pid, _PROC_PIDTBSDINFO, 0, ctypes.byref(info), 136)
        if ret != 136 or int(info.pbi_status) == _SZOMB:
            continue
        e_tdev = int(info.e_tdev)
        if e_tdev in (0, _NODEV):
            continue
        tname = _resolve_tty_name(e_tdev)
        if tname != target_short:
            continue
        raw_name = bytes(info.pbi_name) or bytes(info.pbi_comm)
        comm = raw_name.split(b"\x00", 1)[0].decode("utf-8", errors="replace").strip()
        if not comm:
            comm = bytes(info.pbi_comm).split(b"\x00", 1)[0].decode("utf-8", errors="replace").strip()
        cmd_res = read_pid_cmdline_fast(pid, shared_buf)
        exec_path = cmd_res[0] if cmd_res else comm
        args_str = cmd_res[1] if cmd_res else comm
        rows.append(
            {
                "pid": pid,
                "ppid": int(info.pbi_ppid),
                "pgid": int(info.pbi_pgid),
                "tpgid": int(info.e_tpgid),
                "tty": tname,
                "comm": exec_path or comm,
                "short_comm": comm,
                "args": args_str,
            }
        )
    return rows


def read_pid_bsdinfo(pid: int) -> tuple[int, str, int, int, int] | None:
    """零 fork 读取单个 PID 的 `(ppid, comm, status, e_tdev, start_tvsec)`。"""
    if not DARWIN_FAST_PROC_AVAILABLE or _LIBC is None or pid <= 0:
        return None
    info = _ProcBsdInfo()
    ret = _LIBC.proc_pidinfo(int(pid), _PROC_PIDTBSDINFO, 0, ctypes.byref(info), 136)
    if ret != 136:
        return None
    raw_name = bytes(info.pbi_name) or bytes(info.pbi_comm)
    comm = raw_name.split(b"\x00", 1)[0].decode("utf-8", errors="replace").strip()
    if not comm:
        comm = bytes(info.pbi_comm).split(b"\x00", 1)[0].decode("utf-8", errors="replace").strip()
    return (
        int(info.pbi_ppid),
        comm,
        int(info.pbi_status),
        int(info.e_tdev),
        int(info.pbi_start_tvsec),
    )


def read_pid_uid_tty_start(pid: int) -> tuple[int, str, int] | None:
    """零 fork 读取单个存活 PID 的 `(uid, tty_short, start_tvsec)`；僵尸或不存在时返回 None。"""
    if not DARWIN_FAST_PROC_AVAILABLE or _LIBC is None or pid <= 0:
        return None
    info = _ProcBsdInfo()
    ret = _LIBC.proc_pidinfo(int(pid), _PROC_PIDTBSDINFO, 0, ctypes.byref(info), 136)
    if ret != 136 or int(info.pbi_status) == _SZOMB:
        return None
    return (
        int(info.pbi_uid),
        _resolve_tty_name(int(info.e_tdev)),
        int(info.pbi_start_tvsec),
    )


def _resolve_tty_name(e_tdev: int) -> str:
    if e_tdev in (0, _NODEV):
        return "??"
    cached = _TTY_DEV_CACHE.get(e_tdev)
    if cached is not None:
        return cached
    tty_str = ""
    if _LIBC is not None:
        try:
            dev_signed = ctypes.c_int32(e_tdev).value
            raw = _LIBC.devname(dev_signed, _S_IFCHR)
            if raw:
                decoded = raw.decode("utf-8", errors="replace").strip()
                if decoded and decoded != "??":
                    tty_str = decoded
        except Exception:
            tty_str = ""
    # 仅缓存成功解析出的真实设备名；devname() 失败时返回空串 ""（不确定）且不缓存，绝不冒充 "??"（无控制终端）
    if tty_str and len(_TTY_DEV_CACHE) < 256:
        _TTY_DEV_CACHE[e_tdev] = tty_str
    return tty_str


def read_pid_cmdline_fast(pid: int, shared_buf: ctypes.Array[ctypes.c_char] | None = None) -> tuple[str, str] | None:
    """通过 `sysctl CTL_KERN.KERN_PROCARGS2` 读取进程 `(exec_path, space_joined_args)`。"""
    if not DARWIN_FAST_PROC_AVAILABLE or _LIBC is None or pid <= 0:
        return None
    mib = (ctypes.c_int * 3)(_CTL_KERN, _KERN_PROCARGS2, int(pid))
    if shared_buf is not None:
        size = ctypes.c_size_t(len(shared_buf))
        rc = _LIBC.sysctl(mib, 3, shared_buf, ctypes.byref(size), None, 0)
        if rc == 0 and size.value >= 5:
            raw = ctypes.string_at(shared_buf, size.value)
        else:
            raw = b""
    else:
        raw = b""

    if not raw:
        needed = ctypes.c_size_t(0)
        if _LIBC.sysctl(mib, 3, None, ctypes.byref(needed), None, 0) != 0 or needed.value < 5:
            return None
        cap = min(max(needed.value + 512, 4096), 262144)
        dyn_buf = ctypes.create_string_buffer(cap)
        size2 = ctypes.c_size_t(cap)
        if _LIBC.sysctl(mib, 3, dyn_buf, ctypes.byref(size2), None, 0) != 0 or size2.value < 5:
            return None
        raw = ctypes.string_at(dyn_buf, size2.value)

    argc = int.from_bytes(raw[:4], sys.byteorder, signed=True)
    if argc <= 0 or argc > 4096:
        return None
    pos = 4
    n = len(raw)
    end_exec = raw.find(b"\x00", pos)
    if end_exec < 0:
        return None
    exec_path = raw[pos:end_exec].decode("utf-8", errors="replace")
    pos = end_exec + 1
    while pos < n and raw[pos] == 0:
        pos += 1
    argv: list[str] = []
    for _ in range(argc):
        if pos >= n:
            break
        nxt = raw.find(b"\x00", pos)
        if nxt < 0:
            argv.append(raw[pos:].decode("utf-8", errors="replace"))
            break
        argv.append(raw[pos:nxt].decode("utf-8", errors="replace"))
        pos = nxt + 1
    if not argv:
        return None
    return exec_path, " ".join(argv)


_DEFINITE_NON_CLI_COMMS = frozenset({
    "zsh", "-zsh", "bash", "-bash", "fish", "-fish", "sh", "-sh",
    "login", "tmux", "sleep", "cat", "less", "more", "tail", "head",
})


def snapshot_user_processes_fast() -> tuple[dict[int, tuple[int, str, int]], list[dict[str, Any]]] | None:
    """零子进程扫描当前用户全部进程：
    返回 `(proc_graph, tty_live_rows)`:
    - `proc_graph`: `{pid: (ppid, comm, start_tvsec)}`（含无 TTY 的中间宿主，供终端识别与受管树追溯 0-fork 查表）；
    - `tty_live_rows`: 具备控制终端且非僵尸进程的活跃条目列表 `[{"pid", "ppid", "tty", "comm", "args", "start_tvsec"}, ...]`。
    """
    if not DARWIN_FAST_PROC_AVAILABLE or _LIBC is None:
        return None
    uid = os.getuid()
    byte_est = _LIBC.proc_listpids(_PROC_UID_ONLY, uid, None, 0)
    if byte_est <= 0:
        return None
    max_count = (byte_est // 4) + 64
    pid_arr = (ctypes.c_int * max_count)()
    actual_bytes = _LIBC.proc_listpids(_PROC_UID_ONLY, uid, pid_arr, max_count * 4)
    if actual_bytes <= 0:
        return None
    count = min(actual_bytes // 4, max_count)

    proc_graph: dict[int, tuple[int, str, int]] = {}
    tty_candidates: list[tuple[int, int, str, int, int]] = []
    info = _ProcBsdInfo()

    for idx in range(count):
        pid = int(pid_arr[idx])
        if pid <= 0:
            continue
        ret = _LIBC.proc_pidinfo(pid, _PROC_PIDTBSDINFO, 0, ctypes.byref(info), 136)
        if ret != 136:
            continue
        ppid = int(info.pbi_ppid)
        status = int(info.pbi_status)
        e_tdev = int(info.e_tdev)
        start_tvsec = int(info.pbi_start_tvsec)
        raw_name = bytes(info.pbi_name)
        comm = raw_name.split(b"\x00", 1)[0].decode("utf-8", errors="replace").strip()
        if not comm:
            comm = bytes(info.pbi_comm).split(b"\x00", 1)[0].decode("utf-8", errors="replace").strip()
        proc_graph[pid] = (ppid, comm, start_tvsec)
        if status == _SZOMB or e_tdev in (0, _NODEV):
            continue
        if os.path.basename(comm).lower() in _DEFINITE_NON_CLI_COMMS:
            continue
        tty_candidates.append((pid, ppid, comm, e_tdev, start_tvsec))

    if not proc_graph:
        return None

    if _CMDLINE_CACHE:
        dead_keys = [k for k in _CMDLINE_CACHE if k[0] not in proc_graph]
        for dk in dead_keys:
            _CMDLINE_CACHE.pop(dk, None)
        if len(_CMDLINE_CACHE) > 512:
            _CMDLINE_CACHE.clear()

    now_sec = int(time.time())
    shared_buf = ctypes.create_string_buffer(32768)
    tty_rows: list[dict[str, Any]] = []
    for pid, ppid, comm, e_tdev, start_tvsec in tty_candidates:
        tty_name = _resolve_tty_name(e_tdev)
        if tty_name in ("??", "?"):
            continue
        cache_key = (pid, start_tvsec, comm)
        cmd_res = _CMDLINE_CACHE.get(cache_key)
        if cmd_res is None:
            cmd_res = read_pid_cmdline_fast(pid, shared_buf)
            if cmd_res is None:
                continue
            if start_tvsec > 0 and (now_sec - start_tvsec) >= 2:
                _CMDLINE_CACHE[cache_key] = cmd_res
        exec_path, args_str = cmd_res
        tty_rows.append(
            {
                "pid": pid,
                "ppid": ppid,
                "tty": tty_name,
                "comm": exec_path or comm,
                "args": args_str,
                "start_tvsec": start_tvsec,
            }
        )
    return proc_graph, tty_rows
