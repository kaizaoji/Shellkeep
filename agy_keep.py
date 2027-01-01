#!/usr/bin/env python3
"""agy-keep：Antigravity CLI（agy）跨终端会话托管与无缝切号工具。

入口分发：
- agy-wrap [原 agy 参数]     ：在前台托管 agy，切号时自动捕获会话 ID、优雅退出并原位恢复
- agy-keep [命令/参数]       ：一键切号、查看受管终端、启动本地 Web 控制台（agy-keep ui）
- agy-switch [参数]          ：agy-keep 的兼容别名
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import sys
import time
from typing import Any

# 若从已签名的 macOS App 包（ShellKeep.app/Contents/Resources/runtime）内启动，
# 禁止在包内写入 __pycache__/*.pyc，确保 codesign Sealed Resources 永久有效不被破坏（防 macOS TCC -67062 校验退化）
PROJECT_ROOT = Path(__file__).resolve().parent
if ".app/Contents/" in str(PROJECT_ROOT):
    sys.dont_write_bytecode = True
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

# 超轻内存快路径：`shellkeep mcp` 会被每个 AI CLI 会话常驻拉起（本机常有 15+ 并发实例），
# 在导入 core.engine / adapters 之前直接分发至纯标准库 stdio MCP，单进程可省数 MB 常驻 RSS。
if (
    __name__ == "__main__"
    and len(sys.argv) >= 2
    and sys.argv[1] == "mcp"
    and Path(sys.argv[0]).name not in ("agy-wrap", "codex-wrap", "claude-wrap")
):
    from core.mcp_server import run_stdio_server

    raise SystemExit(run_stdio_server())

# 极致内存优化：顶层仅导入轻量托管引擎（`*-wrap` 常驻终端进程绝不导入 4,600+ 行 core.server / http.server / urllib / providers）
from core import __version__, engine


def _fmt_pct_cli(val: float) -> str:
    v = max(0.0, min(100.0, float(val)))
    if v <= 0.0:
        return "0"
    if v >= 100.0:
        return "100"
    if abs(v - round(v)) < 1e-5:
        return str(int(round(v)))
    return f"{min(99.99, max(0.01, round(v, 2))):.2f}"


def summarize_windows(account: dict[str, Any]) -> str:
    parts: list[str] = []
    for win in account.get("windows") or []:
        name = str(win.get("name") or win.get("pool") or "")
        rem = win.get("remaining")
        if isinstance(rem, (int, float)):
            parts.append(f"{name}: 剩余 {_fmt_pct_cli(float(rem))}%")
    return " | ".join(parts) if parts else "无额度信息"


def print_status_list() -> int:
    instances = engine.load_live_instances(cleanup_stale=True, refresh_cid=True, agent=None)
    unmanaged = engine.get_unmanaged_processes(instances, agent=None)

    print(f"受管终端数量（AGY / Codex / Claude）：{len(instances)}")
    for idx, inst in enumerate(instances, start=1):
        ag = str(inst.get("agent") or "agy").upper()
        print(
            f"  [{idx}] [{ag}] wrap_pid={inst['wrap_pid']} child_pid={inst.get('child_pid')} "
            f"状态={inst.get('state')} 终端={inst.get('tty')}"
        )
        print(f"      目录: {inst.get('cwd')}")
        print(f"      恢复命令: {inst.get('resume_command')}")

    if unmanaged:
        print(f"\n发现 {len(unmanaged)} 个未通过 wrap 启动的野生 CLI 进程：")
        for p in unmanaged:
            ag = str(p.get("agent") or "agy").upper()
            print(f"  - [{ag}] PID={p['pid']} TTY={p['tty']} 项目={p.get('project') or '-'} 命令={p['args'][:90]}")
    else:
        print("\n未发现其他未受管的野生 CLI 进程。")
    return 0


def pick_account_interactively(accounts: list[dict[str, Any]]) -> str | None:
    print("\n可选账号：")
    for idx, acc in enumerate(accounts, start=1):
        mark = "（当前）" if acc.get("active") else ""
        print(f"  [{idx}] {acc.get('user')} {mark}")
        print(f"      {summarize_windows(acc)}")
    try:
        choice = input("\n请输入要切换的账号编号（直接回车取消）：").strip()
    except (EOFError, KeyboardInterrupt):
        return None
    if not choice or not choice.isdigit():
        return None
    num = int(choice)
    if num < 1 or num > len(accounts):
        print("编号超出范围，已取消。")
        return None
    return str(accounts[num - 1].get("user") or "")


def wait_for_gui_account_change(
    provider: Any,
    before_active: str | None,
    *,
    agent: str = "agy",
    hot_switch: bool = False,
) -> str | None:
    print("\n============================================================")
    print(f"当前账号：{before_active or '未知'}")
    if provider.name == "magpie":
        print("现在请打开 Magpie 界面点击切换到新账号。")
        if hot_switch:
            print("脚本正在自动检测切换结果（在线终端无需退出重启；也可按回车结束等待，按 Ctrl+C 取消）。")
        else:
            print("脚本正在自动检测切换结果（切完会自动恢复全部终端；也可按回车立即恢复，按 Ctrl+C 取消）。")
    else:
        if hot_switch:
            print("当前为无 Magpie 独立模式：请在完成官方重新登录后按回车确认（在线终端无需退出，按 Ctrl+C 取消）。")
        else:
            print("当前为无 Magpie 独立模式：请在完成官方重新登录后按回车，全部终端将自动原位恢复（按 Ctrl+C 取消）。")
    print("============================================================")

    import select

    def _read_cur_active() -> str | None:
        return provider.get_active_account() if agent == "agy" else provider.get_active_account(agent)

    last_poll = 0.0
    stdin_is_tty = sys.stdin.isatty()
    while True:
        if stdin_is_tty:
            rlist, _, _ = select.select([sys.stdin], [], [], 0.25)
            if rlist:
                sys.stdin.readline()
                try:
                    return _read_cur_active()
                except Exception:
                    return before_active
        else:
            time.sleep(0.25)

        if provider.name == "magpie":
            now = time.time()
            if now - last_poll >= 1.2:
                last_poll = now
                try:
                    cur = _read_cur_active()
                    if cur and cur != before_active:
                        print(f"\n检测到 Magpie 已切换到新账号：{cur}")
                        return cur
                except Exception:
                    pass


COMMAND_NAMES = ("shellkeep", "agy-wrap", "codex-wrap", "claude-wrap", "agy-keep", "agy-switch")


def replace_symlink_atomic(target: Path | str, link_path: Path) -> None:
    """同目录临时软链 + os.replace：任何时刻命令都可用，不会出现「先删后建」的空窗。"""
    tmp_link = link_path.with_name(f".{link_path.name}.{os.getpid()}.{time.time_ns()}.tmp")
    os.symlink(str(target), tmp_link)
    try:
        os.replace(tmp_link, link_path)
    except OSError:
        tmp_link.unlink(missing_ok=True)
        raise


def install_symlinks(bin_dir: Path, target: Path) -> list[tuple[Path, bool]]:
    """把 6 个命令链接指向 target，返回 [(链接路径, 是否有改动)]。

    必须比较 readlink 原文：旧链接经兼容软链也会落到同一文件，只看 resolve() 会误判为「已正确」而永远留在旧路径。
    若目标路径已是用户自建的普通文件（非软链），一律拒绝静默覆盖。
    """
    bin_dir.mkdir(parents=True, exist_ok=True)
    results: list[tuple[Path, bool]] = []
    for name in COMMAND_NAMES:
        link_path = bin_dir / name
        if os.path.lexists(link_path) and not link_path.is_symlink():
            raise OSError(f"目标路径不是软链接，拒绝覆盖普通文件：{link_path}")
        if link_path.is_symlink() and os.readlink(link_path) == str(target):
            results.append((link_path, False))
            continue
        replace_symlink_atomic(target, link_path)
        results.append((link_path, True))
    return results


def install_commands() -> int:
    source = Path(__file__).resolve()
    # 若从已签名的 ShellKeep.app 包内执行安装，绝不修改包内文件权限元数据，确保 Sealed Resources 完整
    if ".app/Contents/" not in str(source):
        try:
            os.chmod(source, 0o755)
        except OSError:
            pass
    for link_path, changed in install_symlinks(engine.BIN_DIR, source):
        print(f"{'已安装' if changed else '已存在正确软链接'}：{link_path} -> {source}")
    print("\n安装完成！请确认 ~/.local/bin 已在 PATH 中。")
    print("日常启动：agy-wrap / codex-wrap / claude-wrap")
    print("控制台：shellkeep ui（或直接打开 ~/Applications/ShellKeep.app）")
    return 0


def uninstall_commands() -> int:
    source = Path(__file__).resolve()
    for name in COMMAND_NAMES:
        link_path = engine.BIN_DIR / name
        if link_path.is_symlink():
            if link_path.resolve() == source:
                link_path.unlink()
                print(f"已移除：{link_path}")
            else:
                print(f"跳过非本脚本创建的软链接：{link_path}")
        elif link_path.exists():
            print(f"跳过普通文件（未删除）：{link_path}")
        else:
            print(f"未安装：{link_path}")
    return 0


def print_help() -> None:
    print(
        f"ShellKeep v{__version__}（命令 shellkeep，兼容 agy-keep / agy-switch）— 多终端 AI CLI 会话托管与无缝切号\n\n"
        "常用命令：\n"
        "  agy-wrap / codex-wrap / claude-wrap [原参数]  前台托管对应 CLI，支持切号自动暂停与原位恢复\n"
        "  shellkeep                 默认模式：暂停全部终端 -> 等 Magpie 界面切号 -> 自动恢复\n"
        "  shellkeep ui [--port 19527] [--lan]  启动本地 Web 控制台（默认 127.0.0.1:19527，带访问令牌）\n"
        "  shellkeep --pick          在终端列出各账号剩余额度并按编号选择切号\n"
        "  shellkeep <账号邮箱/别名>  命令行免交互直切到指定账号并恢复全部终端\n"
        "  shellkeep list            查看当前受管终端与未受管的野生进程\n"
        "  shellkeep memory [list|restore|restore-project|pin|note|delete|prune]\n"
        "                            查看与一键恢复按项目保存的意外断开/历史终端会话记忆\n"
        "  shellkeep terminals [--json] [--project 名称] [--agent agy|claude|codex|pi] [--all]\n"
        "                            经 AI 网关列出终端（默认只列当前项目，需在设置里开启 AI 接入）\n"
        "  shellkeep msg <read|reply|ask|wait> ...\n"
        "                            无 MCP 终端直接读取【AI总线来信】、回传答复或向其他终端提问\n"
        "  shellkeep mcp             启动 Stdio MCP 服务（供 Antigravity / Claude Code / Codex 接入）\n"
        "  shellkeep mcp-clients [scan|mount <客户端>|mount-all|probe]\n"
        "                            自动发现并一键打通本机全部 AI 客户端（零 TCC 沙盒启动器）\n"
        "  shellkeep shell-init      输出自动纳管片段：eval \"$(shellkeep shell-init)\"\n"
        "  shellkeep snapshot        刷新并打印恢复命令快照（不暂停、不切号）\n"
        "  shellkeep resume          手动唤醒所有处于暂停状态的受管终端\n"
        "  shellkeep install         安装 shellkeep / agy-wrap / agy-keep 等命令到 ~/.local/bin\n"
        "  shellkeep uninstall       卸载 ~/.local/bin 下的软链接"
    )


def run_mcp_clients_cli(argv: list[str]) -> int:
    """shellkeep mcp-clients：扫描、一键挂载/修复或自检本机 AI 客户端零 TCC 启动器。"""
    from core import mcp_clients

    as_json = "--json" in argv
    args_clean = [a for a in argv if a != "--json"]
    sub = args_clean[0] if args_clean else "scan"
    rest = args_clean[1:]

    if sub == "scan":
        res = mcp_clients.scan_all_clients()
        if as_json:
            print(json.dumps(res, ensure_ascii=False, indent=2))
            return 0
        s = res.get("summary") or {}
        print(
            f"已安装 {s.get('installed_count', 0)} 个 AI 客户端 · 已连通 {s.get('connected_count', 0)} · "
            f"需处理 {s.get('needs_action_count', 0)}"
        )
        for c in res.get("clients") or []:
            mark = {"connected": "◉", "pending_restart": "▲", "configured": "▲", "needs_repair": "▲", "not_configured": "○", "not_installed": "–"}.get(
                str(c.get("status")), "○"
            )
            print(f"  {mark} {str(c.get('name') or c.get('label') or c.get('key')):18s} [{c.get('status')}]  {c.get('status_text') or ''}")
        return 0
    if sub in ("mount", "repair") and rest:
        res = mcp_clients.mount_or_repair_client(rest[0])
        if as_json:
            print(json.dumps(res, ensure_ascii=False, indent=2))
        else:
            print(res.get("message") or res.get("error") or "")
        return 0 if res.get("ok") else 1
    if sub == "mount-all":
        res = mcp_clients.mount_all_installed()
        if as_json:
            print(json.dumps(res, ensure_ascii=False, indent=2))
        else:
            print(res.get("message") or "")
            for r in res.get("results") or []:
                print(f"  - {r.get('label') or r.get('client')}: {'OK' if r.get('ok') else 'FAIL'} {r.get('message') or r.get('error') or ''}")
        return 0 if res.get("ok") else 1
    if sub == "probe":
        res = mcp_clients.probe_stdio_launcher()
        if as_json:
            print(json.dumps(res, ensure_ascii=False, indent=2))
        else:
            print(res.get("message") or res.get("error") or "")
        return 0 if res.get("ok") else 1
    print("用法：shellkeep mcp-clients [scan|mount <client>|mount-all|probe] [--json]")
    return 0 if sub in ("help", "-h", "--help") else 1


def print_ai_terminals(argv: list[str]) -> int:
    """shellkeep terminals：与 MCP 的 list_terminals 走同一个网关裁决。"""
    from core import mcp_server

    as_json = "--json" in argv
    args: dict[str, Any] = {"scope": "all" if "--all" in argv else "current_project"}
    for flag in ("--project", "--agent"):
        if flag in argv:
            idx = argv.index(flag)
            if idx + 1 < len(argv):
                args[flag.lstrip("-")] = argv[idx + 1]
    res = mcp_server.run_tool("list_terminals", args)
    if as_json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0 if res.get("ok") else 1
    if not res.get("ok"):
        print(f"无法列出终端：{res.get('error') or res.get('code')}")
        return 1
    caller = res.get("caller") or {}
    if caller.get("known"):
        print(f"你在：#{caller.get('keep_id')} · {caller.get('agent')} · 项目 {caller.get('project')}")
    if res.get("stale"):
        print("（ShellKeep 后台服务未运行，以下是本地快照，可能不是最新）")
    tag_label = {"self": "[自己]", "same_project": "[同项目]", "other_project": "[其他项目]"}
    act_label = {"idle": "闲置", "generating": "生成中", "thinking": "思考中", "running_tool": "执行工具", "paused": "已暂停", "unknown": "状态未知"}
    rows = res.get("terminals") or []
    if not rows:
        print("没有可显示的终端。")
    for t in rows:
        note = f" · 备注 {t['note']}" if t.get("note") else ""
        branch = f" ⎇ {t['worktree_branch']}" if t.get("worktree_branch") else ""
        id_lbl = f"#{t['keep_id']}" if t.get("keep_id") else (f"Agux#{t.get('short_id') or '?'}" if t.get("owner_bus") == "agux" else "#?")
        print(
            f"  {id_lbl} {tag_label.get(t.get('tag'), '')} {t.get('agent')} · {t.get('project')}{branch}"
            f" · {t.get('terminal')} · {act_label.get(t.get('activity'), '状态未知')}{note}"
        )
    other = int(res.get("other_projects_count") or 0)
    if other and res.get("scope") != "all":
        print(f"另有 {other} 个其他项目的终端未显示（加 --all 查看）。")
    return 0


def run_msg_cli(argv: list[str]) -> int:
    """shellkeep msg：供未配置 MCP 的终端（如 Pi）直接读取 0600 信箱来信、回复提问或跨终端发消息。"""
    from core import mcp_server

    as_json = "--json" in argv
    args_clean = [a for a in argv if a != "--json"]
    sub = args_clean[0] if args_clean else "help"
    rest = args_clean[1:]

    if sub == "read" and rest:
        res = mcp_server.run_tool("read_message", {"msg_id": rest[0]})
        if as_json:
            print(json.dumps(res, ensure_ascii=False, indent=2))
            return 0 if res.get("ok") else 1
        if not res.get("ok"):
            print(f"读取失败：{res.get('error') or res.get('code')}", file=sys.stderr)
            return 1
        snd = res.get("sender") or {}
        print(f"【AI总线来信 #{res.get('msg_id')}｜来自 {snd.get('project')}/{snd.get('agent')} #{snd.get('short_id')}｜第 {res.get('hop')}/{res.get('max_hops')} 跳】")
        print(res.get("text") or "")
        if res.get("reply_instruction"):
            print(f"\n--- {res['reply_instruction']}")
        return 0

    if sub == "reply" and len(rest) >= 2:
        mid = rest[0]
        reply_txt = sys.stdin.read() if rest[1] == "-" else " ".join(rest[1:])
        res = mcp_server.run_tool("reply_terminal", {"msg_id": mid, "text": reply_txt, "final": True})
        if as_json:
            print(json.dumps(res, ensure_ascii=False, indent=2))
            return 0 if res.get("ok") else 1
        if not res.get("ok"):
            print(f"回复失败：{res.get('error') or res.get('code')}", file=sys.stderr)
            return 1
        print(res.get("message") or f"已回传 #{mid} 的回复。")
        return 0

    if sub == "ask" and len(rest) >= 2:
        no_wait = "--no-wait" in rest
        pos = [x for x in rest if x != "--no-wait"]
        if len(pos) < 2:
            print("用法：shellkeep msg ask <目标如 #K32> <消息正文> [--no-wait] [--json]", file=sys.stderr)
            return 1
        target_s = pos[0]
        body_s = sys.stdin.read() if pos[1] == "-" else " ".join(pos[1:])
        res = mcp_server.run_tool(
            "ask_terminal",
            {"target": target_s, "text": body_s, "expect_reply": True, "wait_sec": 0 if no_wait else 15},
        )
        if as_json:
            print(json.dumps(res, ensure_ascii=False, indent=2))
            return 0 if res.get("ok") else 1
        if not res.get("ok"):
            print(f"提问失败（{res.get('code')}）：{res.get('error')}", file=sys.stderr)
            return 1
        if res.get("replied"):
            print(f"【来自 #{res['msg_id']} 的回复】\n{res.get('reply_text')}")
        else:
            print(f"已送达（#{res.get('msg_id')} · 状态 {res.get('status')}）。可运行 shellkeep msg wait {res.get('msg_id')} 获取回复。")
        return 0

    if sub == "wait" and rest:
        res = mcp_server.run_tool("wait_for_reply", {"msg_id": rest[0], "wait_sec": 15})
        if as_json:
            print(json.dumps(res, ensure_ascii=False, indent=2))
            return 0 if res.get("ok") else 1
        if not res.get("ok"):
            print(f"等待失败（{res.get('code')}）：{res.get('error')}", file=sys.stderr)
            return 1
        if res.get("replied"):
            print(res.get("reply_text") or "")
        else:
            print(res.get("hint") or f"仍在处理中（状态：{res.get('status')}）")
        return 0

    print(
        "用法：\n"
        "  shellkeep msg read <msg_id> [--json]              读取信箱来信全文\n"
        "  shellkeep msg reply <msg_id> <回复正文|-> [--json] 回传答复给提问方\n"
        "  shellkeep msg ask <#K编号> <提问正文|-> [--no-wait] [--json]\n"
        "  shellkeep msg wait <msg_id> [--json]              继续等待对方回复"
    )
    return 0 if sub in ("help", "-h", "--help") else 1


def run_memory_cli(argv: list[str]) -> int:
    """shellkeep memory：按项目查看、一键原位恢复、置顶、备注或清理已断开会话记忆。"""
    from core import config as ui_config, session_memory

    sub = argv[0] if argv and not argv[0].startswith("-") else "list"
    rest = argv[1:] if (argv and not argv[0].startswith("-")) else list(argv)
    as_json = "--json" in rest

    def _opt_val(flag: str, default: str = "") -> str:
        if flag in rest:
            idx = rest.index(flag)
            if idx + 1 < len(rest):
                return rest[idx + 1]
        return default

    if sub in ("list", "ls"):
        live = engine.load_live_instances(cleanup_stale=True, refresh_cid=True)
        unm = engine.get_unmanaged_processes(instances=live)
        proj_q = _opt_val("--project")
        ag_q = _opt_val("--agent")
        inc_m = "--include-members" in rest
        view = session_memory.build_memory_view(
            live_instances=live,
            unmanaged_procs=unm,
            cfg=ui_config.load_ui_config(readonly=True),
            project_filter=proj_q,
            agent_filter=ag_q,
            include_agux_members=inc_m,
            limit=200,
        )
        if as_json:
            print(json.dumps(view, ensure_ascii=False, indent=2))
            return 0
        projs = view.get("projects") or []
        if not projs:
            print("当前没有已断开的可恢复项目会话记忆。")
            return 0
        reason_map = {
            "window_closed": "意外断开·关窗",
            "sigkill_or_crash": "意外断开·崩溃/强退",
            "system_reboot": "重启前未关闭",
            "closed_while_paused": "切号期间关闭",
            "nonzero_exit": "异常退出",
            "normal_exit": "正常退出",
        }
        for p in projs:
            pin_tag = " [置顶]" if p.get("pinned") else ""
            print(f"\n📁 {p.get('project_display')}{pin_tag} ({p.get('project_key')}) — {p.get('recoverable_count')} 条可恢复")
            for it in (p.get("items") or []):
                r_lbl = reason_map.get(str(it.get("end_reason") or ""), str(it.get("end_reason") or "已断开"))
                pin_s = "📌 " if it.get("pinned") else ""
                note_s = f" · 备注:{it['note']}" if it.get("note") else ""
                print(
                    f"  {pin_s}{it.get('memory_id')} [{str(it.get('agent') or '').upper()}] {r_lbl}"
                    f" · {it.get('last_terminal_label') or '终端'}{note_s}\n"
                    f"    命令: {it.get('full_resume_command')}"
                )
        return 0

    from core.server import AgyKeepStateService

    svc = AgyKeepStateService()
    pos = [x for x in rest if not x.startswith("-")]
    if sub == "restore":
        if not pos:
            print("用法：shellkeep memory restore <MEMORY_ID> [--app Terminal|iTerm2|iGhostVT] [--preset PRESET_ID] [--confirm-danger]")
            return 1
        code, res = svc.restore_session_memory({
            "memory_id": pos[0],
            "app": _opt_val("--app"),
            "preset_id": _opt_val("--preset"),
            "confirm_danger": ("--confirm-danger" in rest),
        })
        if as_json:
            print(json.dumps(res, ensure_ascii=False, indent=2))
        else:
            print(res.get("message") or res.get("error") or "")
            if res.get("command") and not res.get("launched"):
                print(f"  {res['command']}")
        return 0 if code == 200 and res.get("ok") else 1

    if sub == "restore-project":
        if not pos:
            print("用法：shellkeep memory restore-project <PROJECT_KEY> [--max-count 4] [--interval-ms 600]")
            return 1
        body_rp: dict[str, Any] = {"project_key": pos[0]}
        mc = _opt_val("--max-count")
        im = _opt_val("--interval-ms")
        if mc:
            body_rp["max_count"] = mc
        if im:
            body_rp["interval_ms"] = im
        if _opt_val("--app"):
            body_rp["app"] = _opt_val("--app")
        if _opt_val("--preset"):
            body_rp["preset_id"] = _opt_val("--preset")
        code, res = svc.restore_project_memories(body_rp)
        if as_json:
            print(json.dumps(res, ensure_ascii=False, indent=2))
        else:
            print(res.get("message") or res.get("error") or "")
        return 0 if code == 200 and res.get("ok") else 1

    if sub in ("pin", "unpin"):
        if not pos:
            print(f"用法：shellkeep memory {sub} <MEMORY_ID>")
            return 1
        code, res = svc.patch_session_memory({"memory_id": pos[0], "pinned": (sub == "pin")})
        if as_json:
            print(json.dumps(res, ensure_ascii=False, indent=2))
        else:
            print("已更新置顶状态。" if code == 200 else (res.get("error") or "失败"))
        return 0 if code == 200 else 1

    if sub == "note":
        if len(pos) < 2:
            print("用法：shellkeep memory note <MEMORY_ID> <备注文本>")
            return 1
        code, res = svc.patch_session_memory({"memory_id": pos[0], "note": " ".join(pos[1:])})
        if as_json:
            print(json.dumps(res, ensure_ascii=False, indent=2))
        else:
            print("已更新会话备注。" if code == 200 else (res.get("error") or "失败"))
        return 0 if code == 200 else 1

    if sub in ("delete", "rm", "forget"):
        if not pos:
            print("用法：shellkeep memory delete <MEMORY_ID> [--force]")
            return 1
        code, res = svc.delete_session_memory({"memory_id": pos[0], "force_unpin": ("--force" in rest)})
        if as_json:
            print(json.dumps(res, ensure_ascii=False, indent=2))
        else:
            print("已移除会话记忆。" if code == 200 else (res.get("error") or "失败"))
        return 0 if code == 200 else 1

    if sub == "prune":
        days_s = _opt_val("--older-than-days", "30")
        dry = "--apply" not in rest and "--confirm" not in rest
        code, res = svc.prune_session_memory({
            "older_than_days": days_s,
            "keep_pinned": ("--include-pinned" not in rest),
            "dry_run": dry,
            "confirm": (not dry),
        })
        if as_json:
            print(json.dumps(res, ensure_ascii=False, indent=2))
        elif code == 200:
            prefix = "[预览 dry-run] " if dry else ""
            print(f"{prefix}将清理 {res.get('deleted', 0)} 条过期记录，保留 {res.get('kept', 0)} 条。" + ("（加 --confirm 真正执行）" if dry else ""))
        else:
            print(res.get("error") or "清理失败")
        return 0 if code == 200 else 1

    print(f"未知 memory 子命令：{sub}")
    return 1


def run_keep(argv: list[str]) -> int:
    # shell-init 每开一个终端都会跑，只输出片段；目录冲突提示留给真正使用状态目录的命令
    if not (argv and argv[0] in ("shell-init", "--shell-init")):
        engine.warn_state_root_conflict_once()
    engine.ensure_state_dirs()

    if any(arg in ("-h", "--help") for arg in argv):
        print_help()
        return 0
    if "--version" in argv or "-V" in argv:
        print(f"ShellKeep {__version__}")
        return 0

    cmd = argv[0] if argv else ""
    if cmd in ("install", "--install"):
        return install_commands()
    if cmd in ("uninstall", "--uninstall"):
        return uninstall_commands()
    if cmd in ("shell-init", "--shell-init"):
        print(render_shell_init())
        return 0
    if cmd in ("list", "--list", "-l"):
        return print_status_list()
    if cmd in ("memory", "history"):
        return run_memory_cli(argv[1:])
    if cmd == "mcp":
        from core.mcp_server import run_stdio_server

        return run_stdio_server()
    if cmd == "mcp-clients":
        return run_mcp_clients_cli(argv[1:])
    if cmd == "terminals":
        return print_ai_terminals(argv[1:])
    if cmd in ("msg", "bus"):
        return run_msg_cli(argv[1:])
    if cmd in ("snapshot", "--snapshot"):
        instances = engine.load_live_instances(cleanup_stale=True, refresh_cid=True)
        path = engine.write_snapshot(instances)
        print(f"已写入快照：{path}\n")
        print(path.read_text(encoding="utf-8"))
        return 0
    if cmd in ("resume", "--resume"):
        instances = engine.wake_all_instances(reason="manual_resume")
        print(f"已向 {len(instances)} 个受管终端发送恢复信号。")
        return 0
    if cmd in ("ui", "--ui"):
        port: int | None = None
        parent_pid: int | None = None
        open_browser = "--no-open" not in argv
        lan = "--lan" in argv
        if "--port" in argv:
            idx = argv.index("--port")
            if idx + 1 < len(argv) and argv[idx + 1].isdigit():
                port = int(argv[idx + 1])
        if "--parent-pid" in argv:
            idx_p = argv.index("--parent-pid")
            if idx_p + 1 < len(argv) and argv[idx_p + 1].isdigit():
                parent_pid = int(argv[idx_p + 1])
        from core.server import serve_ui

        return serve_ui(port=port, open_browser=open_browser, lan=lan, parent_pid=parent_pid)

    from contextlib import ExitStack

    from core.adapters import AGENT_ORDER, get_adapter, parse_strict_agent_id
    from core.providers import get_provider
    from core.providers.native import NativeProvider

    cli_agent = "agy"
    cleaned_argv: list[str] = []
    idx_a = 0
    while idx_a < len(argv):
        tok_a = argv[idx_a]
        if tok_a == "--agent":
            if idx_a + 1 >= len(argv) or not argv[idx_a + 1].strip():
                print(f"错误：--agent 需要指定平台名（可选：{', '.join(AGENT_ORDER)}）")
                return 2
            parsed_ag = parse_strict_agent_id(argv[idx_a + 1])
            if not parsed_ag:
                print(f"错误：不支持的 --agent 平台 '{argv[idx_a + 1]}'（可选：{', '.join(AGENT_ORDER)}）")
                return 2
            cli_agent = parsed_ag
            idx_a += 2
            continue
        if tok_a.startswith("--agent="):
            raw_ag_val = tok_a.split("=", 1)[1]
            parsed_ag = parse_strict_agent_id(raw_ag_val)
            if not parsed_ag:
                print(f"错误：不支持的 --agent 平台 '{raw_ag_val}'（可选：{', '.join(AGENT_ORDER)}）")
                return 2
            cli_agent = parsed_ag
            idx_a += 1
            continue
        cleaned_argv.append(tok_a)
        idx_a += 1

    provider = get_provider()

    adapter = get_adapter(cli_agent)
    hot_switch = bool(adapter.hot_switch_without_restart)
    pick_mode = "--pick" in cleaned_argv or "-p" in cleaned_argv
    gui_mode = "--gui" in cleaned_argv
    wait_flag = "--wait" in cleaned_argv
    force_immediate_flag = "--force-immediate" in cleaned_argv or "--immediate" in cleaned_argv
    positional = [a for a in cleaned_argv if not a.startswith("-")]
    target_account: str | None = positional[0] if positional else None

    if not pick_mode and not target_account:
        gui_mode = True

    def _call_cli_list_accounts():
        return provider.list_accounts() if cli_agent == "agy" else provider.list_accounts(cli_agent)

    def _call_cli_active_account():
        return provider.get_active_account() if cli_agent == "agy" else provider.get_active_account(cli_agent)

    try:
        accounts = _call_cli_list_accounts()
        before_active = _call_cli_active_account()
    except Exception as exc:
        print(f"警告：无法读取账号状态（{exc}）。")
        accounts = []
        before_active = None

    if pick_mode:
        if not provider.supports_direct_switch or not accounts:
            print("当前后端不支持交互式选号直切，请使用默认模式（agy-keep）。")
            return 1
        target_account = pick_account_interactively(accounts)
        if not target_account:
            return 0

    instances = (
        engine.load_live_instances(cleanup_stale=True)
        if cli_agent == "agy"
        else engine.load_live_instances(cleanup_stale=True, agent=cli_agent)
    )
    base_gen = int(
        (engine.read_switch_state() if cli_agent == "agy" else engine.read_switch_state(cli_agent)).get("generation") or 0
    )
    if hot_switch:
        print(f"准备免退出热切 {adapter.short_label}：当前在线 {len(instances)} 个受管终端将保持运行无需重启（后端：{provider.display_name}）。")
    else:
        print(f"准备切号：当前检测到 {len(instances)} 个受管 {adapter.wrap_cmd} 终端（后端：{provider.display_name}）。")
        # 切号前检查在途阻塞任务：未传 --force-immediate 时绝不默默强杀运行中的后台任务
        if instances and not force_immediate_flag:
            def _scan_cli_blockers(cur_insts: list[dict]) -> tuple[list[tuple[dict, dict]], dict[int, dict]]:
                pg = engine._snapshot_proc_graph()
                blk: list[tuple[dict, dict]] = []
                inf_map: dict[int, dict] = {}
                for it in cur_insts:
                    if it.get("state") != "running":
                        continue
                    cid_i = str(it.get("last_conversation_id") or "").strip() or None
                    cp_i = int(it.get("child_pid") or 0) or None
                    inf = adapter.inspect_inflight_work(cid_i, child_pid=cp_i, state="running", proc_graph=pg, bypass_cache=True)
                    wp_i = int(it.get("wrap_pid") or 0)
                    if wp_i > 1:
                        inf_map[wp_i] = inf
                    if inf.get("blocking_busy"):
                        blk.append((it, inf))
                return blk, inf_map

            blockers_cli, _ = _scan_cli_blockers(instances)
            if blockers_cli:
                print(f"\n有 {len(blockers_cli)} 个 {adapter.short_label} 终端有正在进行的任务：")
                for b_inst, b_inf in blockers_cli:
                    kid_s = f"#{b_inst.get('keep_id')}" if b_inst.get("keep_id") else f"PID {b_inst.get('wrap_pid')}"
                    proj_s = b_inst.get("project_display") or Path(str(b_inst.get("cwd") or "")).name or "workspace"
                    se_s = " [可能涉及发布、删除等操作]" if b_inf.get("has_side_effect") else ""
                    print(f"  - {kid_s} · {proj_s} · {b_inf.get('summary_text') or '正在处理任务'}{se_s}")
                chosen_wait = wait_flag
                if not chosen_wait:
                    if not sys.stdin.isatty():
                        print("\n当前为非交互模式，默认不会直接中断正在进行的任务；请传入 --wait（等任务结束后再切号）或 --force-immediate（立即切号，恢复后尝试自动继续）。")
                        return 2
                    print("\n请选择处理方式：\n  [1] 等任务结束再切号（默认）\n  [2] 立即切号（中断后恢复会尝试自动继续）\n  [3] 取消")
                    ans = input("请输入选项 [1]: ").strip() or "1"
                    if ans == "3":
                        print("已取消切号。")
                        return 0
                    if ans == "2":
                        force_immediate_flag = True
                    else:
                        chosen_wait = True
                if chosen_wait:
                    print("正在等待正在进行的任务结束（每 5 秒复查，按 Ctrl+C 取消）...")
                    wait_deadline = time.time() + 900.0
                    while time.time() < wait_deadline:
                        time.sleep(5.0)
                        instances = (
                            engine.load_live_instances(cleanup_stale=True)
                            if cli_agent == "agy"
                            else engine.load_live_instances(cleanup_stale=True, agent=cli_agent)
                        )
                        blockers_cli, _ = _scan_cli_blockers(instances)
                        if not blockers_cli:
                            print("正在进行的任务已全部结束，立即开始切号。")
                            break
                    else:
                        print("等待超过 15 分钟仍有正在进行的任务，已自动取消切号（如需立即切号请传 --force-immediate）。")
                        return 2

    paused_any = False
    wrote_switching_state = False
    cli_succeeded = False
    prep_guard = ExitStack()  # 持有槽位锁直到切号写入结束
    prepared: dict = {}
    try:
        if target_account and not gui_mode and isinstance(provider, NativeProvider):
            print("正在准备账号凭据（终端仍在正常工作）...")
            prep_cm = (
                provider.prepare_switch(target_account)
                if cli_agent == "agy"
                else provider.prepare_switch(target_account, agent=cli_agent)
            )
            pre_ok, pre_msg, prepared = prep_guard.enter_context(prep_cm)
            if not pre_ok:
                print(f"{pre_msg}\n未暂停任何终端。")
                return 1
        if not hot_switch:
            if instances:
                base_gen, instances = (
                    engine.pause_all_instances()
                    if cli_agent == "agy"
                    else engine.pause_all_instances(agent=cli_agent)
                )
                paused_any = True
                print(f"已暂停 {len(instances)} 个受管终端，恢复命令已备份至：{engine.SNAPSHOT_FILE}")
                for idx, inst in enumerate(instances, start=1):
                    print(f"  [{idx}] {inst.get('resume_command')}")

            warned_unmanaged = False
            ps_fail_streak = 0
            while True:
                scan_ok, remaining = engine.list_live_processes_checked(cli_agent)
                if not scan_ok:
                    ps_fail_streak += 1
                    if ps_fail_streak >= 4:
                        print("错误：系统进程表扫描连续超时，为保护凭据安全已中止切号并自动恢复受管终端。")
                        return 1
                    time.sleep(0.6)
                    continue
                ps_fail_streak = 0
                if not remaining:
                    break
                if not warned_unmanaged:
                    warned_unmanaged = True
                    print(f"\n检测到本机仍有未通过 {adapter.wrap_cmd} 启动的 {adapter.bin_name} 进程，请先手动退出它们后再继续：")
                    for p in remaining:
                        print(f"  - PID={p['pid']} TTY={p['tty']} 命令={p['args']}")
                    print("（退出后脚本会自动继续；按 Ctrl+C 取消并恢复已暂停终端）...")
                time.sleep(0.5)

            if warned_unmanaged:
                print(f"所有 {adapter.bin_name} 进程已退出，继续切号流程。")

        if cli_agent == "agy":
            engine.write_switch_state("switching", base_gen, reason="switching_account")
        else:
            engine.write_switch_state("switching", base_gen, reason=f"switching_account:{cli_agent}", agent=cli_agent)
        wrote_switching_state = True
        if gui_mode:
            after_active = wait_for_gui_account_change(
                provider,
                before_active,
                agent=cli_agent,
                hot_switch=hot_switch,
            )
            if hot_switch:
                print(f"免退出热切完成（当前 {adapter.short_label} 账号：{after_active or '未知'}），所有在线终端无需重启。")
            else:
                print(f"切号阶段结束（当前账号：{after_active or '未知'}），正在恢复全部受管终端...")
        else:
            assert target_account is not None
            print(f"正在切换到账号：{target_account} ...")
            if cli_agent == "agy":
                ok, msg = (
                    provider.switch_account(target_account, prepared=prepared)
                    if prepared
                    else provider.switch_account(target_account)
                )
            else:
                ok, msg = (
                    provider.switch_account(target_account, agent=cli_agent, prepared=prepared)
                    if prepared
                    else provider.switch_account(target_account, agent=cli_agent)
                )
            if not ok:
                print(msg)
                if paused_any:
                    print("正在自动恢复已暂停的终端...")
                return 1
            if hot_switch:
                print(f"{msg}（免退出无缝热切完成，终端保持原位运行无需重启）。")
            else:
                print(f"{msg}，正在恢复全部受管终端...")
        cli_succeeded = True
        return 0
    except KeyboardInterrupt:
        print("\n已取消切号" + ("，正在自动恢复所有已暂停的终端..." if paused_any else "。"))
        return 130
    finally:
        if paused_any:
            if cli_agent == "agy":
                engine.wake_all_instances(base_gen + 1, reason="switch_complete")
            else:
                engine.wake_all_instances(base_gen + 1, reason="switch_complete", agent=cli_agent)
        elif wrote_switching_state:
            next_gen = base_gen + (1 if cli_succeeded else 0)
            end_reason = "switch_complete" if cli_succeeded else "switch_rollback"
            if cli_agent == "agy":
                engine.write_switch_state("idle", next_gen, reason=end_reason)
            else:
                engine.write_switch_state("idle", next_gen, reason=end_reason, agent=cli_agent)
        prep_guard.close()


def render_shell_init() -> str:
    """输出可写入 ~/.zshrc 或 ~/.bashrc 的交互式自动纳管函数（推荐 eval "$(shellkeep shell-init)"，agy-keep 同样可用）。"""
    # 辅助函数必须用双下划线开头：Claude Code 的 shell 快照会丢弃单下划线函数（视为补全函数），
    # 只留下 agy/claude/codex 包装函数，调用时就会报 command not found。
    # 用户可能已有 alias claude=...：zsh 的 eval 先整段解析再执行，仅靠前面的 unalias 来不及阻止别名展开，
    # 所以同时使用 `function 名字()` 写法（function 之后的单词不展开别名），unalias 则保证之后调用的是函数而不是别名。
    # 是否真有可执行文件在子 shell 里去掉别名后再判断，避免只有别名、没有命令的用户被抹掉别名。
    return r'''# >>> shellkeep auto-wrap (eval "$(shellkeep shell-init)"; 旧写法 agy-keep shell-init 仍兼容) >>>
__shellkeep_should_wrap() {
  [ -t 0 ] && [ -t 1 ] || return 1
  if [ -n "${SHELLKEEP_WRAPPED:-}" ] || [ -n "${AGY_KEEP_WRAPPED:-}" ]; then
    local _sk_cur_tty=""
    _sk_cur_tty="$(tty 2>/dev/null || true)"
    if [ -z "${SHELLKEEP_TTY:-}" ] || [ -z "$_sk_cur_tty" ] || [ "$_sk_cur_tty" = "${SHELLKEEP_TTY}" ] || [ "$_sk_cur_tty" = "${SHELLKEEP_OUTER_TTY:-}" ]; then
      return 1
    fi
  fi
  [ -z "${SHELLKEEP_NO_WRAP:-}" ] && [ -z "${AGY_KEEP_NO_WRAP:-}" ] || return 1
  local prev_val_flag=0 arg first_pos=""
  for arg in "$@"; do
    if [ "$prev_val_flag" -eq 1 ]; then
      prev_val_flag=0
      continue
    fi
    case "$arg" in
      -h|--help|-V|-v|--version|-p|--print|--no-session|--no-session-persistence|--gateway-check|--gateway-models|--agux-app-server)
        return 1 ;;
      -m|--model|-c|--config|--profile|-s|--sandbox|-a|--ask-for-approval|-C|--cd|--add-dir|--mode|--effort|--conversation|--resume|-r|--session-id|--permission-mode|--output-format|--input-format|--provider|--thinking|--session|--fork|--session-dir|--agent-dir|-t|--tools|-xt|--exclude-tools|-e|--extension|-n|--name|--models)
        prev_val_flag=1 ;;
      --)
        break ;;
      -*)
        ;;
      *)
        if [ -z "$first_pos" ]; then
          first_pos="$arg"
        fi ;;
    esac
  done
  case "$first_pos" in
    help|usage|acp|exec|login|logout|auth|app|app-server|daemon|mcp|mcp-server|plugin|config|status|doctor|completion|cloud|apply|update|upgrade|install|remove|uninstall|list)
      return 1 ;;
  esac
  return 0
}

if command -v agy-wrap >/dev/null 2>&1 && ( unalias agy 2>/dev/null || true; unset -f agy 2>/dev/null || true; command -v agy >/dev/null 2>&1 ); then
  unalias agy 2>/dev/null || true
  function agy() {
    if __shellkeep_should_wrap "$@"; then
      command agy-wrap "$@"
    else
      command agy "$@"
    fi
  }
fi

if command -v codex-wrap >/dev/null 2>&1 && ( unalias codex 2>/dev/null || true; unset -f codex 2>/dev/null || true; command -v codex >/dev/null 2>&1 ); then
  unalias codex 2>/dev/null || true
  function codex() {
    if __shellkeep_should_wrap "$@"; then
      command codex-wrap "$@"
    else
      command codex "$@"
    fi
  }
fi

if command -v codex-wrap >/dev/null 2>&1 && ( unalias codex-magpie 2>/dev/null || true; unset -f codex-magpie 2>/dev/null || true; command -v codex-magpie >/dev/null 2>&1 ); then
  unalias codex-magpie 2>/dev/null || true
  function codex-magpie() {
    if __shellkeep_should_wrap "$@"; then
      SHELLKEEP_WRAP_BIN=codex-magpie AGY_KEEP_WRAP_BIN=codex-magpie command codex-wrap "$@"
    else
      command codex-magpie "$@"
    fi
  }
fi

if command -v claude-wrap >/dev/null 2>&1 && ( unalias claude 2>/dev/null || true; unset -f claude 2>/dev/null || true; command -v claude >/dev/null 2>&1 ); then
  unalias claude 2>/dev/null || true
  function claude() {
    if __shellkeep_should_wrap "$@"; then
      command claude-wrap "$@"
    else
      command claude "$@"
    fi
  }
fi

if ( command -v shellkeep >/dev/null 2>&1 || command -v pi-wrap >/dev/null 2>&1 ) && ( unalias pi 2>/dev/null || true; unset -f pi 2>/dev/null || true; command -v pi >/dev/null 2>&1 ); then
  unalias pi 2>/dev/null || true
  function pi() {
    if __shellkeep_should_wrap "$@"; then
      if command -v pi-wrap >/dev/null 2>&1; then
        command pi-wrap "$@"
      else
        command shellkeep pi-wrap "$@"
      fi
    else
      command pi "$@"
    fi
  }
fi
# <<< shellkeep auto-wrap <<<'''


_WRAP_ENTRY_NAMES = ("agy-wrap", "codex-wrap", "claude-wrap", "copilot-wrap", "kimi-wrap", "deepseek-wrap", "pi-wrap")


def main(argv: list[str] | None = None) -> int:
    raw_argv = sys.argv if argv is None else argv
    prog = Path(raw_argv[0]).name
    args = list(raw_argv[1:])

    if prog in _WRAP_ENTRY_NAMES:
        ag = prog.split("-", 1)[0]
        if args and args[0] == "--wrap-help":
            print(f"用法：{prog} [原 {ag} 的所有参数]\n说明：前台托管 {ag}，配合 shellkeep 实现按 CLI 分池无损暂停与原位恢复。")
            return 0
        return engine.run_wrap_loop(args, agent=ag)

    if prog in ("shellkeep", "agy-keep", "agy-switch"):
        if args and args[0] in _WRAP_ENTRY_NAMES:
            return engine.run_wrap_loop(args[1:], agent=args[0].split("-", 1)[0])
        return run_keep(args)

    if args and args[0] in ("wrap", "run"):
        return engine.run_wrap_loop(args[1:])
    if args and args[0] in _WRAP_ENTRY_NAMES:
        return engine.run_wrap_loop(args[1:], agent=args[0].split("-", 1)[0])
    return run_keep(args)


if __name__ == "__main__":
    raise SystemExit(main())
