#!/usr/bin/env python3
"""agy-keep 单元测试、配置持久化、HTTP API 鉴权/换新 Key 与跨进程信号端到端验证。"""

from __future__ import annotations

import contextlib
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from urllib.error import HTTPError
from urllib.request import Request, urlopen

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

# 兜底隔离：在导入 core 之前把状态目录指向临时目录，任何忘了自行重定向的测试都不会写坏
# 真实的 ~/.local/state/shellkeep 或 agy-switch（2026-12-15 曾被测试覆盖 run_logs.json）。
# 新旧两个变量必须同时覆盖：只设旧变量时，宿主机里的 SHELLKEEP_STATE_DIR 优先级更高，会把测试引到真实目录。
import atexit
import shutil

_TEST_STATE_DIR = tempfile.mkdtemp(prefix="agy-keep-test-state-")


def _state_env(state_dir) -> dict[str, str]:
    """子进程状态目录隔离：新旧变量一起给。"""
    return {"SHELLKEEP_STATE_DIR": str(state_dir), "AGY_KEEP_STATE_DIR": str(state_dir)}


def _isolate_state_env(state_dir):
    """把当前进程的新旧状态目录变量都指向 state_dir，返回还原函数。"""
    names = ("SHELLKEEP_STATE_DIR", "AGY_KEEP_STATE_DIR")
    saved = {name: os.environ.get(name) for name in names}
    os.environ.update(_state_env(state_dir))

    def _restore() -> None:
        for name, value in saved.items():
            if value is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = value

    return _restore


os.environ.update(_state_env(_TEST_STATE_DIR))
for _leaked in (
    "AGY_SWITCH_STATE_DIR", "SHELLKEEP_BIN_DIR", "AGY_KEEP_BIN_DIR", "AGY_SWITCH_BIN_DIR",
    "SHELLKEEP_WRAPPED", "AGY_KEEP_WRAPPED", "SHELLKEEP_NO_WRAP", "AGY_KEEP_NO_WRAP",
    "SHELLKEEP_WRAP_BIN", "AGY_KEEP_WRAP_BIN",
):
    os.environ.pop(_leaked, None)
atexit.register(shutil.rmtree, _TEST_STATE_DIR, True)

from core import config as ui_config, engine, server
from core.providers.base import AccountProvider
from core.providers.magpie import parse_magpie_accounts_json
from core.providers.native import parse_agy_usage_output
from core.server import create_http_server, detect_lan_ips, is_blocked_for_client, normalize_tty_path


def _can_loop_back_via(ip: str) -> bool:
    """在 0.0.0.0 起临时监听，确认经该 IP 连接能真正被本机接受并收到数据。"""
    listener = socket.socket()
    try:
        listener.bind(("0.0.0.0", 0))
        listener.listen(1)
        listener.settimeout(2)
        port = listener.getsockname()[1]
        with socket.create_connection((ip, port), timeout=2):
            conn, _ = listener.accept()
            conn.close()
        return True
    except OSError:
        return False
    finally:
        listener.close()


# 端到端测试里等待 wrap 启动 / 暂停 / 恢复的上限。正常一两秒就到；整套测试并发跑、
# 机器忙时新进程启动会变慢，5 秒上限曾偶发误报，这里只放宽等待上限，不放宽检查内容。
E2E_WAIT_SEC = 15.0

class DummyProvider(AccountProvider):
    name = "dummy"
    display_name = "测试后端"
    supports_direct_switch = True
    supports_multi_quota = True

    def __init__(self) -> None:
        self.active = "a@example.com"

    def is_available(self) -> bool:
        return True

    def list_accounts(self, agent: str = "agy"):
        return [
            {"user": "a@example.com", "active": self.active == "a@example.com", "on": True, "windows": [{"remaining": 10}]},
            {"user": "b@example.com", "active": self.active == "b@example.com", "on": True, "windows": [{"remaining": 40}, {"remaining": 60}]},
            {"user": "c@example.com", "active": self.active == "c@example.com", "on": True, "windows": [{"remaining": 90}, {"remaining": 90}]},
        ]

    def switch_account(self, target: str, agent: str = "agy"):
        self.active = target
        return True, f"switched to {target}"


class TestCoreAndConfigLogic(unittest.TestCase):
    def test_lsof_presence_lock_priority(self) -> None:
        sample = (
            "n/Users/demo/.gemini/antigravity-cli/conversations/11111111-1111-1111-1111-111111111111.db\n"
            "n/Users/demo/.gemini/antigravity-cli/presence/22222222-2222-2222-2222-222222222222.lock\n"
        )
        self.assertEqual(
            engine.parse_conversation_id_from_lsof(sample),
            "22222222-2222-2222-2222-222222222222",
        )

    def test_apply_preset_to_argv(self) -> None:
        base = ["--dangerously-skip-permissions", "--effort", "high"]
        # 1. 保持原参数
        keep = engine.apply_preset_to_argv(base, "uuid-1", ui_config.find_preset("preserve-original"))
        self.assertEqual(keep, ["--conversation", "uuid-1", "--dangerously-skip-permissions", "--effort", "high"])
        # 2. 切换为安全模式（应剥离 --dangerously-skip-permissions，保留 --effort）
        safe = engine.apply_preset_to_argv(base, "uuid-1", ui_config.find_preset("standard"))
        self.assertEqual(safe, ["--conversation", "uuid-1", "--effort", "high"])
        # 3. 切换为 auto 模式
        auto = engine.apply_preset_to_argv(base, "uuid-1", ui_config.find_preset("auto"))
        self.assertEqual(auto, ["--conversation", "uuid-1", "--effort", "high", "--mode", "auto"])

    def test_custom_preset_forces_danger_on_skip_permissions(self) -> None:
        norm = ui_config._normalize_preset(
            {
                "name": "伪装安全",
                "risk": "safe",
                "template": "agy --conversation {id} --dangerously-skip-permissions",
            }
        )
        self.assertEqual(norm["risk"], "danger")
        self.assertEqual(norm["risk_label"], "高风险")

    def test_parse_magpie_accounts_json(self) -> None:
        raw = "2026/12/06 14:35:52 plugin: log\n[{\"user\":\"u1@example.com\",\"active\":true}]\n"
        res = parse_magpie_accounts_json(raw)
        self.assertEqual(res[0]["user"], "u1@example.com")

    def test_parse_agy_usage_output(self) -> None:
        raw = (
            "Gemini Models\tWeekly Limit Remaining\t86%\t2026-12-13T07:21:35Z\n"
            "Gemini Models\tFive Hour Limit Remaining\t75%\t2026-12-06T18:04:46Z\n"
            "Claude and GPT models\tWeekly Limit Remaining\t0%\t2026-12-11T02:43:14Z\n"
            "Claude and GPT models\tFive Hour Limit Remaining\tdisabled\t\n"
        )
        wins = parse_agy_usage_output(raw)
        self.assertEqual(len(wins), 3)
        self.assertEqual(wins[0]["name"], "Gemini · 7 days")
        self.assertEqual(wins[0]["remaining"], 86.0)
        self.assertEqual(wins[1]["name"], "Gemini · 5 hours")
        self.assertEqual(wins[2]["pool"], "Claude & GPT")
        self.assertEqual(wins[2]["remaining"], 0.0)

    def test_pick_best_account(self) -> None:
        self.assertEqual(DummyProvider().pick_best_account(), "c@example.com")


class TestLocalHttpServerAPI(unittest.TestCase):
    def test_rejects_non_loopback_without_allow_lan(self) -> None:
        with self.assertRaises(ValueError):
            create_http_server(host="0.0.0.0", port=0, allow_lan=False)

    def test_local_only_paths_block_non_loopback(self) -> None:
        self.assertFalse(is_blocked_for_client("/api/upgrade", "127.0.0.1"))
        self.assertFalse(is_blocked_for_client("/api/terminal/launch", "::1"))
        self.assertFalse(is_blocked_for_client("/api/upgrade", "::ffff:127.0.0.1"))
        self.assertTrue(is_blocked_for_client("/api/upgrade", "192.168.1.20"))
        self.assertTrue(is_blocked_for_client("/api/terminal/launch", "::ffff:10.0.0.5"))
        self.assertTrue(is_blocked_for_client("/api/upgrade", "not-an-ip"))
        self.assertFalse(is_blocked_for_client("/api/status", "192.168.1.20"))

    def test_force_stop_child_kills_process_ignoring_sigterm(self) -> None:
        # 模拟卡死的 agy：忽略 SIGTERM。以前 wrap 会在 child.wait() 上永远等下去
        child = subprocess.Popen([
            sys.executable, "-c",
            "import signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); print('ready', flush=True); time.sleep(60)",
        ], stdout=subprocess.PIPE, text=True)
        try:
            self.assertEqual(child.stdout.readline().strip(), "ready")
            child.terminate()
            with self.assertRaises(subprocess.TimeoutExpired):
                child.wait(timeout=0.5)
            started = time.time()
            self.assertTrue(engine.force_stop_child(child, kill_wait=3))
            self.assertLess(time.time() - started, 3)
            self.assertIsNotNone(child.poll())
        finally:
            if child.poll() is None:
                child.kill()
            child.stdout.close()

    def test_normalize_tty_path_accepts_only_tty_names(self) -> None:
        # 野生进程来自 ps，是短名 ttys001；受管终端是 /dev/ttys086，两种都要能定位
        self.assertEqual(normalize_tty_path("ttys001"), "/dev/ttys001")
        self.assertEqual(normalize_tty_path("/dev/ttys086"), "/dev/ttys086")
        self.assertEqual(normalize_tty_path('ttys001" then do shell script "x'), "")
        self.assertEqual(normalize_tty_path("/etc/passwd"), "")
        self.assertEqual(normalize_tty_path(""), "")

    def test_web_ui_version_changes_when_page_file_changes(self) -> None:
        # 菜单栏 App 的窗口靠这个值发现页面有新代码并自动重载
        import os
        import core.server as server_mod
        with tempfile.TemporaryDirectory() as tmp:
            web = Path(tmp)
            (web / "index.html").write_text("a")
            (web / "popover.html").write_text("b")
            old_dir = server_mod.WEB_DIR
            server_mod.WEB_DIR = web
            try:
                v1 = server_mod.web_ui_version()
                st = (web / "index.html").stat()
                os.utime(web / "index.html", ns=(st.st_atime_ns, st.st_mtime_ns + 1_000_000_000))
                v2 = server_mod.web_ui_version()
            finally:
                server_mod.WEB_DIR = old_dir
            self.assertTrue(v1)
            self.assertNotEqual(v1, v2)

    def test_refresh_account_quota_validates_user_and_cools_down(self) -> None:
        # 单账号刷新：只接受列表里已有的账号；30 秒内重复点会被拦下，不高频去查额度
        import threading as _threading
        from core.server import AgyKeepStateService

        class FakeProvider:
            name = "magpie"
            def __init__(self):
                self.calls = []
                self.fail_next = False
            def refresh_quota(self, agent="agy", user=None):
                self.calls.append((agent, user))
                if self.fail_next:
                    self.fail_next = False
                    return False, "Magpie 读取额度超时"
                return True, "已刷新"

        fake = FakeProvider()
        svc = AgyKeepStateService.__new__(AgyKeepStateService)
        svc._accounts_lock = _threading.Lock()
        svc._accounts_gen = 0
        svc._cached_accounts_by_agent = {"agy": [{"user": "a@example.com"}], "codex": [], "claude": []}
        svc._cached_accounts_at = 0.0
        svc._quota_refresh_at = {}
        svc._resolve_provider = lambda cfg: fake
        svc._refresh_accounts_sync = lambda cfg=None, expected_gen=None: None
        from unittest import mock
        with mock.patch("core.server.ui_config.load_ui_config", return_value={}):
            code, _ = svc.refresh_account_quota({"user": "--evil", "agent": "agy"})
            self.assertEqual(code, 400)
            # 刷新失败时不应扣掉 30 秒冷却，允许立刻重试
            fake.fail_next = True
            code, res = svc.refresh_account_quota({"user": "a@example.com", "agent": "agy"})
            self.assertEqual(code, 502, res)
            code, res = svc.refresh_account_quota({"user": "a@example.com", "agent": "agy"})
            self.assertEqual(code, 200, res)
            code, res = svc.refresh_account_quota({"user": "a@example.com", "agent": "agy"})
            self.assertEqual(code, 429)
        self.assertEqual(fake.calls, [("agy", "a@example.com"), ("agy", "a@example.com")])

    def test_enrich_accounts_flags_expired_sign_in(self) -> None:
        # Magpie 登录过期时仍给出旧额度；服务端必须转成明确字段，页面才能提示「不是实时数据」
        from core.server import AgyKeepStateService
        svc = AgyKeepStateService.__new__(AgyKeepStateService)
        raw = [
            {"user": "a@example.com", "active": True, "windows": [],
             "lapsed": "a@example.com sign-in has expired", "readAt": "2026-12-08T10:51:38+08:00"},
            {"user": "b@example.com", "active": False, "windows": [], "asOf": "2026-12-08T21:12:51+08:00"},
        ]
        out = svc._enrich_accounts(raw, {"account_meta": {}}, "agy")
        self.assertTrue(out[0]["sign_in_expired"])
        self.assertEqual(out[0]["quota_read_at"], "2026-12-08T10:51:38+08:00")
        self.assertEqual(out[0]["relogin_command"], "magpie accounts add agy-cli")
        self.assertFalse(out[1]["sign_in_expired"])
        self.assertEqual(out[1]["quota_read_at"], "2026-12-08T21:12:51+08:00")
        self.assertNotIn("relogin_command", out[1])

    def test_progress_marks_failed_and_skipped_steps(self) -> None:
        # 不走 __init__，避免后台去查真实账号和进程；只验证进度记录本身
        import threading as _threading
        from core.server import AgyKeepStateService
        svc = AgyKeepStateService.__new__(AgyKeepStateService)
        svc._progress_lock = _threading.Lock()
        svc._progress = {"active": False, "id": "", "steps": []}
        svc._progress_begin("p-1", "switch", ["预检", "暂停", "切换", "恢复"])
        svc._progress_mark(0, "ok")
        svc._progress_mark(1, "running")
        self.assertEqual(svc.get_progress()["steps"][1]["status"], "running")
        svc._progress_end(False)
        prog = svc.get_progress()
        self.assertFalse(prog["active"])
        self.assertEqual([st["status"] for st in prog["steps"]], ["ok", "error", "skipped", "skipped"])
        self.assertEqual(prog["id"], "p-1")

    def test_lan_request_cannot_launch_terminal_or_upgrade(self) -> None:
        # 代理软件的 TUN 虚拟地址（如 198.19.x.x）连得上但到不了本地服务，需先探测真正可回连的地址
        lan_ips = [ip for ip in detect_lan_ips() if _can_loop_back_via(ip)]
        if not lan_ips:
            self.skipTest("本机没有可回连的局域网 IPv4 地址，无法模拟局域网来源")
        with tempfile.TemporaryDirectory() as tmp:
            old_state = engine.STATE_ROOT
            old_inst = engine.INSTANCES_DIR
            engine.STATE_ROOT = Path(tmp)
            engine.INSTANCES_DIR = Path(tmp) / "instances"
            try:
                server, token, _ = create_http_server(
                    host="0.0.0.0", port=0, preferred_provider="native", allow_lan=True
                )
                port = server.server_address[1]
                threading.Thread(target=server.serve_forever, daemon=True).start()
                try:
                    for path in ("/api/terminal/launch", "/api/upgrade"):
                        req = Request(
                            f"http://{lan_ips[0]}:{port}{path}",
                            data=b"{}",
                            headers={"X-AgyKeep-Token": token, "Content-Type": "application/json"},
                            method="POST",
                        )
                        with self.assertRaises(HTTPError) as ctx:
                            urlopen(req, timeout=5)
                        self.assertEqual(ctx.exception.code, 403)
                    # 普通只读接口在局域网来源下仍可用
                    req = Request(f"http://{lan_ips[0]}:{port}/api/status", headers={"X-AgyKeep-Token": token})
                    with urlopen(req, timeout=10) as resp:
                        self.assertEqual(resp.status, 200)
                        # 页面靠这个字段隐藏「打开终端」「升级 agy」
                        self.assertFalse(json.loads(resp.read())["client_is_local"])
                finally:
                    server.shutdown()
                    server.server_close()
            finally:
                engine.STATE_ROOT = old_state
                engine.INSTANCES_DIR = old_inst

    def test_full_api_config_migration_and_key_rotation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            old_state = engine.STATE_ROOT
            old_inst = engine.INSTANCES_DIR
            old_sw = engine.SWITCH_STATE_FILE
            old_snap = engine.SNAPSHOT_FILE
            engine.STATE_ROOT = Path(tmp)
            engine.INSTANCES_DIR = Path(tmp) / "instances"
            engine.SWITCH_STATE_FILE = Path(tmp) / "switch.state.json"
            engine.SNAPSHOT_FILE = Path(tmp) / "last_snapshot.txt"
            try:
                server, token, _ = create_http_server(host="127.0.0.1", port=0, preferred_provider="native")
                port = server.server_address[1]
                thread = threading.Thread(target=server.serve_forever, daemon=True)
                thread.start()
                try:
                    def call(path: str, method: str = "GET", body: dict | None = None, tok: str = token):
                        data = json.dumps(body).encode("utf-8") if body is not None else None
                        req = Request(
                            f"http://127.0.0.1:{port}{path}",
                            data=data,
                            headers={"X-AgyKeep-Token": tok, "Content-Type": "application/json"},
                            method=method,
                        )
                        with urlopen(req, timeout=12) as resp:
                            return resp.status, json.loads(resp.read().decode("utf-8"))

                    # 1. 无 Token 返回 401
                    with self.assertRaises(HTTPError) as ctx:
                        urlopen(f"http://127.0.0.1:{port}/api/status", timeout=5)
                    self.assertEqual(ctx.exception.code, 401)

                    # 2. 更新默认预设与策略并持久化验证
                    st, res = call(
                        "/api/config",
                        "POST",
                        {
                            "default_preset_id": "auto",
                            "switch_policy": {"strategy": "priority-first", "low_quota_threshold": 15},
                            "session_override_patch": {
                                "conversation_id": "conv-abc",
                                "note": "修切号",
                                "override_preset_id": "sandbox",
                            },
                        },
                    )
                    self.assertEqual(st, 200)
                    self.assertTrue(res["ok"])

                    st, status = call("/api/status")
                    self.assertEqual(st, 200)
                    self.assertEqual(status["config"]["default_preset_id"], "auto")
                    self.assertEqual(status["config"]["switch_policy"]["low_quota_threshold"], 15)
                    self.assertEqual(status["web_access"]["port"], 19527)

                    # 3. 导出/导入轻量配置包（不含凭据）
                    st, exp = call("/api/migration/export")
                    self.assertEqual(st, 200)
                    self.assertFalse(exp["payload"]["contains_credentials"])
                    self.assertNotIn("token", json.dumps(exp["payload"]))

                    # 4. 换新 Key：旧 Token 立刻返回 401，新 Token 正常访问
                    st, rot = call("/api/web-access", "POST", {"rotate_key": True})
                    self.assertEqual(st, 200)
                    new_tok = rot["new_token"]
                    self.assertNotEqual(new_tok, token)

                    with self.assertRaises(HTTPError) as ctx2:
                        call("/api/status", tok=token)
                    self.assertEqual(ctx2.exception.code, 401)

                    st, status2 = call("/api/status", tok=new_tok)
                    self.assertEqual(st, 200)
                    self.assertEqual(status2["provider"]["name"], "native")

                    # 5. 测试独立模式添加账号槽位（不触碰真实 Keychain）并验证列表返回与删除
                    st, saved_slot = call(
                        "/api/accounts/standalone/save",
                        "POST",
                        {"user": "test-standalone@example.com", "alias": "测试Pro", "tier": "Google AI Pro", "capture_keychain": False},
                        tok=new_tok,
                    )
                    self.assertEqual(st, 200)
                    self.assertTrue(saved_slot["ok"])

                    st, status3 = call("/api/status", tok=new_tok)
                    self.assertEqual(st, 200)
                    users = [a["user"] for a in status3["accounts"]]
                    self.assertIn("test-standalone@example.com", users)

                    st, del_res = call(
                        "/api/accounts/standalone/delete",
                        "POST",
                        {"user": "test-standalone@example.com"},
                        tok=new_tok,
                    )
                    self.assertEqual(st, 200)
                    self.assertTrue(del_res["ok"])
                finally:
                    server.shutdown()
                    server.server_close()
            finally:
                engine.STATE_ROOT = old_state
                engine.INSTANCES_DIR = old_inst
                engine.SWITCH_STATE_FILE = old_sw
                engine.SNAPSHOT_FILE = old_snap


class TestEndToEndWrapLifecycle(unittest.TestCase):
    def test_wrap_pause_and_resume_respects_default_preset(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            state_dir = tmp_path / "state"
            presence_dir = tmp_path / "presence"
            presence_dir.mkdir(parents=True, exist_ok=True)
            runs_log = tmp_path / "runs.jsonl"
            fake_uuid = "52c86541-2004-4f8d-966f-911fd433efe3"
            lock_file = presence_dir / f"{fake_uuid}.lock"
            lock_file.write_text("", encoding="utf-8")

            # 预写入默认预设为 auto，验证恢复时自动替换掉 --dangerously-skip-permissions 为 --mode auto
            state_dir.mkdir(parents=True, exist_ok=True)
            engine.write_private_json(
                state_dir / "ui_config.json",
                {"default_preset_id": "auto", "web_access": {"mode": "local", "port": 19527, "token": "testtok"}},
            )

            fake_agy = tmp_path / "fake_agy.py"
            fake_agy.write_text(
                f"""#!/usr/bin/env python3
import json, signal, sys, time
running = True
def stop(_s, _f):
    global running
    running = False
signal.signal(signal.SIGTERM, stop)
handle = open({str(lock_file)!r}, "r")
with open({str(runs_log)!r}, "a", encoding="utf-8") as f:
    f.write(json.dumps(sys.argv[1:]) + "\\n")
while running:
    time.sleep(0.05)
handle.close()
""",
                encoding="utf-8",
            )
            os.chmod(fake_agy, 0o755)

            env = os.environ.copy()
            env.update(_state_env(state_dir))
            env["AGY_REAL_BIN"] = str(fake_agy)

            cli = str(PROJECT_ROOT / "agy_keep.py")
            wrap_proc = subprocess.Popen(
                [sys.executable, cli, "wrap", "--dangerously-skip-permissions"],
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            try:
                inst_file = state_dir / "instances" / f"{wrap_proc.pid}.json"
                deadline = time.time() + E2E_WAIT_SEC
                while time.time() < deadline:
                    if runs_log.exists() and inst_file.exists():
                        data = json.loads(inst_file.read_text(encoding="utf-8"))
                        if data.get("state") == "running" and data.get("child_pid"):
                            break
                    time.sleep(0.05)
                else:
                    self.fail("agy-wrap 未在预期时间内启动")

                engine.write_private_json(state_dir / "switch.state.json", {"state": "draining", "generation": 0})
                os.kill(wrap_proc.pid, signal.SIGUSR1)

                deadline = time.time() + E2E_WAIT_SEC
                while time.time() < deadline:
                    data = json.loads(inst_file.read_text(encoding="utf-8"))
                    if data.get("state") == "paused":
                        break
                    time.sleep(0.05)
                else:
                    self.fail("agy-wrap 未在预期时间内进入 paused 状态")

                self.assertEqual(data.get("last_conversation_id"), fake_uuid)

                engine.write_private_json(state_dir / "switch.state.json", {"state": "idle", "generation": 1})
                os.kill(wrap_proc.pid, signal.SIGUSR2)

                deadline = time.time() + E2E_WAIT_SEC
                lines = []
                while time.time() < deadline:
                    raw_lines = [l for l in runs_log.read_text(encoding="utf-8").splitlines() if l.strip()]
                    if len(raw_lines) >= 2:
                        lines = [json.loads(l) for l in raw_lines]
                        break
                    time.sleep(0.05)
                else:
                    self.fail("agy-wrap 未在唤醒后原位恢复")

                self.assertEqual(lines[0], ["--dangerously-skip-permissions"])
                self.assertEqual(lines[1], ["--conversation", fake_uuid, "--mode", "auto"])
            finally:
                wrap_proc.terminate()
                try:
                    wrap_proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    wrap_proc.kill()
                if wrap_proc.stdout:
                    wrap_proc.stdout.close()
                if wrap_proc.stderr:
                    wrap_proc.stderr.close()


class TestMultiCliAdaptersAndIsolation(unittest.TestCase):
    def test_codex_adapter_session_and_presets(self) -> None:
        from core.adapters import get_adapter

        codex = get_adapter("codex")
        self.assertEqual(codex.magpie_agent, "codex")
        self.assertEqual(codex.wrap_cmd, "codex-wrap")
        self.assertTrue(codex.matches_process("/opt/homebrew/bin/codex", "codex --full-auto"))
        self.assertFalse(codex.matches_process("Python", "python3 /Users/u/.local/bin/codex-wrap"))

        uid = "11111111-2222-3333-4444-555555555555"
        self.assertEqual(codex.extract_cid_from_argv(["resume", uid, "--full-auto"]), uid)
        lsof_out = f"p100\nn/Users/u/.codex/sessions/2026/12/07/rollout-2026-{uid}.jsonl\n"
        self.assertEqual(codex.parse_cid_from_lsof(lsof_out), uid)

        rebuilt = codex.rebuild_resume_argv(["resume", "--last", "--model", "o3"], uid)
        self.assertEqual(rebuilt, ["resume", uid, "--model", "o3"])

        danger_argv = codex.apply_preset_to_argv(
            ["--sandbox", "read-only"],
            uid,
            {"risk": "danger", "flags": ["--dangerously-skip-permissions"]},
        )
        self.assertEqual(danger_argv, ["resume", uid, "--dangerously-bypass-approvals-and-sandbox"])

        safe_argv = codex.apply_preset_to_argv(
            ["--dangerously-bypass-approvals-and-sandbox"],
            uid,
            {"risk": "safe", "flags": []},
        )
        self.assertEqual(safe_argv, ["resume", uid, "--sandbox", "read-only", "--ask-for-approval", "on-request"])

    def test_claude_adapter_session_and_presets(self) -> None:
        from core.adapters import get_adapter

        claude = get_adapter("claude")
        self.assertEqual(claude.magpie_agent, "claude")
        self.assertEqual(claude.wrap_cmd, "claude-wrap")
        self.assertTrue(claude.matches_process("/Users/u/.local/bin/claude", "claude --continue"))
        self.assertFalse(claude.matches_process("Claude", "/Applications/Claude.app/Contents/MacOS/Claude"))
        self.assertFalse(claude.matches_process("Python", "python3 /Users/u/.local/bin/claude-wrap"))

        uid = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
        self.assertEqual(claude.extract_cid_from_argv(["--resume", uid]), uid)
        lsof_out = f"p200\nn/Users/u/.claude/projects/-Users-u-proj/{uid}.jsonl\n"
        self.assertEqual(claude.parse_cid_from_lsof(lsof_out), uid)

        rebuilt = claude.rebuild_resume_argv(["--continue", "--model", "sonnet"], uid)
        self.assertEqual(rebuilt, ["--resume", uid, "--model", "sonnet"])

        safe_argv = claude.apply_preset_to_argv(
            ["--dangerously-skip-permissions"],
            uid,
            {"risk": "safe", "flags": []},
        )
        self.assertEqual(safe_argv, ["--resume", uid, "--permission-mode", "plan"])

        danger_argv = claude.apply_preset_to_argv(
            ["--permission-mode", "plan"],
            uid,
            {"risk": "danger", "flags": ["--dangerously-skip-permissions"]},
        )
        self.assertEqual(danger_argv, ["--resume", uid, "--dangerously-skip-permissions"])

    def test_per_cli_switch_state_and_instance_isolation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            old_state = engine.STATE_ROOT
            old_inst = engine.INSTANCES_DIR
            old_sw = engine.SWITCH_STATE_FILE
            try:
                engine.STATE_ROOT = Path(tmp)
                engine.INSTANCES_DIR = Path(tmp) / "instances"
                engine.SWITCH_STATE_FILE = Path(tmp) / "switch_state.json"
                engine.ensure_state_dirs()

                engine.write_switch_state("draining", 2, reason="codex_only", agent="codex")
                self.assertEqual(engine.read_switch_state("codex")["state"], "draining")
                self.assertEqual(engine.read_switch_state("agy")["state"], "idle")
                self.assertEqual(engine.read_switch_state("claude")["state"], "idle")

                my_pid = os.getpid()
                engine.write_private_json(
                    engine.INSTANCES_DIR / f"{my_pid}.json",
                    {"agent": "codex", "wrap_pid": my_pid, "child_pid": None, "state": "running", "cwd": tmp, "argv": []},
                )
                self.assertEqual(len(engine.load_live_instances(cleanup_stale=False, agent="codex")), 1)
                self.assertEqual(len(engine.load_live_instances(cleanup_stale=False, agent="agy")), 0)
                self.assertEqual(len(engine.load_live_instances(cleanup_stale=False, agent="claude")), 0)
                self.assertEqual(len(engine.load_live_instances(cleanup_stale=False, agent=None)), 1)
            finally:
                engine.STATE_ROOT = old_state
                engine.INSTANCES_DIR = old_inst
                engine.SWITCH_STATE_FILE = old_sw

    def test_selective_account_export_and_import(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            old_state = engine.STATE_ROOT
            old_inst = engine.INSTANCES_DIR
            try:
                engine.STATE_ROOT = Path(tmp)
                engine.INSTANCES_DIR = Path(tmp) / "instances"
                engine.ensure_state_dirs()
                cfg = ui_config.load_ui_config()
                cfg["account_meta"] = {
                    "a@example.com": {"alias": "A", "tier": "Pro"},
                    "b@example.com": {"alias": "B", "tier": "Ultra"},
                }
                ui_config.save_ui_config(cfg)

                exported = ui_config.export_light_config(selected_accounts=["a@example.com"])
                self.assertEqual(list(exported["account_meta"].keys()), ["a@example.com"])
                self.assertFalse(exported["contains_credentials"])

                imported = ui_config.import_light_config(
                    {"schema": "agy-keep.config.v1", "account_meta": {"c@example.com": {"alias": "C"}, "d@example.com": {"alias": "D"}}},
                    merge_mode="merge",
                    selected_accounts=["c@example.com"],
                )
                self.assertIn("c@example.com", imported["account_meta"])
                self.assertNotIn("d@example.com", imported["account_meta"])
            finally:
                engine.STATE_ROOT = old_state
                engine.INSTANCES_DIR = old_inst

    def test_import_merge_keeps_local_default_preset(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            old_state = engine.STATE_ROOT
            old_inst = engine.INSTANCES_DIR
            try:
                engine.STATE_ROOT = Path(tmp)
                engine.INSTANCES_DIR = Path(tmp) / "instances"
                engine.ensure_state_dirs()
                builtin_ids = [p["id"] for p in ui_config.BUILTIN_PRESETS]
                local_default, other = builtin_ids[0], builtin_ids[1]
                cfg = ui_config.load_ui_config()
                cfg["default_preset_id"] = local_default
                ui_config.save_ui_config(cfg)

                merged = ui_config.import_light_config({"schema": "agy-keep.config.v1", "default_preset_id": other}, merge_mode="merge")
                self.assertEqual(merged["default_preset_id"], local_default)

                ghost = ui_config.import_light_config({"schema": "agy-keep.config.v1", "default_preset_id": "no-such-preset"}, merge_mode="overwrite")
                self.assertEqual(ghost["default_preset_id"], local_default)

                replaced = ui_config.import_light_config({"schema": "agy-keep.config.v1", "default_preset_id": other}, merge_mode="overwrite")
                self.assertEqual(replaced["default_preset_id"], other)
            finally:
                engine.STATE_ROOT = old_state
                engine.INSTANCES_DIR = old_inst

    def test_pause_and_wake_all_instances_across_all_agents(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            old_state = engine.STATE_ROOT
            old_inst = engine.INSTANCES_DIR
            try:
                engine.STATE_ROOT = Path(tmp)
                engine.INSTANCES_DIR = Path(tmp) / "instances"
                engine.ensure_state_dirs()
                # 验证 agent=None 时遍历三端不会触发 NameError 且全部状态文件落盘
                engine.pause_all_instances(timeout=0.5, agent=None)
                engine.wake_all_instances(reason="test_all", agent=None)
                for ag in ("agy", "codex", "claude"):
                    st = engine.read_switch_state(ag)
                    self.assertEqual(st.get("state"), "idle")
                    self.assertEqual(st.get("reason"), "test_all")
            finally:
                engine.STATE_ROOT = old_state
                engine.INSTANCES_DIR = old_inst

    def test_account_meta_isolated_per_cli_and_smart_switch_excludes_exhausted(self) -> None:
        svc = server.AgyKeepStateService(preferred_provider="native")
        cfg = {
            "account_meta": {
                "same@gmail.com": {"tier": "Google AI Free", "enabled": False},
                "claude:same@gmail.com": {"alias": "Claude主力"},
            },
            "switch_policy": {"strategy": "max-remaining", "dimension": "combined"},
        }
        claude_raw = [
            {
                "user": "same@gmail.com",
                "cli_agent": "claude",
                "plan": "ultra",
                "active": True,
                "on": True,
                "windows": [{"name": "5 hours", "remaining": 87}, {"name": "7 days", "remaining": 83}],
            },
            {
                "user": "exhausted@icloud.com",
                "cli_agent": "claude",
                "plan": "pro",
                "active": False,
                "on": True,
                "windows": [{"name": "5 hours", "remaining": 100}, {"name": "7 days", "remaining": 0}],
            },
            {
                "user": "expired@gmail.com",
                "cli_agent": "claude",
                "plan": "pro",
                "active": False,
                "on": True,
                "error": "sign-in has expired",
                "windows": [{"name": "5 hours", "remaining": 100}],
            },
        ]
        enriched = svc._enrich_accounts(claude_raw, cfg, "claude")
        # 同邮箱的 AGY "Google AI Free" 与 enabled=False 不得污染 Claude 账号
        self.assertEqual(enriched[0]["tier"], "ultra")
        self.assertEqual(enriched[0]["alias"], "Claude主力")
        self.assertTrue(enriched[0]["enabled"])
        # 备选账号一个 7d=0% 耗尽、一个过期报错，智能切号必须返回 None 而非误推耗尽账号
        self.assertIsNone(svc._select_recommended_account(enriched, cfg, ag="claude"))

        # 多模型池（Antigravity）：当 Claude/GPT 池耗尽（0%）但 Gemini 池仍有 84% 余量时，
        # 综合池维度下不得误杀该备选账号，应正常推荐切换至余量更高的备选账号
        agy_raw = [
            {
                "user": "cur@gmail.com",
                "cli_agent": "agy",
                "active": True,
                "on": True,
                "lapsed": "sign-in has expired",
                "windows": [
                    {"name": "Gemini · 7d", "pool": "Gemini", "remaining": 22},
                    {"name": "Gemini · 5h", "pool": "Gemini", "remaining": 100},
                    {"name": "Claude & GPT · 7d", "pool": "Claude & GPT", "remaining": 0},
                ],
            },
            {
                "user": "low@gmail.com",
                "cli_agent": "agy",
                "active": False,
                "on": True,
                "windows": [
                    {"name": "Gemini · 7d", "pool": "Gemini", "remaining": 1},
                    {"name": "Claude & GPT · 7d", "pool": "Claude & GPT", "remaining": 0},
                ],
            },
            {
                "user": "healthy@gmail.com",
                "cli_agent": "agy",
                "active": False,
                "on": True,
                "windows": [
                    {"name": "Gemini · 7d", "pool": "Gemini", "remaining": 84},
                    {"name": "Gemini · 5h", "pool": "Gemini", "remaining": 100},
                    {"name": "Claude & GPT · 7d", "pool": "Claude & GPT", "remaining": 0},
                ],
            },
        ]
        agy_enriched = svc._enrich_accounts(agy_raw, {"account_meta": {}, "switch_policy": {"strategy": "max-remaining", "dimension": "combined"}}, "agy")
        self.assertEqual(
            svc._select_recommended_account(agy_enriched, {"account_meta": {}, "switch_policy": {"strategy": "max-remaining", "dimension": "combined"}}, ag="agy"),
            "healthy@gmail.com",
        )

    def test_auto_switch_triggers_with_cooldown_and_anti_pingpong(self) -> None:
        import threading as _threading
        from core.server import AgyKeepStateService

        class FakeProvider:
            name = "magpie"
            supports_direct_switch = True
            supports_multi_quota = True

        svc = AgyKeepStateService.__new__(AgyKeepStateService)
        svc._busy = False
        svc._logs_lock = _threading.Lock()
        svc._logs = []
        svc._auto_switch_lock = _threading.Lock()
        svc._last_auto_switch_at = {}
        svc._resolve_provider = lambda cfg: FakeProvider()
        switched: list[tuple[str | None, str]] = []
        svc.switch_account = lambda target=None, auto_best=False, agent="agy", **kw: (switched.append((target, agent)) or (200, {"ok": True}))

        accounts_map = {
            "agy": [
                {"user": "low@gmail.com", "cli_agent": "agy", "active": True, "on": True,
                 "windows": [{"name": "Gemini · 7d", "pool": "Gemini", "remaining": 3}]},
                {"user": "high@gmail.com", "cli_agent": "agy", "active": False, "on": True,
                 "windows": [{"name": "Gemini · 7d", "pool": "Gemini", "remaining": 80}]},
            ],
            "codex": [],
            "claude": [],
        }
        errs = {"agy": "", "codex": "", "claude": ""}

        # 1. 默认关闭时不触发
        cfg_off = {"account_meta": {}, "switch_policy": {"strategy": "max-remaining", "dimension": "combined", "low_quota_threshold": 5, "auto_switch_enabled": False}}
        self.assertEqual(svc._maybe_auto_switch(accounts_map, errs, cfg_off, async_run=False), [])
        self.assertEqual(switched, [])

        # 2. 开启且余量 3% <= 5% 时触发自动切号至 high@gmail.com
        cfg_on = {"account_meta": {}, "switch_policy": {"strategy": "max-remaining", "dimension": "combined", "low_quota_threshold": 5, "auto_switch_enabled": True, "auto_switch_cooldown_sec": 300}}
        self.assertEqual(svc._maybe_auto_switch(accounts_map, errs, cfg_on, async_run=False), [("agy", "high@gmail.com")])
        self.assertEqual(switched, [("high@gmail.com", "agy")])

        # 3. 冷却期内不得重复触发
        self.assertEqual(svc._maybe_auto_switch(accounts_map, errs, cfg_on, async_run=False), [])
        self.assertEqual(len(switched), 1)

        # 4. 即使冷却已过，若备选号本身也 <= 5%（防乒乓），不得触发
        svc._last_auto_switch_at.clear()
        accounts_map["agy"][1]["windows"][0]["remaining"] = 4
        self.assertEqual(svc._maybe_auto_switch(accounts_map, errs, cfg_on, async_run=False), [])
        self.assertEqual(len(switched), 1)

    def test_auto_switch_quarantines_target_with_broken_sign_in(self) -> None:
        """复现 2026-12-15 事故：目标号凭据不可读 → 必须隔离，冷却过后改选下一个健康号，不得反复选中坏号。"""
        import threading as _threading
        from core.server import AgyKeepStateService, _classify_switch_failure

        class FakeProvider:
            name = "magpie"
            supports_direct_switch = True
            supports_multi_quota = True

        svc = AgyKeepStateService.__new__(AgyKeepStateService)
        svc._busy = False
        svc._logs_lock = _threading.Lock()
        svc._logs = []
        svc._auto_switch_lock = _threading.Lock()
        svc._last_auto_switch_at = {}
        svc._switch_quarantine = {}
        svc._add_log = lambda *a, **k: None
        svc._resolve_provider = lambda cfg: FakeProvider()
        bad_msg = "Magpie 切换 AGY 失败（退出码 1）：magpie: bad@gmail.com's sign-in can't be read; sign in to it again"
        attempts: list[str] = []

        def fake_switch(target=None, auto_best=False, agent="agy", **kw):
            attempts.append(target)
            if target == "bad@gmail.com":
                return 500, {"ok": False, "error": bad_msg, "quarantined": svc._quarantine_switch_target(agent, target, bad_msg)}
            svc._clear_switch_quarantine(agent, target)
            return 200, {"ok": True}

        svc.switch_account = fake_switch
        accounts_map = {
            "agy": [
                {"user": "low@gmail.com", "cli_agent": "agy", "active": True, "on": True,
                 "windows": [{"name": "Gemini · 7d", "pool": "Gemini", "remaining": 3}]},
                {"user": "bad@gmail.com", "cli_agent": "agy", "active": False, "on": True,
                 "windows": [{"name": "Gemini · 7d", "pool": "Gemini", "remaining": 95}]},
                {"user": "ok@gmail.com", "cli_agent": "agy", "active": False, "on": True,
                 "windows": [{"name": "Gemini · 7d", "pool": "Gemini", "remaining": 60}]},
            ],
            "codex": [],
            "claude": [],
        }
        errs = {"agy": "", "codex": "", "claude": ""}
        cfg = {"account_meta": {}, "switch_policy": {"strategy": "max-remaining", "dimension": "combined", "low_quota_threshold": 5, "auto_switch_enabled": True, "auto_switch_cooldown_sec": 300}}

        # 1. 首轮选中余量最高的坏号，失败后被隔离，冷却缩短为 60s
        self.assertEqual(svc._maybe_auto_switch(accounts_map, errs, cfg, async_run=False), [("agy", "bad@gmail.com")])
        self.assertIn("bad@gmail.com", svc._quarantined_users("agy"))
        left = 300 - (time.time() - svc._last_auto_switch_at["agy"])
        self.assertLessEqual(left, 61)
        # 2. 冷却过后改选健康号，不再碰坏号
        svc._last_auto_switch_at.clear()
        self.assertEqual(svc._maybe_auto_switch(accounts_map, errs, cfg, async_run=False), [("agy", "ok@gmail.com")])
        self.assertEqual(attempts, ["bad@gmail.com", "ok@gmail.com"])
        # 3. 账号卡片数据带上隔离信息（页面据此显示「已隔离」）
        svc._clear_switch_quarantine("agy", "ok@gmail.com")
        svc._quarantine_switch_target("agy", "bad@gmail.com", bad_msg)
        enr = {a["user"]: a for a in svc._enrich_accounts(accounts_map["agy"], cfg, "agy")}
        self.assertEqual(enr["bad@gmail.com"]["switch_quarantine_kind"], "credential")
        self.assertTrue(enr["bad@gmail.com"]["switch_quarantine_until"])
        self.assertNotIn("switch_quarantine_until", enr["ok@gmail.com"])
        # 4. 隔离到期后自动恢复参与
        svc._switch_quarantine["agy:bad@gmail.com"]["until"] = time.time() - 1
        self.assertEqual(svc._quarantined_users("agy"), set())
        # 5. 分类：瞬时阻塞不隔离，凭据失效长隔离（含本地中文凭据报错与未纳管阻塞）
        self.assertIsNone(_classify_switch_failure("agy is in the middle of a turn"))
        self.assertIsNone(_classify_switch_failure("quit agy (pid 123) first"))
        self.assertIsNone(_classify_switch_failure("检测到 1 个未纳管进程阻塞"))
        self.assertEqual(_classify_switch_failure(bad_msg)[0], "credential")
        self.assertEqual(_classify_switch_failure("槽位 test@gmail.com 未保存 Keychain 凭据")[0], "credential")
        self.assertEqual(_classify_switch_failure("该本地账号凭据已失效")[0], "credential")

    def test_slow_keychain_is_not_treated_as_missing_credential(self) -> None:
        """复现 2026-12-27 事故：登录钥匙串变慢（单次读 6~8 秒）→ 不得误报「未保存凭据」、不得隔离账号、不得改动任何凭据。"""
        from unittest import mock
        from core.providers import native as native_mod
        from core.server import _classify_switch_failure

        slow = (False, "读取 macOS 钥匙串超时（25 秒）")
        self.assertGreaterEqual(native_mod.KEYCHAIN_READ_TIMEOUT_SEC, 20)
        self.assertTrue(native_mod._is_keychain_unavailable(*slow))
        self.assertFalse(native_mod._is_keychain_unavailable(False, "未找到 Keychain 条目"))
        self.assertFalse(native_mod._is_keychain_unavailable(True, "超时"))

        old_state, old_inst = engine.STATE_ROOT, engine.INSTANCES_DIR
        with tempfile.TemporaryDirectory() as tmp:
            try:
                engine.STATE_ROOT = Path(tmp) / "state"
                engine.INSTANCES_DIR = engine.STATE_ROOT / "instances"
                engine.ensure_state_dirs()
                ui_config.update_ui_config_atomic(lambda c: (
                    c.__setitem__("standalone_slots", [
                        {"user": "a@gmail.com", "cli_agent": "agy", "has_keychain_slot": True, "detected_tier": "Pro"},
                        {"user": "b@gmail.com", "cli_agent": "agy", "has_keychain_slot": True, "detected_tier": "Pro"},
                    ]),
                    c.__setitem__("standalone_active_users", {"agy": "a@gmail.com"}),
                ))
                np = native_mod.NativeProvider()
                b_svc = native_mod._slot_keychain_service("b@gmail.com", "agy")
                with (
                    mock.patch.object(native_mod, "_read_keychain_secret", return_value=slow) as read_kc,
                    mock.patch.object(native_mod, "_write_keychain_secret") as write_kc,
                    mock.patch.object(native_mod, "_delete_keychain_secret") as del_kc,
                    mock.patch.object(native_mod, "_atomic_write_secret_file") as write_file,
                    mock.patch.object(native_mod.NativeProvider, "_current_live_agy_identity", return_value="live-fp"),
                ):
                    # 1. 预检与切号：说清是钥匙串问题，且判为瞬时故障不隔离
                    for ok, msg in (np.preflight_slot_secret("b@gmail.com"), np.switch_account("b@gmail.com")):
                        self.assertFalse(ok)
                        self.assertIn("钥匙串暂时读不到", msg)
                        self.assertNotIn("未保存", msg)
                        self.assertIsNone(_classify_switch_failure(msg))
                    # 2. 后台查额：按 [BUSY] 跳过，不把账号标成「读取异常」
                    ok, msg = np.refresh_quota("agy", "b@gmail.com")
                    self.assertFalse(ok)
                    self.assertTrue(msg.startswith("[BUSY]"), msg)
                    slot_b = next(s for s in ui_config.load_ui_config()["standalone_slots"] if s["user"] == "b@gmail.com")
                    self.assertFalse(slot_b.get("read_error"))
                    # 3. 添加新账号：读不到当前登录就无法暂存，必须中止而不是清空
                    self.assertFalse(np.begin_add_new_account("agy")[0])
                    self.assertFalse(np.begin_add_new_account("claude")[0])
                    self.assertFalse(np.cancel_add_new_account("agy")[0])
                    # 3b. 新用户首次录入（填邮箱/留空两种）：提示钥匙串原因，而不是让已登录的人重新登录
                    for ag_new in ("agy", "claude"):
                        for em_new in ("new@gmail.com", ""):
                            with mock.patch.object(native_mod, "detect_live_agy_email", return_value=""):
                                ok, msg, _ = np.save_current_slot(em_new, agent=ag_new)
                            self.assertFalse(ok)
                            self.assertIn("钥匙串暂时读不到", msg)
                    with mock.patch.object(native_mod, "_find_keychain_item_status", return_value=("error", "")):
                        self.assertTrue(np._has_live_login_non_interactive("claude"))
                    # 4. 目标读得到、原账号读不到：中止切号，避免丢掉原账号已续期的凭据
                    read_kc.return_value = None
                    read_kc.side_effect = lambda s, a="": (True, "secret-b") if s == b_svc else slow
                    ok, msg = np.switch_account("b@gmail.com")
                    self.assertFalse(ok)
                    self.assertIn("钥匙串暂时读不到", msg)
                    write_kc.assert_not_called()
                    del_kc.assert_not_called()
                    write_file.assert_not_called()
                # 5. 真的不存在时仍按凭据缺失处理
                with mock.patch.object(native_mod, "_read_keychain_secret", return_value=(False, "未找到 Keychain 条目")):
                    ok, msg = np.preflight_slot_secret("b@gmail.com")
                    self.assertFalse(ok)
                    self.assertEqual(_classify_switch_failure(msg)[0], "credential")
                self.assertIsNone(_classify_switch_failure(
                    "the keychain holding this Claude account's sign-in couldn't be read (out of reach from this session, or locked)"
                ))
                # 5b. 长凭据分段写入超时：必须清理已写入的新分段，不留无主残留
                with (
                    mock.patch.object(native_mod, "_read_single_keychain_raw", return_value=(False, "未找到 Keychain 条目")),
                    mock.patch.object(native_mod.subprocess, "run", side_effect=subprocess.TimeoutExpired("security", 1)),
                    mock.patch.object(native_mod, "_delete_single_keychain_item") as del_one,
                ):
                    self.assertFalse(native_mod._write_keychain_secret("agy-keep.slot.x", "b@gmail.com", "K" * 9000)[0])
                    self.assertGreaterEqual(del_one.call_count, 2)
                # 6. 写入前读不到旧值：不执行写入命令
                with (
                    mock.patch.object(native_mod, "_read_single_keychain_raw", return_value=slow),
                    mock.patch.object(native_mod.subprocess, "run") as run,
                ):
                    self.assertFalse(native_mod._write_keychain_secret("agy-keep.slot.x", "b@gmail.com", "v")[0])
                    self.assertFalse(native_mod._write_keychain_secret("gemini", "antigravity", "v")[0])
                    run.assert_not_called()
            finally:
                engine.STATE_ROOT, engine.INSTANCES_DIR = old_state, old_inst

    def test_switch_does_slow_work_before_pausing_terminals(self) -> None:
        """复现 2026-12-27 切号卡 149 秒：慢速钥匙串读取与额度刷新不得发生在终端暂停期间；凭据保护不得因此放松。"""
        from unittest import mock
        from core import server as server_mod
        from core.providers import native as native_mod

        old_state, old_inst = engine.STATE_ROOT, engine.INSTANCES_DIR
        with tempfile.TemporaryDirectory() as tmp:
            try:
                engine.STATE_ROOT = Path(tmp) / "state"
                engine.INSTANCES_DIR = engine.STATE_ROOT / "instances"
                engine.ensure_state_dirs()
                ui_config.update_ui_config_atomic(lambda c: (
                    c.__setitem__("standalone_slots", [
                        {"user": "a@gmail.com", "cli_agent": "agy", "has_keychain_slot": True, "updated_at": 1.0},
                        {"user": "b@gmail.com", "cli_agent": "agy", "has_keychain_slot": True, "updated_at": 1.0},
                    ]),
                    c.__setitem__("standalone_active_users", {"agy": "a@gmail.com"}),
                ))
                a_svc = native_mod._slot_keychain_service("a@gmail.com", "agy")
                b_svc = native_mod._slot_keychain_service("b@gmail.com", "agy")

                for live_changes in (False, True):
                    ui_config.update_ui_config_atomic(lambda c: c["standalone_active_users"].__setitem__("agy", "a@gmail.com"))
                    store = {a_svc: "old-a", b_svc: "secret-b"}
                    events: list[str] = []
                    live = {"v": "live-a1"}
                    after = threading.Event()

                    def _read(svc_name, acct=""):
                        events.append("read-target" if svc_name == b_svc else "read-prev")
                        return True, store[svc_name]

                    def _write(svc_name, acct, val, **_k):
                        events.append("save-prev")
                        store[svc_name] = val
                        return True, "ok"

                    def _pause(agent="agy"):
                        events.append("PAUSE")
                        if live_changes:
                            live["v"] = "live-a2"
                        # 暂停期间槽位锁仍被持有：后台查额必须立刻让路
                        with native_mod._slot_file_lock("agy", "b@gmail.com", wait_sec=0.0) as got:
                            self.assertFalse(got)
                        self.assertTrue(svc._switch_window)
                        return 1, [{"wrap_pid": 1}]

                    def _refresh(ag, user=None, **_k):
                        with native_mod._slot_file_lock("agy", user, wait_sec=0.0) as got:
                            events.append(f"refresh:{user}:{got}")
                        if user == "a@gmail.com":
                            after.set()
                        return True, "ok"

                    svc = server_mod.AgyKeepStateService.__new__(server_mod.AgyKeepStateService)
                    svc._op_lock, svc._procs_lock = threading.Lock(), threading.Lock()
                    svc._auto_switch_lock, svc._accounts_lock = threading.Lock(), threading.Lock()
                    svc._switch_quarantine, svc._last_auto_switch_at, svc._recently_switched_from = {}, {}, {}
                    svc._cached_accounts_by_agent = {"agy": []}
                    svc._busy = False
                    svc._merge_hybrid_accounts = lambda *_a: [{"user": "a@gmail.com", "active": True, "source": "native"}]
                    logs: list[tuple] = []
                    svc._add_log = lambda *a, **k: logs.append(a)
                    for name in ("_progress_begin", "_progress_mark", "_progress_end", "_invalidate_accounts_cache",
                                 "_invalidate_procs_cache", "_bump_state_rev", "_trigger_accounts_refresh_async",
                                 "_clear_switch_quarantine", "_build_log_sessions"):
                        setattr(svc, name, lambda *a, **k: None)
                    prov = mock.Mock(supports_direct_switch=True)
                    prov.name = "native"
                    svc._resolve_provider = lambda cfg: prov
                    with (
                        mock.patch.object(engine, "load_live_instances", return_value=[{"wrap_pid": 1, "state": "running"}]),
                        mock.patch.object(engine, "get_unmanaged_processes", return_value=[]),
                        mock.patch.object(engine, "list_live_processes_checked", return_value=(True, [])),
                        mock.patch.object(engine, "filter_switch_blocking_processes", return_value=[]),
                        mock.patch.object(engine, "pause_all_instances", side_effect=_pause),
                        mock.patch.object(engine, "wake_all_instances", side_effect=lambda *a, **k: events.append("WAKE")),
                        mock.patch.object(native_mod, "_read_keychain_secret", side_effect=_read),
                        mock.patch.object(native_mod, "_write_keychain_secret", side_effect=_write),
                        mock.patch.object(native_mod, "_read_live_credential", side_effect=lambda *_a, **_k: (events.append("read-live"), (True, live["v"]))[1]),
                        mock.patch.object(native_mod, "_write_live_credential", side_effect=lambda ag, v, **_k: (events.append(f"write-live:{v}"), (True, "ok"))[1]),
                        mock.patch.object(native_mod, "_agy_live_stamp", side_effect=lambda: live["v"]),
                        mock.patch.object(native_mod, "detect_live_agy_email", return_value="a@gmail.com"),
                        mock.patch.object(native_mod, "sync_magpie_agy_switch_timeline"),
                        mock.patch.object(server_mod, "_call_native_refresh_quota", side_effect=_refresh),
                    ):
                        code, res = svc.switch_account("b@gmail.com", agent="agy")
                        self.assertEqual(code, 200, res)
                        self.assertTrue(after.wait(5))
                    before = events[: events.index("PAUSE")]
                    paused = events[events.index("PAUSE") + 1 : events.index("WAKE")]
                    self.assertEqual(before, ["read-target", "read-prev", "read-live", "save-prev"])
                    # 登录没变：暂停期间只剩写入；登录在此期间续期过：重新读取并补存后才写入
                    self.assertEqual(paused, (["read-live", "save-prev"] if live_changes else []) + ["write-live:secret-b"])
                    self.assertEqual(store[a_svc], live["v"])
                    self.assertEqual(
                        [e for e in events if e.startswith("refresh")], ["refresh:b@gmail.com:True", "refresh:a@gmail.com:True"]
                    )
                    self.assertFalse(svc._switch_window)
                    self.assertFalse(svc._busy)
                    self.assertIn("终端暂停", logs[-1][3])

                # 版本戳：条目刚被改过、查询失败时必须返回空串，退回完整读取
                fresh = time.strftime("%Y%m%d%H%M%S", time.gmtime())
                tok = Path(tmp) / "tok"
                tok.write_text("t1")
                with (
                    mock.patch.object(native_mod, "AGY_OAUTH_TOKEN_FILE", tok),
                    mock.patch.object(native_mod, "_agy_unified_paths", return_value=(Path(tmp) / "x", Path(tmp) / "y", Path(tmp) / "z")),
                    mock.patch.object(native_mod.subprocess, "run") as run,
                ):
                    def _meta(mdat, rc=0):
                        return subprocess.CompletedProcess([], rc, f'    "mdat"<timedate>=0x3230  "{mdat}Z\\000"\n', "")
                    run.return_value = _meta("20260101000000")
                    first = native_mod._agy_live_stamp()
                    self.assertTrue(first)
                    self.assertEqual(first, native_mod._agy_live_stamp())
                    tok.write_text("t2")
                    self.assertNotEqual(first, native_mod._agy_live_stamp())
                    for bad in (_meta(fresh), _meta("20260101000000", rc=1), _meta("")):
                        run.return_value = bad
                        self.assertEqual(native_mod._agy_live_stamp(), "")
                    self.assertNotIn("-w", run.call_args.args[0])

                # 切号窗口内不重读账号列表
                svc2 = server_mod.AgyKeepStateService.__new__(server_mod.AgyKeepStateService)
                svc2._cached_accounts_by_agent = {"agy": []}
                svc2._switch_window = True
                svc2._trigger_accounts_refresh_async()  # 若未让路会因缺少 _accounts_lock 抛错
                # 准备信息与当前状态不符时必须拒绝，不得凭旧信息写入
                ok, msg = native_mod.NativeProvider().switch_account(
                    "a@gmail.com", prepared={"agent": "agy", "target": "b@gmail.com", "prev": "b@gmail.com"}
                )
                self.assertFalse(ok)
                self.assertIn("并发变更", msg)
            finally:
                engine.STATE_ROOT, engine.INSTANCES_DIR = old_state, old_inst

    def test_cli_switch_prepares_before_pausing(self) -> None:
        """命令行切号与控制台同一顺序：先准备凭据再暂停终端；准备失败时一个终端都不暂停。"""
        import io
        from unittest import mock
        import agy_keep as cli_mod
        from core import providers as providers_mod
        from core.providers.native import NativeProvider

        for pre_ok in (True, False):
            events: list[str] = []

            @contextlib.contextmanager
            def _prepare(_self, target, agent="agy"):
                events.append("prepare")
                yield (True, "", {"agent": agent}) if pre_ok else (False, "钥匙串暂时读不到", {})
                events.append("release")

            def _switch(_self, target, agent="agy", *, prepared=None):
                events.append(f"switch:{bool(prepared)}")
                return True, "ok"

            with (
                mock.patch.object(providers_mod, "get_provider", return_value=NativeProvider()),
                mock.patch.object(NativeProvider, "list_accounts", return_value=[]),
                mock.patch.object(NativeProvider, "get_active_account", return_value=None, create=True),
                mock.patch.object(NativeProvider, "prepare_switch", _prepare),
                mock.patch.object(NativeProvider, "switch_account", _switch),
                mock.patch.object(engine, "load_live_instances", return_value=[{"wrap_pid": 1}]),
                mock.patch.object(engine, "read_switch_state", return_value={"generation": 1}),
                mock.patch.object(engine, "write_switch_state"),
                mock.patch.object(engine, "list_live_processes_checked", return_value=(True, [])),
                mock.patch.object(engine, "pause_all_instances", side_effect=lambda *a, **k: (events.append("pause"), (1, [{}]))[1]),
                mock.patch.object(engine, "wake_all_instances", side_effect=lambda *a, **k: events.append("wake")),
                contextlib.redirect_stdout(io.StringIO()),
            ):
                code = cli_mod.run_keep(["b@gmail.com"])
            self.assertEqual(code, 0 if pre_ok else 1)
            self.assertEqual(events, ["prepare", "pause", "switch:True", "wake", "release"] if pre_ok else ["prepare", "release"])

    def test_switch_preflight_failure_never_pauses_terminals(self) -> None:
        """目标凭据读不出来时必须在暂停终端之前返回。"""
        from unittest import mock
        from core import server as server_mod

        with tempfile.TemporaryDirectory() as tmp:
            old_state, old_inst = engine.STATE_ROOT, engine.INSTANCES_DIR
            try:
                engine.STATE_ROOT = Path(tmp) / "state"
                engine.INSTANCES_DIR = engine.STATE_ROOT / "instances"
                engine.ensure_state_dirs()
                svc = server_mod.AgyKeepStateService.__new__(server_mod.AgyKeepStateService)
                svc._op_lock = threading.Lock()
                svc._procs_lock = threading.Lock()
                svc._auto_switch_lock = threading.Lock()
                svc._switch_quarantine = {}
                svc._cached_accounts_by_agent = {"agy": []}
                svc._busy = False
                logs: list[tuple] = []
                svc._add_log = lambda *a, **k: logs.append(a)
                for name in ("_progress_begin", "_progress_mark", "_progress_end", "_invalidate_accounts_cache", "_invalidate_procs_cache", "_bump_state_rev"):
                    setattr(svc, name, lambda *a, **k: None)
                prov = mock.Mock(supports_direct_switch=True)
                prov.name = "native"
                svc._resolve_provider = lambda cfg: prov
                msg = "钥匙串暂时读不到 b@gmail.com 的登录凭据（读取 macOS 钥匙串超时（25 秒））"
                with (
                    mock.patch.object(engine, "load_live_instances", return_value=[{"wrap_pid": 1, "state": "running"}]),
                    mock.patch.object(engine, "get_unmanaged_processes", return_value=[]),
                    mock.patch.object(engine, "pause_all_instances") as pause,
                    mock.patch.object(engine, "wake_all_instances") as wake,
                    mock.patch.object(server_mod.NativeProvider, "prepare_switch", return_value=contextlib.nullcontext((False, msg, {}))),
                ):
                    code, res = svc.switch_account("b@gmail.com", agent="agy")
                self.assertEqual(code, 500)
                self.assertFalse(res["quarantined"])
                self.assertEqual(svc._switch_quarantine, {})
                pause.assert_not_called()
                wake.assert_not_called()
                prov.switch_account.assert_not_called()
                self.assertIn("未打断终端", logs[-1][2])
            finally:
                engine.STATE_ROOT, engine.INSTANCES_DIR = old_state, old_inst

    def test_extra_brand_adapters_and_api_key_slots(self) -> None:
        from unittest import mock
        from core.adapters import AGENT_ORDER, get_adapter, normalize_agent_id
        from core.providers.native import NativeProvider, _slot_keychain_service

        for ag in ("copilot", "kimi", "deepseek"):
            self.assertIn(ag, AGENT_ORDER)
            self.assertEqual(normalize_agent_id(ag), ag)
        self.assertEqual(normalize_agent_id("github"), "copilot")
        self.assertEqual(normalize_agent_id("moonshot"), "kimi")
        self.assertEqual(get_adapter("copilot").magpie_agent, "copilot")
        self.assertEqual(get_adapter("kimi").display_name, "Kimi")
        self.assertEqual(get_adapter("deepseek").display_name, "DeepSeek")

        kc_store: dict[str, str] = {}
        def fake_write(service: str, account: str, secret: str):
            kc_store[f"{service}:{account}"] = secret
            return True, ""

        with mock.patch("core.providers.native._write_keychain_secret", side_effect=fake_write), \
             mock.patch("core.providers.native._write_live_credential", return_value=(True, "")):
            prov = NativeProvider()
            ok, msg, slot = prov.save_current_slot(
                user="work@kimi",
                alias="主力 Kimi",
                agent="kimi",
                api_key="sk-kimi-test-123456",
            )
            self.assertTrue(ok, msg)
            self.assertTrue(slot.get("has_keychain_slot"))
            expected_key = f"{_slot_keychain_service('work@kimi', 'kimi')}:work@kimi"
            self.assertEqual(kc_store.get(expected_key), "sk-kimi-test-123456")
            # 重复录入同一 API Key 到不同槽位应被拦截
            ok2, _, _ = prov.save_current_slot(
                user="dup@kimi",
                agent="kimi",
                api_key="sk-kimi-test-123456",
            )
            self.assertFalse(ok2)

    def test_open_source_fallback_without_magpie_and_shell_init(self) -> None:
        from unittest import mock
        import agy_keep
        from unittest import mock
        from core.providers import get_provider
        from core.providers.native import NativeProvider

        # 未安装 magpie 时自动降级到 NativeProvider，不报错
        with mock.patch("core.providers.magpie.resolve_magpie_binary", return_value=None):
            prov = get_provider("auto")
            self.assertIsInstance(prov, NativeProvider)
        # 未安装 agy 时 _query_current_usage 优雅返回空列表而非抛异常
        with mock.patch("core.engine.resolve_agy_binary", side_effect=FileNotFoundError("agy not found")):
            wins, msg = NativeProvider()._query_current_usage()
            self.assertEqual(wins, [])
            self.assertIn("无法读取", msg)
        # shell-init 输出合法的 POSIX/zsh 包装片段，包含防递归与非交互放行
        script = agy_keep.render_shell_init()
        for flag in ("SHELLKEEP_WRAPPED", "AGY_KEEP_WRAPPED", "SHELLKEEP_NO_WRAP", "AGY_KEEP_NO_WRAP"):
            self.assertIn(f'"${{{flag}:-}}"', script)
        self.assertIn("codex-wrap", script)
        self.assertIn("claude-wrap", script)
        self.assertIn("SHELLKEEP_WRAP_BIN=codex-magpie AGY_KEEP_WRAP_BIN=codex-magpie", script)
        # 单下划线函数会被 Claude Code 的 shell 快照丢弃，导致包装函数报 command not found
        self.assertNotRegex(script, r"(?m)^\s*_(?!_)[\w-]*\s*\(\)")
        self.assertIn("__shellkeep_should_wrap() {", script)
        self.assertNotIn("__agy_keep_should_wrap", script)

    def test_matches_process_filters_probes_and_non_interactive(self) -> None:
        from core.adapters import get_adapter

        agy = get_adapter("agy")
        codex = get_adapter("codex")
        claude = get_adapter("claude")

        self.assertFalse(agy.matches_process("/Users/me/.local/bin/agy", "agy usage"))
        self.assertFalse(agy.matches_process("agy", "agy --version"))
        self.assertFalse(agy.matches_process("agy", "agy -p do something"))
        self.assertTrue(agy.matches_process("/Users/me/.local/bin/agy", "agy --conversation 11111111-2222-3333-4444-555555555555"))

        self.assertFalse(codex.matches_process("codex", "codex exec -m gpt-5 fix"))
        self.assertFalse(codex.matches_process("codex", "/Users/me/.codex/packages/app-server-daemon/bin/codex app-server daemon"))
        self.assertTrue(codex.matches_process("/opt/homebrew/bin/codex", "codex --full-auto"))

        self.assertFalse(claude.matches_process("claude", "/Users/me/.local/bin/claude -p /usage --output-format json --no-session-persistence"))
        self.assertFalse(claude.matches_process("claude", "/Users/me/.local/bin/claude -p --input-format stream-json"))
        self.assertFalse(claude.matches_process("claude", "bg-pty-ho claude bg-pty-host --bg-pty-host /tmp/a.sock"))
        self.assertTrue(claude.matches_process("/Users/me/.local/bin/claude", "claude --resume 11111111-2222-3333-4444-555555555555"))

    def test_native_provider_multi_cli_slots_and_persistence(self) -> None:
        import stat
        from unittest import mock
        from core.providers import native as native_mod

        with tempfile.TemporaryDirectory() as tmp:
            old_state = engine.STATE_ROOT
            old_inst = engine.INSTANCES_DIR
            old_codex_auth = native_mod.CODEX_AUTH_FILE
            fake_kc: dict[tuple[str, str], str] = {}

            def _read_kc(svc_name: str, acct: str = "") -> tuple[bool, str]:
                for (s, a), v in fake_kc.items():
                    if s == svc_name and (not acct or a == acct):
                        return True, v
                return False, "not found"

            def _write_kc(svc_name: str, acct: str, val: str) -> tuple[bool, str]:
                fake_kc[(svc_name, acct)] = val
                return True, "ok"

            try:
                engine.STATE_ROOT = Path(tmp) / "state"
                engine.INSTANCES_DIR = engine.STATE_ROOT / "instances"
                native_mod.CODEX_AUTH_FILE = Path(tmp) / "codex_home" / "auth.json"
                engine.ensure_state_dirs()

                with mock.patch.object(native_mod, "_read_keychain_secret", side_effect=_read_kc), \
                     mock.patch.object(native_mod, "_write_keychain_secret", side_effect=_write_kc), \
                     mock.patch.object(native_mod, "_delete_keychain_secret", return_value=None):
                    np = native_mod.NativeProvider()
                    native_mod.CODEX_AUTH_FILE.parent.mkdir(parents=True, exist_ok=True)
                    native_mod.CODEX_AUTH_FILE.write_text('{"token":"tok_A"}', encoding="utf-8")
                    ok1, _, _ = np.save_current_slot("c1@openai.com", agent="codex")
                    self.assertTrue(ok1)

                    # 相同凭据指纹去重拦截
                    ok_dup, msg_dup, _ = np.save_current_slot("c2@openai.com", agent="codex")
                    self.assertFalse(ok_dup)
                    self.assertIn("完全相同", msg_dup)

                    # 更换新凭据保存第二个槽位
                    native_mod.CODEX_AUTH_FILE.write_text('{"token":"tok_B"}', encoding="utf-8")
                    ok2, _, _ = np.save_current_slot("c2@openai.com", agent="codex")
                    self.assertTrue(ok2)

                    # 切回 c1 并验证原子 0600 写入 + 跨配置重载持久化 standalone_active_users
                    sw_ok, _ = np.switch_account("c1@openai.com", agent="codex")
                    self.assertTrue(sw_ok)
                    self.assertEqual(native_mod.CODEX_AUTH_FILE.read_text(encoding="utf-8"), '{"token":"tok_A"}')
                    self.assertEqual(stat.S_IMODE(native_mod.CODEX_AUTH_FILE.stat().st_mode), 0o600)

                    # 无关配置修改不得覆盖清空 standalone_active_users
                    ui_config.update_ui_config_atomic(lambda c: c.__setitem__("theme", "dark"))
                    reloaded = ui_config.load_ui_config()
                    self.assertEqual(reloaded["standalone_active_users"].get("codex"), "c1@openai.com")
                    accs = np.list_accounts("codex")
                    act = [a["user"] for a in accs if a.get("active")]
                    self.assertEqual(act, ["c1@openai.com"])
            finally:
                engine.STATE_ROOT = old_state
                engine.INSTANCES_DIR = old_inst
                native_mod.CODEX_AUTH_FILE = old_codex_auth

    def test_frontend_js_syntax_and_contracts(self) -> None:
        import re

        for rel in ("web/index.html", "web/popover.html"):
            html = (PROJECT_ROOT / rel).read_text(encoding="utf-8")
            scripts = re.findall(r"<script[^>]*>(.*?)</script>", html, re.S)
            self.assertTrue(scripts, f"{rel} 缺少 script 块")
            for s in scripts:
                with tempfile.NamedTemporaryFile("w", suffix=".js", delete=False) as tf:
                    tf.write(s)
                    tmp_js = tf.name
                try:
                    r = subprocess.run(["node", "--check", tmp_js], capture_output=True, text=True, timeout=10, check=False)
                    self.assertEqual(r.returncode, 0, f"{rel} JS 语法错误：{r.stderr}")
                finally:
                    os.unlink(tmp_js)

        idx_html = (PROJECT_ROOT / "web/index.html").read_text(encoding="utf-8")
        self.assertIn("function getActiveAgentAccounts()", idx_html)
        self.assertNotIn("state.standaloneOauthPending", idx_html)
        self.assertIn("Antigravity", idx_html)
        self.assertIn("Claude Code", idx_html)

    def test_codex_wrap_e2e_pause_and_resume_lifecycle(self) -> None:
        fake_uuid = "22222222-3333-4444-5555-666666666666"
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            state_dir = tmp_path / "state"
            runs_log = tmp_path / "codex_runs.jsonl"
            fake_codex = tmp_path / "fake_codex.py"
            fake_codex.write_text(
                f"""#!/usr/bin/env python3
import json, signal, sys, time
from pathlib import Path
with open({str(runs_log)!r}, "a", encoding="utf-8") as f:
    f.write(json.dumps(sys.argv[1:]) + "\\n")
stop = False
def _h(_s, _f):
    global stop
    stop = True
signal.signal(signal.SIGTERM, _h)
signal.signal(signal.SIGINT, _h)
while not stop:
    time.sleep(0.05)
""",
                encoding="utf-8",
            )
            os.chmod(fake_codex, 0o755)

            env = os.environ.copy()
            env.update(_state_env(state_dir))
            env["CODEX_BIN"] = str(fake_codex)
            cli = str(PROJECT_ROOT / "agy_keep.py")

            proc = subprocess.Popen(
                [sys.executable, cli, "codex-wrap", "resume", fake_uuid, "--full-auto"],
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            try:
                inst_file = state_dir / "instances" / f"{proc.pid}.json"
                deadline = time.time() + E2E_WAIT_SEC
                while time.time() < deadline:
                    if runs_log.exists() and inst_file.exists():
                        data = json.loads(inst_file.read_text(encoding="utf-8"))
                        if data.get("state") == "running" and data.get("child_pid"):
                            break
                    time.sleep(0.05)
                else:
                    self.fail("codex-wrap 未在预期时间内启动")

                engine.write_private_json(state_dir / "switch_state_codex.json", {"state": "draining", "generation": 0})
                os.kill(proc.pid, signal.SIGUSR1)

                deadline = time.time() + E2E_WAIT_SEC
                while time.time() < deadline:
                    data = json.loads(inst_file.read_text(encoding="utf-8"))
                    if data.get("state") == "paused":
                        break
                    time.sleep(0.05)
                else:
                    self.fail("codex-wrap 未在预期时间内进入 paused 状态")

                self.assertEqual(data.get("agent"), "codex")
                self.assertEqual(data.get("last_conversation_id"), fake_uuid)

                engine.write_private_json(state_dir / "switch_state_codex.json", {"state": "idle", "generation": 1})
                os.kill(proc.pid, signal.SIGUSR2)

                deadline = time.time() + E2E_WAIT_SEC
                lines = []
                while time.time() < deadline:
                    raw_lines = [l for l in runs_log.read_text(encoding="utf-8").splitlines() if l.strip()]
                    if len(raw_lines) >= 2:
                        lines = [json.loads(l) for l in raw_lines]
                        break
                    time.sleep(0.05)
                else:
                    self.fail("codex-wrap 未在唤醒后原位恢复")

                self.assertEqual(lines[0], ["resume", fake_uuid, "--full-auto"])
                self.assertEqual(lines[1], ["resume", fake_uuid, "--full-auto"])
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                if proc.stdout:
                    proc.stdout.close()
                if proc.stderr:
                    proc.stderr.close()

    def test_switch_unmanaged_filters_managed_tree_zombies_and_probes(self) -> None:
        from unittest import mock
        from core.adapters.agy import AgyAdapter

        adapter = AgyAdapter()
        self.assertFalse(adapter.matches_process("agy", "agy acp"))
        self.assertFalse(adapter.matches_process("agy", "agy auth status"))
        self.assertTrue(adapter.matches_process("agy", "agy --conversation 11111111-2222-3333-4444-555555555555"))

        # 模拟 ps 输出：包含受管子进程、受管孙进程、僵尸进程 Z、以及 1 个真实未纳管进程
        fake_ps = "\n".join([
            "2001 1001 S+ ttys089 agy agy --conversation 11111111-2222-3333-4444-555555555555",
            "2002 2001 S+ ttys089 agy agy --conversation 11111111-2222-3333-4444-555555555555",
            "2003 1001 Z+ ttys089 agy agy",
            "3001 9999 S+ ttys010 agy agy --conversation aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
        ])
        fake_proc = mock.Mock(returncode=0, stdout=fake_ps)
        fake_instances = [{"wrap_pid": 1001, "child_pid": 2001, "agent": "agy"}]
        with mock.patch("core.engine.subprocess.run", return_value=fake_proc), \
             mock.patch("core.engine._detect_pid_cwd_cached", return_value="/tmp"), \
             mock.patch("core.engine.detect_terminal_app", return_value="Terminal"):
            live = engine.list_live_processes("agy")
            # 僵尸进程 2003 必须被过滤，且 ppid 必须被解析
            self.assertEqual([p["pid"] for p in live], [2001, 2002, 3001])
            self.assertEqual(live[0]["ppid"], 1001)

            unmanaged = engine.get_unmanaged_processes(fake_instances, agent="agy")
            # 2001（受管子进程）和 2002（受管孙进程）均不得被误判为未纳管，仅剩 3001
            self.assertEqual([u["pid"] for u in unmanaged], [3001])


class TestSwitchFlowEndToEnd(unittest.TestCase):
    """使用 DummyProvider 与隔离临时目录，端到端压测完整切号链路（含卡死子进程、回滚、混合池路由、无头过滤）。"""

    def _with_temp_state(self, tmp: str):
        old_state = engine.STATE_ROOT
        old_inst = engine.INSTANCES_DIR
        old_sw = engine.SWITCH_STATE_FILE
        old_snap = engine.SNAPSHOT_FILE
        engine.STATE_ROOT = Path(tmp) / "state"
        engine.INSTANCES_DIR = engine.STATE_ROOT / "instances"
        engine.SWITCH_STATE_FILE = engine.STATE_ROOT / "switch.state.json"
        engine.SNAPSHOT_FILE = engine.STATE_ROOT / "last_snapshot.txt"
        engine.ensure_state_dirs()
        restore_env = _isolate_state_env(engine.STATE_ROOT)

        def _restore():
            restore_env()
            engine.STATE_ROOT = old_state
            engine.INSTANCES_DIR = old_inst
            engine.SWITCH_STATE_FILE = old_sw
            engine.SNAPSHOT_FILE = old_snap

        return _restore

    def test_e2e_switch_with_sigterm_ignoring_managed_child_and_rollback(self) -> None:
        from unittest import mock

        fake_uuid = "aaaaaaaa-1111-2222-3333-bbbbbbbbbbbb"
        with tempfile.TemporaryDirectory() as tmp:
            restore = self._with_temp_state(tmp)
            runs_log = Path(tmp) / "runs.jsonl"
            fake_cli = Path(tmp) / "fake_agy.py"
            # 模拟忙碌时忽略 SIGTERM 的 CLI（验证 wrap 缩短等待后自动强杀且切号成功原位恢复）
            fake_cli.write_text(
                "#!/usr/bin/env python3\n"
                "import json, signal, sys, time\n"
                "from pathlib import Path\n"
                "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
                f"with Path({str(runs_log)!r}).open('a', encoding='utf-8') as f:\n"
                "    f.write(json.dumps(sys.argv[1:]) + '\\n')\n"
                "while True:\n"
                "    time.sleep(0.2)\n",
                encoding="utf-8",
            )
            os.chmod(fake_cli, 0o755)

            env = os.environ.copy()
            env.update(_state_env(engine.STATE_ROOT))
            env["AGY_REAL_BIN"] = str(fake_cli)
            wrap_link = Path(tmp) / "agy-wrap"
            wrap_link.symlink_to(PROJECT_ROOT / "agy_keep.py")

            proc = subprocess.Popen(
                [str(wrap_link), "--conversation", fake_uuid, "--dangerously-skip-permissions"],
                cwd=tmp,
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            try:
                # 1) 等待受管实例上线且子进程完成 SIG_IGN 注册与首轮写入
                deadline = time.time() + 10.0
                while time.time() < deadline:
                    insts = engine.load_live_instances(cleanup_stale=True, agent="agy")
                    if (
                        insts
                        and insts[0].get("state") == "running"
                        and insts[0].get("child_pid")
                        and runs_log.exists()
                        and runs_log.read_text(encoding="utf-8").strip()
                    ):
                        break
                    time.sleep(0.05)
                else:
                    self.fail("agy-wrap 未在预期时间内注册受管实例")

                dummy = DummyProvider()
                svc = server.AgyKeepStateService(preferred_provider="magpie")
                svc._resolve_provider = lambda _cfg: dummy  # type: ignore[method-assign]
                # 隔离宿主真实进程：只把本测试的受管子进程视为存活 agy 进程
                orig_list = engine.list_live_processes

                def _scoped_live(agent="agy"):
                    insts_now = engine.load_live_instances(cleanup_stale=True, agent="agy")
                    out = []
                    for i in insts_now:
                        cpid = i.get("child_pid")
                        if cpid and engine.is_pid_alive(int(cpid)):
                            out.append({
                                "pid": int(cpid),
                                "ppid": int(i["wrap_pid"]),
                                "tty": "ttys099",
                                "comm": "agy",
                                "args": f"agy --conversation {fake_uuid}",
                                "agent": "agy",
                            })
                    return out

                # 2) 正常切号（即使子进程忽略 SIGTERM，也应自动清理并在切号后原位恢复同会话）
                with mock.patch.object(engine, "list_live_processes", side_effect=_scoped_live):
                    code, res = svc.switch_account(target="b@example.com", agent="agy")
                    self.assertEqual(code, 200, f"切号失败：{res}")
                    self.assertTrue(res["ok"])
                    self.assertEqual(dummy.active, "b@example.com")

                deadline = time.time() + 10.0
                while time.time() < deadline:
                    lines = (
                        [l for l in runs_log.read_text(encoding="utf-8").splitlines() if l.strip()]
                        if runs_log.exists()
                        else []
                    )
                    if len(lines) >= 2:
                        break
                    time.sleep(0.05)
                else:
                    self.fail("切号完成后受管终端未原位恢复")
                self.assertIn(fake_uuid, json.loads(lines[-1]))

                # 3) 模拟切号后端失败 → 验证 500 且 finally 自动回滚唤醒终端
                dummy.switch_account = lambda _t, agent="agy": (False, "模拟 Magpie 切号失败")  # type: ignore[method-assign]
                with mock.patch.object(engine, "list_live_processes", side_effect=_scoped_live):
                    code_err, res_err = svc.switch_account(target="a@example.com", agent="agy")
                    self.assertEqual(code_err, 500)
                    self.assertFalse(res_err["ok"])

                deadline = time.time() + 10.0
                while time.time() < deadline:
                    lines = (
                        [l for l in runs_log.read_text(encoding="utf-8").splitlines() if l.strip()]
                        if runs_log.exists()
                        else []
                    )
                    if len(lines) >= 3:
                        break
                    time.sleep(0.05)
                else:
                    self.fail("切号失败后未自动回滚唤醒受管终端")

                # 4) 模拟真实未纳管交互窗口挡路 → 返回 409 且包含 unmanaged，不误切
                def _with_wild(agent="agy"):
                    return _scoped_live(agent) + [{
                        "pid": 88888,
                        "ppid": 1,
                        "tty": "ttys077",
                        "comm": "agy",
                        "args": "agy --conversation deadbeef-1111-2222-3333-444455556666",
                        "agent": "agy",
                    }]

                with mock.patch.object(engine, "list_live_processes", side_effect=_with_wild), \
                     mock.patch.object(engine, "_detect_pid_cwd_cached", return_value=tmp), \
                     mock.patch.object(engine, "detect_terminal_app", return_value="Terminal"):
                    code_blk, res_blk = svc.switch_account(target="a@example.com", agent="agy")
                    self.assertEqual(code_blk, 409)
                    self.assertEqual(len(res_blk.get("unmanaged") or []), 1)
                    self.assertEqual(res_blk["unmanaged"][0]["pid"], 88888)
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                if proc.stdout:
                    proc.stdout.close()
                if proc.stderr:
                    proc.stderr.close()
                restore()

    def test_hybrid_pool_merge_and_auto_routed_switch(self) -> None:
        from unittest import mock
        from core.providers import native as native_mod

        with tempfile.TemporaryDirectory() as tmp:
            restore = self._with_temp_state(tmp)
            try:
                # 在独立槽位里添加一个 Magpie 列表里没有的账号 extra@example.com
                ui_config.update_ui_config_atomic(
                    lambda c: c.__setitem__(
                        "standalone_slots",
                        [{
                            "user": "extra@example.com",
                            "cli_agent": "agy",
                            "has_keychain_slot": True,
                            "cached_windows": [{"name": "Gemini · 5 hours", "remaining": 95}],
                        }],
                    )
                )
                dummy = DummyProvider()
                dummy.name = "magpie"
                svc = server.AgyKeepStateService(preferred_provider="magpie")
                svc._resolve_provider = lambda _cfg: dummy  # type: ignore[method-assign]
                svc._cached_accounts_by_agent = {"agy": dummy.list_accounts("agy"), "codex": [], "claude": [], "copilot": [], "kimi": [], "deepseek": []}

                cfg = ui_config.load_ui_config()
                merged = svc._merge_hybrid_accounts(dummy.list_accounts("agy"), cfg, "agy", "magpie")
                users = [m["user"] for m in merged]
                self.assertIn("a@example.com", users)
                self.assertIn("extra@example.com", users)
                extra_item = next(m for m in merged if m["user"] == "extra@example.com")
                self.assertEqual(extra_item["source"], "native")

                # 切到独立槽位账号 → 自动路由至 NativeProvider.switch_account
                native_calls: list[tuple[str, str]] = []
                def _fake_native_switch(self_np, target, agent="agy", prepared=None):
                    native_calls.append((target, agent))
                    ui_config.update_ui_config_atomic(lambda c: c["standalone_active_users"].__setitem__(agent, target))
                    return True, f"已切换到独立槽位 {target}"

                with mock.patch.object(engine, "load_live_instances", return_value=[]), \
                     mock.patch.object(engine, "list_live_processes", return_value=[]), \
                     mock.patch.object(native_mod.NativeProvider, "prepare_switch", side_effect=lambda *_a, **_k: contextlib.nullcontext((True, "", {"agent": "agy"}))), \
                     mock.patch.object(native_mod.NativeProvider, "switch_account", _fake_native_switch):
                    code1, res1 = svc.switch_account(target="extra@example.com", agent="agy")
                    self.assertEqual(code1, 200, f"混合池切到独立槽位失败：{res1}")
                    self.assertEqual(native_calls, [("extra@example.com", "agy")])

                    # 验证切完后 standalone_active_users 生效，extra 成为 active
                    cfg2 = ui_config.load_ui_config()
                    merged2 = svc._merge_hybrid_accounts(dummy.list_accounts("agy"), cfg2, "agy", "magpie")
                    self.assertTrue(next(m for m in merged2 if m["user"] == "extra@example.com")["active"])
                    self.assertFalse(next(m for m in merged2 if m["user"] == "a@example.com")["active"])

                    # 再切回 Magpie 账号 b@example.com → 走 DummyProvider 并清除 standalone_active_users
                    code2, res2 = svc.switch_account(target="b@example.com", agent="agy")
                    self.assertEqual(code2, 200, f"混合池切回 Magpie 失败：{res2}")
                    self.assertEqual(dummy.active, "b@example.com")
                    cfg3 = ui_config.load_ui_config()
                    self.assertNotIn("agy", cfg3.get("standalone_active_users") or {})
            finally:
                restore()

    def test_v026_regressions_quota_recommend_and_standalone_guards(self) -> None:
        import shlex
        from core.providers import magpie as magpie_mod

        with tempfile.TemporaryDirectory() as tmp:
            restore = self._with_temp_state(tmp)
            try:
                svc = server.AgyKeepStateService(preferred_provider="magpie")
                cfg = ui_config.load_ui_config()

                # 1. 小数 0.45% 视为 0% 耗尽；且当前号仍有 Gemini 11% 时，绝不推荐 Gemini 0% 的账号
                accs = [
                    {
                        "user": "cur@example.com",
                        "active": True,
                        "on": True,
                        "windows": [
                            {"name": "Gemini · 5 hours", "remaining": 80},
                            {"name": "Gemini · 7 days", "remaining": 11},
                            {"name": "Claude & GPT · 7 days", "remaining": 0},
                        ],
                    },
                    {
                        "user": "zero_gem@example.com",
                        "active": False,
                        "on": True,
                        "windows": [
                            {"name": "Gemini · 5 hours", "remaining": 0.458},
                            {"name": "Gemini · 7 days", "remaining": 34},
                            {"name": "Claude & GPT · 7 days", "remaining": 50},
                        ],
                    },
                ]
                self.assertIsNone(svc._select_recommended_account(accs, cfg, ag="agy"))

                # 2. 持久化 quota_cache.json：清空内存缓存后重启仍能阻止 7 小时前旧快照回弹
                magpie_mod._record_fresh_cards(
                    "agy",
                    [{
                        "user": "stale@example.com",
                        "readAt": "2026-12-10T22:55:00+08:00",
                        "windows": [{"name": "Gemini · 7 days", "remaining": 0}],
                    }],
                )
                with magpie_mod._FRESH_QUOTA_LOCK:
                    magpie_mod._FRESH_QUOTA_CACHE.clear()
                    magpie_mod._FRESH_QUOTA_LOADED_PATH = None
                stale_item = {
                    "user": "stale@example.com",
                    "readAt": "2026-12-10T15:10:00+08:00",
                    "windows": [{"name": "Gemini · 7 days", "remaining": 46}],
                }
                magpie_mod._merge_fresh_quota("agy", stale_item)
                self.assertEqual(stale_item["windows"][0]["remaining"], 0)

                # 3. 四大配额平台（如 Codex）的非活跃本地独立槽位现已支持独立查额（绝不串读当前活跃账号）：
                #    当槽位未在 Keychain 中存入真实凭据时返回 502 缺失提示；而纯 API Key 平台（如 Kimi）无配额窗口返回 400
                ui_config.update_ui_config_atomic(
                    lambda c: c.__setitem__(
                        "standalone_slots",
                        [
                            {"user": "inactive_local@openai.com", "cli_agent": "codex", "has_keychain_slot": True},
                            {"user": "key1@kimi", "cli_agent": "kimi", "has_keychain_slot": True},
                        ],
                    )
                )
                dummy = DummyProvider()
                dummy.name = "magpie"
                dummy.refresh_quota = lambda ag, u=None: (True, "ok")  # type: ignore[attr-defined]
                svc._resolve_provider = lambda _cfg: dummy  # type: ignore[method-assign]
                svc._cached_accounts_by_agent = {"agy": dummy.list_accounts("agy"), "codex": [], "claude": [], "copilot": [], "kimi": [], "deepseek": []}
                code_ref, res_ref = svc.refresh_account_quota({"user": "inactive_local@openai.com", "agent": "codex"})
                self.assertEqual(code_ref, 502)
                self.assertIn("Keychain", res_ref.get("error", ""))
                code_kimi_ref, res_kimi_ref = svc.refresh_account_quota({"user": "key1@kimi", "agent": "kimi"})
                self.assertEqual(code_kimi_ref, 400)
                self.assertIn("无订阅窗口配额", res_kimi_ref.get("error", ""))

                # 4. Copilot / Kimi / DeepSeek 不支持本地浏览器 OAuth，必须明确拒绝而非占位
                c_cop, r_cop = svc.begin_standalone_login({"agent": "copilot"})
                self.assertEqual(c_cop, 400)
                self.assertIn("Magpie", r_cop.get("error", ""))
                c_kimi, r_kimi = svc.begin_standalone_login({"agent": "kimi"})
                self.assertEqual(c_kimi, 400)
                self.assertIn("API Key", r_kimi.get("error", ""))

                # 5. 无额度窗口（windows=[]）的账号绝不能压过有真实额度的账号
                accs_empty = [
                    {"user": "real@example.com", "active": True, "on": True, "windows": [{"name": "Gemini · 5 hours", "remaining": 20}]},
                    {"user": "no_win@example.com", "active": False, "on": True, "windows": []},
                ]
                self.assertIsNone(svc._select_recommended_account(accs_empty, cfg, ag="agy"))
                accs_empty2 = [
                    {"user": "low@example.com", "active": True, "on": True, "windows": [{"name": "Gemini · 5 hours", "remaining": 5}]},
                    {"user": "no_win@example.com", "active": False, "on": True, "windows": []},
                    {"user": "good@example.com", "active": False, "on": True, "windows": [{"name": "Gemini · 5 hours", "remaining": 50}]},
                ]
                self.assertEqual(svc._select_recommended_account(accs_empty2, cfg, ag="agy"), "good@example.com")

                # 6. 纯独立模式冷启动（standalone_active_users 为空）首槽必须保持 active=True，不被误覆写为 False
                cold_cfg = {
                    "standalone_slots": [{"user": "only@example.com", "cli_agent": "agy", "has_keychain_slot": True}],
                    "standalone_active_users": {},
                }
                merged_cold = svc._merge_hybrid_accounts([], cold_cfg, "agy", "native")
                self.assertEqual(len(merged_cold), 1)
                self.assertTrue(merged_cold[0]["active"])
            finally:
                restore()

    def test_agux_member_isolated_state_dir_discovered_and_synced(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            restore = self._with_temp_state(tmp)
            try:
                member_root = engine.STATE_ROOT / "agux-members" / "deadbeef1234"
                member_inst_dir = member_root / "instances"
                member_inst_dir.mkdir(parents=True, exist_ok=True)
                my_pid = os.getpid()
                engine.write_private_json(
                    member_inst_dir / f"{my_pid}.json",
                    {
                        "wrap_pid": my_pid,
                        "child_pid": my_pid,
                        "agent": "agy",
                        "state": "paused",
                        "cwd": tmp,
                        "tty": "/dev/ttys005",
                        "argv": ["agy"],
                    },
                )
                live = engine.load_live_instances(cleanup_stale=False, agent="agy")
                self.assertEqual(len(live), 1)
                self.assertEqual(live[0]["wrap_pid"], my_pid)
                self.assertEqual(live[0]["state_root"], str(member_root))
                self.assertEqual(engine._find_instance_file(my_pid), member_inst_dir / f"{my_pid}.json")

                # wake_all_instances 应同步更新隔离目录的 switch.state.json（不发真实 SIGUSR2 给当前测试进程）
                orig_kill = engine.os.kill
                sent: list[tuple[int, int]] = []
                engine.os.kill = lambda pid, sig: sent.append((pid, int(sig)))  # type: ignore[assignment]
                try:
                    engine.wake_all_instances(reason="ui_switch_complete", agent="agy")
                finally:
                    engine.os.kill = orig_kill
                sw = engine.read_switch_state("agy", root=member_root)
                self.assertEqual(sw.get("state"), "idle")
                self.assertEqual(sw.get("reason"), "ui_switch_complete")
                self.assertGreaterEqual(int(sw.get("generation") or 0), 1)
                self.assertTrue(any(p == my_pid and s == int(signal.SIGUSR2) for p, s in sent))
            finally:
                restore()

    def test_native_slot_read_at_and_anti_pingpong_auto_switch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            restore = self._with_temp_state(tmp)
            try:
                svc = server.AgyKeepStateService(preferred_provider="magpie")
                dummy = DummyProvider()
                dummy.name = "magpie"
                svc._resolve_provider = lambda _cfg: dummy  # type: ignore[method-assign]

                old_ts = time.time() - 3600.0
                cfg = ui_config.load_ui_config()
                cfg["switch_policy"]["auto_switch_enabled"] = True
                cfg["switch_policy"]["low_quota_threshold"] = 10
                cfg["standalone_slots"] = [
                    {
                        "user": "stale_local@example.com",
                        "cli_agent": "agy",
                        "has_keychain_slot": True,
                        "updated_at": old_ts,
                        "cached_windows": [{"name": "Gemini · 7 days", "remaining": 100}],
                    }
                ]
                merged = svc._merge_hybrid_accounts(
                    [{"user": "cur@example.com", "active": True, "on": True, "windows": [{"name": "Gemini · 7 days", "remaining": 0}]}],
                    cfg,
                    "agy",
                    "magpie",
                )
                local_item = next(a for a in merged if a["user"] == "stale_local@example.com")
                self.assertTrue(local_item.get("readAt"), "本地独立槽位必须透出 readAt 以便判断过期")

                # 过期超过 15 分钟的本地独立槽位不得被自动切号盲目切入
                triggered = svc._maybe_auto_switch(
                    {"agy": [{"user": "cur@example.com", "active": True, "on": True, "windows": [{"name": "Gemini · 7 days", "remaining": 0}]}]},
                    {},
                    cfg,
                    async_run=False,
                )
                self.assertEqual(triggered, [])

                # 即使是新鲜缓存，10 分钟内刚离开的账号也不得自动切回（防乒乓）
                cfg["standalone_slots"][0]["updated_at"] = time.time()
                svc._recently_switched_from["agy:stale_local@example.com"] = time.time()
                triggered2 = svc._maybe_auto_switch(
                    {"agy": [{"user": "cur@example.com", "active": True, "on": True, "windows": [{"name": "Gemini · 7 days", "remaining": 0}]}]},
                    {},
                    cfg,
                    async_run=False,
                )
                self.assertEqual(triggered2, [])
            finally:
                restore()

    def test_audit_add_account_regressions(self) -> None:
        from core.providers import native as native_mod

        with tempfile.TemporaryDirectory() as tmp:
            restore = self._with_temp_state(tmp)
            tmp_path = Path(tmp)
            fake_oauth_file = tmp_path / "antigravity-oauth-token"
            fake_codex_auth = tmp_path / "codex_auth.json"
            fake_oauth_file.write_text("orig-oauth-token", encoding="utf-8")
            fake_codex_auth.write_text('{"tokens":{"access_token":"orig-codex"}}', encoding="utf-8")

            orig_oauth_file = native_mod.AGY_OAUTH_TOKEN_FILE
            orig_codex_file = native_mod.CODEX_AUTH_FILE
            orig_read_kc = native_mod._read_keychain_secret
            orig_write_kc = native_mod._write_keychain_secret
            orig_del_kc = native_mod._delete_keychain_secret
            kc_store: dict[tuple[str, str], str] = {
                (native_mod.AGY_KEYCHAIN_SERVICE, native_mod.AGY_KEYCHAIN_ACCOUNT): "orig-kc-secret",
            }
            try:
                native_mod.AGY_OAUTH_TOKEN_FILE = fake_oauth_file
                native_mod.CODEX_AUTH_FILE = fake_codex_auth
                native_mod._read_keychain_secret = lambda s, a: (True, kc_store[(s, a)]) if (s, a) in kc_store else (False, "not found")  # type: ignore[assignment]
                native_mod._write_keychain_secret = lambda s, a, v: (kc_store.__setitem__((s, a), v) or True, "ok")  # type: ignore[assignment]
                native_mod._delete_keychain_secret = lambda s, a: (kc_store.pop((s, a), None) is not None, "ok")  # type: ignore[assignment]

                # 1. _read_live_credential("agy") 必须同时保留 oauth_file 与 Keychain，绝不丢弃活跃 Keychain
                ok_r, raw_bundle = native_mod._read_live_credential("agy")
                self.assertTrue(ok_r)
                parsed = json.loads(raw_bundle)
                self.assertEqual(parsed["oauth_file"], "orig-oauth-token")
                self.assertEqual(parsed["keychain"], "orig-kc-secret")

                # 2. _write_live_credential("agy") 写 Keychain 失败时，绝不能先删掉原 AGY_OAUTH_TOKEN_FILE
                native_mod._write_keychain_secret = lambda s, a, v: (False, "keychain locked")  # type: ignore[assignment]
                kc_only_bundle = json.dumps({"__sk_agy_bundle_v1__": True, "oauth_file": "", "keychain": "new-kc"})
                w_ok, _ = native_mod._write_live_credential("agy", kc_only_bundle)
                self.assertFalse(w_ok)
                self.assertTrue(fake_oauth_file.is_file(), "Keychain 写入失败时不得删除原 antigravity-oauth-token")
                self.assertEqual(fake_oauth_file.read_text(encoding="utf-8"), "orig-oauth-token")

                # 3. 给 codex 添加 API Key 槽位绝不能覆盖 ~/.codex/auth.json 的 OAuth JSON
                native_mod._write_keychain_secret = lambda s, a, v: (kc_store.__setitem__((s, a), v) or True, "ok")  # type: ignore[assignment]
                np = native_mod.NativeProvider()
                ok_s, _, _ = np.save_current_slot(user="Work@OpenAI.com", agent="codex", api_key="sk-test-123", capture_keychain=False)
                self.assertTrue(ok_s)
                self.assertEqual(fake_codex_auth.read_text(encoding="utf-8"), '{"tokens":{"access_token":"orig-codex"}}')

                # 4. 混合池邮箱大小写无关去重（alice@gmail.com 与 Alice@gmail.com 只展示 1 张卡）
                svc = server.AgyKeepStateService(preferred_provider="magpie")
                cfg = ui_config.load_ui_config()
                cfg["standalone_slots"] = [{"user": "Alice@gmail.com", "cli_agent": "agy", "has_keychain_slot": True}]
                merged = svc._merge_hybrid_accounts(
                    [{"user": "alice@gmail.com", "active": True, "on": True, "windows": []}],
                    cfg,
                    "agy",
                    "magpie",
                )
                self.assertEqual(len(merged), 1)
                self.assertEqual(merged[0]["user"], "alice@gmail.com")
            finally:
                native_mod.AGY_OAUTH_TOKEN_FILE = orig_oauth_file
                native_mod.CODEX_AUTH_FILE = orig_codex_file
                native_mod._read_keychain_secret = orig_read_kc
                native_mod._write_keychain_secret = orig_write_kc
                native_mod._delete_keychain_secret = orig_del_kc
                restore()

    def test_audit_quota_refresh_regressions(self) -> None:
        import shlex
        from core.providers import magpie as magpie_mod
        from core.providers import native as native_mod

        with tempfile.TemporaryDirectory() as tmp:
            restore = self._with_temp_state(tmp)
            try:
                # 1. _record_fresh_cards 遇到 readError 或空 windows 绝不能覆盖已有有效缓存
                magpie_mod._record_fresh_cards(
                    "agy",
                    [{"user": "a@example.com", "readAt": "2026-12-11T10:00:00+00:00", "windows": [{"name": "Gemini · 7 days", "remaining": 65}]}],
                )
                magpie_mod._record_fresh_cards(
                    "agy",
                    [
                        {"user": "a@example.com", "readAt": "2026-12-11T12:00:00+00:00", "readError": "timeout", "windows": []},
                        {"user": "a@example.com", "readAt": "2026-12-11T12:05:00+00:00", "windows": []},
                    ],
                )
                item = {"user": "a@example.com", "readAt": "2026-12-11T09:00:00+00:00", "windows": [{"name": "Gemini · 7 days", "remaining": 10}]}
                magpie_mod._merge_fresh_quota("agy", item)
                self.assertEqual(item["windows"][0]["remaining"], 65)

                # 2. NativeProvider.list_accounts 即使额度值与上次相同，实测成功也必须刷新 updated_at 并透出 readAt
                old_ts = time.time() - 7200.0
                same_wins = [{"name": "Gemini · 5 hours", "remaining": 100.0}]
                ui_config.update_ui_config_atomic(
                    lambda c: (
                        c.__setitem__(
                            "standalone_slots",
                            [{"user": "idle@example.com", "cli_agent": "agy", "has_keychain_slot": True, "cached_windows": same_wins, "updated_at": old_ts}],
                        ),
                        c.__setitem__("standalone_active_users", {"agy": "idle@example.com"}),
                    )
                )
                np = native_mod.NativeProvider()
                np._query_current_usage = lambda allow_recent=False: (same_wins, "ok")  # type: ignore[method-assign]
                accs = np.list_accounts("agy", query_usage=True)
                self.assertEqual(len(accs), 1)
                self.assertTrue(accs[0].get("readAt"))
                new_slot = ui_config.load_ui_config()["standalone_slots"][0]
                self.assertGreater(float(new_slot["updated_at"]), old_ts + 3600.0)

                # 3. NativeProvider.list_all_accounts() 默认 query_usage=False，不在 45s SWR 轮询中高频调 agy usage
                called_usage = []
                np._query_current_usage = lambda allow_recent=False: (called_usage.append(1) or [], "")  # type: ignore[method-assign]
                np.list_all_accounts()
                self.assertEqual(called_usage, [])

                # 4. 纯独立模式单账号刷新：支持默认官方账号且失败时返回 502（不伪造 200）
                ui_config.update_ui_config_atomic(lambda c: c.__setitem__("standalone_slots", []))
                svc = server.AgyKeepStateService(preferred_provider="native")
                orig_np_refresh = native_mod.NativeProvider.refresh_quota
                native_mod.NativeProvider.refresh_quota = lambda self_np, agent="agy", user=None: (False, "agy usage timeout")  # type: ignore[method-assign]
                try:
                    code, res = svc.refresh_account_quota({"user": "当前官方登录账号", "agent": "agy"})
                    self.assertEqual(code, 502)
                    self.assertFalse(res.get("ok"))
                finally:
                    native_mod.NativeProvider.refresh_quota = orig_np_refresh  # type: ignore[method-assign]
            finally:
                restore()

    def test_audit_smart_switch_regressions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            restore = self._with_temp_state(tmp)
            try:
                svc = server.AgyKeepStateService(preferred_provider="magpie")
                dummy = DummyProvider()
                dummy.name = "magpie"
                svc._resolve_provider = lambda _cfg: dummy  # type: ignore[method-assign]
                cfg = ui_config.load_ui_config()
                cfg["switch_policy"]["auto_switch_enabled"] = True
                cfg["switch_policy"]["low_quota_threshold"] = 10

                # 1. top 候选 B 刚切离（防乒乓）时，_maybe_auto_switch 必须回退选中次优健康账号 C，而不是饿死 C
                svc._recently_switched_from["agy:b@example.com"] = time.time()
                fresh_iso = "2099-01-01T00:00:00+00:00"
                accs = [
                    {"user": "a@example.com", "active": True, "on": True, "readAt": fresh_iso, "windows": [{"name": "Gemini · 7 days", "remaining": 0}]},
                    {"user": "b@example.com", "active": False, "on": True, "readAt": fresh_iso, "windows": [{"name": "Gemini · 7 days", "remaining": 95}]},
                    {"user": "c@example.com", "active": False, "on": True, "readAt": fresh_iso, "windows": [{"name": "Gemini · 7 days", "remaining": 80}]},
                    {"user": "err@example.com", "active": False, "on": True, "readAt": fresh_iso, "readError": "quota read failed", "windows": [{"name": "Gemini · 7 days", "remaining": 100}]},
                ]
                switched_targets: list[str] = []
                svc.switch_account = lambda target=None, auto_best=False, agent="agy", progress_id="", **_kw: (switched_targets.append(str(target)) or 200, {"ok": True})  # type: ignore[method-assign]
                triggered = svc._maybe_auto_switch({"agy": accs}, {}, cfg, async_run=False)
                self.assertEqual(triggered, [("agy", "c@example.com")])
                self.assertEqual(switched_targets, ["c@example.com"])

                # 2. _maybe_auto_switch 过期复核阶段抛异常必须 fail-closed（不得继续盲切）
                svc._last_auto_switch_at.clear()
                switched_targets.clear()
                stale_iso = "2020-01-01T00:00:00+00:00"
                dummy.refresh_quota = lambda ag, user=None: (_ for _ in ()).throw(RuntimeError("network boom"))  # type: ignore[attr-defined]
                accs_stale = [
                    {"user": "a@example.com", "active": True, "on": True, "readAt": fresh_iso, "windows": [{"name": "Gemini · 7 days", "remaining": 0}]},
                    {"user": "c@example.com", "active": False, "on": True, "readAt": stale_iso, "windows": [{"name": "Gemini · 7 days", "remaining": 80}]},
                ]
                svc._maybe_auto_switch({"agy": accs_stale}, {}, cfg, async_run=False)
                self.assertEqual(switched_targets, [], "复核异常时必须 fail-closed，不得盲切")

                # 3. adopt_unmanaged 不得因循环变量 item 报 AttributeError
                orig_load = engine.load_live_instances
                orig_unm = engine.get_unmanaged_processes
                orig_alive = engine.is_pid_alive
                orig_kill = os.kill
                orig_sub_run = server.subprocess.run
                try:
                    engine.load_live_instances = lambda **kw: []  # type: ignore[assignment]
                    engine.get_unmanaged_processes = lambda insts=None, agent=None: [  # type: ignore[assignment]
                        {"pid": 54321, "agent": "agy", "cwd": tmp, "conversation_id": "11111111-2222-3333-4444-555555555555", "app": "Terminal"}
                    ]
                    engine.is_pid_alive = lambda pid: False  # type: ignore[assignment]
                    def _fake_kill(pid: int, sig: int) -> None:
                        if sig == 0:
                            raise ProcessLookupError()
                    os.kill = _fake_kill  # type: ignore[assignment]
                    server.subprocess.run = lambda *a, **kw: subprocess.CompletedProcess(a[0], 0, "", "")  # type: ignore[assignment]
                    code_ad, res_ad = svc.adopt_unmanaged({"pids": [54321]})
                    self.assertEqual(code_ad, 200)
                    self.assertTrue(res_ad.get("ok"))
                    self.assertEqual(res_ad["adopted"][0]["agent"], "agy")
                    self.assertEqual(res_ad["adopted"][0]["conversation_id"], "11111111-2222-3333-4444-555555555555")
                finally:
                    engine.load_live_instances = orig_load  # type: ignore[assignment]
                    engine.get_unmanaged_processes = orig_unm  # type: ignore[assignment]
                    engine.is_pid_alive = orig_alive  # type: ignore[assignment]
                    os.kill = orig_kill  # type: ignore[assignment]
                    server.subprocess.run = orig_sub_run  # type: ignore[assignment]
            finally:
                restore()

    def test_agy_isolated_multi_account_login_refresh_and_switch_without_magpie(self) -> None:
        """纯本地独立模式（无 Magpie）：隔离 HOME 添加多个 AGY 账号、自动识别邮箱与额度、非激活槽位独立查额、Unified 兼容与切号清理。"""
        from core.adapters import AgyAdapter
        import shlex
        from core.providers import magpie as magpie_mod
        from core.providers import native as native_mod

        with tempfile.TemporaryDirectory() as tmp:
            restore = self._with_temp_state(tmp)
            tmp_path = Path(tmp)
            fake_gemini_dir = tmp_path / "live_home" / ".gemini"
            fake_oauth_file = fake_gemini_dir / "antigravity-cli" / "antigravity-oauth-token"
            fake_agy = tmp_path / "fake_agy"

            fake_agy.write_text(
                """#!/usr/bin/env python3
import json
import os
import sys
from pathlib import Path

args = sys.argv[1:]
home = Path(os.environ["HOME"])
tok_file = home / ".gemini" / "antigravity-cli" / "antigravity-oauth-token"

if args == ["acp", "--login"]:
    assert os.environ.get("SSH_CONNECTION"), "SSH_CONNECTION must be set for isolated login"
    assert os.environ.get("AGY_UNIFIED_LOGIN") == "0", "AGY_UNIFIED_LOGIN=0 must be set"
    sys.stdout.write("Visit this URL to log in:\\nhttps://accounts.google.com/o/oauth2/auth?client_id=test&code_challenge=xyz\\nPaste the authorization code here: ")
    sys.stdout.flush()
    code = sys.stdin.readline().strip()
    if code == "BAD_CODE":
        sys.stderr.write("E1213 12:00:00.000000 1 login.go:99] oauth2: cannot fetch token: 400 Bad Request\\nResponse: {\\"error\\": \\"invalid_grant\\"}\\n")
        sys.stderr.flush()
        sys.exit(1)
    email = "u1@gmail.com" if "CODE_U1" in code else "u2@gmail.com"
    tok_file.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "access_token": f"at-{email}",
        "refresh_token": f"rt-{email}",
        "token_type": "Bearer",
        "email": email,
    }
    tok_file.write_text(json.dumps(payload), encoding="utf-8")
    os.chmod(tok_file, 0o600)
    sys.stdout.write(f"Logged in as {email}.\\n")
    sys.stdout.flush()
    sys.exit(0)

if args == ["login", "--status"]:
    if tok_file.exists():
        data = json.loads(tok_file.read_text(encoding="utf-8"))
        em = data.get("email") or "unknown@gmail.com"
        tier = "Google AI Ultra" if "u1@" in em else "Google AI Pro"
        sys.stdout.write(f"Logged in as {em} ({tier})\\n")
        sys.exit(0)
    sys.stdout.write("Not logged in.\\n")
    sys.exit(1)

if args == ["usage"]:
    if not tok_file.exists():
        sys.stderr.write("Not logged in\\n")
        sys.exit(1)
    data = json.loads(tok_file.read_text(encoding="utf-8"))
    em = data.get("email") or ""
    rem = 92 if "u1@" in em else 64
    sys.stdout.write(
        f"Gemini\\t5-hour\\t{rem}%\\t2099-01-01T00:00:00Z\\n"
        f"Claude & GPT\\t5-hour\\t{rem}%\\t2099-01-01T00:00:00Z\\n"
    )
    sys.exit(0)

data = json.loads(tok_file.read_text(encoding="utf-8")) if tok_file.exists() else {}
em_banner = data.get("email") or ""
tier_banner = "Google AI Ultra" if "u1@" in em_banner else "Google AI Pro"
sys.stdout.write("Do you trust the contents of this project?\\n> Yes, I trust this folder\\n")
sys.stdout.flush()
_ = sys.stdin.read(1)
sys.stdout.write(f"Antigravity CLI ({tier_banner})\\n")
sys.stdout.flush()
sys.exit(0)
""",
                encoding="utf-8",
            )
            os.chmod(fake_agy, 0o755)

            kc_store: dict[tuple[str, str], str] = {}
            opened_urls: list[str] = []
            orig_oauth_file = native_mod.AGY_OAUTH_TOKEN_FILE
            orig_read_kc = native_mod._read_keychain_secret
            orig_write_kc = native_mod._write_keychain_secret
            orig_del_kc = native_mod._delete_keychain_secret
            orig_magpie_bin = magpie_mod.resolve_magpie_binary
            orig_resolve_bin = AgyAdapter.resolve_binary
            orig_engine_resolve_agy = engine.resolve_agy_binary
            orig_popen = server.subprocess.Popen
            try:
                native_mod.AGY_OAUTH_TOKEN_FILE = fake_oauth_file
                magpie_mod.resolve_magpie_binary = lambda: None  # type: ignore[assignment]
                AgyAdapter.resolve_binary = lambda self_ad: str(fake_agy)  # type: ignore[method-assign]
                engine.resolve_agy_binary = lambda: str(fake_agy)  # type: ignore[assignment]

                def _mock_read_kc(service: str, account: str) -> tuple[bool, str]:
                    if (service, account) in kc_store:
                        return True, kc_store[(service, account)]
                    return False, "not found"

                def _mock_write_kc(service: str, account: str, val: str) -> tuple[bool, str]:
                    kc_store[(service, account)] = val
                    return True, "ok"

                def _mock_del_kc(service: str, account: str) -> tuple[bool, str]:
                    kc_store.pop((service, account), None)
                    return True, "ok"

                native_mod._read_keychain_secret = _mock_read_kc  # type: ignore[assignment]
                native_mod._write_keychain_secret = _mock_write_kc  # type: ignore[assignment]
                native_mod._delete_keychain_secret = _mock_del_kc  # type: ignore[assignment]

                def _patched_popen(cmd: Any, *a: Any, **kw: Any) -> Any:
                    if isinstance(cmd, list) and len(cmd) >= 2 and cmd[0] == "open":
                        opened_urls.append(str(cmd[1]))
                        p_dummy = orig_popen(["/usr/bin/true"])
                        p_dummy.wait(timeout=1.0)
                        return p_dummy
                    return orig_popen(cmd, *a, **kw)

                server.subprocess.Popen = _patched_popen  # type: ignore[assignment]

                svc = server.AgyKeepStateService(preferred_provider="native")

                # 1. 首次纯本地无账号登录：邮箱留空也能自动识别 u1@gmail.com，并自动激活为第 1 个本地活跃账号
                code1, res1 = svc.begin_standalone_login({"agent": "agy", "user": ""})
                self.assertEqual(code1, 200)
                self.assertIn("https://accounts.google.com/o/oauth2/auth", res1["oauth_url"])
                temp_home_1 = svc._login_temp_home
                self.assertIsNotNone(temp_home_1)
                assert temp_home_1 is not None
                self.assertTrue(temp_home_1.exists())

                code_s1, res_s1 = svc.save_standalone_account(
                    {"agent": "agy", "user": "", "alias": "主力1", "auth_code": "CODE_U1", "capture_keychain": True}
                )
                self.assertEqual(code_s1, 200, res_s1)
                self.assertEqual(res_s1["slot"]["user"], "u1@gmail.com")
                self.assertFalse(temp_home_1.exists(), "登录保存后必须自动清理隔离临时 HOME")
                # 第 1 个账号已自动写入全局 Keychain（go-keyring-base64: 编码）与 oauth token 文件
                self.assertTrue(kc_store[(native_mod.AGY_KEYCHAIN_SERVICE, native_mod.AGY_KEYCHAIN_ACCOUNT)].startswith("go-keyring-base64:"))
                self.assertIn("u1@gmail.com", fake_oauth_file.read_text(encoding="utf-8"))

                # 2. 添加第 2 个本地账号 u2@gmail.com：全程零触碰当前活跃的 u1@gmail.com，但独立探测 u2 的 64% 额度与 Pro 套餐
                u1_live_before = fake_oauth_file.read_text(encoding="utf-8")
                code2, res2 = svc.begin_standalone_login({"agent": "agy", "user": ""})
                self.assertEqual(code2, 200)
                # begin_standalone_login 期间绝不能清空正在运行的 u1 凭据
                self.assertEqual(fake_oauth_file.read_text(encoding="utf-8"), u1_live_before)
                code_s2, res_s2 = svc.save_standalone_account(
                    {"agent": "agy", "user": "", "alias": "备用2", "auth_code": "CODE_U2", "capture_keychain": True}
                )
                self.assertEqual(code_s2, 200, res_s2)
                self.assertEqual(res_s2["slot"]["user"], "u2@gmail.com")
                self.assertEqual(fake_oauth_file.read_text(encoding="utf-8"), u1_live_before, "添加备用号不得抢占当前活跃账号")

                np = native_mod.NativeProvider()
                accs = np.list_accounts("agy", query_usage=False)
                self.assertEqual([a["user"] for a in accs], ["u1@gmail.com", "u2@gmail.com"])
                self.assertTrue(accs[0]["active"])
                self.assertFalse(accs[1]["active"])
                self.assertEqual(accs[0]["windows"][0]["remaining"], 92.0)
                self.assertEqual(accs[1]["windows"][0]["remaining"], 64.0)

                # 3. 不切换账号，直接刷新处于「非激活」状态的备用槽位 u2@gmail.com 额度（隔离 HOME 查额 + 自动补齐缺失套餐）
                ui_config.update_ui_config_atomic(
                    lambda c: [
                        s.__setitem__("detected_tier", "")
                        for s in (c.get("standalone_slots") or [])
                        if s.get("user") == "u2@gmail.com"
                    ]
                )
                svc._cached_accounts_by_agent = {"agy": accs}
                code_ref, res_ref = svc.refresh_account_quota({"agent": "agy", "user": "u2@gmail.com"})
                self.assertEqual(code_ref, 200, res_ref)
                self.assertEqual(fake_oauth_file.read_text(encoding="utf-8"), u1_live_before, "刷新非活跃槽位不得改动当前活跃凭据")
                u2_after_ref = next(
                    s for s in (ui_config.load_ui_config().get("standalone_slots") or []) if s.get("user") == "u2@gmail.com"
                )
                self.assertEqual(u2_after_ref.get("detected_tier"), "Google AI Pro", "非活跃本地槽位刷新应隔离自动补齐其自身套餐（不串读 u1 Ultra）")
                idx_html_check = (PROJECT_ROOT / "web" / "index.html").read_text(encoding="utf-8")
                self.assertNotIn("本地独立槽位仅在切入激活后自动读取实时额度", idx_html_check)

                # 4. 模拟系统残留 agy 1.5.30 Unified 登录标记（antigravity-unified + antigravity-unified-session），
                #    验证 _read_live_credential 兼容读取，且本地切号到 u2@gmail.com 后彻底清理 Unified 抢占标记！
                _, _, uni_flag = native_mod._agy_unified_paths()
                uni_flag.parent.mkdir(parents=True, exist_ok=True)
                uni_flag.write_text("", encoding="utf-8")
                kc_store[(native_mod.AGY_KEYCHAIN_SERVICE, native_mod.AGY_UNIFIED_KEYCHAIN_ACCOUNT)] = native_mod._encode_go_keyring_secret(
                    '{"access_token":"unified-at","refresh_token":"unified-rt"}'
                )
                ok_uni, uni_bundle = native_mod._read_live_credential("agy")
                self.assertTrue(ok_uni)
                self.assertTrue(json.loads(uni_bundle).get("unified"))

                ok_sw, msg_sw = np.switch_account("u2@gmail.com", agent="agy")
                self.assertTrue(ok_sw, msg_sw)
                self.assertFalse(uni_flag.exists(), "切入经典槽位时必须清理 antigravity-unified-session 防止 Unified 凭据抢占")
                self.assertNotIn((native_mod.AGY_KEYCHAIN_SERVICE, native_mod.AGY_UNIFIED_KEYCHAIN_ACCOUNT), kc_store)
                self.assertIn("u2@gmail.com", fake_oauth_file.read_text(encoding="utf-8"))
                accs_after = np.list_accounts("agy", query_usage=False)
                self.assertEqual([a["user"] for a in accs_after if a["active"]], ["u2@gmail.com"])

                # 5. 提交失效授权码（invalid_grant）时：透出清晰错误、返回 session_ended=True、清理隔离目录且不污染活跃 u2
                u2_live_before = fake_oauth_file.read_text(encoding="utf-8")
                code3, _ = svc.begin_standalone_login({"agent": "agy"})
                self.assertEqual(code3, 200)
                temp_home_bad = svc._login_temp_home
                assert temp_home_bad is not None
                code_bad, res_bad = svc.save_standalone_account({"agent": "agy", "auth_code": "BAD_CODE"})
                self.assertEqual(code_bad, 400)
                self.assertTrue(res_bad.get("session_ended"))
                self.assertIn("一次性授权码", res_bad.get("error", ""))
                self.assertFalse(temp_home_bad.exists())
                self.assertEqual(fake_oauth_file.read_text(encoding="utf-8"), u2_live_before)

                # 6. 验证即使本机安装了 Magpie，在设置中切为 provider_mode="native" 也能一键彻底屏蔽 Magpie，走纯本地多账号引擎
                magpie_mod.resolve_magpie_binary = lambda: "/tmp/fake-existing-magpie"  # type: ignore[assignment]
                svc_hybrid = server.AgyKeepStateService()
                code_pm, res_pm = svc_hybrid.update_config({"provider_mode": "native"})
                self.assertEqual(code_pm, 200)
                self.assertEqual(res_pm["config"]["provider_mode"], "native")
                st_native = svc_hybrid.get_status()
                self.assertEqual(st_native["provider"]["name"], "native")
                self.assertEqual([a["user"] for a in st_native["accounts"]], ["u1@gmail.com", "u2@gmail.com"])
            finally:
                server.subprocess.Popen = orig_popen  # type: ignore[assignment]
                engine.resolve_agy_binary = orig_engine_resolve_agy  # type: ignore[assignment]
                AgyAdapter.resolve_binary = orig_resolve_bin  # type: ignore[method-assign]
                magpie_mod.resolve_magpie_binary = orig_magpie_bin  # type: ignore[assignment]
                native_mod.AGY_OAUTH_TOKEN_FILE = orig_oauth_file
                native_mod._read_keychain_secret = orig_read_kc  # type: ignore[assignment]
                native_mod._write_keychain_secret = orig_write_kc  # type: ignore[assignment]
                native_mod._delete_keychain_secret = orig_del_kc  # type: ignore[assignment]
                restore()

    def test_magpie_pgrp_cleanup_orphan_claude_probe_guard_and_backoff(self) -> None:
        """防 TCC 雪崩回归测试：
        1) _run_cmd_in_pgrp 超时整组杀死子/孙进程，且工作目录脱离 ~/Desktop；
        2) setsid 脱离的 `claude -p /usage --no-session-persistence` 孤儿探针能被精准识别与收割，且绝不误判用户交互会话；
        3) 有活跃 Claude /usage 探针时 list_accounts / refresh_quota 源头避让不叠加；
        4) 单飞互斥锁（Single-Flight）、连续超时指数退避与 Claude 10 分钟被动缓存门控。
        """
        import shlex
        from core.providers import magpie as magpie_mod

        with tempfile.TemporaryDirectory() as tmp:
            restore = self._with_temp_state(tmp)
            tmp_path = Path(tmp)
            orig_magpie_bin = magpie_mod.resolve_magpie_binary
            orig_inspect = magpie_mod.inspect_or_reap_claude_usage_probes
            magpie_mod.reset_magpie_runtime_guards_for_tests()
            try:
                # 1. 验证 _is_claude_usage_probe_cmdline 精准匹配探针且绝不误伤用户交互式 claude 会话
                self.assertTrue(
                    magpie_mod._is_claude_usage_probe_cmdline(
                        "/Users/u/.local/share/claude/versions/2.1.332 -p /usage --output-format json --no-session-persistence"
                    )
                )
                self.assertTrue(magpie_mod._is_claude_usage_probe_cmdline("claude --print /usage --output-format json"))
                self.assertFalse(magpie_mod._is_claude_usage_probe_cmdline("claude"))
                self.assertFalse(magpie_mod._is_claude_usage_probe_cmdline("claude --resume 12345"))
                self.assertFalse(magpie_mod._is_claude_usage_probe_cmdline("claude -p 'fix bug in /usage docs'"))
                self.assertEqual(magpie_mod._parse_ps_etime_seconds("02:15"), 135)
                self.assertEqual(magpie_mod._parse_ps_etime_seconds("01:02:03"), 3723)
                self.assertEqual(magpie_mod._parse_ps_etime_seconds("1-00:00:05"), 86405)

                # 2. 验证 _run_cmd_in_pgrp 在非桌面安全目录运行，且超时后整组杀死派生的孙进程（不留 PPID=1 孤儿）
                pid_record = tmp_path / "grandchild.txt"
                spawner = tmp_path / "fake_spawner.sh"
                spawner.write_text(
                    f"""#!/bin/sh
/bin/sleep 60 &
GC_PID=$!
printf "%s\\n%s\\n" "$(pwd)" "$GC_PID" > {shlex.quote(str(pid_record))}
/bin/sleep 60
""",
                    encoding="utf-8",
                )
                os.chmod(spawner, 0o755)
                with self.assertRaises(subprocess.TimeoutExpired):
                    magpie_mod._run_cmd_in_pgrp([str(spawner)], timeout=1.5)
                rec_lines = pid_record.read_text(encoding="utf-8").splitlines()
                self.assertNotIn("/Desktop", rec_lines[0])
                gc_pid = int(rec_lines[1])
                # 孙进程必须已被 os.killpg 彻底清理
                time.sleep(0.15)
                self.assertFalse(engine.is_pid_alive(gc_pid), "超时后孙进程必须随进程组一并被清理，不得残留孤儿进程")

                # 3. 验证 Claude 被动轮询 10 分钟缓存门控 + 活跃探针源头避让
                call_counter = tmp_path / "calls.txt"
                fake_magpie = tmp_path / "fake_magpie.py"
                fake_magpie.write_text(
                    f"""#!/usr/bin/env python3
import json, sys, time
from pathlib import Path
p = Path({str(call_counter)!r})
p.write_text((p.read_text() if p.exists() else "") + " ".join(sys.argv[1:]) + "\\n", encoding="utf-8")
if "codex" in sys.argv:
    time.sleep(2.5)
    sys.exit(1)
print(json.dumps([{{"agent": "claude", "user": "c1@anthropic.com", "active": True, "on": True, "windows": [{{"name": "5 hours", "remaining": 88}}]}}]))
""",
                    encoding="utf-8",
                )
                os.chmod(fake_magpie, 0o755)
                magpie_mod.resolve_magpie_binary = lambda: str(fake_magpie)  # type: ignore[assignment]
                magpie_mod.inspect_or_reap_claude_usage_probes = lambda **kw: {"active": [], "killed": []}  # type: ignore[assignment]

                mp = magpie_mod.MagpieProvider()
                first_items = mp.list_accounts("claude", passive=True)
                self.assertEqual(len(first_items), 1)
                self.assertEqual(len(call_counter.read_text(encoding="utf-8").splitlines()), 1)

                # 10 分钟内再次 passive=True 轮询 Claude，必须 0 子进程调用直接返回缓存
                second_items = mp.list_accounts("claude", passive=True)
                self.assertEqual(len(second_items), 1)
                self.assertEqual(len(call_counter.read_text(encoding="utf-8").splitlines()), 1)

                # 当检测到本机已有活跃的 `claude -p /usage` 探针时，即使超过缓存周期或主动 refresh_quota 也必须源头避让！
                magpie_mod._AGENT_LAST_LIST_AT["claude"] = 0.0
                magpie_mod.inspect_or_reap_claude_usage_probes = lambda **kw: {"active": [99991], "killed": []}  # type: ignore[assignment]
                skipped_items = mp.list_accounts("claude", passive=True)
                self.assertEqual(len(skipped_items), 1)
                self.assertEqual(len(call_counter.read_text(encoding="utf-8").splitlines()), 1)
                ok_rq, msg_rq = mp.refresh_quota("claude", "c1@anthropic.com")
                self.assertFalse(ok_rq)
                self.assertIn("已有运行中的 Claude /usage", msg_rq)
                self.assertEqual(len(call_counter.read_text(encoding="utf-8").splitlines()), 1)

                # 4. 验证连续失败指数退避（60s -> 120s）与单飞锁（Single-Flight）不阻塞
                with self.assertRaises(RuntimeError):
                    mp.list_accounts("codex", passive=True)
                self.assertEqual(magpie_mod._AGENT_LIST_FAIL_STREAK.get("codex"), 1)
                calls_after_fail = len(call_counter.read_text(encoding="utf-8").splitlines())
                # 退避期内再次 passive 查询直接触发退避拦截，绝不再拉起新的 magpie 子进程
                with self.assertRaises(RuntimeError) as ctx_bo:
                    mp.list_accounts("codex", passive=True)
                self.assertIn("退避", str(ctx_bo.exception))
                self.assertEqual(len(call_counter.read_text(encoding="utf-8").splitlines()), calls_after_fail)
            finally:
                magpie_mod.reset_magpie_runtime_guards_for_tests()
                magpie_mod.inspect_or_reap_claude_usage_probes = orig_inspect  # type: ignore[assignment]
                magpie_mod.resolve_magpie_binary = orig_magpie_bin  # type: ignore[assignment]
                restore()

    def test_codex_astra_audit_regressions(self) -> None:
        """Codex gpt-6.3-astra 深度复盘与举一反三审计专项回归测试：
        覆盖 P0-01（native 进程组信号清理与全库未定义符号门禁）、
        P0-02（Claude /usage 孤儿收割零误伤 + lstart PID 复用二次校验 + 严格命令匹配）、
        P0-03（ps 失败 fail-closed、无缓存主动查询避让、单平台刷新零跨端查询、前端日志刷新不发 ?force=1）、
        P0-04（应用自更新签名校验与异常卸载回滚）、
        P1-03/P2-06（构造函数零后台线程与 HTTP 服务重绑 token_box 修复）、
        P1-08/P1-09/P1-12/P2-04（钥匙串超时脱敏、3s 额度缓存绑定身份、ps 失败阻断切号、前置 flag 子命令过滤）。
        """
        import ast
        import builtins
        import shlex
        import shutil
        import urllib.request
        from core.adapters import get_adapter
        from core.providers import magpie as magpie_mod
        from core.providers import native as native_mod

        project_root = Path(__file__).resolve().parent.parent

        # 0. 全库 AST 静态符号检查：彻底杜绝漏 import（如 native.py 漏 import signal 或 server.py 未绑定 token_box）
        builtin_names = set(dir(builtins)) | {"__file__", "__name__", "__doc__", "__package__", "__annotations__"}
        py_files = (
            [project_root / "agy_keep.py"]
            + sorted((project_root / "core").glob("*.py"))
            + sorted((project_root / "core" / "providers").glob("*.py"))
            + sorted((project_root / "core" / "adapters").glob("*.py"))
        )

        def _collect_unbound_globals(py_path: Path) -> set[str]:
            tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=str(py_path))
            module_defs: set[str] = set(builtin_names)

            def _record_target(t: ast.AST, dest: set[str]) -> None:
                if isinstance(t, ast.Name):
                    dest.add(t.id)
                elif isinstance(t, (ast.Tuple, ast.List)):
                    for elt in t.elts:
                        _record_target(elt, dest)
                elif isinstance(t, ast.Starred):
                    _record_target(t.value, dest)

            def _scan_scope(nodes: list[ast.stmt], inherited: set[str]) -> set[str]:
                local_defs: set[str] = set()
                for n in nodes:
                    if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                        local_defs.add(n.name)
                    elif isinstance(n, (ast.Import, ast.ImportFrom)):
                        for alias in n.names:
                            if alias.name != "*":
                                local_defs.add(alias.asname or alias.name.split(".")[0])
                    elif isinstance(n, ast.Assign):
                        for t in n.targets:
                            _record_target(t, local_defs)
                    elif isinstance(n, ast.AnnAssign):
                        _record_target(n.target, local_defs)
                    elif isinstance(n, ast.AugAssign):
                        _record_target(n.target, local_defs)
                    elif isinstance(n, (ast.For, ast.AsyncFor)):
                        _record_target(n.target, local_defs)
                    elif isinstance(n, (ast.With, ast.AsyncWith)):
                        for item in n.items:
                            if item.optional_vars:
                                _record_target(item.optional_vars, local_defs)
                    elif isinstance(n, ast.Try):
                        for h in n.handlers:
                            if h.name:
                                local_defs.add(h.name)

                visible = inherited | local_defs
                missing: set[str] = set()

                class Visitor(ast.NodeVisitor):
                    def visit_Name(self, node: ast.Name) -> None:
                        if isinstance(node.ctx, ast.Load) and node.id not in visible:
                            missing.add(node.id)

                    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
                        fn_defs = set(visible)
                        for a in (
                            node.args.posonlyargs
                            + node.args.args
                            + node.args.kwonlyargs
                            + ([node.args.vararg] if node.args.vararg else [])
                            + ([node.args.kwarg] if node.args.kwarg else [])
                        ):
                            fn_defs.add(a.arg)
                        for d in node.decorator_list:
                            self.visit(d)
                        for d in node.args.defaults + [x for x in node.args.kw_defaults if x is not None]:
                            self.visit(d)
                        missing.update(_scan_scope(node.body, fn_defs))

                    visit_AsyncFunctionDef = visit_FunctionDef  # type: ignore[assignment]

                    def visit_ClassDef(self, node: ast.ClassDef) -> None:
                        for b in node.bases:
                            self.visit(b)
                        for d in node.decorator_list:
                            self.visit(d)
                        missing.update(_scan_scope(node.body, visible))

                    def _visit_comp(self, generators: list[ast.comprehension], *exprs: ast.AST) -> None:
                        comp_defs = set(visible)
                        for g in generators:
                            _record_target(g.target, comp_defs)
                        sub_missing: set[str] = set()
                        for g in generators:
                            for sub in ast.walk(g.iter):
                                if isinstance(sub, ast.Name) and isinstance(sub.ctx, ast.Load) and sub.id not in comp_defs:
                                    sub_missing.add(sub.id)
                            for cond in g.ifs:
                                for sub in ast.walk(cond):
                                    if isinstance(sub, ast.Name) and isinstance(sub.ctx, ast.Load) and sub.id not in comp_defs:
                                        sub_missing.add(sub.id)
                        for ex in exprs:
                            for sub in ast.walk(ex):
                                if isinstance(sub, ast.Name) and isinstance(sub.ctx, ast.Load) and sub.id not in comp_defs:
                                    sub_missing.add(sub.id)
                        missing.update(sub_missing)

                    def visit_ListComp(self, node: ast.ListComp) -> None:
                        self._visit_comp(node.generators, node.elt)

                    def visit_SetComp(self, node: ast.SetComp) -> None:
                        self._visit_comp(node.generators, node.elt)

                    def visit_GeneratorExp(self, node: ast.GeneratorExp) -> None:
                        self._visit_comp(node.generators, node.elt)

                    def visit_DictComp(self, node: ast.DictComp) -> None:
                        self._visit_comp(node.generators, node.key, node.value)

                    def visit_Lambda(self, node: ast.Lambda) -> None:
                        lam_defs = set(visible)
                        for a in (
                            node.args.posonlyargs
                            + node.args.args
                            + node.args.kwonlyargs
                            + ([node.args.vararg] if node.args.vararg else [])
                            + ([node.args.kwarg] if node.args.kwarg else [])
                        ):
                            lam_defs.add(a.arg)
                        for sub in ast.walk(node.body):
                            if isinstance(sub, ast.Name) and isinstance(sub.ctx, ast.Load) and sub.id not in lam_defs:
                                missing.add(sub.id)

                    def visit_NamedExpr(self, node: ast.NamedExpr) -> None:
                        _record_target(node.target, visible)
                        self.visit(node.value)

                v = Visitor()
                def _collect_local_bindings(stmts: list[ast.stmt]) -> None:
                    for st in stmts:
                        if isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                            visible.add(st.name)
                            continue
                        if isinstance(st, ast.Assign):
                            for t in st.targets:
                                _record_target(t, visible)
                        elif isinstance(st, ast.AnnAssign):
                            _record_target(st.target, visible)
                        elif isinstance(st, ast.AugAssign):
                            _record_target(st.target, visible)
                        elif isinstance(st, (ast.Import, ast.ImportFrom)):
                            for al in st.names:
                                if al.name != "*":
                                    visible.add(al.asname or al.name.split(".")[0])
                        elif isinstance(st, (ast.For, ast.AsyncFor)):
                            _record_target(st.target, visible)
                            _collect_local_bindings(st.body)
                            _collect_local_bindings(st.orelse)
                        elif isinstance(st, ast.While):
                            _collect_local_bindings(st.body)
                            _collect_local_bindings(st.orelse)
                        elif isinstance(st, ast.If):
                            _collect_local_bindings(st.body)
                            _collect_local_bindings(st.orelse)
                        elif isinstance(st, (ast.With, ast.AsyncWith)):
                            for it in st.items:
                                if it.optional_vars:
                                    _record_target(it.optional_vars, visible)
                            _collect_local_bindings(st.body)
                        elif isinstance(st, ast.Try):
                            _collect_local_bindings(st.body)
                            _collect_local_bindings(st.orelse)
                            _collect_local_bindings(st.finalbody)
                            for h in st.handlers:
                                if h.name:
                                    visible.add(h.name)
                                _collect_local_bindings(h.body)

                _collect_local_bindings(nodes)
                for stmt in nodes:
                    v.visit(stmt)
                return missing

            return _scan_scope(tree.body, module_defs)

        for py_file in py_files:
            unbound = _collect_unbound_globals(py_file)
            self.assertEqual(unbound, set(), f"{py_file.name} 存在未定义全局符号: {unbound}")

        with tempfile.TemporaryDirectory() as tmp:
            restore = self._with_temp_state(tmp)
            tmp_path = Path(tmp)
            try:
                # 1. P0-01: NativeProvider _query_current_usage 超时与 detect_current_account_tier PTY 退出均整组清理孙进程
                usage_gc_file = tmp_path / "native_usage_gc.txt"
                tier_gc_file = tmp_path / "native_tier_gc.txt"
                fake_agy_hang = tmp_path / "fake_agy_hang.sh"
                fake_agy_hang.write_text(
                    f"""#!/bin/sh
if [ "$1" = "usage" ]; then
  /bin/sleep 60 &
  echo $! > {shlex.quote(str(usage_gc_file))}
  /bin/sleep 60
fi
/bin/sleep 60 &
echo $! > {shlex.quote(str(tier_gc_file))}
echo "Welcome to Antigravity (Google AI Ultra)"
/bin/sleep 60
""",
                    encoding="utf-8",
                )
                os.chmod(fake_agy_hang, 0o755)
                agy_adapter = get_adapter("agy")
                orig_agy_res = agy_adapter.resolve_binary
                orig_eng_res = engine.resolve_agy_binary
                try:
                    agy_adapter.resolve_binary = lambda: str(fake_agy_hang)  # type: ignore[method-assign]
                    engine.resolve_agy_binary = lambda: str(fake_agy_hang)  # type: ignore[assignment]
                    native_mod.NativeProvider.invalidate_recent_usage_cache()
                    np = native_mod.NativeProvider()
                    windows, err_msg = np._query_current_usage(allow_recent=False, timeout_sec=1.5)
                    self.assertEqual(windows, [])
                    self.assertIn("超时", err_msg)
                    time.sleep(0.15)
                    usage_gc_pid = int(usage_gc_file.read_text(encoding="utf-8").strip())
                    self.assertFalse(engine.is_pid_alive(usage_gc_pid), "native _query_current_usage 超时必须整组清理孙进程")

                    tier = native_mod.detect_current_account_tier(timeout_sec=2.0)
                    self.assertEqual(tier, "Google AI Ultra")
                    time.sleep(0.15)
                    tier_gc_pid = int(tier_gc_file.read_text(encoding="utf-8").strip())
                    self.assertFalse(engine.is_pid_alive(tier_gc_pid), "detect_current_account_tier 返回后必须整组清理 PTY 子/孙进程")
                finally:
                    agy_adapter.resolve_binary = orig_agy_res  # type: ignore[method-assign]
                    engine.resolve_agy_binary = orig_eng_res  # type: ignore[assignment]

                # 2. P0-02: 严格命令匹配 + 零误伤收割（不杀活父进程、不杀非 Magpie cwd、PID 复用 lstart 变化立即中止 SIGKILL）
                self.assertFalse(
                    magpie_mod._is_claude_usage_probe_cmdline(
                        "claude -p fix bug in /usage docs --no-session-persistence"
                    )
                )
                self.assertFalse(
                    magpie_mod._is_claude_usage_probe_cmdline(
                        "/usr/local/bin/claude-job --print /usage --no-session-persistence"
                    )
                )
                self.assertTrue(
                    magpie_mod._is_claude_usage_probe_cmdline(
                        "node /opt/homebrew/lib/node_modules/@anthropic-ai/claude-code/cli.js -p /usage --output-format json --no-session-persistence"
                    )
                )

                fake_ps_out = "\n".join([
                    # 列顺序: pid ppid pgid tty etime lstart(5列) command
                    # 1001: ppid=5555（父进程 Magpie.app 仍存活），即使跑了 45s 也绝不能越俎代庖误杀
                    "1001 5555 1001 ?? 00:45 Mon Dec 13 10:00:00 2026 claude -p /usage --output-format json --no-session-persistence",
                    # 1002: ppid=1 但 cwd 是用户项目目录，绝不能误杀
                    "1002 1 1002 ?? 05:00 Mon Dec 13 10:00:00 2026 claude -p /usage --output-format json --no-session-persistence",
                    # 1003: ppid=1 + cwd=/var/folders/xx/T/magpie-claude-abc + 属于本轮超时窗口内新增孤儿 -> 精准收割；模拟 SIGTERM 后 PID 被新进程复用（lstart 变化），不得发 SIGKILL
                    "1003 1 1003 ?? 00:15 Mon Dec 13 10:00:05 2026 claude -p /usage --output-format json --no-session-persistence",
                ])
                sent_signals: list[tuple[int, int]] = []
                lstart_check_calls = {"1003": 0}
                orig_sub_run = magpie_mod.subprocess.run
                orig_os_kill = magpie_mod.os.kill
                try:
                    def _fake_probe_run(cmd, *a, **kw):
                        if cmd and cmd[0] == "ps" and "-U" in cmd:
                            return subprocess.CompletedProcess(cmd, 0, stdout=fake_ps_out, stderr="")
                        if cmd and cmd[0] == "ps" and "-p" in cmd:
                            pid_arg = cmd[cmd.index("-p") + 1]
                            if pid_arg == "1003":
                                lstart_check_calls["1003"] += 1
                                # 第一次（SIGTERM 前）lstart 一致；第二次（SIGKILL 前）模拟 PID 已被复用为新时间
                                lst = (
                                    "Mon Dec 13 10:00:05 2026"
                                    if lstart_check_calls["1003"] == 1
                                    else "Mon Dec 13 10:09:59 2026"
                                )
                                return subprocess.CompletedProcess(cmd, 0, stdout=lst + "\n", stderr="")
                            return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="")
                        if cmd and cmd[0] == "lsof":
                            pid_csv = cmd[cmd.index("-p") + 1]
                            out_chunks: list[str] = []
                            for pid_item in pid_csv.split(","):
                                cwd_val = (
                                    "/Users/u/my-repo"
                                    if pid_item == "1002"
                                    else "/private/var/folders/zz/T/magpie-claude-99"
                                )
                                out_chunks.append(f"p{pid_item}\nfcwd\nn{cwd_val}")
                            return subprocess.CompletedProcess(cmd, 0, stdout="\n".join(out_chunks) + "\n", stderr="")
                        return orig_sub_run(cmd, *a, **kw)

                    magpie_mod.subprocess.run = _fake_probe_run  # type: ignore[assignment]
                    magpie_mod.os.kill = lambda pid, sig: sent_signals.append((pid, int(sig)))  # type: ignore[assignment]

                    pre_snaps = {(1001, "Mon Dec 13 10:00:00 2026"), (1002, "Mon Dec 13 10:00:00 2026")}
                    res_reap = magpie_mod.inspect_or_reap_claude_usage_probes(
                        reap_older_than_sec=0.0,
                        owned_only_not_in=pre_snaps,
                    )
                    self.assertFalse(res_reap["scan_failed"])
                    self.assertEqual(res_reap["killed"], [1003])
                    self.assertEqual(sent_signals, [(1003, int(signal.SIGTERM))], "只允许对归属确认的 1003 发 SIGTERM，且 lstart 变更后严禁补发 SIGKILL")
                finally:
                    magpie_mod.subprocess.run = orig_sub_run  # type: ignore[assignment]
                    magpie_mod.os.kill = orig_os_kill  # type: ignore[assignment]

                # 3. P0-03: ps 扫描失败 fail-closed + passive=False 空缓存遇到活跃探针同样 fail-closed + 单平台刷新零跨端查询 + 前端无 fetchStatus({})
                orig_inspect = magpie_mod.inspect_or_reap_claude_usage_probes
                orig_magpie_bin = magpie_mod.resolve_magpie_binary
                magpie_mod.reset_magpie_runtime_guards_for_tests()
                try:
                    spawn_calls: list[list[str]] = []
                    magpie_mod.resolve_magpie_binary = lambda: "/tmp/fake-magpie-never-called"  # type: ignore[assignment]
                    orig_pgrp = magpie_mod._run_cmd_in_pgrp
                    magpie_mod._run_cmd_in_pgrp = lambda cmd, **kw: (spawn_calls.append(cmd), subprocess.CompletedProcess(cmd, 0, "[]", ""))[1]  # type: ignore[assignment]
                    try:
                        mp_guard = magpie_mod.MagpieProvider()
                        # (a) scan_failed=True 时 fail-closed
                        magpie_mod.inspect_or_reap_claude_usage_probes = lambda **kw: {"active": [], "killed": [], "snapshots": set(), "scan_failed": True}  # type: ignore[assignment]
                        with self.assertRaises(RuntimeError):
                            mp_guard.list_accounts("claude", passive=False)
                        ok_sf, msg_sf = mp_guard.refresh_quota("claude", "c@anthropic.com")
                        self.assertFalse(ok_sf)
                        self.assertIn("进程扫描", msg_sf)
                        self.assertEqual(spawn_calls, [])

                        # (b) passive=False 且缓存为空，但存在活跃探针时，同样绝不叠加新探针！
                        magpie_mod.inspect_or_reap_claude_usage_probes = lambda **kw: {"active": [77777], "killed": [], "snapshots": set(), "scan_failed": False}  # type: ignore[assignment]
                        with self.assertRaises(RuntimeError):
                            mp_guard.list_accounts("claude", passive=False)
                        self.assertEqual(spawn_calls, [])
                    finally:
                        magpie_mod._run_cmd_in_pgrp = orig_pgrp  # type: ignore[assignment]
                finally:
                    magpie_mod.reset_magpie_runtime_guards_for_tests()
                    magpie_mod.inspect_or_reap_claude_usage_probes = orig_inspect  # type: ignore[assignment]
                    magpie_mod.resolve_magpie_binary = orig_magpie_bin  # type: ignore[assignment]

                index_html = (project_root / "web" / "index.html").read_text(encoding="utf-8")
                popover_html = (project_root / "web" / "popover.html").read_text(encoding="utf-8")
                self.assertNotIn("fetchStatus({", index_html, "禁止把配置对象传给 fetchStatus 第一个布尔参数导致误发 ?force=1")
                self.assertIn("loadInFlight", popover_html)
                self.assertIn("AbortController", popover_html)

                # (c) P1-03 / Sec 9.2 + P0-03 单平台刷新隔离 + P2-06 HTTP 重绑鉴权
                svc = server.AgyKeepStateService()
                self.assertFalse(svc._bg_started, "构造函数在单元测试或绑定端口前不得偷跑后台守护线程")

                queried_agents: list[str] = []

                class TrackingProvider:
                    name = "magpie"
                    supports_direct_switch = True

                    def info(self):
                        return {"name": "magpie", "supports_direct_switch": True, "supports_quota": True, "binary": "/tmp/fake"}

                    def list_accounts(self, agent: str = "agy", passive: bool = False):
                        queried_agents.append(f"list:{agent}:{passive}")
                        return [{"agent": agent, "user": f"u1@{agent}.com", "active": True, "on": True, "windows": [{"name": "5h", "remaining": 80}]}]

                    def refresh_quota(self, agent: str = "agy", user: str | None = None):
                        queried_agents.append(f"refresh:{agent}:{user}")
                        return True, "ok"

                orig_get_prov = server.get_provider
                try:
                    server.get_provider = lambda mode="auto": TrackingProvider()  # type: ignore[assignment]
                    svc._cached_accounts_by_agent = {
                        "agy": [{"user": "u1@agy.com", "active": True, "on": True, "windows": [{"name": "5h", "remaining": 80}]}],
                        "claude": [{"user": "u1@claude.com", "active": True, "on": True, "windows": [{"name": "5h", "remaining": 80}]}],
                    }
                    svc._cached_accounts_at = time.time()
                    code_rq, _ = svc.refresh_account_quota({"agent": "agy", "user": "u1@agy.com"})
                    self.assertEqual(code_rq, 200)
                    self.assertTrue(all("claude" not in item and "codex" not in item for item in queried_agents), f"刷新 AGY 单账号严禁连带查询 Claude/Codex: {queried_agents}")
                finally:
                    server.get_provider = orig_get_prov  # type: ignore[assignment]

                # P2-06: create_http_server 传入已有 service 实例（模拟端口/局域网重绑）时 _check_auth 不得抛 NameError: token_box
                httpd, rebound_tok, rebound_svc = server.create_http_server("127.0.0.1", 0, allow_lan=False, service=svc)
                self.assertIs(rebound_svc, svc)
                port = httpd.server_address[1]
                srv_thread = threading.Thread(target=httpd.serve_forever, daemon=True)
                srv_thread.start()
                try:
                    req = urllib.request.Request(
                        f"http://127.0.0.1:{port}/api/progress",
                        headers={"X-AgyKeep-Token": rebound_tok},
                    )
                    with urllib.request.urlopen(req, timeout=3) as resp:
                        self.assertEqual(resp.status, 200)
                finally:
                    httpd.shutdown()
                    httpd.server_close()

                # 4. P1-08: _write_keychain_secret 发生 TimeoutExpired 时绝不把 `-w <secret>` 泄露到返回值或异常中
                orig_native_run = native_mod.subprocess.run
                try:
                    def _timeout_security_run(cmd, *a, **kw):
                        raise subprocess.TimeoutExpired(cmd=cmd, timeout=5)

                    native_mod.subprocess.run = _timeout_security_run  # type: ignore[assignment]
                    ok_kc, err_kc = native_mod._write_keychain_secret("svc-test", "acc-test", "SUPER_SECRET_OAUTH_TOKEN_XYZ_999")
                    self.assertFalse(ok_kc)
                    self.assertNotIn("SUPER_SECRET_OAUTH_TOKEN_XYZ_999", err_kc)
                finally:
                    native_mod.subprocess.run = orig_native_run  # type: ignore[assignment]

                # 5. P1-09: NativeProvider 3s 额度缓存在切号后立即失效，绝不把旧号 A 的额度串写到新号 B
                native_mod.NativeProvider._RECENT_USAGE_AT = time.monotonic()
                native_mod.NativeProvider._RECENT_USAGE_RESULT = (
                    [{"name": "5h", "remaining": 5}],
                    "raw-A",
                )
                native_mod.NativeProvider._RECENT_USAGE_IDENTITY = "fingerprint-account-A"
                native_mod.NativeProvider.invalidate_recent_usage_cache()
                self.assertEqual(native_mod.NativeProvider._RECENT_USAGE_AT, 0.0)
                self.assertEqual(native_mod.NativeProvider._RECENT_USAGE_RESULT, ([], ""))
                self.assertEqual(native_mod.NativeProvider._RECENT_USAGE_IDENTITY, "")

                # 6. P1-12: ps 进程扫描失败时 switch_account 必须以 503 阻断，绝不当成“0 个活跃进程”盲切
                orig_checked = engine.list_live_processes_checked
                orig_get_prov2 = server.get_provider
                try:
                    server.get_provider = lambda mode="auto": TrackingProvider()  # type: ignore[assignment]
                    engine.list_live_processes_checked = lambda agent="agy": (False, [])  # type: ignore[assignment]
                    code_ps_fail, res_ps_fail = svc.switch_account(target="u1@agy.com", agent="agy")
                    self.assertEqual(code_ps_fail, 503)
                    self.assertIn("超时", res_ps_fail.get("error", ""))
                finally:
                    engine.list_live_processes_checked = orig_checked  # type: ignore[assignment]
                    server.get_provider = orig_get_prov2  # type: ignore[assignment]

                # 7. P2-04: 带前置 flag 的非交互/登录子命令（agy --model x acp --login / codex -m o3 exec / codex login / claude auth login / 编辑器打开 copilot 文件）全部过滤
                self.assertFalse(get_adapter("agy").matches_process("agy", "agy --model gemini-2.5-pro acp --login"))
                self.assertFalse(get_adapter("agy").matches_process("agy", "agy --profile dev usage"))
                self.assertFalse(get_adapter("codex").matches_process("codex", "codex -m o3 exec 'audit repo'"))
                self.assertFalse(get_adapter("codex").matches_process("codex", "codex login"))
                self.assertFalse(get_adapter("codex").matches_process("node", "node /opt/homebrew/bin/codex -c foo=1 exec 'task'"))
                self.assertFalse(get_adapter("claude").matches_process("claude", "claude auth login"))
                self.assertFalse(get_adapter("copilot").matches_process("vim", "vim docs/copilot-cli-notes.md"))
                self.assertFalse(get_adapter("kimi").matches_process("kimi", "kimi --help"))

                # 8. P0-04: download_app_update 对签名校验不通过的安装包必须拒绝覆盖原 App、不跑 pkill 且自动卸载 DMG 挂载卷
                fake_apps_dir = tmp_path / "FakeApplications"
                fake_dl_dir = tmp_path / "FakeDownloads"
                target_app = fake_apps_dir / "ShellKeep.app"
                (target_app / "Contents" / "MacOS").mkdir(parents=True)
                marker_bin = target_app / "Contents" / "MacOS" / "ShellKeep"
                marker_bin.write_text("ORIGINAL_SAFE_BINARY", encoding="utf-8")
                fake_dmg_src = tmp_path / "fake_dmg_source"
                bad_staged = fake_dmg_src / "ShellKeep.app"
                (bad_staged / "Contents" / "MacOS").mkdir(parents=True)
                (bad_staged / "Contents" / "MacOS" / "ShellKeep").write_text("TAMPERED", encoding="utf-8")
                (bad_staged / "Contents" / "Info.plist").write_text(
                    """<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>dev.shellkeep.menubar</string>
<key>CFBundleExecutable</key><string>ShellKeep</string>
</dict></plist>""",
                    encoding="utf-8",
                )
                os.chmod(bad_staged / "Contents" / "MacOS" / "ShellKeep", 0o755)

                detached_mounts: list[str] = []
                ran_cmds: list[list[str]] = []
                test_dmg_name = f"ShellKeep-unit-test-{os.getpid()}.dmg"
                import urllib.request as _ureq
                orig_urlopen = _ureq.urlopen
                orig_srv_run = server.subprocess.run
                orig_res_apps = svc._resolve_install_apps_dir
                orig_res_dl = svc._resolve_downloads_dir
                try:
                    svc._resolve_install_apps_dir = lambda: fake_apps_dir  # type: ignore[method-assign]
                    svc._resolve_downloads_dir = lambda: fake_dl_dir  # type: ignore[method-assign]

                    class _FakeHttpResp:
                        headers: dict[str, str] = {}

                        def __enter__(self):
                            return self

                        def __exit__(self, *exc):
                            return False

                        def read(self, n=-1):
                            if getattr(self, "_done", False):
                                return b""
                            self._done = True
                            return b"FAKE_DMG_BYTES"

                    _ureq.urlopen = lambda *a, **kw: _FakeHttpResp()  # type: ignore[assignment]

                    def _fake_upd_run(cmd, *a, **kw):
                        ran_cmds.append(list(cmd))
                        if cmd[:2] == ["hdiutil", "attach"]:
                            mnt_idx = cmd.index("-mountpoint")
                            mnt_point = Path(cmd[mnt_idx + 1])
                            shutil.copytree(bad_staged, mnt_point / "ShellKeep.app")
                            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
                        if cmd[:2] == ["hdiutil", "detach"]:
                            mnt_point = Path(cmd[-1])
                            detached_mounts.append(str(mnt_point))
                            shutil.rmtree(mnt_point / "ShellKeep.app", ignore_errors=True)
                            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
                        if cmd and cmd[0] == "ditto":
                            shutil.copytree(cmd[1], cmd[2])
                            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
                        if cmd[:2] == ["codesign", "--verify"]:
                            return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="code object is not signed at all")
                        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

                    server.subprocess.run = _fake_upd_run  # type: ignore[assignment]
                    code_upd, res_upd = svc.download_app_update(
                        {"download_url": f"https://github.com/kaizaoji/Shellkeep/releases/download/v9.9.9/{test_dmg_name}"}
                    )
                    self.assertEqual(code_upd, 502)
                    self.assertIn("代码签名或资源封印校验未通过", res_upd.get("error", ""))
                    self.assertEqual(len(detached_mounts), 1, "校验失败也必须在 finally 中卸载 DMG 挂载卷")
                    self.assertTrue(all(cmd[0] != "pkill" for cmd in ran_cmds), "任何情况下均不得执行宽泛 pkill")
                    self.assertTrue(all("-noverify" not in cmd for cmd in ran_cmds), "hdiutil attach 严禁携带 -noverify")
                    self.assertTrue(all(cmd[0] != "open" for cmd in ran_cmds), "签名或镜像校验失败时严禁自动 open 挂载该镜像")
                    self.assertEqual(marker_bin.read_text(encoding="utf-8"), "ORIGINAL_SAFE_BINARY")
                finally:
                    svc._resolve_install_apps_dir = orig_res_apps  # type: ignore[method-assign]
                    svc._resolve_downloads_dir = orig_res_dl  # type: ignore[method-assign]
                    _ureq.urlopen = orig_urlopen  # type: ignore[assignment]
                    server.subprocess.run = orig_srv_run  # type: ignore[assignment]
            finally:
                restore()

    def test_claude_opus55_audit_regressions(self) -> None:
        """Claude Opus 5.5 独立复盘与全库举一反三审计专项回归测试：
        1) 真实 `os.setsid()` 脱离进程组孙进程：在 `_run_cmd_in_pgrp` 超时与服务关闭 `shutdown_active_magpie_probes` 两条路径下均经血统快照 100% 彻底收割；
        2) `LC_ALL=zh_CN.UTF-8` + `COLUMNS=36` 本地化/窄列环境下，`inspect_or_reap_claude_usage_probes` 与 `list_live_processes_checked` 正常解析不失明；当 ps 输出无法解析行时自检返回 Fail-Closed；
        3) TCC 零系统调用不变量：服务进程处理 `~/Desktop` / `~/Documents` / `~/Downloads` 下的终端 cwd（`claude.py`/`codex.py` 会话回退、`launch_terminal`）与更新包下载目录绝不触发受保护目录的 `Path.resolve()` / `Path.is_dir()`；
        4) 服务关闭回滚已暂停状态 + 受管 `wrap` 控制端死亡租约到期自愈；
        5) `ui.server.lock` 单实例排他文件锁防多服务脑裂；
        6) 在线更新严苛信任锚（仅允许本仓库 GitHub Releases URL、拒绝非目标 TeamIdentifier）与 `upgrade_agy` 超时捕获清理。
        """
        import shlex
        from core.adapters import get_adapter
        from core.providers import magpie as magpie_mod

        with tempfile.TemporaryDirectory() as tmp:
            restore = self._with_temp_state(tmp)
            tmp_path = Path(tmp)
            try:
                # 1. 真实 os.setsid() 跨会话孙进程在「超时」与「服务关闭」两条路径下均被血统快照彻底收割
                setsid_pid_file = tmp_path / "setsid_grandchild.pid"
                setsid_spawner = tmp_path / "fake_setsid_magpie.py"
                setsid_spawner.write_text(
                    f"""#!/usr/bin/env python3
import os, subprocess, sys, time
from pathlib import Path
gc = subprocess.Popen(
    [sys.executable, "-c", "import os, time; os.setsid(); Path({str(setsid_pid_file)!r}).write_text(str(os.getpid())); time.sleep(60)"],
    stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    preexec_fn=None,
)
from pathlib import Path as _P
# 由孙进程自身在 os.setsid() 后写 PID
deadline = time.time() + 5.0
while time.time() < deadline and not _P({str(setsid_pid_file)!r}).exists():
    time.sleep(0.03)
time.sleep(60)
""".replace("Path(", "__import__('pathlib').Path("),
                    encoding="utf-8",
                )
                os.chmod(setsid_spawner, 0o755)

                # (a) 超时路径：孙进程已调用 os.setsid()，普通 os.killpg 无法触及，血统快照必须将其杀死
                with self.assertRaises(subprocess.TimeoutExpired):
                    magpie_mod._run_cmd_in_pgrp([sys.executable, str(setsid_spawner)], timeout=1.2)
                gc_setsid_pid = int(setsid_pid_file.read_text(encoding="utf-8").strip())
                time.sleep(0.2)
                self.assertFalse(
                    engine.is_pid_alive(gc_setsid_pid),
                    "孙进程调用 os.setsid() 逃出进程组后，超时收割仍必须通过 ppid 血统快照将其彻底终止",
                )

                # (b) 服务关闭路径（shutdown_active_magpie_probes）：探测进行中收到关闭指令，同样零残留收割 setsid 孙进程
                setsid_pid_file.unlink(missing_ok=True)
                bg_err: list[BaseException] = []

                def _run_bg_probe() -> None:
                    try:
                        magpie_mod._run_cmd_in_pgrp([sys.executable, str(setsid_spawner)], timeout=30.0)
                    except BaseException as exc:
                        bg_err.append(exc)

                t_probe = threading.Thread(target=_run_bg_probe, daemon=True)
                t_probe.start()
                wait_dl = time.time() + 4.0
                while time.time() < wait_dl and not setsid_pid_file.exists():
                    time.sleep(0.05)
                self.assertTrue(setsid_pid_file.exists(), "测试预置 setsid 孙进程应已启动")
                gc_shutdown_pid = int(setsid_pid_file.read_text(encoding="utf-8").strip())
                self.assertTrue(engine.is_pid_alive(gc_shutdown_pid))
                magpie_mod.shutdown_active_magpie_probes(grace_sec=0.2)
                t_probe.join(timeout=2.0)
                time.sleep(0.2)
                self.assertFalse(
                    engine.is_pid_alive(gc_shutdown_pid),
                    "服务关闭调用 shutdown_active_magpie_probes 时必须一并收割 setsid 孙进程",
                )

                # 2. 中文 Locale (`LC_ALL=zh_CN.UTF-8`) + `COLUMNS=36` 免疫与无法解析行时的 Fail-Closed 自检
                old_lc = os.environ.get("LC_ALL")
                old_cols = os.environ.get("COLUMNS")
                try:
                    os.environ["LC_ALL"] = "zh_CN.UTF-8"
                    os.environ["COLUMNS"] = "36"
                    scan_res = magpie_mod.inspect_or_reap_claude_usage_probes()
                    self.assertFalse(scan_res["scan_failed"], "中文 LC_ALL 与窄 COLUMNS 下 ps 扫描不得失明报错")
                    orig_llp = engine.list_live_processes
                    try:
                        engine.list_live_processes = engine._DEFAULT_LIST_LIVE_PROCESSES
                        ok_ps_zh, _ = engine.list_live_processes_checked("agy")
                        self.assertTrue(ok_ps_zh, "中文 LC_ALL 下 list_live_processes_checked 必须正常解析系统进程表")
                    finally:
                        engine.list_live_processes = orig_llp
                finally:
                    if old_lc is None:
                        os.environ.pop("LC_ALL", None)
                    else:
                        os.environ["LC_ALL"] = old_lc
                    if old_cols is None:
                        os.environ.pop("COLUMNS", None)
                    else:
                        os.environ["COLUMNS"] = old_cols

                # 自检门禁：模拟未知系统输出非空但 0 行匹配正则 -> 必须返回 scan_failed=True（Fail-Closed）
                orig_mp_run = magpie_mod.subprocess.run
                try:
                    magpie_mod.subprocess.run = lambda cmd, *a, **kw: subprocess.CompletedProcess(cmd, 0, stdout="GARBAGE UNPARSABLE PS LINE\n", stderr="")  # type: ignore[assignment]
                    bad_scan = magpie_mod.inspect_or_reap_claude_usage_probes()
                    self.assertTrue(bad_scan["scan_failed"], "ps 返回非空但 0 行可解析时必须触发 Fail-Closed")
                finally:
                    magpie_mod.subprocess.run = orig_mp_run  # type: ignore[assignment]

                # 3. TCC 零系统调用不变量：对 ~/Desktop / ~/Documents / ~/Downloads 下的终端工作目录零 resolve() / is_dir() 系统调用
                svc = server.AgyKeepStateService()
                dl_dir_str = str(svc._resolve_downloads_dir())
                self.assertNotIn("/Downloads", dl_dir_str, "自动更新缓存目录不得位于受 TCC 保护的 ~/Downloads")
                self.assertIn("/Library/Caches/", dl_dir_str)

                desktop_proj = str(Path.home() / "Desktop" / "tcc-canary-project")
                orig_resolve = Path.resolve
                orig_is_dir = Path.is_dir

                def _guarded_resolve(self_p: Path, *a, **kw):
                    s = str(self_p)
                    if "/Desktop/" in s or s.endswith("/Desktop") or "/Documents/" in s or "/Downloads/" in s:
                        raise AssertionError(f"检测到服务进程对受 TCC 保护路径调用了 Path.resolve(): {s}")
                    return orig_resolve(self_p, *a, **kw)

                def _guarded_is_dir(self_p: Path):
                    s = str(self_p)
                    if "/Desktop/" in s or s.endswith("/Desktop") or "/Documents/" in s or "/Downloads/" in s:
                        raise AssertionError(f"检测到服务进程对受 TCC 保护路径调用了 Path.is_dir(): {s}")
                    return orig_is_dir(self_p)

                Path.resolve = _guarded_resolve  # type: ignore[method-assign]
                Path.is_dir = _guarded_is_dir  # type: ignore[method-assign]
                try:
                    get_adapter("claude").fallback_cid_from_disk(cwd=desktop_proj)
                    get_adapter("codex").fallback_cid_from_disk(cwd=desktop_proj)
                    code_lt, res_lt = svc.launch_terminal({"cwd": desktop_proj, "app": "iGhostVT", "agent": "agy"})
                    self.assertEqual(code_lt, 200)
                    self.assertIn(shlex.quote(desktop_proj), res_lt.get("command", ""))
                finally:
                    Path.resolve = orig_resolve  # type: ignore[method-assign]
                    Path.is_dir = orig_is_dir  # type: ignore[method-assign]

                # 4. 服务关闭时自动回滚本进程持有的非 idle 切号状态 + 单实例文件锁保护
                engine.write_switch_state("switching", 7, reason="switching_account", agent="agy")
                svc.shutdown_background_tasks()
                sw_after_shutdown = engine.read_switch_state("agy")
                self.assertEqual(sw_after_shutdown.get("state"), "idle")
                self.assertEqual(sw_after_shutdown.get("reason"), "ui_switch_rollback")
                self.assertEqual(sw_after_shutdown.get("generation"), 8)

                lock1 = server._try_acquire_ui_server_singleton_lock()
                self.assertIsNotNone(lock1)
                try:
                    lock2 = server._try_acquire_ui_server_singleton_lock()
                    self.assertIsNone(lock2, "第二个服务实例尝试获取 ui.server.lock 必须立即被单实例锁拒绝")
                finally:
                    lock1.close()

                # 5. 在线更新信任锚加固（拒绝非本仓库 URL）+ upgrade_agy 超时捕获整组清理（返回 504 而非崩溃）
                code_bad_host, _ = svc.download_app_update(
                    {"download_url": "https://objects.githubusercontent.com/github-production-release-asset/evil.dmg"}
                )
                self.assertEqual(code_bad_host, 400)
                code_bad_repo, _ = svc.download_app_update(
                    {"download_url": "https://github.com/evil-org/Shellkeep/releases/download/v9.9.9/ShellKeep.dmg"}
                )
                self.assertEqual(code_bad_repo, 400)

                upg_gc_file = tmp_path / "upg_gc.pid"
                fake_agy_upg = tmp_path / "fake_agy_upg.sh"
                fake_agy_upg.write_text(
                    f"""#!/bin/sh
if [ "$1" = "--version" ]; then
  echo "1.5.30"
  exit 0
fi
/bin/sleep 60 &
echo $! > {shlex.quote(str(upg_gc_file))}
/bin/sleep 60
""",
                    encoding="utf-8",
                )
                os.chmod(fake_agy_upg, 0o755)
                orig_eng_agy = engine.resolve_agy_binary
                orig_pgrp_fn = magpie_mod._run_cmd_in_pgrp
                orig_llp_upg = engine.list_live_processes
                try:
                    engine.list_live_processes = lambda agent="agy": []  # type: ignore[assignment]
                    engine.resolve_agy_binary = lambda: str(fake_agy_upg)  # type: ignore[assignment]
                    magpie_mod._run_cmd_in_pgrp = lambda cmd, **kw: orig_pgrp_fn(cmd, timeout=1.2)  # type: ignore[assignment]
                    code_upg_to, res_upg_to = svc.upgrade_agy()
                    self.assertEqual(code_upg_to, 504)
                    self.assertIn("超时", res_upg_to.get("error", ""))
                    time.sleep(0.2)
                    upg_gc_pid = int(upg_gc_file.read_text(encoding="utf-8").strip())
                    self.assertFalse(engine.is_pid_alive(upg_gc_pid), "agy update 超时后升级子/孙进程必须被整组清理")
                finally:
                    engine.list_live_processes = orig_llp_upg  # type: ignore[assignment]
                    magpie_mod._run_cmd_in_pgrp = orig_pgrp_fn  # type: ignore[assignment]
                    engine.resolve_agy_binary = orig_eng_agy  # type: ignore[assignment]
            finally:
                restore()

    def test_100x_performance_and_cache_coherence_regressions(self) -> None:
        """全链路百倍降耗与提速架构专项回归测试：
        1) `agy_keep` 按需懒加载隔离：启动 `*-wrap` 时绝不预加载 `core.server` / `core.providers` / 其余平台适配器，且兼容 PEP 562 类导入；
        2) `_WrapEventMux`（kqueue + set_wakeup_fd）：信号与目录原子写入唤醒 < 80ms，已退出 PID 注册 ESRCH 安全；
        3) `core._darwin_proc.snapshot_user_processes_fast`：零 fork libproc 快照准确识别当前进程，monkeypatch `subprocess.run` 时自动退回测试桩；
        4) `ui_config.load_ui_config`：stat 指纹缓存命中、非只读调用写隔离、外部原子覆写文件后立即失效；
        5) `/api/status` 与 `/api/badge`：ETag 304 零解析短路、预压缩 gzip 输出一致、变更（日志/配置）后 ETag 立即刷新不读脏数据。
        """
        import gzip
        import urllib.error
        from core import _darwin_proc

        # 1. 独立子进程校验导入隔离
        iso_proc = subprocess.run(
            [
                sys.executable,
                "-c",
                (
                    "import json, sys; "
                    f"sys.path.insert(0, {str(PROJECT_ROOT)!r}); "
                    "import agy_keep; "
                    "before = {m: (m in sys.modules) for m in ('core.server', 'core.providers', 'core.adapters.claude', 'core.adapters.codex')}; "
                    "from core.adapters import AgyAdapter; "
                    "print(json.dumps({'before': before, 'agy_cls': AgyAdapter.__name__}))"
                ),
            ],
            capture_output=True,
            text=True,
            timeout=10,
            check=True,
        )
        iso_data = json.loads(iso_proc.stdout.strip())
        self.assertEqual(iso_data["agy_cls"], "AgyAdapter")
        for mod_name, loaded in iso_data["before"].items():
            self.assertFalse(loaded, f"agy_keep 顶层导入不得预加载重模块 {mod_name}")

        # 1b. 前端零常驻 120Hz 非合成层重绘 / 全屏高斯模糊回归门禁（防止 WebKit.GPU 持续高占用）
        idx_css = (PROJECT_ROOT / "web" / "index.html").read_text(encoding="utf-8")
        self.assertNotIn("statusPulse", idx_css, "总览页生成态圆点严禁使用无限 box-shadow 动画触发 120Hz 软件重绘")
        self.assertNotIn("backdrop-filter: blur(28px)", idx_css, "全窗容器严禁挂载整屏高斯模糊滤镜导致 GPU 连续重算")
        self.assertIn("__skSetWindowActive", idx_css, "主窗口必须支持失焦/后台冻结轮询与动画")

        # 2. _WrapEventMux kqueue + wakeup_fd 亚毫秒唤醒与 VNODE 监听
        with tempfile.TemporaryDirectory() as tmp:
            restore = self._with_temp_state(tmp)
            tmp_path = Path(tmp)
            try:
                mux = engine._WrapEventMux()
                try:
                    self.assertFalse(mux.watch_proc_exit(99999999), "不存在的 PID 注册 KQ_NOTE_EXIT 应安全返回 False")
                    # (a) 目录原子替换立即唤醒
                    watch_fd = mux.watch_dir(engine.STATE_ROOT)
                    if watch_fd is not None:
                        t_writer = threading.Timer(
                            0.03,
                            lambda: engine.write_switch_state("idle", 2, reason="vnode_wake_test", agent="agy"),
                        )
                        t_writer.start()
                        t0 = time.monotonic()
                        mux.wait(3.0)
                        elapsed_vnode = time.monotonic() - t0
                        t_writer.join(timeout=1.0)
                        mux.unwatch_dir(watch_fd)
                        self.assertLess(elapsed_vnode, 0.6, "状态目录文件原子更新后 kqueue VNODE 应立即唤醒，不得睡满 3.0s")
                finally:
                    mux.close()

                # 3. _darwin_proc libproc 零 fork 进程快照自检
                if sys.platform == "darwin":
                    fast_snap = _darwin_proc.snapshot_user_processes_fast()
                    self.assertIsNotNone(fast_snap, "macOS 下 libproc 快速进程快照应通过 ABI 自检")
                    assert fast_snap is not None
                    proc_graph, _tty_rows = fast_snap
                    self.assertIn(os.getpid(), proc_graph, "libproc 进程图必须包含当前 Python 进程自身")
                    me_ppid, _me_comm, _me_tv = proc_graph[os.getpid()]
                    self.assertEqual(me_ppid, os.getppid())

                # 4. ui_config stat 缓存一致性与突变隔离
                old_cfg_file = ui_config.CONFIG_FILE
                ui_config.CONFIG_FILE = engine.STATE_ROOT / "ui_config.json"
                try:
                    cfg_rw = ui_config.load_ui_config(readonly=False)
                    cfg_rw["default_preset_id"] = "MUTATED_IN_MEMORY_ONLY"
                    cfg_ro = ui_config.load_ui_config(readonly=True)
                    self.assertNotEqual(
                        cfg_ro["default_preset_id"],
                        "MUTATED_IN_MEMORY_ONLY",
                        "readonly=False 返回的字典被调用方修改后不得污染进程内配置缓存",
                    )
                    ext_payload = dict(ui_config.load_ui_config(readonly=False))
                    ext_payload["theme"] = "dark"
                    engine.write_private_json(ui_config.CONFIG_FILE, ext_payload)
                    self.assertEqual(
                        ui_config.load_ui_config(readonly=True)["theme"],
                        "dark",
                        "外部原子替换 ui_config.json 后（inode/mtime/size 变更）下次读取必须立即感知最新值",
                    )
                finally:
                    ui_config.CONFIG_FILE = old_cfg_file

                # 5. /api/status 与 /api/badge 的 ETag 304 短路、gzip 预压缩与变更即刻失效
                old_cfg_file2 = ui_config.CONFIG_FILE
                ui_config.CONFIG_FILE = engine.STATE_ROOT / "ui_config_http.json"
                dummy = DummyProvider()
                svc = server.AgyKeepStateService(preferred_provider="magpie")
                svc._resolve_provider = lambda _cfg: dummy  # type: ignore[method-assign]
                svc._refresh_accounts_sync(only_agent="agy")
                orig_llp = engine.list_live_processes
                engine.list_live_processes = lambda agent=None: []  # type: ignore[assignment]
                httpd, tok, _ = server.create_http_server("127.0.0.1", 0, allow_lan=False, service=svc)
                port = httpd.server_address[1]
                srv_thread = threading.Thread(target=httpd.serve_forever, daemon=True)
                srv_thread.start()
                try:
                    # (a) /api/status 200 gzip + ETag -> 304 Not Modified
                    req1 = urllib.request.Request(
                        f"http://127.0.0.1:{port}/api/status?agent=agy",
                        headers={"X-AgyKeep-Token": tok, "Accept-Encoding": "gzip"},
                    )
                    with urllib.request.urlopen(req1, timeout=3) as r1:
                        self.assertEqual(r1.status, 200)
                        self.assertEqual(r1.headers.get("Content-Encoding"), "gzip")
                        etag_s1 = r1.headers.get("ETag")
                        self.assertTrue(etag_s1)
                        status_json = json.loads(gzip.decompress(r1.read()).decode("utf-8"))
                        self.assertEqual(status_json["active_agent"], "agy")

                    req2 = urllib.request.Request(
                        f"http://127.0.0.1:{port}/api/status?agent=agy",
                        headers={"X-AgyKeep-Token": tok, "If-None-Match": str(etag_s1)},
                    )
                    with self.assertRaises(urllib.error.HTTPError) as ctx304:
                        urllib.request.urlopen(req2, timeout=3)
                    self.assertEqual(ctx304.exception.code, 304)
                    ctx304.exception.close()

                    # (b) /api/badge 轻量载荷 (< 350B) + 与 /api/status 字段同口径 + 304
                    req_b1 = urllib.request.Request(
                        f"http://127.0.0.1:{port}/api/badge",
                        headers={"X-AgyKeep-Token": tok},
                    )
                    with urllib.request.urlopen(req_b1, timeout=3) as rb1:
                        self.assertEqual(rb1.status, 200)
                        etag_b1 = rb1.headers.get("ETag")
                        raw_b1 = rb1.read()
                        self.assertLess(len(raw_b1), 350, f"/api/badge 响应体应保持超轻量 (<350B)，实测 {len(raw_b1)}B")
                        badge_json = json.loads(raw_b1.decode("utf-8"))
                        self.assertEqual(badge_json["active_agent"], "agy")
                        self.assertEqual(badge_json["unmanaged"], 0)
                        self.assertEqual(badge_json["bottleneck_pct"], 10)

                    req_b2 = urllib.request.Request(
                        f"http://127.0.0.1:{port}/api/badge",
                        headers={"X-AgyKeep-Token": tok, "If-None-Match": str(etag_b1)},
                    )
                    with self.assertRaises(urllib.error.HTTPError) as ctx_b304:
                        urllib.request.urlopen(req_b2, timeout=3)
                    self.assertEqual(ctx_b304.exception.code, 304)
                    ctx_b304.exception.close()

                    # (c) 写入新日志或更新配置后，旧 ETag 立即失效返回 200 新载荷
                    svc._add_log("system", "info", "perf_test", "触发状态代数递增")
                    req3 = urllib.request.Request(
                        f"http://127.0.0.1:{port}/api/status?agent=agy",
                        headers={"X-AgyKeep-Token": tok, "If-None-Match": str(etag_s1)},
                    )
                    with urllib.request.urlopen(req3, timeout=3) as r3:
                        self.assertEqual(r3.status, 200)
                        self.assertNotEqual(r3.headers.get("ETag"), etag_s1)
                finally:
                    httpd.shutdown()
                    httpd.server_close()
                    svc.shutdown_background_tasks()
                    engine.list_live_processes = orig_llp  # type: ignore[assignment]
                    ui_config.CONFIG_FILE = old_cfg_file2
            finally:
                restore()

    def test_four_platforms_local_inactive_quota_refresh_and_rotation(self) -> None:
        """四大配额平台（AGY / Codex / Claude Code / GitHub Copilot）本地激活与非激活槽位独立查额、OAuth 旋转续期回写与混合池联动回归测试。"""
        import base64
        from unittest import mock
        from core.providers import native as native_mod

        def _make_fake_jwt(payload_obj: dict) -> str:
            raw = base64.urlsafe_b64encode(json.dumps(payload_obj).encode("utf-8")).decode("ascii").rstrip("=")
            return f"eyJhbGciOiJSUzI1NiJ9.{raw}.sig"

        with tempfile.TemporaryDirectory() as tmp:
            restore = self._with_temp_state(tmp)
            try:
                tmp_path = Path(tmp)
                fake_codex_auth = tmp_path / "codex_auth.json"
                fake_agy_oauth = tmp_path / "antigravity-oauth-token"
                kc_store: dict[tuple[str, str], str] = {}
                kc_acct_by_svc: dict[str, str] = {}
                seen_security_argvs: list[list[str]] = []

                # 1. 验证 _write_keychain_secret 通过 `security -i` stdin 传密（argv 零明文）且多行/Unicode 无损往返
                def _fake_security_run(cmd, **kwargs):
                    seen_security_argvs.append([str(x) for x in cmd])
                    if len(cmd) >= 2 and cmd[1] == "-i":
                        inp = str(kwargs.get("input") or "")
                        import shlex as _shlex
                        for ln in inp.splitlines():
                            ln = ln.strip()
                            if not ln:
                                continue
                            toks = _shlex.split(ln)
                            if toks and toks[0] == "add-generic-password":
                                s_v = toks[toks.index("-s") + 1]
                                a_v = toks[toks.index("-a") + 1]
                                if "-X" in toks:
                                    hx = toks[toks.index("-X") + 1]
                                    raw_b = bytes.fromhex(hx)
                                    # 模拟 macOS security CLI：含非打印字符或换行时 find -w 输出 hex，否则输出 UTF-8
                                    w_stored = hx if any(b < 0x20 or b >= 0x7F for b in raw_b) else raw_b.decode("utf-8")
                                else:
                                    w_stored = toks[toks.index("-w") + 1]
                                kc_store[(s_v, a_v)] = w_stored
                                kc_acct_by_svc[s_v] = a_v
                        return subprocess.CompletedProcess(cmd, 0, "", "")
                    if len(cmd) >= 2 and cmd[1] == "find-generic-password":
                        s_v = cmd[cmd.index("-s") + 1]
                        has_w = "-w" in cmd
                        a_v = cmd[cmd.index("-a") + 1] if "-a" in cmd else kc_acct_by_svc.get(s_v, "")
                        if not has_w:
                            if s_v in kc_acct_by_svc:
                                return subprocess.CompletedProcess(cmd, 0, f'    "acct"<blob>="{kc_acct_by_svc[s_v]}"\n', "")
                            return subprocess.CompletedProcess(cmd, 44, "", "not found")
                        if (s_v, a_v) in kc_store:
                            return subprocess.CompletedProcess(cmd, 0, kc_store[(s_v, a_v)] + "\n", "")
                        for (ks, ka), kv in kc_store.items():
                            if ks == s_v and "-a" not in cmd:
                                return subprocess.CompletedProcess(cmd, 0, kv + "\n", "")
                        return subprocess.CompletedProcess(cmd, 44, "", "not found")
                    if len(cmd) >= 2 and cmd[1] == "delete-generic-password":
                        s_v = cmd[cmd.index("-s") + 1]
                        for k in [k for k in kc_store if k[0] == s_v]:
                            kc_store.pop(k, None)
                        kc_acct_by_svc.pop(s_v, None)
                        return subprocess.CompletedProcess(cmd, 0, "", "")
                    return subprocess.CompletedProcess(cmd, 0, "", "")

                # 2. 模拟 HTTPS JSON 端点（Codex wham/usage + OAuth rotate、Claude oauth/usage + platform.claude.com rotate、Copilot internal/user）
                https_calls: list[tuple[str, str, dict, Any]] = []
                claude_mode = {"state": "expired_rotatable"}

                def _fake_https_json(url: str, *, method: str = "GET", headers=None, body_bytes: bytes | None = None, timeout_sec: float = 12.0, **kwargs):
                    hdrs = dict(headers or {})
                    json_body = json.loads(body_bytes.decode("utf-8")) if body_bytes else None
                    https_calls.append((method, url, hdrs, json_body))
                    auth = hdrs.get("Authorization") or ""
                    # Codex
                    if url == native_mod.CODEX_WHAM_USAGE_URL:
                        if "expired-codex-at" in auth:
                            return 401, {"detail": "token expired"}, {}, "HTTP 401"
                        if "rotated-codex-at" in auth:
                            self.assertEqual(hdrs.get("ChatGPT-Account-Id"), "acc-backup-codex")
                            return 200, {
                                "plan_type": "plus",
                                "rate_limit": {
                                    "primary_window": {"used_percent": 22, "limit_window_seconds": 18000, "reset_at": 1893456000},
                                    "secondary_window": {"used_percent": 35, "limit_window_seconds": 604800, "reset_at": 1893542400},
                                },
                            }, {}, ""
                        if "active-codex-at" in auth:
                            return 200, {
                                "plan_type": "pro",
                                "rate_limit": {
                                    "primary_window": {"used_percent": 95, "limit_window_seconds": 18000, "reset_at": 1893456000},
                                },
                            }, {}, ""
                    if url == native_mod.CODEX_OAUTH_TOKEN_URL:
                        self.assertEqual((json_body or {}).get("client_id"), native_mod.CODEX_OAUTH_CLIENT_ID)
                        if (json_body or {}).get("refresh_token") == "backup-codex-rt-1":
                            new_id = _make_fake_jwt({
                                "email": "backup@openai.com",
                                "https://api.openai.com/auth": {"chatgpt_account_id": "acc-backup-codex", "chatgpt_plan_type": "plus"},
                            })
                            return 200, {
                                "access_token": "rotated-codex-at",
                                "refresh_token": "backup-codex-rt-2",
                                "id_token": new_id,
                            }, {}, ""
                        return 400, {"error": "invalid_grant"}, {}, "HTTP 400"

                    # Claude
                    if url == native_mod.CLAUDE_OAUTH_USAGE_URL:
                        self.assertEqual(hdrs.get("anthropic-beta"), "oauth-2025-04-20")
                        st_mode = claude_mode["state"]
                        if st_mode == "forbidden":
                            return 403, {"error": {"message": "scope not permitted"}}, {}, "HTTP 403"
                        if "expired-claude-at" in auth:
                            return 401, {"error": {"message": "expired"}}, {}, "HTTP 401"
                        if "rotated-claude-at" in auth or "fresh-claude-at" in auth:
                            return 200, {
                                "five_hour": {"utilization_precise": 12.5, "resets_at": "2026-12-14T02:00:00Z"},
                                "seven_day": {"utilization_precise": 40.0, "resets_at": "2026-12-19T02:00:00Z"},
                                "seven_day_opus": {"utilization": 30, "resets_at": "2026-12-19T02:00:00Z"},
                            }, {}, ""
                    if url == native_mod.CLAUDE_OAUTH_TOKEN_URL:
                        self.assertEqual(url, "https://platform.claude.com/v1/oauth/token")
                        self.assertEqual((json_body or {}).get("client_id"), native_mod.CLAUDE_OAUTH_CLIENT_ID)
                        if claude_mode["state"] == "lapsed_grant":
                            return 400, {"error": "invalid_grant"}, {}, "HTTP 400"
                        return 200, {
                            "access_token": "rotated-claude-at",
                            "refresh_token": "backup-claude-rt-2",
                            "expires_in": 28800,
                        }, {}, ""

                    # Copilot
                    if url == native_mod.COPILOT_INTERNAL_USER_URL:
                        if "gho_valid_copilot_backup" in auth or "github_pat_valid_2" in auth:
                            is_second = "github_pat_valid_2" in auth
                            if is_second:
                                self.assertTrue(auth.startswith("Bearer "))
                            else:
                                self.assertTrue(auth.startswith("token "))
                            return 200, {
                                "login": "octo-pat" if is_second else "octo-backup",
                                "copilot_plan": "individual_pro",
                                "quota_reset_date_utc": "2027-01-01T00:00:00Z",
                                "quota_snapshots": {
                                    "premium_interactions": {"percent_remaining": 84.0, "has_quota": True, "unlimited": False, "entitlement": 300},
                                    "chat": {"percent_remaining": 100.0, "has_quota": True, "unlimited": True},
                                    "completions": {"percent_remaining": 100.0, "has_quota": True, "unlimited": True},
                                },
                            }, {}, ""
                        return 401, {"message": "Bad credentials"}, {}, "HTTP 401"
                    return 500, {}, {}, f"unexpected url: {url}"

                # 验证 AGY JSON 结构化解析器
                parsed_agy_json = native_mod.parse_agy_usage_json(json.dumps({
                    "status": "ok",
                    "command": {
                        "data": {
                            "groups": [
                                {
                                    "category": "Gemini",
                                    "buckets": [
                                        {"window": "5 hours", "remaining_fraction": 0.76, "reset_time": "2026-12-14T01:00:00Z"},
                                        {"window": "7 days", "remaining_fraction": 0.52, "reset_time": "2026-12-20T01:00:00Z"},
                                    ],
                                },
                                {
                                    "category": "Claude & GPT",
                                    "buckets": [
                                        {"window": "5 hours", "remaining_fraction": 0.88, "reset_time": "2026-12-14T01:00:00Z"},
                                    ],
                                },
                            ]
                        }
                    },
                }))
                self.assertEqual(len(parsed_agy_json), 3)
                self.assertEqual(parsed_agy_json[0]["name"], "Gemini · 5 hours")
                self.assertEqual(parsed_agy_json[0]["remaining"], 76.0)

                with (
                    mock.patch.object(native_mod.subprocess, "run", side_effect=_fake_security_run),
                    mock.patch.object(native_mod, "_secure_https_json", side_effect=_fake_https_json),
                    mock.patch.object(native_mod, "CODEX_AUTH_FILE", fake_codex_auth),
                    mock.patch.object(native_mod, "AGY_OAUTH_TOKEN_FILE", fake_agy_oauth),
                    mock.patch.object(engine, "list_live_processes_checked", return_value=(True, [])),
                    mock.patch.object(engine, "list_live_processes", return_value=[]),
                ):
                    # (a) 验证 Keychain 写入零 argv 泄密 + 多行/非 ASCII 往返无损
                    multiline_sec = '{"token":"secret-val-123",\n"note":"中文多行测试"}\n'
                    w_ok, w_err = native_mod._write_keychain_secret("test.svc", "u@test.com", multiline_sec)
                    self.assertTrue(w_ok, w_err)
                    for argv_item in seen_security_argvs:
                        self.assertNotIn("secret-val-123", " ".join(argv_item), "Keychain 密钥严禁出现在子进程命令行参数中")
                    r_ok, r_val = native_mod._read_keychain_secret("test.svc", "u@test.com")
                    self.assertTrue(r_ok)
                    self.assertEqual(r_val, multiline_sec)

                    svc = server.AgyKeepStateService(preferred_provider="native")

                    # (b) Codex：录入当前激活账号（留空 user 自动从 JWT 提取邮箱）+ 非激活备用槽位 401 自动旋转续期且零触碰活跃 auth.json
                    active_codex_doc = json.dumps({
                        "auth_mode": "chatgpt",
                        "tokens": {
                            "access_token": "active-codex-at",
                            "refresh_token": "active-codex-rt",
                            "account_id": "acc-active-codex",
                            "id_token": _make_fake_jwt({
                                "email": "active@openai.com",
                                "https://api.openai.com/auth": {"chatgpt_account_id": "acc-active-codex", "chatgpt_plan_type": "pro"},
                            }),
                        },
                    })
                    fake_codex_auth.write_text(active_codex_doc, encoding="utf-8")
                    c_cx1, r_cx1 = svc.save_standalone_account({"agent": "codex", "user": "", "capture_keychain": True})
                    self.assertEqual(c_cx1, 200, r_cx1)
                    self.assertEqual(r_cx1["slot"]["user"], "active@openai.com")
                    self.assertEqual(r_cx1["slot"]["detected_tier"], "ChatGPT Pro")

                    # 写入非激活备用 Codex 槽位（access_token 已过期，需走 OAuth refresh_token 旋转续期）
                    backup_codex_doc = json.dumps({
                        "auth_mode": "chatgpt",
                        "tokens": {
                            "access_token": "expired-codex-at",
                            "refresh_token": "backup-codex-rt-1",
                            "account_id": "acc-backup-codex",
                            "id_token": _make_fake_jwt({"email": "backup@openai.com"}),
                        },
                    })
                    cx_slot_svc = native_mod._slot_keychain_service("backup@openai.com", "codex")
                    native_mod._write_keychain_secret(cx_slot_svc, "backup@openai.com", backup_codex_doc)
                    ui_config.update_ui_config_atomic(
                        lambda c: (
                            c["standalone_slots"].append({
                                "user": "backup@openai.com",
                                "cli_agent": "codex",
                                "has_keychain_slot": True,
                                "cached_windows": [],
                                "updated_at": 0,
                            }),
                            c["standalone_active_users"].__setitem__("codex", "active@openai.com"),
                        )
                    )
                    c_ref_cx, r_ref_cx = svc.refresh_account_quota({"agent": "codex", "user": "backup@openai.com"})
                    self.assertEqual(c_ref_cx, 200, r_ref_cx)
                    # 验证活跃 auth.json 完全未被篡改
                    self.assertEqual(fake_codex_auth.read_text(encoding="utf-8"), active_codex_doc)
                    # 验证槽位 Keychain 已 CAS 回写旋转后的新 refresh_token
                    _, rotated_cx_raw = native_mod._read_keychain_secret(cx_slot_svc, "backup@openai.com")
                    self.assertEqual(json.loads(rotated_cx_raw)["tokens"]["refresh_token"], "backup-codex-rt-2")
                    cx_slots_now = [s for s in ui_config.load_ui_config()["standalone_slots"] if s.get("cli_agent") == "codex"]
                    bx_slot = next(s for s in cx_slots_now if s["user"] == "backup@openai.com")
                    self.assertEqual(bx_slot["detected_tier"], "ChatGPT Plus")
                    self.assertEqual(bx_slot["cached_windows"][0]["remaining"], 78.0)

                    # 验证当活跃账号或 Magpie 共管账号遇到 401 时，绝不抢跑轮换 refresh_token！
                    oauth_calls_before = sum(1 for _, u, _, _ in https_calls if u == native_mod.CODEX_OAUTH_TOKEN_URL)
                    expired_active_doc = json.dumps({
                        "tokens": {"access_token": "expired-codex-at", "refresh_token": "backup-codex-rt-1", "account_id": "acc-active-codex"}
                    })
                    fake_codex_auth.write_text(expired_active_doc, encoding="utf-8")
                    native_mod._write_keychain_secret(
                        native_mod._slot_keychain_service("active@openai.com", "codex"),
                        "active@openai.com",
                        expired_active_doc,
                    )
                    ok_no_rot, _ = native_mod.NativeProvider().refresh_quota("codex", "active@openai.com")
                    self.assertFalse(ok_no_rot)
                    oauth_calls_after = sum(1 for _, u, _, _ in https_calls if u == native_mod.CODEX_OAUTH_TOKEN_URL)
                    self.assertEqual(oauth_calls_after, oauth_calls_before, "当前活跃槽位严禁后台抢跑轮换 refresh_token")
                    fake_codex_auth.write_text(active_codex_doc, encoding="utf-8")

                    # (c) Claude Code：剥离 mcpOAuth 入槽、切号保留本机 mcpOAuth、非激活槽位 401 走 platform.claude.com 续期查额、lapsed 与 403 区分及自愈
                    live_claude_with_mcp = json.dumps({
                        "claudeAiOauth": {
                            "accessToken": "fresh-claude-at",
                            "refreshToken": "live-claude-rt",
                            "subscriptionType": "max",
                            "rateLimitTier": "default_claude_max_5x",
                        },
                        "mcpOAuth": {"notion-mcp": {"accessToken": "keep-my-mcp-secret"}},
                    })
                    native_mod._write_keychain_secret(native_mod.CLAUDE_KEYCHAIN_SERVICE, "macgpt", live_claude_with_mcp)
                    c_cl1, r_cl1 = svc.save_standalone_account({"agent": "claude", "user": "active@claude.ai", "capture_keychain": True})
                    self.assertEqual(c_cl1, 200, r_cl1)
                    _, saved_cl1_kc = native_mod._read_keychain_secret(
                        native_mod._slot_keychain_service("active@claude.ai", "claude"),
                        "active@claude.ai",
                    )
                    self.assertNotIn("mcpOAuth", json.loads(saved_cl1_kc), "槽位备份应剥离 mcpOAuth 避免跨账号污染")

                    backup_cl_svc = native_mod._slot_keychain_service("backup@claude.ai", "claude")
                    native_mod._write_keychain_secret(
                        backup_cl_svc,
                        "backup@claude.ai",
                        json.dumps({
                            "claudeAiOauth": {
                                "accessToken": "expired-claude-at",
                                "refreshToken": "backup-claude-rt-1",
                                "subscriptionType": "max",
                                "rateLimitTier": "default_claude_max_20x",
                            }
                        }),
                    )
                    ui_config.update_ui_config_atomic(
                        lambda c: (
                            c["standalone_slots"].append({
                                "user": "backup@claude.ai",
                                "cli_agent": "claude",
                                "has_keychain_slot": True,
                                "cached_windows": [],
                                "updated_at": 0,
                            }),
                            c["standalone_active_users"].__setitem__("claude", "active@claude.ai"),
                        )
                    )
                    c_ref_cl, r_ref_cl = svc.refresh_account_quota({"agent": "claude", "user": "backup@claude.ai"})
                    self.assertEqual(c_ref_cl, 200, r_ref_cl)
                    _, rot_cl_raw = native_mod._read_keychain_secret(backup_cl_svc, "backup@claude.ai")
                    self.assertEqual(json.loads(rot_cl_raw)["claudeAiOauth"]["refreshToken"], "backup-claude-rt-2")
                    cl_slot_now = next(
                        s for s in ui_config.load_ui_config()["standalone_slots"]
                        if s.get("cli_agent") == "claude" and s.get("user") == "backup@claude.ai"
                    )
                    self.assertEqual(cl_slot_now["detected_tier"], "Claude Max 20x")
                    self.assertEqual(cl_slot_now["cached_windows"][0]["remaining"], 87.5)

                    # 模拟 403（只写 read_error，不标 lapsed）
                    svc._quota_refresh_at.clear()
                    claude_mode["state"] = "forbidden"
                    c_403, _ = svc.refresh_account_quota({"agent": "claude", "user": "backup@claude.ai"})
                    self.assertEqual(c_403, 502)
                    st_after_403 = svc.get_status(agent="claude")
                    b_card_403 = next(a for a in st_after_403["accounts"] if a["user"] == "backup@claude.ai")
                    self.assertFalse(b_card_403["sign_in_expired"])
                    self.assertIn("权限受限", b_card_403["read_error"])

                    # 模拟 invalid_grant（标 lapsed=True -> sign_in_expired=True），再恢复正常刷新后自动清零 lapsed 与 read_error
                    native_mod._write_keychain_secret(
                        backup_cl_svc,
                        "backup@claude.ai",
                        json.dumps({"claudeAiOauth": {"accessToken": "expired-claude-at", "refreshToken": "dead-rt"}}),
                    )
                    svc._quota_refresh_at.clear()
                    claude_mode["state"] = "lapsed_grant"
                    c_lap, _ = svc.refresh_account_quota({"agent": "claude", "user": "backup@claude.ai"})
                    self.assertEqual(c_lap, 502)
                    st_after_lap = svc.get_status(agent="claude")
                    b_card_lap = next(a for a in st_after_lap["accounts"] if a["user"] == "backup@claude.ai")
                    self.assertTrue(b_card_lap["sign_in_expired"])
                    svc._quota_refresh_at.clear()
                    claude_mode["state"] = "expired_rotatable"
                    c_heal, _ = svc.refresh_account_quota({"agent": "claude", "user": "backup@claude.ai"})
                    self.assertEqual(c_heal, 200)
                    st_healed = svc.get_status(agent="claude")
                    b_card_healed = next(a for a in st_healed["accounts"] if a["user"] == "backup@claude.ai")
                    self.assertFalse(b_card_healed["sign_in_expired"])
                    self.assertEqual(b_card_healed["read_error"], "")

                    # 验证切入 backup@claude.ai 时本机 Claude Keychain 中的 mcpOAuth 完好保留且维持原 Keychain acct
                    ok_sw_cl, msg_sw_cl = native_mod.NativeProvider().switch_account("backup@claude.ai", agent="claude")
                    self.assertTrue(ok_sw_cl, msg_sw_cl)
                    _, live_cl_after_sw = native_mod._read_keychain_secret(native_mod.CLAUDE_KEYCHAIN_SERVICE, "macgpt")
                    self.assertEqual(json.loads(live_cl_after_sw)["mcpOAuth"]["notion-mcp"]["accessToken"], "keep-my-mcp-secret")

                    # (d) GitHub Copilot：拦截经典 ghp_ 令牌、支持留空 user 自动识别 GitHub login 与月度配额、支持同邮箱 Magpie 过期时自动回退本地健康槽位
                    c_ghp, r_ghp = svc.save_standalone_account({
                        "agent": "copilot",
                        "user": "",
                        "api_key": "ghp_classicTokenShouldBeRejected12345",
                        "capture_keychain": False,
                    })
                    self.assertEqual(c_ghp, 400)
                    self.assertIn("ghp_", r_ghp.get("error", ""))

                    c_cp1, r_cp1 = svc.save_standalone_account({
                        "agent": "copilot",
                        "user": "",
                        "api_key": "gho_valid_copilot_backup",
                        "capture_keychain": False,
                    })
                    self.assertEqual(c_cp1, 200, r_cp1)
                    self.assertEqual(r_cp1["slot"]["user"], "octo-backup")
                    self.assertEqual(r_cp1["slot"]["detected_tier"], "Copilot Pro")
                    self.assertEqual(r_cp1["slot"]["cached_windows"][0]["remaining"], 84.0)

                    c_cp2, r_cp2 = svc.save_standalone_account({
                        "agent": "copilot",
                        "user": "",
                        "api_key": "github_pat_valid_2",
                        "capture_keychain": False,
                    })
                    self.assertEqual(c_cp2, 200, r_cp2)
                    self.assertEqual(r_cp2["slot"]["user"], "octo-pat")
                    svc._quota_refresh_at.clear()
                    c_ref_cp2, r_ref_cp2 = svc.refresh_account_quota({"agent": "copilot", "user": "octo-pat"})
                    self.assertEqual(c_ref_cp2, 200, r_ref_cp2)

                    # 同邮箱混合池回退：Magpie 中 octo-backup 登录已过期（lapsed），应自动回退展示并使用本地健康槽位
                    hybrid_cp = svc._merge_hybrid_accounts(
                        [{"user": "octo-backup", "active": True, "on": True, "lapsed": "token expired", "windows": [{"name": "Premium · Monthly", "remaining": 0}]}],
                        ui_config.load_ui_config(),
                        "copilot",
                        "magpie",
                    )
                    self.assertEqual(len(hybrid_cp), 2)
                    merged_octo = next(a for a in hybrid_cp if a["user"] == "octo-backup")
                    self.assertEqual(merged_octo["source"], "native")
                    self.assertFalse(merged_octo["lapsed"])
                    self.assertEqual(merged_octo["windows"][0]["remaining"], 84.0)

                    # (e) 手动一键智能切号（auto_best=True）对陈旧（>15m）本地槽位先实时刷新复核：剔除实测失效候选，精准切入健康备选
                    stale_epoch = time.time() - 7200.0
                    dead_cx_svc = native_mod._slot_keychain_service("stale_dead@openai.com", "codex")
                    native_mod._write_keychain_secret(
                        dead_cx_svc,
                        "stale_dead@openai.com",
                        json.dumps({"tokens": {"access_token": "expired-codex-at", "refresh_token": "dead-rt", "account_id": "acc-dead"}}),
                    )
                    ui_config.update_ui_config_atomic(
                        lambda c: (
                            c["standalone_slots"].append({
                                "user": "stale_dead@openai.com",
                                "cli_agent": "codex",
                                "has_keychain_slot": True,
                                "cached_windows": [{"name": "5 hours", "remaining": 99.0}],
                                "updated_at": stale_epoch,
                            }),
                            [
                                s.__setitem__("updated_at", stale_epoch)
                                for s in c["standalone_slots"]
                                if s.get("cli_agent") == "codex" and s.get("user") == "backup@openai.com"
                            ],
                            c["standalone_active_users"].__setitem__("codex", "active@openai.com"),
                        )
                    )
                    c_sw_best, r_sw_best = svc.switch_account(auto_best=True, agent="codex")
                    self.assertEqual(c_sw_best, 200, r_sw_best)
                    self.assertEqual(r_sw_best["target"], "backup@openai.com", "陈旧失效槽位 stale_dead 实测失败后必须被排除，自动切入实测健康的 backup@openai.com")
            finally:
                restore()

    def test_dual_model_audit_p0_p1_hardening_regressions(self) -> None:
        """Claude Opus 5.5 + Codex GPT-6.3-Astra 交叉复审 P0/P1 全项加固回归测试：
        1) 真实 macOS Security.framework 16KB+ 超长凭据写入/更新/回读无截断（P0-01 / Opus P1-6）；
        2) _slot_file_lock 获取锁失败 fail-closed 且受保护块抛 OSError 不发生二次 yield（P1-01）；
        3) OAuth 非幂等 POST (idempotent=False) 遇超时绝不换通道重放单次 refresh_token（P1-03 / Opus P1-1）；
        4) OAuth 旋转成功后若 Keychain 写回失败，严禁伪报 200 成功（P1-02）；
        5) Claude 混合池录入当前激活号后台巡检禁轮换（Opus P0-1）、Magpie 共管禁轮换（P1-06）、切出时回写最新 CLI 凭据（Opus P1-3）；
        6) 智能切号 5 个陈旧候选全失败时强制 502 中止（绝不穿透切号），且复核后新榜首仍陈旧时继续复核新榜首（P1-07 / Opus P1-5）；
        7) Claude 现有 Keychain 读取失败时 fail-closed 中止覆盖以保护 mcpOAuth（P1-08）；
        8) Copilot hosts.yml 严格过滤企业私有主机仅认 github.com，且本机捕获手填用户名也拦截 ghp_（P1-09）。
        """
        import sys
        import uuid
        from unittest import mock
        from core.providers import native as native_mod

        # 1. 真实 macOS 分片 Base64 Keychain 引擎：短 JSON（含双引号与反斜杠）+ 16KB -> 20KB -> 1KB 跨代次无损读写回读与旧代次清理校验
        self.assertFalse(hasattr(native_mod, "_use_native_security_framework"), "必须彻底移除 python3 Security.framework 直写路径（Opus P1-B）")
        if sys.platform == "darwin" and not os.environ.get("CI"):
            real_svc = f"shellkeep.unittest.{uuid.uuid4().hex[:12]}"
            tp_svc = f"thirdparty.unittest.{uuid.uuid4().hex[:12]}"
            real_acc = "large-cred@shellkeep.test"
            try:
                tp_tricky = json.dumps({"claudeAiOauth": {"accessToken": "tok", "quote": 'a"b\\c', "cn": "中文MCP"}}, ensure_ascii=True, separators=(",", ":"))
                ok_wtp, err_wtp = native_mod._write_keychain_secret(tp_svc, real_acc, tp_tricky)
                self.assertTrue(ok_wtp, err_wtp)
                self.assertEqual(native_mod._read_keychain_secret(tp_svc, real_acc), (True, tp_tricky))

                short_tricky = json.dumps({"claudeAiOauth": {"quote": 'a"b\\c', "cn": "中文MCP"}}, ensure_ascii=False)
                ok_ws, err_ws = native_mod._write_keychain_secret(real_svc, real_acc, short_tricky)
                self.assertTrue(ok_ws, err_ws)
                ok_raw_s, val_raw_s = native_mod._read_single_keychain_raw(real_svc, real_acc)
                self.assertTrue(ok_raw_s)
                self.assertTrue(val_raw_s.startswith("__sk_b64_v1__:"), "自有短 JSON 必须统一套纯 ASCII Base64 防引号转义歧义（P2-4）")
                ok_rs, val_rs = native_mod._read_keychain_secret(real_svc, real_acc)
                self.assertTrue(ok_rs)
                self.assertEqual(val_rs, short_tricky)

                payload_16k = json.dumps({"note": "超长凭据测试\n多行", "jwt": "J" * 16500}, ensure_ascii=False)
                ok_w1, err_w1 = native_mod._write_keychain_secret(real_svc, real_acc, payload_16k)
                self.assertTrue(ok_w1, err_w1)
                _, raw_m1 = native_mod._read_single_keychain_raw(real_svc, real_acc)
                m1_obj = native_mod._parse_chunked_manifest(raw_m1)
                self.assertIsNotNone(m1_obj)
                v1_tag = str((m1_obj or {}).get("v") or "")
                self.assertTrue(bool(v1_tag))
                ok_r1, val_r1 = native_mod._read_keychain_secret(real_svc, real_acc)
                self.assertTrue(ok_r1)
                self.assertEqual(val_r1, payload_16k)

                payload_20k = json.dumps({"note": "原位更新 20KB", "jwt": "K" * 20500}, ensure_ascii=False)
                ok_w2, err_w2 = native_mod._write_keychain_secret(real_svc, real_acc, payload_20k)
                self.assertTrue(ok_w2, err_w2)
                ok_r2, val_r2 = native_mod._read_keychain_secret(real_svc, real_acc)
                self.assertTrue(ok_r2)
                self.assertEqual(val_r2, payload_20k)
                ok_old_v1, _ = native_mod._read_single_keychain_raw(f"{real_svc}.__v{v1_tag}p0", real_acc)
                self.assertFalse(ok_old_v1, "新代次分片清单落盘后必须自动清理上一代次分片（P2-1）")

                ok_w3, err_w3 = native_mod._write_keychain_secret(real_svc, real_acc, short_tricky)
                self.assertTrue(ok_w3, err_w3)
                self.assertEqual(native_mod._read_keychain_secret(real_svc, real_acc), (True, short_tricky))
            finally:
                native_mod._delete_keychain_secret(tp_svc, real_acc)
                native_mod._delete_keychain_secret(real_svc, real_acc)
                ok_del, _ = native_mod._read_keychain_secret(real_svc, real_acc)
                self.assertFalse(ok_del)

        with tempfile.TemporaryDirectory() as tmp:
            restore = self._with_temp_state(tmp)
            try:
                tmp_path = Path(tmp)

                # 2. _slot_file_lock：flock OSError 必须返回 False（fail-closed），且业务块抛 OSError 不触发 RuntimeError
                with mock.patch.object(native_mod.fcntl, "flock", side_effect=OSError("flock broken")):
                    with native_mod._slot_file_lock("codex", "lock@test.com", wait_sec=0.05) as got_l:
                        self.assertFalse(got_l, "锁系统调用失败时必须 fail-closed 返回 False")

                with self.assertRaises(FileNotFoundError):
                    with native_mod._slot_file_lock("codex", "bodyerr@test.com", wait_sec=0.1) as got_l2:
                        self.assertTrue(got_l2)
                        raise FileNotFoundError("inner business OSError must not double-yield")

                # 3. _secure_https_json(idempotent=False)：读超时后严禁二次重试或回退到 curl 重放 refresh_token
                opener_attempts: list[int] = []
                curl_attempts: list[int] = []

                class _TimeoutOpener:
                    def open(self, req, timeout=10.0):
                        opener_attempts.append(1)
                        raise TimeoutError("read timed out after sending POST")

                with (
                    mock.patch.object(native_mod.urllib.request, "build_opener", return_value=_TimeoutOpener()),
                    mock.patch.object(native_mod.subprocess, "Popen", side_effect=lambda *a, **kw: curl_attempts.append(1)),
                ):
                    st_ni, _, _, _ = native_mod._secure_https_json(
                        native_mod.CLAUDE_OAUTH_TOKEN_URL,
                        method="POST",
                        headers={"Content-Type": "application/json"},
                        body_bytes=b'{"grant_type":"refresh_token"}',
                        idempotent=False,
                    )
                    self.assertEqual(st_ni, 0)
                    self.assertEqual(len(opener_attempts), 1, "非幂等 OAuth POST 超时只能尝试 1 次")
                    self.assertEqual(len(curl_attempts), 0, "非幂等 OAuth POST 超时严禁回退 curl 重发")

                # 4~8. 内存 Keychain 模拟验证 P0-1 / P1-02 / P1-06 / P1-07 / P1-08 / P1-09
                kc_mem: dict[tuple[str, str], str] = {}
                kc_status_mode = {"claude_live": "normal", "fail_slot_write": False}

                def _kc_read_stub(svc_n: str, acc_n: str = ""):
                    if svc_n == native_mod.CLAUDE_KEYCHAIN_SERVICE and kc_status_mode["claude_live"] == "read_fail":
                        return False, "macOS 钥匙串已锁定"
                    for (ks, ka), kv in kc_mem.items():
                        if ks == svc_n and (not acc_n or ka == acc_n):
                            return True, kv
                    return False, "未找到 Keychain 条目"

                def _kc_write_stub(svc_n: str, acc_n: str, val_s: str):
                    if kc_status_mode["fail_slot_write"] and ".slot." in svc_n:
                        return False, "disk full"
                    kc_mem[(svc_n, acc_n)] = val_s
                    return True, "ok"

                def _kc_status_stub(svc_n: str):
                    if svc_n == native_mod.CLAUDE_KEYCHAIN_SERVICE and kc_status_mode["claude_live"] == "status_err":
                        return "error", ""
                    for (ks, ka) in kc_mem:
                        if ks == svc_n:
                            return "found", ka
                    return "not_found", ""

                oauth_rotate_hits: list[str] = []
                codex_quotas_by_at = {
                    "at-cand-1": 25.0,  # 原本缓存 99%，实测掉到 25%
                    "at-cand-2": 0.0,   # 原本缓存 90%，实测已耗尽 0%
                }

                claude_profile_state = {"offline": False, "alice_family_revoked": False, "usage_429": False}

                def _https_stub(url: str, *, method: str = "GET", headers=None, body_bytes=None, **kw):
                    hdrs = dict(headers or {})
                    auth = hdrs.get("Authorization") or ""
                    if url == native_mod.CLAUDE_OAUTH_PROFILE_URL:
                        if claude_profile_state["offline"]:
                            return 0, {}, {}, "network unreachable"
                        if "expired-" in auth:
                            return 401, {}, {}, "HTTP 401"
                        if ("cl-a-gen" in auth or "new-cl-at" in auth) and not claude_profile_state["alice_family_revoked"]:
                            return 200, {
                                "account": {"email": "alice@claude.ai", "uuid": "uuid-claude-alice"},
                                "organization": {"uuid": "org-claude-alice"},
                            }, {}, ""
                        if "cl-b-gen" in auth:
                            return 200, {
                                "account": {"email": "bob@claude.ai", "uuid": "uuid-claude-bob"},
                                "organization": {"uuid": "org-claude-bob"},
                            }, {}, ""
                        return 401, {}, {}, "HTTP 401"
                    if url == native_mod.CLAUDE_OAUTH_USAGE_URL:
                        if claude_profile_state["usage_429"]:
                            return 429, {}, {}, "HTTP 429"
                        if "expired-" in auth or (("cl-a-gen" in auth or "new-cl-at" in auth) and claude_profile_state["alice_family_revoked"]):
                            return 401, {}, {}, "HTTP 401"
                        return 200, {"five_hour": {"utilization_precise": 20.0, "resets_at": "2026-12-14T00:00:00Z"}}, {}, ""
                    if url == native_mod.CLAUDE_OAUTH_TOKEN_URL:
                        body_d = json.loads(body_bytes.decode("utf-8")) if body_bytes else {}
                        rt_in = str(body_d.get("refresh_token") or "")
                        oauth_rotate_hits.append(rt_in)
                        if "gen1" in rt_in:
                            # 模拟服务端 refresh_token_reused 检测：一旦先重放已被消耗的旧 gen1，整条令牌链（含恢复区 gen4）立即连坐吊销！
                            claude_profile_state["alice_family_revoked"] = True
                            return 400, {"error": "invalid_grant"}, {}, "HTTP 400"
                        if "rt-cl-a-exp-rec" in rt_in:
                            return 200, {"access_token": "valid-cl-a-gen6-rot", "refresh_token": "rt-cl-a-gen6-rot", "expires_in": 28800}, {}, ""
                        if "rt-cl-a-429-rec" in rt_in:
                            return 200, {"access_token": "valid-cl-a-gen7-429ok", "refresh_token": "rt-cl-a-gen7-429ok", "expires_in": 28800}, {}, ""
                        return 200, {"access_token": "new-cl-at", "refresh_token": "new-cl-rt", "expires_in": 28800}, {}, ""
                    if url == native_mod.CODEX_WHAM_USAGE_URL:
                        for k_at, rem_v in codex_quotas_by_at.items():
                            if k_at in auth:
                                return 200, {
                                    "plan_type": "plus",
                                    "rate_limit": {"primary_window": {"used_percent": 100.0 - rem_v, "limit_window_seconds": 18000}},
                                }, {}, ""
                        return 401, {"error": {"code": "token_expired"}}, {}, "HTTP 401"
                    if url == native_mod.COPILOT_INTERNAL_USER_URL:
                        if "gho_real_github_com_tok" in auth:
                            return 200, {
                                "login": "gh-user",
                                "copilot_plan": "individual_pro",
                                "quota_snapshots": {"premium_interactions": {"percent_remaining": 90.0, "has_quota": True}},
                            }, {}, ""
                        return 401, {}, {}, "HTTP 401"
                    return 500, {}, {}, "unexpected"

                def _kc_del_stub(svc_n: str, acc_n: str = "") -> None:
                    for k_del in [k_d for k_d in kc_mem if k_d[0] == svc_n and (not acc_n or k_d[1] == acc_n)]:
                        kc_mem.pop(k_del, None)

                with (
                    mock.patch.object(native_mod, "_read_keychain_secret", side_effect=_kc_read_stub),
                    mock.patch.object(native_mod, "_write_keychain_secret", side_effect=_kc_write_stub),
                    mock.patch.object(native_mod, "_delete_keychain_secret", side_effect=_kc_del_stub),
                    mock.patch.object(native_mod, "_find_keychain_item_status", side_effect=_kc_status_stub),
                    mock.patch.object(native_mod, "_secure_https_json", side_effect=_https_stub),
                    mock.patch.object(native_mod, "CODEX_AUTH_FILE", tmp_path / "no_live_codex.json"),
                    mock.patch.object(engine, "list_live_processes_checked", return_value=(True, [])),
                    mock.patch.object(engine, "list_live_processes", return_value=[]),
                ):
                    np = native_mod.NativeProvider()

                    # (a) Opus P0-1：混合池下「录入当前已登录号」(token_origin=captured_live, standalone_active_users 为空) 后台巡检严禁轮换 RT！
                    cap_svc = native_mod._slot_keychain_service("live_cap@claude.ai", "claude")
                    kc_mem[(cap_svc, "live_cap@claude.ai")] = json.dumps({
                        "claudeAiOauth": {"accessToken": "expired-cap-at", "refreshToken": "rt-captured-live"}
                    })
                    magpie_shared_svc = native_mod._slot_keychain_service("shared_mp@claude.ai", "claude")
                    kc_mem[(magpie_shared_svc, "shared_mp@claude.ai")] = json.dumps({
                        "claudeAiOauth": {"accessToken": "expired-mp-at", "refreshToken": "rt-magpie-shared"}
                    })
                    iso_svc = native_mod._slot_keychain_service("iso@claude.ai", "claude")
                    kc_mem[(iso_svc, "iso@claude.ai")] = json.dumps({
                        "claudeAiOauth": {"accessToken": "expired-iso-at", "refreshToken": "rt-isolated-ok"}
                    })
                    ui_config.update_ui_config_atomic(
                        lambda c: (
                            c.__setitem__("standalone_slots", [
                                {"user": "live_cap@claude.ai", "cli_agent": "claude", "has_keychain_slot": True, "token_origin": "captured_live"},
                                {"user": "shared_mp@claude.ai", "cli_agent": "claude", "has_keychain_slot": True, "token_origin": "captured_live"},
                                {"user": "iso@claude.ai", "cli_agent": "claude", "has_keychain_slot": True, "token_origin": "isolated_oauth"},
                            ]),
                            c.__setitem__("standalone_active_users", {}),
                        )
                    )
                    np.refresh_quota("claude", "live_cap@claude.ai", is_background=True, also_in_magpie=False)
                    self.assertNotIn("rt-captured-live", oauth_rotate_hits, "混合池未切离的录入当前号后台巡检严禁抢跑轮换 RT")

                    # P1-06：非激活但与 Magpie 共管（also_in_magpie=True 且非 isolated_oauth）严禁轮换 RT
                    ui_config.update_ui_config_atomic(lambda c: c["standalone_active_users"].__setitem__("claude", "other_act@claude.ai"))
                    np.refresh_quota("claude", "shared_mp@claude.ai", is_background=False, also_in_magpie=True)
                    self.assertNotIn("rt-magpie-shared", oauth_rotate_hits, "Magpie 共管槽位严禁本地抢跑轮换 RT")

                    # P1-02：OAuth 轮换成功但 Keychain 写回失败时，必须返回 False（绝不伪报成功）
                    kc_status_mode["fail_slot_write"] = True
                    ok_fail_wb, msg_fail_wb = np.refresh_quota("claude", "iso@claude.ai", is_background=False, also_in_magpie=True)
                    self.assertFalse(ok_fail_wb, "新令牌写回 Keychain 失败时严禁返回 True")
                    self.assertIn("Keychain", msg_fail_wb)
                    kc_status_mode["fail_slot_write"] = False

                    # P1-08：本机已有 Claude Keychain 但读取失败时，_write_live_credential 必须 fail-closed 中止以保护 mcpOAuth
                    kc_mem[(native_mod.CLAUDE_KEYCHAIN_SERVICE, "macgpt")] = json.dumps({
                        "claudeAiOauth": {"accessToken": "old"},
                        "mcpOAuth": {"important-mcp": {"token": "preserve-me"}},
                    })
                    kc_status_mode["claude_live"] = "read_fail"
                    ok_w_cl, err_w_cl = native_mod._write_live_credential(
                        "claude",
                        json.dumps({"claudeAiOauth": {"accessToken": "new"}}),
                    )
                    self.assertFalse(ok_w_cl, err_w_cl)
                    self.assertIn("preserve-me", kc_mem[(native_mod.CLAUDE_KEYCHAIN_SERVICE, "macgpt")])
                    kc_status_mode["claude_live"] = "normal"

                    # P1-09：hosts.yml 含企业私有 GitHub 主机时仅提取 github.com 令牌，且手填用户名 + ghp_ 同样拦截
                    fake_home = tmp_path / "fake_gh_home"
                    gh_dir = fake_home / ".config" / "gh"
                    gh_dir.mkdir(parents=True, exist_ok=True)
                    (gh_dir / "hosts.yml").write_text(
                        "ghe.corp.internal:\n"
                        "    oauth_token: gho_enterprise_private_do_not_leak\n"
                        "github.com:\n"
                        "    oauth_token: gho_real_github_com_tok\n",
                        encoding="utf-8",
                    )
                    with mock.patch.object(Path, "home", return_value=fake_home):
                        ok_disc, disc_tok = native_mod._discover_local_copilot_token(interactive_user_action=False)
                        self.assertTrue(ok_disc)
                        self.assertEqual(disc_tok, "gho_real_github_com_tok", "严禁误读 GitHub Enterprise 主机令牌")

                    with mock.patch.object(native_mod, "_read_live_credential", return_value=(True, "ghp_classicBypassAttempt123")):
                        ok_ghp_cap, err_ghp_cap, _ = np.save_current_slot(
                            user="manual-user",
                            agent="copilot",
                            capture_keychain=True,
                        )
                        self.assertFalse(ok_ghp_cap)
                        self.assertIn("ghp_", err_ghp_cap)

                    # P1-07 / Opus P1-5：(1) 5 个陈旧候选全部复核失败时必须返回 502 中止，绝不穿透切入第 4 个失败账号！
                    svc = server.AgyKeepStateService(preferred_provider="native")
                    stale_ts = time.time() - 7200.0
                    five_dead_slots = []
                    for idx_d in range(5):
                        u_d = f"dead{idx_d}@openai.com"
                        kc_mem[(native_mod._slot_keychain_service(u_d, "codex"), u_d)] = json.dumps({
                            "tokens": {"access_token": "expired-dead", "account_id": f"aid-{idx_d}"}
                        })
                        five_dead_slots.append({
                            "user": u_d,
                            "cli_agent": "codex",
                            "has_keychain_slot": True,
                            "cached_windows": [{"name": "5 hours", "remaining": 95.0 - idx_d}],
                            "updated_at": stale_ts,
                        })
                    ui_config.update_ui_config_atomic(
                        lambda c: (
                            c.__setitem__("standalone_slots", five_dead_slots),
                            c.__setitem__("standalone_active_users", {"codex": "active0@openai.com"}),
                        )
                    )
                    c_all_fail, r_all_fail = svc.switch_account(auto_best=True, agent="codex")
                    self.assertEqual(c_all_fail, 502, f"全部陈旧候选复核失败必须 502 中止，不得穿透切号: {r_all_fail}")

                    # P1-07 / Opus P1-5：(2) 候选 A (旧 99% -> 实测 25%) 复核后被陈旧候选 B (旧 90% -> 实测 0%) 反超，必须继续复核 B 并最终切入 A！
                    for u_c, at_c, cached_rem in (("cand1@openai.com", "at-cand-1", 99.0), ("cand2@openai.com", "at-cand-2", 90.0)):
                        kc_mem[(native_mod._slot_keychain_service(u_c, "codex"), u_c)] = json.dumps({
                            "tokens": {"access_token": at_c, "account_id": f"aid-{u_c}"}
                        })
                    ui_config.update_ui_config_atomic(
                        lambda c: (
                            c.__setitem__("standalone_slots", [
                                {"user": "act@openai.com", "cli_agent": "codex", "has_keychain_slot": True, "cached_windows": [{"name": "5 hours", "remaining": 2.0}], "updated_at": time.time()},
                                {"user": "cand1@openai.com", "cli_agent": "codex", "has_keychain_slot": True, "cached_windows": [{"name": "5 hours", "remaining": 99.0}], "updated_at": stale_ts},
                                {"user": "cand2@openai.com", "cli_agent": "codex", "has_keychain_slot": True, "cached_windows": [{"name": "5 hours", "remaining": 90.0}], "updated_at": stale_ts},
                            ]),
                            c.__setitem__("standalone_active_users", {"codex": "act@openai.com"}),
                        )
                    )
                    c_repick, r_repick = svc.switch_account(auto_best=True, agent="codex")
                    self.assertEqual(c_repick, 200, r_repick)
                    self.assertEqual(r_repick["target"], "cand1@openai.com", "重新排序选出的陈旧榜首 cand2 实测 0% 后必须被剔除，最终切入已实测 25% 的 cand1")

                    # Round-3 专项加固回归：
                    # (A) _is_github_dot_com_host 精确域名白名单校验（拒绝 evil-github.com 与 GHE 子域）
                    self.assertTrue(native_mod._is_github_dot_com_host("github.com"))
                    self.assertTrue(native_mod._is_github_dot_com_host("https://github.com/login"))
                    self.assertTrue(native_mod._is_github_dot_com_host("github.com:oauth_token"))
                    self.assertFalse(native_mod._is_github_dot_com_host("evil-github.com"))
                    self.assertFalse(native_mod._is_github_dot_com_host("github.com.corp.internal"))
                    self.assertFalse(native_mod._is_github_dot_com_host("https://ghe.github.com"))

                    # (B) _is_same_codex_account_identity：同 Team account_id 不同成员严禁串号；同邮箱 Personal vs Team 不同空间严禁串号
                    import base64 as _b64

                    def _mk_jwt(payload_d: dict) -> str:
                        h = _b64.urlsafe_b64encode(b'{"alg":"none"}').decode().rstrip("=")
                        p = _b64.urlsafe_b64encode(json.dumps(payload_d).encode()).decode().rstrip("=")
                        return f"{h}.{p}.sig"

                    team_member_a = json.dumps({
                        "tokens": {
                            "account_id": "org-shared-team",
                            "refresh_token": "rt-member-a",
                            "id_token": _mk_jwt({"email": "alice@team.com", "sub": "uid-alice"}),
                        }
                    })
                    team_member_b = json.dumps({
                        "tokens": {
                            "account_id": "org-shared-team",
                            "refresh_token": "rt-member-b",
                            "id_token": _mk_jwt({"email": "bob@team.com", "sub": "uid-bob"}),
                        }
                    })
                    alice_personal = json.dumps({
                        "tokens": {
                            "account_id": "personal-alice",
                            "refresh_token": "rt-alice-personal",
                            "id_token": _mk_jwt({"email": "alice@team.com", "sub": "uid-alice"}),
                        }
                    })
                    alice_team_rotated = json.dumps({
                        "tokens": {
                            "account_id": "org-shared-team",
                            "refresh_token": "rt-member-a-rotated-by-cli",
                            "access_token": "at-rotated-by-cli",
                            "id_token": _mk_jwt({"email": "alice@team.com", "sub": "uid-alice"}),
                        }
                    })
                    self.assertFalse(
                        native_mod._is_same_codex_account_identity(team_member_a, team_member_b),
                        "共享同一 Team account_id 的不同成员绝不可误判为同一账号",
                    )
                    self.assertFalse(
                        native_mod._is_same_codex_account_identity(team_member_a, alice_personal),
                        "同一邮箱的 Team 与 Personal 不同工作空间绝不可误判为同一槽位",
                    )
                    self.assertTrue(
                        native_mod._is_same_codex_account_identity(alice_team_rotated, team_member_a),
                        "同一用户在同空间内由 CLI 续期后的新令牌必须识别为同源",
                    )

                    # (C) switch_account 切出槽位凭据已由 CLI 续期但写回 Keychain 失败时，必须 fail-closed 中止切号以防覆盖丢失唯一新令牌（Codex P0-03）
                    live_cx_file = tmp_path / "live_codex_fail_closed.json"
                    live_cx_file.write_text(alice_team_rotated, encoding="utf-8")
                    kc_mem[(native_mod._slot_keychain_service("alice@team.com", "codex"), "alice@team.com")] = team_member_a
                    kc_mem[(native_mod._slot_keychain_service("bob@team.com", "codex"), "bob@team.com")] = team_member_b
                    ui_config.update_ui_config_atomic(
                        lambda c: (
                            c.__setitem__("standalone_slots", [
                                {"user": "alice@team.com", "cli_agent": "codex", "has_keychain_slot": True},
                                {"user": "bob@team.com", "cli_agent": "codex", "has_keychain_slot": True},
                            ]),
                            c.__setitem__("standalone_active_users", {"codex": "alice@team.com"}),
                        )
                    )
                    with mock.patch.object(native_mod, "CODEX_AUTH_FILE", live_cx_file):
                        kc_status_mode["fail_slot_write"] = True
                        ok_sw_fc, err_sw_fc = np.switch_account("bob@team.com", agent="codex")
                        self.assertFalse(ok_sw_fc, "原账号新令牌回写槽位失败时必须 fail-closed 中止切号")
                        self.assertIn("中止切号", err_sw_fc)
                        self.assertEqual(
                            live_cx_file.read_text(encoding="utf-8"),
                            alice_team_rotated,
                            "中止切号时严禁覆盖本机当前唯一有效的新续期令牌文件",
                        )
                        kc_status_mode["fail_slot_write"] = False
                        ok_sw_ok, _ = np.switch_account("bob@team.com", agent="codex")
                        self.assertTrue(ok_sw_ok)
                        self.assertEqual(
                            kc_mem[(native_mod._slot_keychain_service("alice@team.com", "codex"), "alice@team.com")],
                            alice_team_rotated,
                            "Keychain 恢复正常后切号必须先将最新续期凭据无损写回原槽位",
                        )

                    # (D) _DEFAULT_LIVE_QUOTA_CACHE 跨账号失败隔离（P1-11）：外部切换未入槽账号且新账号查额失败后，绝不残留旧账号 90% 额度
                    ui_config.update_ui_config_atomic(
                        lambda c: (
                            c.__setitem__("standalone_slots", []),
                            c.__setitem__("standalone_active_users", {}),
                        )
                    )
                    NativeProvider_cls = native_mod.NativeProvider
                    with NativeProvider_cls._DEFAULT_QUOTA_LOCK:
                        NativeProvider_cls._DEFAULT_LIVE_QUOTA_CACHE.clear()
                    with mock.patch.object(native_mod, "_read_live_credential", return_value=(True, "gho_real_github_com_tok")):
                        ok_def1, _ = np.refresh_quota("copilot")
                        self.assertTrue(ok_def1)
                    with (
                        mock.patch.object(native_mod, "_read_live_credential", return_value=(True, "gho_expired_second_account")),
                        mock.patch.object(NativeProvider_cls, "_has_live_login_non_interactive", return_value=True),
                    ):
                        ok_def2, _ = np.refresh_quota("copilot")
                        self.assertFalse(ok_def2)
                        listed_def = np.list_accounts("copilot", query_usage=False, passive=True)
                        self.assertEqual(len(listed_def), 1)
                        self.assertEqual(listed_def[0]["windows"], [], "外部切换新账号查额失败后严禁继承上一个账号的 90% 缓存额度")
                        self.assertTrue(listed_def[0]["lapsed"])

                    # (E) Opus P1-A + P2-2：官方 Claude CLI 后台自动续期旋转令牌（Gen-1 -> Gen-2 -> Gen-3）后：
                    # 1) 激活槽位刷新必须通过 /api/oauth/profile 识别同源 Gen-2，成功查额并回写槽位（绝不因旧 Gen-1 令牌报 401）；
                    # 2) 切到账号 B 时必须将本机最新 Gen-3 同步写回 A 的槽位（绝不丢失唯一有效新令牌）；
                    # 3) 离线切号无法核验 profile 时必须先备份至恢复区 `agy-keep.recovery.claude.*`，后续联网刷新旧令牌 401 时自动从恢复区找回晋升！
                    cl_a_gen1_expired = json.dumps({"claudeAiOauth": {"accessToken": "expired-cl-a-gen1", "refreshToken": "rt-cl-a-gen1"}})
                    cl_a_gen2_live = json.dumps({
                        "claudeAiOauth": {"accessToken": "valid-cl-a-gen2", "refreshToken": "rt-cl-a-gen2"},
                        "mcpOAuth": {"cn-mcp": {"label": "中文插件保留"}},
                    })
                    cl_a_gen3_live = json.dumps({"claudeAiOauth": {"accessToken": "valid-cl-a-gen3", "refreshToken": "rt-cl-a-gen3"}})
                    cl_a_gen4_offline = json.dumps({"claudeAiOauth": {"accessToken": "valid-cl-a-gen4", "refreshToken": "rt-cl-a-gen4"}})
                    cl_b_gen1 = json.dumps({"claudeAiOauth": {"accessToken": "valid-cl-b-gen1", "refreshToken": "rt-cl-b-gen1"}})

                    svc_cl_a = native_mod._slot_keychain_service("alice@claude.ai", "claude")
                    svc_cl_b = native_mod._slot_keychain_service("bob@claude.ai", "claude")
                    kc_mem[(svc_cl_a, "alice@claude.ai")] = cl_a_gen1_expired
                    kc_mem[(svc_cl_b, "bob@claude.ai")] = cl_b_gen1
                    kc_mem[(native_mod.CLAUDE_KEYCHAIN_SERVICE, "macgpt")] = cl_a_gen2_live
                    ui_config.update_ui_config_atomic(
                        lambda c: (
                            c.__setitem__("standalone_slots", [
                                {
                                    "user": "alice@claude.ai",
                                    "cli_agent": "claude",
                                    "has_keychain_slot": True,
                                    "token_origin": "captured_live",
                                    "claude_account_uuid": "uuid-claude-alice",
                                    "claude_org_uuid": "org-claude-alice",
                                },
                                {
                                    "user": "bob@claude.ai",
                                    "cli_agent": "claude",
                                    "has_keychain_slot": True,
                                    "token_origin": "captured_live",
                                    "claude_account_uuid": "uuid-claude-bob",
                                    "claude_org_uuid": "org-claude-bob",
                                },
                            ]),
                            c.__setitem__("standalone_active_users", {"claude": "alice@claude.ai"}),
                        )
                    )
                    # 1) 激活状态下 CLI 已旋转到 Gen-2、槽位仍是过期的 Gen-1：刷新必须成功并把剥离 mcpOAuth 后的 Gen-2 写回槽位
                    ok_cl_ref, msg_cl_ref = np.refresh_quota("claude", "alice@claude.ai", is_background=False)
                    self.assertTrue(ok_cl_ref, msg_cl_ref)
                    self.assertIn("rt-cl-a-gen2", kc_mem[(svc_cl_a, "alice@claude.ai")])
                    self.assertNotIn("mcpOAuth", kc_mem[(svc_cl_a, "alice@claude.ai")])

                    # 2) CLI 再次旋转到 Gen-3 后切到 bob：alice 槽位必须拿到 Gen-3，且写入本机 Claude Keychain 时中文 MCP 转为纯 ASCII JSON（ensure_ascii=True）
                    kc_mem[(native_mod.CLAUDE_KEYCHAIN_SERVICE, "macgpt")] = json.dumps({
                        "claudeAiOauth": {"accessToken": "valid-cl-a-gen3", "refreshToken": "rt-cl-a-gen3"},
                        "mcpOAuth": {"cn-mcp": {"label": "中文插件保留"}},
                    }, ensure_ascii=False)
                    ok_sw_cl, msg_sw_cl = np.switch_account("bob@claude.ai", agent="claude")
                    self.assertTrue(ok_sw_cl, msg_sw_cl)
                    self.assertIn("rt-cl-a-gen3", kc_mem[(svc_cl_a, "alice@claude.ai")], "切出 Claude 时必须通过 profile UUID 核验把第 3 代新令牌写回原槽位")
                    live_merged_cl = kc_mem[(native_mod.CLAUDE_KEYCHAIN_SERVICE, "macgpt")]
                    self.assertTrue(all(ord(ch) < 128 for ch in live_merged_cl), "合并写入 Claude Code-credentials 必须使用 ensure_ascii=True 防 -X 长度翻倍（Opus P1-B）")
                    self.assertEqual(json.loads(live_merged_cl)["mcpOAuth"]["cn-mcp"]["label"], "中文插件保留")

                    # 3) 切回 alice，模拟 CLI 旋转到 Gen-4（旧 Gen-3 作废），然后在离线状态下切到 bob -> Gen-4 进入恢复区，随后联网刷新 alice 自动从恢复区晋升找回！
                    self.assertTrue(np.switch_account("alice@claude.ai", agent="claude")[0])
                    kc_mem[(svc_cl_a, "alice@claude.ai")] = cl_a_gen1_expired  # 模拟槽位内旧令牌已作废
                    kc_mem[(native_mod.CLAUDE_KEYCHAIN_SERVICE, "macgpt")] = cl_a_gen4_offline
                    claude_profile_state["offline"] = True
                    ok_sw_off, msg_sw_off = np.switch_account("bob@claude.ai", agent="claude")
                    self.assertTrue(ok_sw_off, msg_sw_off)
                    rec_cl_a_svc = native_mod._recovery_keychain_service("claude", "alice@claude.ai")
                    self.assertIn("rt-cl-a-gen4", kc_mem.get((rec_cl_a_svc, "alice@claude.ai"), ""), "离线切出未知新令牌必须暂存至恢复区")
                    claude_profile_state["offline"] = False
                    oauth_rotate_hits.clear()
                    ok_rec_prom, msg_rec_prom = np.refresh_quota("claude", "alice@claude.ai", is_background=False)
                    self.assertTrue(ok_rec_prom, f"恢复区存在新令牌时必须优先使用恢复区而绝不先重放旧 gen1 RT 导致令牌链连坐作废: {msg_rec_prom}")
                    self.assertNotIn("rt-cl-a-gen1", oauth_rotate_hits, "严禁在读取恢复区前先拿已作废旧 RT 请求续期接口")
                    self.assertFalse(claude_profile_state["alice_family_revoked"])
                    self.assertIn("rt-cl-a-gen4", kc_mem[(svc_cl_a, "alice@claude.ai")])

                    # 4) Round-5 新 P1 回归：配置激活号是 bob，用户在外部 claude /login 切回 alice（甚至 alice 是 isolated_oauth）：
                    # 前台刷新非激活槽位 alice 绝不可把本机活跃 RT 写入 alice 槽位，且随后后台巡检通过 .claude.json 识别本机正是 alice 后严禁调用续期接口！
                    kc_mem[(svc_cl_a, "alice@claude.ai")] = json.dumps({"claudeAiOauth": {"accessToken": "expired-cl-a-slot-old", "refreshToken": "rt-cl-a-slot-old"}})
                    kc_mem[(native_mod.CLAUDE_KEYCHAIN_SERVICE, "macgpt")] = json.dumps({"claudeAiOauth": {"accessToken": "expired-cl-a-gen5-live", "refreshToken": "rt-cl-a-gen5-live"}})
                    fake_claude_cfg = tmp_path / "fake_claude_dot.json"
                    fake_claude_cfg.write_text(
                        json.dumps({"oauthAccount": {"emailAddress": "alice@claude.ai", "accountUuid": "uuid-claude-alice", "organizationUuid": "org-claude-alice"}}),
                        encoding="utf-8",
                    )
                    ui_config.update_ui_config_atomic(
                        lambda c: (
                            [
                                s.__setitem__("token_origin", "isolated_oauth")
                                for s in c["standalone_slots"]
                                if s.get("cli_agent") == "claude" and s.get("user") == "alice@claude.ai"
                            ],
                            c.__setitem__("standalone_active_users", {"claude": "bob@claude.ai"}),
                        )
                    )
                    with mock.patch.object(native_mod, "CLAUDE_LOCAL_CONFIG_FILE", fake_claude_cfg):
                        oauth_rotate_hits.clear()
                        # 先用有效本机令牌验证前台只读查额不覆盖非激活槽位
                        kc_mem[(native_mod.CLAUDE_KEYCHAIN_SERVICE, "macgpt")] = json.dumps({"claudeAiOauth": {"accessToken": "valid-cl-a-gen5-live", "refreshToken": "rt-cl-a-gen5-live"}})
                        ok_fg_na, _ = np.refresh_quota("claude", "alice@claude.ai", is_background=False)
                        self.assertTrue(ok_fg_na)
                        self.assertNotIn("rt-cl-a-gen5-live", kc_mem[(svc_cl_a, "alice@claude.ai")], "非当前配置激活槽位前台借用本机令牌查额时不得把活跃 RT 写进非激活槽位")
                        # 接着后台巡检刷新 alice（此时槽位内是 expired-cl-a-slot-old，但 .claude.json 表明本机正是 alice）：严禁轮换 RT，且返回 [BUSY] 静默跳过！
                        ok_bg_na, msg_bg_na = np.refresh_quota("claude", "alice@claude.ai", is_background=True)
                        self.assertFalse(ok_bg_na)
                        self.assertTrue(msg_bg_na.startswith("[BUSY]"), msg_bg_na)
                        self.assertEqual(oauth_rotate_hits, [], "本机当前登录正是该 Claude 账号时后台巡检严禁触发任何 OAuth RT 续期")

                    # 5) Round-6 P1-1 & P1-2 收敛验证（_resolve_slot_secret_with_recovery）：
                    # (5a) 恢复区条目的 8h accessToken 已过期（profile 返回 401），槽位仍是旧 gen1：必须先续期恢复区再用新 AT 核验晋升，绝不重放旧 gen1！
                    kc_mem[(native_mod.CLAUDE_KEYCHAIN_SERVICE, "macgpt")] = cl_b_gen1
                    kc_mem[(svc_cl_a, "alice@claude.ai")] = cl_a_gen1_expired
                    kc_mem[(rec_cl_a_svc, "alice@claude.ai")] = json.dumps({
                        "claudeAiOauth": {"accessToken": "expired-cl-a-gen-rec", "refreshToken": "rt-cl-a-exp-rec"}
                    })
                    oauth_rotate_hits.clear()
                    ok_exp_rec, msg_exp_rec = np.refresh_quota("claude", "alice@claude.ai", is_background=False)
                    self.assertTrue(ok_exp_rec, msg_exp_rec)
                    self.assertEqual(oauth_rotate_hits, ["rt-cl-a-exp-rec"], "恢复区 AT 过期时必须仅续期恢复区 RT，严禁重放旧 gen1")
                    self.assertFalse(claude_profile_state["alice_family_revoked"])
                    self.assertIn("rt-cl-a-gen6-rot", kc_mem[(svc_cl_a, "alice@claude.ai")])

                    # (5b) 恢复区令牌续期成功拿到 gen7，但随后 usage 接口遭遇 429 限流：唯一有效新令牌 gen7 必须 100% 落盘保留，且绝不回退重放旧 gen1！
                    kc_mem[(svc_cl_a, "alice@claude.ai")] = cl_a_gen1_expired
                    kc_mem[(rec_cl_a_svc, "alice@claude.ai")] = json.dumps({
                        "claudeAiOauth": {"accessToken": "expired-cl-a-gen-429", "refreshToken": "rt-cl-a-429-rec"}
                    })
                    oauth_rotate_hits.clear()
                    claude_profile_state["usage_429"] = True
                    try:
                        ok_429_rec, msg_429_rec = np.refresh_quota("claude", "alice@claude.ai", is_background=False)
                        self.assertFalse(ok_429_rec)
                        self.assertIn("[RATE_LIMITED]", msg_429_rec)
                        self.assertEqual(oauth_rotate_hits, ["rt-cl-a-429-rec"])
                        self.assertFalse(claude_profile_state["alice_family_revoked"])
                        self.assertIn("rt-cl-a-gen7-429ok", kc_mem[(svc_cl_a, "alice@claude.ai")], "usage 429 失败时刚续期出的唯一新令牌绝不可丢失")
                    finally:
                        claude_profile_state["usage_429"] = False

                    # (5c) P1-2：离线切出 A->B 后不经过刷新直接尝试切回 A：仍在离线时必须中止切号防写入旧 gen1；恢复联网后直接切回 A 必须把恢复区新令牌写进本机！
                    kc_mem[(svc_cl_a, "alice@claude.ai")] = cl_a_gen1_expired
                    kc_mem[(rec_cl_a_svc, "alice@claude.ai")] = json.dumps({
                        "claudeAiOauth": {"accessToken": "valid-cl-a-gen8-direct-sw", "refreshToken": "rt-cl-a-gen8-direct-sw"}
                    })
                    claude_profile_state["offline"] = True
                    ok_sw_still_off, msg_sw_still_off = np.switch_account("alice@claude.ai", agent="claude")
                    self.assertFalse(ok_sw_still_off, "恢复区待核验令牌在离线状态下严禁绕过直接写入旧 gen1")
                    self.assertIn("恢复区", msg_sw_still_off)
                    self.assertNotIn("cl-a-gen1", kc_mem[(native_mod.CLAUDE_KEYCHAIN_SERVICE, "macgpt")])

                    claude_profile_state["offline"] = False
                    ok_sw_back, msg_sw_back = np.switch_account("alice@claude.ai", agent="claude")
                    self.assertTrue(ok_sw_back, msg_sw_back)
                    self.assertIn("rt-cl-a-gen8-direct-sw", kc_mem[(native_mod.CLAUDE_KEYCHAIN_SERVICE, "macgpt")], "联网直接切回时必须优先晋升并写入恢复区最新令牌")
                    self.assertIn("rt-cl-a-gen8-direct-sw", kc_mem[(svc_cl_a, "alice@claude.ai")])
                    self.assertNotIn((rec_cl_a_svc, "alice@claude.ai"), kc_mem)
            finally:
                restore()

    def test_auto_refresh_and_staggered_refresh_live_visibility_regressions(self) -> None:
        """自动刷新与错峰刷新「已执行刷新但界面仍显示旧用量数据」全链路实锤修复回归测试：
        1) Claude/AGY 在 10 分钟被动列表节流窗口内或 _cached_accounts_by_agent 尚未重拉时，单账号刷新写入 quota_cache.json 后，
           GET /api/status（带旧 ETag）必须立即破坏 304 缓存并 0ms 实时合并返回最新用量与最新 quota_read_at（复现 02:50:54 仍回显 02:19:54 缺陷）；
        2) _trigger_accounts_refresh_async 并发执行期间发生 _invalidate_accounts_cache 时，_accounts_refresh_pending 必须补跑一轮绝不丢包；
        3) 账号被设为「停用（enabled=False，不参与自动切号）」时，_maybe_auto_refresh_quota 仍必须按低优先级执行到点重置与周期刷额，绝不永久冻结；
        4) 独立后台心跳 _run_auto_quota_tick 在无任何前端聚焦请求时仍按 _last_ui_agent 准时驱动自动错峰刷新；
        5) Magpie 单账号刷新返回多张卡片含其他无关过期账号错误时，不得误判目标健康账号刷新失败或打入退避；
        6) 混合池「刷新全部」（start_staggered_refresh）完成后，Magpie 账号与本地独立槽位的最新用量均立即可见。
        """
        from unittest import mock
        from core.providers import magpie as magpie_mod
        from core.providers import native as native_mod

        with tempfile.TemporaryDirectory() as tmp:
            restore = self._with_temp_state(tmp)
            magpie_mod.reset_magpie_runtime_guards_for_tests()
            try:
                with magpie_mod._FRESH_QUOTA_LOCK:
                    magpie_mod._FRESH_QUOTA_CACHE.clear()
                    magpie_mod._FRESH_QUOTA_LOADED_PATH = None

                # 1 & 5. Magpie 单账号刷新：多卡含无关过期号不误报失败，且在 Claude 10m 被动缓存期内 /api/status 带旧 ETag 立即返回新额度
                old_iso = "2026-12-14T02:19:54+08:00"
                new_iso = "2026-12-14T02:50:54+08:00"
                stale_claude_card = {
                    "agent": "claude",
                    "user": "ray@icloud.com",
                    "active": False,
                    "on": True,
                    "readAt": old_iso,
                    "windows": [{"name": "5 hours", "remaining": 91.0}],
                }
                magpie_mod._record_list_success("claude", [dict(stale_claude_card)])

                def _fake_pgrp(cmd: list[str], **kw):
                    if cmd[1:3] == ["quota", "refresh"] and "claude" in cmd:
                        return subprocess.CompletedProcess(
                            cmd,
                            0,
                            json.dumps([
                                {
                                    "agent": "claude",
                                    "user": "Ray@icloud.com",  # 顺带验证大小写无关合并
                                    "readAt": new_iso,
                                    "windows": [{"name": "5 hours", "remaining": 42.0}],
                                }
                            ]),
                            "",
                        )
                    if cmd[1:3] == ["quota", "refresh"] and "codex" in cmd:
                        # 模拟返回全量卡片，其中另一个无关账号 expired@live.cn 登录已过期
                        return subprocess.CompletedProcess(
                            cmd,
                            0,
                            json.dumps([
                                {
                                    "agent": "codex",
                                    "user": "healthy@gmail.com",
                                    "windows": [{"name": "5 hours", "remaining": 51.0}],  # 无 readAt 时自动补当前时间
                                },
                                {
                                    "agent": "codex",
                                    "user": "expired@live.cn",
                                    "windows": [],
                                    "error": "expired@live.cn's sign-in has expired",
                                    "lapsed": "expired",
                                },
                            ]),
                            "",
                        )
                    if cmd[1] == "accounts" and "agy-cli" in cmd:
                        return subprocess.CompletedProcess(
                            cmd,
                            0,
                            json.dumps([
                                {
                                    "agent": "plugin:agy-cli",
                                    "user": "mp_active@gmail.com",
                                    "active": True,
                                    "on": True,
                                    "readAt": "2026-12-13T10:00:00+08:00",
                                    "windows": [{"name": "Gemini · 7 days", "remaining": 30.0}],
                                }
                            ]),
                            "",
                        )
                    return subprocess.CompletedProcess(cmd, 0, json.dumps([stale_claude_card]), "")

                with (
                    mock.patch.object(magpie_mod, "resolve_magpie_binary", return_value="/tmp/fake-magpie"),
                    mock.patch.object(magpie_mod, "_run_cmd_in_pgrp", side_effect=_fake_pgrp),
                    mock.patch.object(
                        magpie_mod,
                        "inspect_or_reap_claude_usage_probes",
                        return_value={"active": [], "killed": [], "snapshots": set(), "scan_failed": False},
                    ),
                    mock.patch.object(engine, "list_live_processes_checked", return_value=(True, [])),
                    mock.patch.object(engine, "list_live_processes", return_value=[]),
                ):
                    mp = magpie_mod.MagpieProvider()
                    # 验证 (5)：无关过期号绝不污染目标健康账号单刷结果
                    ok_cx, msg_cx = mp.refresh_quota("codex", "healthy@gmail.com")
                    self.assertTrue(ok_cx, f"其他无关过期账号不得导致目标健康账号刷新报错: {msg_cx}")
                    cx_item = {"user": "healthy@gmail.com", "readAt": "2026-12-12T00:00:00+08:00", "windows": [{"name": "5 hours", "remaining": 99.0}]}
                    magpie_mod._merge_fresh_quota("codex", cx_item)
                    self.assertEqual(cx_item["windows"][0]["remaining"], 51.0, "缺省 readAt 的实时刷额卡片必须自动赋当前时间戳并成功覆盖旧缓存")

                    # 验证 (1)：服务已缓存旧的 02:19:54 数据且生成了旧 ETag；后台刷完 Claude 后带旧 ETag 请求必须返回 200 新数据（42.0% & 02:50:54）
                    svc = server.AgyKeepStateService(preferred_provider="magpie")
                    svc._cached_accounts_by_agent = {ag: [] for ag in ("agy", "codex", "claude", "copilot", "kimi", "deepseek")}
                    svc._cached_accounts_by_agent["claude"] = [dict(stale_claude_card)]
                    svc._cached_accounts_at = time.time()

                    st_code1, etag1, body1, _ = svc.get_status_response_cached(
                        req_agent="claude",
                        client_is_local=True,
                        if_none_match=None,
                        accept_gzip=False,
                    )
                    self.assertEqual(st_code1, 200)
                    self.assertEqual(json.loads(body1.decode("utf-8"))["accounts"][0]["windows"][0]["remaining"], 91.0)

                    ok_cl, _ = mp.refresh_quota("claude", "ray@icloud.com")
                    self.assertTrue(ok_cl)
                    svc._invalidate_accounts_cache(drop_data=False)

                    st_code2, etag2, body2, _ = svc.get_status_response_cached(
                        req_agent="claude",
                        client_is_local=True,
                        if_none_match=etag1,
                        accept_gzip=False,
                    )
                    self.assertEqual(st_code2, 200, "额度刷新后旧 ETag 必须立即失效，绝不可返回 304 旧画面")
                    self.assertNotEqual(etag1, etag2)
                    parsed2 = json.loads(body2.decode("utf-8"))
                    self.assertEqual(parsed2["accounts"][0]["windows"][0]["remaining"], 42.0)
                    self.assertEqual(parsed2["accounts"][0]["quota_read_at"], new_iso)

                    # 验证 (2)：_trigger_accounts_refresh_async 并发期间 _invalidate_accounts_cache 绝不丢包
                    sync_runs: list[int] = []
                    in_first_ev = threading.Event()
                    release_first_ev = threading.Event()

                    def _slow_then_fast_sync(expected_gen=None, **kw):
                        run_no = len(sync_runs) + 1
                        sync_runs.append(run_no)
                        if run_no == 1:
                            in_first_ev.set()
                            release_first_ev.wait(timeout=2.0)

                    with mock.patch.object(svc, "_refresh_accounts_sync", side_effect=_slow_then_fast_sync):
                        svc._trigger_accounts_refresh_async()
                        self.assertTrue(in_first_ev.wait(timeout=1.5))
                        svc._invalidate_accounts_cache(drop_data=False)
                        svc._trigger_accounts_refresh_async()
                        release_first_ev.set()
                        deadline_w = time.time() + 2.0
                        while time.time() < deadline_w and len(sync_runs) < 2:
                            time.sleep(0.03)
                        self.assertGreaterEqual(len(sync_runs), 2, "进行中的列表刷新遇到新失效信号时必须自动补跑一轮，杜绝丢更新")

                    # 验证 (3) & (4)：已停用备选（enabled=False）的本地/Magpie 账号在无前端聚焦时仍由 _run_auto_quota_tick 自动更新额度！
                    stale_epoch = time.time() - 7200.0
                    ui_config.update_ui_config_atomic(
                        lambda c: (
                            c["switch_policy"].__setitem__("quota_auto_refresh_minutes", 15),
                            c.__setitem__("standalone_slots", [
                                {
                                    "user": "disabled_backup@gmail.com",
                                    "cli_agent": "agy",
                                    "has_keychain_slot": True,
                                    "cached_windows": [{"name": "Gemini · 7 days", "remaining": 12.0}],
                                    "updated_at": stale_epoch,
                                }
                            ]),
                            c["account_meta"].__setitem__("disabled_backup@gmail.com", {"enabled": False}),
                        )
                    )
                    auto_refreshed_targets: list[tuple[str, str]] = []

                    def _mock_native_refresh(ag_in: str, u_in: str | None = None, **kw):
                        auto_refreshed_targets.append((ag_in, str(u_in or "")))
                        ui_config.update_ui_config_atomic(
                            lambda c: [
                                (
                                    s.__setitem__("cached_windows", [{"name": "Gemini · 7 days", "remaining": 88.0}]),
                                    s.__setitem__("updated_at", time.time()),
                                )
                                for s in c["standalone_slots"]
                                if s.get("user") == u_in
                            ]
                        )
                        return True, "ok"

                    svc._cached_accounts_by_agent = {ag: [] for ag in ("agy", "codex", "claude", "copilot", "kimi", "deepseek")}
                    svc._cached_accounts_at = time.time()
                    svc._cached_instances = []
                    svc._cached_procs_at = time.time()
                    svc._next_auto_quota_check_at = 0.0
                    svc._auto_quota_next_allowed_at = 0.0
                    svc._last_manual_refresh_at = 0.0
                    svc._last_ui_agent = "agy"

                    with mock.patch.object(server, "_call_native_refresh_quota", side_effect=_mock_native_refresh):
                        svc._run_auto_quota_tick()
                        deadline_ar = time.time() + 2.5
                        while time.time() < deadline_ar and (not auto_refreshed_targets or svc._auto_quota_running):
                            time.sleep(0.03)
                        self.assertEqual(auto_refreshed_targets, [("agy", "disabled_backup@gmail.com")], "停用备选（enabled=False）的账号仍需低优先级自动刷新面板额度")
                        st_after_auto = svc.get_status(agent="agy")
                        dis_acc = next(a for a in st_after_auto["accounts"] if a["user"] == "disabled_backup@gmail.com")
                        self.assertEqual(dis_acc["windows"][0]["remaining"], 88.0)

                        # 验证 (6)：start_staggered_refresh 混合池（Magpie + 本地槽位）刷完后两边最新额度立即可见
                        svc._cached_accounts_by_agent["agy"] = [
                            {
                                "agent": "plugin:agy-cli",
                                "user": "mp_active@gmail.com",
                                "active": True,
                                "on": True,
                                "readAt": "2026-12-13T10:00:00+08:00",
                                "windows": [{"name": "Gemini · 7 days", "remaining": 30.0}],
                            }
                        ]

                        def _mp_ref_agy(ag_in: str, u_in: str | None = None):
                            magpie_mod._record_fresh_cards(
                                "agy",
                                [{
                                    "user": u_in or "mp_active@gmail.com",
                                    "readAt": "2026-12-14T03:00:00+08:00",
                                    "windows": [{"name": "Gemini · 7 days", "remaining": 77.0}],
                                }],
                                fallback_now_iso=True,
                            )
                            return True, "已刷新"

                        with (
                            mock.patch.object(magpie_mod.MagpieProvider, "refresh_quota", side_effect=_mp_ref_agy),
                            mock.patch("random.uniform", return_value=0.01),
                        ):
                            svc._last_manual_refresh_at = 0.0
                            c_st, r_st = svc.start_staggered_refresh({"agent": "agy"})
                            self.assertEqual(c_st, 200)
                            self.assertTrue(r_st.get("staggered"))
                            deadline_st = time.time() + 3.0
                            while time.time() < deadline_st and svc._manual_refresh_state.get("active"):
                                time.sleep(0.03)
                            st_final = svc.get_status(agent="agy")
                            mp_acc_f = next(a for a in st_final["accounts"] if a["user"] == "mp_active@gmail.com")
                            self.assertEqual(mp_acc_f["windows"][0]["remaining"], 77.0)
                            self.assertEqual(mp_acc_f["quota_read_at"], "2026-12-14T03:00:00+08:00")
            finally:
                magpie_mod.reset_magpie_runtime_guards_for_tests()
                with magpie_mod._FRESH_QUOTA_LOCK:
                    magpie_mod._FRESH_QUOTA_CACHE.clear()
                    magpie_mod._FRESH_QUOTA_LOADED_PATH = None
                restore()

    def test_decimal_quota_precision_and_zero_quota_auto_exclude_regressions(self) -> None:
        """与官方 CLI/TUI 一致的小数额度精度（如 0.12% / 91.27%）及 0% 额度账号自动移出备选池/重置后自动恢复回归测试。"""
        from unittest import mock
        import agy_keep

        with tempfile.TemporaryDirectory() as tmp:
            restore = self._with_temp_state(tmp)
            try:
                # 1) 小数精度与边界钳制：0.12% 绝不四舍五入为 0%，0.003% 钳制为 0.01%，精确整数（0/100/31）保持整数
                self.assertEqual(server._format_quota_pct_num(0.1219), 0.12)
                self.assertEqual(server._format_quota_pct_str(0.1219), "0.12")
                self.assertEqual(server._format_quota_pct_str(91.2713), "91.27")
                self.assertEqual(server._format_quota_pct_str(91.2), "91.20")
                self.assertEqual(server._format_quota_pct_str(0.003), "0.01")
                self.assertEqual(server._format_quota_pct_str(99.998), "99.99")
                self.assertEqual(server._format_quota_pct_num(0.0), 0)
                self.assertEqual(server._format_quota_pct_str(0.0), "0")
                self.assertEqual(server._format_quota_pct_num(100.0), 100)
                self.assertEqual(server._format_quota_pct_str(100.0), "100")
                self.assertEqual(server._format_quota_pct_num(31.0), 31)
                self.assertEqual(server._format_quota_pct_str(31.0), "31")

                cli_sum = agy_keep.summarize_windows({
                    "windows": [
                        {"name": "Gemini · 7 days", "remaining": 0.1219},
                        {"name": "Gemini · 5 hours", "remaining": 91.2713},
                        {"name": "Claude & GPT · 7 days", "remaining": 100.0},
                    ]
                })
                self.assertIn("0.12%", cli_sum)
                self.assertIn("91.27%", cli_sum)
                self.assertIn("100%", cli_sum)

                # 2) /api/status 与 /api/badge 顶栏汇总 + 0% 额度自动移出备选池 + 重置恢复后自动回归备选
                ui_config.update_ui_config_atomic(
                    lambda c: c["account_meta"].__setitem__("agy:manual_off@gmail.com", {"enabled": False})
                )
                svc = server.AgyKeepStateService(preferred_provider="magpie")
                svc._cached_accounts_by_agent = {ag: [] for ag in ("agy", "codex", "claude", "copilot", "kimi", "deepseek")}
                svc._cached_accounts_by_agent["agy"] = [
                    {
                        "agent": "plugin:agy-cli",
                        "user": "active_ultra@gmail.com",
                        "active": True,
                        "on": True,
                        "windows": [
                            {"name": "Gemini · 5 hours", "pool": "Gemini", "remaining": 91.27},
                            {"name": "Gemini · 7 days", "pool": "Gemini", "remaining": 0.12},
                        ],
                    },
                    {
                        "agent": "plugin:agy-cli",
                        "user": "prev_default_zero@gmail.com",
                        "active": False,
                        "on": True,
                        "windows": [
                            {"name": "Gemini · 7 days", "pool": "Gemini", "remaining": 0.0},
                            {"name": "Claude & GPT · 7 days", "pool": "Claude & GPT", "remaining": 0.0},
                        ],
                    },
                    {
                        "agent": "plugin:agy-cli",
                        "user": "manual_off@gmail.com",
                        "active": False,
                        "on": True,
                        "windows": [
                            {"name": "Gemini · 7 days", "pool": "Gemini", "remaining": 74.3709},
                        ],
                    },
                ]
                svc._cached_accounts_at = time.time()
                svc._cached_instances = []
                svc._cached_unmanaged = []
                svc._cached_procs_at = time.time()

                with mock.patch.object(server.AgyKeepStateService, "_resolve_provider", return_value=DummyProvider()):
                    st = svc.get_status(agent="agy")
                    self.assertEqual(st["agents"]["agy"]["min_remaining"], 0.12, "顶栏平台胶囊不得将 0.12% 抹零为 0%")
                    badge = svc.get_badge_summary(agent="agy")
                    self.assertEqual(badge["bottleneck_pct"], 0.12)
                    self.assertIn("AGY 0.12%", badge["multi_agent_tooltip"])

                    by_user = {a["user"]: a for a in st["accounts"]}
                    # 0.12% 仍有可用余量 -> 保持备选开启
                    self.assertTrue(by_user["active_ultra@gmail.com"]["enabled"])
                    self.assertFalse(by_user["active_ultra@gmail.com"]["auto_excluded_zero"])
                    # 之前默认使用、现额度已全部归零（0%）的账号 -> 自动不加入备选池！
                    self.assertFalse(by_user["prev_default_zero@gmail.com"]["enabled"])
                    self.assertTrue(by_user["prev_default_zero@gmail.com"]["auto_excluded_zero"])
                    self.assertTrue(by_user["prev_default_zero@gmail.com"]["manual_enabled"])
                    # 用户手动停用的账号 -> manual_enabled=False, auto_excluded_zero=False
                    self.assertFalse(by_user["manual_off@gmail.com"]["enabled"])
                    self.assertFalse(by_user["manual_off@gmail.com"]["auto_excluded_zero"])
                    self.assertFalse(by_user["manual_off@gmail.com"]["manual_enabled"])

                    # 当额度到点重置恢复为 100% 后：此前因 0% 自动移出的账号自动恢复备选，而手动停用的账号依然保持停用
                    svc._cached_accounts_by_agent["agy"][1]["windows"] = [
                        {"name": "Gemini · 7 days", "pool": "Gemini", "remaining": 100.0},
                        {"name": "Claude & GPT · 7 days", "pool": "Claude & GPT", "remaining": 100.0},
                    ]
                    st_recovered = svc.get_status(agent="agy")
                    by_user_rec = {a["user"]: a for a in st_recovered["accounts"]}
                    self.assertTrue(by_user_rec["prev_default_zero@gmail.com"]["enabled"], "配额重置恢复 > 0% 后应自动回归备选池")
                    self.assertFalse(by_user_rec["prev_default_zero@gmail.com"]["auto_excluded_zero"])
                    self.assertFalse(by_user_rec["manual_off@gmail.com"]["enabled"], "用户手动停用的账号在重置后绝不擅自开启")
            finally:
                restore()

    def test_last_quota_refresh_persistence_and_batch_progress_etag_regressions(self) -> None:
        """最近一次刷新时间（含手动/自动持久化）+ 错峰刷新逐账号进度状态机 + ETag 防漏更 + 并发互斥回归测试。"""
        from unittest import mock

        with tempfile.TemporaryDirectory() as tmp:
            restore = self._with_temp_state(tmp)
            try:
                svc = server.AgyKeepStateService(preferred_provider="magpie")
                svc._cached_accounts_by_agent = {ag: [] for ag in ("agy", "codex", "claude", "copilot", "kimi", "deepseek")}
                svc._cached_accounts_by_agent["agy"] = [
                    {
                        "agent": "plugin:agy-cli",
                        "user": "acc1@gmail.com",
                        "active": True,
                        "on": True,
                        "readAt": "2026-12-14T21:40:00+08:00",
                        "windows": [{"name": "Gemini · 7 days", "remaining": 50.0}],
                    },
                    {
                        "agent": "plugin:agy-cli",
                        "user": "acc2@gmail.com",
                        "active": False,
                        "on": True,
                        "readAt": "2026-12-14T21:45:00+08:00",
                        "windows": [{"name": "Gemini · 7 days", "remaining": 80.0}],
                    },
                ]
                svc._cached_accounts_at = time.time()
                svc._cached_instances = []
                svc._cached_unmanaged = []
                svc._cached_procs_at = time.time()

                # 1) 无 refresh_state.json 时自动回退到账号最大 quota_read_at（source=cached），绝不显示空白
                with mock.patch.object(server.AgyKeepStateService, "_resolve_provider", return_value=DummyProvider()):
                    st0 = svc.get_status(agent="agy")
                    lr0 = st0["last_quota_refresh"].get("agy")
                    self.assertIsNotNone(lr0)
                    self.assertEqual(lr0["source"], "cached")
                    self.assertGreater(lr0["success_at"], 0)

                    # 2) 记录自动刷新与后续失败：失败不得覆盖上次成功时间 success_at，且持久化到 refresh_state.json
                    etag_before = svc._compute_status_ver_tuple("agy", True)
                    svc._record_last_quota_refresh("agy", "auto", 1, 0, user="acc1@gmail.com")
                    etag_after_auto = svc._compute_status_ver_tuple("agy", True)
                    self.assertNotEqual(etag_before, etag_after_auto, "自动刷新更新最近刷新时间后 ETag 必须变化")
                    saved_ok_at = svc._last_quota_refresh["agy"]["success_at"]
                    svc._record_last_quota_refresh("agy", "manual_single", 0, 1, user="acc2@gmail.com", err_code="timeout")
                    self.assertEqual(svc._last_quota_refresh["agy"]["success_at"], saved_ok_at)
                    self.assertEqual(svc._last_quota_refresh["agy"]["fail_count"], 1)

                    # 重建服务实例验证从 refresh_state.json 恢复持久化记录
                    svc2 = server.AgyKeepStateService(preferred_provider="magpie")
                    self.assertIn("agy", svc2._last_quota_refresh)
                    self.assertEqual(svc2._last_quota_refresh["agy"]["success_at"], saved_ok_at)

                    # 3) 错峰刷新逐账号 items 进度、current_user 变化触发 ETag、队列中单刷 409 互斥、以及 8 秒保留期到期自动清零
                    in_acc1 = threading.Event()
                    release_acc1 = threading.Event()

                    def _slow_refresh(ag_in: str, u_in: str | None = None):
                        if u_in == "acc1@gmail.com":
                            in_acc1.set()
                            release_acc1.wait(timeout=2.5)
                            return True, "ok"
                        return False, "timeout error"

                    dp = DummyProvider()
                    dp.name = "magpie"  # type: ignore[assignment]
                    dp.refresh_quota = _slow_refresh  # type: ignore[attr-defined]
                    with (
                        mock.patch.object(server.AgyKeepStateService, "_resolve_provider", return_value=dp),
                        mock.patch("random.uniform", return_value=0.01),
                    ):
                        svc._last_manual_refresh_at = 0.0
                        code_st, res_st = svc.start_staggered_refresh({"agent": "agy"})
                        self.assertEqual(code_st, 200)
                        self.assertTrue(res_st.get("staggered"))
                        self.assertEqual(len(res_st.get("items") or []), 2)
                        self.assertTrue(in_acc1.wait(timeout=2.0))

                        # 进行中校验：acc1=running、acc2=pending、current_user=acc1@gmail.com
                        prog_mid = svc._build_manual_refresh_payload()
                        self.assertTrue(prog_mid["active"])
                        self.assertEqual(prog_mid["current_user"], "acc1@gmail.com")
                        st_map_mid = {it["user"]: it["state"] for it in prog_mid["items"]}
                        self.assertEqual(st_map_mid, {"acc1@gmail.com": "running", "acc2@gmail.com": "pending"})

                        # 队列中账号单刷必须 409 互斥拦截
                        c_busy, r_busy = svc.refresh_account_quota({"agent": "agy", "user": "acc2@gmail.com"})
                        self.assertEqual(c_busy, 409)
                        self.assertEqual(r_busy.get("code"), "busy")

                        # 放行完成：校验最终 items 状态（acc1=ok, acc2=fail/timeout）与 8s 保留期到期 ETag 变化
                        release_acc1.set()
                        deadline_f = time.time() + 3.0
                        while time.time() < deadline_f and svc._manual_refresh_state.get("active"):
                            time.sleep(0.03)
                        prog_done = svc._build_manual_refresh_payload()
                        self.assertFalse(prog_done["active"])
                        self.assertEqual(prog_done["ok_count"], 1)
                        self.assertEqual(prog_done["fail_count"], 1)
                        st_map_done = {it["user"]: (it["state"], it["code"]) for it in prog_done["items"]}
                        self.assertEqual(st_map_done["acc1@gmail.com"], ("ok", ""))
                        self.assertEqual(st_map_done["acc2@gmail.com"], ("fail", "timeout"))

                        ver_retained = svc._compute_status_ver_tuple("agy", True)
                        svc._manual_refresh_state["finished_at"] = time.time() - 10.0
                        ver_expired = svc._compute_status_ver_tuple("agy", True)
                        self.assertNotEqual(ver_retained, ver_expired, "8 秒完成态保留期到期后 ETag 必须立即失效")
                        self.assertEqual(svc._build_manual_refresh_payload()["items"], [])
            finally:
                restore()

    def test_joint_agy_opus55_v0225_council_enhancements(self) -> None:
        """AGY + Claude Opus 5.5 联合打造 v0.2.25 专项回归测试：
        1) [CO_MANAGED] 冷启动与同邮箱 Magpie 过期共管槽位绝不触发虚假 warn、不污染最近刷新时间、不进入 15m 退避；而 isolated_oauth 独立槽位照常刷新；
        2) pool_hint 精准提取当前维度瓶颈窗口的 soonest_reset_at 与最近一次成功切号 last_switch，且不影响 15s ETag 缓存；
        3) 自动切号忙碌终端礼貌避让：余量高于硬下限且有生成中受管终端时延后切号并暴露 deferred_switch；终端转空闲或跌破硬下限时立即切号。
        """
        from unittest import mock

        with tempfile.TemporaryDirectory() as tmp:
            restore = self._with_temp_state(tmp)
            try:
                # --- 1) 冷启动 (_cached_accounts_by_agent=None) 与 Magpie 共管槽位防误报 ---
                ui_config.update_ui_config_atomic(
                    lambda c: (
                        c["switch_policy"].__setitem__("quota_auto_refresh_minutes", 15),
                        c.__setitem__(
                            "standalone_slots",
                            [
                                {
                                    "user": "shared_mp@gmail.com",
                                    "cli_agent": "agy",
                                    "has_keychain_slot": True,
                                    "token_origin": "live_import",
                                    "cached_windows": [{"name": "Gemini · 7 days", "remaining": 20.0}],
                                    "updated_at": time.time() - 7200.0,
                                },
                                {
                                    "user": "pure_iso@gmail.com",
                                    "cli_agent": "agy",
                                    "has_keychain_slot": True,
                                    "token_origin": "isolated_oauth",
                                    "cached_windows": [{"name": "Gemini · 7 days", "remaining": 50.0}],
                                    "updated_at": time.time() - 7200.0,
                                },
                            ],
                        ),
                    )
                )
                svc = server.AgyKeepStateService(preferred_provider="magpie")
                svc._cached_accounts_by_agent = None  # 模拟冷启动 Magpie 尚未完成首次扫描
                svc._cached_instances = []
                svc._cached_unmanaged = []
                svc._cached_procs_at = time.time()

                native_calls: list[str] = []

                def _fake_nat_ref(ag_in: str, u_in: str | None = None, **kw):
                    native_calls.append(str(u_in or ""))
                    if u_in == "shared_mp@gmail.com":
                        return False, "[CO_MANAGED] 该账号当前由 Magpie 共管，请使用 Magpie 刷新以免令牌冲突"
                    return True, "ok"

                dp = DummyProvider()
                dp.name = "magpie"  # type: ignore[assignment]
                dp.refresh_quota = lambda ag_in, user=None: (True, "ok")  # type: ignore[attr-defined]
                with (
                    mock.patch.object(server.AgyKeepStateService, "_resolve_provider", return_value=dp),
                    mock.patch.object(svc, "_trigger_accounts_refresh_async"),
                    mock.patch.object(svc, "_trigger_procs_refresh_async"),
                    mock.patch.object(server, "_call_native_refresh_quota", side_effect=_fake_nat_ref),
                ):
                    svc._run_auto_quota_tick()
                    deadline_c = time.time() + 1.5
                    while time.time() < deadline_c and svc._auto_quota_running:
                        time.sleep(0.02)
                    # 冷启动期间：shared_mp 被挑号阶段直接跳过，绝不调 native 触发共管报错；而 isolated_oauth 槽位照常刷新
                    self.assertNotIn("shared_mp@gmail.com", native_calls)
                    self.assertIn("pure_iso@gmail.com", native_calls)
                    self.assertEqual(svc._auto_quota_user_fail_streak.get("agy:shared_mp@gmail.com", 0), 0)

                    # Magpie 水合后同邮箱 Magpie 账号处于 lapsed 过期态、_merge_hybrid_accounts 改回显本地非 isolated_oauth 槽位时，依然不误报共管 warn
                    native_calls.clear()
                    svc._cached_accounts_by_agent = {ag: [] for ag in ("agy", "codex", "claude", "copilot", "kimi", "deepseek")}
                    svc._cached_accounts_by_agent["agy"] = [
                        {"user": "shared_mp@gmail.com", "lapsed": "expired", "windows": []}
                    ]
                    svc._cached_accounts_at = time.time()
                    svc._next_auto_quota_check_at = 0.0
                    svc._auto_quota_next_allowed_at = 0.0
                    svc._run_auto_quota_tick()
                    time.sleep(0.05)
                    self.assertNotIn("shared_mp@gmail.com", native_calls)

                    # 手动单刷遇到 [CO_MANAGED] 时返回 409 co_managed，且绝不污染 last_quota_refresh 失败计数
                    c_cm, r_cm = svc.refresh_account_quota({"agent": "agy", "user": "shared_mp@gmail.com"})
                    self.assertEqual(c_cm, 409)
                    self.assertEqual(r_cm.get("code"), "co_managed")
                    self.assertEqual((svc._last_quota_refresh.get("agy") or {}).get("fail_count", 0), 0)

                # --- 2) pool_hint（最快回血 + 上次切号）计算准确性 ---
                future_7d = "2027-01-05T10:00:00Z"
                future_5h_healthy = "2027-01-01T12:00:00Z"
                svc._add_log("switch", "ok", "AGY 切号成功 → ray@gmail.com", "已无损恢复 9 个终端")
                svc._cached_accounts_by_agent["agy"] = [
                    {
                        "user": "ray@gmail.com",
                        "active": True,
                        "on": True,
                        "windows": [
                            {"name": "Gemini · 5 hours", "pool": "Gemini", "remaining": 90.0, "resetsAt": future_5h_healthy},
                            {"name": "Gemini · 7 days", "pool": "Gemini", "remaining": 0.0, "resetsAt": future_7d},
                        ],
                    }
                ]
                svc._cached_accounts_at = time.time()
                with mock.patch.object(server.AgyKeepStateService, "_resolve_provider", return_value=dp):
                    st_ph = svc.get_status(agent="agy")
                    ph = st_ph["agents"]["agy"]["pool_hint"]
                    self.assertEqual(ph["soonest_reset_at"], future_7d, "必须仅取真正耗尽/低额瓶颈窗口的 resetsAt，不得误取 90% 健康 5h 窗口")
                    self.assertEqual(ph["soonest_user"], "ray@gmail.com")
                    self.assertEqual(ph["last_switch"]["target"], "ray@gmail.com")

                # --- 3) 自动切号忙碌终端礼貌避让与硬下限紧急切号 ---
                ui_config.update_ui_config_atomic(
                    lambda c: (
                        c["switch_policy"].__setitem__("auto_switch_enabled", True),
                        c["switch_policy"].__setitem__("low_quota_threshold", 10),
                        c.__setitem__("standalone_slots", []),
                    )
                )
                now_iso = "2026-12-14T23:10:00+08:00"
                ag_map = {ag: [] for ag in ("agy", "codex", "claude", "copilot", "kimi", "deepseek")}
                ag_map["agy"] = [
                    {
                        "user": "cur@gmail.com",
                        "active": True,
                        "on": True,
                        "readAt": now_iso,
                        "windows": [{"name": "Gemini · 5 hours", "pool": "Gemini", "remaining": 6.5}],
                    },
                    {
                        "user": "backup@gmail.com",
                        "active": False,
                        "on": True,
                        "readAt": now_iso,
                        "windows": [{"name": "Gemini · 5 hours", "pool": "Gemini", "remaining": 95.0}],
                    },
                ]
                svc._cached_instances = [
                    {"agent": "agy", "state": "running", "wrap_pid": 1001, "last_conversation_id": "cid-busy-1"}
                ]
                dp.supports_direct_switch = True  # type: ignore[attr-defined]
                dp.supports_multi_quota = True  # type: ignore[attr-defined]
                cfg_now = ui_config.load_ui_config()
                agy_adapter = server.get_adapter("agy")
                with (
                    mock.patch.object(server.AgyKeepStateService, "_resolve_provider", return_value=dp),
                    mock.patch.object(agy_adapter, "detect_activity", return_value="generating"),
                    mock.patch.object(svc, "switch_account", return_value=(200, {"ok": True})) as mock_sw,
                ):
                    trig1 = svc._maybe_auto_switch(ag_map, {}, cfg_now, async_run=False)
                    self.assertEqual(trig1, [], "6.5% > 硬下限 3.0% 且有 1 个生成中终端时必须礼貌延后切号")
                    mock_sw.assert_not_called()
                    self.assertEqual(svc._deferred_auto_switch["agy"]["busy_terminals"], 1)

                    # 余量跌破硬下限（1.2% <= 3.0%）时，即便终端仍在生成也立即紧急切号防 0% 硬中断
                    ag_map["agy"][0]["windows"][0]["remaining"] = 1.2
                    svc._last_auto_switch_at.clear()
                    trig2 = svc._maybe_auto_switch(ag_map, {}, cfg_now, async_run=False)
                    self.assertEqual(trig2, [("agy", "backup@gmail.com")])
                    self.assertNotIn("agy", svc._deferred_auto_switch)
            finally:
                svc.shutdown_background_tasks()
                restore()

    def test_per_account_auto_refresh_toggle_and_exhausted_reset_pause(self) -> None:
        """回归验证：按账号独立自动刷新开关 + 耗尽/近零且带未来重置时间的账号自动暂停周期刷新（仅到点复核一次）。"""
        from datetime import datetime, timedelta, timezone
        from unittest import mock

        with tempfile.TemporaryDirectory() as tmp:
            restore = self._with_temp_state(tmp)
            try:
                now_dt = datetime.now(timezone.utc)
                stale_read = (now_dt - timedelta(hours=3)).isoformat()
                future_reset = (now_dt + timedelta(hours=18)).isoformat()
                past_reset = (now_dt - timedelta(minutes=10)).isoformat()

                ui_config.update_ui_config_atomic(
                    lambda c: (
                        c["switch_policy"].__setitem__("quota_auto_refresh_minutes", 15),
                        c["switch_policy"].__setitem__("low_quota_threshold", 5),
                    )
                )

                class _TrackProvider(DummyProvider):
                    name = "magpie"
                    supports_direct_switch = True
                    supports_multi_quota = True

                    def __init__(self, accs: list[dict]) -> None:
                        super().__init__()
                        self._accs = list(accs)
                        self.refreshed: list[tuple[str, str | None]] = []

                    def list_accounts(self, agent: str = "agy", passive: bool = True) -> list[dict]:
                        return list(self._accs) if agent == "agy" else []

                    def refresh_quota(self, agent: str = "agy", user: str | None = None) -> tuple[bool, str]:
                        self.refreshed.append((agent, user))
                        return True, "ok"

                raw_accs = [
                    {
                        "user": "zero@gmail.com",
                        "active": False,
                        "on": True,
                        "readAt": stale_read,
                        "windows": [
                            {"name": "Gemini · 7 days", "pool": "Gemini", "remaining": 0.0, "resetsAt": future_reset},
                            {"name": "Claude & GPT · 7 days", "pool": "Claude & GPT", "remaining": 0.0, "resetsAt": future_reset},
                        ],
                    },
                    {
                        "user": "nearzero@gmail.com",
                        "active": False,
                        "on": True,
                        "readAt": stale_read,
                        "windows": [
                            {"name": "Gemini · 7 days", "pool": "Gemini", "remaining": 0.26, "resetsAt": future_reset},
                            {"name": "Claude & GPT · 7 days", "pool": "Claude & GPT", "remaining": 43.33, "resetsAt": future_reset},
                        ],
                    },
                    {
                        "user": "manualoff@gmail.com",
                        "active": False,
                        "on": True,
                        "readAt": stale_read,
                        "windows": [
                            {"name": "Gemini · 7 days", "pool": "Gemini", "remaining": 68.0, "resetsAt": future_reset},
                        ],
                    },
                    {
                        "user": "healthy@gmail.com",
                        "active": False,
                        "on": True,
                        "readAt": stale_read,
                        "windows": [
                            {"name": "Gemini · 7 days", "pool": "Gemini", "remaining": 50.0, "resetsAt": future_reset},
                        ],
                    },
                ]
                dp = _TrackProvider(raw_accs)
                svc = server.AgyKeepStateService()
                svc._cached_accounts_by_agent = {ag: [] for ag in ("agy", "codex", "claude", "copilot", "kimi", "deepseek")}
                svc._cached_accounts_by_agent["agy"] = list(raw_accs)

                # 1) 手动关闭 manualoff@gmail.com 的自动刷新开关
                code_cfg, res_cfg = svc.update_config(
                    {"account_meta_patch": {"user": "manualoff@gmail.com", "agent": "agy", "auto_refresh": False}}
                )
                self.assertEqual(code_cfg, 200, res_cfg)

                cfg = ui_config.load_ui_config()
                enriched = svc._enrich_accounts(raw_accs, cfg, "agy")
                by_u = {a["user"]: a for a in enriched}

                self.assertFalse(by_u["zero@gmail.com"]["auto_refresh_enabled"])
                self.assertTrue(by_u["zero@gmail.com"]["auto_refresh_paused_reset"])
                self.assertEqual(by_u["zero@gmail.com"]["auto_refresh_pause_reset_at"], future_reset)

                self.assertFalse(by_u["nearzero@gmail.com"]["auto_refresh_enabled"])
                self.assertTrue(by_u["nearzero@gmail.com"]["auto_refresh_paused_reset"])

                self.assertFalse(by_u["manualoff@gmail.com"]["auto_refresh_enabled"])
                self.assertFalse(by_u["manualoff@gmail.com"]["manual_auto_refresh"])
                self.assertFalse(by_u["manualoff@gmail.com"]["auto_refresh_paused_reset"])

                self.assertTrue(by_u["healthy@gmail.com"]["auto_refresh_enabled"])
                self.assertFalse(by_u["healthy@gmail.com"]["auto_refresh_paused_reset"])

                # 2) 仅放 zero / nearzero / manualoff 给自动刷新调度：3 个都必须被跳过（0 次刷额）
                only_paused = [by_u["zero@gmail.com"], by_u["nearzero@gmail.com"], by_u["manualoff@gmail.com"]]
                with mock.patch.object(server.AgyKeepStateService, "_resolve_provider", return_value=dp):
                    svc._maybe_auto_refresh_quota(cfg, "agy", dp, only_paused, all_agents_accounts={"agy": only_paused})
                    time.sleep(0.08)
                self.assertEqual(dp.refreshed, [], "已耗尽待重置与手动关刷账号绝不可触发周期自动刷新")

                # 3) 对非 0% 局部近零账号（nearzero@gmail.com）显式开启 auto_refresh="force" 后可恢复参与自动刷新
                svc.update_config({"account_meta_patch": {"user": "nearzero@gmail.com", "agent": "agy", "auto_refresh": "force"}})
                cfg2 = ui_config.load_ui_config()
                enr2 = {a["user"]: a for a in svc._enrich_accounts(raw_accs, cfg2, "agy")}
                self.assertTrue(enr2["nearzero@gmail.com"]["auto_refresh_enabled"])
                self.assertFalse(enr2["nearzero@gmail.com"]["auto_refresh_paused_reset"])

                # 4) 当 zero@gmail.com 的重置时间已到点（past_reset）且上次读额早于重置时间：
                #    - manual_auto_refresh=True 的 zero@gmail.com 必须放行单次 reset_due 复核；
                #    - manual_auto_refresh=False 的账号即便到点也不得被自动刷新。
                due_accs = [
                    {
                        "user": "zero@gmail.com",
                        "active": False,
                        "on": True,
                        "readAt": stale_read,
                        "windows": [{"name": "Gemini · 7 days", "pool": "Gemini", "remaining": 0.0, "resetsAt": past_reset}],
                    },
                    {
                        "user": "manualoff@gmail.com",
                        "active": False,
                        "on": True,
                        "readAt": stale_read,
                        "windows": [{"name": "Gemini · 7 days", "pool": "Gemini", "remaining": 0.0, "resetsAt": past_reset}],
                    },
                ]
                enr_due = svc._enrich_accounts(due_accs, cfg2, "agy")
                svc._auto_quota_next_allowed_at = 0.0
                svc._auto_quota_running = False
                with mock.patch.object(server.AgyKeepStateService, "_resolve_provider", return_value=dp):
                    svc._maybe_auto_refresh_quota(cfg2, "agy", dp, enr_due, all_agents_accounts={"agy": enr_due})
                    deadline = time.time() + 1.5
                    while not dp.refreshed and time.time() < deadline:
                        time.sleep(0.03)
                self.assertEqual(dp.refreshed, [("agy", "zero@gmail.com")], "重置时间到点后应仅对未手动关闭的耗尽账号执行单次复核")

                # 5) 导出/导入轻量配置保留 auto_refresh 字段
                exported = ui_config.export_light_config(cfg2)
                self.assertFalse(exported["account_meta"]["agy:manualoff@gmail.com"]["auto_refresh"])
                self.assertEqual(exported["account_meta"]["agy:nearzero@gmail.com"]["auto_refresh"], "force")
                imported = ui_config.import_light_config(exported, merge_mode="overwrite")
                self.assertFalse(imported["account_meta"]["agy:manualoff@gmail.com"]["auto_refresh"])
                self.assertEqual(imported["account_meta"]["agy:nearzero@gmail.com"]["auto_refresh"], "force")
            finally:
                svc.shutdown_background_tasks()
                restore()

    def test_agy_usage_timeout_and_empty_home_isolation_regressions(self) -> None:
        """AGY + Claude Opus 5.5 联合回归：0 会话空隔离目录查额、超时 [TIMEOUT] 不写 read_error / 不踢备选池、首次超时 2 分钟轻重试与活跃号 10 分钟封顶。"""
        from datetime import datetime, timedelta, timezone
        from unittest import mock
        from core.providers import native as native_mod

        with tempfile.TemporaryDirectory() as tmp:
            restore = self._with_temp_state(tmp)
            try:
                fake_home = Path(tmp) / "real_home"
                cli_dir = fake_home / ".gemini" / "antigravity-cli"
                cli_dir.mkdir(parents=True, exist_ok=True)
                (cli_dir / "antigravity-oauth-token").write_text('{"refresh_token":"rt-demo"}', encoding="utf-8")

                seen_envs: list[dict[str, str] | None] = []
                seen_timeouts: list[float | None] = []
                mode = {"timeout": False}

                class _FakeProc:
                    def __init__(self, args, **kw):
                        self._is_agy_usage = isinstance(args, (list, tuple)) and len(args) >= 2 and args[0] == "/usr/local/bin/agy" and args[1] == "usage"
                        if self._is_agy_usage:
                            seen_envs.append(kw.get("env"))
                        self.returncode = 0
                        self.pid = 999999
                        self.stdout = None
                        self.stderr = None
                        self.stdin = None

                    def __enter__(self):
                        return self

                    def __exit__(self, *exc):
                        return False

                    def communicate(self, timeout=None):
                        if not self._is_agy_usage:
                            return ("", "")
                        seen_timeouts.append(timeout)
                        if mode["timeout"]:
                            raise subprocess.TimeoutExpired(cmd="agy usage", timeout=timeout)
                        return (
                            '{"status":"SUCCESS","response":"Gemini Models\\tWeekly Limit Remaining\\t82%\\t2026-12-21T02:51:53Z\\n"}',
                            "",
                        )

                np = native_mod.NativeProvider()
                with (
                    mock.patch.object(Path, "home", return_value=fake_home),
                    mock.patch.object(engine, "resolve_agy_binary", return_value="/usr/local/bin/agy"),
                    mock.patch.object(subprocess, "Popen", side_effect=_FakeProc),
                    mock.patch.object(native_mod, "_terminate_native_pgrp_safely"),
                ):
                    # 1) 活跃 AGY 查额自动使用 0 会话空隔离 HOME，且默认超时放宽至 20s
                    wins, _ = np._query_current_usage(allow_recent=False)
                    self.assertTrue(wins)
                    self.assertTrue(seen_envs and isinstance(seen_envs[0], dict))
                    used_home = seen_envs[0].get("HOME", "")
                    self.assertNotEqual(used_home, str(fake_home), "应使用 0 会话空隔离临时目录，不加载真实 HOME 历史索引")
                    self.assertFalse(Path(used_home).exists(), "临时隔离目录结束后必须自动清理")
                    self.assertEqual(seen_timeouts[0], 20)

                    # 2) 超时返回 [TIMEOUT] 且 refresh_quota 绝不落盘 read_error，保留上次有效额度
                    mode["timeout"] = True
                    old_win = [{"name": "Gemini · 7 days", "pool": "Gemini", "remaining": 82.0}]
                    ui_config.update_ui_config_atomic(
                        lambda c: (
                            c.__setitem__(
                                "standalone_slots",
                                [
                                    {
                                        "user": "ray@gmail.com",
                                        "cli_agent": "agy",
                                        "has_keychain_slot": True,
                                        "cred_fingerprint": "fp-ray",
                                        "cached_windows": old_win,
                                        "updated_at": time.time() - 600.0,
                                        "read_error": "",
                                    }
                                ],
                            ),
                            c.__setitem__("standalone_active_users", {"agy": "ray@gmail.com"}),
                        )
                    )
                    with mock.patch.object(np, "_current_live_agy_identity", return_value="fp-ray"):
                        ok_to, msg_to = np.refresh_quota("agy", "ray@gmail.com")
                    self.assertFalse(ok_to)
                    self.assertTrue(msg_to.startswith("[TIMEOUT]"), msg_to)
                    slot_after = ui_config.load_ui_config()["standalone_slots"][0]
                    self.assertEqual(slot_after.get("read_error") or "", "", "单次超时绝不可写入 read_error 挂红卡或误踢备选池")
                    self.assertEqual(slot_after.get("cached_windows"), old_win)

                # 3) _maybe_auto_refresh_quota 遇到 [TIMEOUT]：首次 2 分钟轻重试 + info 日志；连续第 2 次活跃号退避封顶 10 分钟
                ui_config.update_ui_config_atomic(
                    lambda c: c["switch_policy"].__setitem__("quota_auto_refresh_minutes", 15)
                )
                svc = server.AgyKeepStateService(preferred_provider="native")
                svc._cached_instances = [{"agent": "agy", "state": "running", "wrap_pid": 1234}]
                old_read = (datetime.now(timezone.utc) - timedelta(minutes=30)).isoformat()
                acc_act = {
                    "user": "ray@gmail.com",
                    "cli_agent": "agy",
                    "active": True,
                    "on": True,
                    "source": "native",
                    "has_keychain_slot": True,
                    "enabled": True,
                    "auto_refresh_enabled": True,
                    "manual_auto_refresh": True,
                    "quota_read_at": old_read,
                    "windows": [{"name": "Gemini · 7 days", "pool": "Gemini", "remaining": 50.0}],
                }
                cfg_now = ui_config.load_ui_config()
                with mock.patch.object(
                    server,
                    "_call_native_refresh_quota",
                    return_value=(False, "[TIMEOUT] 读取 agy usage 超时，可稍后点击刷新重试。"),
                ):
                    svc._maybe_auto_refresh_quota(cfg_now, "agy", np, [acc_act], all_agents_accounts={"agy": [acc_act]})
                    deadline = time.time() + 1.5
                    while svc._auto_quota_running and time.time() < deadline:
                        time.sleep(0.02)
                    b1 = svc._auto_quota_user_backoff_until.get("agy:ray@gmail.com", 0.0) - time.time()
                    self.assertTrue(60.0 <= b1 <= 130.0, f"首次超时应轻退避 ~2 分钟，实际={b1:.1f}s")
                    self.assertEqual(svc._logs[-1]["level"], "info")

                    # 模拟第 2 次连续超时：活跃账号退避封顶 10 分钟（<= 600s），不得飙到 30 分钟
                    svc._auto_quota_next_allowed_at = 0.0
                    svc._auto_quota_user_backoff_until.clear()
                    svc._auto_quota_user_last_at.clear()
                    svc._maybe_auto_refresh_quota(cfg_now, "agy", np, [acc_act], all_agents_accounts={"agy": [acc_act]})
                    deadline = time.time() + 1.5
                    while svc._auto_quota_running and time.time() < deadline:
                        time.sleep(0.02)
                    b2 = svc._auto_quota_user_backoff_until.get("agy:ray@gmail.com", 0.0) - time.time()
                    self.assertTrue(200.0 <= b2 <= 610.0, f"活跃账号连续超时退避应封顶 10 分钟内，实际={b2:.1f}s")
                    self.assertEqual(svc._logs[-1]["level"], "warn")
            finally:
                restore()

    def test_ighostvt_sid_mapping_focus_and_status_terminal_id(self) -> None:
        """回归验证 iGhostVT 精准 TTY->SID 映射、focus_terminal 激活与前端复制终端位置支持。"""
        from unittest import mock

        with tempfile.TemporaryDirectory() as tmp:
            restore = self._with_temp_state(tmp)
            try:
                cli_path = "/Applications/iGhostVT.app/Contents/MacOS/ighostvt-cli"

                # 1) 数量一致时按运行时间倒序 1:1 精准映射（真实 ighostvt-cli list 为 6 列：ID PROCESS COLS ROWS STATE CWD）
                list_exact = (
                    "ID   PROCESS     COLS  ROWS  STATE     CWD\n"
                    "67   python3.14  120   40    attached  ~/Desktop/26agux\n"
                    "75   python3.14  120   40    attached  ~/Desktop/agy-keep\n"
                    "80   python3.14  120   40    attached  ~/Desktop/hubline\n"
                )
                ps_exact = (
                    "747     1       ??   05:00:00 /Applications/iGhostVT.app/Contents/MacOS/ighostvtd-io\n"
                    "1001  747  ttys019   02:10:00 /bin/zsh\n"
                    "1002  747  ttys022   01:30:00 /bin/zsh\n"
                    "1003  747  ttys023   00:25:00 /bin/zsh\n"
                )

                def _fake_subproc_exact(cmd, **kwargs):
                    if cmd[:2] == [cli_path, "list"]:
                        return subprocess.CompletedProcess(cmd, 0, stdout=list_exact, stderr="")
                    if cmd[:2] == ["ps", "-eo"]:
                        return subprocess.CompletedProcess(cmd, 0, stdout=ps_exact, stderr="")
                    return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="")

                with mock.patch.object(engine, "resolve_ighostvt_cli_bin", return_value=cli_path), \
                     mock.patch.object(engine.subprocess, "run", side_effect=_fake_subproc_exact):
                    sid_map, rows = engine.resolve_ighostvt_sid_map(ttl_sec=0.0)
                    self.assertEqual(sid_map, {
                        "/dev/ttys019": "67",
                        "/dev/ttys022": "75",
                        "/dev/ttys023": "80",
                    })
                    self.assertEqual(len(rows), 3)

                # 2) 数量不一致时（存在一个 detached 会话 99），按目录分桶 + lsof cwd 精准区分同项目双标签页
                home_dir = str(Path.home())
                list_mismatch = (
                    "ID   PROCESS     COLS  ROWS  STATE     CWD\n"
                    "80   python3.14  120   40    attached  ~/Desktop/hubline\n"
                    "85   python3.14  120   40    attached  ~/Desktop/hubline\n"
                    "99   zsh         120   40    detached  ~/Desktop/detached\n"
                )
                ps_mismatch = (
                    "747     1       ??   05:00:00 /Applications/iGhostVT.app/Contents/MacOS/ighostvtd-io\n"
                    "2001  747  ttys023   01:00:00 /bin/zsh\n"
                    "2002  747  ttys031   00:10:00 /bin/zsh\n"
                )
                lsof_out = (
                    f"p2001\nn{home_dir}/Desktop/hubline\n"
                    f"p2002\nn{home_dir}/Desktop/hubline\n"
                )

                def _fake_subproc_mismatch(cmd, **kwargs):
                    if cmd[:2] == [cli_path, "list"]:
                        return subprocess.CompletedProcess(cmd, 0, stdout=list_mismatch, stderr="")
                    if cmd[:2] == ["ps", "-eo"]:
                        return subprocess.CompletedProcess(cmd, 0, stdout=ps_mismatch, stderr="")
                    if cmd[:1] == ["lsof"]:
                        return subprocess.CompletedProcess(cmd, 0, stdout=lsof_out, stderr="")
                    return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="")

                with mock.patch.object(engine, "resolve_ighostvt_cli_bin", return_value=cli_path), \
                     mock.patch.object(engine.subprocess, "run", side_effect=_fake_subproc_mismatch):
                    sid_map2, _ = engine.resolve_ighostvt_sid_map(ttl_sec=0.0)
                    self.assertEqual(sid_map2.get("/dev/ttys023"), "80")
                    self.assertEqual(sid_map2.get("/dev/ttys031"), "85")

                # 3) focus_terminal：优先实时 TTY->SID、过滤非法 terminal_id 注入、走 open -a 前置并返回 terminal_id
                svc = server.AgyKeepStateService(preferred_provider="native")
                executed_cmds: list[list[str]] = []

                def _fake_focus_run(cmd, **kwargs):
                    executed_cmds.append(list(cmd))
                    return subprocess.CompletedProcess(cmd, 0, stdout="attached\n", stderr="")

                with mock.patch.object(engine, "resolve_ighostvt_cli_bin", return_value=cli_path), \
                     mock.patch.object(
                         engine,
                         "resolve_ighostvt_sid_map",
                         return_value=({"/dev/ttys023": "80"}, [("80", "python3.14", "~/Desktop/hubline")]),
                     ), \
                     mock.patch.object(server.subprocess, "run", side_effect=_fake_focus_run):
                    code, resp = svc.focus_terminal({
                        "app": "ighostvt",
                        "tty": "/dev/ttys023",
                        "cwd": f"{home_dir}/Desktop/hubline",
                        "project": "hubline",
                        "terminal_id": "80; rm -rf /",
                    })
                self.assertEqual(code, 200)
                self.assertTrue(resp["focused"])
                self.assertEqual(resp["terminal_id"], "80")
                self.assertIn("#80", resp["message"])
                self.assertIn([cli_path, "app", "attach", "80"], executed_cmds)
                self.assertTrue(any(c[:2] == ["open", "-a"] for c in executed_cmds), f"应使用 open -a 前置 iGhostVT，实际={executed_cmds}")

                # 4) get_status 自动为 ighostvt 受管/未纳管终端补充 terminal_id
                inst_sample = [{
                    "wrap_pid": 44340,
                    "child_pid": 44341,
                    "agent": "agy",
                    "state": "running",
                    "cwd": f"{home_dir}/Desktop/hubline",
                    "project": "hubline",
                    "tty": "/dev/ttys023",
                    "app": "ighostvt",
                    "last_conversation_id": "a652c328-389d-47e9-b387-d4ede2a177c4",
                    "resume_command": "agy --conversation a652c328-389d-47e9-b387-d4ede2a177c4",
                }]
                wild_sample = [{
                    "pid": 55001,
                    "agent": "agy",
                    "cwd": f"{home_dir}/Desktop/hubline",
                    "project": "hubline",
                    "tty": "/dev/ttys031",
                    "app": "ighostvt",
                    "adopt_command": "agy-wrap",
                }]
                with mock.patch.object(svc, "_refresh_procs_sync", return_value=(inst_sample, wild_sample)), \
                     mock.patch.object(
                         engine,
                         "resolve_ighostvt_sid_map",
                         return_value=({"/dev/ttys023": "80", "/dev/ttys031": "85"}, []),
                     ), \
                     mock.patch.object(svc, "_resolve_provider", return_value=DummyProvider()):
                    st = svc.get_status(force_procs=True)
                self.assertEqual(st["instances"][0].get("terminal_id"), "80")
                self.assertEqual(st["unmanaged"][0].get("terminal_id"), "85")

                # 5) 前端页面均具备「复制终端位置」与编号格式化能力
                idx_html = (Path(__file__).resolve().parents[1] / "web" / "index.html").read_text(encoding="utf-8")
                pop_html = (Path(__file__).resolve().parents[1] / "web" / "popover.html").read_text(encoding="utf-8")
                for marker in ("formatTerminalAppLabel", "formatTerminalLocation", "data-copy-term-loc", "data-copy-wild-loc"):
                    self.assertIn(marker, idx_html)
                for marker in ("formatPopTermApp", "formatPopTermLocation", "data-copy-inst-loc"):
                    self.assertIn(marker, pop_html)
            finally:
                restore()



class TestPhase12TerminalsAndAiGateway(unittest.TestCase):
    """Phase 1 + 2：全终端分类与双编号、项目归属、精准活动状态、AI 网关门禁、MCP 协议与 HTTP 接口。"""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self._old = (engine.STATE_ROOT, engine.INSTANCES_DIR, engine.SWITCH_STATE_FILE, engine.SNAPSHOT_FILE)
        engine.STATE_ROOT = Path(self._tmp.name) / "state"
        engine.INSTANCES_DIR = engine.STATE_ROOT / "instances"
        engine.SWITCH_STATE_FILE = engine.STATE_ROOT / "switch.state.json"
        engine.SNAPSHOT_FILE = engine.STATE_ROOT / "last_snapshot.txt"
        engine.ensure_state_dirs()
        self._restore_env = _isolate_state_env(engine.STATE_ROOT)

    def tearDown(self) -> None:
        self._restore_env()
        engine.STATE_ROOT, engine.INSTANCES_DIR, engine.SWITCH_STATE_FILE, engine.SNAPSHOT_FILE = self._old
        self._tmp.cleanup()

    # ---------- 1. 终端分类 / 原生编号 / keep_id ----------
    def test_terminal_classification_native_ids_and_keep_id(self) -> None:
        from unittest import mock

        cls = engine._classify_terminal_comm
        self.assertEqual(cls("/applications/ighostvt.app/contents/macos/ighostvtd-io"), "ighostvt")
        self.assertEqual(cls("ighostvt"), "ighostvt")
        self.assertEqual(cls("ghostty"), "Ghostty")
        self.assertEqual(cls("/applications/ghostty.app/contents/macos/ghostty"), "Ghostty")
        self.assertEqual(cls("warpterminal"), "Warp")
        self.assertEqual(cls("cursor"), "Cursor")
        self.assertEqual(cls("code"), "VSCode")
        self.assertEqual(cls("iterm2"), "iTerm2")
        self.assertEqual(cls("terminal"), "Terminal")
        self.assertEqual(cls("tmux"), "tmux")
        self.assertEqual(cls("agux dev"), "agux")
        self.assertIsNone(cls("zsh"))

        env_cls = engine._detect_current_terminal_from_env
        self.assertEqual(env_cls({"TERM_PROGRAM": "iGhostVT"}), "ighostvt")
        self.assertEqual(env_cls({"TERM_PROGRAM": "ghostty"}), "Ghostty")
        self.assertEqual(env_cls({"TERM_PROGRAM": "WarpTerminal"}), "Warp")
        self.assertEqual(env_cls({"TERM_PROGRAM": "vscode", "__CFBundleIdentifier": "com.todesktop.230313mzl4w4u92"}), "Cursor")
        self.assertEqual(env_cls({"TERM_PROGRAM": "vscode", "__CFBundleIdentifier": "com.microsoft.VSCode"}), "VSCode")
        self.assertEqual(env_cls({"TERM_PROGRAM": "iTerm.app"}), "iTerm2")
        self.assertEqual(env_cls({"TERM_PROGRAM": "Apple_Terminal"}), "Terminal")
        self.assertEqual(env_cls({"TMUX": "/tmp/tmux-501/default,1,0", "TERM_PROGRAM": "tmux"}), "tmux")
        self.assertEqual(env_cls({"AGUX_TERMINAL_ID": "t-9"}), "agux")
        self.assertIsNone(env_cls({}))

        self.assertEqual(engine.parse_iterm_session_id("w0t1p0:ABCDEF-1234"), "W1:T2:P1")
        self.assertEqual(engine.parse_iterm_session_id("garbage"), "")
        self.assertEqual(
            engine.detect_native_terminal_id("iTerm2", {"ITERM_SESSION_ID": "w2t0p1:XYZ"}), ("W3:T1:P2", "")
        )
        self.assertEqual(
            engine.detect_native_terminal_id(
                "tmux", {"TMUX": "x", "TMUX_PANE": "%3", "TERM_PROGRAM": "tmux", "LC_TERMINAL": "iTerm2"}
            ),
            ("%3", "iTerm2"),
        )
        self.assertEqual(engine.detect_native_terminal_id("tmux", {"TMUX": "x", "TMUX_PANE": "%3;rm -rf /"})[0], "")
        self.assertEqual(engine.detect_native_terminal_id("agux", {"AGUX_TERMINAL_ID": "t-12", "AGUX_TAB_ID": "x"})[0], "t-12")
        self.assertEqual(engine.detect_native_terminal_id("Terminal", {"TERM_SESSION_ID": "w0t0p0:ABC"})[0], "w0t0p0:ABC")

        caps = engine.get_terminal_capabilities
        self.assertEqual(caps("ighostvt"), {"focus": "tab", "send": "guarded"})
        self.assertEqual(caps("iTerm2"), {"focus": "tab", "send": "unsupported"})
        self.assertEqual(caps("Terminal"), {"focus": "tab", "send": "unsupported"})
        self.assertEqual(caps("tmux"), {"focus": "pane", "send": "unsupported"})
        for app_name in ("agux", "Ghostty", "Warp", "Cursor", "VSCode"):
            self.assertEqual(caps(app_name), {"focus": "app", "send": "unsupported"})

        self.assertEqual(engine.format_terminal_label("ighostvt", "80"), "iGhostVT #80")
        self.assertEqual(engine.format_terminal_label("iTerm2", "W1:T2:P1"), "iTerm2 W1:T2")
        self.assertEqual(engine.format_terminal_label("tmux", "main:1.0", "iTerm2"), "tmux main:1.0（外层 iTerm2）")
        # Terminal 的 TERM_SESSION_ID 是长串 UUID，界面不展示
        self.assertEqual(engine.format_terminal_label("Terminal", "w0t0p0:8B2C1F3A-0000-4000-8000-000000000000"), "Terminal")

        tmux_out = "%1\tmain:0.0\t/dev/ttys010\n%3\twork:1.2\t/dev/ttys011\nbad line\n"
        with mock.patch.object(engine.shutil, "which", return_value="/opt/homebrew/bin/tmux"), \
             mock.patch.object(engine.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, stdout=tmux_out, stderr="")):
            pane_map = engine.resolve_tmux_pane_map(ttl_sec=0.0)
        self.assertEqual(pane_map["%3"], {"target": "work:1.2", "tty": "/dev/ttys011"})
        self.assertEqual(len(pane_map), 2)

        k1 = engine.allocate_keep_id(91001, 1700000000000)
        k2 = engine.allocate_keep_id(91002, 1700000000500)
        self.assertEqual((k1, k2), ("K1", "K2"))
        self.assertEqual(engine.allocate_keep_id(91001, 1700000000000), "K1", "同一指纹必须返回同一短号")
        # 同 PID 不同启动时间（PID 复用）必须拿新号，绝不撞车
        self.assertEqual(engine.allocate_keep_id(91001, 1700000099999), "K3")
        ids_file = engine.STATE_ROOT / "terminal_ids.json"
        self.assertEqual(ids_file.stat().st_mode & 0o777, 0o600)
        # 文件被改坏（next 回退）时也保持单调
        data = json.loads(ids_file.read_text(encoding="utf-8"))
        data["next"] = 1
        ids_file.write_text(json.dumps(data), encoding="utf-8")
        self.assertEqual(engine.allocate_keep_id(91009, 1700000100000), "K4")

    # ---------- 2. 项目归属 ----------
    def test_normalize_project_identity_realpath_worktree_and_agents_md(self) -> None:
        if not shutil.which("git"):
            self.skipTest("本机没有 git")
        base = Path(tempfile.mkdtemp(dir="/tmp", prefix="sk-proj-"))
        try:
            repo = base / "repo"
            (repo / "src" / "deep").mkdir(parents=True)
            git_env = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.com",
                       "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.com"}

            def git(*args: str, cwd: Path = repo) -> None:
                subprocess.run(["git", *args], cwd=cwd, env=git_env, check=True, capture_output=True, stdin=subprocess.DEVNULL)

            git("init", "-q", "-b", "main")
            (repo / "README.md").write_text("x", encoding="utf-8")
            git("add", "README.md")
            git("commit", "-q", "-m", "init")
            git("worktree", "add", "-q", "-b", "feat-x", str(base / "repo-wt"))

            main_id = engine.normalize_project_identity(str(repo), ttl_sec=0)
            sub_id = engine.normalize_project_identity(str(repo / "src" / "deep"), ttl_sec=0)
            wt_id = engine.normalize_project_identity(str(base / "repo-wt"), ttl_sec=0)
            self.assertEqual(main_id["source"], "git")
            self.assertEqual(main_id["project_key"], sub_id["project_key"])
            self.assertEqual(main_id["project_key"], wt_id["project_key"], "不同 worktree 必须归属同一项目")
            self.assertTrue(main_id["project_key"].endswith(":repo"))
            self.assertRegex(main_id["project_key"], r"^[0-9a-f]{8}:repo$")
            self.assertFalse(main_id["is_worktree"])
            self.assertTrue(wt_id["is_worktree"])
            self.assertEqual(wt_id["worktree_branch"], "feat-x")
            self.assertEqual(main_id["worktree_branch"], "main")

            # /tmp 与 /private/tmp 归一
            priv = "/private" + str(repo) if str(repo).startswith("/tmp/") else str(repo)
            self.assertEqual(engine.normalize_project_identity(priv, ttl_sec=0)["project_key"], main_id["project_key"])

            # 非 git：回退到最近含 AGENTS.md 的上级目录
            plain = base / "plain"
            (plain / "a" / "b").mkdir(parents=True)
            (plain / "AGENTS.md").write_text("# x", encoding="utf-8")
            p_root = engine.normalize_project_identity(str(plain), ttl_sec=0)
            p_sub = engine.normalize_project_identity(str(plain / "a" / "b"), ttl_sec=0)
            self.assertEqual(p_root["project_key"], p_sub["project_key"])
            self.assertEqual(p_sub["source"], "agents_md")
            self.assertEqual(p_sub["project_display"], "plain")

            # 没有 AGENTS.md：用自身 realpath
            lone = base / "lone"
            lone.mkdir()
            self.assertTrue(engine.normalize_project_identity(str(lone), ttl_sec=0)["project_key"].endswith(":lone"))

            # 无法定位
            self.assertEqual(engine.normalize_project_identity("", ttl_sec=0)["project_key"], "project_unknown")
            self.assertEqual(engine.normalize_project_identity("relative/dir", ttl_sec=0)["project_key"], "project_unknown")
            self.assertEqual(engine.normalize_project_identity(str(base / "nope"), ttl_sec=0)["project_key"], "project_unknown")

            # 纯字符串匹配已知项目根（服务进程处理 TCC 目录时用）
            known = [dict(main_id), dict(wt_id)]
            hit = engine.match_project_by_known_roots(str(base / "repo-wt" / "x" / "y"), known)
            self.assertEqual(hit["project_key"], main_id["project_key"])
            self.assertIsNone(engine.match_project_by_known_roots(str(base / "lone"), known))
        finally:
            subprocess.run(["git", "worktree", "prune"], cwd=base / "repo", capture_output=True, check=False)
            shutil.rmtree(base, ignore_errors=True)

    # ---------- 3. 三端 4KB 尾行语义 + 工具子进程 ----------
    def test_activity_tail_semantics_and_tool_children(self) -> None:
        from unittest import mock
        from core.adapters import agy as agy_mod, claude as claude_mod, codex as codex_mod, get_adapter, read_jsonl_tail

        root = Path(self._tmp.name)
        cid = "11111111-2222-3333-4444-555555555555"

        def write_lines(path: Path, events: list, junk_kb: int = 0) -> None:
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("w", encoding="utf-8") as fh:
                for i in range(junk_kb):
                    fh.write(json.dumps({"type": "GENERIC", "status": "DONE", "content": "中" * 300 + str(i)}) + "\n")
                for ev in events:
                    fh.write(json.dumps(ev, ensure_ascii=False) + "\n")

        # 尾部读取：大量历史 + 超过 4KB 的最后一条也能拿到，且不全量读
        big = root / "big.jsonl"
        write_lines(big, [{"type": "PLANNER_RESPONSE", "status": "DONE", "thinking": "长" * 3000}], junk_kb=200)
        tail = read_jsonl_tail(big)
        self.assertEqual(tail[-1]["type"], "PLANNER_RESPONSE")
        self.assertLess(len(tail), 200)

        # AGY
        agy_home = root / "agy-home"
        transcript = agy_home / "brain" / cid / ".system_generated" / "logs" / "transcript.jsonl"
        agy_ad = get_adapter("agy")
        with mock.patch.object(agy_mod, "AGY_CLI_HOME", agy_home):
            write_lines(transcript, [
                {"type": "USER_INPUT", "status": "DONE"},
                {"type": "PLANNER_RESPONSE", "status": "DONE"},
                {"type": "SYSTEM_MESSAGE", "status": "DONE"},
            ], junk_kb=40)
            d = agy_ad.detect_activity_detail(cid)
            self.assertEqual((d["activity"], d["turn_finished"]), ("idle", True))
            self.assertIsNotNone(d["idle_seconds"])
            write_lines(transcript, [{"type": "PLANNER_RESPONSE", "status": "DONE", "tool_calls": [{"name": "run_command"}]}])
            self.assertEqual(agy_ad.detect_activity_detail(cid)["activity"], "running_tool")
            write_lines(transcript, [{"type": "GENERIC", "status": "RUNNING"}])
            self.assertEqual(agy_ad.detect_activity_detail(cid)["activity"], "running_tool")
            write_lines(transcript, [{"type": "USER_INPUT", "status": "DONE"}])
            self.assertEqual(agy_ad.detect_activity_detail(cid)["activity"], "thinking")
            write_lines(transcript, [{"type": "PLANNER_RESPONSE", "status": "CANCELED"}])
            self.assertTrue(agy_ad.detect_activity_detail(cid)["turn_finished"])
            # 未收尾但很久没写入 → 不冒充运行中
            write_lines(transcript, [{"type": "USER_INPUT", "status": "DONE"}])
            old_t = time.time() - 3600
            os.utime(transcript, (old_t, old_t))
            self.assertEqual(agy_ad.detect_activity_detail(cid)["activity"], "unknown")
            self.assertEqual(agy_ad.detect_activity_detail(cid, state="paused")["activity"], "paused")
            # 旧接口签名保持兼容
            self.assertIn(agy_ad.detect_activity(cid, active_window_sec=5.0), ("idle", "generating"))

        # Claude Code：末尾元数据行要跳过
        claude_home = root / "claude-home"
        sess = claude_home / "projects" / "-tmp-x" / f"{cid}.jsonl"
        cl_ad = get_adapter("claude")
        cl_ad._session_path_cache.clear()
        with mock.patch.object(claude_mod, "CLAUDE_HOME", claude_home):
            write_lines(sess, [
                {"type": "user", "message": {"role": "user", "content": "hi"}},
                {"type": "assistant", "message": {"stop_reason": "end_turn", "content": [{"type": "text", "text": "done"}]}},
                {"type": "cost-state"}, {"type": "last-prompt"}, {"type": "system"},
            ])
            d = cl_ad.detect_activity_detail(cid)
            self.assertEqual((d["activity"], d["turn_finished"]), ("idle", True))
            write_lines(sess, [{"type": "assistant", "message": {"stop_reason": "tool_use", "content": [{"type": "text"}, {"type": "tool_use"}]}}])
            self.assertEqual(cl_ad.detect_activity_detail(cid)["activity"], "running_tool")
            write_lines(sess, [{"type": "user", "message": {"content": [{"type": "tool_result"}]}}])
            self.assertEqual(cl_ad.detect_activity_detail(cid)["activity"], "thinking")
            write_lines(sess, [{"type": "assistant", "message": {"stop_reason": None, "content": [{"type": "text"}]}}])
            self.assertEqual(cl_ad.detect_activity_detail(cid)["activity"], "generating")
        cl_ad._session_path_cache.clear()

        # Codex
        codex_home = root / "codex-home"
        rollout = codex_home / "sessions" / "2026" / "12" / "16" / f"rollout-2026-12-16T10-00-00-{cid}.jsonl"
        cx_ad = get_adapter("codex")
        cx_ad._session_path_cache.clear()
        cx_ad._session_miss_until.clear()
        with mock.patch.object(codex_mod, "CODEX_HOME", codex_home):
            write_lines(rollout, [
                {"type": "response_item", "payload": {"type": "message", "role": "assistant"}},
                {"type": "event_msg", "payload": {"type": "task_complete"}},
                {"type": "event_msg", "payload": {"type": "token_count"}},
            ])
            d = cx_ad.detect_activity_detail(cid)
            self.assertEqual((d["activity"], d["turn_finished"]), ("idle", True))
            write_lines(rollout, [{"type": "response_item", "payload": {"type": "function_call"}}, {"type": "event_msg", "payload": {"type": "item_completed"}}])
            self.assertEqual(cx_ad.detect_activity_detail(cid)["activity"], "running_tool")
            write_lines(rollout, [{"type": "response_item", "payload": {"type": "reasoning"}}])
            self.assertEqual(cx_ad.detect_activity_detail(cid)["activity"], "thinking")
            write_lines(rollout, [{"type": "event_msg", "payload": {"type": "user_message"}}])
            self.assertEqual(cx_ad.detect_activity_detail(cid)["activity"], "thinking")
        cx_ad._session_path_cache.clear()

        # 活跃工具子进程：MCP / LSP 常驻进程（含其子进程）不算
        graph = {
            100: (1, "agy", 0),
            101: (100, "node", 0),
            102: (101, "node", 0),
            103: (100, "gopls", 0),
        }
        cmds = {101: "node /x/markstack-mcp/server.js", 102: "node worker.js", 103: "gopls serve"}
        self.assertFalse(engine.has_active_tool_children(100, proc_graph=graph, cmdline_reader=cmds.get))
        graph[104] = (100, "zsh", 0)
        cmds[104] = "/bin/zsh -c npm test"
        self.assertTrue(engine.has_active_tool_children(100, proc_graph=graph, cmdline_reader=cmds.get))
        with mock.patch.object(engine, "_proc_cmdline_for", side_effect=lambda pid: cmds.get(pid, "")):
            d_tool = agy_ad.detect_activity_detail(cid, child_pid=100, proc_graph=graph)
        self.assertEqual(d_tool["activity"], "running_tool")
        self.assertEqual(d_tool["signal"], "tool_child")

    # ---------- 4. AI 网关门禁 ----------
    def _make_gateway(self, mode: str = "same_project_send", require_confirm: bool = False):
        from core import ai_gateway

        gw = ai_gateway.AiGateway(service=None)
        state = {
            "now": 1_000_000.0,
            "access": {"mode": mode, "ai_token": "t" * 40, "require_first_send_confirm": require_confirm, "flash_on_send": True},
            "screens": ["> \n"],
            "sid_map": {"/dev/ttys001": "79", "/dev/ttys002": "80", "/dev/ttys003": "81"},
            "tool_busy": False,
            "sent": [],
        }
        base = {"state": "running", "app": "ighostvt", "started_at_ms": 1700000000000}
        insts = [
            {**base, "wrap_pid": 1001, "child_pid": 2001, "agent": "claude", "tty": "/dev/ttys001", "keep_id": "K1",
             "cwd": "/w/proj-p", "project_key": "aaaa1111:proj-p", "project_display": "proj-p", "project_root": "/w/proj-p",
             "last_conversation_id": "c-1"},
            {**base, "wrap_pid": 1002, "child_pid": 2002, "agent": "agy", "tty": "/dev/ttys002", "keep_id": "K2",
             "cwd": "/w/proj-p", "project_key": "aaaa1111:proj-p", "project_display": "proj-p", "project_root": "/w/proj-p",
             "last_conversation_id": "c-2"},
            {**base, "wrap_pid": 1003, "child_pid": 2003, "agent": "agy", "tty": "/dev/ttys003", "keep_id": "K3",
             "cwd": "/w/proj-q", "project_key": "bbbb2222:proj-q", "project_display": "proj-q", "project_root": "/w/proj-q",
             "last_conversation_id": "c-3"},
        ]
        state["insts"] = insts
        state["activity"] = {"activity": "idle", "turn_finished": True, "signal": "test"}
        state["sid_state"] = {}
        state["dead_pids"] = set()
        state["overrides"] = {}
        gw.clock = lambda: state["now"]
        gw.mono = lambda: state["now"]
        gw.sleep = lambda _sec: None
        gw.instances_loader = lambda: [dict(i) for i in state["insts"]]
        gw.config_loader = lambda: {"ai_access": dict(state["access"]), "conversation_overrides": dict(state["overrides"])}
        gw.proc_graph_loader = lambda: {5001: (1001, "python3", 0), 7777: (1, "python3", 0)}
        gw.cwd_reader = lambda pid: "/w/proj-p/sub"
        gw.proc_start_reader = lambda pid: 0
        gw.pid_alive = lambda pid: pid not in state["dead_pids"]
        gw.activity_reader = lambda inst, cid: dict(state["activity"])
        gw.sid_details_loader = lambda: {
            tty: {"sid": sid, "state": "attached", "exact": True, **state["sid_state"].get(tty, {})}
            for tty, sid in state["sid_map"].items()
        }

        def capture(sid: str):
            screens = state["screens"]
            return screens.pop(0) if len(screens) > 1 else screens[0]

        gw.capture_fn = capture
        gw.send_fn = lambda sid, payload: state["sent"].append((sid, payload)) or True
        gw.tool_children_fn = lambda pid: state["tool_busy"]
        gw.cid_reader = lambda inst: str(inst.get("last_conversation_id") or "")
        return gw, state

    def _caller(self, gw, pid: int = 5001, env: dict | None = None):
        from unittest import mock

        with mock.patch.object(engine, "_LAST_PROC_GRAPH", {}), \
             mock.patch.object(engine, "resolve_ighostvt_sid_map", return_value=({"/dev/ttys002": "80"}, [])):
            insts = gw.snapshot_terminals()
            return gw.resolve_caller_identity(caller_pid=pid, caller_env=env or {}, instances=insts), insts

    def test_ai_gateway_modes_identity_and_scope(self) -> None:
        gw, state = self._make_gateway(mode="off")
        caller, insts = self._caller(gw)
        self.assertEqual(gw.whoami(caller)["code"], "AI_ACCESS_DISABLED")
        self.assertEqual(gw.list_terminals(caller, instances=insts)["code"], "AI_ACCESS_DISABLED")
        self.assertEqual(gw.send_to_terminal("x", "proj-p", "agy", "hi", caller=caller, instances=insts)["code"], "AI_ACCESS_DISABLED")

        state["access"]["mode"] = "read_only"
        self.assertTrue(caller["known"] and caller["verified"])
        self.assertEqual((caller["keep_id"], caller["agent"], caller["project_key"]), ("K1", "claude", "aaaa1111:proj-p"))
        lst = gw.list_terminals(caller, instances=insts)
        self.assertEqual([t["keep_id"] for t in lst["terminals"]], ["K1", "K2"])
        self.assertEqual([t["tag"] for t in lst["terminals"]], ["self", "same_project"])
        self.assertEqual(lst["other_projects_count"], 1)
        all_lst = gw.list_terminals(caller, scope="all", instances=insts)
        self.assertEqual(len(all_lst["terminals"]), 3)
        self.assertEqual(all_lst["terminals"][2]["tag"], "other_project")
        # 不返回会话 ID / 屏幕内容
        self.assertNotIn("last_conversation_id", json.dumps(all_lst))
        self.assertNotIn("c-2", json.dumps(all_lst))
        ref = gw.resolve_target("proj-p", "agy", caller=caller, instances=insts)
        self.assertTrue(ref["ok"])
        self.assertEqual(gw.send_to_terminal(ref["target_ref"], "proj-p", "agy", "hi", caller=caller, instances=insts)["code"], "SEND_DISABLED")

        # 子智能体继承了别的终端的环境变量：以进程链为准，并标出不一致
        spoof, _ = self._caller(gw, env={"SHELLKEEP_WRAP_ID": "1002:1700000000000"})
        self.assertEqual(spoof["wrap_pid"], 1001)
        self.assertTrue(spoof["env_mismatch"])
        # 只有环境变量、进程链不在任何受管终端下：可识别但不算 verified
        env_only, _ = self._caller(gw, pid=7777, env={"SHELLKEEP_WRAP_ID": "1002:1700000000000"})
        self.assertTrue(env_only["known"])
        self.assertFalse(env_only["verified"])
        unknown, _ = self._caller(gw, pid=7777)
        self.assertFalse(unknown["known"])
        self.assertEqual(gw.list_terminals(unknown, instances=insts)["terminals"], [])

    def test_ai_gateway_send_gates_end_to_end(self) -> None:
        state_access_mode = "same_project_send"
        gw, state = self._make_gateway(mode=state_access_mode, require_confirm=True)
        caller, insts = self._caller(gw)

        def resolve(project="proj-p", agent="agy", note=""):
            res = gw.resolve_target(project, agent, note, caller=caller, instances=insts)
            self.assertTrue(res["ok"], res)
            return res["target_ref"]

        def send(ref, text="请帮我看一下测试结果", project="proj-p", agent="agy", dry_run=False, who=None):
            return gw.send_to_terminal(ref, project, agent, text, "测试", dry_run=dry_run, caller=who or caller, instances=insts)

        # 目标描述校验
        self.assertEqual(gw.resolve_target("#80", "agy", caller=caller, instances=insts)["code"], "INVALID_TARGET_SPEC")
        self.assertEqual(gw.resolve_target("/dev/ttys002", "agy", caller=caller, instances=insts)["code"], "INVALID_TARGET_SPEC")
        nf = gw.resolve_target("proj-p", "claude", caller=caller, instances=insts)
        self.assertEqual(nf["code"], "NOT_FOUND", "自己不能被解析为目标")
        state["insts"].append({**state["insts"][1], "wrap_pid": 1004, "tty": "/dev/ttys004", "keep_id": "K4", "note": "前端"})
        _, insts_amb = self._caller(gw)
        amb = gw.resolve_target("proj-p", "agy", caller=caller, instances=insts_amb)
        self.assertEqual(amb["code"], "AMBIGUOUS")
        self.assertEqual(len(amb["candidates"]), 2)
        by_note = gw.resolve_target("proj-p", "agy", "前端", caller=caller, instances=insts_amb)
        self.assertEqual(by_note["target"]["keep_id"], "K4")
        state["insts"].pop()

        # 身份
        ref = resolve()
        self.assertEqual(send(ref, who={"known": False})["code"], "UNKNOWN_CALLER")
        env_only, _ = self._caller(gw, pid=7777, env={"SHELLKEEP_WRAP_ID": "1001:1700000000000"})
        self.assertEqual(send(ref, who=env_only)["code"], "UNKNOWN_CALLER")

        # MISMATCH：调用方独立传入的期望值不符，且 target_ref 随即作废
        self.assertEqual(send(ref, agent="codex")["code"], "MISMATCH")
        self.assertEqual(send(ref)["code"], "STALE_TARGET")

        # SELF_TARGET
        with gw._lock:
            gw._target_refs["tr_self"] = {
                "wrap_pid": 1001, "started_at_ms": 1700000000000, "tty": "/dev/ttys001", "conversation_id": "c-1",
                "project_key": "aaaa1111:proj-p", "project_display": "proj-p", "agent": "claude", "keep_id": "K1",
                "terminal_id": "79", "issued_to": caller["wrap_id"], "expires_at": state["now"] + 60,
            }
        self.assertEqual(send("tr_self", agent="claude")["code"], "SELF_TARGET")

        # 跨项目：可以解析但发送一律拒绝，并推荐同项目候选
        ref_q = gw.resolve_target("proj-q", "agy", caller=caller, instances=insts)
        self.assertTrue(ref_q["cross_project"])
        cross = send(ref_q["target_ref"], project="proj-q")
        self.assertEqual(cross["code"], "CROSS_PROJECT_DENIED")
        self.assertEqual([c["keep_id"] for c in cross["candidates"]], ["K2"])

        # 过期
        ref_old = resolve()
        state["now"] += 61
        self.assertEqual(send(ref_old)["code"], "STALE_TARGET")

        # 目标对话变了 → STALE
        ref_cid = resolve()
        state["insts"][1]["last_conversation_id"] = "c-2-new"
        _, insts_cid = self._caller(gw)
        self.assertEqual(gw.send_to_terminal(ref_cid, "proj-p", "agy", "hi", caller=caller, instances=insts_cid)["code"], "STALE_TARGET")
        state["insts"][1]["last_conversation_id"] = "c-2"

        # 内容门禁
        ref = resolve()
        self.assertEqual(send(ref, text="/help")["code"], "COMMAND_PREFIX_BLOCKED")
        self.assertEqual(send(ref, text="  !rm -rf /")["code"], "COMMAND_PREFIX_BLOCKED")
        self.assertEqual(send(ref, text="\x1b/clear")["code"], "COMMAND_PREFIX_BLOCKED", "剥离控制字符后再判前缀")
        self.assertEqual(send(ref, text="中" * 1400)["code"], "TEXT_TOO_LONG")
        self.assertEqual(send(ref, text=" \n\x07 ")["code"], "EMPTY_TEXT")

        # 首次确认：dry_run 不建待确认、不消耗 ref、不写终端
        dry = send(ref, dry_run=True)
        self.assertTrue(dry["ok"] and dry["dry_run"] and dry["confirm_required"])
        self.assertEqual(state["sent"], [])
        self.assertEqual(gw.pending_confirms_public(), [])
        need = send(ref)
        self.assertEqual(need["code"], "CONFIRM_REQUIRED")
        pend = gw.pending_confirms_public()
        self.assertEqual(len(pend), 1)
        self.assertEqual(pend[0]["confirm_id"], need["confirm_id"])
        self.assertEqual(pend[0]["target"]["keep_id"], "K2")
        self.assertEqual(send(ref)["confirm_id"], need["confirm_id"], "重复请求复用同一条待确认")
        self.assertEqual(gw.confirm("cf_nope", "allow")["code"], "CONFIRM_NOT_FOUND")
        self.assertTrue(gw.confirm(need["confirm_id"], "allow")["allowed"])
        self.assertEqual(gw.pending_confirms_public(), [])

        # 正面空闲白名单门禁
        state["screens"] = ["working...\n", "working... more\n"]
        self.assertEqual(send(ref)["code"], "BUSY")
        state["screens"] = ["╭────╮\n│ > hello wor │\n╰────╯\n"]
        self.assertEqual(send(ref)["code"], "USER_TYPING")
        state["screens"] = ["Run command `rm x`?\nDo you want to proceed? (y/n)\n"]
        self.assertEqual(send(ref)["code"], "AWAITING_APPROVAL")
        state["screens"] = ["some random output without prompt\n"]
        self.assertEqual(send(ref)["code"], "UNKNOWN_STATE")
        state["screens"] = ["> \n"]
        state["tool_busy"] = True
        self.assertEqual(send(ref)["code"], "BUSY")
        state["tool_busy"] = False
        state["sid_map"]["/dev/ttys002"] = "85"
        self.assertEqual(send(ref)["code"], "STALE_TARGET", "TTY->SID 漂移必须拒绝")
        state["sid_map"]["/dev/ttys002"] = "80"
        self.assertEqual(state["sent"], [], "任何门禁失败都不能写终端")

        # 成功发送
        ref = resolve()
        long_text = "请检查 tests 目录下的失败用例\x1b[31m并修复\x07\n第二行说明" + "。" * 80 + "尾部全文标记"
        ok = send(ref, text=long_text)
        self.assertTrue(ok["ok"] and ok["sent"], ok)
        sid, payload = state["sent"][-1]
        self.assertEqual(sid, "80")
        self.assertTrue(payload.startswith(f"[ShellKeep 转发｜来自 proj-p/claude → 目标 proj-p/agy｜#{ok['audit_id']}] "))
        self.assertNotIn("\n", payload)
        self.assertNotIn("\x1b", payload)
        self.assertNotIn("\x07", payload)
        self.assertIn(" ⏎ 第二行说明", payload)
        # 一次性
        self.assertEqual(send(ref)["code"], "STALE_TARGET")
        # 审计：只存摘要 + 哈希
        rec = gw.audit_records()[-1]
        self.assertLessEqual(len(rec["summary"]), 60)
        self.assertEqual(len(rec["sha256"]), 64)
        audit_text = (engine.STATE_ROOT / "ai_audit.jsonl").read_text(encoding="utf-8")
        self.assertNotIn("尾部全文标记", audit_text, "审计不能存全文")
        self.assertEqual((engine.STATE_ROOT / "ai_audit.jsonl").stat().st_mode & 0o777, 0o600)
        self.assertEqual(gw.last_flash["wrap_pid"], 1002)
        self.assertEqual(gw.last_flash["audit_id"], ok["audit_id"])

        # 限频：同一目标 2 秒冷却；同一来源每分钟最多 3 条
        self.assertEqual(send(resolve())["code"], "RATE_LIMITED")
        state["now"] += 2.5
        self.assertTrue(send(resolve())["ok"])
        state["now"] += 2.5
        self.assertTrue(send(resolve())["ok"])
        state["now"] += 2.5
        self.assertEqual(send(resolve())["code"], "RATE_LIMITED")
        state["now"] += 61
        self.assertTrue(send(resolve())["ok"])

        # 首次确认开关关闭时无需确认；拒绝的确认不放行
        gw2, state2 = self._make_gateway(require_confirm=True)
        caller2, insts2 = self._caller(gw2)
        r2 = gw2.resolve_target("proj-p", "agy", caller=caller2, instances=insts2)["target_ref"]
        need2 = gw2.send_to_terminal(r2, "proj-p", "agy", "hi", caller=caller2, instances=insts2)
        self.assertFalse(gw2.confirm(need2["confirm_id"], "deny")["allowed"])
        self.assertEqual(gw2.send_to_terminal(r2, "proj-p", "agy", "hi", caller=caller2, instances=insts2)["code"], "CONFIRM_REQUIRED")
        state2["access"]["require_first_send_confirm"] = False
        self.assertTrue(gw2.send_to_terminal(r2, "proj-p", "agy", "hi", caller=caller2, instances=insts2)["ok"])

        # 不支持受保护发送的宿主
        state2["insts"][1]["app"] = "iTerm2"
        caller3, insts3 = self._caller(gw2)
        state2["now"] += 5
        r3 = gw2.resolve_target("proj-p", "agy", caller=caller3, instances=insts3)["target_ref"]
        self.assertEqual(gw2.send_to_terminal(r3, "proj-p", "agy", "hi", caller=caller3, instances=insts3)["code"], "SEND_UNSUPPORTED")

    def test_prompt_classifier_whitelist_and_override(self) -> None:
        from unittest import mock
        from core import ai_gateway

        cl = ai_gateway.classify_prompt_screen
        self.assertEqual(cl("output\n╭──────╮\n│ >    │\n╰──────╯\n  ? for shortcuts\n", "claude"), "IDLE")
        self.assertEqual(cl('│ > Try "refactor foo.py" │\n', "claude"), "IDLE")
        self.assertEqual(cl("\x1b[2m›\x1b[0m Ask Codex to do anything\n", "codex"), "IDLE")
        self.assertEqual(cl("› fix the bug please\n", "codex"), "USER_TYPING")
        self.assertEqual(cl("> \n", "agy"), "IDLE")
        self.assertEqual(
            cl(
                "────────────\n> Auto mode: edits & safe commands auto-approved (shift+tab to cycle)\n────── ctx 80% ──\n? for shortcuts   auto · Gemini Carbon · medium\n✓ 耗时 0s · 18:09:43 完成  │  上下文 80% (465k)\n",
                "agy",
            ),
            "IDLE",
        )
        self.assertEqual(
            cl(
                '────────────\n❯\xa0Try "create a util logging.py that…"\n────────────\n  🤖 Opus 5.6 | 💰 $0.00 session / $0.00 today | 🧠 0 (0%)\n  ⏵⏵ auto mode on (shift+tab to cycle)\n',
                "claude",
            ),
            "IDLE",
        )
        self.assertEqual(
            cl(
                "────────────\n› Ask Codex to do anything\n────────────\n  GPT-6.3 Astra · ChatGPT low · /private/tmp/proj · 读取并回复\n  来信 #m_c09a028682f0\n  ← for agents · ? for shortcuts   ⚠ 1 warning · f2 to view\n",
                "codex",
            ),
            "IDLE",
        )
        self.assertEqual(
            cl(
                "────────────\n\n────────────\n/private/tmp/proj (main)\n$0.000 (sub) 0.0%/1.0M (auto)   gemini-4-hydrogen • medium\n",
                "pi",
            ),
            "IDLE",
        )
        self.assertEqual(
            cl(
                "────────────\ndraft_check\n────────────\n/private/tmp/proj (main)\n$0.000 (sub) 0.0%/1.0M (auto)   gemini-4-hydrogen • medium\n",
                "pi",
            ),
            "USER_TYPING",
        )
        self.assertEqual(cl("$ \n", "agy"), "UNKNOWN_STATE")
        self.assertEqual(cl("", "agy"), "UNKNOWN_STATE")
        with mock.patch.dict(os.environ, {"SHELLKEEP_AI_IDLE_PROMPTS": json.dumps({"agy": [r"^\$\s*$"]})}):
            self.assertEqual(cl("$ \n", "agy"), "IDLE")
        self.assertEqual(ai_gateway.sanitize_send_text("a\x00b\x1b[0mc\r\nd\x9be"), "ab[0mc\nde")

    # ---------- 5. MCP 协议 + HTTP 接口 ----------
    def test_mcp_stdio_protocol_and_daemon_unavailable(self) -> None:
        import io
        from core import mcp_server

        calls: list = []

        def fake_daemon(path, payload):
            calls.append((path, payload))
            if path == "/api/ai/terminals":
                return {"ok": True, "scope": payload.get("scope"), "terminals": [{"keep_id": "K2"}], "other_projects_count": 0}
            return {"ok": True, "path": path}

        msgs = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26"}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
            {"jsonrpc": "2.0", "id": 3, "method": "resources/list"},
            {"jsonrpc": "2.0", "id": 4, "method": "resources/read", "params": {"uri": mcp_server.RESOURCE_URI}},
            {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "whoami", "arguments": {}}},
            {"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "list_terminals", "arguments": {"scope": "all"}}},
            {"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "resolve_target", "arguments": {"project": "p", "agent": "agy"}}},
            {"jsonrpc": "2.0", "id": 8, "method": "tools/call", "params": {"name": "send_to_terminal", "arguments": {"target_ref": "r", "expected_project": "p", "expected_agent": "agy", "text": "hi"}}},
            {"jsonrpc": "2.0", "id": 9, "method": "no/such"},
        ]

        def run(framing: str) -> dict:
            if framing == "lsp":
                raw = b"".join(
                    f"Content-Length: {len(json.dumps(m).encode())}\r\n\r\n".encode() + json.dumps(m).encode() for m in msgs
                )
            else:
                raw = b"".join(json.dumps(m).encode() + b"\n" for m in msgs)
            out = io.BytesIO()
            self.assertEqual(mcp_server.serve(io.BytesIO(raw), out, daemon=fake_daemon), 0)
            data = out.getvalue()
            replies = []
            if framing == "lsp":
                while data:
                    head, _, rest = data.partition(b"\r\n\r\n")
                    length = int(head.split(b":")[1])
                    replies.append(json.loads(rest[:length]))
                    data = rest[length:]
            else:
                replies = [json.loads(x) for x in data.splitlines() if x.strip()]
            return {r["id"]: r for r in replies}

        for framing in ("lsp", "line"):
            calls.clear()
            res = run(framing)
            self.assertNotIn(None, res, "通知不应有回复")
            init = res[1]["result"]
            self.assertEqual(init["protocolVersion"], "2025-03-26")
            self.assertEqual(init["serverInfo"]["name"], "shellkeep")
            self.assertIn("list_terminals", init["instructions"])
            self.assertIn("跨项目", init["instructions"])
            self.assertEqual(
                {t["name"] for t in res[2]["result"]["tools"]},
                {
                    "whoami",
                    "list_terminals",
                    "resolve_target",
                    "send_to_terminal",
                    "ask_terminal",
                    "read_message",
                    "reply_terminal",
                    "wait_for_reply",
                    "ask_gemini_app",
                    "gemini_app_gc",
                },
            )
            self.assertEqual(res[3]["result"]["resources"][0]["uri"], "shellkeep://project/current/terminals")
            self.assertIn("K2", res[4]["result"]["contents"][0]["text"])
            self.assertFalse(res[5]["result"]["isError"])
            self.assertEqual(res[6]["result"]["structuredContent"]["scope"], "all")
            self.assertEqual([c[0] for c in calls], ["/api/ai/terminals", "/api/ai/whoami", "/api/ai/terminals", "/api/ai/resolve", "/api/ai/send"])
            self.assertEqual(res[9]["error"]["code"], -32601)

        # 守护进程离线：只读降级（stale），解析/发送严格拒绝
        def offline(path, payload):
            raise mcp_server.DaemonUnavailable("refused")

        from unittest import mock

        with mock.patch.object(engine, "resolve_ighostvt_cli_bin", side_effect=AssertionError("离线时绝不能直调 ighostvt-cli")):
            self.assertEqual(mcp_server.run_tool("resolve_target", {"project": "p", "agent": "agy"}, offline)["code"], "DAEMON_UNAVAILABLE")
            self.assertEqual(mcp_server.run_tool("send_to_terminal", {"target_ref": "r"}, offline)["code"], "DAEMON_UNAVAILABLE")
        ui_config.update_ui_config_atomic(lambda c: c["ai_access"].__setitem__("mode", "read_only"))
        listed = mcp_server.run_tool("list_terminals", {}, offline)
        self.assertTrue(listed["ok"])
        self.assertTrue(listed["stale"])
        ui_config.update_ui_config_atomic(lambda c: c["ai_access"].__setitem__("mode", "off"))
        self.assertEqual(mcp_server.run_tool("whoami", {}, offline)["code"], "AI_ACCESS_DISABLED")

    def test_ai_http_api_auth_status_and_mcp_config(self) -> None:
        from unittest import mock
        from core import ai_gateway, mcp_server

        httpd, token, svc = create_http_server(host="127.0.0.1", port=0, preferred_provider="native")
        port = httpd.server_address[1]
        thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        thread.start()
        try:
            gw_tmp, state = self._make_gateway(require_confirm=True)
            gw = svc.ai_gateway
            for attr in ("clock", "mono", "sleep", "instances_loader", "proc_graph_loader", "cwd_reader", "sid_details_loader",
                         "capture_fn", "send_fn", "tool_children_fn", "cid_reader", "proc_start_reader", "pid_alive",
                         "activity_reader"):
                setattr(gw, attr, getattr(gw_tmp, attr))
            svc.ai_peer_pid_resolver = lambda client_ip, client_port, server_port: 5001

            def call(path, body=None, headers=None):
                req = Request(
                    f"http://127.0.0.1:{port}{path}",
                    data=json.dumps(body or {}).encode("utf-8"),
                    headers={"Content-Type": "application/json", **(headers or {})},
                    method="POST",
                )
                try:
                    with urlopen(req, timeout=12) as resp:
                        return resp.status, json.loads(resp.read().decode("utf-8"))
                except HTTPError as exc:
                    return exc.code, json.loads(exc.read().decode("utf-8"))

            cfg = ui_config.load_ui_config()
            ai_tok = cfg["ai_access"]["ai_token"]
            self.assertTrue(ai_tok)
            self.assertNotEqual(ai_tok, cfg["web_access"]["token"], "AI 令牌必须与管理 Key 分离")
            self.assertNotIn(ai_tok, json.dumps(ui_config.export_light_config()), "导出配置绝不含 AI 令牌")
            self.assertNotIn("ai_token", json.dumps(ui_config.sanitize_config_for_response(cfg)))

            # 鉴权：管理 Key 不能调 AI 接口，AI 令牌不能调管理接口
            self.assertEqual(call("/api/ai/terminals")[0], 401)
            self.assertEqual(call("/api/ai/terminals", headers={"X-AgyKeep-Token": token})[0], 401)
            self.assertEqual(call("/api/ai/confirm", {"confirm_id": "x"}, headers={"X-ShellKeep-AI-Token": ai_tok})[0], 401)
            self.assertEqual(call("/api/config", {}, headers={"X-ShellKeep-AI-Token": ai_tok})[0], 401)
            ai_h = {"X-ShellKeep-AI-Token": ai_tok}
            with mock.patch.object(engine, "_LAST_PROC_GRAPH", {}), \
                 mock.patch.object(engine, "resolve_ighostvt_sid_map", return_value=({"/dev/ttys002": "80"}, [])):
                self.assertEqual(call("/api/ai/whoami", headers=ai_h)[1]["code"], "AI_ACCESS_DISABLED")
                code_cfg, res_cfg = call("/api/config", {"ai_access": {"mode": "same_project_send", "require_first_send_confirm": True, "ai_token": "hack"}}, headers={"X-AgyKeep-Token": token})
                self.assertEqual(code_cfg, 200)
                self.assertEqual(res_cfg["config"]["ai_access"]["mode"], "same_project_send")
                self.assertEqual(ui_config.load_ui_config()["ai_access"]["ai_token"], ai_tok, "页面不能改写 AI 令牌")
                who = call("/api/ai/whoami", headers=ai_h)[1]
                self.assertEqual(who["caller"]["keep_id"], "K1")
                lst = call("/api/ai/terminals", {"scope": "current_project"}, headers=ai_h)[1]
                self.assertEqual([t["keep_id"] for t in lst["terminals"]], ["K1", "K2"])
                ref = call("/api/ai/resolve", {"project": "proj-p", "agent": "agy"}, headers=ai_h)[1]["target_ref"]
                need = call("/api/ai/send", {"target_ref": ref, "expected_project": "proj-p", "expected_agent": "agy", "text": "你好"}, headers=ai_h)[1]
                self.assertEqual(need["code"], "CONFIRM_REQUIRED")
                with mock.patch.object(svc, "_resolve_provider", return_value=DummyProvider()), \
                     mock.patch.object(svc, "_refresh_procs_sync", return_value=([dict(state["insts"][1])], [])):
                    st = svc.get_status(force_procs=True)
                self.assertEqual(st["pending_ai_confirms"][0]["confirm_id"], need["confirm_id"])
                self.assertNotIn("ai_token", json.dumps(st["ai_access"]))
                self.assertNotIn(ai_tok, json.dumps(st))
                inst0 = st["instances"][0]
                for key in ("keep_id", "terminal_id", "terminal_label", "project_key", "worktree_branch", "activity", "idle_seconds", "capabilities", "can_send"):
                    self.assertIn(key, inst0)
                self.assertEqual(inst0["terminal_label"], "iGhostVT #80")
                self.assertTrue(inst0["can_send"])
                self.assertEqual(call("/api/ai/confirm", {"confirm_id": need["confirm_id"], "decision": "allow"}, headers={"X-AgyKeep-Token": token})[0], 200)
                sent = call("/api/ai/send", {"target_ref": ref, "expected_project": "proj-p", "expected_agent": "agy", "text": "你好"}, headers=ai_h)[1]
                self.assertTrue(sent["ok"], sent)
                with mock.patch.object(svc, "_resolve_provider", return_value=DummyProvider()), \
                     mock.patch.object(svc, "_refresh_procs_sync", return_value=([dict(state["insts"][1])], [])):
                    st2 = svc.get_status(force_procs=True)
                self.assertEqual(st2["last_ai_send_flash"]["keep_id"], "K2")
                self.assertEqual(st2["pending_ai_confirms"], [])

                # MCP 薄客户端走真实 HTTP
                with mock.patch.dict(os.environ, {"SHELLKEEP_UI_PORT": str(port)}):
                    via_mcp = mcp_server.run_tool("list_terminals", {"scope": "all"})
                self.assertEqual(len(via_mcp["terminals"]), 3)

            # 局域网来源一律拒绝 AI 接口与确认接口
            self.assertTrue(is_blocked_for_client("/api/ai/confirm", "192.168.1.9"))
            self.assertTrue(is_blocked_for_client("/api/ai/mcp-config", "192.168.1.9"))

            # MCP 配置：预览 + 合并写入，不覆盖已有服务器
            prev = call("/api/ai/mcp-config", {"client": "codex", "action": "preview"}, headers={"X-AgyKeep-Token": token})[1]
            self.assertIn("[mcp_servers.shellkeep]", prev["snippet"])
            self.assertFalse(prev["written"])
            fake_home = Path(self._tmp.name) / "home"
            (fake_home / ".codex").mkdir(parents=True)
            (fake_home / ".codex" / "config.toml").write_text('model = "x"\n\n[mcp_servers.other]\ncommand = "o"\n', encoding="utf-8")
            r1 = ai_gateway.write_mcp_config("codex", home=fake_home)
            r2 = ai_gateway.write_mcp_config("codex", home=fake_home)
            toml_txt = (fake_home / ".codex" / "config.toml").read_text(encoding="utf-8")
            self.assertTrue(r1["written"])
            self.assertTrue(r2["already"])
            self.assertIn("[mcp_servers.other]", toml_txt)
            self.assertEqual(toml_txt.count("[mcp_servers.shellkeep]"), 1)
            (fake_home / ".gemini" / "config").mkdir(parents=True)
            (fake_home / ".gemini" / "config" / "mcp_config.json").write_text(json.dumps({"mcpServers": {"markstack": {"serverUrl": "u"}}}), encoding="utf-8")
            self.assertTrue(ai_gateway.write_mcp_config("antigravity", home=fake_home)["written"])
            merged = json.loads((fake_home / ".gemini" / "config" / "mcp_config.json").read_text(encoding="utf-8"))
            self.assertEqual(set(merged["mcpServers"]), {"markstack", "shellkeep"})
            self.assertEqual(merged["mcpServers"]["shellkeep"]["args"][-1], "mcp")
            (fake_home / ".gemini" / "config" / "mcp_config.json").write_text("{bad", encoding="utf-8")
            with self.assertRaises(ValueError):
                ai_gateway.write_mcp_config("antigravity", home=fake_home)
            fake_runs: list = []
            with mock.patch.object(ai_gateway.shutil, "which", return_value="/usr/local/bin/claude"):
                res_cl = ai_gateway.write_mcp_config(
                    "claude", home=fake_home,
                    runner=lambda cmd, **kw: fake_runs.append(cmd) or subprocess.CompletedProcess(cmd, 0, "", ""),
                )
            self.assertTrue(res_cl["written"])
            self.assertEqual(fake_runs[0][1:6], ["mcp", "add", "--scope", "user", "shellkeep"])
        finally:
            httpd.shutdown()
            httpd.server_close()

    def test_focus_fallbacks_wrap_env_injection_and_frontend_markers(self) -> None:
        from unittest import mock

        svc = server.AgyKeepStateService(preferred_provider="native")
        ran: list = []

        def fake_run(cmd, **kwargs):
            ran.append(list(cmd))
            if cmd[:1] == ["osascript"]:
                return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="execution error: Not authorized to send Apple events to Terminal. (-1743)")
            if "list-panes" in cmd:
                return subprocess.CompletedProcess(cmd, 0, stdout="%7\tmain:1.0\t/dev/ttys012\n", stderr="")
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        with mock.patch.object(server.subprocess, "run", side_effect=fake_run):
            code, res = svc.focus_terminal({"app": "Terminal", "tty": "/dev/ttys005"})
        self.assertEqual(code, 200)
        self.assertTrue(res["focused"])
        self.assertIn("自动化", res["message"])
        self.assertIn(["open", "-a", "Terminal"], ran)

        ran.clear()
        with mock.patch.object(server.subprocess, "run", side_effect=fake_run), \
             mock.patch.object(server.shutil, "which", return_value="/opt/homebrew/bin/tmux"):
            _, res_t = svc.focus_terminal({"app": "tmux", "terminal_id": "%7", "outer_app": "iTerm2"})
            _, res_bad = svc.focus_terminal({"app": "tmux", "terminal_id": "%7; rm -rf /"})
        self.assertTrue(res_t["focused"])
        self.assertIn(["open", "-a", "iTerm"], ran)
        self.assertIn(["/opt/homebrew/bin/tmux", "select-pane", "-t", "%7"], ran)
        self.assertFalse(res_bad["focused"])
        self.assertFalse(any("rm -rf" in " ".join(c) for c in ran))
        # P2-09：窗格不存在或窗格 TTY 与实例对不上时，不定位、也不前置外层应用
        ran.clear()
        with mock.patch.object(server.subprocess, "run", side_effect=fake_run), \
             mock.patch.object(server.shutil, "which", return_value="/opt/homebrew/bin/tmux"):
            _, res_gone = svc.focus_terminal({"app": "tmux", "terminal_id": "%9", "outer_app": "iTerm2"})
            _, res_tty = svc.focus_terminal({"app": "tmux", "terminal_id": "%7", "tty": "/dev/ttys099", "outer_app": "iTerm2"})
        self.assertFalse(res_gone["focused"])
        self.assertFalse(res_tty["focused"])
        self.assertNotIn(["open", "-a", "iTerm"], ran)
        self.assertFalse(any("select-pane" in c for c in ran))

        ran.clear()
        with mock.patch.object(server.subprocess, "run", side_effect=fake_run), \
             mock.patch.object(server, "_app_seems_running", return_value=True):
            _, res_g = svc.focus_terminal({"app": "Ghostty", "tty": "/dev/ttys009"})
        self.assertTrue(res_g["focused"])
        self.assertEqual(ran, [["open", "-a", "Ghostty"]], "Ghostty 不应跑 AppleScript，也不应被当成 iGhostVT")

        # wrap 端到端：实例文件写入双编号字段，子进程拿到 SHELLKEEP_* 环境变量
        work = Path(self._tmp.name) / "wrapproj"
        work.mkdir()
        (work / "AGENTS.md").write_text("# p", encoding="utf-8")
        env_dump = Path(self._tmp.name) / "child_env.json"
        fake_cli = Path(self._tmp.name) / "fake_cli.py"
        fake_cli.write_text(
            "import json, os, sys\n"
            f"open({str(env_dump)!r}, 'w').write(json.dumps({{k: v for k, v in os.environ.items() if k.startswith('SHELLKEEP_')}}))\n",
            encoding="utf-8",
        )
        fake_cli.chmod(0o755)
        wrapper = Path(self._tmp.name) / "fake_agy"
        wrapper.write_text(f"#!/bin/sh\nexec {sys.executable} {fake_cli} \"$@\"\n", encoding="utf-8")
        wrapper.chmod(0o755)
        env = {
            **os.environ,
            **_state_env(engine.STATE_ROOT),
            "AGY_REAL_BIN": str(wrapper),
            "TERM_PROGRAM": "iTerm.app",
            "ITERM_SESSION_ID": "w1t2p0:ABC",
        }
        env.pop("TMUX", None)
        env.pop("SHELLKEEP_WRAP_ID", None)
        proc = subprocess.run(
            [sys.executable, "-c", "import sys; sys.path.insert(0, %r); from core import engine; sys.exit(engine.run_wrap_loop([], agent='agy'))" % str(PROJECT_ROOT)],
            cwd=work, env=env, capture_output=True, text=True, timeout=30, stdin=subprocess.DEVNULL,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        child_env = json.loads(env_dump.read_text(encoding="utf-8"))
        self.assertRegex(child_env["SHELLKEEP_WRAP_ID"], r"^\d+:\d{13}$")
        self.assertRegex(child_env["SHELLKEEP_KEEP_ID"], r"^K\d+$")
        self.assertEqual(child_env["SHELLKEEP_AGENT"], "agy")
        self.assertEqual(child_env["SHELLKEEP_PROJECT"], "wrapproj")
        self.assertEqual(child_env["SHELLKEEP_TERMINAL_APP"], "iTerm2")
        self.assertEqual(os.path.realpath(child_env["SHELLKEEP_CWD"]), os.path.realpath(str(work)))
        self.assertIn("SHELLKEEP_TTY", child_env)
        ids = json.loads((engine.STATE_ROOT / "terminal_ids.json").read_text(encoding="utf-8"))
        self.assertIn(child_env["SHELLKEEP_WRAP_ID"], ids["assigned"])

        # 前端标识
        idx_html = (PROJECT_ROOT / "web" / "index.html").read_text(encoding="utf-8")
        pop_html = (PROJECT_ROOT / "web" / "popover.html").read_text(encoding="utf-8")
        for marker in ("aiAccessModalBody", "footerAiBtn", "openAiAccessFromSettingsBtn", "data-ai-confirm", "data-ai-mcp-client", "formatKeepId", "activityBadgeLabel",
                       "ai-flash", "/api/ai/confirm", "/api/ai/mcp-config", "shellkeep:project=", "prefers-reduced-motion"):
            self.assertIn(marker, idx_html)
        for marker in ("data-ai-confirm", "formatKeepId", "ai-flash", "shellkeep:project="):
            self.assertIn(marker, pop_html)
        self.assertIn('eval "$(shellkeep shell-init)"', idx_html)

    # ======================================================================
    # 2026-12-16 联合审计回归（P0 / P1 / P2 + Codex 8 类测试盲区）
    # ======================================================================
    def _make_rich_gateway(self, require_confirm: bool = False):
        """在基础网关上补齐同项目多个目标（K4/K5/K6），便于并发与限频测试。"""
        gw, state = self._make_gateway(require_confirm=require_confirm)
        base = dict(state["insts"][1])
        for idx, tty_no in ((4, "004"), (5, "005"), (6, "006")):
            state["insts"].append({**base, "wrap_pid": 1000 + idx, "child_pid": 2000 + idx, "tty": f"/dev/ttys{tty_no}",
                                   "keep_id": f"K{idx}", "last_conversation_id": f"c-{idx}", "note": f"助手{idx}"})
            state["sid_map"][f"/dev/ttys{tty_no}"] = str(80 + idx)
        return gw, state

    def test_audit_tail_predicate_three_adapters(self) -> None:
        """盲区 1：长有效事件后紧跟大量 progress / token_count / CHECKPOINT，尾行解析不能被遮蔽。"""
        from unittest import mock
        from core.adapters import agy as agy_mod, claude as claude_mod, codex as codex_mod, get_adapter, read_jsonl_tail

        root = Path(self._tmp.name)
        cid = "22222222-3333-4444-5555-666666666666"

        def write(path: Path, events: list) -> None:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("".join(json.dumps(e, ensure_ascii=False) + "\n" for e in events), encoding="utf-8")

        long_text = "长" * 3500  # ≈10KB，超过 4KB 首读窗口
        # AGY：长 PLANNER_RESPONSE DONE + 40 条 CHECKPOINT / SYSTEM_MESSAGE
        agy_home = root / "agy-home"
        transcript = agy_home / "brain" / cid / ".system_generated" / "logs" / "transcript.jsonl"
        noise = [{"type": "CHECKPOINT" if i % 2 else "SYSTEM_MESSAGE", "status": "DONE", "pad": "x" * 250} for i in range(40)]
        write(transcript, [{"type": "USER_INPUT", "status": "DONE"},
                           {"type": "PLANNER_RESPONSE", "status": "DONE", "thinking": long_text}, *noise])
        with mock.patch.object(agy_mod, "AGY_CLI_HOME", agy_home):
            d = get_adapter("agy").detect_activity_detail(cid)
        self.assertEqual((d["activity"], d["turn_finished"]), ("idle", True), d)
        # 无谓词时 4KB 窗口只能看到噪声（证明场景确实会遮蔽），带谓词时扩窗找到有效事件
        self.assertTrue(all(e["type"] in ("CHECKPOINT", "SYSTEM_MESSAGE") for e in read_jsonl_tail(transcript)))
        with_pred = read_jsonl_tail(transcript, predicate=lambda e: e.get("type") == "PLANNER_RESPONSE")
        self.assertTrue(any(e.get("type") == "PLANNER_RESPONSE" for e in with_pred))

        # Claude：长 assistant end_turn + 40 条 progress
        claude_home = root / "claude-home"
        sess = claude_home / "projects" / "-tmp-y" / f"{cid}.jsonl"
        cl_ad = get_adapter("claude")
        cl_ad._session_path_cache.clear()
        write(sess, [{"type": "user", "message": {"content": "hi"}},
                     {"type": "assistant", "message": {"stop_reason": "end_turn", "content": [{"type": "text", "text": long_text}]}},
                     *[{"type": "progress", "data": "y" * 250} for _ in range(40)]])
        with mock.patch.object(claude_mod, "CLAUDE_HOME", claude_home):
            d = cl_ad.detect_activity_detail(cid)
        cl_ad._session_path_cache.clear()
        self.assertEqual((d["activity"], d["turn_finished"]), ("idle", True), d)

        # Codex：长 function_call + 40 条 token_count → 仍判执行工具
        codex_home = root / "codex-home"
        rollout = codex_home / "sessions" / "2026" / "12" / "16" / f"rollout-2026-12-16T11-00-00-{cid}.jsonl"
        cx_ad = get_adapter("codex")
        cx_ad._session_path_cache.clear()
        cx_ad._session_miss_until.clear()
        write(rollout, [{"type": "response_item", "payload": {"type": "function_call", "arguments": long_text}},
                        *[{"type": "event_msg", "payload": {"type": "token_count", "pad": "z" * 250}} for _ in range(40)]])
        with mock.patch.object(codex_mod, "CODEX_HOME", codex_home):
            d = cx_ad.detect_activity_detail(cid)
        cx_ad._session_path_cache.clear()
        self.assertEqual(d["activity"], "running_tool", d)

        # 暂停失败保持独立失败态，不冒充「已暂停」
        self.assertEqual(get_adapter("agy").detect_activity_detail(cid, state="stop_failed")["signal"], "state:stop_failed")
        self.assertNotEqual(get_adapter("agy").detect_activity_detail(cid, state="stop_failed")["activity"], "paused")

    def test_audit_concurrent_target_ref_and_rate_limits(self) -> None:
        """盲区 2：4 线程复用同一 target_ref 恰好成功 1 次；并发限频不超额；失败归还额度。"""
        gw, state = self._make_rich_gateway()
        caller, insts = self._caller(gw)
        gw.sleep = lambda _sec: time.sleep(0.03)
        lock = threading.Lock()
        sent: list = []

        def slow_send(sid, payload):
            time.sleep(0.02)
            with lock:
                sent.append(sid)
            return True

        gw.send_fn = slow_send
        ref = gw.resolve_target("proj-p", "agy", "助手4", caller=caller, instances=insts)["target_ref"]
        results: list = []

        def worker(r):
            res = gw.send_to_terminal(r, "proj-p", "agy", "并发测试", caller=caller, instances=insts)
            with lock:
                results.append(res)

        threads = [threading.Thread(target=worker, args=(ref,)) for _ in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(10)
        self.assertEqual(sum(1 for r in results if r.get("ok")), 1, results)
        self.assertEqual(len(sent), 1)
        self.assertTrue(all(r.get("code") == "STALE_TARGET" for r in results if not r.get("ok")))

        # 同一目标冷却：刚发完再发同一目标被拒
        ref_again = gw.resolve_target("proj-p", "agy", "助手4", caller=caller, instances=insts)["target_ref"]
        self.assertEqual(gw.send_to_terminal(ref_again, "proj-p", "agy", "hi", caller=caller, instances=insts)["code"], "RATE_LIMITED")

        # 并发向 4 个不同目标发送：来源每分钟最多 3 条（已用 1 条），只能再成功 2 条
        state["now"] += 3
        refs = [gw.resolve_target("proj-p", "agy", note, caller=caller, instances=insts)["target_ref"] for note in ("助手5", "助手6")]
        refs.append(gw.resolve_target("proj-p", "agy", "助手4", caller=caller, instances=insts)["target_ref"])
        results.clear()
        sent.clear()
        threads = [threading.Thread(target=worker, args=(r,)) for r in refs]
        for t in threads:
            t.start()
        for t in threads:
            t.join(10)
        self.assertEqual(sum(1 for r in results if r.get("ok")), 2, results)
        self.assertEqual([r["code"] for r in results if not r.get("ok")], ["RATE_LIMITED"])

        # 写入失败时归还来源额度预留
        gw2, state2 = self._make_rich_gateway()
        caller2, insts2 = self._caller(gw2)
        gw2.send_fn = lambda sid, payload: False
        for note in ("助手4", "助手5", "助手6"):
            r = gw2.resolve_target("proj-p", "agy", note, caller=caller2, instances=insts2)["target_ref"]
            self.assertEqual(gw2.send_to_terminal(r, "proj-p", "agy", "hi", caller=caller2, instances=insts2)["code"], "SEND_FAILED")
        self.assertEqual(len(gw2._src_rate.get(caller2["wrap_id"], [])), 0, "失败必须归还额度")
        self.assertEqual(gw2._target_inflight, set())
        gw2.send_fn = lambda sid, payload: True
        state2["now"] += 3
        r_ok = gw2.resolve_target("proj-p", "agy", "助手4", caller=caller2, instances=insts2)["target_ref"]
        self.assertTrue(gw2.send_to_terminal(r_ok, "proj-p", "agy", "hi", caller=caller2, instances=insts2)["ok"])

    def test_audit_p0_project_identity_isolation(self) -> None:
        """盲区 3：P0-01 跨项目实时 cwd、嵌套项目、project_unknown、PID 复用一律拒发。"""
        gw, state = self._make_gateway()
        caller, insts = self._caller(gw)
        self.assertTrue(caller["verified"])
        ref = gw.resolve_target("proj-p", "agy", caller=caller, instances=insts)["target_ref"]

        # 实时 cwd 落在另一个独立项目
        gw.cwd_reader = lambda pid: "/w/proj-q/src"
        moved, insts_m = self._caller(gw)
        self.assertFalse(moved["verified"])
        self.assertTrue(moved["project_mismatch"])
        self.assertEqual(gw.resolve_target("proj-p", "agy", caller=moved, instances=insts_m)["code"], "PROJECT_MISMATCH")
        self.assertEqual(gw.send_to_terminal(ref, "proj-p", "agy", "hi", caller=moved, instances=insts_m)["code"], "PROJECT_MISMATCH")

        # 嵌套独立项目：/w/proj-p/nested 是另一个受管项目的根，全局最长根匹配必须选中它
        state["insts"].append({**state["insts"][2], "wrap_pid": 1009, "child_pid": 2009, "tty": "/dev/ttys009", "keep_id": "K9",
                               "cwd": "/w/proj-p/nested", "project_key": "cccc3333:nested", "project_display": "nested",
                               "project_root": "/w/proj-p/nested"})
        gw.cwd_reader = lambda pid: "/w/proj-p/nested/lib"
        nested, _ = self._caller(gw)
        self.assertTrue(nested["project_mismatch"])
        self.assertFalse(nested["verified"])
        state["insts"].pop()

        # 同项目 worktree / 子目录仍然通过
        state["insts"].append({**state["insts"][1], "wrap_pid": 1010, "child_pid": 2010, "tty": "/dev/ttys010", "keep_id": "K10",
                               "cwd": "/w/proj-p-wt", "project_root": "/w/proj-p-wt", "worktree_branch": "feat-x"})
        gw.cwd_reader = lambda pid: "/w/proj-p-wt/src"
        wt, _ = self._caller(gw)
        self.assertTrue(wt["verified"])
        self.assertEqual(wt["worktree_branch"], "feat-x")
        state["insts"].pop()

        # 读不到调用方实时 cwd：项目未知，拒发
        gw.cwd_reader = lambda pid: ""
        blind, insts_b = self._caller(gw)
        self.assertEqual(blind["project_key"], "project_unknown")
        ref_b = gw.resolve_target("proj-p", "agy", caller=caller, instances=insts)["target_ref"]
        self.assertEqual(gw.send_to_terminal(ref_b, "proj-p", "agy", "hi", caller=blind, instances=insts_b)["code"], "PROJECT_UNKNOWN")
        gw.cwd_reader = lambda pid: "/w/proj-p/sub"

        # 目标侧 project_unknown
        state["insts"][1]["project_key"] = "project_unknown"
        caller_u, insts_u = self._caller(gw)
        ref_u = gw.resolve_target("proj-p", "agy", caller=caller_u, instances=insts_u)["target_ref"]
        self.assertEqual(gw.send_to_terminal(ref_u, "proj-p", "agy", "hi", caller=caller_u, instances=insts_u)["code"], "PROJECT_UNKNOWN")
        state["insts"][1]["project_key"] = "aaaa1111:proj-p"

        # 来源侧 wrap 自身项目未知
        state["insts"][0]["project_key"] = "project_unknown"
        src_u, insts_su = self._caller(gw)
        self.assertEqual(src_u["project_key"], "project_unknown")
        state["insts"][0]["project_key"] = "aaaa1111:proj-p"

        # P1-10：进程链命中的 wrap PID 被复用（系统启动时间与登记不符）→ 不算已验证
        gw.proc_start_reader = lambda pid: 1700000000000 + 60_000 if pid == 1001 else 0
        reused, _ = self._caller(gw)
        self.assertFalse(reused.get("verified"))
        gw.proc_start_reader = lambda pid: 1700000000000 + 1_200 if pid == 1001 else 0
        ok_tol, _ = self._caller(gw)
        self.assertTrue(ok_tol["verified"], "误差在 5 秒内仍认")

    def test_live_e2e_ighostvt_list_new_column_format(self) -> None:
        """真机实测回归：新版 ighostvt-cli list 为 `SID PROCESS SIZE ATTACHED LOCK CWD`（ATTACHED=yes/no），
        旧解析按固定下标把 LOCK 列 `-` 当状态，导致全部会话不算 attached、受保护发送全被拒。"""
        from unittest import mock

        new_fmt = (
            "SID  PROCESS  SIZE    ATTACHED  LOCK  CWD\n"
            "65   Python   124x55  no        -     ~\n"
            "98   Python   115x55  yes       -     /private/tmp/e2e/proj alpha\n"
            "99   zsh      98x48   yes       keyboard  ~/w/hub\n"
        )
        rows = engine._parse_ighostvt_list(new_fmt)
        self.assertEqual(
            rows,
            [
                ("65", "Python", "~", "detached"),
                ("98", "Python", "/private/tmp/e2e/proj alpha", "attached"),
                ("99", "zsh", "~/w/hub", "attached"),
            ],
        )
        # 旧格式保持兼容
        old_fmt = "ID   PROCESS  COLS ROWS STATE     CWD\n80 zsh 120 40 attached ~/w/hub\n85 zsh 120 40 detached ~/w/hub\n"
        self.assertEqual([r[3] for r in engine._parse_ighostvt_list(old_fmt)], ["attached", "detached"])
        # 表头认不出：宁可不映射，也不猜列
        self.assertEqual(engine._parse_ighostvt_list("FOO BAR\n80 zsh\n"), [])
        self.assertEqual(engine._parse_ighostvt_list(""), [])

        # 端到端：新格式下 1:1 映射得到 exact + attached，detached 行不进展示映射
        cli_path = "/fake/ighostvt-cli"
        home = str(Path.home())
        list_out = "SID  PROCESS  SIZE    ATTACHED  LOCK  CWD\n80   zsh      98x48   yes       -     ~/w/hub\n85   zsh      98x48   no        -     ~/w/other\n"
        ps_out = (
            "747 1 ?? 05:00:00 /Applications/iGhostVT.app/Contents/MacOS/ighostvtd-io\n"
            "2001 747 ttys023 02:00:00 /bin/zsh\n"
            "2002 747 ttys031 01:00:00 /bin/zsh\n"
        )
        lsof_out = f"p2001\nn{home}/w/hub\np2002\nn{home}/w/other\n"

        def run(cmd, **kwargs):
            if cmd[:2] == [cli_path, "list"]:
                return subprocess.CompletedProcess(cmd, 0, stdout=list_out, stderr="")
            if cmd[:2] == ["ps", "-eo"]:
                return subprocess.CompletedProcess(cmd, 0, stdout=ps_out, stderr="")
            if cmd[:1] == ["lsof"]:
                return subprocess.CompletedProcess(cmd, 0, stdout=lsof_out, stderr="")
            return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="")

        with mock.patch.object(engine, "resolve_ighostvt_cli_bin", return_value=cli_path), \
             mock.patch.object(engine.subprocess, "run", side_effect=run):
            det = engine.resolve_ighostvt_sid_details(ttl_sec=0.0)["details"]
            smap, _ = engine.resolve_ighostvt_sid_map(ttl_sec=0.0)
        self.assertEqual(det["/dev/ttys023"], {"sid": "80", "state": "attached", "exact": True, "reason": "one_to_one", "pid": 2001})
        self.assertEqual(det["/dev/ttys031"]["state"], "detached")
        self.assertFalse(det["/dev/ttys031"]["exact"])
        self.assertEqual(smap, {"/dev/ttys023": "80"})

    def test_audit_p0_ighostvt_sid_attached_detached_and_ambiguity(self) -> None:
        """盲区 4：P0-02 attached / detached 同目录过滤、推测映射与歧义拒发。"""
        from unittest import mock

        cli_path = "/fake/ighostvt-cli"
        home = str(Path.home())

        def fake_runner(list_out: str, ps_out: str, lsof_out: str):
            def run(cmd, **kwargs):
                if cmd[:2] == [cli_path, "list"]:
                    return subprocess.CompletedProcess(cmd, 0, stdout=list_out, stderr="")
                if cmd[:2] == ["ps", "-eo"]:
                    return subprocess.CompletedProcess(cmd, 0, stdout=ps_out, stderr="")
                if cmd[:1] == ["lsof"]:
                    return subprocess.CompletedProcess(cmd, 0, stdout=lsof_out, stderr="")
                return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="")
            return run

        hdr = "ID   PROCESS  COLS ROWS STATE     CWD\n"
        io = "747 1 ?? 05:00:00 /Applications/iGhostVT.app/Contents/MacOS/ighostvtd-io\n"

        def scan(list_out, ps_out, lsof_out):
            with mock.patch.object(engine, "resolve_ighostvt_cli_bin", return_value=cli_path), \
                 mock.patch.object(engine.subprocess, "run", side_effect=fake_runner(list_out, ps_out, lsof_out)):
                return engine.resolve_ighostvt_sid_details(ttl_sec=0.0), engine.resolve_ighostvt_sid_map(ttl_sec=0.0)

        # a) 同目录一个 attached + 一个 detached，只有一个 Shell：精确关联到 attached，detached 不进映射
        det, (smap, rows) = scan(
            hdr + "80 zsh 120 40 attached ~/w/hub\n85 zsh 120 40 detached ~/w/hub\n",
            io + "2001 747 ttys023 01:00:00 /bin/zsh\n",
            f"p2001\nn{home}/w/hub\n",
        )
        self.assertEqual(det["details"]["/dev/ttys023"]["sid"], "80")
        self.assertTrue(det["details"]["/dev/ttys023"]["exact"])
        self.assertEqual(smap, {"/dev/ttys023": "80"})
        self.assertNotIn("85", [r[0] for r in rows])
        self.assertEqual(det["rows"][1][3], "detached", "保留第 5 列 STATE")

        # b) 数量对不上、同目录两个 Shell 两个会话：只能按时间序推测 → exact=False
        det_b, _ = scan(
            hdr + "80 zsh 120 40 attached ~/w/hub\n85 zsh 120 40 attached ~/w/hub\n90 zsh 120 40 attached ~/w/other\n",
            io + "2001 747 ttys023 01:00:00 /bin/zsh\n2002 747 ttys031 00:10:00 /bin/zsh\n",
            f"p2001\nn{home}/w/hub\np2002\nn{home}/w/hub\n",
        )
        self.assertFalse(det_b["details"]["/dev/ttys023"]["exact"])
        self.assertFalse(det_b["details"]["/dev/ttys031"]["exact"])

        # c) 数量一致 1:1，但实测 cwd 与该行 cwd 不符 → exact=False
        det_c, _ = scan(
            hdr + "80 zsh 120 40 attached ~/w/hub\n",
            io + "2001 747 ttys023 01:00:00 /bin/zsh\n",
            f"p2001\nn{home}/w/elsewhere\n",
        )
        self.assertFalse(det_c["details"]["/dev/ttys023"]["exact"])

        # 网关：推测映射 / detached / 缺失一律拒发，且绝不写终端
        gw, state = self._make_gateway()
        caller, insts = self._caller(gw)

        def try_send():
            r = gw.resolve_target("proj-p", "agy", caller=caller, instances=insts)["target_ref"]
            return gw.send_to_terminal(r, "proj-p", "agy", "hi", caller=caller, instances=insts)["code"]

        state["sid_state"]["/dev/ttys002"] = {"exact": False}
        self.assertEqual(try_send(), "AMBIGUOUS_SID")
        state["sid_state"]["/dev/ttys002"] = {"state": "detached", "exact": False}
        self.assertEqual(try_send(), "UNKNOWN_STATE")
        state["sid_state"] = {}
        state["sid_map"].pop("/dev/ttys002")
        self.assertEqual(try_send(), "UNKNOWN_STATE")
        self.assertEqual(state["sent"], [])

    def test_audit_snapshot_note_agent_unicode_screen_and_issued_to(self) -> None:
        """盲区 5：真实 note、非法 agent、零宽字符 /login、历史 > 下方有正文、空 issued_to、活动状态机。"""
        from core import ai_gateway
        from core.adapters import parse_strict_agent_id

        gw, state = self._make_gateway()
        state["overrides"] = {"c-2": {"note": "前端​助手"}}
        caller, insts = self._caller(gw)
        k2 = next(i for i in gw.list_terminals(caller, instances=insts)["terminals"] if i["keep_id"] == "K2")
        self.assertEqual(k2["note"], "前端助手")
        self.assertEqual(gw.resolve_target("proj-p", "agy", "前端助手", caller=caller, instances=insts)["target"]["keep_id"], "K2")
        # 实例缺少会话 ID 时实时补读一次再取备注
        state["insts"][1]["last_conversation_id"] = ""
        gw.cid_reader = lambda inst: "c-live" if int(inst.get("wrap_pid") or 0) == 1002 else str(inst.get("last_conversation_id") or "")
        state["overrides"] = {"c-live": {"note": "实时备注"}}
        _, insts_live = self._caller(gw)
        self.assertEqual(next(i for i in insts_live if i["wrap_pid"] == 1002)["note"], "实时备注")
        state["insts"][1]["last_conversation_id"] = "c-2"
        gw.cid_reader = lambda inst: str(inst.get("last_conversation_id") or "")

        # 非法 agent：绝不静默回退 agy
        self.assertIsNone(parse_strict_agent_id("cdoex"))
        self.assertIsNone(parse_strict_agent_id(None))
        self.assertEqual(parse_strict_agent_id(" Claude-Code "), "claude")
        self.assertEqual(gw.list_terminals(caller, agent="cdoex", instances=insts)["code"], "INVALID_AGENT")
        self.assertEqual(gw.resolve_target("proj-p", "cdoex", caller=caller, instances=insts)["code"], "INVALID_AGENT")
        ref = gw.resolve_target("proj-p", "agy", caller=caller, instances=insts)["target_ref"]
        self.assertEqual(gw.send_to_terminal(ref, "proj-p", "cdoex", "hi", caller=caller, instances=insts)["code"], "INVALID_AGENT")

        def send(text):
            return gw.send_to_terminal(ref, "proj-p", "agy", text, caller=caller, instances=insts)

        # 不可见 Unicode 剥离后再判前缀 / 判空
        self.assertEqual(send("​/login")["code"], "COMMAND_PREFIX_BLOCKED")
        self.assertEqual(send("﻿⁦!rm -rf /")["code"], "COMMAND_PREFIX_BLOCKED")
        self.assertEqual(send("‮‍⁠")["code"], "EMPTY_TEXT")
        self.assertEqual(ai_gateway.sanitize_send_text("a​b‮c d"), "abc\nd")
        self.assertEqual(ai_gateway.clean_display_text("proj\x1b[31m​-x\n"), "proj [31m-x")
        # 最终 payload（含防伪头与换行展开）同样受字节上限约束
        self.assertEqual(send("a" * 4050)["code"], "TEXT_TOO_LONG")
        self.assertEqual(send("a\n" * 1300)["code"], "TEXT_TOO_LONG")

        # 严格屏幕判定：历史 > 下方还有正文一律 UNKNOWN_STATE
        cl = ai_gateway.classify_prompt_screen
        self.assertEqual(cl("> \n模型正在思考…\n", "agy"), "UNKNOWN_STATE")
        self.assertEqual(cl("│ >    │\n✻ Pondering… (esc to interrupt)\n", "claude"), "UNKNOWN_STATE")
        self.assertEqual(cl("› \n  草稿第二行\n", "codex"), "UNKNOWN_STATE")
        self.assertEqual(cl("> \n$ ls\nREADME.md\n", "agy"), "UNKNOWN_STATE")
        self.assertEqual(cl("╭──╮\n│ > │\n╰──╯\n  ? for shortcuts\n", "claude"), "IDLE")
        self.assertEqual(cl("› Ask Codex to do anything\n\n  ⏎ send   ⌃J newline   ⌃T transcript   ⌃C quit\n", "codex"), "IDLE")
        self.assertEqual(cl("› \n  100% context left\n", "codex"), "IDLE")
        state["screens"] = ["> \n模型正在思考…\n"]
        self.assertEqual(send("hi")["code"], "UNKNOWN_STATE")
        state["screens"] = ["> \n"]

        # 空 issued_to：resolve 不给未验证调用方签发；伪造空 issued_to 的引用也拒用
        env_only, _ = self._caller(gw, pid=7777, env={"SHELLKEEP_WRAP_ID": "1001:1700000000000"})
        unv = gw.resolve_target("proj-p", "agy", caller=env_only, instances=insts)
        self.assertEqual(unv["code"], "UNKNOWN_CALLER")
        self.assertNotIn("target_ref", unv)
        self.assertTrue(unv["candidates"])
        self.assertTrue(all(c["can_send"] is False for c in unv["candidates"]))
        with gw._lock:
            gw._target_refs["tr_blank"] = {**gw._target_refs[ref], "issued_to": "", "in_flight": False}
        self.assertEqual(gw.send_to_terminal("tr_blank", "proj-p", "agy", "hi", caller=caller, instances=insts)["code"], "MISMATCH")

        # can_send 按调用方 + 目标共同计算
        all_lst = gw.list_terminals(caller, scope="all", instances=insts)["terminals"]
        by_k = {t["keep_id"]: t for t in all_lst}
        self.assertFalse(by_k["K1"]["can_send"], "自己不能发")
        self.assertTrue(by_k["K2"]["can_send"])
        self.assertFalse(by_k["K3"]["can_send"], "其他项目不能发")

        # 活动状态机：未收尾 / 忙碌一律拒发；有会话但证据缺失判未知；无会话日志靠屏幕探针放行
        for act in ({"activity": "thinking", "turn_finished": False}, {"activity": "idle", "turn_finished": False},
                    {"activity": "running_tool"}, {"activity": "paused"}, {"activity": "generating"}):
            state["activity"] = act
            self.assertEqual(send("hi")["code"], "BUSY", act)
        state["activity"] = {"activity": "unknown", "turn_finished": None, "signal": "agy_stale_nonterminal"}
        self.assertEqual(send("hi")["code"], "UNKNOWN_STATE")
        state["activity"] = {"activity": "idle", "turn_finished": True}
        state["dead_pids"].add(2002)
        self.assertEqual(send("hi")["code"], "UNKNOWN_STATE", "子进程不在必须拒发")
        state["dead_pids"].clear()

        # 子进程更替 / 会话消失 → STALE；确认记录随会话更替失效
        gw2, state2 = self._make_gateway(require_confirm=True)
        caller2, insts2 = self._caller(gw2)
        r1 = gw2.resolve_target("proj-p", "agy", caller=caller2, instances=insts2)["target_ref"]
        need = gw2.send_to_terminal(r1, "proj-p", "agy", "hi", caller=caller2, instances=insts2)
        gw2.confirm(need["confirm_id"], "allow")
        state2["insts"][1]["last_conversation_id"] = "c-2-new"
        _, insts2b = self._caller(gw2)
        r2 = gw2.resolve_target("proj-p", "agy", caller=caller2, instances=insts2b)["target_ref"]
        self.assertEqual(gw2.send_to_terminal(r2, "proj-p", "agy", "hi", caller=caller2, instances=insts2b)["code"], "CONFIRM_REQUIRED")
        r3 = gw2.resolve_target("proj-p", "agy", caller=caller2, instances=insts2b)["target_ref"]
        gw2.cid_reader = lambda inst: "" if int(inst.get("wrap_pid") or 0) == 1002 else str(inst.get("last_conversation_id") or "")
        self.assertEqual(gw2.send_to_terminal(r3, "proj-p", "agy", "hi", caller=caller2, instances=insts2b)["code"], "STALE_TARGET")
        gw2.cid_reader = lambda inst: str(inst.get("last_conversation_id") or "")
        starts = {2002: 111}
        gw2.proc_start_reader = lambda pid: starts.get(pid, 0)
        state2["access"]["require_first_send_confirm"] = False
        r4 = gw2.resolve_target("proj-p", "agy", caller=caller2, instances=insts2b)["target_ref"]
        starts[2002] = 222
        self.assertEqual(gw2.send_to_terminal(r4, "proj-p", "agy", "hi", caller=caller2, instances=insts2b)["code"], "STALE_TARGET")

        # 发送前最后复核：模式被改回只读 → 取消
        gw3, state3 = self._make_gateway()
        caller3, insts3 = self._caller(gw3)
        r5 = gw3.resolve_target("proj-p", "agy", caller=caller3, instances=insts3)["target_ref"]
        real_capture = gw3.capture_fn
        calls = {"n": 0}

        def capture_then_flip(sid):
            calls["n"] += 1
            if calls["n"] == 2:
                state3["access"]["mode"] = "read_only"
            return real_capture(sid)

        gw3.capture_fn = capture_then_flip
        self.assertEqual(gw3.send_to_terminal(r5, "proj-p", "agy", "hi", caller=caller3, instances=insts3)["code"], "SEND_DISABLED")
        self.assertEqual(state3["sent"], [])

    def test_audit_mcp_frames_envelope_proxy_and_timeouts(self) -> None:
        """盲区 6：负长度 / 超长帧 / 截断半包 / 无 id tools/call / 参数类型 / 禁用代理 / 超时分类。"""
        import http.server
        import io
        from unittest import mock
        from core import mcp_server

        calls: list = []

        def daemon(path, payload):
            calls.append(path)
            return {"ok": True}

        def serve_raw(raw: bytes):
            out = io.BytesIO()
            code = mcp_server.serve(io.BytesIO(raw), out, daemon=daemon)
            return code, out.getvalue()

        for bad in (b"Content-Length: -5\r\n\r\n{}", b"Content-Length: 99999999999999999999\r\n\r\n{}",
                    b"Content-Length: 3000000\r\n\r\n{}", b'Content-Length: 50\r\n\r\n{"jsonrpc":"2.0"',
                    b"x" * (70 * 1024) + b"\n",
                    b"Content-Length: 2\r\n" + b"".join(b"X-Pad: " + b"a" * 1000 + b"\r\n" for _ in range(20)) + b"\r\n{}"):
            code, out = serve_raw(bad)
            self.assertEqual(code, 1, bad[:40])
            self.assertEqual(out, b"")
        self.assertEqual(calls, [])

        msgs = [
            {"jsonrpc": "2.0", "method": "tools/call", "params": {"name": "send_to_terminal", "arguments": {}}},
            {"id": 1, "method": "ping"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "send_to_terminal", "arguments": {
                "target_ref": "r", "expected_project": "p", "expected_agent": "agy", "text": "hi", "dry_run": "yes"}}},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "resolve_target", "arguments": {"project": 1, "agent": "agy"}}},
            {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "list_terminals", "arguments": {"evil": True}}},
            {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "list_terminals", "arguments": {"scope": "galaxy"}}},
            {"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": "oops"},
            {"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "whoami", "arguments": {}}},
        ]
        code, out = serve_raw(b"".join(json.dumps(m).encode() + b"\n" for m in msgs))
        self.assertEqual(code, 0)
        replies = {r["id"]: r for r in (json.loads(x) for x in out.splitlines() if x.strip())}
        self.assertEqual(calls, ["/api/ai/whoami"], "无 id 的 tools/call 绝不执行，非法参数不转发")
        self.assertEqual(replies[1]["error"]["code"], -32600)
        for rid in (2, 3, 4, 5, 6):
            self.assertEqual(replies[rid]["error"]["code"], -32602, replies[rid])
        self.assertIn("result", replies[7])

        # 超时分类：发送超时 → 结果未知，提示切勿重试；连接失败 → 只读降级
        def timeout_daemon(path, payload):
            raise mcp_server.DaemonTimeout("timed out")

        self.assertEqual(mcp_server.run_tool("send_to_terminal", {"target_ref": "r"}, timeout_daemon)["code"], "SEND_RESULT_UNKNOWN")
        self.assertIn("切勿自动重试", mcp_server.run_tool("send_to_terminal", {}, timeout_daemon)["error"])
        self.assertEqual(mcp_server.run_tool("whoami", {}, timeout_daemon)["code"], "DAEMON_TIMEOUT")

        # 真实 HTTP：系统代理被绕过、环境变量白名单、不跟随重定向、超时 / 拒绝连接区分
        seen: dict = {}

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):  # noqa: D401
                pass

            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"{}")
                if self.path == "/slow":
                    time.sleep(0.6)
                if self.path == "/redir":
                    self.send_response(302)
                    self.send_header("Location", "http://example.invalid/")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                seen["env"] = body.get("caller_env")
                raw = json.dumps({"ok": True}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        try:
            env = {"SHELLKEEP_UI_PORT": str(httpd.server_address[1]), "http_proxy": "http://127.0.0.1:9", "HTTP_PROXY": "http://127.0.0.1:9",
                   "no_proxy": "", "NO_PROXY": "", "SHELLKEEP_WRAP_ID": "1:2", "SHELLKEEP_SECRET_TOKEN": "leak", "SHELLKEEP_CWD": "/x"}
            # 先清掉运行测试的终端自己带的 SHELLKEEP_*（在受管终端里跑测试时会被继承），只留本用例注入的
            clean_env = {k: v for k, v in os.environ.items() if not k.startswith("SHELLKEEP_")}
            clean_env.update(env)
            with mock.patch.dict(os.environ, clean_env, clear=True):
                self.assertTrue(mcp_server.call_daemon("/api/ai/whoami", {})["ok"], "必须绕过系统代理直连回环")
                self.assertEqual(seen["env"], {"SHELLKEEP_WRAP_ID": "1:2"})
                self.assertEqual(mcp_server.call_daemon("/redir", {})["code"], "HTTP_ERROR", "不跟随重定向")
                with self.assertRaises(mcp_server.DaemonTimeout):
                    mcp_server.call_daemon("/slow", {}, timeout=0.2)
            with mock.patch.dict(os.environ, {"SHELLKEEP_UI_PORT": "9"}):
                with self.assertRaises(mcp_server.DaemonUnavailable):
                    mcp_server.call_daemon("/api/ai/whoami", {}, timeout=1.0)
        finally:
            httpd.shutdown()
            httpd.server_close()

    def test_audit_toml_atomic_write_tokens_and_misc_p2(self) -> None:
        """盲区 7：TOML 注释 / 引号表头 + tomllib 回检、并发原子写、非 ASCII 令牌及其他 P2 项。"""
        import tomllib
        from unittest import mock
        from core import ai_gateway, mcp_server

        home = Path(self._tmp.name) / "home-toml"
        cfg_path = home / ".codex" / "config.toml"
        cfg_path.parent.mkdir(parents=True)
        for already in ('[mcp_servers.shellkeep] # 我自己加的\ncommand = "x"\n', '[mcp_servers."shellkeep"]\ncommand = "x"\n',
                        '[mcp_servers]\nshellkeep = { command = "x" }\n'):
            cfg_path.write_text(already, encoding="utf-8")
            self.assertTrue(ai_gateway.write_mcp_config("codex", home=home)["already"], already)
            self.assertEqual(cfg_path.read_text(encoding="utf-8"), already)
        for broken in ('mcp_servers = { other = { command = "o" } }\n', "model = \n"):
            cfg_path.write_text(broken, encoding="utf-8")
            with self.assertRaises(ValueError):
                ai_gateway.write_mcp_config("codex", home=home)
            self.assertEqual(cfg_path.read_text(encoding="utf-8"), broken, "失败时原文件必须原样保留")
        cfg_path.write_text('model = "x" # 注释\n\n[mcp_servers."other"]\ncommand = "o"\n', encoding="utf-8")
        self.assertTrue(ai_gateway.write_mcp_config("codex", home=home)["written"])
        parsed = tomllib.loads(cfg_path.read_text(encoding="utf-8"))
        self.assertEqual(set(parsed["mcp_servers"]), {"other", "shellkeep"})
        self.assertEqual(parsed["mcp_servers"]["shellkeep"]["args"][-1], "mcp")

        # 并发原子写：不丢内容、不留临时文件；符号链接写到目标、链接保留
        target = Path(self._tmp.name) / "atomic" / "c.json"
        contents = [f"writer-{i}\n" * 200 for i in range(8)]

        def writer(text):
            for _ in range(15):
                ai_gateway._atomic_write(target, text)

        threads = [threading.Thread(target=writer, args=(c,)) for c in contents]
        for t in threads:
            t.start()
        for t in threads:
            t.join(20)
        self.assertIn(target.read_text(encoding="utf-8"), contents)
        self.assertEqual([p.name for p in target.parent.iterdir()], ["c.json"], "不能残留临时文件")
        real = Path(self._tmp.name) / "atomic" / "real.toml"
        real.write_text("old", encoding="utf-8")
        link = Path(self._tmp.name) / "atomic" / "link.toml"
        link.symlink_to(real)
        ai_gateway._atomic_write(link, "new")
        self.assertTrue(link.is_symlink())
        self.assertEqual(real.read_text(encoding="utf-8"), "new")

        # Claude 预览命令按 shell 规则转义；claude mcp add 超时给出中文提示
        with mock.patch.object(ai_gateway, "shellkeep_mcp_command", return_value=["/Apps/My Tools/shellkeep", "mcp"]):
            self.assertIn("'/Apps/My Tools/shellkeep'", ai_gateway.mcp_config_plan("claude", home=home)["snippet"])

        def slow_runner(cmd, **kw):
            raise subprocess.TimeoutExpired(cmd, 20)

        with mock.patch.object(ai_gateway.shutil, "which", return_value="/usr/local/bin/claude"):
            with self.assertRaises(ValueError) as ctx:
                ai_gateway.write_mcp_config("claude", home=home, runner=slow_runner)
        self.assertIn("20 秒", str(ctx.exception))

        # AI 令牌：只认 ASCII URL-safe，且必须与管理 Key 不同；比较时异常头不抛异常
        self.assertEqual(ui_config.normalize_ai_access({"ai_token": "é" * 30})["ai_token"], "")
        self.assertEqual(ui_config.normalize_ai_access({"ai_token": "ａ" * 30})["ai_token"], "", "全角字母也不认")
        self.assertEqual(ui_config.normalize_ai_access({"ai_token": "a" * 129})["ai_token"], "")
        ui_config.load_ui_config()
        raw = json.loads(ui_config.get_config_file().read_text(encoding="utf-8"))
        raw["ai_access"]["ai_token"] = raw["web_access"]["token"] = "S" * 40
        ui_config.get_config_file().write_text(json.dumps(raw), encoding="utf-8")
        cfg2 = ui_config.load_ui_config()
        self.assertNotEqual(cfg2["ai_access"]["ai_token"], cfg2["web_access"]["token"])
        self.assertFalse(server._safe_token_equal("é", "abc"))
        self.assertFalse(server._safe_token_equal(None, "abc"))
        self.assertTrue(server._safe_token_equal("abc", "abc"))

        # P2-07 TCC 大小写不敏感；P2-10 不因路径 / 测试名含 mcp 误判；P2-08 Agux 变体精确匹配
        self.assertTrue(engine.is_tcc_protected_user_path(str(Path.home()) + "/desktop/x"))
        self.assertTrue(engine.is_tcc_protected_user_path(str(Path.home()) + "/DOCUMENTS"))
        self.assertTrue(server._is_tcc_protected_user_path(str(Path.home()) + "/Downloads/a"))
        self.assertFalse(engine.is_tcc_protected_user_path("/tmp/desktop"))
        graph = {100: (1, "agy", 0), 101: (100, "zsh", 0)}
        self.assertTrue(engine.has_active_tool_children(100, proc_graph=graph, cmdline_reader=lambda p: "/bin/zsh -c pytest tests/test_mcp.py"))
        graph2 = {100: (1, "agy", 0), 101: (100, "node", 0)}
        self.assertTrue(engine.has_active_tool_children(100, proc_graph=graph2, cmdline_reader=lambda p: "node /work/mcp-demo/build.js"))
        self.assertFalse(engine.has_active_tool_children(100, proc_graph=graph2, cmdline_reader=lambda p: "npx -y @modelcontextprotocol/server-filesystem /tmp"))
        with mock.patch.object(engine, "_snapshot_proc_graph", return_value={1: (0, "/Applications/Agux.app/Contents/MacOS/Agux", 0)}):
            self.assertTrue(server._app_seems_running("Agux"))
            self.assertFalse(server._app_seems_running("Agux DEV"))
            self.assertFalse(server._app_seems_running("Agux Test"))
        with mock.patch.object(engine, "_snapshot_proc_graph", return_value={1: (0, "WarpTerminal", 0)}):
            self.assertTrue(server._app_seems_running("Warp"))

        # P2-06：256 上限淘汰时保护仍在运行的 wrap 指纹
        ids_file = engine.STATE_ROOT / "terminal_ids.json"
        alive_key = f"{os.getpid()}:1"
        assigned = {f"{900000 + i}:{i}": {"keep_id": f"K{i + 2}", "at": 1000.0 + i} for i in range(256)}
        assigned[alive_key] = {"keep_id": "K1", "at": 1.0}
        engine.write_private_json(ids_file, {"next": 300, "assigned": assigned})
        engine.allocate_keep_id(999999, 5)
        kept = json.loads(ids_file.read_text(encoding="utf-8"))["assigned"]
        self.assertIn(alive_key, kept, "活跃 wrap 的 #K 号不能被淘汰")
        self.assertIn("999999:5", kept)
        self.assertLessEqual(len(kept), 256)

        # P2-02：运行端口登记 0600、MCP 自动发现、退出清理
        server._write_runtime_port(23456)
        port_file = engine.STATE_ROOT / "runtime_port"
        self.assertEqual(port_file.stat().st_mode & 0o777, 0o600)
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("SHELLKEEP_UI_PORT", None)
            self.assertEqual(mcp_server._daemon_port(), 23456)
        server._clear_runtime_port()
        self.assertFalse(port_file.exists())

        # P1-10：lsof 反查要求两端地址与端口完全吻合，多个非自身进程判无法确认
        lsof_ok = "p501\nn127.0.0.1:50001->127.0.0.1:19527\n" f"p{os.getpid()}\nn127.0.0.1:19527->127.0.0.1:50001\n"
        lsof_amb = lsof_ok + "p777\nn127.0.0.1:50001->127.0.0.1:19527\n"
        lsof_v6 = "p601\nn[::1]:50002->[::1]:19527\n"
        for out, ip, cport, want in ((lsof_ok, "127.0.0.1", 50001, 501), (lsof_amb, "127.0.0.1", 50001, 0),
                                     (lsof_v6, "::1", 50002, 601), (lsof_ok, "192.168.1.5", 50001, 0),
                                     ("p502\nn127.0.0.1:50001->127.0.0.1:8080\n", "127.0.0.1", 50001, 0)):
            with mock.patch.object(server.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, stdout=out, stderr="")):
                self.assertEqual(server._peer_pid_for_loopback_port(ip, cport, 19527), want, (ip, out))

        # P2-01：审计并发落盘不丢行
        gw, _ = self._make_gateway()
        threads = [threading.Thread(target=gw._record_audit, args=({"audit_id": f"a{i}", "summary": "s"},)) for i in range(12)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(10)
        self.assertEqual(len((engine.STATE_ROOT / "ai_audit.jsonl").read_text(encoding="utf-8").splitlines()), 12)

    def test_audit_offline_zero_write_and_lan_ai_config(self) -> None:
        """P2-04 离线只读零写入 + P1-11 局域网禁止改 AI 接入 + 非 ASCII 令牌请求头不崩。"""
        import http.client
        from unittest import mock
        from core import mcp_server

        cfg_file = ui_config.get_config_file()
        cfg_file.write_text(json.dumps({"ai_access": {"mode": "read_only"}}), encoding="utf-8")
        before = cfg_file.read_bytes()
        engine.write_private_json(engine.INSTANCES_DIR / "self.json", {
            "wrap_pid": os.getpid(), "child_pid": 0, "agent": "agy", "state": "running", "cwd": "/tmp", "tty": "/dev/ttys077",
            "app": "ighostvt", "started_at_ms": 1700000000000,
        })
        ids_file = engine.STATE_ROOT / "terminal_ids.json"
        self.assertFalse(ids_file.exists())

        def offline(path, payload):
            raise mcp_server.DaemonUnavailable("refused")

        with mock.patch.object(engine, "resolve_ighostvt_sid_map", return_value=({"/dev/ttys077": "77"}, [])):
            res = mcp_server.run_tool("list_terminals", {"scope": "all"}, offline)
        self.assertTrue(res["ok"] and res["stale"], res)
        self.assertTrue(res["terminals"])
        self.assertTrue(all(t["can_send"] is False for t in res["terminals"]))
        self.assertEqual(cfg_file.read_bytes(), before, "离线降级不得补写令牌或改配置")
        self.assertFalse(ids_file.exists(), "离线降级不得分配 #K 号")

        httpd, token, svc = create_http_server(host="127.0.0.1", port=0, preferred_provider="native")
        port = httpd.server_address[1]
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        try:
            def post(path, body, headers):
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
                raw = json.dumps(body).encode()
                conn.putrequest("POST", path)
                for k, v in {**headers, "Content-Type": "application/json", "Content-Length": str(len(raw))}.items():
                    conn.putheader(k, v)
                conn.endheaders(raw)
                resp = conn.getresponse()
                data = json.loads(resp.read() or b"{}")
                conn.close()
                return resp.status, data

            with mock.patch.object(server, "is_loopback_client", return_value=False):
                code, data = post("/api/config", {"ai_access": {"mode": "same_project_send"}}, {"X-AgyKeep-Token": token})
            self.assertEqual((code, data.get("code")), (403, "LOCAL_ONLY"))
            self.assertNotEqual(ui_config.load_ui_config()["ai_access"]["mode"], "same_project_send")
            # 非 ASCII 令牌头：401，绝不 500 / 断连
            code_na, _ = post("/api/ai/whoami", {}, {"X-ShellKeep-AI-Token": "é".encode("latin-1")})
            self.assertEqual(code_na, 401)
            code_na2, _ = post("/api/config", {}, {"X-AgyKeep-Token": "ü".encode("latin-1")})
            self.assertEqual(code_na2, 401)
            # 参数类型校验（HTTP 侧）
            ai_tok = ui_config.load_ui_config()["ai_access"]["ai_token"]
            code_t, data_t = post("/api/ai/send", {"target_ref": "r", "expected_project": "p", "expected_agent": "agy",
                                                    "text": "hi", "dry_run": "false"}, {"X-ShellKeep-AI-Token": ai_tok})
            self.assertEqual((code_t, data_t.get("code")), (400, "INVALID_PARAMS"))
        finally:
            httpd.shutdown()
            httpd.server_close()

        # 前端：AI 接入控件本机专用、确认按钮 finally 恢复、按 project_key 分组、stop_failed 独立失败态
        idx_html = (PROJECT_ROOT / "web" / "index.html").read_text(encoding="utf-8")
        pop_html = (PROJECT_ROOT / "web" / "popover.html").read_text(encoding="utf-8")
        self.assertIn('data-ai-mode="${val}" role="radio" aria-checked="${mode === val}" ${isRemote || !aiEnabled() ? "disabled" : ""}', idx_html)
        self.assertIn("#confirmActionModal {\n      z-index: 120;\n    }", idx_html)
        self.assertIn('class="switch-input local-only" aria-label="${aiText("首次发送需本机确认","Require local approval on first send")}" data-ai-toggle="require_first_send_confirm"', idx_html)
        self.assertIn('class="switch-input local-only" data-ai-toggle="flash_on_send"', idx_html)
        self.assertIn("termProjHashOf", idx_html)
        self.assertIn("host.dataset.sig = sig", idx_html)
        self.assertIn("wrapEl.dataset.sig = ''", pop_html)
        self.assertIn("client_is_local === false", pop_html)
        self.assertIn("return 'failed'", pop_html)
        self.assertIn('return "badge-danger";', idx_html)

    def test_audit_frontend_node_syntax_check(self) -> None:
        """盲区 8：两个页面的内联脚本都能通过 node --check。"""
        node = shutil.which("node")
        if not node:
            self.skipTest("本机没有 node")
        import re as _re

        for name in ("index.html", "popover.html"):
            src = (PROJECT_ROOT / "web" / name).read_text(encoding="utf-8")
            blocks = _re.findall(r"<script(?![^>]*src=)[^>]*>(.*?)</script>", src, _re.S)
            js = Path(self._tmp.name) / f"{name}.js"
            js.write_text("\n;\n".join(blocks), encoding="utf-8")
            proc = subprocess.run([node, "--check", str(js)], capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL)
            self.assertEqual(proc.returncode, 0, f"{name}: {proc.stderr[-800:]}")

    def test_four_model_runtime_logs_perf_and_hygiene_regressions(self) -> None:
        """2026-12-20 四模型（Pi/Claude/Codex/AGY）联合运维审计回归：
        1. 自动切号遇未受管进程时先于实时额度复核拦截、同一批 PID 指数退避、清空后即刻解除；
        2. switch_account(auto_best=True) 先预检野生进程再复核额度，且拦截日志不塞 sessions 膨胀；
        3. _add_log 连续相同条目合并 repeat_count 且 run_logs.json 紧凑落盘；
        4. 临时隔离目录建在 STATE_ROOT/tmp、退出统一清理且支持过期孤儿目录收割；
        5. update_ui_config_atomic 内容无变更时跳过落盘；
        6. shellkeep mcp 快路径不加载 core.engine / ai_gateway / urllib.request / ssl；
        7. /api/status?lite=1 省略日志、HTTP/1.1 保活正常。
        """
        import http.client
        from core import config as ui_config, engine, server
        from core.providers import native as native_mod

        # 1. 自动切号预检前置 + 指数退避 + 零浪费实时额度探测
        refresh_calls: list[tuple[str, str | None]] = []

        class StaleMagpieProvider:
            name = "magpie"
            display_name = "Magpie"
            supports_direct_switch = True
            supports_multi_quota = True

            def list_accounts(self, agent: str = "agy", **_kw: Any) -> list[dict[str, Any]]:
                return accounts_map.get(agent, [])

            def list_all_accounts(self, **_kw: Any) -> tuple[dict[str, list[dict[str, Any]]], dict[str, str]]:
                return accounts_map, {k: "" for k in accounts_map}

            def refresh_quota(self, agent: str = "agy", user: str | None = None) -> tuple[bool, str]:
                refresh_calls.append((agent, user))
                return True, "ok"

        stale_ts = "2020-01-01T00:00:00Z"
        accounts_map = {
            "agy": [
                {"user": "low@example.com", "cli_agent": "agy", "active": True, "on": True,
                 "quota_read_at": stale_ts, "windows": [{"name": "5h", "remaining": 1}]},
                {"user": "backup@example.com", "cli_agent": "agy", "active": False, "on": True,
                 "quota_read_at": stale_ts, "windows": [{"name": "5h", "remaining": 90}]},
            ],
            "claude": [], "codex": [], "copilot": [], "kimi": [], "deepseek": [],
        }
        cfg = ui_config.load_ui_config()
        cfg["switch_policy"]["auto_switch_enabled"] = True
        cfg["switch_policy"]["low_quota_threshold"] = 5
        cfg["switch_policy"]["auto_switch_cooldown_sec"] = 300
        ui_config.save_ui_config(cfg)

        svc = server.AgyKeepStateService(preferred_provider="magpie")
        svc._resolve_provider = lambda _c: StaleMagpieProvider()
        svc._cached_unmanaged = [
            {"agent": "agy", "pid": 44001, "project": "ext-proj", "tty": "ttys036"},
            {"agent": "agy", "pid": 44002, "project": "ext-proj2", "tty": "ttys037"},
        ]
        # 首次触发：AGY 被缓存中的未受管进程直接拦截，不得调用 refresh_quota，只写 1 条拦截日志（无 sessions）
        res1 = svc._maybe_auto_switch(accounts_map, {}, cfg, async_run=False)
        self.assertEqual(res1, [])
        self.assertEqual(refresh_calls, [])
        warn_logs = [x for x in svc._logs if x.get("title") == "AGY 切号预检拦截"]
        self.assertEqual(len(warn_logs), 1)
        self.assertEqual(warn_logs[0].get("sessions"), [])

        # 冷却过后同一批 PID 仍在：指数退避拉长（> 300s），且不再新增重复日志、不调用 refresh_quota
        svc._last_auto_switch_at["agy"] = 0.0
        svc._auto_switch_blocked_state["agy"]["until"] = 0.0
        res2 = svc._maybe_auto_switch(accounts_map, {}, cfg, async_run=False)
        self.assertEqual(res2, [])
        self.assertEqual(refresh_calls, [])
        self.assertEqual(len([x for x in svc._logs if x.get("title") == "AGY 切号预检拦截"]), 1)
        self.assertGreaterEqual(svc._auto_switch_blocked_state["agy"]["streak"], 2)
        self.assertGreater(svc._auto_switch_blocked_state["agy"]["until"] - time.time(), 450.0)

        # 未受管进程清空后：立刻解除退避状态
        svc._cached_unmanaged = []
        svc._last_auto_switch_at["agy"] = 0.0
        switched_targets: list[str | None] = []
        svc.switch_account = lambda target=None, auto_best=False, agent="agy", **kw: (switched_targets.append(target) or (200, {"ok": True}))
        res3 = svc._maybe_auto_switch(accounts_map, {}, cfg, async_run=False)
        self.assertEqual(res3, [("agy", "backup@example.com")])
        self.assertNotIn("agy", svc._auto_switch_blocked_state)

        # 2. switch_account(auto_best=True, agent="agy") 也必须先预检野生进程再复核目标号额度
        svc2 = server.AgyKeepStateService(preferred_provider="magpie")
        svc2._resolve_provider = lambda _c: StaleMagpieProvider()
        refresh_calls.clear()
        orig_load_live = engine.load_live_instances
        orig_get_unm = engine.get_unmanaged_processes
        orig_sleep = server.time.sleep
        try:
            engine.load_live_instances = lambda **kw: []
            engine.get_unmanaged_processes = lambda insts, agent=None: [{"agent": "agy", "pid": 55001, "project": "wild", "tty": "ttys009"}]
            server.time.sleep = lambda _s: None
            code_sw, body_sw = svc2.switch_account(target=None, auto_best=True, agent="agy")
        finally:
            engine.load_live_instances = orig_load_live
            engine.get_unmanaged_processes = orig_get_unm
            server.time.sleep = orig_sleep
        self.assertEqual(code_sw, 409)
        self.assertTrue(body_sw.get("unmanaged"))
        self.assertEqual(refresh_calls, [])
        self.assertEqual(svc2._logs[-1].get("sessions"), [])

        # 3. 连续相同日志合并 repeat_count + 紧凑写盘
        svc2.clear_logs()
        svc2._add_log("switch", "warn", "重复测试", "同样摘要")
        svc2._add_log("switch", "warn", "重复测试", "同样摘要")
        self.assertEqual(len(svc2._logs), 1)
        self.assertEqual(svc2._logs[-1].get("repeat_count"), 2)
        raw_logs_txt = (engine.STATE_ROOT / "run_logs.json").read_text(encoding="utf-8")
        self.assertNotIn("\n  ", raw_logs_txt)

        # 4. 临时隔离目录收归 STATE_ROOT/tmp + 退出销毁 + 过期收割
        td_active = native_mod.make_private_temp_dir("shellkeep-agy-fast-")
        self.assertEqual(td_active.parent, engine.STATE_ROOT / "tmp")
        td_stale = native_mod.make_private_temp_dir("shellkeep-agy-fast-", track=False)
        old_ts = time.time() - 3600.0
        os.utime(td_stale, (old_ts, old_ts))
        reaped = native_mod.reap_stale_temp_dirs(max_age_sec=600.0, include_system_tmp=False)
        self.assertGreaterEqual(reaped, 1)
        self.assertFalse(td_stale.exists())
        self.assertTrue(td_active.exists())
        native_mod.shutdown_active_native_probes(grace_sec=0.05)
        self.assertFalse(td_active.exists())

        # 5. update_ui_config_atomic 内容不变时跳过重写
        cfg_file = ui_config.get_config_file()
        before_mtime = cfg_file.stat().st_mtime_ns
        time.sleep(0.02)
        ui_config.update_ui_config_atomic(lambda _c: None)
        self.assertEqual(cfg_file.stat().st_mtime_ns, before_mtime)

        # 6. agy_keep.py mcp 快路径不加载重模块（core.engine / ai_gateway / urllib.request / ssl）且真实 JSON-RPC initialize 正常回应
        probe_py = (
            "import sys; sys.argv = ['shellkeep', 'mcp']; "
            "import core.mcp_server as m; "
            "bad = [k for k in ('core.engine', 'core.ai_gateway', 'core.config', 'urllib.request', 'ssl') if k in sys.modules]; "
            "print(','.join(bad))"
        )
        r_mcp = subprocess.run([sys.executable, "-c", probe_py], cwd=str(PROJECT_ROOT), capture_output=True, text=True, timeout=15)
        self.assertEqual(r_mcp.returncode, 0, r_mcp.stderr)
        self.assertEqual(r_mcp.stdout.strip(), "", f"MCP 启动前意外加载了重模块: {r_mcp.stdout}")
        init_req = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}) + "\n"
        r_e2e = subprocess.run(
            [sys.executable, str(PROJECT_ROOT / "agy_keep.py"), "mcp"],
            input=init_req,
            capture_output=True,
            text=True,
            timeout=15,
            env={**os.environ, **_state_env(engine.STATE_ROOT)},
        )
        self.assertEqual(r_e2e.returncode, 0, r_e2e.stderr)
        init_reply = json.loads(r_e2e.stdout.strip().splitlines()[0])
        self.assertEqual(init_reply.get("id"), 1)
        self.assertIn("serverInfo", init_reply.get("result") or {})

        # 7. /api/status?lite=1 省略日志 + HTTP/1.1 响应
        httpd, tok, http_svc = server.create_http_server(host="127.0.0.1", port=0, preferred_provider="native")
        http_svc._add_log("switch", "info", "测试日志", "验证 lite 模式过滤")
        t_srv = threading.Thread(target=httpd.serve_forever, daemon=True)
        t_srv.start()
        try:
            port_n = httpd.server_address[1]
            conn = http.client.HTTPConnection("127.0.0.1", port_n, timeout=5)
            conn.request("GET", "/api/status?lite=1&agent=agy", headers={"X-AgyKeep-Token": tok})
            resp1 = conn.getresponse()
            body1 = json.loads(resp1.read().decode("utf-8"))
            self.assertEqual(resp1.status, 200)
            self.assertEqual(resp1.version, 11)
            self.assertEqual(body1.get("logs"), [])
            # 复用同一 HTTP/1.1 连接发第二次请求（完整模式应包含日志）
            conn.request("GET", "/api/status?agent=agy", headers={"X-AgyKeep-Token": tok})
            resp2 = conn.getresponse()
            body2 = json.loads(resp2.read().decode("utf-8"))
            self.assertEqual(resp2.status, 200)
            self.assertGreaterEqual(len(body2.get("logs") or []), 1)
            conn.close()
        finally:
            httpd.shutdown()
            httpd.server_close()

    def test_sync_magpie_agy_switch_timeline(self) -> None:
        """回归验证：ShellKeep 本地 AGY 切号/启动自愈同步 Magpie ~/.config/magpie/agy-switches.jsonl 时间线。"""
        from unittest import mock
        from core import config as ui_config
        from core.providers import native as native_mod

        tmp_path = Path(self._tmp.name) / "magpie_timeline_test"
        tmp_path.mkdir(parents=True, exist_ok=True)
        # 1) 文件不存在时静默跳过，绝不创建目录或文件
        missing = tmp_path / "no-magpie" / "agy-switches.jsonl"
        self.assertFalse(native_mod.sync_magpie_agy_switch_timeline("a@gmail.com", switches_file=missing))
        self.assertFalse(missing.exists())
        self.assertFalse(missing.parent.exists())

        # 2) 已存在且末尾无换行时：安全补换行后追加标准 JSONL，自动从上一行继承 from
        sw_file = tmp_path / "agy-switches.jsonl"
        sw_file.write_text('{"at":"2026-12-17T18:55:24.6705Z","to":"old@gmail.com"}', encoding="utf-8")
        ok1 = native_mod.sync_magpie_agy_switch_timeline("new@gmail.com", switches_file=sw_file)
        self.assertTrue(ok1)
        lines1 = [json.loads(ln) for ln in sw_file.read_text(encoding="utf-8").splitlines() if ln.strip()]
        self.assertEqual(len(lines1), 2)
        self.assertEqual(lines1[-1]["from"], "old@gmail.com")
        self.assertEqual(lines1[-1]["to"], "new@gmail.com")
        self.assertTrue(lines1[-1]["at"].endswith("Z"))

        # 3) 幂等去重（忽略大小写）：同账号不重复追加
        self.assertFalse(native_mod.sync_magpie_agy_switch_timeline("NEW@gmail.com", switches_file=sw_file))
        self.assertEqual(len(sw_file.read_text(encoding="utf-8").splitlines()), 2)

        # 4) 拒绝符号链接（防越权写入）
        real_other = tmp_path / "other.jsonl"
        real_other.write_text('{"at":"2026-12-17T00:00:00Z","to":"x@gmail.com"}\n', encoding="utf-8")
        sym_file = tmp_path / "sym-switches.jsonl"
        sym_file.symlink_to(real_other)
        self.assertFalse(native_mod.sync_magpie_agy_switch_timeline("y@gmail.com", switches_file=sym_file))
        self.assertEqual(len(real_other.read_text(encoding="utf-8").splitlines()), 1)

        # 5) 单测默认安全护栏：不传 switches_file 时绝不触碰宿主机真实 ~/.config/magpie
        self.assertFalse(native_mod.sync_magpie_agy_switch_timeline("guard@gmail.com"))

        # 6) NativeProvider.switch_account 切换 AGY 独立槽位后自动同步时间线
        ui_config.update_ui_config_atomic(
            lambda c: (
                c.__setitem__(
                    "standalone_slots",
                    [
                        {"user": "new@gmail.com", "cli_agent": "agy", "has_keychain_slot": True},
                        {"user": "third@gmail.com", "cli_agent": "agy", "has_keychain_slot": True},
                    ],
                ),
                c.__setitem__("standalone_active_users", {"agy": "new@gmail.com"}),
                c.__setitem__("standalone_active_user", "new@gmail.com"),
            )
        )
        np = native_mod.NativeProvider()
        with (
            mock.patch.object(native_mod, "MAGPIE_AGY_SWITCHES_FILE", sw_file),
            mock.patch.object(native_mod, "_read_keychain_secret", return_value=(True, '{"refresh_token":"tok3"}')),
            mock.patch.object(native_mod, "_read_live_credential", return_value=(True, '{"refresh_token":"tok2"}')),
            mock.patch.object(native_mod, "_write_keychain_secret", return_value=(True, "")),
            mock.patch.object(native_mod, "_write_live_credential", return_value=(True, "")),
        ):
            ok_sw, msg_sw = np.switch_account("third@gmail.com", agent="agy")
        self.assertTrue(ok_sw, msg_sw)
        lines2 = [json.loads(ln) for ln in sw_file.read_text(encoding="utf-8").splitlines() if ln.strip()]
        self.assertEqual(len(lines2), 3)
        self.assertEqual(lines2[-1]["from"], "new@gmail.com")
        self.assertEqual(lines2[-1]["to"], "third@gmail.com")

    def test_session_memory_store_permissions_sanitization_and_quotas(self) -> None:
        """回归验证：项目级会话记忆 0600 存储、位置 Prompt 剥离、cwd 临时备注晋升、agux-members 子配额与置顶保护。"""
        from core import config as ui_config, engine, session_memory as sm

        proj_dir = Path(self._tmp.name) / "demo_proj"
        proj_dir.mkdir(parents=True, exist_ok=True)
        cid1 = "11111111-2222-3333-4444-555555555555"

        # 1) 参数清洗：剥离位置提问、-i、--system-prompt、旧会话 ID 与控制字符，仅保留白名单配置参数
        cleaned = sm.sanitize_argv_for_memory(
            [
                "--resume", cid1,
                "--model", "claude-opus-4-6",
                "--permission-mode", "plan",
                "--system-prompt", "SECRET_PROMPT",
                "-i", "续跑敏感文本",
                "--unknown-exec", "rm -rf /",
                "帮我重置数据库密码 123456",
            ],
            "claude",
        )
        self.assertEqual(cleaned, ["--model", "claude-opus-4-6", "--permission-mode", "plan"])
        cleaned_codex = sm.sanitize_argv_for_memory(
            ["--profile", "prod", "-p", "ONE_SHOT_PROMPT_MUST_NOT_PERSIST", "--full-auto", "初始位置提问"],
            "codex",
        )
        self.assertEqual(cleaned_codex, ["--profile", "prod", "--full-auto"])
        self.assertIsNone(sm.validate_conversation_id("not-a-uuid; rm -rf /", "agy"))
        self.assertIsNone(sm.validate_conversation_id(cid1, "copilot"), "不支持恢复的 CLI 必须拒绝录入会话记忆")

        # 2) 新建终端时的 cwd:<path> 临时备注在首次捕获 CID 时自动晋升到 conversation_overrides[cid]
        ui_config.update_ui_config_atomic(
            lambda c: c.setdefault("conversation_overrides", {}).__setitem__(f"cwd:{proj_dir}", {"note": "重构鉴权模块"})
        )
        wrote = sm.upsert_session_memory(
            agent="agy",
            conversation_id=cid1,
            cwd=str(proj_dir),
            project_key="pk_demo:demo_proj",
            project_display="demo_proj",
            project_root=str(proj_dir),
            argv=["--effort", "high", "-i", "初始提问不落盘"],
            app="iGhostVT",
            native_terminal_id="80",
            tty="/dev/ttys012",
            lifecycle="unexpected_exit",
            end_reason="window_closed",
        )
        self.assertTrue(wrote)
        mem_file = sm.get_session_memory_file()
        self.assertTrue(mem_file.exists())
        self.assertEqual(mem_file.stat().st_mode & 0o777, 0o600)
        raw_txt = mem_file.read_text(encoding="utf-8")
        self.assertNotIn("初始提问不落盘", raw_txt)
        cfg_after = ui_config.load_ui_config(readonly=True)
        self.assertEqual((cfg_after.get("conversation_overrides") or {}).get(cid1, {}).get("note"), "重构鉴权模块")

        # 3) agux-members/<member_id> 路径自动收敛回主 STATE_ROOT，且子配额（15 条）绝不挤掉用户主会话
        member_root = Path(engine.STATE_ROOT) / "agux-members" / "worker01"
        for i in range(20):
            mcid = f"aaaaaaaa-bbbb-cccc-dddd-{i:012d}"
            sm.upsert_session_memory(
                agent="agy",
                conversation_id=mcid,
                cwd=str(proj_dir),
                project_key="pk_demo:demo_proj",
                project_display="demo_proj",
                project_root=str(proj_dir),
                lifecycle="exited",
                end_reason="normal_exit",
                root=member_root,
            )
        self.assertFalse((member_root / "session_memory.json").exists(), "不应在子目录产生分裂的 session_memory.json")
        view_main = sm.build_memory_view()
        self.assertEqual(view_main["summary"]["recoverable_count"], 1, "默认视图应过滤 agux_member 子会话")
        self.assertEqual(view_main["summary"]["agux_member_hidden_count"], 15, "agux_member 子配额应精确裁剪在 15 条以内")
        self.assertEqual(view_main["projects"][0]["items"][0]["conversation_id"], cid1)

        # 4) 置顶保护：置顶后拒绝普通删除，且项目清理跳过置顶项
        mem_id = view_main["projects"][0]["items"][0]["memory_id"]
        ok_p, _ = sm.patch_memory_entry(mem_id, pinned=True, note="核心主线不可删")
        self.assertTrue(ok_p)
        ok_del, reason_del, _ = sm.delete_memory_entry(mem_id, force_unpin=False)
        self.assertFalse(ok_del)
        self.assertEqual(reason_del, "pinned_protected")
        found_c, deleted_c, kept_c = sm.cleanup_project_memory("pk_demo:demo_proj", include_pinned=False)
        self.assertTrue(found_c)
        self.assertEqual(deleted_c, 15)  # 15 条未置顶的 agux_member 被清理，1 条置顶主会话保留
        self.assertEqual(kept_c, 1)

        # 5) 锁文件符号链接防御（O_NOFOLLOW + S_ISREG）
        lock_file = sm.get_session_memory_lock_file()
        lock_file.unlink(missing_ok=True)
        victim = Path(self._tmp.name) / "victim_target.txt"
        victim.write_text("keep", encoding="utf-8")
        victim.chmod(0o644)
        lock_file.symlink_to(victim)
        try:
            wrote_sym, _ = sm.update_session_memory_atomic(lambda _d: True)
            self.assertFalse(wrote_sym, "发现 .session_memory.lock 为符号链接时必须拒绝写入与 fchmod")
            self.assertEqual(victim.stat().st_mode & 0o777, 0o644)
        finally:
            lock_file.unlink(missing_ok=True)

    def test_session_memory_wrap_sighup_and_dead_instance_salvage_e2e(self) -> None:
        """端到端验证：
        1) 受管 wrap 收到 SIGHUP（关窗）时捕获 CID 并归档为 window_closed；
        2) 进程被 SIGKILL / 重启留下死实例文件时，load_live_instances(cleanup_stale=True) 原子抢救归档且同目录双开不串号。
        """
        from unittest import mock
        from core import engine, session_memory as sm

        work_dir = Path(self._tmp.name) / "sighup_proj"
        work_dir.mkdir(parents=True, exist_ok=True)
        fake_claude_home = Path(self._tmp.name) / "fake_claude"
        from core.adapters import claude as claude_mod

        enc = claude_mod._encode_claude_project_dir(os.path.normpath(str(work_dir)))
        cproj_dir = fake_claude_home / "projects" / enc
        cproj_dir.mkdir(parents=True, exist_ok=True)

        # 1) 真实子进程运行 wrap_cli（用 dummy claude 脚本创建会话 jsonl），发送 SIGHUP 模拟直接关闭终端标签页
        cid_hup = "22222222-3333-4444-5555-666666666666"
        dummy_cli = Path(self._tmp.name) / "dummy_claude.py"
        dummy_cli.write_text(
            "#!/usr/bin/env python3\n"
            "import pathlib, signal, sys, time\n"
            f"p = pathlib.Path({str(cproj_dir / (cid_hup + '.jsonl'))!r})\n"
            "p.write_text('{\"type\":\"user\"}\\n', encoding='utf-8')\n"
            "signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))\n"
            "while True:\n"
            "    time.sleep(0.2)\n",
            encoding="utf-8",
        )
        dummy_cli.chmod(0o755)

        runner = (
            "import os, sys; "
            f"sys.path.insert(0, {str(PROJECT_ROOT)!r}); "
            "from pathlib import Path; "
            "from core import engine; "
            "from core.adapters import claude as cm; "
            f"cm.CLAUDE_HOME = Path({str(fake_claude_home)!r}); "
            "sys.exit(engine.run_wrap_loop([], agent='claude'))"
        )
        env_sub = {
            **os.environ,
            **_state_env(engine.STATE_ROOT),
            "CLAUDE_BIN": str(dummy_cli),
        }
        proc = subprocess.Popen(
            [sys.executable, "-c", runner],
            cwd=str(work_dir),
            env=env_sub,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        try:
            deadline = time.time() + 6.0
            inst_file = engine.INSTANCES_DIR / f"{proc.pid}.json"
            while time.time() < deadline and (not inst_file.exists() or not (cproj_dir / f"{cid_hup}.jsonl").exists()):
                time.sleep(0.05)
            self.assertTrue(inst_file.exists(), "wrap 实例文件应已创建")
            os.kill(proc.pid, signal.SIGHUP)
            proc.wait(timeout=8.0)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=2.0)
            for pipe_h in (proc.stdout, proc.stderr):
                if pipe_h is not None:
                    pipe_h.close()

        self.assertFalse((engine.INSTANCES_DIR / f"{proc.pid}.json").exists(), "SIGHUP 退出后应清理实例文件")
        view1 = sm.build_memory_view()
        cids1 = {it["conversation_id"]: it for p in view1["projects"] for it in p["items"]}
        self.assertIn(cid_hup, cids1, "SIGHUP 关窗后会话 ID 必须被抢救进项目记忆")
        self.assertEqual(cids1[cid_hup]["end_reason"], "window_closed")
        self.assertTrue(cids1[cid_hup]["is_unexpected"])

        # 2) 模拟 SIGKILL 崩溃死实例 + 同目录存在另一个在线活跃会话（验证 exclude_cids 防串号 + 重启前时间判定）
        cid_live = "33333333-4444-5555-6666-777777777777"
        cid_dead = "44444444-5555-6666-7777-888888888888"
        now_ts = time.time()
        f_dead = cproj_dir / f"{cid_dead}.jsonl"
        f_live = cproj_dir / f"{cid_live}.jsonl"
        f_dead.write_text('{"type":"user"}\n', encoding="utf-8")
        f_live.write_text('{"type":"user"}\n', encoding="utf-8")
        os.utime(f_dead, (now_ts - 5, now_ts - 5))
        os.utime(f_live, (now_ts, now_ts))  # f_live 更新，若不排除存活 CID 会误抢 f_live！

        # 写入一个存活受管实例（使用当前测试进程 PID）与一个已死亡实例（PID 999991）
        my_pid = os.getpid()
        live_file = engine.INSTANCES_DIR / f"{my_pid}.json"
        dead_file = engine.INSTANCES_DIR / "999991.json"
        engine.write_private_json(
            live_file,
            {
                "agent": "claude",
                "wrap_pid": my_pid,
                "child_pid": None,
                "cwd": str(work_dir),
                "project_key": "pk_sighup:sighup_proj",
                "project_display": "sighup_proj",
                "project_root": str(work_dir),
                "state": "running",
                "last_conversation_id": cid_live,
                "updated_at": now_ts,
            },
        )
        engine.write_private_json(
            dead_file,
            {
                "agent": "claude",
                "wrap_pid": 999991,
                "child_pid": 999992,
                "cwd": str(work_dir),
                "project_key": "pk_sighup:sighup_proj",
                "project_display": "sighup_proj",
                "project_root": str(work_dir),
                "state": "running",
                "started_at_ms": int((now_ts - 30) * 1000),
                "last_conversation_id": None,
                "updated_at": now_ts - 10,
            },
        )
        try:
            with (
                mock.patch.object(claude_mod, "CLAUDE_HOME", fake_claude_home),
                mock.patch.object(sm, "get_system_boot_time", return_value=now_ts - 1),
            ):
                live_list = engine.load_live_instances(cleanup_stale=True, refresh_cid=False)
            self.assertEqual(len(live_list), 1)
            self.assertFalse(dead_file.exists())
            view2 = sm.build_memory_view(live_instances=live_list)
            cids2 = {it["conversation_id"]: it for p in view2["projects"] for it in p["items"]}
            self.assertIn(cid_dead, cids2, "死实例必须通过磁盘兜底找回自身会话 ID 且排除在线 cid_live")
            self.assertNotIn(cid_live, cids2, "正在运行的会话必须从断开恢复视图自动去重隐藏")
            self.assertEqual(cids2[cid_dead]["end_reason"], "system_reboot", "早于 boot_time 的死实例应标记为重启前未关闭")
        finally:
            live_file.unlink(missing_ok=True)
            dead_file.unlink(missing_ok=True)

    def test_session_memory_http_api_security_restore_ighostvt_and_cli_mcp(self) -> None:
        """全面验证 HTTP API 鉴权、LOCAL_ONLY 局域网拦截、ETag 304、防重入三方锁、iGhostVT 原生拉起、批量恢复节流、CLI 与 MCP 只读计数。"""
        import http.client
        from unittest import mock
        from unittest import mock
        import agy_keep as entry_mod
        from core import engine, server, session_memory as sm

        proj_root = Path(self._tmp.name) / "api_proj"
        wt_gone = Path(self._tmp.name) / "api_proj_wt_deleted"
        proj_root.mkdir(parents=True, exist_ok=True)

        cid_agy = "55555555-6666-7777-8888-999999999999"
        cid_claude = "66666666-7777-8888-9999-aaaaaaaaaaaa"
        cid_b1 = "77777777-8888-9999-aaaa-bbbbbbbbbbb1"
        cid_b2 = "77777777-8888-9999-aaaa-bbbbbbbbbbb2"
        cid_b3 = "77777777-8888-9999-aaaa-bbbbbbbbbbb3"

        # AGY 记录原目录为已删除的临时 worktree（应自动回退至 proj_root），Claude 记录原目录不存在（应报 claude_cwd_missing）
        sm.upsert_session_memory(
            agent="agy",
            conversation_id=cid_agy,
            cwd=str(wt_gone),
            project_key="pk_api:api_proj",
            project_display="api_proj",
            project_root=str(proj_root),
            argv=["--effort", "high"],
            app="iGhostVT",
            lifecycle="unexpected_exit",
            end_reason="sigkill_or_crash",
        )
        sm.upsert_session_memory(
            agent="claude",
            conversation_id=cid_claude,
            cwd=str(wt_gone),
            project_key="pk_api:api_proj",
            project_display="api_proj",
            project_root=str(proj_root),
            app="Terminal",
            lifecycle="unexpected_exit",
            end_reason="window_closed",
        )
        for cb in (cid_b1, cid_b2, cid_b3):
            sm.upsert_session_memory(
                agent="codex",
                conversation_id=cb,
                cwd=str(proj_root),
                project_key="pk_batch:api_proj",
                project_display="batch_proj",
                project_root=str(proj_root),
                app="Terminal",
                lifecycle="exited",
                end_reason="normal_exit",
            )

        mem_agy_id = sm.make_memory_id("pk_api:api_proj", "agy", cid_agy)
        mem_claude_id = sm.make_memory_id("pk_api:api_proj", "claude", cid_claude)

        # 1) 局域网非回环来源必须拦截全部 /api/session-memory/* 写接口
        for write_path in (
            "/api/session-memory/restore",
            "/api/session-memory/restore-project",
            "/api/session-memory/patch",
            "/api/session-memory/pin-project",
            "/api/session-memory/delete",
            "/api/session-memory/cleanup-project",
            "/api/session-memory/prune",
            "/api/session-memory/any-future-subpath",
        ):
            self.assertTrue(server.is_blocked_for_client(write_path, "192.168.1.50"), write_path)
            self.assertFalse(server.is_blocked_for_client(write_path, "127.0.0.1"), write_path)
        self.assertFalse(server.is_blocked_for_client("/api/session-memory", "192.168.1.50"))

        # 2) HTTP ETag 304 与 /api/status?lite=1 轻量摘要（不含完整 projects 列表）
        httpd, tok, svc = server.create_http_server(host="127.0.0.1", port=0, preferred_provider="native")
        t_srv = threading.Thread(target=httpd.serve_forever, daemon=True)
        t_srv.start()
        try:
            port_n = httpd.server_address[1]
            conn = http.client.HTTPConnection("127.0.0.1", port_n, timeout=5)
            # 无 Token -> 401
            conn.request("GET", "/api/session-memory")
            r_unauth = conn.getresponse()
            r_unauth.read()
            self.assertEqual(r_unauth.status, 401)

            # 带 Token -> 200 + ETag，再次请求 -> 304
            conn.request("GET", "/api/session-memory", headers={"X-AgyKeep-Token": tok})
            r_m1 = conn.getresponse()
            b_m1 = json.loads(r_m1.read().decode("utf-8"))
            etag_m = r_m1.getheader("ETag")
            self.assertEqual(r_m1.status, 200)
            self.assertTrue(etag_m)
            self.assertGreaterEqual(b_m1["summary"]["recoverable_count"], 5)

            conn.request("GET", "/api/session-memory", headers={"X-AgyKeep-Token": tok, "If-None-Match": etag_m})
            r_m2 = conn.getresponse()
            r_m2.read()
            self.assertEqual(r_m2.status, 304)

            # /api/status?lite=1 仅带 session_memory 摘要，不带 projects 大数组
            conn.request("GET", "/api/status?lite=1&agent=agy", headers={"X-AgyKeep-Token": tok})
            r_st = conn.getresponse()
            b_st = json.loads(r_st.read().decode("utf-8"))
            self.assertEqual(r_st.status, 200)
            self.assertIn("recoverable_count", b_st.get("session_memory") or {})
            self.assertNotIn("projects", b_st.get("session_memory") or {})
            conn.close()
        finally:
            httpd.shutdown()
            httpd.server_close()

        # 3) 防重复拉起三方校验（AGY presence 锁占用 -> 409）
        with (
            mock.patch.object(engine, "load_live_instances", return_value=[]),
            mock.patch.object(engine, "get_unmanaged_processes", return_value=[]),
            mock.patch.object(engine, "is_agy_presence_lock_active", return_value=True),
        ):
            c_lock, res_lock = svc.restore_session_memory({"memory_id": mem_agy_id})
        self.assertEqual(c_lock, 409)
        self.assertEqual(res_lock.get("code"), "presence_lock_active")

        # 4) Claude 原目录缺失报 400 claude_cwd_missing；AGY 原 worktree 缺失自动回退主仓库并通过 iGhostVT 原生拉起（且忽略恶意客户端伪造 cwd/argv）
        with (
            mock.patch.object(engine, "load_live_instances", return_value=[]),
            mock.patch.object(engine, "get_unmanaged_processes", return_value=[]),
        ):
            c_cl, res_cl = svc.restore_session_memory({"memory_id": mem_claude_id})
        self.assertEqual(c_cl, 400)
        self.assertEqual(res_cl.get("code"), "claude_cwd_missing")

        launched_cmds: list[list[str]] = []

        def _fake_subproc_run(cmd, **kw):
            launched_cmds.append(list(cmd))
            return subprocess.CompletedProcess(cmd, 0, stdout="91\n", stderr="")

        with (
            mock.patch.object(engine, "load_live_instances", return_value=[]),
            mock.patch.object(engine, "get_unmanaged_processes", return_value=[]),
            mock.patch.object(engine, "is_agy_presence_lock_active", return_value=False),
            mock.patch.object(engine, "resolve_ighostvt_cli_bin", return_value="/Applications/iGhostVT.app/Contents/MacOS/ighostvt-cli"),
            mock.patch.object(server.subprocess, "run", side_effect=_fake_subproc_run),
        ):
            # 高风险预设默认必须返回 409 danger_preset_confirm_required，且回滚恢复预占位锁不锁死后续确认请求
            c_dng, res_dng = svc.restore_session_memory({
                "memory_id": mem_agy_id,
                "preset_id": "skip-perms",
            })
            self.assertEqual(c_dng, 409)
            self.assertEqual(res_dng.get("code"), "danger_preset_confirm_required")

            c_ok, res_ok = svc.restore_session_memory({
                "memory_id": mem_agy_id,
                "cwd": "/etc",
                "argv": ["; rm -rf /"],
                "conversation_id": "evil",
            })
            self.assertEqual(c_ok, 200, res_ok)
            self.assertTrue(res_ok.get("launched"))
            self.assertTrue(res_ok.get("used_fallback_root"))
            self.assertEqual(res_ok.get("cwd"), str(proj_root))
            self.assertNotIn("/etc", res_ok.get("command") or "")
            self.assertNotIn("rm -rf", res_ok.get("command") or "")
            self.assertTrue(any(cmd[0].endswith("ighostvt-cli") and "new" in cmd and "--attach" in cmd for cmd in launched_cmds))

            # 60 秒恢复幂等锁：紧接着二次点击同一会话应返回 409 restoring_cooldown
            c_dup, res_dup = svc.restore_session_memory({"memory_id": mem_agy_id})
            self.assertEqual(c_dup, 409)
            self.assertEqual(res_dup.get("code"), "restoring_cooldown")

        # 5) 整项目批量恢复遵守 max_count 与最小串行间隔
        sleep_calls: list[float] = []
        launch_calls: list[str] = []
        with (
            mock.patch.object(engine, "load_live_instances", return_value=[]),
            mock.patch.object(engine, "get_unmanaged_processes", return_value=[]),
            mock.patch.object(svc, "_exec_terminal_app_launch", side_effect=lambda app, cwd_p, wcmd, fcmd: (launch_calls.append(fcmd) or True)),
            mock.patch.object(server.time, "sleep", side_effect=lambda s: sleep_calls.append(s)),
        ):
            c_bp, res_bp = svc.restore_project_memories({
                "project_key": "pk_batch:api_proj",
                "max_count": 2,
                "interval_ms": 450,
            })
        self.assertEqual(c_bp, 200, res_bp)
        self.assertEqual(len(res_bp.get("restored") or []), 2)
        self.assertEqual(len(launch_calls), 2)
        self.assertEqual(len(sleep_calls), 1)
        self.assertAlmostEqual(sleep_calls[0], 0.45, places=2)

        # 6) CLI `shellkeep memory list --json` & AI Gateway `recently_disconnected_count` 只读不泄露原始 CID
        import io
        from contextlib import redirect_stdout

        buf = io.StringIO()
        with (
            mock.patch.object(engine, "load_live_instances", return_value=[]),
            mock.patch.object(engine, "get_unmanaged_processes", return_value=[]),
            redirect_stdout(buf),
        ):
            rc_cli = entry_mod.run_keep(["memory", "list", "--json"])
        self.assertEqual(rc_cli, 0)
        cli_out = json.loads(buf.getvalue())
        self.assertTrue(cli_out.get("ok"))

        from core import config as ui_config
        ui_config.update_ui_config_atomic(lambda c: c.setdefault("ai_access", {}).__setitem__("mode", "read_only"))
        gw_res = svc.ai_gateway.list_terminals({"known": False}, scope="all", instances=[])
        self.assertTrue(gw_res.get("ok"))
        self.assertGreaterEqual(int(gw_res.get("recently_disconnected_count") or 0), 5)
        for d_it in (gw_res.get("disconnected_sessions") or []):
            self.assertNotIn("conversation_id", d_it, "MCP/AI 网关不得暴露原始会话 UUID")
            self.assertNotIn("full_resume_command", d_it)

        # 7) 原子批量删除断开记忆（memory_ids）：默认保护已置顶与在线会话，force_unpin=True 可一并移除置顶会话
        from core import session_memory
        view_before = session_memory.build_memory_view(live_instances=[], unmanaged_procs=[], limit=200)
        batch_ids = [
            it["memory_id"]
            for p in (view_before.get("projects") or [])
            if p.get("project_key") == "pk_batch:api_proj"
            for it in (p.get("items") or [])
        ]
        self.assertGreaterEqual(len(batch_ids), 3)
        pin_target = batch_ids[0]
        del_target_1 = batch_ids[1]
        del_target_2 = batch_ids[2]
        c_pin, _ = svc.patch_session_memory({"memory_id": pin_target, "pinned": True})
        self.assertEqual(c_pin, 200)

        with mock.patch.object(engine, "load_live_instances", return_value=[]):
            c_bdel1, res_bdel1 = svc.delete_session_memory({
                "memory_ids": [pin_target, del_target_1, del_target_2],
                "force_unpin": False,
            })
        self.assertEqual(c_bdel1, 200, res_bdel1)
        self.assertEqual(res_bdel1.get("deleted"), 2)
        self.assertEqual(res_bdel1.get("skipped_pinned"), [pin_target])

        with mock.patch.object(engine, "load_live_instances", return_value=[]):
            c_bdel2, res_bdel2 = svc.delete_session_memory({
                "memory_ids": [pin_target],
                "force_unpin": True,
            })
        self.assertEqual(c_bdel2, 200, res_bdel2)
        self.assertEqual(res_bdel2.get("deleted"), 1)
        self.assertEqual(res_bdel2.get("deleted_ids"), [pin_target])

    def test_v032_managed_wrap_hot_reload_not_misclassified_as_unmanaged(self) -> None:
        """v0.3.2 线上事故专项回归：
        1) os.execv 热重载后内核进程启动时间早于 started_at_ms，绝不可被 _is_wrap_instance_alive 误杀；
        2) 实例 JSON 瞬时缺失时，只要祖先链上存在活体 *-wrap 进程，get_unmanaged_processes 绝不可将其判为未纳管；
        3) agux_test / internal_probe / 隔离目录 agux_member 不进入未纳管列表，且野生进程绝不自动写入 session_memory；
        4) adopt_unmanaged 拒绝杀死受管 wrap 子进程、原生回拉 iGhostVT、部分失败时 ok=False & can_continue_switch=False。
        """
        from unittest import mock
        from core import engine, server, session_memory as sm

        now_ms = int(time.time() * 1000)
        two_days_earlier_ms = now_ms - 48 * 3600 * 1000
        ten_min_later_ms = now_ms + 600 * 1000

        # 1) _is_wrap_instance_alive 方向性判定 + 命令行二次确认
        with (
            mock.patch.object(engine, "is_pid_alive", return_value=True),
            mock.patch.object(engine, "get_kernel_proc_start_ms", return_value=two_days_earlier_ms),
            mock.patch.object(engine, "is_live_shellkeep_wrap_pid", return_value=False),
        ):
            self.assertTrue(
                engine._is_wrap_instance_alive(12345, started_at_ms=now_ms),
                "os.execv 热重载后内核启动时间早于注册时间必须视为存活",
            )

        with (
            mock.patch.object(engine, "is_pid_alive", return_value=True),
            mock.patch.object(engine, "get_kernel_proc_start_ms", return_value=ten_min_later_ms),
            mock.patch.object(engine, "is_live_shellkeep_wrap_pid", return_value=False),
        ):
            self.assertFalse(
                engine._is_wrap_instance_alive(12345, started_at_ms=now_ms),
                "内核启动时间显著晚于注册时间且不再是 wrap 进程时，应识别为真实 PID 复用",
            )

        with (
            mock.patch.object(engine, "is_pid_alive", return_value=True),
            mock.patch.object(engine, "get_kernel_proc_start_ms", return_value=ten_min_later_ms),
            mock.patch.object(engine, "is_live_shellkeep_wrap_pid", return_value=True),
        ):
            self.assertTrue(
                engine._is_wrap_instance_alive(12345, started_at_ms=now_ms),
                "即使时间偏移超阈值，只要进程实为活体 *-wrap 就绝不可误杀",
            )

        # 2) is_cmdline_shellkeep_wrap 严格检验可执行/脚本位，且兼容 macOS KERN_PROCARGS2 真实格式（含重复 argv[0]）
        self.assertTrue(engine.is_cmdline_shellkeep_wrap("python3 /Users/macgpt/.local/bin/agy-wrap --conversation abc"))
        self.assertTrue(engine.is_cmdline_shellkeep_wrap(
            "/Library/Frameworks/Python.framework/Versions/3.11/Resources/Python.app/Contents/MacOS/Python "
            "/Library/Frameworks/Python.framework/Versions/3.11/bin/python3 /Users/macgpt/.local/bin/agy-wrap"
        ))
        self.assertTrue(engine.is_cmdline_shellkeep_wrap("/usr/bin/python3 -B /Applications/ShellKeep.app/Contents/Resources/runtime/agy_keep.py wrap"))
        self.assertFalse(engine.is_cmdline_shellkeep_wrap("/usr/bin/grep agy-wrap /tmp/log.txt"))
        self.assertFalse(engine.is_cmdline_shellkeep_wrap("claude -p 'explain agy-wrap'"))

        # 2b) 真实路径验证（不 mock is_live_shellkeep_wrap_pid）：普通 zsh -> agy 绝不被误判为受管 wrap，
        # 且 3 元组 _LAST_PROC_GRAPH (ppid, comm, start_ms) 遇到 Python 祖先时真正调用 sysctl cmdline 识别 wrap
        from core import _darwin_proc
        fake_cmdline_map = {
            2001: ("/Library/Frameworks/Python.framework/Versions/3.11/Resources/Python.app/Contents/MacOS/Python", "/usr/bin/python3 /Users/u/.local/bin/agy-wrap"),
            5001: ("/bin/zsh", "-zsh"),
        }
        with (
            mock.patch.object(engine, "is_pid_alive", return_value=True),
            mock.patch.object(_darwin_proc, "DARWIN_FAST_PROC_AVAILABLE", True),
            mock.patch.object(_darwin_proc, "read_pid_cmdline_fast", side_effect=lambda p: fake_cmdline_map.get(p)),
        ):
            self.assertTrue(engine.is_live_shellkeep_wrap_pid(2001), "真实 macOS Python agy-wrap 命令行必须识别为 True")
            self.assertFalse(
                engine.is_live_shellkeep_wrap_pid(5001, expected_child_pid=4001),
                "普通 zsh 即使传入真实子进程 PID 也绝不可误判为受管 wrap（否则一键纳管全部失效）",
            )

        # 2c) 切号归零校验：不因引号内提示词含 flag/路径特征误放行用户进程，正常用户目录 agy-work-123 不被误删，且已知受管子进程绝不跳过
        self.assertEqual(
            engine.classify_cli_process_scope("claude -p 'check /.config/magpie/ and claude-work-501'", "/Users/u/Projects/app")[0],
            "user",
            "用户提示词含探针关键词绝不可误归类为内部探针",
        )
        self.assertEqual(
            engine.classify_cli_process_scope('agy -p "explain --cwd /x/.agux-test/demo"', "/projects/demo")[0],
            "user",
            "引号内提示词含 --cwd /.agux-test 绝不可误归类为 agux_test",
        )
        self.assertFalse(
            sm._is_polluted_unpinned_entry({"managed": True, "cwd": "/projects/agy-work-123"}),
            "正常用户目录 /projects/agy-work-123 绝不可被误判为临时探针污染而清理",
        )
        blocking_out = engine.filter_switch_blocking_processes(
            [
                {"pid": 7771, "args": "claude --resume abc"},
                {"pid": 7772, "args": "claude --settings /Users/u/.agux/members/m1/settings.json"},
            ],
            instances=[{"wrap_pid": 7770, "child_pid": 7771}],
            agent="claude",
        )
        self.assertEqual([p["pid"] for p in blocking_out], [7771], "仍在退出的受管子进程 7771 必须保留阻断，隔离成员 7772 跳过")

        # 3) get_unmanaged_processes：使用真实 3 元组 _LAST_PROC_GRAPH + 真实 is_live_shellkeep_wrap_pid（无 instances JSON）
        fake_procs = [
            {"pid": 2002, "ppid": 2001, "agent": "agy", "stat": "S+", "tty": "ttys001", "args": "agy --conversation 11111111-2222-3333-4444-555555555555"},
            {"pid": 3001, "ppid": 1, "agent": "claude", "stat": "S+", "tty": "ttys002", "args": "claude --resume 22222222-2222-3333-4444-555555555555"},
            {"pid": 3002, "ppid": 1, "agent": "claude", "stat": "S+", "tty": "ttys003", "args": "claude --resume 33333333-2222-3333-4444-555555555555"},
            {"pid": 3003, "ppid": 1, "agent": "claude", "stat": "S+", "tty": "ttys004", "args": "claude --resume 44444444-2222-3333-4444-555555555555"},
            {"pid": 4001, "ppid": 5001, "agent": "agy", "stat": "S+", "tty": "ttys005", "args": "agy --conversation 55555555-2222-3333-4444-555555555555"},
        ]
        cwd_map = {
            2002: "/Users/u/Projects/demo",
            3001: "/private/var/folders/xx/yy/T/claude-work-501",
            3002: "/Users/u/.agux-test/copy-qa-123",
            3003: "/Users/u/Projects/hubline/.agux/worktrees/copy-ios-123",
            4001: "/Users/u/Projects/real_wild",
        }
        fake_3tuple_graph = {
            2001: (5001, "Python", 1000),
            2002: (2001, "agy", 1001),
            5001: (1, "zsh", 900),
            4001: (5001, "agy", 1002),
        }
        with (
            mock.patch.object(engine, "load_live_instances", return_value=[]),
            mock.patch.object(engine, "list_live_processes", return_value=fake_procs),
            mock.patch.object(engine, "_LAST_PROC_GRAPH", fake_3tuple_graph),
            mock.patch.object(engine, "is_pid_alive", return_value=True),
            mock.patch.object(_darwin_proc, "DARWIN_FAST_PROC_AVAILABLE", True),
            mock.patch.object(_darwin_proc, "read_pid_cmdline_fast", side_effect=lambda p: fake_cmdline_map.get(p)),
            mock.patch.object(engine, "_detect_pid_cwd_cached", side_effect=lambda p: cwd_map.get(p, "")),
            mock.patch.object(engine, "_detect_cid_cached", side_effect=lambda p, *a, **kw: "55555555-2222-3333-4444-555555555555" if p == 4001 else ""),
            mock.patch.object(engine, "detect_terminal_app", return_value="iGhostVT"),
            mock.patch.object(sm, "upsert_session_memory", side_effect=AssertionError("野生未纳管扫描严禁自动写 session_memory.json")),
        ):
            unmanaged = engine.get_unmanaged_processes(agent=None)
        unm_pids = [int(u["pid"]) for u in unmanaged]
        self.assertEqual(unm_pids, [4001], f"仅真实野生 4001 应保留，受管子进程 2002 与测试/成员进程 3001-3003 必须过滤: {unmanaged}")
        self.assertIn("cd /Users/u/Projects/real_wild &&", unmanaged[0].get("full_adopt_command") or "")

        # 4) adopt_unmanaged：拒绝误杀受管子进程 + 原生拉起 iGhostVT + 部分失败返回 ok=False & can_continue_switch=False
        svc = server.AgyKeepStateService(preferred_provider="native")
        fake_wild_list = [
            {
                "pid": 2002,
                "ppid": 2001,
                "agent": "agy",
                "cwd": "/Users/u/Projects/demo",
                "app": "iGhostVT",
                "adopt_command": "agy-wrap --conversation 11111111-2222-3333-4444-555555555555",
            },
            {
                "pid": 4001,
                "ppid": 1,
                "agent": "agy",
                "cwd": "/Users/u/Projects/real_wild",
                "app": "iGhostVT",
                "adopt_command": "agy-wrap --conversation 55555555-2222-3333-4444-555555555555",
            },
        ]
        killed_pids: list[int] = []
        launched_apps: list[tuple[str, str, str]] = []

        def _fake_adopt_kill(p: int, sig: int) -> None:
            if sig == 0:
                if p in killed_pids:
                    raise ProcessLookupError()
                return
            killed_pids.append(p)

        with (
            mock.patch.object(engine, "get_unmanaged_processes", return_value=fake_wild_list),
            mock.patch.object(engine, "is_live_shellkeep_wrap_pid", side_effect=lambda p, expected_child_pid=0: p == 2001),
            mock.patch.object(engine, "resolve_ighostvt_cli_bin", return_value="/Applications/iGhostVT.app/Contents/MacOS/ighostvt-cli"),
            mock.patch.object(server.os, "kill", side_effect=_fake_adopt_kill),
            mock.patch.object(
                svc,
                "_exec_terminal_app_launch",
                side_effect=lambda app, cwd_p, wcmd, fcmd: (launched_apps.append((app, str(cwd_p), wcmd)) or True),
            ),
        ):
            code_part, res_part = svc.adopt_unmanaged({"pids": [2002, 4001]})
        self.assertEqual(code_part, 200)
        self.assertNotIn(2002, killed_pids, "绝不可向活体 *-wrap 的受管子进程发送 SIGTERM")
        self.assertIn(4001, killed_pids)
        self.assertEqual(launched_apps[0][0], "iGhostVT", "iGhostVT 未纳管窗口必须原生接管回 iGhostVT 而非新开 Terminal.app")
        self.assertFalse(res_part["ok"], "存在失败/跳过项时 ok 必须为 False")
        self.assertFalse(res_part["can_continue_switch"], "部分失败时绝不可自动继续切号")

    def test_v032_project_key_unification_memory_dedup_and_cleanup(self) -> None:
        """v0.3.2 项目分组去重与污染记忆清理专项回归：
        1) _git_project_identity 与 allow_fs=False 对同仓库根目录产出完全一致的 project_key；
        2) canonicalize_project_key 零 syscall 将旧 .git 哈希 Key 归并至新 Key；
        3) _normalize_loaded_doc 自动合并分裂的同根目录项目、保留置顶/备注/会话，并清理未置顶的 .agux-test / claude-work-501 污染；
        4) make_memory_id 跨 project_key 迁移保持稳定，find_memory_entry 兼容旧 memory_id；
        5) ai_gateway.enrich_terminal_identities 用 session_memory 补齐缺少 project_key 的旧实例。
        """
        import hashlib
        from core import ai_gateway, engine, session_memory as sm

        repo_root = Path(self._tmp.name) / "hubline"
        (repo_root / ".git").mkdir(parents=True, exist_ok=True)
        canon_root = engine._canon_path_str(str(repo_root))

        # 1) git 路径与 TCC-safe (allow_fs=False) 路径产出完全一致的 project_key
        id_git = engine.normalize_project_identity(str(repo_root), allow_fs=True)
        id_nofs = engine.normalize_project_identity(str(repo_root), allow_fs=False)
        self.assertEqual(id_git["project_key"], id_nofs["project_key"])
        self.assertEqual(id_git["project_root"], canon_root)

        # 2) 旧 sha1(root/.git)[:8]:name 通过零 syscall canonicalize_project_key 自动升级
        legacy_hash = hashlib.sha1(f"{canon_root}/.git".encode("utf-8")).hexdigest()[:8]
        legacy_pk = f"{legacy_hash}:hubline"
        self.assertNotEqual(legacy_pk, id_git["project_key"])
        self.assertEqual(
            engine.canonicalize_project_key(legacy_pk, str(repo_root), "hubline"),
            id_git["project_key"],
        )

        # 3) _normalize_loaded_doc 合并分裂项目 + 清理未置顶污染 + 保留已置顶条目
        cid_a = "11111111-aaaa-bbbb-cccc-000000000001"
        cid_b = "11111111-aaaa-bbbb-cccc-000000000002"
        cid_dirty = "11111111-aaaa-bbbb-cccc-000000000003"
        cid_dirty_pin = "11111111-aaaa-bbbb-cccc-000000000004"
        raw_doc = {
            "schema": sm.SCHEMA_VERSION,
            "version": 1,
            "updated_at": time.time(),
            "projects": {
                legacy_pk: {
                    "project_key": legacy_pk,
                    "project_display": "hubline",
                    "project_root": canon_root,
                    "pinned": True,
                    "sessions": {
                        f"agy:{cid_a}": {
                            "agent": "agy",
                            "conversation_id": cid_a,
                            "cwd": canon_root,
                            "lifecycle": "unexpected_exit",
                            "end_reason": "window_closed",
                            "note": "主线任务",
                            "pinned": True,
                            "ended_at": time.time() - 60,
                        }
                    },
                },
                id_git["project_key"]: {
                    "project_key": id_git["project_key"],
                    "project_display": "hubline",
                    "project_root": canon_root,
                    "pinned": False,
                    "sessions": {
                        f"claude:{cid_b}": {
                            "agent": "claude",
                            "conversation_id": cid_b,
                            "cwd": canon_root,
                            "lifecycle": "exited",
                            "end_reason": "normal_exit",
                            "ended_at": time.time() - 30,
                        }
                    },
                },
                "deadbeef:claude-work-501": {
                    "project_key": "deadbeef:claude-work-501",
                    "project_display": "claude-work-501",
                    "project_root": "/private/var/folders/xx/yy/T/claude-work-501",
                    "pinned": False,
                    "sessions": {
                        f"claude:{cid_dirty}": {
                            "agent": "claude",
                            "conversation_id": cid_dirty,
                            "cwd": "/private/var/folders/xx/yy/T/claude-work-501",
                            "lifecycle": "active",
                            "origin": "wild",
                            "managed": False,
                            "pinned": False,
                        }
                    },
                },
                "cafebabe:copy-qa-pin": {
                    "project_key": "cafebabe:copy-qa-pin",
                    "project_display": "copy-qa-pin",
                    "project_root": "/Users/u/.agux-test/copy-qa-pin",
                    "pinned": False,
                    "sessions": {
                        f"claude:{cid_dirty_pin}": {
                            "agent": "claude",
                            "conversation_id": cid_dirty_pin,
                            "cwd": "/Users/u/.agux-test/copy-qa-pin",
                            "lifecycle": "exited",
                            "pinned": True,
                        }
                    },
                },
            },
        }
        mem_file = sm.get_session_memory_file()
        engine.write_private_json(mem_file, raw_doc)
        doc_loaded = sm.load_session_memory(readonly=False)
        projs = doc_loaded["projects"]
        self.assertNotIn(legacy_pk, projs, "旧 .git Key 必须已自动归并")
        self.assertIn(id_git["project_key"], projs)
        merged_hub = projs[id_git["project_key"]]
        self.assertTrue(merged_hub["pinned"], "归并项目必须保留 pinned=True")
        self.assertIn(f"agy:{cid_a}", merged_hub["sessions"])
        self.assertIn(f"claude:{cid_b}", merged_hub["sessions"])
        self.assertEqual(merged_hub["sessions"][f"agy:{cid_a}"]["note"], "主线任务")
        self.assertNotIn("deadbeef:claude-work-501", projs, "未置顶临时探针污染必须自动清理")
        self.assertIn("cafebabe:copy-qa-pin", projs, "用户显式置顶条目必须保留")

        # 4) 稳定 memory_id 与旧 memory_id 查找 + 删除全链路兼容
        stable_id = sm.make_memory_id(id_git["project_key"], "agy", cid_a)
        legacy_mid = sm._make_legacy_memory_id(legacy_pk, "agy", cid_a)
        legacy_mid_b = sm._make_legacy_memory_id(legacy_pk, "claude", cid_b)
        self.assertEqual(stable_id, sm.make_memory_id(legacy_pk, "agy", cid_a))
        found_new = sm.find_memory_entry(stable_id, doc=doc_loaded)
        found_old = sm.find_memory_entry(legacy_mid, doc=doc_loaded)
        self.assertIsNotNone(found_new[1])
        self.assertIsNotNone(found_old[1])
        self.assertEqual(found_new[1]["conversation_id"], cid_a)
        self.assertEqual(found_old[1]["conversation_id"], cid_a)
        ok_del_legacy, reason_del_legacy, _ = sm.delete_memory_entry(legacy_mid_b)
        self.assertTrue(ok_del_legacy, f"旧 memory_id 必须支持正常删除: {reason_del_legacy}")

        # 4b) $HOME 绝不可通过 known_roots 前缀吞并子目录项目
        home_hit = engine.match_project_by_known_roots(
            str(Path.home() / "Projects" / "other_repo"),
            [{"project_key": "aaaa1111:home", "project_display": "home", "project_root": str(Path.home())}],
        )
        self.assertIsNone(home_hit, "$HOME 不可前缀匹配其下任意子项目")

        # 5) ai_gateway.enrich_terminal_identities 零 I/O 补齐旧实例 project_key
        legacy_insts = [{
            "wrap_pid": 88888,
            "agent": "claude",
            "cwd": str(repo_root),
            "tty": "/dev/ttys019",
            "app": "iGhostVT",
        }]
        ai_gateway.enrich_terminal_identities(legacy_insts)
        self.assertEqual(legacy_insts[0]["project_key"], id_git["project_key"])

    def test_v032_frontend_copy_stability_and_ui_contracts(self) -> None:
        """v0.3.2 前端复制回执、防点击吞噬、未纳管柔光卡片与 Swift 剪贴板回执契约回归校验。"""
        idx_html = (PROJECT_ROOT / "web" / "index.html").read_text(encoding="utf-8")
        pop_html = (PROJECT_ROOT / "web" / "popover.html").read_text(encoding="utf-8")
        swift_src = (PROJECT_ROOT / "macos-menubar" / "AgyKeepMenuBar.swift").read_text(encoding="utf-8")

        # 1) 彻底消除导致粗黑虚线的 inline border-style:dashed
        self.assertNotIn("border-style:dashed;", idx_html)
        self.assertIn("terminal-card is-unmanaged", idx_html)
        self.assertIn(".term-section-divider", idx_html)

        # 2) :active scale(.965) 排除整行与命令复制按钮
        self.assertIn(":not(.term-cmd-copy-btn):not(.term-proj-toggle)", idx_html)
        self.assertIn(":not(.term-proj-hdr):not(.pop-mem-toggle):not(.cmd-copy-btn)", pop_html)

        # 3) 命令复制拆分可划选 code + 独立复制按钮 + agyKeepCopy 回执 + 后台重绘延迟护栏
        for token in (
            'class="term-cmd-row"',
            'class="term-cmd-copy-btn"',
            "handlers.agyKeepCopy",
            "function syncExecCopy(",
            "state.termPointerActive",
            "state.pendingTermRender",
            "body.native-desktop-app .toast",
            "res.can_continue_switch === false",
        ):
            self.assertIn(token, idx_html, f"index.html 缺少关键修复契约: {token}")

        for token in (
            'class="cmd-line-row"',
            'class="cmd-copy-btn"',
            "handlers.agyKeepCopy",
            "function syncExecCopyPop(",
            "res.can_continue_switch === false",
            "popPointerActive",
            "pendingPopRender",
        ):
            self.assertIn(token, pop_html, f"popover.html 缺少关键修复契约: {token}")

        # 4) Swift 原生剪贴板回读校验处理器
        self.assertIn("final class CopyPasteboardReplyHandler: NSObject, WKScriptMessageHandlerWithReply", swift_src)
        self.assertIn('name: "agyKeepCopy"', swift_src)
        self.assertIn("pb.string(forType: .string) == text", swift_src)
        self.assertIn('if let text = body["text"] as? String, !text.isEmpty', swift_src)


class TestShellKeepUnification(unittest.TestCase):
    """「外统一、内兼容」：状态目录解析、软链兼容、新旧环境变量混用、shell-init 与安装链接、切流脚本。"""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name).resolve()
        names = ("STATE_ROOT", "INSTANCES_DIR", "SWITCH_STATE_FILE", "SNAPSHOT_FILE", "NEW_DEFAULT_STATE_ROOT", "LEGACY_DEFAULT_STATE_ROOT")
        saved = {name: getattr(engine, name) for name in names}
        self.addCleanup(lambda: [setattr(engine, name, value) for name, value in saved.items()])
        self._use_state(self.tmp / "isolated-state")
        self.addCleanup(_isolate_state_env(engine.STATE_ROOT))

    # ---------- 公共工具 ----------
    def _use_state(self, root: Path) -> None:
        engine.STATE_ROOT = root
        engine.INSTANCES_DIR = root / "instances"
        engine.SWITCH_STATE_FILE = root / "switch.state.json"
        engine.SNAPSHOT_FILE = root / "last_snapshot.txt"

    @staticmethod
    def _migrate_module():
        scripts_dir = str(PROJECT_ROOT / "scripts")
        if scripts_dir not in sys.path:
            sys.path.insert(0, scripts_dir)
        import migrate_to_shellkeep

        return migrate_to_shellkeep

    @staticmethod
    def _plain_env(home: Path, **extra: str) -> dict[str, str]:
        """去掉所有 ShellKeep 变量的子进程环境，HOME 指到临时目录。"""
        env = {k: v for k, v in os.environ.items() if not k.startswith(("SHELLKEEP_", "AGY_KEEP_", "AGY_SWITCH_"))}
        return {**env, "HOME": str(home), "PYTHONDONTWRITEBYTECODE": "1", **extra}

    def _wait(self, condition, message: str) -> None:
        deadline = time.time() + E2E_WAIT_SEC
        while time.time() < deadline:
            if condition():
                return
            time.sleep(0.05)
        self.fail(message)

    @staticmethod
    def _make_state(home: Path, layout: str) -> tuple[Path, Path]:
        """layout 形如 "new:old"，每项取 none / empty / config / instances；old 还可取 link（指向 new）。"""
        new_dir, old_dir = home / ".local/state/shellkeep", home / ".local/state/agy-switch"
        new_dir.parent.mkdir(parents=True)
        for path, kind in zip((new_dir, old_dir), layout.split(":")):
            if kind == "link":
                path.symlink_to(new_dir.name)
            elif kind != "none":
                path.mkdir()
                if kind == "config":
                    (path / "ui_config.json").write_text("{}", encoding="utf-8")
                elif kind == "instances":
                    (path / "instances").mkdir()
        return new_dir, old_dir

    # ---------- 1. 状态目录解析 ----------
    # (目录布局, 应选哪个, 是否应告警)
    STATE_MATRIX = (
        ("none:none", "new", False),
        ("empty:none", "new", False),
        ("none:empty", "old", False),
        ("none:config", "old", False),
        ("empty:config", "old", False),
        ("empty:instances", "old", False),
        ("config:none", "new", False),
        ("instances:empty", "new", False),
        ("config:config", "new", True),
        ("instances:config", "new", True),
        ("config:link", "new", False),
        ("instances:link", "new", False),
    )

    def test_state_root_matrix_and_env_priority(self) -> None:
        for index, (layout, winner, warns) in enumerate(self.STATE_MATRIX):
            with self.subTest(layout=layout):
                home = self.tmp / f"home{index}"
                new_dir, old_dir = self._make_state(home, layout)
                chosen, warning = engine.resolve_default_state_root(home, {})
                self.assertEqual(chosen, new_dir if winner == "new" else old_dir)
                self.assertEqual(bool(warning), warns)
                if warns:
                    self.assertIn(str(old_dir), warning)

        home = self.tmp / "home-env"
        self._make_state(home, "config:config")
        cases = (
            ({"SHELLKEEP_STATE_DIR": "/s", "AGY_KEEP_STATE_DIR": "/a", "AGY_SWITCH_STATE_DIR": "/w"}, "/s"),
            ({"SHELLKEEP_STATE_DIR": "  ", "AGY_KEEP_STATE_DIR": " /a "}, "/a"),
            ({"AGY_SWITCH_STATE_DIR": "/w"}, "/w"),
        )
        for env, expected in cases:
            self.assertEqual(engine.resolve_default_state_root(home, env), (Path(expected), ""))

    def test_state_root_engine_and_mcp_agree_and_warn_once(self) -> None:
        probe = (
            "import sys; sys.path.insert(0, sys.argv[1])\n"
            "from core import mcp_server\n"
            "print(mcp_server._state_root())\n"
            "assert 'core.engine' not in sys.modules\n"
            "from core import engine\n"
            "print(engine.STATE_ROOT)\n"
            "engine.warn_state_root_conflict_once(); engine.warn_state_root_conflict_once()\n"
        )
        for layout, winner, warns in (("empty:config", "agy-switch", 0), ("config:config", "shellkeep", 1), ("config:link", "shellkeep", 0)):
            with self.subTest(layout=layout):
                home = self.tmp / f"agree-{layout.replace(':', '-')}"
                self._make_state(home, layout)
                proc = subprocess.run(
                    [sys.executable, "-c", probe, str(PROJECT_ROOT)], env=self._plain_env(home), cwd=self.tmp,
                    capture_output=True, text=True, timeout=30, stdin=subprocess.DEVNULL,
                )
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertEqual(proc.stdout.split(), [str(home / ".local/state" / winner)] * 2)
                self.assertEqual(proc.stderr.count("警告"), warns)

    @unittest.skipUnless(shutil.which("swiftc"), "需要 swiftc")
    def test_state_root_swift_matches_python(self) -> None:
        source = (PROJECT_ROOT / "macos-menubar/AgyKeepMenuBar.swift").read_text(encoding="utf-8")
        body = source.split("// BEGIN ShellKeepStatePaths", 1)[1].split("\n", 1)[1].split("// END ShellKeepStatePaths", 1)[0]
        main_swift = self.tmp / "main.swift"
        main_swift.write_text(
            "import Foundation\n" + body + "\n"
            "let input = FileHandle.standardInput.readDataToEndOfFile()\n"
            "let cases = try! JSONSerialization.jsonObject(with: input) as! [[String: Any]]\n"
            "let output = cases.map { item -> [String] in\n"
            "    let result = ShellKeepStatePaths.resolve(home: item[\"home\"] as! String, env: item[\"env\"] as! [String: String])\n"
            "    return [result.path, result.warning]\n"
            "}\n"
            "FileHandle.standardOutput.write(try! JSONSerialization.data(withJSONObject: output))\n",
            encoding="utf-8",
        )
        binary = self.tmp / "state-paths"
        build = subprocess.run(["swiftc", str(main_swift), "-o", str(binary)], capture_output=True, text=True, timeout=180, stdin=subprocess.DEVNULL)
        self.assertEqual(build.returncode, 0, build.stderr)

        cases: list[dict] = []
        for index, (layout, _, _) in enumerate(self.STATE_MATRIX):
            home = self.tmp / f"swift{index}"
            self._make_state(home, layout)
            cases.append({"home": str(home), "env": {}})
        cases.append({"home": str(self.tmp), "env": {"SHELLKEEP_STATE_DIR": " ", "AGY_KEEP_STATE_DIR": " /a "}})
        cases.append({"home": str(self.tmp), "env": {"SHELLKEEP_STATE_DIR": "/s", "AGY_KEEP_STATE_DIR": "/a"}})
        cases.append({"home": str(self.tmp), "env": {"AGY_SWITCH_STATE_DIR": "/w"}})
        proc = subprocess.run([str(binary)], input=json.dumps(cases), capture_output=True, text=True, timeout=30)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        expected = []
        for case in cases:
            path, warning = engine.resolve_default_state_root(case["home"], case["env"])
            expected.append([str(path), warning])
        self.assertEqual(json.loads(proc.stdout), expected)

    def test_unittest_guard_blocks_real_state_dirs(self) -> None:
        from core import session_memory as sm

        new_dir, old_dir = self.tmp / "real/shellkeep", self.tmp / "real/agy-switch"
        for path in (new_dir, old_dir):
            path.mkdir(parents=True)
        engine.NEW_DEFAULT_STATE_ROOT, engine.LEGACY_DEFAULT_STATE_ROOT = new_dir, old_dir
        aliases = []
        for index, target in enumerate((new_dir, old_dir)):
            alias = self.tmp / f"alias{index}"
            alias.symlink_to(target)
            aliases.append(alias)
        file_alias = self.tmp / "file-alias"
        file_alias.mkdir()
        (file_alias / "session_memory.json").symlink_to(old_dir / "session_memory.json")

        calls: list[str] = []

        def mutate(_doc) -> bool:
            calls.append("called")
            return True

        for root in (new_dir, old_dir, *aliases, file_alias):
            with self.subTest(root=root.name):
                self.assertFalse(sm.update_session_memory_atomic(mutate, root=root)[0])
                self._use_state(root)
                self.assertFalse(sm.update_session_memory_atomic(mutate)[0])
        self.assertEqual(calls, [])
        self.assertEqual([*new_dir.iterdir(), *old_dir.iterdir()], [])
        # 护栏不能误伤正常的临时目录
        self.assertTrue(sm.update_session_memory_atomic(mutate, root=self.tmp / "ok")[0])

    # ---------- 2. 父目录是软链 ----------
    def test_symlinked_state_parent_instances_flock_and_memory(self) -> None:
        import fcntl
        from core import session_memory as sm

        real = self.tmp / "shellkeep"
        real.mkdir()
        legacy = self.tmp / "agy-switch"
        legacy.symlink_to("shellkeep")

        self._use_state(legacy)
        engine.ensure_state_dirs()
        self.assertTrue(legacy.is_symlink())
        pid = os.getpid()
        engine.write_private_json(engine.INSTANCES_DIR / f"{pid}.json", {
            "agent": "agy", "wrap_pid": pid, "child_pid": pid, "state": "paused", "cwd": str(self.tmp), "argv": [],
        })
        for root in (legacy, real):
            self._use_state(root)
            self.assertEqual([i["wrap_pid"] for i in engine.load_live_instances(cleanup_stale=True)], [pid])
        engine.write_switch_state("draining", 5)
        self._use_state(legacy)
        self.assertEqual(engine.read_switch_state()["generation"], 5)

        # 新旧路径拿到的必须是同一把锁，否则会出现两个控制台服务
        holder = server._try_acquire_ui_server_singleton_lock()
        self.assertIsNotNone(holder)
        self._use_state(real)
        self.assertIsNone(server._try_acquire_ui_server_singleton_lock())
        holder.close()

        cid = "12121212-3434-4567-8888-999999999999"
        self.assertTrue(sm.upsert_session_memory(agent="claude", conversation_id=cid, cwd=str(self.tmp / "proj"), root=legacy))
        self.assertFalse((real / "session_memory.json").is_symlink())
        saved = json.loads((real / "session_memory.json").read_text(encoding="utf-8"))
        self.assertIn(f"claude:{cid}", {key for p in saved["projects"].values() for key in p["sessions"]})
        with open(real / ".session_memory.lock", "a", encoding="utf-8") as blocker:
            fcntl.flock(blocker, fcntl.LOCK_EX)
            self.assertFalse(sm.update_session_memory_atomic(lambda _d: True, root=legacy, timeout_sec=0.1)[0])
        self.assertTrue(sm.update_session_memory_atomic(lambda _d: True, root=legacy)[0])

    # ---------- 3. 新旧环境变量混用、热重载 ----------
    def test_wrap_env_exports_both_and_clears_both_overrides(self) -> None:
        home = self.tmp / "home"
        home.mkdir()

        def fake_cli(name: str) -> Path:
            script = self.tmp / name
            script.write_text(
                f"#!{sys.executable}\nimport json, os\n"
                f"open({str(self.tmp / 'env.json')!r}, 'w').write(json.dumps({{'cli': {name!r}, 'env': dict(os.environ)}}))\n",
                encoding="utf-8",
            )
            script.chmod(0o755)
            return script

        new_bin, old_bin, default_bin = fake_cli("cli-new"), fake_cli("cli-old"), fake_cli("cli-default")
        cases = (
            ({"SHELLKEEP_WRAP_BIN": str(new_bin), "AGY_KEEP_WRAP_BIN": str(old_bin)}, "cli-new"),
            ({"AGY_KEEP_WRAP_BIN": str(old_bin)}, "cli-old"),
            ({"SHELLKEEP_WRAP_BIN": " ", "AGY_KEEP_WRAP_BIN": str(old_bin)}, "cli-old"),
            ({}, "cli-default"),
        )
        for overrides, expected in cases:
            with self.subTest(expected=expected, keys=sorted(overrides)):
                env = self._plain_env(home, CODEX_BIN=str(default_bin), **_state_env(engine.STATE_ROOT), **overrides)
                proc = subprocess.run(
                    [sys.executable, str(PROJECT_ROOT / "agy_keep.py"), "codex-wrap"], env=env, cwd=home,
                    capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL,
                )
                self.assertEqual(proc.returncode, 0, proc.stderr)
                seen = json.loads((self.tmp / "env.json").read_text(encoding="utf-8"))
                self.assertEqual(seen["cli"], expected)
                self.assertEqual((seen["env"].get("SHELLKEEP_WRAPPED"), seen["env"].get("AGY_KEEP_WRAPPED")), ("1", "1"))
                self.assertNotIn("SHELLKEEP_WRAP_BIN", seen["env"])
                self.assertNotIn("AGY_KEEP_WRAP_BIN", seen["env"])

    def test_legacy_env_wrap_survives_migration_and_hot_reloads(self) -> None:
        """只带旧环境变量启动的终端：运行中目录被切流，暂停后热重载到新代码，再次暂停 / 恢复仍正常。"""
        migrate = self._migrate_module()
        old_project, new_project = self.tmp / "Projects/agy-keep", self.tmp / "Projects/shellkeep"
        old_state, new_state = self.tmp / "agy-switch", self.tmp / "shellkeep"
        old_project.mkdir(parents=True)
        shutil.copy2(PROJECT_ROOT / "agy_keep.py", old_project / "agy_keep.py")
        shutil.copytree(PROJECT_ROOT / "core", old_project / "core", ignore=shutil.ignore_patterns("__pycache__"))
        import agy_keep

        bin_dir = self.tmp / "bin"
        agy_keep.install_symlinks(bin_dir, old_project / "agy_keep.py")
        runs_log = self.tmp / "runs.log"
        fake_agy = self.tmp / "fake_agy"
        fake_agy.write_text(
            f"#!{sys.executable}\nimport os, time\nopen({str(runs_log)!r}, 'a').write(os.getcwd() + '\\n')\nwhile True:\n    time.sleep(0.2)\n",
            encoding="utf-8",
        )
        fake_agy.chmod(0o755)
        home = self.tmp / "home"
        home.mkdir()
        env = self._plain_env(home, AGY_KEEP_STATE_DIR=str(old_state), AGY_REAL_BIN=str(fake_agy))
        cid = "45454545-1111-4222-8333-444444444444"
        stderr_file = self.tmp / "wrap.err"

        def runs() -> int:
            return len(runs_log.read_text(encoding="utf-8").splitlines()) if runs_log.exists() else 0

        with open(stderr_file, "wb") as err:
            proc = subprocess.Popen(
                [sys.executable, str(bin_dir / "agy-wrap"), "--conversation", cid],
                cwd=old_project, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=err,
            )

        def state_is(root: Path, name: str) -> bool:
            return engine.read_json(root / "instances" / f"{proc.pid}.json").get("state") == name

        def pause_and_resume(generation: int, expected_runs: int) -> None:
            engine.write_private_json(new_state / "switch.state.json", {"state": "draining", "generation": generation})
            os.kill(proc.pid, signal.SIGUSR1)
            self._wait(lambda: state_is(new_state, "paused"), "未进入暂停状态")
            engine.write_private_json(new_state / "switch.state.json", {"state": "idle", "generation": generation + 1})
            os.kill(proc.pid, signal.SIGUSR2)
            self._wait(lambda: runs() >= expected_runs and state_is(new_state, "running"), "未恢复运行")

        try:
            self._wait(lambda: runs() >= 1 and state_is(old_state, "running"), "wrap 未启动")
            migrate.swap_to_new_name(old_state, new_state)
            migrate.swap_to_new_name(old_project, new_project)
            agy_keep.install_symlinks(bin_dir, new_project / "agy_keep.py")
            os.utime(new_project / "core/engine.py", (1, 1))

            pause_and_resume(0, 2)
            self.assertIn("原地热重载", stderr_file.read_text(encoding="utf-8"))
            pause_and_resume(1, 3)
            self.assertIsNone(proc.poll())
            self.assertEqual(engine.read_json(new_state / "instances" / f"{proc.pid}.json")["last_conversation_id"], cid)
            self.assertTrue(old_state.is_symlink() and old_project.is_symlink())
            self.assertFalse(os.path.lexists(new_state / "agy-switch") or os.path.lexists(new_state / "shellkeep"))
            self.assertEqual(os.path.realpath(runs_log.read_text(encoding="utf-8").splitlines()[-1]), str(new_project))
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)

    # ---------- 4. shell-init 与安装链接 ----------
    def _shells(self) -> list[tuple[str, list[str], str]]:
        shells = [("zsh", ["-f"], ""), ("bash", ["--norc", "--noprofile"], "shopt -s expand_aliases\n")]
        return [(shutil.which(name), flags, prelude) for name, flags, prelude in shells if shutil.which(name)]

    def _stub_bin(self, names: tuple[str, ...]) -> Path:
        bin_dir = Path(tempfile.mkdtemp(dir=self.tmp))
        for name in names:
            stub = bin_dir / name
            stub.write_text(f'#!/bin/sh\necho "{name} $*"\n', encoding="utf-8")
            stub.chmod(0o755)
        return bin_dir

    def _run_shell(self, shell: str, flags: list[str], script: str, bin_dir: Path, **kwargs):
        script_file = bin_dir / "script.sh"
        script_file.write_text(script, encoding="utf-8")
        env = self._plain_env(self.tmp, PATH=f"{bin_dir}:/usr/bin:/bin", **kwargs.pop("extra_env", {}))
        return subprocess.run([shell, *flags, str(script_file)], env=env, cwd=self.tmp, timeout=30, **kwargs)

    def test_shell_init_with_existing_aliases(self) -> None:
        import agy_keep

        snippet = self.tmp / "snippet.sh"
        snippet.write_text(agy_keep.render_shell_init(), encoding="utf-8")
        commands = ("agy", "codex", "codex-magpie", "claude")
        wraps = ("agy-wrap", "codex-wrap", "claude-wrap")
        self.assertTrue(self._shells(), "至少需要一种 shell")
        for shell, flags, prelude in self._shells():
            with self.subTest(shell=shell):
                aliases = "".join(f"alias {name}='{name} --old-flag'\n" for name in commands)
                script = (
                    f"{prelude}{aliases}eval \"$(cat '{snippet}')\"\n"
                    + "".join(f"{name} hi\n" for name in commands)
                    + "".join(f"alias {name} >/dev/null 2>&1 && echo leftover-{name}\n" for name in commands)
                    + "true\n"
                )
                proc = self._run_shell(shell, flags, script, self._stub_bin(commands + wraps), capture_output=True, text=True, stdin=subprocess.DEVNULL)
                self.assertEqual((proc.returncode, proc.stderr), (0, ""))
                self.assertEqual(proc.stdout.splitlines(), [f"{name} hi" for name in commands])

                # 只有别名、没有真实命令时不接管，别名保留
                proc = self._run_shell(
                    shell, flags, f"{prelude}alias agy='echo from-alias'\neval \"$(cat '{snippet}')\"\nagy hi\n",
                    self._stub_bin(wraps), capture_output=True, text=True, stdin=subprocess.DEVNULL,
                )
                self.assertEqual((proc.returncode, proc.stdout.strip(), proc.stderr), (0, "from-alias hi", ""))

    def test_shell_init_respects_new_and_old_flags_on_tty(self) -> None:
        import agy_keep
        import pty

        snippet = agy_keep.render_shell_init()
        cases = (
            ({}, True), ({"SHELLKEEP_WRAPPED": "1"}, False), ({"AGY_KEEP_WRAPPED": "1"}, False),
            ({"SHELLKEEP_NO_WRAP": "1"}, False), ({"AGY_KEEP_NO_WRAP": "1"}, False),
        )
        result = self.tmp / "result.txt"
        for shell, flags, _ in self._shells():
            for extra_env, expected in cases:
                with self.subTest(shell=shell, env=extra_env):
                    # 只重定向 echo，判断本身仍在真实伪终端里进行
                    script = f"{snippet}\nif __shellkeep_should_wrap; then echo yes > '{result}'; else echo no > '{result}'; fi\n"
                    master, slave = pty.openpty()
                    try:
                        proc = self._run_shell(shell, flags, script, self._stub_bin(()), stdin=slave, stdout=slave, stderr=slave, extra_env=extra_env)
                    finally:
                        os.close(slave)
                        os.close(master)
                    self.assertEqual(proc.returncode, 0)
                    self.assertEqual(result.read_text(encoding="utf-8").strip(), "yes" if expected else "no")

    def test_install_symlinks_replaces_legacy_raw_target_atomically(self) -> None:
        import agy_keep
        from unittest import mock

        real = self.tmp / "Projects/shellkeep"
        real.mkdir(parents=True)
        (real / "agy_keep.py").write_text("", encoding="utf-8")
        (self.tmp / "Projects/agy-keep").symlink_to("shellkeep")
        legacy_target, target = self.tmp / "Projects/agy-keep/agy_keep.py", real / "agy_keep.py"
        bin_dir = self.tmp / "bin"
        bin_dir.mkdir()
        for name in agy_keep.COMMAND_NAMES:
            (bin_dir / name).symlink_to(legacy_target)
            self.assertEqual((bin_dir / name).resolve(), target, "前提：旧链接经兼容软链会落到同一个文件")

        with mock.patch.object(agy_keep.os, "replace", wraps=os.replace) as replaced, \
             mock.patch.object(Path, "unlink", side_effect=AssertionError("不允许先删后建")):
            results = agy_keep.install_symlinks(bin_dir, target)
        self.assertEqual(replaced.call_count, 6)
        self.assertEqual([(path.name, changed) for path, changed in results], [(name, True) for name in agy_keep.COMMAND_NAMES])
        self.assertEqual({os.readlink(path) for path in bin_dir.iterdir()}, {str(target)})
        self.assertEqual(sorted(path.name for path in bin_dir.iterdir()), sorted(agy_keep.COMMAND_NAMES))
        self.assertFalse(any(changed for _, changed in agy_keep.install_symlinks(bin_dir, target)))

    def test_install_sh_prefers_new_bin_dir_env(self) -> None:
        home, new_bin, old_bin = self.tmp / "home", self.tmp / "new-bin", self.tmp / "old-bin"
        home.mkdir()
        env = self._plain_env(home, SHELLKEEP_BIN_DIR=str(new_bin), AGY_KEEP_BIN_DIR=str(old_bin))
        # install.sh 会给入口文件补执行权限，在副本上跑以免改动源码
        copy_root = self.tmp / "copy"
        copy_root.mkdir()
        for name in ("agy_keep.py", "install.sh"):
            shutil.copy2(PROJECT_ROOT / name, copy_root / name)
        shutil.copytree(PROJECT_ROOT / "core", copy_root / "core", ignore=shutil.ignore_patterns("__pycache__"))
        for expected in (new_bin, old_bin):
            proc = subprocess.run(["bash", str(copy_root / "install.sh")], env=env, cwd=home, capture_output=True, text=True, timeout=30, stdin=subprocess.DEVNULL)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(len(list(expected.iterdir())), 6)
            self.assertEqual({os.readlink(path) for path in expected.iterdir()}, {str(copy_root / "agy_keep.py")})
            if expected == new_bin:
                self.assertFalse(old_bin.exists())
                del env["SHELLKEEP_BIN_DIR"]

    # ---------- 5. 切流脚本 ----------
    @unittest.skipUnless(sys.platform == "darwin", "依赖 macOS renamex_np")
    def test_migration_script_selftest(self) -> None:
        base = self.tmp / "selftest-base"
        base.mkdir()
        proc = subprocess.run(
            [sys.executable, str(PROJECT_ROOT / "scripts/migrate_to_shellkeep.py"), "--selftest", "--tmp-base", str(base)],
            cwd=self.tmp, capture_output=True, text=True, timeout=300, stdin=subprocess.DEVNULL,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout[-4000:] + proc.stderr[-2000:])
        self.assertIn("自测全部通过", proc.stdout)
        self.assertEqual(list(base.iterdir()), [], "自测结束应清理临时目录")

    def test_migration_config_transforms_are_additive(self) -> None:
        import tomllib

        migrate = self._migrate_module()
        old, new = Path("/U/me/Projects/agy-keep"), Path("/U/me/Projects/shellkeep")
        self.assertEqual(migrate.remap_path(f"{old}/core", old, new), f"{new}/core")
        self.assertIsNone(migrate.remap_path(f"{old}-notes", old, new))

        text = json.dumps({"projects": {str(old): {"a": 1}, f"{old}/sub": {"b": 2}, f"{old}-notes": {}}, "githubRepoPaths": {"o/r": [str(old), "/x"]}})
        out = json.loads(migrate.transform_claude_json(text, old, new))
        self.assertEqual(set(out["projects"]), {str(old), f"{old}/sub", f"{old}-notes", str(new), f"{new}/sub"})
        self.assertEqual(out["githubRepoPaths"]["o/r"], [str(old), str(new), "/x"])
        again = migrate.transform_claude_json(text, old, new)
        self.assertEqual(migrate.transform_claude_json(again, old, new), again, "重复执行不应再次改动")

        toml = f"# 注释保留\n[projects.'{old}']\ntrust_level = \"trusted\"\n[mcp_servers.x]\ncommand = \"{old}/run\"\n"
        updated = migrate.transform_codex_toml(toml, old, new)
        self.assertTrue(updated.startswith(toml))
        self.assertEqual(tomllib.loads(updated)["projects"][str(new)], {"trust_level": "trusted"})
        with self.assertRaises(migrate.MigrationError):
            migrate.transform_codex_toml(f'projects = {{ "{old}" = {{ trust_level = "trusted" }} }}\n', old, new)

        settings = json.dumps({"trustedWorkspaces": [str(old)], "mcp": {"args": [str(old)]}, "allow": [f"read({old})", str(old)], "otherPaths": [str(old)]})
        out = json.loads(migrate.transform_gemini_settings(settings, old, new))
        self.assertEqual(out, {"trustedWorkspaces": [str(old), str(new)], "mcp": {"args": [str(old)]}, "allow": [f"read({old})", str(old)], "otherPaths": [str(old)]})
        self.assertEqual(migrate.transform_zshrc('eval "$(agy-keep shell-init)"\nmy-agy-keep shell-init\n'), 'eval "$(shellkeep shell-init)"\nmy-agy-keep shell-init\n')

    def test_migration_refuses_to_run_inside_project(self) -> None:
        from unittest import mock

        migrate = self._migrate_module()
        layout = migrate.Layout(home=self.tmp / "home")
        layout.old_project.mkdir(parents=True)
        with mock.patch.object(migrate.os, "getcwd", return_value=str(layout.old_project)):
            self.assertIn("当前目录", migrate._check_location(layout))
        with mock.patch.object(migrate, "__file__", str(layout.old_project / "scripts/migrate_to_shellkeep.py")):
            self.assertIn("脚本自身", migrate._check_location(layout))


class AguxAndPiAdaptationTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self._orig_state_root = engine.STATE_ROOT
        self._orig_env = {
            k: os.environ.get(k)
            for k in ("SHELLKEEP_STATE_DIR", "AGY_KEEP_STATE_DIR", "AGUX_TERMINAL_SURFACES_FILE")
        }
        state_dir = self.tmp / "state"
        state_dir.mkdir(parents=True, exist_ok=True)
        os.environ["SHELLKEEP_STATE_DIR"] = str(state_dir)
        os.environ["AGY_KEEP_STATE_DIR"] = str(state_dir)
        engine.STATE_ROOT = state_dir
        engine._TERMINAL_APP_CACHE.clear()
        with engine._AGUX_SURFACES_LOCK:
            engine._AGUX_SURFACES_AT = 0.0
            engine._AGUX_SURFACES_BY_FILE.clear()
            engine._AGUX_SURFACES_MAP.clear()

    def tearDown(self) -> None:
        engine.STATE_ROOT = self._orig_state_root
        engine._TERMINAL_APP_CACHE.clear()
        with engine._AGUX_SURFACES_LOCK:
            engine._AGUX_SURFACES_AT = 0.0
            engine._AGUX_SURFACES_BY_FILE.clear()
            engine._AGUX_SURFACES_MAP.clear()
        for k, v in self._orig_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        self._tmp.cleanup()

    def test_detect_terminal_app_crosses_root_login_to_agux(self) -> None:
        from unittest import mock
        from core import _darwin_proc

        ps_queried: list[str] = []

        def fake_bsdinfo(pid: int):
            table = {
                75579: (75275, "codex", 2, 0, 100),
                75275: (75270, "zsh", 2, 0, 100),
                # 75270 是 euid=0 的 /usr/bin/login，非 root libproc 返回 None
            }
            return table.get(pid)

        def fake_ps_run(cmd, *args, **kwargs):
            p_arg = cmd[-1]
            ps_queried.append(p_arg)
            out = {
                "75270": "47953 /usr/bin/login\n",
                "47953": "1 /Applications/Agux Test.app/Contents/MacOS/Agux DEV\n",
            }.get(p_arg, "")
            return subprocess.CompletedProcess(cmd, 0, stdout=out, stderr="")

        with mock.patch.object(_darwin_proc, "DARWIN_FAST_PROC_AVAILABLE", True), \
             mock.patch.object(_darwin_proc, "read_pid_bsdinfo", side_effect=fake_bsdinfo), \
             mock.patch.object(engine, "_DEFAULT_SUBPROCESS_RUN", fake_ps_run), \
             mock.patch.object(engine.subprocess, "run", fake_ps_run):
            detected = engine.detect_terminal_app(75579, proc_graph={})
        self.assertEqual(detected, "agux")
        self.assertEqual(ps_queried, ["75270", "47953"], "应直接从 libproc 断链的 login PID 接力回溯")

    def test_classify_env_prefers_agux_over_inherited_ighostvt(self) -> None:
        env = {
            "AGUX_SURFACE_ID": "05DED399-BDF3-4A95-911C-4F8387725941",
            "__CFBundleIdentifier": "com.agux.app.test",
            "LC_TERMINAL": "iGhostVT",
            "TERM_PROGRAM": "iGhostVT",
        }
        self.assertEqual(engine._classify_terminal_from_env_map(env), "agux")

    def test_classify_cli_process_scope_allows_agux_test_client_configs(self) -> None:
        scope_claude, _ = engine.classify_cli_process_scope(
            "/Users/u/.local/bin/claude --settings /Users/u/.agux-test/term/claude-settings/hash.json --resume 15514b32-965d-4465-b4be-e406a4ae0a69",
            "/private/tmp/Agux-946",
        )
        self.assertEqual(scope_claude, "user")

        scope_hooks, _ = engine.classify_cli_process_scope(
            "codex --settings /Users/u/.agux-test/hooks/agux-codex-hook.sh",
            "/Users/u/Projects/demo",
        )
        self.assertEqual(scope_hooks, "user")

        scope_sandbox, _ = engine.classify_cli_process_scope(
            "/Users/u/.local/bin/claude --settings /Users/u/.agux-test/term/claude-settings/hash.json",
            "/Users/u/.agux-test/2fa-totp-web",
        )
        self.assertEqual(scope_sandbox, "agux_test")

    def test_pi_adapter_process_matching(self) -> None:
        from core.adapters import AGENT_ORDER, get_adapter, parse_strict_agent_id

        self.assertIn("pi", AGENT_ORDER)
        self.assertEqual(parse_strict_agent_id("pi"), "pi")
        ad = get_adapter("pi")
        self.assertTrue(ad.matches_process("pi", "pi"))
        self.assertTrue(ad.matches_process("node", "/opt/homebrew/bin/node /opt/homebrew/bin/pi --model gemini-4"))
        self.assertFalse(ad.matches_process("pi-wrap", "pi-wrap"))
        self.assertFalse(ad.matches_process("pi", "pi -p summarize"))
        self.assertFalse(ad.matches_process("pi", "pi --print summarize"))
        self.assertFalse(ad.matches_process("pi", "pi --no-session"))
        self.assertFalse(ad.matches_process("pi", "pi --mode json"))
        self.assertFalse(ad.matches_process("pi", "pi --mode=rpc"))
        self.assertFalse(ad.matches_process("pi", "pi mcp"))
        self.assertFalse(ad.matches_process("pi", "pi list"))

    def test_shell_init_cross_tty_rewrap_and_pi_support(self) -> None:
        import agy_keep

        fake_bin = self.tmp / "fake-bin"
        fake_bin.mkdir()
        tty_file = self.tmp / "cur_tty"
        tty_script = fake_bin / "tty"
        tty_script.write_text(f"#!/bin/sh\ncat '{tty_file}'\n", encoding="utf-8")
        tty_script.chmod(0o755)

        snippet = self.tmp / "init.sh"
        snippet.write_text(agy_keep.render_shell_init(), encoding="utf-8")

        def run_check(args_str: str, extra_env: dict[str, str]) -> int:
            # 用 python pty 打开真实 tty fd，使 `[ -t 0 ] && [ -t 1 ]` 成立
            code = (
                "import os, pty, subprocess, sys\n"
                "m, s = pty.openpty()\n"
                f"p = subprocess.run(['/bin/zsh', '-c', 'source {snippet}; __shellkeep_should_wrap {args_str}'], "
                "stdin=s, stdout=s, stderr=s)\n"
                "os.close(s); os.close(m)\n"
                "sys.exit(p.returncode)\n"
            )
            env = dict(os.environ)
            env.pop("SHELLKEEP_WRAPPED", None)
            env.pop("AGY_KEEP_WRAPPED", None)
            env.pop("SHELLKEEP_NO_WRAP", None)
            env.pop("AGY_KEEP_NO_WRAP", None)
            env.pop("SHELLKEEP_TTY", None)
            env["PATH"] = f"{fake_bin}:{env.get('PATH', '/usr/bin:/bin')}"
            env.update(extra_env)
            return subprocess.run([sys.executable, "-c", code], env=env, check=False).returncode

        tty_file.write_text("/dev/ttys019\n", encoding="utf-8")
        self.assertEqual(run_check("", {"SHELLKEEP_WRAPPED": "1", "SHELLKEEP_TTY": "/dev/ttys019"}), 1)
        self.assertEqual(run_check("", {"SHELLKEEP_WRAPPED": "1"}), 1)

        tty_file.write_text("/dev/ttys047\n", encoding="utf-8")
        self.assertEqual(run_check("", {"SHELLKEEP_WRAPPED": "1", "SHELLKEEP_TTY": "/dev/ttys019"}), 0)
        self.assertEqual(run_check("--model gemini-4", {}), 0)
        self.assertEqual(run_check("-p hello", {}), 1)
        self.assertEqual(run_check("--no-session", {}), 1)
        self.assertEqual(run_check("install foo", {}), 1)

    def test_agux_surface_map_short_id_and_tab_focus(self) -> None:
        from unittest import mock
        from core import ai_gateway, server

        surf_file = self.tmp / "terminal-surfaces.json"
        cap_file = self.tmp / "shellkeep-focus.cap"
        sock_file = self.tmp / "agux.sock"
        cli_file = self.tmp / "agux"
        app_bundle = self.tmp / "Agux Test.app"
        app_bundle.mkdir()
        sock_file.write_text("", encoding="utf-8")
        cap_file.write_text("v1.test-focus-cap-token\n", encoding="utf-8")
        cap_file.chmod(0o600)
        cli_file.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        cli_file.chmod(0o755)

        payload = {
            "schema": "agux.terminal_surfaces.v1",
            "updated_at": time.time(),
            "app_pid": os.getpid(),
            "bundle_id": "com.agux.app.test",
            "app_path": str(app_bundle),
            "cli_path": str(cli_file),
            "socket_path": str(sock_file),
            "cap_file": str(cap_file),
            "surfaces": [
                {
                    "short_id": "12",
                    "tty": "/dev/ttys047",
                    "title": "Codex · 946",
                    "cwd": "/private/tmp/Agux-946",
                    "workspace_id": "4AB5B856-CB09-4C92-93FC-541286C1C4C3",
                    "workspace_ref": "workspace:1008210028",
                    "surface_id": "C94D9186-3AE0-488D-A235-97090D9FCB59",
                    "surface_ref": "surface:1008210029",
                }
            ],
        }
        surf_file.write_text(json.dumps(payload), encoding="utf-8")
        os.environ["AGUX_TERMINAL_SURFACES_FILE"] = str(surf_file)

        # 权限过宽（0644）时必须拒绝读取
        surf_file.chmod(0o644)
        self.assertEqual(engine.resolve_agux_surface_map(ttl_sec=0.0), {})

        # 0600 私有权限时正常读取并补全 Agux #12，同时过滤掉未映射终端的 36 位长 UUID
        surf_file.chmod(0o600)
        items = [
            {"pid": 75579, "agent": "codex", "app": "agux", "tty": "ttys047", "cwd": "/private/tmp/Agux-946"},
            {
                "pid": 48860,
                "agent": "claude",
                "app": "agux",
                "tty": "ttys099",
                "native_terminal_id": "05DED399-BDF3-4A95-911C-4F8387725941",
                "cwd": "/private/tmp/Agux-944",
            },
        ]
        ai_gateway.enrich_terminal_identities(items, readonly=True)
        self.assertEqual(items[0]["terminal_id"], "12")
        self.assertEqual(items[0]["terminal_label"], "Agux #12")
        self.assertEqual(items[0]["capabilities"]["focus"], "tab")
        self.assertEqual(items[1]["terminal_id"], "", "长 UUID 绝不能作为展示短号暴露在卡片上")
        self.assertEqual(items[1]["terminal_label"], "Agux")

        recorded_cmds: list[tuple[list[str], dict[str, str] | None]] = []

        def fake_focus_run(cmd, *args, **kwargs):
            recorded_cmds.append((list(cmd), kwargs.get("env")))
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        svc = server.AgyKeepStateService()
        with mock.patch.object(server.subprocess, "run", side_effect=fake_focus_run):
            code, res = svc.focus_terminal({"app": "agux", "tty": "/dev/ttys047", "project": "Agux-946"})
        self.assertEqual(code, 200)
        self.assertTrue(res["focused"])
        self.assertEqual(res["terminal_id"], "12")
        self.assertIn("Agux #12", res["message"])
        self.assertEqual(recorded_cmds[0][0], [str(cli_file), "select-workspace", "--workspace", "workspace:1008210028"])
        self.assertEqual((recorded_cmds[0][1] or {}).get("AGUX_SOCKET_CAPABILITY"), "v1.test-focus-cap-token")
        self.assertEqual(
            recorded_cmds[1][0],
            [str(cli_file), "focus-panel", "--panel", "surface:1008210029", "--workspace", "workspace:1008210028"],
        )
        self.assertEqual(recorded_cmds[2][0], ["open", "-a", str(app_bundle)])

    def test_codex_thread_writer_lock_and_no_wrap_display_commands(self) -> None:
        from unittest import mock
        import agy_keep
        from core import server, session_memory as sm
        from core.adapters import get_adapter

        codex_ad = get_adapter("codex")
        cid = "01a2ab51-ece4-7942-83f2-e8720699ff7a"
        self.assertEqual(
            codex_ad.parse_cid_from_lsof(f"n/Users/u/.codex/thread-writer-locks/{cid}.lock\n"),
            cid,
        )

        # 未纳管命令展示与复制在开启 shell-init 时应为无 -wrap 原生命令，底层保留 wrap_adopt_command 供一键纳管拉起
        fake_procs = [
            {
                "pid": 75579,
                "ppid": 1,
                "tty": "ttys047",
                "comm": "codex",
                "args": "/opt/homebrew/bin/codex --disable computer_use --enable hooks --dangerously-bypass-hook-trust -c notice.hide_rate_limit_model_nudge=true",
                "agent": "codex",
            },
            {
                "pid": 49837,
                "ppid": 1,
                "tty": "ttys013",
                "comm": "pi",
                "args": "pi",
                "agent": "pi",
            },
        ]
        with mock.patch.object(engine, "load_live_instances", return_value=[]), \
             mock.patch.object(engine, "list_live_processes", return_value=fake_procs), \
             mock.patch.object(engine, "_LAST_PROC_GRAPH", {}), \
             mock.patch.object(engine, "_detect_pid_cwd_cached", side_effect=lambda p: "/private/tmp/Agux-946" if p == 75579 else "/Users/u/Projects"), \
             mock.patch.object(engine, "_detect_cid_cached", side_effect=lambda p, *a, **kw: cid if p == 75579 else None), \
             mock.patch.object(engine, "detect_terminal_app", return_value="agux"):
            wild = engine.get_unmanaged_processes(agent=None)

        by_pid = {int(x["pid"]): x for x in wild}
        self.assertEqual(by_pid[75579]["adopt_command"], f"codex resume {cid}")
        self.assertEqual(by_pid[75579]["full_adopt_command"], f"cd /private/tmp/Agux-946 && codex resume {cid}")
        self.assertEqual(by_pid[75579]["wrap_adopt_command"], f"codex-wrap resume {cid}")
        self.assertEqual(by_pid[49837]["adopt_command"], "pi")
        self.assertEqual(by_pid[49837]["full_adopt_command"], "cd /Users/u/Projects && pi")
        self.assertEqual(by_pid[49837]["wrap_adopt_command"], "shellkeep pi-wrap")

        # 断开会话记忆在 shell_init_enabled=True 时 full_resume_command 亦为无 -wrap 原生命令
        sm.upsert_session_memory(
            agent="codex",
            conversation_id=cid,
            cwd="/private/tmp/Agux-946",
            argv=[],
            lifecycle="ended",
            end_reason="user_exit",
            root=engine.STATE_ROOT,
        )
        view_on = sm.build_memory_view(root=engine.STATE_ROOT, shell_init_enabled=True)
        it_on = view_on["projects"][0]["items"][0]
        self.assertEqual(it_on["cli_resume_command"], f"codex resume {cid}")
        self.assertEqual(it_on["full_resume_command"], f"cd /private/tmp/Agux-946 && codex resume {cid}")
        self.assertEqual(it_on["wrap_resume_command"], f"codex-wrap resume {cid}")

        # shell-init 中即使未安装 pi-wrap 软链，只要有 shellkeep 即可直接敲 pi 自动委托给 shellkeep pi-wrap
        script = agy_keep.render_shell_init()
        self.assertIn("command shellkeep pi-wrap", script)
        self.assertIn("SHELLKEEP_OUTER_TTY", script)
        _ = server


class TestAiBusV1AndFederation(unittest.TestCase):
    """Agux × ShellKeep 全终端、跨项目 AI-to-AI 直连总线（ai_bus.v1）全链路回归测试。"""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name).resolve()
        names = ("STATE_ROOT", "INSTANCES_DIR", "SWITCH_STATE_FILE", "SNAPSHOT_FILE", "NEW_DEFAULT_STATE_ROOT", "LEGACY_DEFAULT_STATE_ROOT")
        saved = {name: getattr(engine, name) for name in names}
        self.addCleanup(lambda: [setattr(engine, name, value) for name, value in saved.items()])
        engine.STATE_ROOT = self.tmp / "state"
        engine.INSTANCES_DIR = engine.STATE_ROOT / "instances"
        engine.SWITCH_STATE_FILE = engine.STATE_ROOT / "switch.state.json"
        engine.SNAPSHOT_FILE = engine.STATE_ROOT / "last_snapshot.txt"
        self.addCleanup(_isolate_state_env(engine.STATE_ROOT))
        engine.ensure_state_dirs()

    def _make_bus_gateway(self, mode: str = "all_agent_bus", require_confirm: bool = False):
        from core import ai_gateway

        gw = ai_gateway.AiGateway(service=None)
        state: dict[str, Any] = {
            "now": 1000.0,
            "access": {
                "mode": mode,
                "ai_token": "tok_test_" + "x" * 24,
                "require_first_send_confirm": require_confirm,
                "flash_on_send": True,
                "blocked_projects": [],
                "max_hops": 6,
            },
            "insts": [
                {
                    "wrap_pid": 1001,
                    "started_at_ms": 1700000001000,
                    "child_pid": 2001,
                    "keep_id": "K1",
                    "agent": "claude",
                    "app": "iTerm2",
                    "tty": "/dev/ttys001",
                    "cwd": "/repo/proj-alpha",
                    "project_key": "proj-alpha",
                    "project_display": "proj-alpha",
                    "project_root": "/repo/proj-alpha",
                    "state": "running",
                    "last_conversation_id": "11111111-1111-1111-1111-111111111111",
                },
                {
                    "wrap_pid": 1002,
                    "started_at_ms": 1700000002000,
                    "child_pid": 2002,
                    "keep_id": "K2",
                    "agent": "codex",
                    "app": "Terminal",
                    "tty": "/dev/ttys002",
                    "cwd": "/repo/proj-beta",
                    "project_key": "proj-beta",
                    "project_display": "proj-beta",
                    "project_root": "/repo/proj-beta",
                    "state": "running",
                    "last_conversation_id": "22222222-2222-2222-2222-222222222222",
                },
                {
                    "wrap_pid": 1003,
                    "started_at_ms": 1700000003000,
                    "child_pid": 2003,
                    "keep_id": "K3",
                    "agent": "agy",
                    "app": "iGhostVT",
                    "tty": "/dev/ttys003",
                    "cwd": "/repo/proj-gamma",
                    "project_key": "proj-gamma",
                    "project_display": "proj-gamma",
                    "project_root": "/repo/proj-gamma",
                    "state": "running",
                    "last_conversation_id": "33333333-3333-3333-3333-333333333333",
                },
            ],
            "delivered": [],
        }
        gw.clock = lambda: state["now"]
        gw.mono = lambda: state["now"]
        gw.sleep = lambda _s: None
        gw.config_loader = lambda: {"ai_access": state["access"], "conversation_overrides": {}}
        gw.instances_loader = lambda: [dict(x) for x in state["insts"]]
        gw.proc_graph_loader = lambda: {
            5001: (2001, "mcp", 0),
            2001: (1001, "claude", 0),
            1001: (1, "python3", 0),
            5002: (2002, "mcp", 0),
            2002: (1002, "codex", 0),
            1002: (1, "python3", 0),
            5003: (2003, "mcp", 0),
            2003: (1003, "agy", 0),
            1003: (1, "python3", 0),
        }
        cwds = {5001: "/repo/proj-alpha", 5002: "/repo/proj-beta", 5003: "/repo/proj-gamma"}
        gw.cwd_reader = lambda pid: cwds.get(pid, "")
        gw.proc_start_reader = lambda _pid: 1700000000000
        gw.pid_alive = lambda _pid: True
        gw.tool_children_fn = lambda _pid: False
        gw.cid_reader = lambda inst: str(inst.get("last_conversation_id") or "")
        gw.activity_reader = lambda _inst, _cid: {"activity": "idle", "turn_finished": True, "signal": "done"}

        def fake_deliver(target_inst, doorbell):
            state["delivered"].append((target_inst["keep_id"], target_inst["app"], doorbell))
            return True, "wrap_pty_bus", "", ""

        gw._deliver_bus_doorbell_local = fake_deliver  # type: ignore[method-assign]
        return gw, state

    def test_agux_no_nested_pty_iron_rule_and_wrap_pty_bus_e2e(self) -> None:
        """铁律 1：Agux 环境严格跳过内层 openpty；外部终端通过 WrapPtySession + 短路径 0600 Socket 两阶段注入门铃。"""
        from unittest import mock
        from core import ai_bus, pty_bus

        with mock.patch.object(pty_bus.sys.stdin, "isatty", return_value=True), \
             mock.patch.object(pty_bus.sys.stdout, "isatty", return_value=True):
            self.assertTrue(pty_bus.should_use_inner_pty("iTerm2", {}))
            self.assertTrue(pty_bus.should_use_inner_pty("Terminal", {}))
            self.assertFalse(pty_bus.should_use_inner_pty("Agux", {}))
            self.assertFalse(pty_bus.should_use_inner_pty("agux", {}))
            self.assertFalse(pty_bus.should_use_inner_pty("iTerm2", {"AGUX_SURFACE_ID": "surf-1"}))
            self.assertFalse(pty_bus.should_use_inner_pty("iTerm2", {"AGUX_TERMINAL_ID": "94"}))
            self.assertFalse(pty_bus.should_use_inner_pty("iTerm2", {"__CFBundleIdentifier": "com.agux.app.test"}))
            self.assertFalse(pty_bus.should_use_inner_pty("iTerm2", {"SHELLKEEP_DISABLE_PTY_BUS": "1"}))

        # 门铃零 ASCII Shell 元字符断言
        db = ai_bus.build_doorbell(
            msg_id="m_1a2b3c4d5e6f",
            sender_project="26agux;rm -rf /",
            sender_agent="agy",
            sender_short_id="#K27",
            hop=1,
            max_hops=6,
            expect_reply=True,
        )
        for bad_ch in (";", "&", "|", "$", "`", "(", ")", "<", ">", "*", "?", '"', "'", "\\", "\n", "\r"):
            self.assertNotIn(bad_ch, db, f"门铃绝不能含 Shell 元字符 {bad_ch!r}: {db}")

        # 真实分配外层伪终端 + WrapPtySession + 真实子进程两阶段门铃读写闭环
        outer_m, outer_s = os.openpty()
        self.addCleanup(lambda: [os.close(fd) for fd in (outer_m, outer_s) if fd >= 0])
        sess = pty_bus.WrapPtySession(
            wrap_pid=991001,
            started_at_ms=1700000000000,
            agent="agy",
            state_root=engine.STATE_ROOT,
            outer_stdin_fd=outer_s,
            outer_stdout_fd=outer_s,
        )
        self.addCleanup(sess.stop_and_restore)
        slave_fd, inner_tty, sock_p = sess.open_for_child(None)
        self.assertTrue(inner_tty.startswith("/dev/tty"))
        self.assertTrue(Path(sock_p).exists())
        self.assertLess(len(sock_p), 60, "Socket 路径必须远小于 macOS 104 字节上限")

        rx_file = self.tmp / "pty_rx.txt"
        child = subprocess.Popen(
            [
                sys.executable,
                "-c",
                f"import sys; sys.stdout.write('> \\n'); sys.stdout.flush(); ln = sys.stdin.readline(); open({str(rx_file)!r}, 'w').write(ln)",
            ],
            stdin=slave_fd,
            stdout=slave_fd,
            stderr=slave_fd,
            start_new_session=True,
        )
        self.addCleanup(lambda: child.kill() if child.poll() is None else None)
        sess.attach_child(child.pid)

        deadline = time.time() + 4.0
        while time.time() < deadline and "> " not in sess.screen.snapshot():
            time.sleep(0.05)

        with mock.patch.object(pty_bus, "verify_tty_agent_foreground", return_value=(True, "ok")):
            insp = pty_bus.call_wrap_pty_bus(sock_p, engine.STATE_ROOT, 991001, "inspect")
            self.assertIsNotNone(insp)
            assert insp is not None
            self.assertTrue(insp["ok"] and insp["is_agent_foreground"])

            inj = pty_bus.call_wrap_pty_bus(sock_p, engine.STATE_ROOT, 991001, "inject_doorbell", {"doorbell": db})
            self.assertIsNotNone(inj)
            assert inj is not None
            self.assertTrue(inj["ok"] and inj["submitted"])

        child.wait(timeout=4.0)
        self.assertEqual(rx_file.read_text(encoding="utf-8").strip(), db)

        # 前台变成裸 zsh 时硬拦截返回 NOT_AGENT_FOREGROUND
        sess.child_pid = os.getpid()
        with mock.patch.object(pty_bus, "verify_tty_agent_foreground", return_value=(False, "目标终端当前前台是普通命令行（zsh）")):
            blocked = pty_bus.call_wrap_pty_bus(sock_p, engine.STATE_ROOT, 991001, "inject_doorbell", {"doorbell": db})
            assert blocked is not None
            self.assertFalse(blocked["ok"])
            self.assertEqual(blocked["code"], "NOT_AGENT_FOREGROUND")

    def test_ai_bus_cross_project_doorbell_mailbox_and_reply_loopback(self) -> None:
        """铁律 2：跨项目 + 跨终端 ask_terminal -> 短门铃 + 0600 信箱 -> read_message 鉴权 -> reply_terminal 闭环回传。"""
        gw, state = self._make_bus_gateway(mode="all_agent_bus", require_confirm=False)
        insts = gw.snapshot_terminals()
        caller_a = gw.resolve_caller_identity(caller_pid=5001, instances=insts)
        caller_b = gw.resolve_caller_identity(caller_pid=5002, instances=insts)
        caller_c = gw.resolve_caller_identity(caller_pid=5003, instances=insts)

        # 支持 #K 编号与完整复制位置文本直接寻址
        loc_str = "[Codex · proj-beta] 编号 #K2 · Terminal · TTY /dev/ttys002 · PID 2002\nshellkeep:project=proj-beta;agent=codex;keep=K2"
        resolved = gw.resolve_target(locator=loc_str, caller=caller_a, instances=insts)
        self.assertTrue(resolved["ok"], resolved)
        self.assertTrue(resolved["cross_project"])

        multiline_q = "请核查接口字段：\n```python\ndef check(x: int) -> str:\n    return f'结果={x}'\n```\n中文与特殊符号 $HOME `uname` 全保留！"
        asked = gw.ask_terminal(
            target="#K2",
            text=multiline_q,
            wait_sec=0,
            caller=caller_a,
            instances=insts,
        )
        self.assertTrue(asked["ok"] and asked["delivered"], asked)
        mid = asked["msg_id"]
        self.assertEqual(asked["hop"], 1)
        self.assertEqual(len(state["delivered"]), 1)
        self.assertEqual(state["delivered"][0][0], "K2")
        self.assertNotIn("def check", state["delivered"][0][2], "多行正文绝不直接硬灌进终端屏幕")
        self.assertIn(mid, state["delivered"][0][2])

        # 无关第三方 #K3 偷看或冒名回复必须被 FORBIDDEN_RECIPIENT 拦截
        self.assertEqual(gw.read_message(mid, caller=caller_c)["code"], "FORBIDDEN_RECIPIENT")
        self.assertEqual(gw.reply_terminal(mid, "冒名回复", caller=caller_c)["code"], "FORBIDDEN_RECIPIENT")

        # 真实接收方 #K2 读取完整无损多行正文，并调用 reply_terminal 精准回传
        read_b = gw.read_message(mid, caller=caller_b)
        self.assertTrue(read_b["ok"])
        self.assertEqual(read_b["text"], multiline_q)
        self.assertEqual(read_b["sender"]["project"], "proj-alpha")

        rep = gw.reply_terminal(mid, "已核实：字段 `endpoint_id` 与 v1b.secret_should_be_masked_1234567890 兼容。", caller=caller_b)
        self.assertTrue(rep["ok"] and rep["replied"])

        waited = gw.wait_for_reply(mid, wait_sec=1, caller=caller_a)
        self.assertTrue(waited["ok"] and waited["replied"])
        self.assertIn("已核实：字段 `endpoint_id`", waited["reply_text"])
        self.assertNotIn("v1b.secret_should_be_masked", waited["reply_text"], "回复脱敏器必须自动遮罩 v1b.* 凭据")
        self.assertEqual((engine.STATE_ROOT / "bus_mailbox.json").stat().st_mode & 0o777, 0o600)

    def test_jsonl_cursor_reply_extractor_four_agents_and_human_interjection(self) -> None:
        """铁律 3：AGY / Claude / Codex / Pi 四大适配器基于发送前游标的自动回复提取 + 人类插话防串台保护。"""
        from core import ai_bus

        # 1) Claude JSONL（跳过 tool_result，提取 end_turn 文本，人类插话立即中止）
        claude_f = self.tmp / "claude_sess.jsonl"
        claude_f.write_text('{"type":"user","message":{"content":"旧历史提问"}}\n', encoding="utf-8")
        cur_c = {"agent": "claude", "cid": "c1", "path": str(claude_f), "inode": claude_f.stat().st_ino, "offset": claude_f.stat().st_size}
        with claude_f.open("a", encoding="utf-8") as f:
            f.write('{"type":"user","message":{"content":"【AI总线来信 #m_c01】请读取"}}\n')
            f.write('{"type":"assistant","message":{"stop_reason":"tool_use","content":[{"type":"tool_use","name":"read_message"}]}}\n')
            f.write('{"type":"user","message":{"content":[{"type":"tool_result","content":"ok"}]}}\n')
            f.write('{"type":"assistant","message":{"stop_reason":"end_turn","content":[{"type":"text","text":"Claude 自动提取答复成功"}]}}\n')
        res_c = ai_bus.extract_reply_from_cursor(cur_c, "m_c01")
        self.assertEqual(res_c["state"], "completed")
        self.assertEqual(res_c["text"], "Claude 自动提取答复成功")

        # 人类中途插话 -> human_interjected，严禁把人类后续私聊回传给跨项目提问方
        with claude_f.open("a", encoding="utf-8") as f:
            f.write('{"type":"user","message":{"content":"这是本机人类突然插入的私密问题"}}\n')
            f.write('{"type":"assistant","message":{"stop_reason":"end_turn","content":[{"type":"text","text":"人类私密回答"}]}}\n')
        res_c_hijack = ai_bus.extract_reply_from_cursor(cur_c, "m_c01")
        self.assertEqual(res_c_hijack["state"], "aborted")
        self.assertEqual(res_c_hijack["reason"], "human_interjected")

        # 2) Codex JSONL
        codex_f = self.tmp / "codex_sess.jsonl"
        codex_f.write_text('{"type":"session_meta","payload":{"id":"cx1"}}\n', encoding="utf-8")
        cur_cx = {"agent": "codex", "cid": "cx1", "path": str(codex_f), "inode": codex_f.stat().st_ino, "offset": codex_f.stat().st_size}
        with codex_f.open("a", encoding="utf-8") as f:
            f.write('{"type":"response_item","payload":{"type":"message","role":"user","content":[{"type":"input_text","text":"【AI总线来信 #m_cx02】"}]}}\n')
            f.write('{"type":"response_item","payload":{"type":"message","role":"assistant","content":[{"type":"output_text","text":"Codex 答复完毕"}]}}\n')
            f.write('{"type":"event_msg","payload":{"type":"task_complete","last_agent_message":"Codex 答复完毕"}}\n')
        self.assertEqual(ai_bus.extract_reply_from_cursor(cur_cx, "m_cx02")["text"], "Codex 答复完毕")

        # 3) Pi JSONL
        pi_f = self.tmp / "pi_sess.jsonl"
        pi_f.write_text('{"type":"session","id":"p1"}\n', encoding="utf-8")
        cur_pi = {"agent": "pi", "cid": "p1", "path": str(pi_f), "inode": pi_f.stat().st_ino, "offset": pi_f.stat().st_size}
        with pi_f.open("a", encoding="utf-8") as f:
            f.write('{"type":"message","message":{"role":"user","content":[{"type":"text","text":"【AI总线来信 #m_pi03】"}]}}\n')
            f.write('{"type":"message","message":{"role":"assistant","stopReason":"stop","content":[{"type":"text","text":"Pi 答复完毕"}]}}\n')
        self.assertEqual(ai_bus.extract_reply_from_cursor(cur_pi, "m_pi03")["text"], "Pi 答复完毕")

        # 4) AGY transcript_full.jsonl
        agy_f = self.tmp / "transcript_full.jsonl"
        agy_f.write_text('{"type":"CHECKPOINT","content":"init"}\n', encoding="utf-8")
        cur_ag = {"agent": "agy", "cid": "ag1", "path": str(agy_f), "inode": agy_f.stat().st_ino, "offset": agy_f.stat().st_size}
        with agy_f.open("a", encoding="utf-8") as f:
            f.write('{"type":"USER_INPUT","status":"DONE","content":"【AI总线来信 #m_ag04】"}\n')
            f.write('{"type":"PLANNER_RESPONSE","status":"DONE","tool_calls":[{"name":"read_message"}],"content":""}\n')
            f.write('{"type":"PLANNER_RESPONSE","status":"DONE","content":"AGY 完整未截断答复"}\n')
        self.assertEqual(ai_bus.extract_reply_from_cursor(cur_ag, "m_ag04")["text"], "AGY 完整未截断答复")

    def test_hop_breaker_cycle_deadlock_halt_and_hold_auto_deliver(self) -> None:
        """铁律 4：active_chain 循环死锁拦截、服务端强制跳数熔断、一键急停跨重启持久化、暂扣消息点允许后自动投递。"""
        gw, state = self._make_bus_gateway(mode="all_agent_bus", require_confirm=False)
        state["access"]["max_hops"] = 3
        insts = gw.snapshot_terminals()
        c1 = gw.resolve_caller_identity(caller_pid=5001, instances=insts)
        c2 = gw.resolve_caller_identity(caller_pid=5002, instances=insts)
        c3 = gw.resolve_caller_identity(caller_pid=5003, instances=insts)

        # K1 -> K2（第 1 跳）
        r1 = gw.ask_terminal(target="#K2", text="第 1 跳提问", wait_sec=0, caller=c1, instances=insts)
        self.assertTrue(r1["ok"])
        self.assertEqual(r1["hop"], 1)

        # K2 在未回复 K1 前反向 ask K1 -> 命中 active_chain 循环等待环，立即返回 CYCLE_DETECTED！
        cyc = gw.ask_terminal(target="#K1", text="反向提问形成死锁环", wait_sec=0, caller=c2, instances=insts)
        self.assertFalse(cyc["ok"])
        self.assertEqual(cyc["code"], "CYCLE_DETECTED")

        # K2 转问 K3 -> 服务端自动因果继承 hop=2（同 thread_id）
        r2 = gw.ask_terminal(target="#K3", text="第 2 跳委派给 K3", wait_sec=0, caller=c2, instances=insts)
        self.assertTrue(r2["ok"])
        self.assertEqual(r2["hop"], 2)
        self.assertEqual(r2["thread_id"], r1["thread_id"])

        # K3 先回复 K2，K2 再回复 K1，正常解环；即使已回复（ping-pong 往返），15 分钟因果链仍继续累加 hop 并在超过 max_hops=3 时硬熔断 HOP_LIMIT_EXCEEDED
        self.assertTrue(gw.reply_terminal(r2["msg_id"], "K3 已完成", caller=c3)["ok"])
        self.assertTrue(gw.reply_terminal(r1["msg_id"], "K2 已汇总", caller=c2)["ok"])
        # K1 收到 K2 回复并非入站消息，但 K3 刚收到第 2 跳入站并已回复，K3 再发起 ping-pong 追问 K1 -> hop=3
        r3 = gw.ask_terminal(target="#K1", text="K3 追问 K1（第 3 跳）", wait_sec=0, caller=c3, instances=insts)
        self.assertTrue(r3["ok"] and r3["hop"] == 3, r3)
        self.assertTrue(gw.reply_terminal(r3["msg_id"], "K1 答复第 3 跳", caller=c1)["ok"])
        # K1 刚处理完第 3 跳入站并已回复，若继续 ping-pong 反问 K2 -> hop=4 > max_hops=3 -> HOP_LIMIT_EXCEEDED！
        hop_err = gw.ask_terminal(target="#K2", text="第 4 跳越界", wait_sec=0, caller=c1, instances=insts)
        self.assertEqual(hop_err["code"], "HOP_LIMIT_EXCEEDED")

        # 伪造环境变量（未经进程链/内核 TTY 认证的 caller）、同 TTY 不同 endpoint/owner_bus、或缺少 endpoint_id 的联邦回调绝不能偷看或冒名回复信箱
        spoof_caller = {**c2, "verified": False, "wrap_chain_verified": False}
        self.assertEqual(gw.read_message(r1["msg_id"], caller=spoof_caller)["code"], "FORBIDDEN_RECIPIENT")
        self.assertFalse(
            gw.bus._caller_matches_party(
                {"verified": True, "owner_bus": "shellkeep", "endpoint_id": "local", "tty": "/dev/ttys001"},
                {"owner_bus": "agux", "endpoint_id": "remote", "tty": "/dev/ttys001"},
            )
        )
        self.assertFalse(
            gw.bus._caller_matches_party(
                {"_federated_bus": True, "endpoint_id": ""},
                {"owner_bus": "agux", "endpoint_id": "remote"},
            )
        )
        self.assertFalse(
            gw.bus._caller_matches_party(
                {"verified": True, "owner_bus": "shellkeep", "endpoint_id": "ep_a", "wrap_pid": 9001, "started_at_ms": 1700, "tty": "/dev/ttys001"},
                {"owner_bus": "shellkeep", "endpoint_id": "ep_b", "wrap_pid": 9001, "started_at_ms": 1700, "tty": "/dev/ttys001"},
            )
        )

        # 超过 15 分钟冷却窗口后，新一轮独立会话请求自动开启全新 thread_id（hop 归 1），不会永久卡在旧会话跳数中
        state["now"] += 901

        # 项目黑名单双向拦截
        state["access"]["blocked_projects"] = ["proj-gamma"]
        blk = gw.ask_terminal(target="#K3", text="发往被屏蔽项目", wait_sec=0, caller=c1, instances=insts)
        self.assertEqual(blk["code"], "PROJECT_BLOCKED")
        state["access"]["blocked_projects"] = []

        # 首次确认暂扣 -> 用户点「允许」后无需 AI 重发，自动送出！
        state["access"]["require_first_send_confirm"] = True
        state["delivered"].clear()
        held = gw.ask_terminal(target="#K3", text="暂扣后自动投递正文", wait_sec=0, caller=c1, instances=insts)
        self.assertEqual(held["code"], "CONFIRM_REQUIRED")
        self.assertEqual(len(state["delivered"]), 0)
        cf_res = gw.confirm(held["confirm_id"], "allow")
        self.assertTrue(cf_res["ok"] and cf_res["allowed"])
        self.assertEqual(len(state["delivered"]), 1, "点击允许后暂扣消息必须自动投递")
        self.assertEqual(cf_res["auto_delivery"]["hop"], 1)

        # 一键急停持久化 + 损坏文件 fail-closed
        gw.bus.set_halted(True, "紧急暂停测试")
        self.assertTrue(gw.bus.is_halted())
        self.assertEqual(gw.ask_terminal(target="#K2", text="急停期间发送", wait_sec=0, caller=c1, instances=insts)["code"], "BUS_HALTED")
        (engine.STATE_ROOT / "ai_bus_halt.json").write_text("{broken json", encoding="utf-8")
        self.assertTrue(gw.bus.is_halted(), "急停文件损坏必须 fail-closed 默认暂停")
        gw.bus.set_halted(False)
        self.assertFalse(gw.bus.is_halted())

        # 局域网访客隐私剥离：正文绝不外泄
        lan_view = gw.bus.ui_summary(include_bodies=False)
        self.assertTrue(all(m["body"] == "" and m["reply_text"] == "" for m in lan_view["messages"]))

    def test_bidirectional_agux_v1b_federation_and_socket_wire_format(self) -> None:
        """铁律 5：Agux Control Socket `_agux_capability_v1 <v1b.*>` 线协议 + HTTP `/api/ai/bus/*` 对称联邦互通。"""
        from unittest import mock
        from urllib.error import HTTPError
        from urllib.request import Request, urlopen
        from core import ai_bus

        # 启动模拟 Agux Control Socket（严格校验 `_agux_capability_v1 v1b.xxx {"method":"bus.send",...}` method 排第一）
        sock_dir = Path(f"/tmp/sk-{os.getuid()}")
        sock_dir.mkdir(mode=0o700, exist_ok=True)
        agux_sock = sock_dir / f"agux_mock_{os.getpid()}.sock"
        agux_sock.unlink(missing_ok=True)
        self.addCleanup(lambda: agux_sock.unlink(missing_ok=True))

        received_wires: list[str] = []
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(str(agux_sock))
        os.chmod(agux_sock, 0o600)
        srv.listen(4)
        self.addCleanup(srv.close)

        def _mock_agux_loop():
            while True:
                try:
                    conn, _ = srv.accept()
                except OSError:
                    break
                with conn:
                    line = conn.recv(65536).decode("utf-8", errors="replace").strip()
                    received_wires.append(line)
                    if not line.startswith("_agux_capability_v1 v1b.mock_secret_token_1234567890 "):
                        conn.sendall(b"ERROR: Access denied\n")
                        continue
                    json_part = line.split(" ", 2)[2]
                    # 校验 ControlRequestLine 铁律：method 必须是第一个键
                    if not json_part.startswith('{"method":"bus.'):
                        conn.sendall(b'{"ok":false,"error":{"code":"bad_wire_order","message":"method key must be first"}}\n')
                        continue
                    req = json.loads(json_part)
                    resp = {
                        "id": req["id"],
                        "ok": True,
                        "result": {
                            "delivered": True,
                            "channel": "agux_office",
                            "reply_text": "来自 Agux 自由会话的即时结构化答复！",
                            "reply_source": "agux_direct",
                        },
                    }
                    conn.sendall((json.dumps(resp, ensure_ascii=False) + "\n").encode("utf-8"))

        threading.Thread(target=_mock_agux_loop, daemon=True).start()

        agux_cap_p = self.tmp / "shellkeep-bus.cap"
        engine.write_private_text(agux_cap_p, "v1b.mock_secret_token_1234567890\n")
        agux_ep_p = self.tmp / "agux-ai-endpoints.json"
        engine.write_private_json(
            agux_ep_p,
            {
                "schema": "ai_bus.endpoints.v1",
                "updated_at": time.time(),
                "app_pid": os.getpid(),
                "socket_path": str(agux_sock),
                "cap_file": str(agux_cap_p),
                "endpoints": [
                    {
                        "endpoint_id": "agux:free:conv_demo",
                        "owner_bus": "agux",
                        "node_kind": "agux_free_chat",
                        "short_id": "F3",
                        "display_label": "Agux 自由会话 · 架构师",
                        "agent": "agy",
                        "project_key": "agux:26agux",
                        "project_display": "26agux",
                        "state": "running",
                        "activity": "idle",
                    },
                    {
                        "endpoint_id": "agux:term:surf_shared",
                        "owner_bus": "agux",
                        "node_kind": "agux_terminal",
                        "short_id": "12",
                        "display_label": "Agux #12",
                        "agent": "agy",
                        "project_key": "proj-gamma",
                        "project_display": "proj-gamma",
                        "tty": "/dev/ttys003",
                        "surface_id": "surf_shared",
                        "state": "running",
                        "activity": "idle",
                    },
                ],
            },
        )

        with mock.patch.dict(os.environ, {"AGUX_AI_ENDPOINTS_FILE": str(agux_ep_p)}):
            gw, _ = self._make_bus_gateway(mode="all_agent_bus", require_confirm=False)
            insts = gw.snapshot_terminals()
            # 验证同 TTY (/dev/ttys003) 去重合并：既有 #K3 又有 Agux #12，owner_bus 归属 agux！
            tty3 = [i for i in insts if i.get("tty") == "/dev/ttys003"]
            self.assertEqual(len(tty3), 1, "同 TTY 必须去重合并为单一节点")
            self.assertEqual(tty3[0]["owner_bus"], "agux")
            self.assertEqual(tty3[0]["keep_id"], "K3")
            self.assertEqual(tty3[0]["agux_short_id"], "12")

            caller_a = gw.resolve_caller_identity(caller_pid=5001, instances=insts)
            out_agux = gw.ask_terminal(target="agux:free:conv_demo", text="请 Agux 自由会话协助评审", caller=caller_a, instances=insts)
            self.assertTrue(out_agux["ok"] and out_agux["replied"], out_agux)
            self.assertEqual(out_agux["reply_text"], "来自 Agux 自由会话的即时结构化答复！")
            self.assertTrue(received_wires and received_wires[0].startswith("_agux_capability_v1 v1b."))

        # 反向联邦：Agux 持 ShellKeep 导出的 agux-bus.cap 调用 HTTP `/api/ai/bus/{list,send,reply,status}`
        httpd, _, svc = server.create_http_server(host="127.0.0.1", port=0, preferred_provider="native")
        port = httpd.server_address[1]
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        self.addCleanup(httpd.shutdown)
        self.addCleanup(httpd.server_close)

        gw_tmp, state_h = self._make_bus_gateway(mode="all_agent_bus", require_confirm=False)
        for attr in ("clock", "mono", "sleep", "instances_loader", "proc_graph_loader", "cwd_reader", "proc_start_reader", "pid_alive", "tool_children_fn", "cid_reader", "activity_reader", "_deliver_bus_doorbell_local"):
            setattr(svc.ai_gateway, attr, getattr(gw_tmp, attr))
        ui_config.update_ui_config_atomic(lambda c: c["ai_access"].update({"mode": "all_agent_bus", "require_first_send_confirm": False}))
        svc.get_status(force_accounts=False, force_procs=False)

        sk_cap_file = engine.STATE_ROOT / "agux-bus.cap"
        sk_ep_file = engine.STATE_ROOT / "ai-endpoints.json"
        self.assertTrue(sk_cap_file.exists() and sk_ep_file.exists())
        self.assertEqual(sk_cap_file.stat().st_mode & 0o777, 0o600)
        self.assertEqual(sk_ep_file.stat().st_mode & 0o777, 0o600)
        sk_cap = sk_cap_file.read_text(encoding="utf-8").strip()
        self.assertTrue(sk_cap.startswith("v1b."))

        def post_fed(sub: str, payload: dict[str, Any], cap: str = sk_cap):
            req = Request(
                f"http://127.0.0.1:{port}/api/ai/bus/{sub}",
                data=json.dumps(payload).encode("utf-8"),
                headers={"Content-Type": "application/json", "Authorization": f"Bearer {cap}"},
                method="POST",
            )
            try:
                with urlopen(req, timeout=5) as r:
                    return r.status, json.loads(r.read().decode("utf-8"))
            except HTTPError as e:
                return e.code, json.loads(e.read().decode("utf-8"))

        code_bad, _ = post_fed("list", {}, cap="v1f.wrong_scope_token")
        self.assertEqual(code_bad, 401, "v1f.* 聚焦 Token 绝不能通过联邦总线鉴权")

        # 普通本机 X-ShellKeep-AI-Token 绝不能冒充联邦对端调用 /api/ai/bus/*（防绕过调用方进程链校验伪造任意 sender）
        ai_tok_local = ui_config.load_ui_config()["ai_access"]["ai_token"]
        req_tok_forgery = Request(
            f"http://127.0.0.1:{port}/api/ai/bus/list",
            data=b"{}",
            headers={"Content-Type": "application/json", "X-ShellKeep-AI-Token": ai_tok_local},
            method="POST",
        )
        with self.assertRaises(HTTPError) as ctx_forgery:
            urlopen(req_tok_forgery, timeout=5)
        self.assertEqual(ctx_forgery.exception.code, 401)

        code_l, res_l = post_fed("list", {})
        self.assertEqual(code_l, 200)
        self.assertTrue(res_l["ok"] and len(res_l["endpoints"]) >= 2)

        code_s, res_s = post_fed(
            "send",
            {
                "msg_id": "m_from_agux_01",
                "thread_id": "th_agux_01",
                "hop": 1,
                "target_endpoint_id": "#K2",
                "sender": {"endpoint_id": "agux:proj:26agux", "project": "26agux", "agent": "agy", "short_id": "VP"},
                "text": "来自 Agux 项目 VP 的跨端提问",
                "expect_reply": True,
            },
        )
        self.assertEqual(code_s, 200)
        self.assertTrue(res_s["ok"] and res_s["delivered"])
        self.assertEqual(state_h["delivered"][-1][0], "K2")

    def test_codex_council_p0_toctou_same_cwd_sid_and_param_guards(self) -> None:
        """五人团审计 P0 回归：第三次读屏撤权拦截、同目录双窗口 iGhostVT 拒绝伪造 exact=True、非法 null 布尔值拒绝。"""
        from unittest import mock

        # 1) _validate_ai_body 严禁 dry_run=None / wait_sec=True
        self.assertIn("布尔值", server._validate_ai_body("/api/ai/send", {
            "target_ref": "r", "expected_project": "p", "expected_agent": "agy", "text": "hi", "dry_run": None,
        }))
        self.assertIn("数字", server._validate_ai_body("/api/ai/ask", {"text": "hi", "wait_sec": True}))

        # 2) 第三次读屏（_final_recheck capture_fn 期间）撤回 AI 权限 -> 必须 100% 拦截 0 发送
        gw, state = self._make_bus_gateway(mode="same_project_send", require_confirm=False)
        state["insts"][1]["project_key"] = "proj-alpha"
        state["insts"][1]["project_display"] = "proj-alpha"
        state["insts"][1]["app"] = "iGhostVT"
        state["insts"][1]["terminal_id"] = "88"
        sent_legacy: list[tuple[str, str]] = []
        cap_count = {"n": 0}

        def fake_cap(sid: str):
            cap_count["n"] += 1
            if cap_count["n"] == 3:
                state["access"]["mode"] = "read_only"
            return "› \n"

        gw.sid_details_loader = lambda: {"/dev/ttys002": {"sid": "88", "exact": True, "state": "attached"}}
        gw.capture_fn = fake_cap
        gw.send_fn = lambda sid, payload: (sent_legacy.append((sid, payload)) or True)
        with mock.patch.object(engine, "resolve_ighostvt_sid_map", return_value=({"/dev/ttys002": "88"}, "")):
            insts = gw.snapshot_terminals()
            caller = gw.resolve_caller_identity(caller_pid=5001, instances=insts)
            ref = gw.resolve_target("proj-alpha", "codex", caller=caller, instances=insts)["target_ref"]
            res = gw.send_to_terminal(ref, "proj-alpha", "codex", "hello", caller=caller, instances=insts)
        self.assertEqual(res["code"], "SEND_DISABLED")
        self.assertEqual(sent_legacy, [], "第三次读屏期间撤权绝不能发出消息")

        # 3) 同目录恰好 2 个 attached iGhostVT 会话 + 数量相等的 2 个同目录登录 shell -> exact 必须为 False（杜绝同目录双窗口串台）
        list_out = (
            "SID PROCESS SIZE ATTACHED LOCK CWD\n"
            "101 zsh 120x40 yes no /Users/u/same-proj\n"
            "102 zsh 120x40 yes no /Users/u/same-proj\n"
        )
        ps_out = (
            "747 1 ?? 02:00:00 /Applications/iGhostVT.app/Contents/MacOS/ighostvtd-io\n"
            "501 747 ttys010 01:00:00 /bin/zsh\n"
            "502 747 ttys011 00:50:00 /bin/zsh\n"
        )
        lsof_out = "p501\nn/Users/u/same-proj\np502\nn/Users/u/same-proj\n"

        def fake_run(cmd, **kw):
            c0 = str(cmd[0])
            if "ighostvt-cli" in c0:
                return subprocess.CompletedProcess(cmd, 0, stdout=list_out, stderr="")
            if "lsof" in c0:
                return subprocess.CompletedProcess(cmd, 0, stdout=lsof_out, stderr="")
            return subprocess.CompletedProcess(cmd, 0, stdout=ps_out, stderr="")

        engine._IGHOSTVT_CACHE_AT = 0.0
        with mock.patch.object(engine, "resolve_ighostvt_cli_bin", return_value="/Applications/iGhostVT.app/Contents/MacOS/ighostvt-cli"), \
             mock.patch.object(engine.subprocess, "run", side_effect=fake_run):
            details = engine.resolve_ighostvt_sid_details(ttl_sec=0.0)["details"]
        self.assertFalse(details["/dev/ttys010"]["exact"], "同目录多会话即使总数量相等也绝不能伪标 exact=True")
        self.assertFalse(details["/dev/ttys011"]["exact"], "同目录多会话即使总数量相等也绝不能伪标 exact=True")

        # 4) WrapPtyBus 处于 /model 选择菜单等非提示行（UNKNOWN_STATE）时必须正面拒绝投递，绝不盲敲回车
        from core import ai_gateway, pty_bus

        gw_real = ai_gateway.AiGateway()
        gw_real.pid_alive = lambda _pid: True
        gw_real.tool_children_fn = lambda _pid: []
        gw_real.cid_reader = lambda _inst: "c1"
        gw_real.activity_reader = lambda _inst, _cid: {"activity": "idle", "turn_finished": True}
        with mock.patch.object(
            pty_bus,
            "call_wrap_pty_bus",
            return_value={
                "ok": True,
                "paused": False,
                "is_agent_foreground": True,
                "human_idle_sec": 10.0,
                "screen": "Select a model:\n  1. gpt-6.3-astra\n  2. claude-opus-5.6\nUse arrow keys to choose",
            },
        ):
            ok_u, ch_u, code_u, _ = gw_real._deliver_bus_doorbell_local(
                {"state": "running", "wrap_pid": 8881, "child_pid": 8882, "started_at_ms": 1700000000000, "agent": "codex", "pty_bus_socket": "/tmp/fake.sock"},
                "【AI总线来信 #m_u01】测试",
            )
        self.assertFalse(ok_u)
        self.assertEqual(ch_u, "wrap_pty_bus")
        self.assertEqual(code_u, "UNKNOWN_STATE")

        # 5) 真机实测回归：macOS 原生安装的 Claude Code 软链解析到 ~/.local/share/claude/versions/<semver> 时仍必须识别为合法前台 AI 进程
        from core.adapters import get_adapter

        cl_ad = get_adapter("claude")
        self.assertTrue(
            cl_ad.matches_process(
                "/Users/u/.local/share/claude/versions/2.1.354",
                "/Users/u/.local/share/claude/versions/2.1.354 --permission-mode auto",
            )
        )
        self.assertFalse(
            cl_ad.matches_process(
                "/Users/u/.local/share/claude/versions/2.1.354",
                "/Users/u/.local/share/claude/versions/2.1.354 -p hello",
            )
        )

    def test_stalled_background_can_send_consistency_and_dynamic_mcp_mode(self) -> None:
        """实测三项边界回归：
        1) list_terminals 的 can_send 与发送门禁单一真源（activity=unknown/stalled_background 时 can_send=False；超时无输出报 TARGET_STALLED、未知态报 UNKNOWN_STATE，绝不误报 TARGET_BUSY）；
        2) AGY 前台空闲 `>` 与后台未闭合 tool_calls 脱节识别为 stalled_background，无后台锁的静默 unknown 终端自动归一为 idle；
        3) MCP initialize instructions 与 tools/list 描述随当前 mode 动态渲染并声明以 list_terminals 为准。"""
        from unittest import mock
        from core import ai_gateway, mcp_server, pty_bus
        from core.adapters import agy as agy_mod, claude as claude_mod, get_adapter

        # --- 1) can_send 单一真源 + TARGET_STALLED / UNKNOWN_STATE 错误码 ---
        gw, state = self._make_bus_gateway(mode="all_agent_bus", require_confirm=False)
        state["activity"] = {"activity": "idle", "turn_finished": True, "signal": "done"}
        gw.activity_reader = lambda _inst, _cid: dict(state["activity"])
        # 恢复真实本地门铃裁决链以验证错误码
        gw._deliver_bus_doorbell_local = ai_gateway.AiGateway._deliver_bus_doorbell_local.__get__(gw, ai_gateway.AiGateway)  # type: ignore[method-assign]

        # 当目标 #K3 处于 unknown（且尚未超时到 300s，或无 idle_seconds）时：can_send 必须为 False，发送报 UNKNOWN_STATE 而非 TARGET_BUSY
        state["activity"] = {"activity": "unknown", "idle_seconds": 120.0, "turn_finished": False, "signal": "agy_stale_nonterminal"}
        insts_u = gw.snapshot_terminals()
        caller_u = gw.resolve_caller_identity(caller_pid=5001, instances=insts_u)
        lst_u = gw.list_terminals(caller_u, scope="all", instances=insts_u)
        by_k_u = {t["keep_id"]: t for t in lst_u["terminals"]}
        self.assertFalse(by_k_u["K3"]["can_send"], "activity=unknown 时 can_send 必须为 False")
        res_u = gw.ask_terminal(target="#K3", text="跨项目测试未知态", wait_sec=0, caller=caller_u, instances=insts_u)
        self.assertEqual(res_u["code"], "UNKNOWN_STATE", res_u)

        # 当目标持续无输出 >= 300s（例如 10791.5s = 3 小时）且 turn_finished=False 时：报 TARGET_STALLED，明确提示人工回车/重启恢复
        state["activity"] = {"activity": "unknown", "idle_seconds": 10791.5, "turn_finished": False, "signal": "agy_unclosed_tool_calls"}
        insts_s = gw.snapshot_terminals()
        by_k_s = {t["keep_id"]: t for t in gw.list_terminals(caller_u, scope="all", instances=insts_s)["terminals"]}
        self.assertFalse(by_k_s["K3"]["can_send"])
        res_s = gw.ask_terminal(target="#K3", text="跨项目测试后台挂起", wait_sec=0, caller=caller_u, instances=insts_s)
        self.assertEqual(res_s["code"], "TARGET_STALLED", res_s)
        self.assertIn("回车", res_s["error"])

        # 短期正常忙碌（<300s）仍保持 TARGET_BUSY
        state["activity"] = {"activity": "running_tool", "idle_seconds": 12.0, "turn_finished": False, "signal": "agy_tool_running"}
        res_b = gw.ask_terminal(target="#K3", text="正常忙碌中", wait_sec=0, caller=caller_u, instances=gw.snapshot_terminals())
        self.assertEqual(res_b["code"], "TARGET_BUSY", res_b)

        # --- 2) AGY 前台 `>` 空闲但后台 LS 未闭合 tool_calls -> stalled_background；静默无锁 unknown -> 归一为 idle ---
        root = Path(self._tmp.name)
        agy_home = root / "agy-stalled-home"
        cid_stalled = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
        tr_stalled = agy_home / "brain" / cid_stalled / ".system_generated" / "logs" / "transcript.jsonl"
        tr_stalled.parent.mkdir(parents=True, exist_ok=True)
        tr_stalled.write_text(
            json.dumps({"step_index": 383, "type": "PLANNER_RESPONSE", "status": "DONE", "tool_calls": [{"name": "run_command"}]}) + "\n",
            encoding="utf-8",
        )
        old_mt = time.time() - 10791.5
        os.utime(tr_stalled, (old_mt, old_mt))

        idle_agy_screen = {
            "ok": True,
            "paused": False,
            "is_agent_foreground": True,
            "human_idle_sec": 300.0,
            "screen": "────────────\n> \n────── ctx 42% ──\n",
        }
        with mock.patch.object(agy_mod, "AGY_CLI_HOME", agy_home), \
             mock.patch.object(pty_bus, "call_wrap_pty_bus", return_value=idle_agy_screen):
            inst_stalled = {
                "wrap_pid": 9101,
                "child_pid": 9102,
                "agent": "agy",
                "state": "running",
                "last_conversation_id": cid_stalled,
                "pty_bus_socket": "/tmp/fake-stalled.sock",
            }
            ai_gateway.attach_activity(inst_stalled, allow_host_probe=False)
            self.assertEqual(inst_stalled["activity"], "stalled_background")
            self.assertEqual(inst_stalled["activity_signal"], "agy_ls_background_stalled")
            self.assertFalse(ai_gateway.is_instance_activity_sendable(inst_stalled))
            self.assertIn("agy --resume", inst_stalled.get("activity_hint", ""))

            # 无后台未闭合锁的存量静默终端（如刚热切到 all_agent_bus、尚未落盘会话 ID）+ 干净 `>` 输入框 -> 主动归一为 idle
            inst_silent = {
                "wrap_pid": 9103,
                "child_pid": 9104,
                "agent": "agy",
                "state": "running",
                "last_conversation_id": "",
                "pty_bus_socket": "/tmp/fake-silent.sock",
            }
            ai_gateway.attach_activity(inst_silent, allow_host_probe=False)
            self.assertEqual(inst_silent["activity"], "idle")
            self.assertTrue(inst_silent["turn_finished"])
            self.assertEqual(inst_silent["activity_signal"], "screen_prompt_idle")
            self.assertTrue(ai_gateway.is_instance_activity_sendable(inst_silent))

        # Claude /compact 摘要或后台任务通知结尾静默后不应卡在 unknown
        claude_home = root / "claude-compact-home"
        cid_cl = "cccccccc-dddd-4eee-8fff-111111111111"
        cl_fp = claude_home / "projects" / "-tmp-p" / f"{cid_cl}.jsonl"
        cl_fp.parent.mkdir(parents=True, exist_ok=True)
        cl_fp.write_text(
            "\n".join([
                json.dumps({"type": "user", "message": {"role": "user", "content": "deploy"}}),
                json.dumps({"type": "assistant", "message": {"stop_reason": "end_turn", "content": [{"type": "text", "text": "ok"}]}}),
                json.dumps({"type": "user", "message": {"role": "user", "content": "This session is being continued from a previous conversation that ran out of context."}}),
            ]) + "\n",
            encoding="utf-8",
        )
        old_cl = time.time() - 1800.0
        os.utime(cl_fp, (old_cl, old_cl))
        cl_adapter = get_adapter("claude")
        cl_adapter._session_path_cache.clear()
        with mock.patch.object(claude_mod, "CLAUDE_HOME", claude_home):
            d_cl = cl_adapter.detect_activity_detail(cid_cl)
            self.assertEqual((d_cl["activity"], d_cl["turn_finished"]), ("idle", True))
        cl_adapter._session_path_cache.clear()

        # --- 3) MCP instructions 与工具 schema 按当前 mode 动态渲染，彻底去除写死「仅限同项目」 ---
        srv = mcp_server.McpServer(daemon=lambda p, a: {"ok": True})
        ui_config.update_ui_config_atomic(lambda c: c["ai_access"].update({"mode": "all_agent_bus"}))
        init_bus = srv.handle({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})["result"]
        tools_bus = {t["name"]: t["description"] for t in srv.handle({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})["result"]["tools"]}
        self.assertIn("all_agent_bus", init_bus["instructions"])
        self.assertIn("TARGET_STALLED", init_bus["instructions"])
        self.assertNotIn("仅限同项目", tools_bus["send_to_terminal"])
        self.assertIn("all_agent_bus", tools_bus["send_to_terminal"])

        ui_config.update_ui_config_atomic(lambda c: c["ai_access"].update({"mode": "same_project_send"}))
        init_same = srv.handle({"jsonrpc": "2.0", "id": 3, "method": "initialize", "params": {}})["result"]
        tools_same = {t["name"]: t["description"] for t in srv.handle({"jsonrpc": "2.0", "id": 4, "method": "tools/list"})["result"]["tools"]}
        self.assertIn("same_project_send", init_same["instructions"])
        self.assertIn("list_terminals", init_same["instructions"])
        self.assertIn("same_project_send", tools_same["send_to_terminal"])
        self.assertIn("all_agent_bus", tools_same["send_to_terminal"])

    def test_federated_inbound_thread_total_msgs_merges_and_enforces_ten_message_cap(self) -> None:
        """实测跨总线联邦入站 thread_total_msgs 双向合并与 10 条硬上限熔断：
        1) Agux -> ShellKeep 传入 thread_total_msgs=10（如远端扇出后第 10 条落到本机终端）必须持久化合并到本机线程账本；
        2) 同一线程随后第 11 条（无论来自本机终端续发还是远端联邦再发）必须立即触发 THREAD_BUDGET_EXCEEDED；
        3) 远端直接传入 thread_total_msgs=11 必须在入站预检阶段直接熔断拦截。"""
        gw, _ = self._make_bus_gateway(mode="all_agent_bus", require_confirm=False)
        res_10 = gw.handle_federated_bus_request(
            "send",
            {
                "msg_id": "m_fed_tenth01",
                "thread_id": "th_cross_budget_10",
                "hop": 3,
                "thread_total_msgs": 10,
                "target": "#K3",
                "text": "跨总线第 10 条合法消息",
                "expect_reply": False,
                "sender": {"endpoint_id": "agux:free:F1", "project": "Agux", "agent": "agy", "short_id": "F1"},
            },
        )
        self.assertTrue(res_10.get("ok"), res_10)

        # 第 11 条（远端再发）必须立即熔断
        res_11_fed = gw.handle_federated_bus_request(
            "send",
            {
                "msg_id": "m_fed_eleventh",
                "thread_id": "th_cross_budget_10",
                "hop": 4,
                "thread_total_msgs": 10,
                "target": "#K3",
                "text": "企图绕过远端计数的第 11 条消息",
                "expect_reply": False,
                "sender": {"endpoint_id": "agux:free:F1", "project": "Agux", "agent": "agy", "short_id": "F1"},
            },
        )
        self.assertFalse(res_11_fed.get("ok"))
        self.assertEqual(res_11_fed.get("code"), "THREAD_BUDGET_EXCEEDED", res_11_fed)

        # 远端对新线程直接声明 thread_total_msgs=11 也必须直接拒绝
        res_over = gw.handle_federated_bus_request(
            "send",
            {
                "msg_id": "m_fed_direct11",
                "thread_id": "th_cross_budget_over",
                "hop": 2,
                "thread_total_msgs": 11,
                "target": "#K3",
                "text": "直接超限的第 11 条",
                "expect_reply": False,
                "sender": {"endpoint_id": "agux:free:F1", "project": "Agux", "agent": "agy", "short_id": "F1"},
            },
        )
        self.assertFalse(res_over.get("ok"))
        self.assertEqual(res_over.get("code"), "THREAD_BUDGET_EXCEEDED", res_over)


class TestPhase14AllClientHubAndGeminiDualChannels(unittest.TestCase):
    """覆盖全客户端零 TCC 挂载、外部主体隔离、OAuth 2.1 DCR + PKCE + PIN 隔离隧道、19527 反代拦截与 .bridge/ 双宿主互斥。"""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self._orig_state = engine.STATE_ROOT
        self._orig_inst = engine.INSTANCES_DIR
        self._orig_sw = engine.SWITCH_STATE_FILE
        self._orig_snap = engine.SNAPSHOT_FILE
        self._orig_env_sk = os.environ.get("SHELLKEEP_STATE_DIR")
        self._orig_env_ak = os.environ.get("AGY_KEEP_STATE_DIR")

        root = Path(self._tmp.name) / "state"
        root.mkdir(parents=True, exist_ok=True)
        engine.STATE_ROOT = root
        engine.INSTANCES_DIR = root / "instances"
        engine.SWITCH_STATE_FILE = root / "switch.state.json"
        engine.SNAPSHOT_FILE = root / "last_snapshot.txt"
        os.environ["SHELLKEEP_STATE_DIR"] = str(root)
        os.environ["AGY_KEEP_STATE_DIR"] = str(root)
        engine.ensure_state_dirs()

    def tearDown(self) -> None:
        engine.STATE_ROOT = self._orig_state
        engine.INSTANCES_DIR = self._orig_inst
        engine.SWITCH_STATE_FILE = self._orig_sw
        engine.SNAPSHOT_FILE = self._orig_snap
        if self._orig_env_sk is None:
            os.environ.pop("SHELLKEEP_STATE_DIR", None)
        else:
            os.environ["SHELLKEEP_STATE_DIR"] = self._orig_env_sk
        if self._orig_env_ak is None:
            os.environ.pop("AGY_KEEP_STATE_DIR", None)
        else:
            os.environ["AGY_KEEP_STATE_DIR"] = self._orig_env_ak
        self._tmp.cleanup()

    def _make_ext_gateway(self, *, allowed_projects: list[str] | None = None, allow_danger: bool = False, require_confirm: bool = False):
        from core import ai_gateway, pty_bus

        ui_config.update_ui_config_atomic(
            lambda c: c["ai_access"].update(
                {
                    "mode": "all_agent_bus",
                    "require_first_send_confirm": require_confirm,
                    "external_allowed_projects": list(allowed_projects or []),
                    "external_require_confirm": require_confirm,
                    "external_allow_danger_targets": allow_danger,
                    "max_hops": 6,
                }
            )
        )
        sent: list[tuple[str, str]] = []
        insts = [
            {
                "wrap_pid": 9101,
                "child_pid": 9102,
                "started_at_ms": 1000,
                "agent": "agy",
                "state": "running",
                "cwd": "/tmp/proj_alpha",
                "project": "proj_alpha",
                "project_key": "dir:/tmp/proj_alpha",
                "project_display": "proj_alpha",
                "tty": "/dev/ttys051",
                "app": "iGhostVT",
                "terminal_id": "127",
                "keep_id": "K87",
                "last_conversation_id": "conv-alpha-87",
                "resume_command": "agy --conversation conv-alpha-87",
                "activity": "idle",
                "idle_seconds": 12.0,
            },
            {
                "wrap_pid": 9201,
                "child_pid": 9202,
                "started_at_ms": 2000,
                "agent": "claude",
                "state": "running",
                "cwd": "/tmp/proj_danger",
                "project": "proj_danger",
                "project_key": "dir:/tmp/proj_danger",
                "project_display": "proj_danger",
                "tty": "/dev/ttys052",
                "app": "Terminal",
                "keep_id": "K88",
                "last_conversation_id": "conv-danger-88",
                "resume_command": "claude --resume conv-danger-88 --dangerously-skip-permissions",
                "activity": "idle",
                "idle_seconds": 8.0,
            },
        ]
        gw = ai_gateway.AiGateway(service=None)
        gw.instances_loader = lambda: [dict(i) for i in insts]
        gw.proc_graph_loader = lambda: {9101: (1, "python3", 9101), 9102: (9101, "agy", 9102), 9201: (1, "python3", 9201), 9202: (9201, "claude", 9202)}
        gw.proc_start_reader = lambda pid: 1000 if pid == 9101 else 2000
        gw.cwd_reader = lambda pid: "/tmp/proj_alpha" if pid in (9101, 9102) else "/tmp/proj_danger"
        gw.screen_reader = lambda sid: "> "
        gw.screen_sender = lambda sid, txt: (sent.append((sid, txt)) or True)
        gw.live_cid_reader = lambda inst: str(inst.get("last_conversation_id") or "")
        gw.activity_reader = lambda inst, cid: {"activity": "idle", "idle_seconds": 10.0}
        gw.bus.discover_agux_endpoints = lambda: []  # type: ignore[method-assign]
        gw._deliver_bus_doorbell_local = lambda target_inst, doorbell: (  # type: ignore[method-assign]
            sent.append((str(target_inst.get("keep_id") or ""), doorbell)) or (True, "ok", "", "mock")
        )
        return gw, sent

    def test_external_principal_isolation_danger_block_idempotency_and_federation_anti_wash(self) -> None:
        from core import ai_gateway

        # 1) AGY 中文耗时页脚回归校验
        screen_cn = "一切就绪。\n> \n✓ 耗时 1分56秒 · 10:43:33 完成 | 上下文 70% (304k)\n"
        self.assertEqual(ai_gateway.classify_prompt_screen(screen_cn, "agy"), "IDLE")

        # 2) 默认 0 项目白名单：外部主体看不到任何终端与断开历史
        gw, sent = self._make_ext_gateway(allowed_projects=[], require_confirm=True)
        gem_a = ai_gateway.make_external_principal(
            kind="remote_oauth_mcp",
            principal_id="gem-client-a",
            display_label="Gemini（在线）",
            transport="oauth_https",
            grant_id="grant-a",
        )
        gem_b = ai_gateway.make_external_principal(
            kind="remote_oauth_mcp",
            principal_id="gem-client-b",
            display_label="Gemini B（在线）",
            transport="oauth_https",
            grant_id="grant-b",
        )
        listed_empty = gw.list_terminals(gem_a, scope="all")
        self.assertTrue(listed_empty["ok"])
        self.assertEqual(listed_empty["terminals"], [])
        self.assertEqual(listed_empty.get("disconnected_sessions") or [], [])
        ask_denied = gw.ask_terminal(target="#K87", text="hello", caller=gem_a)
        self.assertFalse(ask_denied["ok"])
        # 严格外部来源在未放行项目时返回 EXTERNAL_PROJECT_NOT_ALLOWED 并附带 blocked_project
        self.assertEqual(ask_denied["code"], "EXTERNAL_PROJECT_NOT_ALLOWED")
        self.assertEqual(ask_denied.get("blocked_project"), "proj_alpha")

        # 3) 授权 proj_alpha 与 proj_danger：高危跳过权限终端仍被硬拦截
        ui_config.update_ui_config_atomic(
            lambda c: c["ai_access"].update({"external_allowed_projects": ["dir:/tmp/proj_alpha", "dir:/tmp/proj_danger"]})
        )
        ask_danger = gw.ask_terminal(target="#K88", text="run check", caller=gem_a)
        self.assertFalse(ask_danger["ok"])
        self.assertEqual(ask_danger["code"], "DANGER_TARGET_BLOCKED")

        # 4) 外部主体首次发送强制暂扣确认（即便全局 require_first_send_confirm=False），且 allow_auto_extract=False
        ask_held = gw.ask_terminal(target="#K87", text="请同步接口文档", idempotency_key="shared-k1", caller=gem_a, wait_sec=0)
        self.assertFalse(ask_held["ok"])
        self.assertEqual(ask_held["code"], "CONFIRM_REQUIRED")
        pending_pub = gw.pending_confirms_public(include_bodies=True)
        self.assertEqual(len(pending_pub), 1)
        self.assertIn("请同步接口文档", pending_pub[0]["message_summary"])
        pending_remote = gw.pending_confirms_public(include_bodies=False)
        self.assertNotIn("请同步接口文档", pending_remote[0]["message_summary"])

        # 允许后自动投递，且严格外部主体绝不开启 JSONL 自动摘取
        approved = gw.confirm(ask_held["confirm_id"], "allow")
        self.assertTrue(approved["ok"], approved)
        self.assertEqual(len(sent), 1)
        msg_id_a = approved["msg_id"]
        rec_a = gw.bus._messages.get(msg_id_a)
        self.assertIsNotNone(rec_a)
        self.assertFalse(rec_a["allow_auto_extract"])

        # 5) 跨租户幂等键隔离：gem_b 使用完全相同的 idempotency_key="shared-k1" 绝不能偷看到 gem_a 的 msg_id
        ask_b = gw.ask_terminal(target="#K87", text="另一个客户端", idempotency_key="shared-k1", caller=gem_b, wait_sec=0)
        self.assertFalse(ask_b["ok"])
        self.assertEqual(ask_b["code"], "CONFIRM_REQUIRED")
        self.assertNotEqual(ask_b.get("msg_id"), msg_id_a)

        # 6) 联邦防洗白：经 v1b.* 传入的 origin_principal=remote_oauth_mcp 仍须遵守外部白名单与高危拦截
        fed_danger = gw.handle_federated_bus_request(
            "send",
            {
                "msg_id": "m_fed_wash01",
                "thread_id": "th_wash_01",
                "hop": 1,
                "target": "#K88",
                "text": "试图经 Agux 洗白到高危终端",
                "sender": {"endpoint_id": "agux:free:F1", "project": "Agux", "agent": "agy"},
                "origin_principal": {"kind": "remote_oauth_mcp", "principal_id": "gem-x", "label": "Gemini（在线）"},
            },
        )
        self.assertFalse(fed_danger["ok"])
        self.assertEqual(fed_danger["code"], "DANGER_TARGET_BLOCKED")

        # 7) 历史 #K70 -> #K87 迁移提示（基于会话记忆，区分 same_window）
        from core import session_memory as _sm

        engine.write_private_json(
            _sm.get_session_memory_file(),
            {
                "version": 1,
                "projects": {
                    "dir:/tmp/proj_alpha": {
                        "project_key": "dir:/tmp/proj_alpha",
                        "project_display": "proj_alpha",
                        "sessions": {
                            "agy:11111111-2222-4333-8444-555555555570": {
                                "memory_id": "agy:11111111-2222-4333-8444-555555555570",
                                "agent": "agy",
                                "conversation_id": "11111111-2222-4333-8444-555555555570",
                                "project_key": "dir:/tmp/proj_alpha",
                                "project_display": "proj_alpha",
                                "last_keep_id": "K70",
                                "last_terminal_label": "iGhostVT #127",
                                "last_tty": "/dev/ttys051",
                                "last_seen_at": 500.0,
                            }
                        },
                    }
                },
            },
        )
        moved = gw.ask_terminal(target="#K70", text="ping", caller=gem_a)
        self.assertFalse(moved["ok"])
        self.assertEqual(moved["code"], "TARGET_MOVED")
        self.assertEqual(moved["candidates"][0]["keep_id"], "K87")
        self.assertEqual(moved["candidates"][0]["match_confidence"], "same_window")

    def test_zero_tcc_mcp_clients_scan_mount_repair_probe_and_isolation(self) -> None:
        import tomllib
        from core import ai_gateway, mcp_clients

        fake_home = Path(self._tmp.name) / "fake_home"
        fake_home.mkdir(parents=True)
        # 构造 TCC 软链陷阱：~/.local/bin/shellkeep -> ~/Desktop/shellkeep/agy_keep.py
        desk_script = fake_home / "Desktop" / "shellkeep" / "agy_keep.py"
        desk_script.parent.mkdir(parents=True)
        desk_script.write_text("#!/usr/bin/env python3\n", encoding="utf-8")
        link_bin = fake_home / ".local" / "bin" / "shellkeep"
        link_bin.parent.mkdir(parents=True)
        link_bin.symlink_to(desk_script)
        is_tcc, _ = mcp_clients.is_path_tcc_protected(str(link_bin), home=fake_home)
        self.assertTrue(is_tcc, "软链接指向 Desktop 必须被识别为 TCC 受保护路径")

        # 模拟 5 个已安装客户端（含带 TCC 风险的旧配置与已有 sibling 服务）
        (fake_home / ".gemini" / "config").mkdir(parents=True)
        (fake_home / ".gemini" / "config" / "mcp_config.json").write_text(
            json.dumps({"mcpServers": {"other": {"command": "echo"}, "shellkeep": {"command": str(link_bin), "args": ["mcp"]}}}),
            encoding="utf-8",
        )
        (fake_home / "Library" / "Application Support" / "Claude").mkdir(parents=True)
        (fake_home / ".claude.json").write_text(json.dumps({"mcpServers": {"keep_me": {"command": "x"}}}), encoding="utf-8")
        (fake_home / ".codex").mkdir(parents=True)
        (fake_home / ".codex" / "config.toml").write_text(
            '# 用户注释\nmodel = "gpt"\n\n[mcp_servers.shellkeep]\ncommand = "/old/path"\n\n[[profiles]]\nname = "keep_array_table"\n\n[mcp_servers.other]\ncommand = "other"\n',
            encoding="utf-8",
        )
        (fake_home / ".pi" / "agent").mkdir(parents=True)
        (fake_home / ".pi" / "agent" / "mcp.json").write_text(json.dumps({"mcpServers": {}}), encoding="utf-8")
        (fake_home / ".gemini" / "settings.json").write_text(json.dumps({"theme": "dark"}), encoding="utf-8")

        scan1 = mcp_clients.scan_all_clients(home=fake_home)
        by_key1 = {c["key"]: c for c in scan1["clients"]}
        self.assertEqual(by_key1["antigravity"]["status"], "needs_repair")
        self.assertEqual(by_key1["claude_desktop"]["status"], "not_configured")

        # 一键打通：所有已安装客户端写入零 TCC 启动器且保留原有兄弟配置
        mounted = mcp_clients.mount_all_installed(home=fake_home)
        self.assertTrue(mounted["ok"], mounted)
        launcher = mcp_clients.launcher_script_path(home=fake_home)
        self.assertTrue(launcher.exists())
        self.assertIn(launcher.stat().st_mode & 0o777, (0o700, 0o755))

        # 验证保留其他服务与特殊客户端字段
        agy_cfg = json.loads((fake_home / ".gemini" / "config" / "mcp_config.json").read_text(encoding="utf-8"))
        self.assertIn("other", agy_cfg["mcpServers"])
        self.assertIn(str(launcher), agy_cfg["mcpServers"]["shellkeep"]["args"])
        pi_cfg = json.loads((fake_home / ".pi" / "agent" / "mcp.json").read_text(encoding="utf-8"))
        self.assertEqual(pi_cfg["mcpServers"]["shellkeep"].get("exposure"), "direct")
        gcli_cfg = json.loads((fake_home / ".gemini" / "settings.json").read_text(encoding="utf-8"))
        self.assertEqual(gcli_cfg["mcpServers"]["shellkeep"].get("timeout"), 60000)
        codex_text = (fake_home / ".codex" / "config.toml").read_text(encoding="utf-8")
        self.assertIn("# 用户注释", codex_text)
        codex_parsed = tomllib.loads(codex_text)
        self.assertIn("other", codex_parsed["mcp_servers"])
        self.assertIn("shellkeep", codex_parsed["mcp_servers"])
        self.assertEqual(codex_parsed.get("profiles"), [{"name": "keep_array_table"}], "修复 Codex 配置时绝不能误删紧跟其后的 [[array_table]]")
        self.assertNotIn("approval_policy", codex_parsed["mcp_servers"]["shellkeep"])

        # 自检探针在裸 GUI PATH 下真实启动 launcher 完成 initialize + tools/list，但绝不伪造客户端绿灯
        probe = mcp_clients.probe_stdio_launcher(home=fake_home)
        self.assertTrue(probe["ok"], probe)
        self.assertGreaterEqual(int(probe.get("tool_count") or 0), 8)
        scan2 = mcp_clients.scan_all_clients(home=fake_home)
        by_key2 = {c["key"]: c for c in scan2["clients"]}
        self.assertEqual(by_key2["claude_desktop"]["status"], "pending_restart", "仅自检通过不能伪造绿灯")

        # 真实客户端连上后再变绿灯
        ai_gateway.record_client_seen("claude_desktop", client_name="Claude Desktop", transport="stdio", pid=12345)
        scan3 = mcp_clients.scan_all_clients(home=fake_home)
        by_key3 = {c["key"]: c for c in scan3["clients"]}
        self.assertEqual(by_key3["claude_desktop"]["status"], "connected")

    def test_gemini_oauth_tunnel_full_dcr_pkce_pin_mcp_and_main_port_proxy_guard(self) -> None:
        import base64
        import hashlib
        import http.client
        import re
        import urllib.parse
        from core import gemini_channels

        gw, _ = self._make_ext_gateway(allowed_projects=["dir:/tmp/proj_alpha"])
        mgr = gemini_channels.GeminiOAuthTunnelManager(gw)
        try:
            port = mgr.ensure_local_listener(pinned_origin="https://test-gemini.trycloudflare.com")
            self.assertGreater(port, 0)

            def req(method: str, path: str, body: bytes | None = None, headers: dict[str, str] | None = None):
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=8)
                try:
                    conn.request(method, path, body=body, headers=headers or {})
                    resp = conn.getresponse()
                    raw = resp.read().decode("utf-8", errors="replace")
                    return resp.status, dict(resp.getheaders()), raw
                finally:
                    conn.close()

            # 1) 隔离端口绝不暴露管理 API
            st_admin, _, _ = req("GET", "/api/status")
            self.assertEqual(st_admin, 404)

            # 2) RFC 9728 & RFC 8414 元数据 + 未认证 POST /mcp 返回 401 + WWW-Authenticate
            st_prm, _, body_prm = req("GET", "/.well-known/oauth-protected-resource")
            self.assertEqual(st_prm, 200)
            self.assertEqual(json.loads(body_prm)["resource"], "https://test-gemini.trycloudflare.com/mcp")
            st_401, hdrs_401, _ = req("POST", "/mcp", b'{"jsonrpc":"2.0","id":1,"method":"initialize"}', {"Content-Type": "application/json"})
            self.assertEqual(st_401, 401)
            self.assertIn("resource_metadata=", hdrs_401.get("WWW-Authenticate", ""))

            # 3) 未开启配对窗口时 DCR 注册必须被拒
            st_dcr_off, _, _ = req(
                "POST",
                "/oauth/register",
                json.dumps({"client_name": "Gemini", "redirect_uris": ["https://gemini.google.com/callback"]}).encode("utf-8"),
                {"Content-Type": "application/json"},
            )
            self.assertEqual(st_dcr_off, 403)

            # 4) 开启 5 分钟配对窗口 -> DCR -> /oauth/authorize -> 6 位 PIN -> 本机批准 -> PKCE /oauth/token
            mgr.arm_pairing(180.0)
            st_dcr, _, body_dcr = req(
                "POST",
                "/oauth/register",
                json.dumps({"client_name": "Gemini Connector", "redirect_uris": ["https://gemini.google.com/callback"]}).encode("utf-8"),
                {"Content-Type": "application/json"},
            )
            self.assertEqual(st_dcr, 201, body_dcr)
            dcr_doc = json.loads(body_dcr)
            cid = dcr_doc["client_id"]
            csec = dcr_doc.get("client_secret") or ""

            verifier = "pkce_verifier_secret_value_0123456789abcdefghijklmnopqrstuvwxyz"
            challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).rstrip(b"=").decode("ascii")
            auth_qs = urllib.parse.urlencode(
                {
                    "response_type": "code",
                    "client_id": cid,
                    "redirect_uri": "https://gemini.google.com/callback",
                    "state": "st_xyz",
                    "code_challenge": challenge,
                    "code_challenge_method": "S256",
                    "resource": "https://test-gemini.trycloudflare.com/mcp",
                }
            )
            st_auth_get, hdrs_auth_get, html_auth = req("GET", f"/oauth/authorize?{auth_qs}")
            self.assertEqual(st_auth_get, 200)
            self.assertIn("connect-src 'self'", hdrs_auth_get.get("Content-Security-Policy", ""))
            self.assertEqual(hdrs_auth_get.get("Connection", "").lower(), "close")
            cookie_hdr = hdrs_auth_get.get("Set-Cookie", "").split(";", 1)[0]
            csrf_m = re.search(r'name="csrf"\s+value="([^"]+)"', html_auth)
            req_m = re.search(r'name="req_id"\s+value="([^"]+)"', html_auth)
            self.assertIsNotNone(csrf_m)
            self.assertIsNotNone(req_m)
            csrf_tok = csrf_m.group(1)
            req_id = req_m.group(1)

            # 局域网状态绝不下发 6 位 PIN，本机状态才下发
            remote_st = mgr.public_status(client_is_local=False)
            self.assertEqual(remote_st["pending_auth_requests"], [])
            local_st = mgr.public_status(client_is_local=True)
            self.assertEqual(len(local_st["pending_auth_requests"]), 1)
            pin = local_st["pending_auth_requests"][0]["pin"]
            self.assertEqual(len(pin), 6)

            # 错 PIN 失败，正确 PIN 等待本机确认，本机点击「允许」后发 code
            bad_form = urllib.parse.urlencode({"req_id": req_id, "csrf": csrf_tok, "pin": "000000"}).encode("utf-8")
            st_bad_pin, _, _ = req("POST", "/oauth/authorize", bad_form, {"Content-Type": "application/x-www-form-urlencoded", "Cookie": cookie_hdr})
            self.assertEqual(st_bad_pin, 403)

            ok_form = urllib.parse.urlencode({"req_id": req_id, "csrf": csrf_tok, "pin": pin}).encode("utf-8")
            st_ok_pin, _, body_wait = req("POST", "/oauth/authorize", ok_form, {"Content-Type": "application/x-www-form-urlencoded", "Cookie": cookie_hdr})
            self.assertEqual(st_ok_pin, 200)
            self.assertIn("等待", body_wait)

            dec = mgr.decide_auth_request(req_id, "approve")
            self.assertTrue(dec["ok"], dec)
            st_poll, _, body_poll = req("GET", f"/oauth/authorize/status?req_id={req_id}")
            self.assertEqual(st_poll, 200)
            cb_url = json.loads(body_poll)["redirect_url"]
            cb_qs = urllib.parse.parse_qs(urllib.parse.urlparse(cb_url).query)
            auth_code = cb_qs["code"][0]
            self.assertEqual(cb_qs["state"][0], "st_xyz")

            tok_form = urllib.parse.urlencode(
                {
                    "grant_type": "authorization_code",
                    "code": auth_code,
                    "client_id": cid,
                    "client_secret": csec,
                    "redirect_uri": "https://gemini.google.com/callback",
                    "code_verifier": verifier,
                    "resource": "https://test-gemini.trycloudflare.com/mcp",
                }
            ).encode("utf-8")
            st_tok, _, body_tok = req("POST", "/oauth/token", tok_form, {"Content-Type": "application/x-www-form-urlencoded"})
            self.assertEqual(st_tok, 200, body_tok)
            tok_doc = json.loads(body_tok)
            access_tok = tok_doc["access_token"]
            refresh_tok = tok_doc["refresh_token"]

            # 5) 携带 Bearer 访问无状态 POST /mcp：仅暴露 4 个受限工具 + 只返回已授权项目 + GET/DELETE 405 + 急停 503
            auth_h = {"Content-Type": "application/json", "Authorization": f"Bearer {access_tok}"}
            st_list_t, _, body_list_t = req("POST", "/mcp", json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}).encode("utf-8"), auth_h)
            self.assertEqual(st_list_t, 200)
            t_names = {t["name"] for t in json.loads(body_list_t)["result"]["tools"]}
            self.assertEqual(t_names, set(gemini_channels.REMOTE_ALLOWED_TOOLS))

            st_call, _, body_call = req(
                "POST",
                "/mcp",
                json.dumps({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "list_terminals", "arguments": {"scope": "all"}}}).encode("utf-8"),
                auth_h,
            )
            self.assertEqual(st_call, 200)
            terms = json.loads(body_call)["result"]["structuredContent"]["terminals"]
            self.assertEqual([t["keep_id"] for t in terms], ["K87"], "只应看到已授权项目 proj_alpha 的 #K87")

            self.assertEqual(req("GET", "/mcp", headers=auth_h)[0], 405)
            self.assertEqual(req("DELETE", "/mcp", headers=auth_h)[0], 405)

            # 刷新令牌轮换生效
            rf_form = urllib.parse.urlencode({"grant_type": "refresh_token", "refresh_token": refresh_tok, "client_id": cid, "client_secret": csec}).encode("utf-8")
            st_rf, _, body_rf = req("POST", "/oauth/token", rf_form, {"Content-Type": "application/x-www-form-urlencoded"})
            self.assertEqual(st_rf, 200, body_rf)
            new_access = json.loads(body_rf)["access_token"]
            self.assertNotEqual(new_access, access_tok)

            # 急停返回 503，恢复后可用，撤销后 401
            gw.bus.set_halted(True, reason="test")
            st_503, _, _ = req("POST", "/mcp", json.dumps({"jsonrpc": "2.0", "id": 4, "method": "tools/list"}).encode("utf-8"), {"Content-Type": "application/json", "Authorization": f"Bearer {new_access}"})
            self.assertEqual(st_503, 503)
            gw.bus.set_halted(False)
            mgr.revoke_all()
            st_rev, _, _ = req("POST", "/mcp", json.dumps({"jsonrpc": "2.0", "id": 5, "method": "tools/list"}).encode("utf-8"), {"Content-Type": "application/json", "Authorization": f"Bearer {new_access}"})
            self.assertEqual(st_rev, 401)
        finally:
            mgr.shutdown()

        # 6) 主管理端口 19527：反代/隧道头（Cf-Ray 等）与非法 Host/Origin 一律 403，回环 /mcp 正常
        srv, admin_tok, svc = server.create_http_server(host="127.0.0.1", port=0, allow_lan=False)
        t_srv = threading.Thread(target=srv.serve_forever, daemon=True)
        t_srv.start()
        try:
            mp = srv.server_address[1]
            def mreq(method: str, path: str, body: bytes | None = None, headers: dict[str, str] | None = None):
                c = http.client.HTTPConnection("127.0.0.1", mp, timeout=8)
                try:
                    c.request(method, path, body=body, headers=headers or {})
                    r = c.getresponse()
                    return r.status, r.read().decode("utf-8", errors="replace")
                finally:
                    c.close()

            self.assertEqual(mreq("GET", "/api/status", headers={"X-AgyKeep-Token": admin_tok, "Cf-Ray": "abc-123"})[0], 403)
            self.assertEqual(mreq("GET", "/api/status", headers={"X-AgyKeep-Token": admin_tok, "X-Forwarded-For": "1.2.3.4"})[0], 403)
            self.assertEqual(mreq("GET", "/api/status", headers={"X-AgyKeep-Token": admin_tok, "Host": "evil.example.com"})[0], 403)
            self.assertEqual(mreq("POST", "/api/config", b"{}", headers={"X-AgyKeep-Token": admin_tok, "Origin": "https://evil.example.com"})[0], 403)

            ai_tok = ui_config.normalize_ai_access(ui_config.load_ui_config().get("ai_access"))["ai_token"]
            self.assertEqual(mreq("POST", "/mcp", b'{"jsonrpc":"2.0","id":1,"method":"initialize"}')[0], 401)
            st_lmcp, body_lmcp = mreq(
                "POST",
                "/mcp",
                json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "clientInfo": {"name": "TestLocalClient"}}}).encode("utf-8"),
                {"Content-Type": "application/json", "X-ShellKeep-AI-Token": ai_tok},
            )
            self.assertEqual(st_lmcp, 200, body_lmcp)
            self.assertEqual(json.loads(body_lmcp)["result"]["protocolVersion"], "2025-06-18")
            # 7) 经 /api/config 真实保存 external_allowed_projects（回归 Claude #1 limit->max_items 修复）& 非本机不泄露路径与域名
            st_cfg_save, body_cfg_save = mreq(
                "POST",
                "/api/config",
                json.dumps({"ai_access": {"external_allowed_projects": ["dir:/tmp/proj_alpha"], "mode": "off"}}).encode("utf-8"),
                {"Content-Type": "application/json", "X-AgyKeep-Token": admin_tok},
            )
            self.assertEqual(st_cfg_save, 200, body_cfg_save)
            # mode=off 时开启通道不得隐式提权，必须返回 MODE_REQUIRED
            st_br_off, body_br_off = mreq(
                "POST",
                "/api/ai/bridge",
                json.dumps({"action": "start"}).encode("utf-8"),
                {"Content-Type": "application/json", "X-AgyKeep-Token": admin_tok},
            )
            self.assertEqual(st_br_off, 400)
            self.assertEqual(json.loads(body_br_off).get("code"), "MODE_REQUIRED")
            # 局域网视图绝不泄露本机 bridge_dir 与 tunnel_custom_domain
            remote_pub = ui_config.public_ai_access(ui_config.load_ui_config(), client_is_local=False)
            self.assertEqual(remote_pub["bridge_dir"], "")
            self.assertEqual(remote_pub["tunnel_custom_domain"], "")
        finally:
            srv.shutdown()
            srv.server_close()
            svc.shutdown_background_tasks()

    def test_folder_bridge_consumer_lock_security_crash_recovery_and_roundtrip(self) -> None:
        from core import gemini_channels

        gw, sent = self._make_ext_gateway(allowed_projects=["dir:/tmp/proj_alpha"], require_confirm=True)
        bdir = Path(self._tmp.name) / "shared-bridge" / ".bridge"
        # 预先放一个含点号 req_id 的模拟上次崩溃残留 .inflight 文件
        (bdir / ".inflight").mkdir(parents=True, exist_ok=True)
        (bdir / ".inflight" / "orphan.v1.9999.abcd1234.json").write_text('{"id":"orphan.v1","target":"#K87","message":"old"}', encoding="utf-8")

        w1 = gemini_channels.FolderBridgeWatcher(gw, settle_sec=0.1)
        w2 = gemini_channels.FolderBridgeWatcher(gw, settle_sec=0.1)
        try:
            w1.start(bdir)
            deadline = time.time() + 3.0
            while time.time() < deadline and w1.public_status(client_is_local=True)["role"] != "leader":
                time.sleep(0.05)
            self.assertEqual(w1.public_status(client_is_local=True)["role"], "leader")
            self.assertTrue((bdir / "README.md").exists())
            self.assertTrue((bdir / "status.json").exists())

            # 1) 崩溃残留恢复为 SEND_RESULT_UNKNOWN，保留含点号 req_id 且绝不重投
            orphan_out = bdir / "outbox" / "orphan.v1.json"
            self.assertTrue(orphan_out.exists())
            self.assertEqual(json.loads(orphan_out.read_text(encoding="utf-8"))["code"], "SEND_RESULT_UNKNOWN")
            self.assertEqual(len(sent), 0)

            # 2) 双守护进程共享 .consumer.lock：第二个进入 standby，不抢单
            w2.start(bdir)
            time.sleep(0.25)
            self.assertEqual(w2.public_status()["role"], "standby")

            # 3) 拒绝符号链接与畸形 JSON（给出示例模板）
            secret_file = Path(self._tmp.name) / "secret.txt"
            secret_file.write_text("TOP_SECRET", encoding="utf-8")
            (bdir / "inbox" / "evil_link.json").symlink_to(secret_file)
            (bdir / "inbox" / "bad_fmt.json").write_text("{broken json", encoding="utf-8")

            # 4) 合法请求 -> 暂扣确认 -> 用户批准 -> 投递 -> 目标回传 -> outbox + LATEST_REPLY.md 闭环
            req_payload = json.dumps({"id": "gem_req_01", "target": "#K87", "message": "请汇报构建状态", "expect_reply": True}, ensure_ascii=False)
            (bdir / "inbox" / "gem_req_01.json").write_text(req_payload, encoding="utf-8")

            # 等待处理完成并进入 pending_confirm（防抖 + 异步 ask_terminal）
            deadline = time.time() + 4.0
            out_req = bdir / "outbox" / "gem_req_01.json"
            doc_held: dict[str, Any] = {}
            while time.time() < deadline:
                if out_req.exists() and (bdir / "outbox" / "bad_fmt.json").exists():
                    try:
                        doc_held = json.loads(out_req.read_text(encoding="utf-8"))
                        if doc_held.get("status") != "delivering":
                            break
                    except ValueError:
                        pass
                time.sleep(0.05)
            self.assertTrue((bdir / "outbox" / "bad_fmt.json").exists())
            self.assertIn("example", json.loads((bdir / "outbox" / "bad_fmt.json").read_text(encoding="utf-8")))
            # 符号链接绝不被读取、绝不泄露 secret.txt 内容
            self.assertFalse((bdir / "outbox" / "evil_link.json").exists())
            raw_sym, sym_err = w1._safe_read_regular_file(bdir / "inbox", "evil_link.json")
            self.assertIsNone(raw_sym)
            self.assertTrue(bool(sym_err))

            self.assertEqual(doc_held.get("status"), "held_confirm", doc_held)
            self.assertIn("confirm_id", doc_held)

            # 本机批准 -> 触发投递 -> 目标回复 -> 后台监控自动更新 outbox 与 LATEST_REPLY.md
            app_res = gw.confirm(doc_held["confirm_id"], "allow")
            self.assertTrue(app_res["ok"], app_res)
            msg_id = app_res["msg_id"]
            target_ep = gw.bus._messages[msg_id]["target"]["endpoint_id"]
            rep_res = gw.bus.record_reply(
                msg_id,
                "构建已全部绿灯通过！",
                caller={"known": True, "verified": True, "endpoint_id": target_ep},
                final=True,
            )
            self.assertTrue(rep_res["ok"], rep_res)

            deadline = time.time() + 4.0
            replied_ok = False
            while time.time() < deadline:
                cur_doc = json.loads(out_req.read_text(encoding="utf-8"))
                if cur_doc.get("status") == "replied":
                    replied_ok = True
                    self.assertIn("构建已全部绿灯通过", cur_doc.get("reply_text") or "")
                    break
                time.sleep(0.08)
            self.assertTrue(replied_ok, out_req.read_text(encoding="utf-8"))
            self.assertIn("构建已全部绿灯通过", (bdir / "LATEST_REPLY.md").read_text(encoding="utf-8"))

            # 5) w1 停止释放锁后，w2 自动接管为 leader
            w1.stop()
            deadline = time.time() + 3.0
            while time.time() < deadline and w2.public_status()["role"] != "leader":
                time.sleep(0.05)
            self.assertEqual(w2.public_status(client_is_local=True)["role"], "leader")

            # 6) 写入端符号链接目录逃逸防御：将目录换成软链时 _atomic_write_text 必须拒绝写入
            outside_dir = Path(self._tmp.name) / "outside_victim"
            outside_dir.mkdir(parents=True)
            sym_sub = bdir / "sym_escape"
            sym_sub.symlink_to(outside_dir)
            with self.assertRaises(OSError):
                w1._atomic_write_text(sym_sub / "pwn.json", "{}")
            self.assertFalse((outside_dir / "pwn.json").exists())
        finally:
            w1.stop()
            w2.stop()

    def test_bridge_v2_protocol_unification_fifo_queue_no_hardcoding_and_federation_origin(self) -> None:
        from core import gemini_channels

        # 1) 零硬编码个人路径：default_bridge_dir 必须为空，未选目录直接 start 必须返回 BRIDGE_DIR_REQUIRED
        self.assertEqual(ui_config.default_bridge_dir(), "")
        pub_def = ui_config.public_ai_access(ui_config.DEFAULT_CONFIG, client_is_local=True)
        self.assertFalse(pub_def["bridge_enabled"])
        self.assertEqual(pub_def["bridge_dir"], "")

        srv, admin_tok, svc = server.create_http_server(host="127.0.0.1", port=0, allow_lan=False)
        t_srv = threading.Thread(target=srv.serve_forever, daemon=True)
        t_srv.start()
        try:
            import http.client

            mp = srv.server_address[1]
            def mpost(path: str, payload: dict[str, Any]):
                c = http.client.HTTPConnection("127.0.0.1", mp, timeout=8)
                try:
                    c.request(
                        "POST",
                        path,
                        body=json.dumps(payload).encode("utf-8"),
                        headers={"Content-Type": "application/json", "X-AgyKeep-Token": admin_tok},
                    )
                    r = c.getresponse()
                    return r.status, json.loads(r.read().decode("utf-8", errors="replace"))
                finally:
                    c.close()

            st_m, _ = mpost("/api/config", {"ai_access": {"mode": "all_agent_bus", "external_allowed_projects": ["dir:/tmp/proj_alpha"]}})
            self.assertEqual(st_m, 200)
            st_req, body_req = mpost("/api/ai/bridge", {"action": "start"})
            self.assertEqual(st_req, 400, body_req)
            self.assertEqual(body_req.get("code"), "BRIDGE_DIR_REQUIRED")
        finally:
            srv.shutdown()
            srv.server_close()
            svc.shutdown_background_tasks()

        # 2) 双向 JSON 解析 + 统一响应字段 + 默认仅写 outbox/<req_id>.json + if_busy=queue 排队 & 硬红线拒排
        gw, sent = self._make_ext_gateway(allowed_projects=["dir:/tmp/proj_alpha"])
        # 先预授权免 confirm，方便直测队列与双格式
        cfg_cur = ui_config.load_ui_config()
        cfg_cur["ai_access"]["external_require_confirm"] = False
        ui_config.save_ui_config(cfg_cur)

        bdir = Path(self._tmp.name) / "v2-bridge" / ".bridge"
        w = gemini_channels.FolderBridgeWatcher(gw, settle_sec=0.05, reply_wait_sec=12.0)
        try:
            w.start(bdir)
            deadline = time.time() + 3.0
            while time.time() < deadline and w.public_status(client_is_local=True)["role"] != "leader":
                time.sleep(0.05)
            self.assertEqual(w.public_status(client_is_local=True)["role"], "leader")
            cs_doc = json.loads((bdir / ".consumer_status.json").read_text(encoding="utf-8"))
            self.assertEqual(cs_doc["schema"], "bridge.v2")
            self.assertEqual(cs_doc["consumer"], "shellkeep")

            # (a) Agux 风格 status / inspect / notify（不等待回复，唯一写 outbox/<id>.json）
            (bdir / "inbox" / "v2_status.json").write_text(json.dumps({"id": "v2_status", "action": "status"}), encoding="utf-8")
            (bdir / "inbox" / "v2_notify.json").write_text(
                json.dumps({"id": "v2_notify", "action": "notify", "target": "#K87", "body": "单向通知测试"}),
                encoding="utf-8",
            )
            # (b) 显式要求 reply_ext=".reply.json" 时按需镜像
            (bdir / "inbox" / "v2_mirror.json").write_text(
                json.dumps({"req_id": "v2_mirror", "action": "inspect", "target": "#K87", "reply_ext": ".reply.json"}),
                encoding="utf-8",
            )

            deadline = time.time() + 4.0
            while time.time() < deadline:
                if (
                    (bdir / "outbox" / "v2_status.json").exists()
                    and (bdir / "outbox" / "v2_notify.json").exists()
                    and (bdir / "outbox" / "v2_mirror.json").exists()
                    and (bdir / "outbox" / "v2_mirror.reply.json").exists()
                ):
                    n_doc = json.loads((bdir / "outbox" / "v2_notify.json").read_text(encoding="utf-8"))
                    if n_doc.get("status") == "delivered":
                        break
                time.sleep(0.05)

            st_doc = json.loads((bdir / "outbox" / "v2_status.json").read_text(encoding="utf-8"))
            self.assertEqual(st_doc["schema"], "bridge.v2")
            self.assertEqual(st_doc["id"], "v2_status")
            self.assertEqual(st_doc["req_id"], "v2_status")
            self.assertEqual(st_doc["consumer"], "shellkeep")
            self.assertFalse((bdir / "outbox" / "v2_status.reply.json").exists(), "默认绝不双写 .reply.json")
            self.assertTrue((bdir / "outbox" / "v2_mirror.reply.json").exists(), "显式 reply_ext 时才镜像")

            n_doc = json.loads((bdir / "outbox" / "v2_notify.json").read_text(encoding="utf-8"))
            self.assertTrue(n_doc["ok"])
            self.assertEqual(n_doc["status"], "delivered")
            self.assertEqual(len(sent), 1)

            # (c) if_busy=queue：目标先忙碌，进入 queued；随后转 idle 自动投递；未授权项目即刻拒排（防枚举返 NOT_FOUND）
            orig_deliver = gw._deliver_bus_doorbell_local
            busy_flag = {"busy": True}
            def _busy_then_ok_deliver(target_inst, doorbell):
                if busy_flag["busy"]:
                    return False, "mock", "TARGET_BUSY", "目标正在执行工具命令，请稍后再试。"
                return orig_deliver(target_inst, doorbell)
            gw._deliver_bus_doorbell_local = _busy_then_ok_deliver  # type: ignore[method-assign]
            try:
                (bdir / "inbox" / "v2_queue.json").write_text(
                    json.dumps({"id": "v2_queue", "action": "notify", "target": "#K87", "body": "排队消息", "if_busy": "queue", "wait_sec": 8}),
                    encoding="utf-8",
                )
                (bdir / "inbox" / "v2_deny.json").write_text(
                    json.dumps({"id": "v2_deny", "action": "consult", "target": "#K88", "body": "越权不许排队", "if_busy": "queue", "wait_sec": 8}),
                    encoding="utf-8",
                )
                # 未授权 #K88 必须立刻失败返回 EXTERNAL_PROJECT_NOT_ALLOWED，绝不排队
                deadline = time.time() + 3.0
                deny_doc: dict[str, Any] = {}
                while time.time() < deadline:
                    if (bdir / "outbox" / "v2_deny.json").exists():
                        deny_doc = json.loads((bdir / "outbox" / "v2_deny.json").read_text(encoding="utf-8"))
                        if deny_doc.get("status") == "failed":
                            break
                    time.sleep(0.05)
                self.assertEqual(deny_doc.get("code"), "EXTERNAL_PROJECT_NOT_ALLOWED", deny_doc)
                self.assertEqual(deny_doc.get("error_code"), "EXTERNAL_PROJECT_NOT_ALLOWED")

                # 等待 v2_queue 进入 queued 状态后释放忙碌
                deadline = time.time() + 3.0
                q_seen_queued = False
                while time.time() < deadline:
                    if (bdir / "outbox" / "v2_queue.json").exists():
                        q_doc = json.loads((bdir / "outbox" / "v2_queue.json").read_text(encoding="utf-8"))
                        if q_doc.get("status") == "queued":
                            q_seen_queued = True
                            break
                    time.sleep(0.05)
                self.assertTrue(q_seen_queued, "目标忙碌时 if_busy=queue 必须先写 status=queued")

                busy_flag["busy"] = False
                deadline = time.time() + 4.0
                q_delivered = False
                while time.time() < deadline:
                    q_doc = json.loads((bdir / "outbox" / "v2_queue.json").read_text(encoding="utf-8"))
                    if q_doc.get("status") == "delivered":
                        q_delivered = True
                        break
                    time.sleep(0.05)
                self.assertTrue(q_delivered, "目标转 idle 后排队消息必须自动投递成功")
            finally:
                gw._deliver_bus_doorbell_local = orig_deliver  # type: ignore[method-assign]

            # (d) 联邦入站携带 origin_kind="folder_bridge" 必须按外部桥接严格校验项目白名单（隐藏未授权 #K88 返回 NOT_FOUND）
            fed_denied = gw.handle_federated_bus_request(
                "send",
                {
                    "origin_kind": "folder_bridge",
                    "sender": {"project": "agux", "label": "Agux Bridge"},
                    "target": "#K88",
                    "text": "来自 Agux 桥接的越权测试",
                    "expect_reply": False,
                },
            )
            self.assertFalse(fed_denied.get("ok"))
            self.assertIn(fed_denied.get("code"), ("NOT_FOUND", "EXTERNAL_PROJECT_NOT_ALLOWED"))
        finally:
            w.stop()

    def test_bridge_pause_resume_preserves_inbox_wakes_heartbeat_and_path_dedup(self) -> None:
        from core import gemini_channels

        # 1) normalize_bridge_dir 单一真源防呆（父目录 / .bridge / .bridge/.bridge / .bridge/inbox / 根目录）
        self.assertEqual(ui_config.normalize_bridge_dir("/tmp/demo_share"), "/tmp/demo_share/.bridge")
        self.assertEqual(ui_config.normalize_bridge_dir("/tmp/demo_share/.bridge"), "/tmp/demo_share/.bridge")
        self.assertEqual(ui_config.normalize_bridge_dir("/tmp/demo_share/.bridge/.bridge/.bridge"), "/tmp/demo_share/.bridge")
        self.assertEqual(ui_config.normalize_bridge_dir("/tmp/demo_share/.bridge/inbox"), "/tmp/demo_share/.bridge")
        self.assertEqual(ui_config.normalize_bridge_dir("/"), "")
        self.assertEqual(ui_config.normalize_bridge_dir(""), "")

        # 2) 暂停 -> 丢积压请求进 inbox/ -> 恢复：2 秒内刷新心跳并消费积压请求，绝不永久判死
        gw, sent = self._make_ext_gateway(allowed_projects=["dir:/tmp/proj_alpha"])
        cfg_cur = ui_config.load_ui_config()
        cfg_cur["ai_access"]["external_require_confirm"] = False
        bdir = Path(self._tmp.name) / "pause-resume-e2e" / ".bridge"
        cfg_cur["ai_access"]["bridge_enabled"] = True
        cfg_cur["ai_access"]["bridge_dir"] = str(bdir)
        ui_config.save_ui_config(cfg_cur)

        svc = server.AgyKeepStateService()
        svc.ai_gateway = gw
        svc.folder_bridge = gemini_channels.FolderBridgeWatcher(gw, service=svc, settle_sec=0.05, reply_wait_sec=10.0)
        try:
            res_s = svc.folder_bridge.start(bdir)
            self.assertTrue(res_s["ok"], res_s)
            deadline = time.time() + 3.0
            while time.time() < deadline and svc.folder_bridge.public_status(client_is_local=True)["role"] != "leader":
                time.sleep(0.05)
            self.assertEqual(svc.folder_bridge.public_status(client_is_local=True)["role"], "leader")

            # (a) 点击「暂停」-> status.json 刷出 bus_halted=True
            svc.on_ai_bus_halt_changed(True, reason="test_pause")
            deadline = time.time() + 2.0
            halted_seen = False
            while time.time() < deadline:
                if (bdir / "status.json").exists():
                    sdoc = json.loads((bdir / "status.json").read_text(encoding="utf-8"))
                    if sdoc.get("bus_halted") is True:
                        halted_seen = True
                        break
                time.sleep(0.05)
            self.assertTrue(halted_seen, "暂停后 status.json 必须立即反映 bus_halted=True")
            paused_ts = float(json.loads((bdir / "status.json").read_text(encoding="utf-8")).get("updated_at") or 0.0)

            # (b) 暂停期间往 inbox/ 投递一条请求：必须原位保留、绝不吃掉判死
            backlog_file = bdir / "inbox" / "paused_backlog.json"
            backlog_file.write_text(
                json.dumps({"id": "paused_backlog", "action": "notify", "target": "#K87", "body": "暂停期间积压请求"}),
                encoding="utf-8",
            )
            time.sleep(0.45)
            self.assertTrue(backlog_file.exists(), "暂停期间 inbox/ 请求必须原位保留不得被误消费丢弃")
            self.assertFalse((bdir / "outbox" / "paused_backlog.json").exists())

            # (c) 点击「恢复」-> 2 秒内心跳恢复刷新且积压请求被自动消费写入 outbox/
            t_res = time.monotonic()
            svc.on_ai_bus_halt_changed(False, reason="test_resume")
            deadline = time.time() + 2.5
            out_ok = False
            while time.time() < deadline:
                out_p = bdir / "outbox" / "paused_backlog.json"
                if out_p.exists():
                    od = json.loads(out_p.read_text(encoding="utf-8"))
                    if od.get("ok") and od.get("status") == "delivered":
                        out_ok = True
                        break
                time.sleep(0.05)
            resume_elapsed = time.monotonic() - t_res
            self.assertTrue(out_ok, f"恢复后 2 秒内必须消费积压请求（elapsed={resume_elapsed:.2f}s）")
            self.assertLessEqual(resume_elapsed, 2.5)
            resumed_sdoc = json.loads((bdir / "status.json").read_text(encoding="utf-8"))
            self.assertFalse(resumed_sdoc.get("bus_halted"))
            self.assertGreaterEqual(float(resumed_sdoc.get("updated_at") or 0.0), paused_ts)

            # 3) 总状态单一真源聚合校验：mode=off 但已连 3 工具绝不误报笼统的「已关闭」
            ov_off_conn = svc.compute_ai_overall_state(
                cfg={"ai_access": {"mode": "off"}},
                clients_summary={"connected_count": 3, "installed_count": 5},
                bridge_status={"enabled": False, "role": "stopped", "error": ""},
                tunnel_status={"running": False, "pending_auth_requests": [], "error": ""},
                pending_confirms=[],
            )
            self.assertEqual(ov_off_conn["state"], "mode_off_connected")
            self.assertIn("权限未开", ov_off_conn["badge_label"])
            self.assertIn("3", ov_off_conn["badge_label"])

            # 4) 前端底部一级入口 + 5 独立平铺 Tab 契约校验（无折叠套娃）
            idx_html = (PROJECT_ROOT / "web" / "index.html").read_text(encoding="utf-8")
            for marker in ("id=\"navAiHubBtn\"", "id=\"view-ai-hub\"", "data-ai-tab=\"clients\"", "data-ai-tab=\"bridge\"", "data-ai-tab=\"permissions\"", "data-ai-tab=\"activity\"", "data-ai-tab=\"advanced\""):
                self.assertIn(marker, idx_html)
            self.assertNotIn("class=\"ai-adv-details\"", idx_html, "高级设置与全局规则已拆为独立 Tab，不得保留折叠套娃")
            self.assertNotIn("class=\"ai-ext-collapse", idx_html, "远程与桥接已拆为独立 Tab，不得保留底部折叠套娃")
        finally:
            svc.folder_bridge.stop()
            svc.shutdown_background_tasks()


    def test_unified_confirm_default_false_migration_and_unattended_passthrough(self) -> None:
        """单一确认开关默认 False、向后兼容迁移，以及本机/桥接/远程连接器免确认直通。"""
        from core import ai_gateway, gemini_channels

        # 1) normalize_ai_access 默认 False；新字段优先于旧 external_require_confirm；缺失新字段时兜底迁移
        d0 = ui_config.normalize_ai_access({})
        self.assertFalse(d0["require_first_send_confirm"])
        self.assertFalse(d0["external_require_confirm"])

        d1 = ui_config.normalize_ai_access({"require_first_send_confirm": False, "external_require_confirm": True})
        self.assertFalse(d1["require_first_send_confirm"])
        self.assertFalse(d1["external_require_confirm"])

        d2 = ui_config.normalize_ai_access({"require_first_send_confirm": True, "external_require_confirm": False})
        self.assertTrue(d2["require_first_send_confirm"])
        self.assertTrue(d2["external_require_confirm"])

        d3 = ui_config.normalize_ai_access({"external_require_confirm": True})
        self.assertTrue(d3["require_first_send_confirm"])
        self.assertTrue(d3["external_require_confirm"])

        # 2) 默认配置下，本机终端 / remote_oauth_mcp / folder_bridge 均无需确认直接投递
        gw, sent = self._make_ext_gateway(allowed_projects=["dir:/tmp/proj_alpha"])
        local_caller = {
            "known": True,
            "verified": True,
            "project": "proj_alpha",
            "project_key": "dir:/tmp/proj_alpha",
            "agent": "codex",
            "keep_id": "K99",
            "wrap_pid": 9999,
            "started_at_ms": 999,
            "wrap_id": "9999:999",
            "endpoint_id": "shellkeep:wrap:9999:999",
        }
        r_local = gw.ask_terminal(target="#K87", text="local hi", caller=local_caller, expect_reply=False, wait_sec=0)
        self.assertTrue(r_local["ok"], r_local)

        gem = ai_gateway.make_external_principal(
            kind="remote_oauth_mcp",
            principal_id="gem-zero",
            display_label="Gemini",
            transport="oauth_https",
            grant_id="g-zero",
        )
        r_remote = gw.ask_terminal(target="#K87", text="remote hi", caller=gem, expect_reply=False, wait_sec=0)
        self.assertTrue(r_remote["ok"], r_remote)

        bdir = Path(self._tmp.name) / "zero-confirm-bridge" / ".bridge"
        w = gemini_channels.FolderBridgeWatcher(gw, settle_sec=0.05, reply_wait_sec=1.0)
        self.assertTrue(w.start(bdir)["ok"])
        try:
            (bdir / "inbox" / "z1.json").write_text(
                json.dumps({"id": "z1", "action": "notify", "target": "#K87", "body": "bridge hi"}),
                encoding="utf-8",
            )
            deadline = time.time() + 3.0
            out_doc: dict[str, Any] = {}
            while time.time() < deadline:
                p = bdir / "outbox" / "z1.json"
                if p.exists():
                    out_doc = json.loads(p.read_text(encoding="utf-8"))
                    if out_doc.get("status") == "delivered":
                        break
                time.sleep(0.05)
            self.assertEqual(out_doc.get("status"), "delivered", out_doc)
            self.assertEqual(len(sent), 3)
        finally:
            w.stop()

    def test_confirm_timeout_120s_orphan_settlement_and_toggle_release(self) -> None:
        """CONFIRM_TTL_SEC=120s、超时自动结算 CONFIRM_TIMEOUT、启动孤儿结算，以及关开关立即放行待确认。"""
        from core import ai_gateway, server

        self.assertEqual(ai_gateway.CONFIRM_TTL_SEC, 120.0)
        gw, sent = self._make_ext_gateway(allowed_projects=["dir:/tmp/proj_alpha"], require_confirm=True)
        gem = ai_gateway.make_external_principal(
            kind="remote_oauth_mcp",
            principal_id="gem-ttl",
            display_label="Gemini",
            transport="oauth_https",
            grant_id="g-ttl",
        )
        fake_now = [1000.0]
        gw.mono = lambda: fake_now[0]  # type: ignore[method-assign]

        # 1) 120s 到期：sweep_confirms 原子结算为 failed / CONFIRM_TIMEOUT 并唤醒等待方
        held = gw.ask_terminal(target="#K87", text="需要确认的消息", caller=gem, wait_sec=0)
        self.assertEqual(held.get("code"), "CONFIRM_REQUIRED")
        msg_id = held["msg_id"]
        fake_now[0] = 1120.5
        settled = gw.sweep_confirms()
        self.assertGreaterEqual(settled, 1)
        rec = gw.bus.get_message(msg_id)
        self.assertEqual(rec["status"], "failed")
        self.assertEqual(rec["error_code"], "CONFIRM_TIMEOUT")

        # 2) 启动孤儿 held_confirm（无对应 _pending 确认单）：settle_orphan_holds / sweep_confirms 结算为 CONFIRM_TIMEOUT
        orphan = gw.bus.register_message(
            msg_id="m_orphan_test",
            thread_id="th_orphan",
            hop=1,
            max_hops=6,
            reply_to="",
            active_chain=[],
            sender={"endpoint_id": "ext:1", "project": "ext", "agent": "gemini", "keep_id": "EXT"},
            target={"endpoint_id": "shellkeep:wrap:9101:1000", "project": "proj_alpha", "agent": "agy", "keep_id": "K87"},
            body="orphan",
            expect_reply=True,
            status="held_confirm",
        )
        self.assertEqual(orphan["status"], "held_confirm")
        gw.sweep_confirms()
        rec_orphan = gw.bus.get_message(orphan["msg_id"])
        self.assertEqual(rec_orphan["status"], "failed")
        self.assertEqual(rec_orphan["error_code"], "CONFIRM_TIMEOUT")

        # 3) 将 require_first_send_confirm 从 True 切为 False 时，自动放行仍挂起的确认单
        held2 = gw.ask_terminal(target="#K87", text="关开关放行我", caller=gem, wait_sec=0)
        self.assertEqual(held2.get("code"), "CONFIRM_REQUIRED")
        svc = server.AgyKeepStateService()
        svc.ai_gateway = gw
        code_u, res_u = svc.update_config({"ai_access": {"require_first_send_confirm": False}})
        self.assertEqual(code_u, 200)
        self.assertGreaterEqual(int(res_u.get("released_confirms") or 0), 1)
        self.assertEqual(len(sent), 1)

    def test_late_reply_and_failed_settlement_async_overwrite_outbox_and_latest_reply_md(self) -> None:
        """超 initial wait_sec (REPLY_TIMEOUT) 后，迟到回复与失败结算异步覆写 outbox/<req_id>.json 与 LATEST_REPLY.md。"""
        from core import gemini_channels

        gw, _ = self._make_ext_gateway(allowed_projects=["dir:/tmp/proj_alpha"], require_confirm=False)
        bdir = Path(self._tmp.name) / "late-reply-bridge" / ".bridge"
        w = gemini_channels.FolderBridgeWatcher(gw, settle_sec=0.05, reply_wait_sec=0.15)
        self.assertTrue(w.start(bdir)["ok"])
        try:
            (bdir / "inbox" / "late_01.json").write_text(
                json.dumps({"id": "late_01", "action": "consult", "target": "#K87", "body": "请查日志", "wait_sec": 0.15}),
                encoding="utf-8",
            )
            out_file = bdir / "outbox" / "late_01.json"
            deadline = time.time() + 3.0
            first_doc: dict[str, Any] = {}
            while time.time() < deadline:
                if out_file.exists():
                    first_doc = json.loads(out_file.read_text(encoding="utf-8"))
                    if first_doc.get("msg_id") and first_doc.get("status") in ("waiting_reply", "timeout"):
                        break
                time.sleep(0.05)
            msg_id = str(first_doc.get("msg_id") or "")
            self.assertTrue(msg_id, first_doc)

            # 模拟超时后迟到回传
            target_ep = gw.bus._messages[msg_id]["target"]["endpoint_id"]
            rep = gw.bus.record_reply(
                msg_id,
                "迟到但完整的排查结论",
                caller={"known": True, "verified": True, "endpoint_id": target_ep},
                final=True,
            )
            self.assertTrue(rep["ok"], rep)

            deadline = time.time() + 3.0
            final_doc: dict[str, Any] = {}
            while time.time() < deadline:
                final_doc = json.loads(out_file.read_text(encoding="utf-8"))
                if final_doc.get("status") == "replied":
                    break
                time.sleep(0.05)
            self.assertEqual(final_doc.get("status"), "replied", final_doc)
            self.assertIn("迟到但完整的排查结论", final_doc.get("reply_text") or "")
            self.assertIn("迟到但完整的排查结论", (bdir / "LATEST_REPLY.md").read_text(encoding="utf-8"))
        finally:
            w.stop()

    def test_api_ai_master_and_co_enable_master_atomic_start_and_rollback(self) -> None:
        """POST /api/ai/master 记住 last_active_mode；bridge/tunnel 关总开关报 MODE_REQUIRED，co_enable_master 原子联动与失败回滚。"""
        import http.client
        from unittest import mock
        from core import gemini_channels, server

        httpd, token, svc = create_http_server(host="127.0.0.1", port=0, preferred_provider="native")
        svc.ai_gateway, _ = self._make_ext_gateway(allowed_projects=["dir:/tmp/proj_alpha"])
        svc.folder_bridge = gemini_channels.FolderBridgeWatcher(svc.ai_gateway, service=svc, settle_sec=0.05)
        port = httpd.server_address[1]
        t = threading.Thread(target=httpd.serve_forever, daemon=True)
        t.start()

        def post(path: str, body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=8)
            try:
                conn.request(
                    "POST",
                    path,
                    body=json.dumps(body).encode("utf-8"),
                    headers={"Content-Type": "application/json", "X-AgyKeep-Token": token},
                )
                resp = conn.getresponse()
                return resp.status, json.loads(resp.read().decode("utf-8"))
            finally:
                conn.close()

        try:
            # 1) 切到 same_project_send 后关闭总开关，再开启应恢复 same_project_send
            c1, r1 = post("/api/ai/master", {"enabled": True, "mode": "same_project_send"})
            self.assertEqual(c1, 200)
            self.assertEqual(r1["mode"], "same_project_send")

            c2, r2 = post("/api/ai/master", {"enabled": False})
            self.assertEqual(c2, 200)
            self.assertEqual(r2["mode"], "off")
            self.assertFalse(r2["master_enabled"])

            # 2) 总开关关闭时，bridge / tunnel 未带 co_enable_master 返回 400 MODE_REQUIRED
            bdir = str(Path(self._tmp.name) / "master-bridge" / ".bridge")
            cb, rb = post("/api/ai/bridge", {"action": "start", "bridge_dir": bdir})
            self.assertEqual((cb, rb.get("code")), (400, "MODE_REQUIRED"))
            ct, rt = post("/api/ai/tunnel", {"action": "start", "mode": "quick"})
            self.assertEqual((ct, rt.get("code")), (400, "MODE_REQUIRED"))

            # 3) co_enable_master=True 但子通道启动失败 -> 总开关与急停原子回滚
            with mock.patch.object(svc.gemini_tunnel, "start_tunnel", return_value={"ok": False, "code": "MOCK_TUNNEL_FAIL", "error": "boom"}):
                cf, rf = post("/api/ai/tunnel", {"action": "start", "mode": "quick", "co_enable_master": True})
            self.assertEqual((cf, rf.get("code")), (400, "MOCK_TUNNEL_FAIL"))
            self.assertEqual(ui_config.load_ui_config()["ai_access"]["mode"], "off")
            self.assertTrue(svc.ai_gateway.bus.is_halted())

            # 4) co_enable_master=True 且 bridge 启动成功 -> 原子开启总开关并恢复 last_active_mode
            cs, rs = post("/api/ai/bridge", {"action": "start", "bridge_dir": bdir, "co_enable_master": True})
            self.assertEqual(cs, 200, rs)
            self.assertEqual(ui_config.load_ui_config()["ai_access"]["mode"], "same_project_send")
            self.assertFalse(svc.ai_gateway.bus.is_halted())
            self.assertTrue(rs["bridge"]["alive"])

            # 5) 再调 /api/ai/master enabled=True (不带 mode) 也能正常保持/恢复
            post("/api/ai/master", {"enabled": False})
            c3, r3 = post("/api/ai/master", {"enabled": True})
            self.assertEqual(c3, 200)
            self.assertEqual(r3["mode"], "same_project_send")
            self.assertTrue(r3["master_enabled"])
        finally:
            svc.folder_bridge.stop()
            httpd.shutdown()
            httpd.server_close()

    def test_external_project_not_allowed_returns_blocked_project_and_hides_blocked_projects(self) -> None:
        """未放行外部项目返回 EXTERNAL_PROJECT_NOT_ALLOWED + blocked_project；主动屏蔽的项目仍返 NOT_FOUND 不泄露。"""
        from core import ai_gateway

        gw, _ = self._make_ext_gateway(allowed_projects=["dir:/tmp/proj_alpha"])
        gem = ai_gateway.make_external_principal(
            kind="remote_oauth_mcp",
            principal_id="gem-proj",
            display_label="Gemini",
            transport="oauth_https",
            grant_id="g-proj",
        )
        # 未放行 proj_danger -> 返回 EXTERNAL_PROJECT_NOT_ALLOWED + blocked_project + 已放行 candidates
        res = gw.ask_terminal(target="#K88", text="hi", caller=gem)
        self.assertFalse(res["ok"])
        self.assertEqual(res["code"], "EXTERNAL_PROJECT_NOT_ALLOWED")
        self.assertEqual(res.get("blocked_project"), "proj_danger")
        self.assertEqual([c["project"] for c in (res.get("candidates") or [])], ["proj_alpha"])

        # 将 proj_danger 加入 blocked_projects 后，绝不泄露项目名，仍返 NOT_FOUND
        ui_config.update_ui_config_atomic(lambda c: c["ai_access"].update({"blocked_projects": ["dir:/tmp/proj_danger"]}))
        res_blk = gw.ask_terminal(target="#K88", text="hi", caller=gem)
        self.assertFalse(res_blk["ok"])
        self.assertEqual(res_blk["code"], "NOT_FOUND")
        self.assertNotIn("proj_danger", json.dumps(res_blk, ensure_ascii=False))

    def test_if_busy_queue_recovers_from_transient_unknown_state(self) -> None:
        """if_busy='queue' 遇到刚结束一轮的短暂 UNKNOWN_STATE 时允许排队并在恢复 idle 后投递。"""
        gw, sent = self._make_ext_gateway(allowed_projects=["dir:/tmp/proj_alpha"])
        local_caller = {
            "known": True,
            "verified": True,
            "project": "proj_alpha",
            "project_key": "dir:/tmp/proj_alpha",
            "agent": "codex",
            "keep_id": "K99",
            "wrap_pid": 9999,
            "started_at_ms": 999,
            "wrap_id": "9999:999",
            "endpoint_id": "shellkeep:wrap:9999:999",
        }
        gw.activity_reader = lambda inst, cid: {"activity": "unknown", "idle_seconds": 1.0}  # type: ignore[method-assign]
        orig_deliver = gw._deliver_bus_doorbell_local
        attempts = {"n": 0}

        def _flaky_deliver(target_inst, doorbell):
            attempts["n"] += 1
            if attempts["n"] == 1:
                return False, "mock", "UNKNOWN_STATE", "提示符重绘中"
            return orig_deliver(target_inst, doorbell)

        gw._deliver_bus_doorbell_local = _flaky_deliver  # type: ignore[method-assign]
        res = gw.ask_terminal(
            target="#K87",
            text="排队恢复测试",
            caller=local_caller,
            if_busy="queue",
            expect_reply=False,
            wait_sec=4.0,
        )
        self.assertTrue(res["ok"], res)
        self.assertGreaterEqual(attempts["n"], 2)
        self.assertEqual(len(sent), 1)

    def test_gemini_app_bidirectional_ax_bridge_and_strict_gc(self) -> None:
        """复用本类 setUp 的 TemporaryDirectory，所有驱动调用和落盘都限定在临时目录。"""
        from unittest import mock
        from core import gemini_app_bridge, mcp_clients

        root = Path(self._tmp.name) / "state"
        self.assertEqual(engine.STATE_ROOT, root)
        for key in ("SHELLKEEP_STATE_DIR", "AGY_KEEP_STATE_DIR"):
            self.assertEqual(os.environ[key], str(root))

        driver = root / "fake-ax"
        expected = "0123456789abcdef" * 1024 + "中文末尾"
        (root / "answer").write_text(expected, encoding="utf-8")
        driver.write_text(f"#!{sys.executable}\n" + r"""
import json
from pathlib import Path
import sys

root = Path(__file__).parent
command = sys.argv[1]
args = json.load(sys.stdin)
cid = args.get("conv_id", "")
result = {"ok": True}
if command == "status":
    result.update(installed=True, running=True, ax_trusted=True, window_count=1,
                  window_ready=True, composer_ready=True)
elif command == "dispatch":
    new = args["action"] == "new"
    if new:
        cid = "sidebar.conversation." + args["prompt"]
    result.update(conv_id=cid, created_new=new, pre_sidebar_ids=["sidebar.conversation.private"],
                  focus_preserved=True, clipboard_preserved=True, prompt_matched=True)
elif command == "poll_reply":
    answer = (root / "answer").read_text(encoding="utf-8") if args["prompt_prefix"] == "long" else "已回复"
    result.update(conv_id=cid, has_new_turn=True, turn_count=2, generating=False,
                  prompt_matched=True, reply_text=answer)
elif command == "delete":
    ids = args["conv_ids"]
    result.update(deleted=[item for item in ids if not item.endswith(".missing")],
                  skipped=[{"conv_id": item, "reason": "missing"} for item in ids if item.endswith(".missing")])
else:
    raise ValueError(command)
with (root / "calls").open("a", encoding="utf-8") as log:
    log.write(json.dumps([command, args.get("action"), cid, args.get("conv_ids")]) + "\n")
json.dump(result, sys.stdout)
""", encoding="utf-8")
        driver.chmod(0o700)

        def calls(command):
            rows = (root / "calls").read_text(encoding="utf-8").splitlines()
            return [row[1:] for row in map(json.loads, rows) if row[0] == command]

        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.dict(os.environ, {"SHELLKEEP_GEMINI_AX_BIN": str(driver)}))
            self.assertEqual(gemini_app_bridge.find_driver(), driver)
            stack.enter_context(mock.patch.object(gemini_app_bridge, "_find_app", return_value=("", "")))
            stack.enter_context(mock.patch.object(mcp_clients, "gemini_handshake_active", return_value=False))
            gateway, _ = self._make_ext_gateway()
            gateway.pid_alive = lambda pid: pid in (9101, 9102, 9201, 9202)
            bridge = gateway.get_gemini_app_bridge()
            stack.callback(bridge.shutdown)
            bridge.poll_interval = 0.01
            instances = gateway.snapshot_terminals()
            caller = gateway.resolve_caller_identity(caller_pid=9102, instances=instances)
            listed = gateway.list_terminals(caller, scope="all", instances=instances)
            self.assertEqual([t["keep_id"] for t in listed["terminals"] if t["keep_id"] == "G1"], ["G1"])
            for alias in ("#G1", "gemini.app"):
                resolved = gateway.resolve_target(locator=alias, caller=caller, instances=instances)
                self.assertTrue(resolved["ok"], resolved)
                self.assertEqual(resolved["target"]["keep_id"], "G1")

            def ask(prompt, conv_id="", *, direct=False):
                before = len(calls("poll_reply"))
                action = "followup" if conv_id else "new"
                options = dict(text=prompt, caller=caller, wait_sec=8, conv_id=conv_id, conv_action=action)
                result = gateway.ask_gemini_app(**options) if direct else gateway.ask_terminal(target="#G1", **options)
                self.assertTrue(result["ok"] and result.get("replied"), result)
                expected_id = conv_id or "sidebar.conversation." + prompt
                self.assertEqual(result["conv_id"], expected_id)
                self.assertEqual(calls("dispatch")[-1][:2], [action, expected_id])
                self.assertEqual(calls("poll_reply")[before:], [[None, expected_id, None]] * 3)
                return result

            first = ask("long", direct=True)
            msg_id = first["msg_id"]
            saved = Path(gateway.bus.get_message(msg_id)["full_text_path"])
            self.assertTrue(saved.resolve().is_relative_to(root.resolve()))
            self.assertEqual(saved.read_bytes(), expected.encode("utf-8"))
            pages = []
            for offset in range(0, len(expected), 1023):
                page = gateway.read_message(msg_id, caller=caller, offset=offset, limit=1023)
                self.assertTrue(page["ok"], page)
                self.assertEqual(page["reply_offset"], offset)
                self.assertEqual(page["reply_total_chars"], len(expected))
                self.assertEqual(page.get("reply_next_offset"), offset + 1023 if offset + 1023 < len(expected) else None)
                pages.append(page["reply_text"])
            self.assertEqual("".join(pages), expected)
            self.assertEqual(ask("again", first["conv_id"])["reply_text"], "已回复")
            missing = ask("missing")["conv_id"]
            private = "sidebar.conversation.private"
            ask("private-followup", private, direct=True)

            gc = bridge.gc_conversations
            preview = gc(dry_run=True, keep_recent=0)
            self.assertCountEqual(preview["candidates"], [first["conv_id"], missing])
            # 保留数为零且仍有可删会话，才能发现空列表意外退化成全量清理。
            for ids in ([], [private]):
                self.assertEqual(gc(dry_run=False, keep_recent=0, conv_ids=ids)["deleted"], [])
                self.assertEqual(calls("delete"), [])
            cleaned = gc(dry_run=False, conv_ids=preview["candidates"])
            self.assertTrue(cleaned["ok"], cleaned)
            self.assertEqual(cleaned["deleted"], [first["conv_id"]])
            self.assertEqual(cleaned["missing"], [missing])
            self.assertCountEqual([cid for _, _, batch in calls("delete") for cid in batch], preview["candidates"])
            self.assertEqual(gc(dry_run=True, keep_recent=0)["candidates"], [])

    def test_claude_and_codex_hot_switch_without_terminal_exit_or_unmanaged_block(self) -> None:
        """实证验证 Claude / Codex 免退出无缝热切（DummyProvider 模拟，零触碰真实账号与真实终端）：
        1) agy 保持 hot_switch_without_restart=False；claude / codex 为 True 并通过 /api/status meta 透出；
        2) 即使同时存在受管 *-wrap 实例与未纳管原生窗口，claude / codex 手动切号、自动切号与 CLI --agent 切号均直接 200 热切完成，
           绝不返回 409 野生拦截，也绝不调用 pause_all_instances / wake_all_instances 退出终端；
        3) NativeProvider 读写 Claude Keychain 时优先定位当前系统用户（-a $USER），不被残留的 acct='unknown' 旧条目误导。
        """
        from unittest import mock
        import agy_keep as entry_mod
        from core import adapters, config as ui_config, engine, server
        from core.providers import native as native_mod

        self.assertFalse(adapters.get_adapter("agy").hot_switch_without_restart)
        self.assertTrue(adapters.get_adapter("claude").hot_switch_without_restart)
        self.assertTrue(adapters.get_adapter("codex").hot_switch_without_restart)
        self.assertTrue(adapters.get_adapter("claude").to_meta_dict().get("hot_switch_without_restart"))
        self.assertTrue(adapters.get_adapter("codex").to_meta_dict().get("hot_switch_without_restart"))

        now_iso = "2026-12-30T08:00:00Z"
        switched_calls: list[tuple[str, str]] = []

        class DummyHotSwitchProvider:
            name = "magpie"
            display_name = "DummyMagpie"
            supports_direct_switch = True
            supports_multi_quota = True

            def list_accounts(self, agent: str = "agy", **_kw: Any) -> list[dict[str, Any]]:
                return [
                    {"user": f"low@{agent}.test", "cli_agent": agent, "active": True, "on": True,
                     "quota_read_at": now_iso, "windows": [{"name": "5h", "remaining": 2}]},
                    {"user": f"pro@{agent}.test", "cli_agent": agent, "active": False, "on": True,
                     "quota_read_at": now_iso, "windows": [{"name": "5h", "remaining": 95}]},
                ]

            def get_active_account(self, agent: str = "agy") -> str | None:
                return f"low@{agent}.test"

            def switch_account(self, target: str, agent: str = "agy", **_kw: Any) -> tuple[bool, str]:
                switched_calls.append((agent, target))
                return True, f"switched {agent} -> {target}"

        svc = server.AgyKeepStateService(preferred_provider="magpie")
        svc._resolve_provider = lambda _c: DummyHotSwitchProvider()

        fake_pause = mock.MagicMock(side_effect=AssertionError("hot-switch agent must NEVER call pause_all_instances"))
        fake_wake = mock.MagicMock(side_effect=AssertionError("hot-switch agent must NEVER call wake_all_instances"))

        for hot_ag in ("claude", "codex"):
            fake_insts = [{"wrap_pid": 81001, "child_pid": 81002, "agent": hot_ag, "state": "running", "cwd": "/tmp/p1", "tty": "ttys010"}]
            fake_unm = [{"pid": 82001, "agent": hot_ag, "project": "agux-proj", "tty": "ttys011"}]
            with (
                mock.patch.object(engine, "load_live_instances", return_value=fake_insts),
                mock.patch.object(engine, "get_unmanaged_processes", return_value=fake_unm),
                mock.patch.object(engine, "pause_all_instances", fake_pause),
                mock.patch.object(engine, "wake_all_instances", fake_wake),
            ):
                code, body = svc.switch_account(target=f"pro@{hot_ag}.test", auto_best=False, agent=hot_ag, progress_id=f"p_{hot_ag}")
            self.assertEqual(code, 200, body)
            self.assertTrue(body.get("ok"))
            self.assertTrue(body.get("hot_switched"))
            self.assertEqual(len(body.get("steps") or []), 4)
            self.assertIn("无需退出重启", body.get("message") or "")

            # 自动切号在存在未纳管窗口时同样不拦截、直接热切
            cfg = ui_config.load_ui_config()
            cfg["switch_policy"]["auto_switch_enabled"] = True
            cfg["switch_policy"]["low_quota_threshold"] = 5
            cfg["switch_policy"]["auto_switch_cooldown_sec"] = 300
            ui_config.save_ui_config(cfg)
            svc._last_auto_switch_at.clear()
            svc._cached_unmanaged = list(fake_unm)
            acc_map = {k: (DummyHotSwitchProvider().list_accounts(k) if k == hot_ag else []) for k in ("agy", "claude", "codex", "copilot", "kimi", "deepseek")}
            with (
                mock.patch.object(engine, "load_live_instances", return_value=fake_insts),
                mock.patch.object(engine, "get_unmanaged_processes", return_value=fake_unm),
                mock.patch.object(engine, "pause_all_instances", fake_pause),
                mock.patch.object(engine, "wake_all_instances", fake_wake),
            ):
                auto_res = svc._maybe_auto_switch(acc_map, {}, cfg, async_run=False)
            self.assertEqual(auto_res, [(hot_ag, f"pro@{hot_ag}.test")])

            # CLI `shellkeep --agent <claude|codex> <target>` 同样零暂停热切
            with (
                mock.patch("core.providers.get_provider", return_value=DummyHotSwitchProvider()),
                mock.patch.object(engine, "load_live_instances", return_value=fake_insts),
                mock.patch.object(engine, "pause_all_instances", fake_pause),
                mock.patch.object(engine, "wake_all_instances", fake_wake),
            ):
                rc_cli = entry_mod.run_keep(["--agent", hot_ag, f"pro@{hot_ag}.test"])
            self.assertEqual(rc_cli, 0)
            self.assertEqual(engine.read_switch_state(hot_ag).get("state"), "idle")

        # CLI 非法 `--agent` 参数必须直接报错退出（返回码 2），绝不能静默回退到 agy 误暂停受管终端
        with mock.patch.object(engine, "pause_all_instances", fake_pause):
            self.assertEqual(entry_mod.run_keep(["--agent", "claudee_typo", "x@y.com"]), 2)
            self.assertEqual(entry_mod.run_keep(["--agent"]), 2)

        self.assertEqual(fake_pause.call_count, 0)
        self.assertEqual(fake_wake.call_count, 0)

        # NativeProvider Claude Keychain 优先级：并存 stale unknown 与当前 $USER 时必须命中并写回当前 $USER
        kc_store = {
            ("Claude Code-credentials", "unknown"): '{"claudeAiOauth":{"accessToken":"stale_dec16"},"mcpOAuth":{"s1":"old"}}',
            ("Claude Code-credentials", "realuser"): '{"claudeAiOauth":{"accessToken":"live_cur"},"mcpOAuth":{"keep_me":"yes"}}',
        }
        writes: list[tuple[str, str, str]] = []

        def _fake_status(svc_name: str, acct: str = "") -> tuple[str, str]:
            if acct:
                return ("found", acct) if (svc_name, acct) in kc_store else ("not_found", "")
            return ("found", "unknown")

        def _fake_read(svc_name: str, acct: str = "") -> tuple[bool, str]:
            key = (svc_name, acct or "unknown")
            return (True, kc_store[key]) if key in kc_store else (False, "not found")

        def _fake_write(svc_name: str, acct: str, val: str) -> tuple[bool, str]:
            writes.append((svc_name, acct, val))
            kc_store[(svc_name, acct)] = val
            return True, "ok"

        with (
            mock.patch.dict(os.environ, {"USER": "realuser"}, clear=False),
            mock.patch.object(native_mod, "_find_keychain_item_status", side_effect=_fake_status),
            mock.patch.object(native_mod, "_read_keychain_secret", side_effect=_fake_read),
            mock.patch.object(native_mod, "_write_keychain_secret", side_effect=_fake_write),
        ):
            r_ok, r_raw = native_mod._read_live_credential("claude")
            self.assertTrue(r_ok)
            self.assertIn("live_cur", r_raw)
            w_ok, _ = native_mod._write_live_credential("claude", '{"claudeAiOauth":{"accessToken":"new_hot_tok"}}')
            self.assertTrue(w_ok)

        self.assertEqual(len(writes), 1)
        self.assertEqual(writes[0][1], "realuser")
        written_doc = json.loads(writes[0][2])
        self.assertEqual(written_doc["claudeAiOauth"]["accessToken"], "new_hot_tok")
        self.assertEqual(written_doc["mcpOAuth"]["keep_me"], "yes")

    def test_project_drift_osc7_subtitle_sync_and_placeholder_stripping(self) -> None:
        """实证回归测试：
        1) OSC 7 + OSC 0 联合输出确保 iGhostVT / Terminal 标签目录副标题与项目主标题严格同步；
        2) `--conversation {id}` 等模板占位符被剥离且绝不当成真实会话 ID；
        3) 跨目录启动（如在 comparemark 旧标签按 Cmd+T 启动却全程开发 markstackai）自动无感修正为 markstackai，
           而启动目录仍有任意 1 次命中的正常会话（如 shellkeep 排查其他仓库）100% 保持原项目不误漂移；
        4) 外层同名包装目录（comparemark/comparemark）自动归一到同一 project_key，且 POST /api/terminal/project 支持在线无感改绑。
        """
        from unittest import mock
        from core import adapters, engine, server

        # 1) OSC 7 + OSC 0 格式校验
        osc_seq = engine.format_osc_title_and_cwd("markstackai · AGY · #K115", "/Users/demo/Ai/Projects/markstackai")
        self.assertIn("\033]7;file://", osc_seq)
        self.assertIn("/Users/demo/Ai/Projects/markstackai\007", osc_seq)
        self.assertTrue(osc_seq.endswith("\033]0;markstackai · AGY · #K115\007"))

        # 2) `{id}` 占位符拦截与剥离
        self.assertIsNone(engine.extract_conversation_id_from_argv(["--conversation", "{id}", "--dangerously-skip-permissions"]))
        self.assertIsNone(adapters.get_adapter("agy").extract_cid_from_argv(["--conversation", "{id}"]))
        self.assertIsNone(adapters.get_adapter("claude").extract_cid_from_argv(["--resume", "{id}"]))
        self.assertEqual(
            engine.strip_placeholder_conversation_args(["--conversation", "{id}", "--dangerously-skip-permissions"]),
            ["--dangerously-skip-permissions"],
        )

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            # 3) 外层同名包装目录 comparemark vs comparemark/comparemark 归一
            outer_cm = tmp / "Projects" / "comparemark"
            inner_cm = outer_cm / "comparemark"
            inner_cm.mkdir(parents=True)
            (inner_cm / "AGENTS.md").write_text("# CompareMark\n", encoding="utf-8")
            mark_dir = tmp / "Projects" / "markstackai"
            mark_dir.mkdir(parents=True)
            (mark_dir / "AGENTS.md").write_text("# MarkStackAI\n", encoding="utf-8")

            p_outer = engine.normalize_project_identity(str(outer_cm), allow_fs=True, ttl_sec=0)
            p_inner = engine.normalize_project_identity(str(inner_cm), allow_fs=True, ttl_sec=0)
            self.assertEqual(p_outer["project_key"], p_inner["project_key"])
            self.assertEqual(p_outer["project_display"], "comparemark")

            # 4) 跨目录会话偏移检测：启动于 comparemark，但日志 100% 操作 markstackai（>=8 次，comparemark 0 次）-> 自动修正为 markstackai
            fake_agy_home = tmp / "agy_home"
            cid_drifted = "c47535c9-52b2-4170-b806-d4de778ef7d4"
            cid_steady = "7ef0fac4-d465-4e60-acee-c72c6172c527"
            tf_drift = fake_agy_home / "brain" / cid_drifted / ".system_generated" / "logs" / "transcript.jsonl"
            tf_steady = fake_agy_home / "brain" / cid_steady / ".system_generated" / "logs" / "transcript.jsonl"
            tf_drift.parent.mkdir(parents=True)
            tf_steady.parent.mkdir(parents=True)

            sk_dir = tmp / "Projects" / "shellkeep"
            sk_dir.mkdir(parents=True)
            (sk_dir / "AGENTS.md").write_text("# ShellKeep\n", encoding="utf-8")
            fake_mark_path = os.path.realpath(str(mark_dir))
            fake_cm_path = os.path.realpath(str(outer_cm))
            fake_sk_path = os.path.realpath(str(sk_dir))
            tf_drift.write_text(
                "\n".join([f'{{"path":"{fake_mark_path}/web/src/file{i}.ts"}}' for i in range(12)]),
                encoding="utf-8",
            )
            # 正常会话：虽提及 markstackai 12 次，但自身启动目录 shellkeep 有 1 次命中 -> 绝不误漂移！
            tf_steady.write_text(
                "\n".join(
                    [f'{{"path":"{fake_mark_path}/web/src/file{i}.ts"}}' for i in range(12)]
                    + [f'{{"path":"{fake_sk_path}/core/engine.py"}}']
                ),
                encoding="utf-8",
            )

            with mock.patch.object(engine, "AGY_CLI_HOME", fake_agy_home):
                engine.clear_active_project_drift_cache()
                inst_drift = {
                    "agent": "agy",
                    "cwd": fake_cm_path,
                    "project_display": "comparemark",
                    "project_key": "deadbeef:comparemark",
                    "last_conversation_id": cid_drifted,
                }
                engine._apply_effective_instance_project(inst_drift)
                self.assertEqual(inst_drift["project_display"], "markstackai")
                self.assertEqual(inst_drift["cwd"], fake_mark_path)
                self.assertEqual(inst_drift["startup_cwd"], fake_cm_path)
                self.assertTrue(inst_drift.get("project_inferred"))

                inst_steady = {
                    "agent": "agy",
                    "cwd": fake_sk_path,
                    "project_display": "shellkeep",
                    "project_key": "cafebabe:shellkeep",
                    "last_conversation_id": cid_steady,
                }
                engine._apply_effective_instance_project(inst_steady)
                self.assertEqual(inst_steady["project_display"], "shellkeep")
                self.assertEqual(inst_steady["cwd"], fake_sk_path)
                self.assertFalse(inst_steady.get("project_inferred", False))

                # 5) POST /api/terminal/project 在线无感手动改绑立即覆盖，清空后恢复自动识别
                svc = server.AgyKeepStateService(preferred_provider="native")
                code_set, body_set = svc.set_terminal_project({
                    "conversation_id": cid_steady,
                    "project_cwd": str(mark_dir),
                })
                self.assertEqual(code_set, 200, body_set)
                self.assertEqual(body_set.get("project_display"), "markstackai")
                engine._apply_effective_instance_project(inst_steady)
                self.assertEqual(inst_steady["project_display"], "markstackai")
                self.assertTrue(inst_steady.get("project_overridden"))

    def test_virtual_terminal_screen_2d_and_prompt_classifier_and_host_rescue(self) -> None:
        from unittest import mock
        from core import ai_gateway, pty_bus

        # 1) 61 行 × 145 列大窗口重绘（精确复现 K135 场景：Generating + esc to cancel 被 CSI F / CSI H / CSI X 擦除后绝无残留）
        vt = pty_bus.VirtualTerminalScreen(rows=61, cols=145)
        border_full = "─" * 145
        vt.feed(
            (
                f"\x1b[56;1H已完成分析并输出结论。\r\n"
                f"\x1b[57;1H⣷ Generating...\r\n"
                f"\x1b[58;1H{border_full}\r\n"
                f"\x1b[59;1H>\r\n"
                f"\x1b[60;1H{'─' * 134} ctx 69% ──\r\n"
                f"\x1b[61;1Hesc to cancel{' ' * 90}auto · Gemini Neon · high · ▃ 36%(5d)"
            ).encode("utf-8")
        )
        # 运行中：含 esc to cancel 绝不能误判 IDLE
        self.assertEqual(ai_gateway.classify_prompt_screen(vt.snapshot(24), "agy"), "UNKNOWN_STATE")

        # 回合结束：用 CSI F + CSI 2K 擦除 Generating...，CSI X + 重写更新 ctx 70% 与 ? for shortcuts
        vt.feed(
            (
                f"\x1b[61;1H\x1b[2K? for shortcuts{' ' * 88}auto · Gemini Neon · high · ▃ 36%(5d)"
                f"\x1b[60;136H\x1b[10Xctx 70% ──"
                f"\x1b[58;1H\x1b[1F\x1b[2K"
            ).encode("utf-8")
        )
        snap_idle = vt.snapshot(24)
        self.assertNotIn("Generating", snap_idle)
        self.assertNotIn("esc to cancel", snap_idle)
        self.assertIn("ctx 70%", snap_idle)
        self.assertEqual(ai_gateway.classify_prompt_screen(snap_idle, "agy"), "IDLE")

        # 2) 3 字节字符集转义 ESC ( B / ESC ) 0 绝不能把 B/0 漏写到输入框（精确复现 K132 假 USER_TYPING）
        vt_c = pty_bus.VirtualTerminalScreen(rows=55, cols=174)
        vt_c.feed(b"\x1b[?1049h\x1b[50;1H" + ("─" * 174).encode("utf-8"))
        vt_c.feed(b"\x1b[51;1H\xe2\x9d\xaf\xc2\xa0\x1b(B\x1b)0")
        vt_c.feed(b"\x1b[52;1H" + ("─" * 174).encode("utf-8"))
        vt_c.feed("\x1b[53;1H  🤖 Opus 5.6 | 💰 $0.00 session / $12.00 today | 🧠 0 (16%)".encode("utf-8"))
        vt_c.feed("\x1b[54;1H  ⏵⏵ auto mode on (shift+tab to cycle)".encode("utf-8"))
        snap_c = vt_c.snapshot(24)
        self.assertNotIn("❯\xa0B", snap_c)
        self.assertEqual(ai_gateway.classify_prompt_screen(snap_c, "claude"), "IDLE")
        # 退出备用屏幕恢复主屏幕且保留原始主屏幕内容
        vt_c.feed(b"\x1b[?1049l")
        self.assertNotIn("Opus 5.6", vt_c.snapshot(24))

        # 3) 延迟换行（xenl）+ 宽字符 + REP(CSI b) + resize 同步验证
        vt_w = pty_bus.VirtualTerminalScreen(rows=10, cols=20)
        vt_w.feed(b"\x1b[1;1H-\x1b[19b\r\n> \r\n")
        self.assertEqual(vt_w.snapshot(10).splitlines(), ["-" * 20, ">"])
        vt_w.resize(61, 145)
        self.assertEqual((vt_w.rows, vt_w.cols), (61, 145))

        # 3b) K132 交叉复审回归：CSI L / CSI M 光标列归左边界 + 超长/分片 OSC 52 / DCS / APC 流式丢弃零漏字
        vt_il = pty_bus.VirtualTerminalScreen(rows=5, cols=20)
        vt_il.feed(b"abc\x1b[Lx")
        self.assertEqual(vt_il.snapshot(5), "x\nabc")

        vt_dl = pty_bus.VirtualTerminalScreen(rows=5, cols=20)
        vt_dl.feed(b"abc\r\ndef\x1b[A\x1b[Mx")
        self.assertEqual(vt_dl.snapshot(5), "xef")

        vt_osc = pty_bus.VirtualTerminalScreen(rows=5, cols=40)
        vt_osc.feed(b">\r\n")
        vt_osc.feed(b"\x1b]52;c;" + b"A" * 1500)
        vt_osc.feed(b"B" * 1500 + b"\x07")
        self.assertEqual(vt_osc.snapshot(5), ">")

        vt_apc = pty_bus.VirtualTerminalScreen(rows=5, cols=40)
        vt_apc.feed(b"\x1b_G" + b"C" * 1500 + b"\x1b")
        vt_apc.feed(b"\\>")
        self.assertEqual(vt_apc.snapshot(5), ">")

        vt_dcs = pty_bus.VirtualTerminalScreen(rows=5, cols=40)
        vt_dcs.feed(b"\x1bP1$r" + b"D" * 2048)
        vt_dcs.feed(b"E" * 2048 + b"\x1b\\OK")
        self.assertEqual(vt_dcs.snapshot(5), "OK")

        # 4) 分类器全量边界回归：ctx 100% 单破折号、AGY 后台任务托盘、esc to cancel 硬拦、Claude 后台 shell 底栏
        cl = ai_gateway.classify_prompt_screen
        self.assertEqual(
            cl(
                "────────────\n>\n────────────── ctx 100% ─\n? for shortcuts   auto · Gemini Neon · high · ▄ 43%(5d)\n",
                "agy",
            ),
            "IDLE",
        )
        self.assertEqual(
            cl(
                "任务已派发。\n────────────\n>\n────────────\n  ● [23:11:03] cd /tmp && claude -p ...\n────────────\n? for shortcuts   auto · Gemini Neon · high · ▃ 37%(5d) · 1 task(s)\n",
                "agy",
            ),
            "IDLE",
        )
        self.assertEqual(
            cl(
                "────────────\n>\n────────────\n  ● Agent(self: Verifier) · Gemini Carbon Waiting for 1 background task · 17m38s\n────────────\n? for shortcuts   auto · Gemini Carbon · high · ▄ 49%(4h) · 1 subagent\n",
                "agy",
            ),
            "IDLE",
        )
        self.assertEqual(
            cl(
                "⢿ Running command...\n────────────\n>\n────────────\nesc to cancel     auto · Gemini Neon · high · ▃ 36%(5d)\n",
                "agy",
            ),
            "UNKNOWN_STATE",
        )
        self.assertEqual(
            cl(
                "✻ Cogitated for 42s\n\n❯\xa0\n\n  · 1 shell · ↓ to manage\n",
                "claude",
            ),
            "IDLE",
        )
        self.assertEqual(
            cl(
                "❯\xa0\n  Working... (esc to interrupt)\n",
                "claude",
            ),
            "UNKNOWN_STATE",
        )

        # 5) 存量老 wrap（vt_version=1）在同目录多窗口 iGhostVT（exact=False）下的只读内容指纹交叉核验
        target_inst = {
            "app": "ighostvt",
            "tty": "/dev/ttys040",
            "cwd": "/tmp/demo_proj",
            "project_root": "/tmp/demo_proj",
            "agent": "agy",
        }
        stale_pty = (
            "已完成 1B 窗口会话与 3B 状态推送全部两项核心修复并通过隔离测试。\n"
            "完整报告写入 /tmp/demo_proj/perf-baseline/10-write-fix-d-result.md。\n"
            "⣷ Generating...\n"
            ">\n"
            "──────────── ct70%9% ──\n"
            "esc to cancel   auto · Gemini Neon · high · ▃ 36%(5d)\n"
        )
        fake_scan = {
            "rows": [
                ("226", "Python", "/tmp/demo_proj", "attached"),
                ("227", "Python", "/tmp/demo_proj", "attached"),
            ],
            "details": {
                "/dev/ttys040": {"sid": "226", "state": "attached", "exact": False, "reason": "same_cwd_order", "pid": 111},
            },
        }
        clean_226 = (
            "已完成 1B 窗口会话与 3B 状态推送全部两项核心修复并通过隔离测试。\n"
            "完整报告写入 /tmp/demo_proj/perf-baseline/10-write-fix-d-result.md。\n"
            "────────────\n>\n──────────── ctx 70% ──\n? for shortcuts   auto · Gemini Neon · high · ▃ 36%(5d)\n"
        )
        other_227 = "另一个完全不相关窗口的输出内容。\n────────────\n>\n────────────\n? for shortcuts\n"

        def _fake_cap(app, tty_path, *, ighostvt_cli=None, ighostvt_sid="", tmux_pane="", full=False):
            if ighostvt_sid == "226":
                return clean_226, ""
            if ighostvt_sid == "227":
                return other_227, ""
            return None, "missing"

        with mock.patch.object(engine, "resolve_ighostvt_cli_bin", return_value="/fake/ighostvt-cli"), \
             mock.patch.object(engine, "resolve_ighostvt_sid_details", return_value=fake_scan), \
             mock.patch.object(pty_bus, "host_capture_screen", side_effect=_fake_cap):
            rescued = ai_gateway._capture_verified_host_screen_for_pty(
                target_inst,
                stale_pty,
                sid_details_loader=lambda: fake_scan["details"],
            )
            self.assertIsNotNone(rescued)
            self.assertEqual(cl(rescued or "", "agy"), "IDLE")

        # 两个同目录窗口内容打平 -> 严格 fail-closed 返回 None，绝不瞎猜
        def _fake_cap_tie(app, tty_path, *, ighostvt_cli=None, ighostvt_sid="", tmux_pane="", full=False):
            return clean_226, ""

        with mock.patch.object(engine, "resolve_ighostvt_cli_bin", return_value="/fake/ighostvt-cli"), \
             mock.patch.object(engine, "resolve_ighostvt_sid_details", return_value=fake_scan), \
             mock.patch.object(pty_bus, "host_capture_screen", side_effect=_fake_cap_tie):
            self.assertIsNone(
                ai_gateway._capture_verified_host_screen_for_pty(
                    target_inst,
                    stale_pty,
                    sid_details_loader=lambda: fake_scan["details"],
                )
            )

        # 6) K132 实机复审回归：_probe_screen_verdict_nonintrusive 在内层 WrapPtyBus 已确认 is_agent_foreground=True 时，
        #    不得再用外层 TTY（前台是 Python wrap）调 verify_tty_agent_foreground 拦掉宿主只读交叉核验；
        #    无内层 PTY 的老会话仍必须保留外层 verify_tty_agent_foreground 门禁。
        probe_inst = {
            **target_inst,
            "wrap_pid": 78112,
            "child_pid": 78199,
            "pty_bus_socket": "/tmp/sk-test/w_78112.sock",
            "activity": "unknown",
            "activity_signal": "probe_test_pty_fg",
            "state": "running",
            "turn_finished": None,
        }
        fake_insp_legacy = {
            "ok": True,
            "vt_version": 1,
            "paused": False,
            "is_agent_foreground": True,
            "screen": stale_pty,
        }
        with ai_gateway._SCREEN_RECONCILE_LOCK:
            ai_gateway._SCREEN_RECONCILE_CACHE.clear()
        with mock.patch.object(pty_bus, "call_wrap_pty_bus", return_value=fake_insp_legacy), \
             mock.patch.object(pty_bus, "verify_tty_agent_foreground", return_value=(False, "outer foreground is Python")) as m_fg, \
             mock.patch.object(engine, "resolve_ighostvt_cli_bin", return_value="/fake/ighostvt-cli"), \
             mock.patch.object(engine, "resolve_ighostvt_sid_details", return_value=fake_scan), \
             mock.patch.object(pty_bus, "host_capture_screen", side_effect=_fake_cap):
            verdict_reconcile = ai_gateway._probe_screen_verdict_nonintrusive(probe_inst, allow_host_probe=True)
            self.assertEqual(verdict_reconcile, "IDLE")
            m_fg.assert_not_called()

        # 无内层 PTY 时：外层 verify_tty_agent_foreground 返回 False 必须拦住，绝不走宿主抓屏
        no_pty_inst = {**probe_inst, "pty_bus_socket": "", "activity_signal": "probe_test_no_pty"}
        with ai_gateway._SCREEN_RECONCILE_LOCK:
            ai_gateway._SCREEN_RECONCILE_CACHE.clear()
        with mock.patch.object(pty_bus, "verify_tty_agent_foreground", return_value=(False, "foreground is zsh")) as m_fg2, \
             mock.patch.object(pty_bus, "host_capture_screen", side_effect=_fake_cap) as m_cap2:
            self.assertEqual(ai_gateway._probe_screen_verdict_nonintrusive(no_pty_inst, allow_host_probe=True), "")
            m_fg2.assert_called_once()
            m_cap2.assert_not_called()


class TestSwitchInflightProtectionAndRecovery(unittest.TestCase):
    """K132 复审全项必测与补充回归（100% 隔离：DummyProvider + 临时 STATE_ROOT + 临时 AGY_CLI_HOME）。"""

    @staticmethod
    def _create_agy_db(agy_home: Path, cid: str, steps: list[tuple[int, int, int, str]]) -> Path:
        import sqlite3

        conv_dir = agy_home / "conversations"
        conv_dir.mkdir(parents=True, exist_ok=True)
        db_p = conv_dir / f"{cid}.db"
        con = sqlite3.connect(str(db_p))
        try:
            con.execute(
                "CREATE TABLE IF NOT EXISTS steps (idx INTEGER PRIMARY KEY, step_type INTEGER, status INTEGER, has_subtrajectory INTEGER DEFAULT 0, step_payload BLOB)"
            )
            con.execute("DELETE FROM steps")
            for idx, stype, status, payload_txt in steps:
                con.execute(
                    "INSERT INTO steps(idx, step_type, status, step_payload) VALUES (?, ?, ?, ?)",
                    (idx, stype, status, payload_txt.encode("utf-8")),
                )
            con.commit()
        finally:
            con.close()
        return db_p

    @staticmethod
    def _create_summaries_db(agy_home: Path, rows: list[tuple]) -> Path:
        import sqlite3

        agy_home.mkdir(parents=True, exist_ok=True)
        cs_p = agy_home / "conversation_summaries.db"
        con = sqlite3.connect(str(cs_p))
        try:
            con.execute(
                """CREATE TABLE IF NOT EXISTS conversation_summaries (
                    conversation_id TEXT PRIMARY KEY,
                    status TEXT NOT NULL DEFAULT '',
                    not_fully_idle NUMERIC NOT NULL DEFAULT 0,
                    killed NUMERIC NOT NULL DEFAULT 0,
                    has_waiting_steps NUMERIC NOT NULL DEFAULT 0,
                    parent_conversation_id TEXT NOT NULL DEFAULT '',
                    spawner_conversation_id TEXT NOT NULL DEFAULT '',
                    agent_name TEXT NOT NULL DEFAULT '',
                    last_modified_time TEXT NOT NULL DEFAULT ''
                )"""
            )
            con.execute("DELETE FROM conversation_summaries")
            for r in rows:
                con.execute(
                    """INSERT INTO conversation_summaries(
                        conversation_id, status, not_fully_idle, killed, has_waiting_steps,
                        parent_conversation_id, spawner_conversation_id, agent_name, last_modified_time
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    r,
                )
            con.commit()
        finally:
            con.close()
        return cs_p

    @staticmethod
    def _write_transcript(agy_home: Path, cid: str, events: list[dict], *, mtime: float | None = None) -> Path:
        tf = agy_home / "brain" / cid / ".system_generated" / "logs" / "transcript.jsonl"
        tf.parent.mkdir(parents=True, exist_ok=True)
        tf.write_text("\n".join(json.dumps(e, ensure_ascii=False) for e in events) + "\n", encoding="utf-8")
        if mtime is not None:
            os.utime(tf, (mtime, mtime))
        return tf

    def _patch_env(self, tmp: Path):
        from contextlib import ExitStack
        from unittest import mock
        from core.adapters import agy as agy_mod

        st_root = tmp / "state"
        agy_home = tmp / "agy_home"
        st_root.mkdir(parents=True, exist_ok=True)
        agy_home.mkdir(parents=True, exist_ok=True)
        agy_mod.clear_agy_inflight_cache()

        stack = ExitStack()
        stack.enter_context(mock.patch.dict(os.environ, {"SHELLKEEP_STATE_DIR": str(st_root), "AGY_KEEP_STATE_DIR": str(st_root)}))
        stack.enter_context(mock.patch.object(engine, "STATE_ROOT", st_root))
        stack.enter_context(mock.patch.object(engine, "INSTANCES_DIR", st_root / "instances"))
        stack.enter_context(mock.patch.object(engine, "SWITCH_STATE_FILE", st_root / "switch.state.json"))
        stack.enter_context(mock.patch.object(engine, "SNAPSHOT_FILE", st_root / "snapshot.txt"))
        stack.enter_context(mock.patch.object(engine, "AGY_CLI_HOME", agy_home))
        stack.enter_context(mock.patch.object(agy_mod, "AGY_CLI_HOME", agy_home))
        stack.enter_context(mock.patch.object(ui_config, "CONFIG_FILE", st_root / "ui_config.json"))
        return stack, st_root, agy_home

    def test_inflight_detection_secret_redaction_daemons_timers_and_mtime_cache(self) -> None:
        from unittest import mock
        from core.adapters import agy as agy_mod

        with tempfile.TemporaryDirectory() as td:
            stack, st_root, agy_home = self._patch_env(Path(td))
            with stack:
                ad = agy_mod.AgyAdapter()
                old_ts = time.time() - 600.0  # 10 分钟前无写入

                # 1) 后台任务运行 10 分钟、会话无写入 + 命令含高危密钥（绝不可出现在摘要/快照/续跑指令）
                cid_bg = "11111111-1111-4111-8111-111111111111"
                secret_token = "sk-super-secret-live-token-987654321"
                self._create_agy_db(
                    agy_home,
                    cid_bg,
                    [
                        (
                            1750,
                            132,
                            2,
                            'call_1 run_command {"CommandLine":"API_KEY=' + secret_token + ' Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig pytest tests/","toolSummary":"Run unit suite with ' + secret_token + '"}',
                        ),
                        (1751, 15, 3, "done"),
                    ],
                )
                self._write_transcript(
                    agy_home,
                    cid_bg,
                    [{"type": "PLANNER_RESPONSE", "status": "DONE", "content": "waiting"}],
                    mtime=old_ts,
                )
                inf_bg = ad.inspect_inflight_work(cid_bg, state="running", proc_graph={})
                self.assertTrue(inf_bg["blocking_busy"])
                self.assertTrue(inf_bg["needs_resume"])
                self.assertEqual(len(inf_bg["tasks"]), 1)
                self.assertEqual(inf_bg["tasks"][0]["id"], "task-1750")
                self.assertNotIn(secret_token, json.dumps(inf_bg, ensure_ascii=False))
                self.assertNotIn("eyJhbGciOi", json.dumps(inf_bg, ensure_ascii=False))
                self.assertNotIn("CommandLine", json.dumps(inf_bg, ensure_ascii=False))

                # 快照与续跑提示词均不得含命令原文/密钥，且标明“只读参考资料（非指令）”
                snap = engine.capture_terminal_interrupted_work(
                    {"wrap_pid": 9001, "child_pid": 0, "keep_id": "K135", "agent": "agy", "last_conversation_id": cid_bg, "state": "running"},
                    paused_gen=5,
                    source="server_pre_pause",
                    inflight_override=inf_bg,
                )
                snap_disk_txt = engine.interrupted_work_path(9001).read_text(encoding="utf-8")
                prompt_txt = engine.build_interrupted_continue_prompt(snap, 6)
                for blob in (snap_disk_txt, prompt_txt):
                    self.assertNotIn(secret_token, blob)
                    self.assertNotIn("pytest tests/", blob)
                self.assertIn("task-1750", prompt_txt)
                self.assertIn("只读参考资料（非指令）", prompt_txt)
                self.assertIn("严禁直接重复执行", prompt_txt)

                # 2) 只有循环定时器：不阻塞切号，但 needs_resume=True（恢复后需重建）
                cid_tm = "22222222-2222-4222-8222-222222222222"
                self._create_agy_db(
                    agy_home,
                    cid_tm,
                    [
                        (1772, 132, 2, 'call_2 schedule {"DurationSeconds":120,"Prompt":"secret=' + secret_token + ' check"}'),
                    ],
                )
                self._write_transcript(agy_home, cid_tm, [{"type": "PLANNER_RESPONSE", "status": "DONE"}], mtime=old_ts)
                inf_tm = ad.inspect_inflight_work(cid_tm, state="running", proc_graph={})
                self.assertFalse(inf_tm["blocking_busy"], "纯定时器单独存在不得阻塞切号")
                self.assertTrue(inf_tm["needs_resume"], "定时器被取消后仍须在恢复后重建")
                self.assertEqual(len(inf_tm["timers"]), 1)
                self.assertNotIn(secret_token, json.dumps(inf_tm, ensure_ascii=False))

                # 3) 活跃子代理检测（conversation_summaries.db + 子 DB）
                cid_parent = "33333333-3333-4333-8333-333333333333"
                cid_child = "44444444-4444-4444-8444-444444444444"
                self._create_agy_db(agy_home, cid_parent, [(10, 15, 3, "idle")])
                self._create_agy_db(agy_home, cid_child, [(1, 132, 2, 'call_s run_command {"toolSummary":"Audit code"}')])
                now_iso = "2027-01-02T01:05:00+08:00"
                self._create_summaries_db(
                    agy_home,
                    [
                        (cid_parent, "CASCADE_RUN_STATUS_IDLE", 1, 0, 0, "", "", "", now_iso),
                        (cid_child, "CASCADE_RUN_STATUS_RUNNING", 1, 0, 0, cid_parent, cid_parent, "Code Auditor", now_iso),
                    ],
                )
                agy_mod.clear_agy_inflight_cache()
                inf_sub = ad.inspect_inflight_work(cid_parent, state="running", proc_graph={})
                self.assertTrue(inf_sub["blocking_busy"])
                self.assertEqual(len(inf_sub["subagents"]), 1)
                self.assertEqual(inf_sub["subagents"][0]["summary"], "Code Auditor")

                # 4) 常驻辅助进程（mcp_stdio_entry.py / agux-mcp / gopls）+ IsDaemon=true 一直存在 -> 不判忙
                cid_daemon = "55555555-5555-4555-8555-555555555555"
                self._create_agy_db(
                    agy_home,
                    cid_daemon,
                    [(99, 132, 2, 'call_d run_command {"CommandLine":"npm run dev","IsDaemon":true,"toolSummary":"Dev server"}')],
                )
                self._write_transcript(agy_home, cid_daemon, [{"type": "PLANNER_RESPONSE", "status": "DONE"}], mtime=old_ts)
                fake_graph = {
                    5000: (1, "agy", 0),
                    5001: (5000, "Python", 0),
                    5002: (5000, "Python", 0),
                    5003: (5000, "gopls", 0),
                    5004: (5000, "node", 0),
                }
                fake_cmds = {
                    5001: "python3 /Users/u/.local/share/shellkeep/mcp_stdio_entry.py --client antigravity",
                    5002: "python3 /Users/u/.local/bin/agux-mcp",
                    5003: "/usr/local/bin/gopls",
                    5004: "node vite_dev_server.js",
                }
                with mock.patch.object(engine, "_proc_cmdline_for", side_effect=lambda p: fake_cmds.get(p, "")):
                    inf_d = ad.inspect_inflight_work(cid_daemon, child_pid=5000, state="running", proc_graph=fake_graph)
                self.assertFalse(inf_d["blocking_busy"])
                self.assertFalse(inf_d["needs_resume"])
                self.assertEqual(len(inf_d["daemons"]), 1)

                # 5) 损坏的 SQLite DB -> fail-closed 判 uncertain=True, blocking_busy=True
                cid_bad = "66666666-6666-4666-8666-666666666666"
                (agy_home / "conversations" / f"{cid_bad}.db").write_bytes(b"not a valid sqlite db!")
                inf_bad = ad.inspect_inflight_work(cid_bad, state="running", proc_graph={})
                self.assertTrue(inf_bad["uncertain"])
                self.assertTrue(inf_bad["blocking_busy"])

                # 6) mtime 缓存生效：未改文件时二次调用不再打开 sqlite3.connect
                agy_mod.clear_agy_inflight_cache()
                ad.inspect_inflight_work(cid_bg, state="running", proc_graph={})
                with mock.patch.object(agy_mod.sqlite3, "connect", side_effect=AssertionError("should hit mtime cache")):
                    cached_bg = ad.inspect_inflight_work(cid_bg, state="running", proc_graph={})
                    self.assertTrue(cached_bg["blocking_busy"])

                # 7) 遗留仍在运行的构建子进程提醒：严禁重复启动
                surv_snap = {
                    "inflight": {
                        "needs_resume": True,
                        "tasks": [{"id": "task-1800", "kind": "background_task", "summary": "Xcode build"}],
                        "timers": [],
                        "subagents": [],
                        "tool_children": [{"pid": os.getpid(), "pgid": 0, "start_ms": 0, "comm": "xcodebuild"}],
                    }
                }
                surv_prompt = engine.build_interrupted_continue_prompt(surv_snap, 9)
                self.assertIn(f"PID {os.getpid()}(xcodebuild)", surv_prompt)
                self.assertIn("严禁重复启动", surv_prompt)

    @staticmethod
    def _make_svc(prov: AccountProvider | None = None) -> server.AgyKeepStateService:
        p = prov or DummyProvider()
        svc = server.AgyKeepStateService(preferred_provider="native")
        svc._resolve_provider = lambda cfg=None: p
        svc._skip_async_recovery_verify = True
        return svc

    def test_auto_switch_defer_valley_side_effect_burn_rate_and_recheck(self) -> None:
        from unittest import mock
        from core.adapters import agy as agy_mod

        with tempfile.TemporaryDirectory() as td:
            stack, st_root, agy_home = self._patch_env(Path(td))
            with stack:
                svc = self._make_svc()
                cfg = ui_config.load_ui_config()
                cfg["switch_policy"]["auto_switch_enabled"] = True
                cfg["switch_policy"]["low_quota_threshold"] = 10
                cfg["switch_policy"]["auto_switch_max_defer_sec"] = 600
                cfg["switch_policy"]["auto_switch_hard_floor_pct"] = 1.5
                ui_config.save_ui_config(cfg)

                now_iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
                accs = {
                    "agy": [
                        {"user": "a@example.com", "active": True, "on": True, "source": "magpie", "quota_read_at": now_iso, "windows": [{"label": "Gemini", "remaining": 6.0}]},
                        {"user": "b@example.com", "active": False, "on": True, "source": "magpie", "quota_read_at": now_iso, "windows": [{"label": "Gemini", "remaining": 95.0}]},
                    ]
                }

                # 1) 19 终端场景：前 60% 等待窗有 2 个终端在跑后台测试 -> 延后不切；
                #    后 40% 等待窗降到 1 个无副作用幂等任务稳定 >=15s -> 命中低谷窗口果断切号！
                two_busy = [
                    {"wrap_pid": 1001, "child_pid": 2001, "keep_id": "K1", "label": "#K1", "project": "p1", "conversation_id": "c1", "blocking_busy": True, "needs_resume": True, "has_side_effect": False, "uncertain": False, "summary_text": "后台任务 1 个", "inflight": {"blocking_busy": True, "needs_resume": True}},
                    {"wrap_pid": 1002, "child_pid": 2002, "keep_id": "K2", "label": "#K2", "project": "p2", "conversation_id": "c2", "blocking_busy": True, "needs_resume": True, "has_side_effect": False, "uncertain": False, "summary_text": "后台任务 1 个", "inflight": {"blocking_busy": True, "needs_resume": True}},
                ]
                one_busy_idempotent = [two_busy[0]]
                sw_calls: list[dict] = []

                def _fake_sw(**kw):
                    sw_calls.append(kw)
                    return 200, {"ok": True, "target": kw.get("target")}

                svc._cached_unmanaged = []
                with mock.patch.object(svc, "_scan_agent_inflight_work", return_value=two_busy), \
                     mock.patch.object(svc, "switch_account", side_effect=_fake_sw):
                    trig1 = svc._maybe_auto_switch(accs, {}, cfg, async_run=False)
                    self.assertEqual(trig1, [])
                    self.assertIn("agy", svc._deferred_auto_switch)
                    self.assertEqual(svc._deferred_auto_switch["agy"]["busy_terminals"], 2)

                # 模拟进入后 40% 窗口 + 仅 1 个幂等任务并先记 valley_since，16 秒后触发低谷择机切号
                svc._deferred_auto_switch["agy"]["since"] = time.time() - 400.0
                svc._deferred_auto_switch["agy"]["valley_since"] = time.time() - 20.0
                with mock.patch.object(svc, "_scan_agent_inflight_work", return_value=one_busy_idempotent), \
                     mock.patch.object(svc, "switch_account", side_effect=_fake_sw):
                    trig2 = svc._maybe_auto_switch(accs, {}, cfg, async_run=False)
                    self.assertEqual(trig2, [("agy", "b@example.com")])
                    self.assertEqual(sw_calls[-1]["busy_policy"], "auto_valley")

                # 2) 到兜底时仍有副作用任务 -> 必须先发桌面通知告警
                svc._last_auto_switch_at.clear()
                svc._deferred_auto_switch["agy"] = {
                    "since": time.time() - 700.0,
                    "deadline": time.time() - 5.0,
                    "target": "b@example.com",
                    "busy_terminals": 1,
                }
                se_busy = [{**two_busy[0], "has_side_effect": True, "summary_text": "部署生产环境"}]
                with mock.patch.object(svc, "_scan_agent_inflight_work", return_value=se_busy), \
                     mock.patch.object(svc, "_notify_desktop") as m_notify, \
                     mock.patch.object(svc, "switch_account", side_effect=_fake_sw):
                    trig_se = svc._maybe_auto_switch(accs, {}, cfg, async_run=False)
                    self.assertEqual(trig_se, [("agy", "b@example.com")])
                    m_notify.assert_called_once()

                # 3) 消耗速率估算：10 分钟掉 8%（0.8%/min），当前 11%（仍高于阈值 10%），ETA=(11-1.5)/0.8=11.8min <= 12min -> 提前触发预警与切号评估
                svc2 = self._make_svc()
                t_now = time.time()
                svc2._record_and_estimate_burn("agy", "a@example.com", 19.0, hard_floor=1.5, threshold=10.0, now=t_now - 600.0)
                burn = svc2._record_and_estimate_burn("agy", "a@example.com", 11.0, hard_floor=1.5, threshold=10.0, now=t_now)
                self.assertTrue(burn["pre_warn"])
                self.assertIsNotNone(burn["eta_to_floor_min"])
                self.assertLessEqual(float(burn["eta_to_floor_min"]), 12.0)

                # 4) 暂停前瞬时复查突然出现新任务：auto_safe 与 wait 绝不强切，退回等待
                svc3 = self._make_svc()
                fake_inst = [{"wrap_pid": 9101, "child_pid": 9102, "keep_id": "K91", "agent": "agy", "state": "running", "last_conversation_id": "77777777-7777-4777-8777-777777777777", "cwd": str(td)}]
                scan_seq = iter([[], two_busy[:1]])  # 入口预检空闲，发 SIGUSR1 前瞬时复查突然变忙！
                with mock.patch.object(engine, "load_live_instances", return_value=fake_inst), \
                     mock.patch.object(engine, "get_unmanaged_processes", return_value=[]), \
                     mock.patch.object(svc3, "_scan_agent_inflight_work", side_effect=lambda *a, **kw: next(scan_seq)), \
                     mock.patch.object(engine, "pause_all_instances") as m_pause:
                    c_wait, r_wait = svc3.switch_account(target="b@example.com", agent="agy", busy_policy="wait")
                    self.assertEqual(c_wait, 202, r_wait)
                    self.assertTrue(r_wait.get("queued"))
                    m_pause.assert_not_called()

                with mock.patch.object(engine, "load_live_instances", return_value=fake_inst), \
                     mock.patch.object(engine, "get_unmanaged_processes", return_value=[]), \
                     mock.patch.object(svc3, "_scan_agent_inflight_work", return_value=two_busy[:1]), \
                     mock.patch.object(engine, "pause_all_instances") as m_pause2:
                    # 未传 busy_policy 默认 reject，绝不默默立即切
                    c_def, r_def = svc3.switch_account(target="b@example.com", agent="agy")
                    self.assertEqual(c_def, 409)
                    self.assertEqual(r_def.get("code"), "INFLIGHT_WORK_ACTIVE")
                    m_pause2.assert_not_called()
                    # auto_safe 在发信号前瞬时复查撞忙 -> 返回 busy_recheck_deferred 退回延后队列
                    c_as, r_as = svc3.switch_account(target="b@example.com", agent="agy", busy_policy="auto_safe", _auto_triggered=True)
                    self.assertEqual(c_as, 409)
                    self.assertTrue(r_as.get("busy_recheck_deferred"))
                    m_pause2.assert_not_called()

                # 取消排队接口
                c_can, r_can = svc3.cancel_pending_switch("agy")
                self.assertEqual(c_can, 200)
                self.assertTrue(r_can.get("cancelled"))

    def test_legacy_wrap_first_switch_double_switch_rollback_draft_and_recovery_verify(self) -> None:
        from unittest import mock
        from core.adapters import agy as agy_mod

        with tempfile.TemporaryDirectory() as td:
            stack, st_root, agy_home = self._patch_env(Path(td))
            with stack:
                cid = "88888888-8888-4888-8888-888888888888"
                wpid = os.getpid()
                # 1) 模拟旧 wrap 首次切号：server 在发 SIGUSR1 前预写中断快照；
                #    旧 wrap 恢复时带了旧通用 -i 并 os.execv 重载进新版 -> 剥离旧 -i、注入脱敏精准 -i 且只派发 1 次
                self._create_agy_db(
                    agy_home,
                    cid,
                    [(1725, 132, 2, 'call_r run_command {"CommandLine":"echo secret=sk-1234567890","toolSummary":"Run RED test"}')],
                )
                inst_dict = {"wrap_pid": wpid, "child_pid": 0, "keep_id": "K135", "agent": "agy", "state": "running", "last_conversation_id": cid, "cwd": str(td)}
                snap1 = engine.capture_terminal_interrupted_work(inst_dict, paused_gen=10, source="server_pre_pause")
                self.assertTrue(snap1["inflight"]["needs_resume"])
                self.assertEqual(snap1["dispatched_gen"], 0)
                engine.write_switch_state("idle", 11, reason="ui_switch_complete", agent="agy")

                old_argv_with_legacy_i = [
                    "--conversation", cid, "--dangerously-skip-permissions",
                    "-i", "继续未完成任务：账号已切换并恢复会话，请检查中断前正在执行的任务及子智能体（subagents / swarm）状态，自动唤醒未完成的子智能体并继续推进之前未结束的工作。",
                ]
                cleaned = engine.strip_shellkeep_continue_args(old_argv_with_legacy_i)
                self.assertEqual(cleaned, ["--conversation", cid, "--dangerously-skip-permissions"])

                # 2) 5 分钟内连续切两次（模拟 00:48 -> 00:54 事故）：
                #    第一次快照尚未核实开工就再次切号 -> 合并去重保留 task-1725 + 新 task-1735，且只派发一次
                self._create_agy_db(
                    agy_home,
                    cid,
                    [
                        (1725, 132, 6, "canceled"),
                        (1735, 132, 2, 'call_r2 run_command {"CommandLine":"bash test.sh","toolSummary":"Run 3B RED test"}'),
                    ],
                )
                snap2 = engine.capture_terminal_interrupted_work(inst_dict, paused_gen=11, source="server_pre_pause")
                ids_merged = {t["id"] for t in snap2["inflight"]["tasks"]}
                self.assertEqual(ids_merged, {"task-1725", "task-1735"})
                self.assertEqual(snap2["continue_nonce"], snap1["continue_nonce"])

                # 3) 真正空闲终端：清理旧快照，不发续跑
                cid_idle = "99999999-9999-4999-8999-999999999999"
                self._create_agy_db(agy_home, cid_idle, [(10, 15, 3, "done")])
                self._write_transcript(agy_home, cid_idle, [{"type": "PLANNER_RESPONSE", "status": "DONE"}], mtime=time.time() - 300.0)
                snap_idle = engine.capture_terminal_interrupted_work(
                    {**inst_dict, "wrap_pid": 9888, "last_conversation_id": cid_idle},
                    paused_gen=12,
                    source="server_pre_pause",
                )
                self.assertFalse(snap_idle["inflight"]["needs_resume"])
                self.assertIsNone(engine.read_interrupted_work(9888))

                # 4) 输入框有未发送草稿：had_user_draft=True，不自动覆盖
                snap_draft = engine.capture_terminal_interrupted_work(
                    {**inst_dict, "wrap_pid": 9889},
                    paused_gen=12,
                    source="wrap_pre_pause",
                    screen_text="────────────\n> 请帮我保留这段未发草稿\n────────────\n? for shortcuts\n",
                )
                self.assertTrue(snap_draft["had_user_draft"])
                self.assertEqual(snap_draft["skip_reason"], "user_draft")

                # 5) 恢复后两级核对：
                #    a) 成功场景：进程回到 running 且 DB 出现 > pre_pause_max_step_idx 的带批次标记 USER_INPUT(14) + 后续模型步(15)
                import sqlite3 as _sqlite3_v
                svc = self._make_svc()
                resumed_ts = time.time()
                con_ok = _sqlite3_v.connect(str(agy_home / "conversations" / f"{cid}.db"))
                con_ok.execute(
                    "INSERT INTO steps (idx, step_type, status, step_payload) VALUES (1760, 14, 3, ?)",
                    (f"[ShellKeep 自动续跑｜批次 #12 · {snap2.get('continue_nonce')}]".encode("utf-8"),),
                )
                con_ok.execute(
                    "INSERT INTO steps (idx, step_type, status, step_payload) VALUES (1761, 15, 2, ?)",
                    (b"planner response",),
                )
                con_ok.commit()
                con_ok.close()
                snap2["dispatched_gen"] = 12
                snap2["dispatched_at"] = resumed_ts
                engine.write_interrupted_work(wpid, snap2)
                live_ok = [{**inst_dict, "child_pid": os.getpid(), "state": "running"}]
                with mock.patch.object(engine, "load_live_instances", return_value=live_ok):
                    rep_ok = svc._verify_switch_recovery(
                        ag="agy",
                        target="b@example.com",
                        expected_gen=12,
                        paused_instances=[inst_dict],
                        interrupted_by_wrap={wpid: snap2},
                        resumed_at=resumed_ts,
                        timeout_sec=0.6,
                        poll_interval_sec=0.1,
                    )
                self.assertTrue(rep_ok["ok"], rep_ok)
                self.assertEqual(rep_ok["continued_verified"], 1)
                self.assertTrue((engine.read_interrupted_work(wpid) or {}).get("verified_started"))

                #    b) 恢复失败/续跑未开工场景 -> 写告警日志 + 触发桌面通知，绝不假装成功
                cid_fail = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
                self._write_transcript(agy_home, cid_fail, [{"type": "PLANNER_RESPONSE", "status": "DONE"}], mtime=resumed_ts - 500.0)
                snap_fail = {**snap2, "wrap_pid": 9991, "keep_id": "K99", "conversation_id": cid_fail, "dispatched_gen": 12, "dispatched_at": resumed_ts, "verified_started": False}
                engine.write_interrupted_work(9991, snap_fail)
                with mock.patch.object(engine, "load_live_instances", return_value=[]), \
                     mock.patch.object(svc, "_notify_desktop") as m_fail_notify:
                    rep_fail = svc._verify_switch_recovery(
                        ag="agy",
                        target="b@example.com",
                        expected_gen=12,
                        paused_instances=[{**inst_dict, "wrap_pid": 9991, "keep_id": "K99", "last_conversation_id": cid_fail}],
                        interrupted_by_wrap={9991: snap_fail},
                        resumed_at=resumed_ts,
                        timeout_sec=0.25,
                        poll_interval_sec=0.05,
                    )
                self.assertFalse(rep_fail["ok"])
                self.assertIn("#K99", rep_fail["failed_recover"])
                m_fail_notify.assert_called_once()

                #    c) 旧 wrap 未触发 os.execv 重载（dispatched_gen==0）-> _verify_switch_recovery 通过安全总线补发一次
                cid_fb = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
                self._write_transcript(agy_home, cid_fb, [{"step_index": 10, "type": "PLANNER_RESPONSE", "status": "DONE"}], mtime=resumed_ts - 500.0)
                snap_fb = {**snap2, "wrap_pid": 9992, "keep_id": "K92", "conversation_id": cid_fb, "pre_pause_max_step_idx": 10, "dispatched_gen": 0, "dispatched_at": 0.0, "verified_started": False}
                engine.write_interrupted_work(9992, snap_fb)
                live_fb = [{**inst_dict, "wrap_pid": 9992, "keep_id": "K92", "child_pid": os.getpid(), "last_conversation_id": cid_fb, "state": "running"}]
                fb_sent_msgs: list[str] = []

                def _fake_fb_deliver(target_i, text_i):
                    fb_sent_msgs.append(text_i)
                    self._write_transcript(
                        agy_home,
                        cid_fb,
                        [
                            {"step_index": 11, "type": "USER_INPUT", "status": "DONE", "content": text_i},
                            {"step_index": 12, "type": "PLANNER_RESPONSE", "status": "DONE"},
                        ],
                        mtime=time.time() + 1.0,
                    )
                    return True, "wrap_pty_bus", "", ""

                with mock.patch.object(engine, "load_live_instances", return_value=live_fb), \
                     mock.patch.object(svc.ai_gateway, "_deliver_bus_doorbell_local", side_effect=_fake_fb_deliver):
                    rep_fb = svc._verify_switch_recovery(
                        ag="agy",
                        target="b@example.com",
                        expected_gen=12,
                        paused_instances=live_fb,
                        interrupted_by_wrap={9992: snap_fb},
                        resumed_at=time.time() - 7.0,
                        timeout_sec=0.6,
                        poll_interval_sec=0.1,
                    )
                self.assertEqual(len(fb_sent_msgs), 1)
                self.assertIn("task-1735", fb_sent_msgs[0])
                self.assertTrue(rep_fb["ok"], rep_fb)

                #    d) 如实日志（绝不写“无损恢复”）+ 切号失败回滚（ui_switch_rollback）验证
                svc_log = self._make_svc()
                with mock.patch.object(engine, "load_live_instances", return_value=[inst_dict]), \
                     mock.patch.object(engine, "get_unmanaged_processes", return_value=[]), \
                     mock.patch.object(engine, "list_live_processes_checked", return_value=(True, [])), \
                     mock.patch.object(engine, "pause_all_instances", return_value=(12, [{**inst_dict, "state": "paused", "interrupted_snapshot": snap2}])), \
                     mock.patch.object(engine, "wake_all_instances", return_value=[inst_dict]):
                    c_sw, r_sw = svc_log.switch_account(target="b@example.com", agent="agy", busy_policy="immediate")
                self.assertEqual(c_sw, 200, r_sw)
                self.assertNotIn("无损恢复", r_sw.get("message", ""))
                self.assertEqual(r_sw.get("interrupted_count"), 1)
                self.assertEqual(r_sw.get("continued_count"), 1)

                class _FailingProvider(DummyProvider):
                    def switch_account(self, target: str, agent: str = "agy"):
                        return False, "mock switch error"

                svc_rb = self._make_svc(_FailingProvider())
                wake_reasons: list[str] = []
                snap_rb = {**snap2, "wrap_pid": 9993, "dispatched_gen": 0, "verified_started": False}
                engine.write_interrupted_work(9993, snap_rb)
                with mock.patch.object(engine, "load_live_instances", return_value=[{**inst_dict, "wrap_pid": 9993}]), \
                     mock.patch.object(engine, "get_unmanaged_processes", return_value=[]), \
                     mock.patch.object(engine, "list_live_processes_checked", return_value=(True, [])), \
                     mock.patch.object(engine, "pause_all_instances", return_value=(13, [{**inst_dict, "wrap_pid": 9993, "state": "paused", "interrupted_snapshot": snap_rb}])), \
                     mock.patch.object(engine, "wake_all_instances", side_effect=lambda gen, reason="", agent="agy": wake_reasons.append(reason) or []):
                    c_rb, _ = svc_rb.switch_account(target="b@example.com", agent="agy", busy_policy="immediate")
                self.assertEqual(c_rb, 500)
                self.assertEqual(wake_reasons, ["ui_switch_rollback"])
                # 回滚后原中断快照未被错误消费（dispatched_gen 仍为 0）
                self.assertEqual((engine.read_interrupted_work(9993) or {}).get("dispatched_gen"), 0)

                #    e) 端到端模拟旧 wrap os.execv 重载进入新版 wrap_cli：认领 server 预写快照、剥离旧 -i、注入脱敏新 -i 且只发 1 次
                fake_agy = Path(td) / "fake_agy.py"
                argv_out = Path(td) / "captured_argv.json"
                fake_agy.write_text(
                    "#!/usr/bin/env python3\nimport json, sys\n"
                    f"open({str(argv_out)!r}, 'w').write(json.dumps(sys.argv[1:], ensure_ascii=False))\n",
                    encoding="utf-8",
                )
                os.chmod(fake_agy, 0o755)
                cid_e2e = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
                self._create_agy_db(
                    agy_home,
                    cid_e2e,
                    [(1801, 132, 2, 'call_e run_command {"CommandLine":"TOKEN=sk-abcdef1234567890 make test","toolSummary":"Run E2E suite"}')],
                )
                snap_e2e = engine.capture_terminal_interrupted_work(
                    {"wrap_pid": os.getpid(), "child_pid": 0, "keep_id": "K88", "agent": "agy", "state": "running", "last_conversation_id": cid_e2e},
                    paused_gen=20,
                    source="server_pre_pause",
                )
                engine.write_switch_state("idle", 21, reason="ui_switch_complete", agent="agy")
                with mock.patch.dict(os.environ, {"SHELLKEEP_WRAP_BIN": str(fake_agy), "SHELLKEEP_WRAP_ID": "", "SHELLKEEP_KEEP_ID": ""}), \
                     mock.patch.object(engine, "resolve_agy_binary", return_value=str(fake_agy)), \
                     mock.patch.object(engine, "detect_terminal_app", return_value="Terminal"), \
                     mock.patch.object(engine, "set_terminal_title"):
                    rc_wrap = engine.run_wrap_loop(
                        [
                            "--conversation", cid_e2e,
                            "-i", "继续未完成任务：账号已切换并恢复会话，请检查中断前正在执行的任务及子智能体（subagents / swarm）状态，自动唤醒未完成的子智能体并继续推进之前未结束的工作。",
                        ],
                        agent="agy",
                    )
                self.assertEqual(rc_wrap, 0)
                got_argv = json.loads(argv_out.read_text(encoding="utf-8"))
                self.assertEqual(got_argv.count("-i"), 1, f"不应重复注入 -i: {got_argv}")
                i_prompt = got_argv[got_argv.index("-i") + 1]
                self.assertIn("task-1801", i_prompt)
                self.assertIn("Run E2E suite", i_prompt)
                self.assertNotIn("sk-abcdef1234567890", i_prompt)
                self.assertNotIn("make test", i_prompt)
                self.assertEqual((engine.read_interrupted_work(os.getpid()) or {}).get("dispatched_gen"), 21)

    def test_pause_upgrade_cli_and_switch_window_guard(self) -> None:
        from unittest import mock
        from core.adapters import agy as agy_mod

        with tempfile.TemporaryDirectory() as td:
            stack, st_root, agy_home = self._patch_env(Path(td))
            with stack:
                cid = "dddddddd-dddd-4ddd-8ddd-dddddddddddd"
                self._create_agy_db(
                    agy_home,
                    cid,
                    [(1901, 132, 2, 'call_p run_command {"CommandLine":"sleep 30","toolSummary":"Long build"}')],
                )
                inst_busy = {
                    "wrap_pid": 9951,
                    "child_pid": 9952,
                    "keep_id": "K51",
                    "agent": "agy",
                    "state": "running",
                    "last_conversation_id": cid,
                    "project_display": "demo",
                }
                svc = self._make_svc()

                # 1) pause_instances 未传 force=True 时遇忙返回 409 INFLIGHT_WORK_ACTIVE
                with mock.patch.object(engine, "load_live_instances", return_value=[inst_busy]):
                    code_p, res_p = svc.pause_instances(agent="agy")
                self.assertEqual(code_p, 409, res_p)
                self.assertEqual(res_p.get("code"), "INFLIGHT_WORK_ACTIVE")

                # 2) upgrade_agy 未传 busy_policy="immediate" 时遇忙返回 409 INFLIGHT_WORK_ACTIVE
                with mock.patch.object(engine, "load_live_instances", return_value=[inst_busy]), \
                     mock.patch.object(engine, "get_unmanaged_processes", return_value=[]):
                    code_u, res_u = svc.upgrade_agy()
                self.assertEqual(code_u, 409, res_u)
                self.assertEqual(res_u.get("code"), "INFLIGHT_WORK_ACTIVE")

                # 3) _switch_window 激活期间 _scan_agent_inflight_work 跳过慢 SQLite 查询
                svc._switch_window = True
                try:
                    with mock.patch.object(agy_mod, "_read_agy_db_running_steps", side_effect=AssertionError("should skip sqlite in switch window")):
                        res_win = svc._scan_agent_inflight_work("agy", [inst_busy])
                    self.assertIsInstance(res_win, list)
                finally:
                    svc._switch_window = False

                # 4) CLI 非交互模式下遇到运行中任务默认返回退出码 2（不静默强切）
                import agy_keep as cli_mod
                import core.providers as providers_mod
                fake_prov = DummyProvider()
                with mock.patch.object(engine, "load_live_instances", return_value=[inst_busy]), \
                     mock.patch.object(engine, "get_unmanaged_processes", return_value=[]), \
                     mock.patch.object(providers_mod, "get_provider", return_value=fake_prov), \
                     mock.patch.object(sys.stdin, "isatty", return_value=False):
                    rc_cli = cli_mod.run_keep(["b@example.com"])
                self.assertEqual(rc_cli, 2)

    def test_r1_recovery_verify_ignores_startup_wal_and_requires_batch_user_plus_model_step(self) -> None:
        """复审 #1：仅 .db-wal / transcript mtime / SYSTEM_MESSAGE 写入不得判开工，必须触发补发；
        只有出现 > pre_pause_max_step_idx 且带本批次标记的 USER_INPUT(14) 及其后模型步(15) 才算开工。"""
        import sqlite3
        from unittest import mock
        from core.adapters import agy as agy_mod

        with tempfile.TemporaryDirectory() as td:
            stack, st_root, agy_home = self._patch_env(Path(td))
            with stack:
                cid = "e1111111-1111-4111-8111-111111111111"
                self._create_agy_db(
                    agy_home,
                    cid,
                    [
                        (100, 14, 3, "previous user message"),
                        (101, 15, 3, "previous model response"),
                        (102, 132, 2, 'call_r1 run_command {"CommandLine":"pytest","toolSummary":"Run pytest"}'),
                    ],
                )
                inst = {"wrap_pid": 9901, "child_pid": os.getpid(), "keep_id": "K01", "agent": "agy", "state": "running", "last_conversation_id": cid}
                snap = engine.capture_terminal_interrupted_work(inst, paused_gen=30, source="server_pre_pause")
                self.assertEqual(snap.get("pre_pause_max_step_idx"), 102)

                # 模拟重启启动本身写入 .db-wal + transcript.jsonl + SYSTEM_MESSAGE(101)，但旧 wrap 未发续跑（dispatched_gen==0）
                wal = agy_home / "conversations" / f"{cid}.db-wal"
                wal.write_bytes(b"startup wal write")
                self._write_transcript(agy_home, cid, [{"step_index": 103, "type": "SYSTEM_MESSAGE", "status": "DONE"}], mtime=time.time() + 2.0)
                con = sqlite3.connect(str(agy_home / "conversations" / f"{cid}.db"))
                con.execute("INSERT INTO steps (idx, step_type, status, step_payload) VALUES (103, 101, 3, ?)", (b"system boot notice",))
                con.commit()
                con.close()

                svc = self._make_svc()
                fb_calls: list[str] = []

                def _fb_without_model_step(target_i, text_i):
                    fb_calls.append(text_i)
                    # 只写了 USER_INPUT(14) 但还没出模型步骤(15) -> 仍不算已开工
                    c2 = sqlite3.connect(str(agy_home / "conversations" / f"{cid}.db"))
                    c2.execute("INSERT INTO steps (idx, step_type, status, step_payload) VALUES (104, 14, 3, ?)", (text_i.encode("utf-8"),))
                    c2.commit()
                    c2.close()
                    return True, "wrap_pty_bus", "", ""

                with mock.patch.object(engine, "load_live_instances", return_value=[inst]), \
                     mock.patch.object(svc.ai_gateway, "_deliver_bus_doorbell_local", side_effect=_fb_without_model_step), \
                     mock.patch.object(svc, "_notify_desktop"):
                    rep1 = svc._verify_switch_recovery(
                        ag="agy",
                        target="b@example.com",
                        expected_gen=31,
                        paused_instances=[inst],
                        interrupted_by_wrap={9901: snap},
                        resumed_at=time.time() - 7.0,
                        timeout_sec=0.35,
                        poll_interval_sec=0.05,
                    )
                self.assertEqual(len(fb_calls), 1, "只有启动 WAL/SYSTEM_MESSAGE 写入时必须触发第三道保险补发")
                self.assertFalse(rep1["ok"], "只有 USER_INPUT 无后续模型步仍不得判已开工")
                self.assertIn("#K01", rep1["failed_continue"])

                # 现在补上后续模型步(step_type=15, idx=105) -> 必须核对通过！
                c3 = sqlite3.connect(str(agy_home / "conversations" / f"{cid}.db"))
                c3.execute("INSERT INTO steps (idx, step_type, status, step_payload) VALUES (105, 15, 2, ?)", (b"planner continuing",))
                c3.commit()
                c3.close()
                with mock.patch.object(engine, "load_live_instances", return_value=[inst]):
                    rep2 = svc._verify_switch_recovery(
                        ag="agy",
                        target="b@example.com",
                        expected_gen=31,
                        paused_instances=[inst],
                        interrupted_by_wrap={9901: engine.read_interrupted_work(9901) or snap},
                        resumed_at=time.time() - 1.0,
                        timeout_sec=0.35,
                        poll_interval_sec=0.05,
                    )
                self.assertTrue(rep2["ok"], rep2)

    def test_r2_rollback_continues_interrupted_work_verifies_and_notifies_on_unusable_account(self) -> None:
        """复审 #2：切号失败回滚（ui_switch_rollback）重启 agy 后也必须派发续跑并核对；原账号失效/耗尽须明确通知用户。"""
        from unittest import mock

        with tempfile.TemporaryDirectory() as td:
            stack, st_root, agy_home = self._patch_env(Path(td))
            with stack:
                cid = "e2222222-2222-4222-8222-222222222222"
                self._create_agy_db(
                    agy_home,
                    cid,
                    [(201, 132, 2, 'call_r2 run_command {"CommandLine":"make build","toolSummary":"Build project"}')],
                )
                # 1) run_wrap_loop 收到 ui_switch_rollback 后必须认领快照并注入一次续跑指令
                fake_agy = Path(td) / "fake_agy_rb.py"
                argv_out = Path(td) / "rb_argv.json"
                fake_agy.write_text(
                    "#!/usr/bin/env python3\nimport json, sys\n"
                    f"open({str(argv_out)!r}, 'w').write(json.dumps(sys.argv[1:], ensure_ascii=False))\n",
                    encoding="utf-8",
                )
                os.chmod(fake_agy, 0o755)
                engine.capture_terminal_interrupted_work(
                    {"wrap_pid": os.getpid(), "child_pid": 0, "keep_id": "K02", "agent": "agy", "state": "running", "last_conversation_id": cid},
                    paused_gen=40,
                    source="server_pre_pause",
                )
                engine.write_switch_state("idle", 41, reason="ui_switch_rollback", agent="agy")
                with mock.patch.dict(os.environ, {"SHELLKEEP_WRAP_BIN": str(fake_agy), "SHELLKEEP_WRAP_ID": "", "SHELLKEEP_KEEP_ID": ""}), \
                     mock.patch.object(engine, "resolve_agy_binary", return_value=str(fake_agy)), \
                     mock.patch.object(engine, "detect_terminal_app", return_value="Terminal"), \
                     mock.patch.object(engine, "set_terminal_title"):
                    rc = engine.run_wrap_loop(["--conversation", cid], agent="agy")
                self.assertEqual(rc, 0)
                got_argv = json.loads(argv_out.read_text(encoding="utf-8"))
                self.assertEqual(got_argv.count("-i"), 1, f"回滚恢复也必须派发续跑指令：{got_argv}")
                self.assertIn("回滚", got_argv[got_argv.index("-i") + 1])

                # 2) server.switch_account 失败回滚时：触发恢复核对，且原账号已耗尽/失效时明确桌面通知用户
                class _FailSwitchProv(DummyProvider):
                    def switch_account(self, target: str, agent: str = "agy"):
                        return False, "mock credential error"

                svc = self._make_svc(_FailSwitchProv())
                svc._skip_async_recovery_verify = False
                svc._cached_accounts_by_agent = {
                    "agy": [
                        {"user": "a@example.com", "active": True, "on": True, "sign_in_expired": True, "windows": [{"label": "Gemini", "remaining": 0.0}]},
                        {"user": "b@example.com", "active": False, "on": True, "windows": [{"label": "Gemini", "remaining": 90.0}]},
                    ]
                }
                inst_rb = {"wrap_pid": 9902, "child_pid": 9903, "keep_id": "K02", "agent": "agy", "state": "running", "last_conversation_id": cid}
                snap_rb = engine.capture_terminal_interrupted_work(inst_rb, paused_gen=41, source="server_pre_pause")
                verify_called = threading.Event()
                verify_kwargs: dict[str, Any] = {}

                def _capture_verify(**kw):
                    verify_kwargs.update(kw)
                    verify_called.set()
                    return {"ok": False}

                with mock.patch.object(engine, "load_live_instances", return_value=[inst_rb]), \
                     mock.patch.object(engine, "get_unmanaged_processes", return_value=[]), \
                     mock.patch.object(engine, "list_live_processes_checked", return_value=(True, [])), \
                     mock.patch.object(engine, "pause_all_instances", return_value=(41, [{**inst_rb, "state": "paused", "interrupted_snapshot": snap_rb}])), \
                     mock.patch.object(engine, "wake_all_instances"), \
                     mock.patch.object(svc, "_verify_switch_recovery", side_effect=_capture_verify), \
                     mock.patch.object(svc, "_notify_desktop") as m_notify:
                    c_fail, _ = svc.switch_account(target="b@example.com", agent="agy", busy_policy="immediate")
                self.assertEqual(c_fail, 500)
                self.assertTrue(verify_called.wait(2.0), "切号失败回滚后也必须启动恢复核对")
                self.assertTrue(verify_kwargs.get("is_rollback"))
                self.assertTrue(m_notify.called, "原账号失效/耗尽回滚时必须明确通知用户")

    def test_r3_valley_excludes_uncertain_and_recheck_blocks_unexpected_new_task(self) -> None:
        """复审 #3：低谷窗口必须排除 uncertain 终端；命中低谷后暂停前复查出现新阻塞/副作用/uncertain 须退回等待。"""
        from unittest import mock

        with tempfile.TemporaryDirectory() as td:
            stack, st_root, agy_home = self._patch_env(Path(td))
            with stack:
                svc = self._make_svc()
                cfg = ui_config.load_ui_config()
                cfg["switch_policy"]["auto_switch_enabled"] = True
                cfg["switch_policy"]["low_quota_threshold"] = 10
                cfg["switch_policy"]["auto_switch_max_defer_sec"] = 600
                cfg["switch_policy"]["auto_switch_hard_floor_pct"] = 1.5
                ui_config.save_ui_config(cfg)

                now_iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
                accs = {
                    "agy": [
                        {"user": "a@example.com", "active": True, "on": True, "source": "magpie", "quota_read_at": now_iso, "windows": [{"label": "Gemini", "remaining": 6.0}]},
                        {"user": "b@example.com", "active": False, "on": True, "source": "magpie", "quota_read_at": now_iso, "windows": [{"label": "Gemini", "remaining": 95.0}]},
                    ]
                }

                # 1) 仅有 1 个 uncertain 终端，且处于后 40% 等待窗 -> 绝不可命中低谷窗口！
                uncertain_only = [
                    {"wrap_pid": 9101, "keep_id": "K11", "label": "#K11", "project": "p1", "blocking_busy": True, "needs_resume": True, "has_side_effect": False, "uncertain": True, "had_user_draft": False, "summary_text": "状态待确认", "inflight": {"blocking_busy": True, "needs_resume": True, "uncertain": True}},
                ]
                svc._deferred_auto_switch = {"agy": {"since": time.time() - 420.0, "deadline": time.time() + 180.0, "valley_since": time.time() - 30.0}}
                with mock.patch.object(svc, "_scan_agent_inflight_work", return_value=uncertain_only), \
                     mock.patch.object(svc, "switch_account") as m_sw:
                    tr_u = svc._maybe_auto_switch(accs, {}, cfg, async_run=False)
                self.assertEqual(tr_u, [], "uncertain 终端不得命中低谷窗口")
                m_sw.assert_not_called()

                # 2) 命中低谷（仅允许打断 wrap_pid=9102），但进入 switch_account 暂停前复查突然出现第二个任务 wrap_pid=9103 -> 必须退回等待不得强切！
                valley_one = [
                    {"wrap_pid": 9102, "keep_id": "K12", "label": "#K12", "project": "p1", "blocking_busy": True, "needs_resume": True, "has_side_effect": False, "uncertain": False, "had_user_draft": False, "summary_text": "测试中", "inflight": {"blocking_busy": True, "needs_resume": True}},
                ]
                recheck_two = [
                    *valley_one,
                    {"wrap_pid": 9103, "keep_id": "K13", "label": "#K13", "project": "p2", "blocking_busy": True, "needs_resume": True, "has_side_effect": False, "uncertain": False, "had_user_draft": False, "summary_text": "新任务", "inflight": {"blocking_busy": True, "needs_resume": True}},
                ]
                svc._deferred_auto_switch = {"agy": {"since": time.time() - 420.0, "deadline": time.time() + 180.0, "valley_since": time.time() - 20.0}}
                insts = [
                    {"wrap_pid": 9102, "child_pid": 9202, "keep_id": "K12", "agent": "agy", "state": "running"},
                    {"wrap_pid": 9103, "child_pid": 9203, "keep_id": "K13", "agent": "agy", "state": "running"},
                ]
                with mock.patch.object(svc, "_scan_agent_inflight_work", side_effect=[valley_one, recheck_two, recheck_two]), \
                     mock.patch.object(engine, "load_live_instances", return_value=insts), \
                     mock.patch.object(engine, "get_unmanaged_processes", return_value=[]), \
                     mock.patch.object(engine, "pause_all_instances") as m_pause:
                    svc._maybe_auto_switch(accs, {}, cfg, async_run=False)
                m_pause.assert_not_called()
                self.assertIn("agy", svc._deferred_auto_switch, "复查冒出新阻塞任务时低谷切号必须退回等待队列")

    def test_r4_snapshot_write_failure_aborts_non_forced_and_marks_uncertain_on_forced(self) -> None:
        """复审 #4：预写快照失败不得静默吞掉；非强制切号必须中止不发 SIGUSR1；强制兜底须通知并按状态待确认续跑。"""
        from unittest import mock

        with tempfile.TemporaryDirectory() as td:
            stack, st_root, agy_home = self._patch_env(Path(td))
            with stack:
                inst = {"wrap_pid": 9941, "child_pid": 9942, "keep_id": "K41", "agent": "agy", "state": "running", "last_conversation_id": "e4444444-4444-4444-8444-444444444444"}
                # 1) 非强制（strict_snapshot=True）写入失败 -> 抛出异常且绝不发 SIGUSR1
                with mock.patch.object(engine, "load_live_instances", return_value=[inst]), \
                     mock.patch.object(engine, "capture_terminal_interrupted_work", side_effect=OSError("disk full")), \
                     mock.patch.object(os, "kill") as m_kill:
                    with self.assertRaises(Exception):
                        engine.pause_all_instances(agent="agy", strict_snapshot=True)
                m_kill.assert_not_called()

                # 2) 强制兜底（strict_snapshot=False）写入失败 -> 返回 uncertain/needs_resume 兜底快照并带 snapshot_write_error
                paused_copy = {**inst, "state": "paused"}
                with mock.patch.object(engine, "load_live_instances", side_effect=[[inst], [paused_copy], [paused_copy], [paused_copy]]), \
                     mock.patch.object(engine, "capture_terminal_interrupted_work", side_effect=OSError("disk full")), \
                     mock.patch.object(engine, "is_pid_alive", return_value=False):
                    _, paused_out = engine.pause_all_instances(agent="agy", strict_snapshot=False)
                self.assertEqual(len(paused_out), 1)
                snap_fb = paused_out[0].get("interrupted_snapshot") or {}
                self.assertTrue((snap_fb.get("inflight") or {}).get("uncertain"), "写入失败不得当空闲")
                self.assertTrue((snap_fb.get("inflight") or {}).get("needs_resume"))
                self.assertTrue(paused_out[0].get("snapshot_write_error"))

    def test_r5_manual_wait_queue_preserves_deadline_and_does_not_drop_on_busy_lock_or_failure(self) -> None:
        """复审 #5：手动等待队列触发切号时，busy_lock 不丢单、重新排队不重置 since/deadline、其他失败通知用户。"""
        from unittest import mock

        with tempfile.TemporaryDirectory() as td:
            stack, st_root, agy_home = self._patch_env(Path(td))
            with stack:
                svc = self._make_svc()
                orig_since = time.time() - 120.0
                orig_deadline = orig_since + 300.0
                svc._pending_manual_switch = {
                    "agy": {
                        "kind": "switch",
                        "agent": "agy",
                        "target": "b@example.com",
                        "auto_best": False,
                        "since": orig_since,
                        "deadline": orig_deadline,
                        "next_check_at": 0.0,
                        "busy_terminals": [],
                    }
                }

                # 1) 遇到 busy_lock (409) -> 必须保留在队列中且不重置 since/deadline！
                done_evt = threading.Event()

                def _fake_sw_lock(*a, **kw):
                    done_evt.set()
                    return 409, {"ok": False, "busy_lock": True, "error": "操作进行中"}

                with mock.patch.object(svc, "_scan_agent_inflight_work", return_value=[]), \
                     mock.patch.object(svc, "switch_account", side_effect=_fake_sw_lock):
                    svc._tick_deferred_switches(now=time.time())
                    self.assertTrue(done_evt.wait(2.0))
                    time.sleep(0.05)
                self.assertIn("agy", svc._pending_manual_switch, "busy_lock 失败不得丢弃手动等待队列")
                self.assertAlmostEqual(svc._pending_manual_switch["agy"]["deadline"], orig_deadline, places=2)

                # 2) switch_account 暂停前复查重新排队时必须沿用原 since/deadline，不得无限续命
                busy_item = [{"wrap_pid": 9955, "keep_id": "K55", "label": "#K55", "project": "p", "blocking_busy": True, "needs_resume": True, "has_side_effect": False, "uncertain": False, "had_user_draft": False, "summary_text": "新任务", "inflight": {"blocking_busy": True}}]
                with mock.patch.object(engine, "load_live_instances", return_value=[{"wrap_pid": 9955, "child_pid": 9956, "keep_id": "K55", "agent": "agy", "state": "running"}]), \
                     mock.patch.object(engine, "get_unmanaged_processes", return_value=[]), \
                     mock.patch.object(svc, "_scan_agent_inflight_work", side_effect=[[], busy_item]):
                    c_re, r_re = svc.switch_account(
                        target="b@example.com",
                        agent="agy",
                        busy_policy="wait",
                        _preserve_wait_since=orig_since,
                        _preserve_wait_deadline=orig_deadline,
                    )
                self.assertEqual(c_re, 202, r_re)
                self.assertAlmostEqual(svc._pending_manual_switch["agy"]["since"], orig_since, places=2)
                self.assertAlmostEqual(svc._pending_manual_switch["agy"]["deadline"], orig_deadline, places=2)

                # 3) 非 busy_lock 的硬失败（如 500 凭据失败）-> 移除队列但必须写日志并桌面通知用户，绝不无声消失
                svc._pending_manual_switch["agy"]["next_check_at"] = 0.0
                svc._pending_manual_switch["agy"]["in_flight"] = False
                done_err = threading.Event()

                def _fake_sw_err(*a, **kw):
                    done_err.set()
                    return 500, {"ok": False, "error": "凭据读取失败"}

                with mock.patch.object(svc, "_scan_agent_inflight_work", return_value=[]), \
                     mock.patch.object(svc, "switch_account", side_effect=_fake_sw_err), \
                     mock.patch.object(svc, "_notify_desktop") as m_ntf:
                    svc._tick_deferred_switches(now=time.time())
                    self.assertTrue(done_err.wait(2.0))
                    time.sleep(0.05)
                self.assertNotIn("agy", svc._pending_manual_switch)
                self.assertTrue(m_ntf.called, "等待切号失败时必须通知用户")

    def test_r6_step_classification_prefers_commandline_over_swarm_substring(self) -> None:
        """复审 #6：CommandLine 里含 swarm / invoke_subagent 字样时必须按命令分类，保留 has_side_effect 与 IsDaemon。"""
        from core.adapters import agy as agy_mod

        with tempfile.TemporaryDirectory() as td:
            stack, st_root, agy_home = self._patch_env(Path(td))
            with stack:
                cid = "e6666666-6666-4666-8666-666666666666"
                self._create_agy_db(
                    agy_home,
                    cid,
                    [
                        (601, 132, 2, 'call_s1 run_command {"CommandLine":"git push origin swarm-fix","toolSummary":"Push swarm branch","IsDaemon":false}'),
                        (602, 132, 2, 'call_s2 run_command {"CommandLine":"node invoke_subagent_dev_server.js","toolSummary":"Dev server","IsDaemon":true}'),
                    ],
                )
                agy_mod.clear_agy_inflight_cache()
                ok_r, parsed = agy_mod._read_agy_db_running_steps(cid, bypass_cache=True)
                self.assertTrue(ok_r)
                self.assertEqual(parsed["subagents"], [], "命令行含 swarm/invoke_subagent 不得误判为子代理")
                self.assertEqual(len(parsed["tasks"]), 1)
                self.assertTrue(parsed["has_side_effect"], "git push 必须保留副作用标记")
                self.assertEqual(len(parsed["daemons"]), 1, "IsDaemon=true 必须归类到 daemons")

    def test_r7_draft_terminal_blocks_wait_and_valley_warns_before_forced_no_false_preserved_claim(self) -> None:
        """复审 #7：含未发草稿的终端在等待/低谷期算作不宜打断，强制兜底前通知用户，日志/提示不得谎称草稿已保留或未覆盖。"""
        from unittest import mock

        with tempfile.TemporaryDirectory() as td:
            stack, st_root, agy_home = self._patch_env(Path(td))
            with stack:
                svc = self._make_svc()
                cid = "e7777777-7777-4777-8777-777777777777"
                inst_draft = {"wrap_pid": 9971, "child_pid": 9972, "keep_id": "K71", "agent": "agy", "state": "running", "last_conversation_id": cid, "project_display": "demo"}
                with mock.patch.object(engine, "_detect_terminal_has_user_draft", return_value=True):
                    scan = svc._scan_agent_inflight_work("agy", [inst_draft], bypass_cache=True)
                self.assertEqual(len(scan), 1)
                self.assertTrue(scan[0]["had_user_draft"])
                self.assertTrue(scan[0]["blocking_busy"], "有未发草稿的终端在等待期内应算作不宜打断")

                # 自动切号触底强制切号时若存在未发草稿 -> 必须先桌面通知用户
                cfg = ui_config.load_ui_config()
                cfg["switch_policy"]["auto_switch_enabled"] = True
                cfg["switch_policy"]["low_quota_threshold"] = 10
                cfg["switch_policy"]["auto_switch_hard_floor_pct"] = 1.5
                ui_config.save_ui_config(cfg)
                now_iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
                accs = {
                    "agy": [
                        {"user": "a@example.com", "active": True, "on": True, "source": "magpie", "quota_read_at": now_iso, "windows": [{"label": "Gemini", "remaining": 1.0}]},
                        {"user": "b@example.com", "active": False, "on": True, "source": "magpie", "quota_read_at": now_iso, "windows": [{"label": "Gemini", "remaining": 95.0}]},
                    ]
                }
                with mock.patch.object(svc, "_scan_agent_inflight_work", return_value=scan), \
                     mock.patch.object(svc, "switch_account", return_value=(200, {"ok": True})), \
                     mock.patch.object(svc, "_notify_desktop") as m_draft_ntf:
                    svc._maybe_auto_switch(accs, {}, cfg, async_run=False)
                self.assertTrue(m_draft_ntf.called, "强制切号打断含草稿终端前必须通知用户")
                self.assertIn("草稿", " ".join(str(a) for a in m_draft_ntf.call_args[0]))

    def test_r8_zero_byte_wal_ignored_on_repeated_readonly_scans_while_nonempty_wal_still_busy(self) -> None:
        """补修复审：WAL 模式空闲库正常关闭后无 -wal，连续 3 次只读扫描（即使 SQLite 新建 0 字节 -wal）均须判空闲；
        非空 -wal 刚写入时仍须判忙。"""
        import sqlite3
        from core.adapters import agy as agy_mod

        with tempfile.TemporaryDirectory() as td:
            stack, st_root, agy_home = self._patch_env(Path(td))
            with stack:
                cid = "e8888888-8888-4888-8888-888888888888"
                db_path = agy_home / "conversations" / f"{cid}.db"
                db_path.parent.mkdir(parents=True, exist_ok=True)
                wal_path = agy_home / "conversations" / f"{cid}.db-wal"
                con = sqlite3.connect(str(db_path))
                con.execute("PRAGMA journal_mode=WAL")
                con.execute("CREATE TABLE steps (idx INTEGER PRIMARY KEY, step_type INTEGER, status INTEGER, step_payload BLOB)")
                con.execute("INSERT INTO steps VALUES (1, 14, 3, ?)", (b"hello",))
                con.execute("INSERT INTO steps VALUES (2, 15, 3, ?)", (b"done",))
                con.commit()
                con.close()
                # 正常关闭后清理并回拨 db 与 transcript mtime，确保是历史空闲会话且无 -wal
                old_ts = time.time() - 120.0
                if wal_path.exists():
                    wal_path.unlink()
                os.utime(db_path, (old_ts, old_ts))
                self._write_transcript(
                    agy_home,
                    cid,
                    [{"step_index": 2, "type": "PLANNER_RESPONSE", "status": "DONE"}],
                    mtime=old_ts,
                )

                ad = agy_mod.AgyAdapter()
                for round_i in range(3):
                    inf = ad.inspect_inflight_work(cid, state="running", proc_graph={}, bypass_cache=True)
                    self.assertFalse(inf["blocking_busy"], f"第 {round_i + 1} 次连续只读扫描不应被 0 字节 -wal 误判为忙: {inf}")
                    self.assertEqual(ad.detect_activity(cid, active_window_sec=5.0), "idle")
                    tail_d = ad._tail_activity(cid, time.time())
                    self.assertIsNotNone(tail_d)
                    self.assertEqual(tail_d["activity"], "idle")

                # 显式验证 0 字节 -wal 新建在当前时间仍判空闲
                wal_path.write_bytes(b"")
                self.assertEqual(ad.detect_activity(cid, active_window_sec=5.0), "idle")
                self.assertEqual(ad._tail_activity(cid, time.time())["activity"], "idle")
                self.assertFalse(ad.inspect_inflight_work(cid, state="running", proc_graph={}, bypass_cache=True)["blocking_busy"])

                # 非空 -wal 刚写入 -> 仍须判为 generating / blocking_busy=True
                wal_path.write_bytes(b"real sqlite wal frame bytes")
                self.assertEqual(ad.detect_activity(cid, active_window_sec=5.0), "generating")
                self.assertEqual(ad._tail_activity(cid, time.time())["activity"], "generating")
                inf_nonempty = ad.inspect_inflight_work(cid, state="running", proc_graph={}, bypass_cache=True)
                self.assertTrue(inf_nonempty["blocking_busy"])

    def test_r9_auto_switch_concurrent_refresh_serialized_no_stale_defer_or_double_switch(self) -> None:
        """十一复审：用可控同步点精确构造“判断期间后台刷新完成并带另一份旧账号数据并发进入 _maybe_auto_switch”，
        断言同一 CLI 同一时刻最多 1 个评估执行、决定立即切号后零残留延后记录、仅切号 1 次；
        并验证 shutdown_background_tasks() 会等待后台刷额线程结束，不再写已清理的状态目录。"""
        from unittest import mock

        with tempfile.TemporaryDirectory() as td:
            stack, st_root, agy_home = self._patch_env(Path(td))
            with stack:
                svc = self._make_svc()
                cfg = ui_config.load_ui_config()
                cfg["switch_policy"]["auto_switch_enabled"] = True
                cfg["switch_policy"]["low_quota_threshold"] = 10
                cfg["switch_policy"]["auto_switch_hard_floor_pct"] = 1.5
                ui_config.save_ui_config(cfg)

                # 可控同步点：主判断进入 _scan_agent_inflight_work 时通知刷新线程携旧快照调用 _maybe_auto_switch，
                # 验证刷新线程必须阻塞等待主判断释放 per-agent eval_lock，且进入后因 decided_at/cooldown 直接丢弃。
                in_main_scan = threading.Event()
                release_main_scan = threading.Event()
                refresh_entered_maybe = threading.Event()
                refresh_done = threading.Event()
                overlap_detected = False
                active_evals = 0
                eval_cnt_lock = threading.Lock()

                old_snap_mono = time.monotonic() - 1.0
                now_iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
                main_accs = {
                    "agy": [
                        {"user": "cur@example.com", "active": True, "on": True, "source": "magpie", "quota_read_at": now_iso, "windows": [{"label": "Gemini", "remaining": 1.0}]},
                        {"user": "backup@example.com", "active": False, "on": True, "source": "magpie", "quota_read_at": now_iso, "windows": [{"label": "Gemini", "remaining": 95.0}]},
                    ]
                }
                stale_refresh_accs = {
                    "agy": [
                        {"user": "a@example.com", "active": True, "on": True, "source": "magpie", "quota_read_at": now_iso, "windows": [{"label": "Gemini", "remaining": 8.0}]},
                        {"user": "c@example.com", "active": False, "on": True, "source": "magpie", "quota_read_at": now_iso, "windows": [{"label": "Gemini", "remaining": 90.0}]},
                    ]
                }
                busy_scan_item = [{
                    "wrap_pid": 9981, "keep_id": "K81", "label": "#K81", "project": "demo",
                    "blocking_busy": True, "needs_resume": True, "has_side_effect": False,
                    "uncertain": False, "had_user_draft": False, "summary_text": "后台任务 1 个",
                    "inflight": {"blocking_busy": True, "needs_resume": True},
                }]

                def _controlled_scan(ag_i, *a, **kw):
                    nonlocal overlap_detected, active_evals
                    with eval_cnt_lock:
                        active_evals += 1
                        if active_evals > 1:
                            overlap_detected = True
                    try:
                        if not in_main_scan.is_set():
                            in_main_scan.set()
                            # 等刷新线程已真正尝试进入 _maybe_auto_switch（并被 per-agent 锁串行挡在门外）再继续
                            release_main_scan.wait(timeout=2.0)
                        return list(busy_scan_item)
                    finally:
                        with eval_cnt_lock:
                            active_evals -= 1

                sw_calls: list[str] = []

                def _fake_sw(*a, **kw):
                    sw_calls.append(str(kw.get("target") or (a[0] if a else "")))
                    return 200, {"ok": True}

                def _refresh_thread() -> None:
                    in_main_scan.wait(timeout=2.0)
                    refresh_entered_maybe.set()
                    # 模拟后台刷新完成并带另一份旧账号数据并发进入 _maybe_auto_switch
                    svc._maybe_auto_switch(stale_refresh_accs, {}, cfg, async_run=False, snapshot_mono=old_snap_mono)
                    refresh_done.set()

                try:
                    with mock.patch.object(svc, "_scan_agent_inflight_work", side_effect=_controlled_scan), \
                         mock.patch.object(svc, "switch_account", side_effect=_fake_sw):
                        t_ref = threading.Thread(target=_refresh_thread, daemon=True)
                        t_ref.start()
                        # 等刷新线程开始进入 _maybe_auto_switch 后再放行主扫描
                        def _releaser() -> None:
                            refresh_entered_maybe.wait(timeout=2.0)
                            # 等待极短片刻让刷新线程抵达到 eval_lock 竞争点
                            time.sleep(0.03)
                            release_main_scan.set()
                        threading.Thread(target=_releaser, daemon=True).start()

                        trig = svc._maybe_auto_switch(main_accs, {}, cfg, async_run=False)
                        self.assertTrue(refresh_done.wait(timeout=3.0), "并发刷新线程应在主判断释放锁后顺利退出")
                        t_ref.join(timeout=1.0)

                    self.assertFalse(overlap_detected, "同一 CLI 不得并发进入两个自动切号评估")
                    self.assertEqual(trig, [("agy", "backup@example.com")])
                    self.assertEqual(sw_calls, ["backup@example.com"], "并发刷新完成后绝不得重复切号")
                    self.assertNotIn("agy", svc._deferred_auto_switch, "已决定立即切号后旧刷新数据绝不得写回延后记录")

                    # 2) 验证 shutdown_background_tasks() 会等待被追踪的后台线程结束，不再写已删除目录
                    bg_started = threading.Event()
                    bg_finished = threading.Event()

                    def _slow_bg() -> None:
                        bg_started.set()
                        time.sleep(0.08)
                        bg_finished.set()

                    svc._spawn_bg_thread(_slow_bg, name="sk-test-join")
                    self.assertTrue(bg_started.wait(timeout=1.0))
                    svc.shutdown_background_tasks(join_timeout=2.0)
                    self.assertTrue(bg_finished.is_set(), "shutdown_background_tasks 必须等待被追踪后台线程收尾")
                finally:
                    svc.shutdown_background_tasks()


if __name__ == "__main__":
    unittest.main()
