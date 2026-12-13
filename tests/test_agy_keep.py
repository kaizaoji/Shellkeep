#!/usr/bin/env python3
"""agy-keep 单元测试、配置持久化、HTTP API 鉴权/换新 Key 与跨进程信号端到端验证。"""

from __future__ import annotations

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
            env["AGY_KEEP_STATE_DIR"] = str(state_dir)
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
        self.assertIn("AGY_KEEP_WRAPPED", script)
        self.assertIn("AGY_KEEP_NO_WRAP", script)
        self.assertIn("codex-wrap", script)
        self.assertIn("claude-wrap", script)
        self.assertIn("AGY_KEEP_WRAP_BIN=codex-magpie", script)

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
            env["AGY_KEEP_STATE_DIR"] = str(state_dir)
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

        def _restore():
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
            env["AGY_KEEP_STATE_DIR"] = str(engine.STATE_ROOT)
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
                # 1) 等待受管实例上线
                deadline = time.time() + 10.0
                while time.time() < deadline:
                    insts = engine.load_live_instances(cleanup_stale=True, agent="agy")
                    if insts and insts[0].get("state") == "running" and insts[0].get("child_pid"):
                        break
                    time.sleep(0.1)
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
                    lines = [l for l in runs_log.read_text(encoding="utf-8").splitlines() if l.strip()]
                    if len(lines) >= 2:
                        break
                    time.sleep(0.1)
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
                    lines = [l for l in runs_log.read_text(encoding="utf-8").splitlines() if l.strip()]
                    if len(lines) >= 3:
                        break
                    time.sleep(0.1)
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
                def _fake_native_switch(self_np, target, agent="agy"):
                    native_calls.append((target, agent))
                    ui_config.update_ui_config_atomic(lambda c: c["standalone_active_users"].__setitem__(agent, target))
                    return True, f"已切换到独立槽位 {target}"

                with mock.patch.object(engine, "load_live_instances", return_value=[]), \
                     mock.patch.object(engine, "list_live_processes", return_value=[]), \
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

                # 3. 非 AGY 平台（如 Codex）的非活跃本地独立槽位点单号刷新仍必须拒绝，防止串读当前活跃账号额度；
                #    而 AGY 本地槽位现已支持通过 0700 隔离 HOME 独立查额，无保存在 Keychain 凭据时返回明确缺失错误
                ui_config.update_ui_config_atomic(
                    lambda c: c.__setitem__(
                        "standalone_slots",
                        [{"user": "inactive_local@openai.com", "cli_agent": "codex", "has_keychain_slot": True}],
                    )
                )
                dummy = DummyProvider()
                dummy.name = "magpie"
                dummy.refresh_quota = lambda ag, u=None: (True, "ok")  # type: ignore[attr-defined]
                svc._resolve_provider = lambda _cfg: dummy  # type: ignore[method-assign]
                svc._cached_accounts_by_agent = {"agy": dummy.list_accounts("agy"), "codex": [], "claude": [], "copilot": [], "kimi": [], "deepseek": []}
                code_ref, res_ref = svc.refresh_account_quota({"user": "inactive_local@openai.com", "agent": "codex"})
                self.assertEqual(code_ref, 400)
                self.assertIn("未激活", res_ref.get("error", ""))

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
                svc.switch_account = lambda target=None, auto_best=False, agent="agy", progress_id="": (switched_targets.append(str(target)) or 200, {"ok": True})  # type: ignore[method-assign]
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
sys.stdout.write(f"Antigravity CLI ({tier_banner})\\n")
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

                # 3. 不切换账号，直接刷新处于「非激活」状态的备用槽位 u2@gmail.com 额度（隔离 HOME 查额）
                svc._cached_accounts_by_agent = {"agy": accs}
                code_ref, res_ref = svc.refresh_account_quota({"agent": "agy", "user": "u2@gmail.com"})
                self.assertEqual(code_ref, 200, res_ref)
                self.assertEqual(fake_oauth_file.read_text(encoding="utf-8"), u1_live_before, "刷新非活跃槽位不得改动当前活跃凭据")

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
                    magpie_mod._run_cmd_in_pgrp([str(spawner)], timeout=0.6)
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
                self.assertEqual(magpie_mod._AGENT_FAIL_STREAK.get("codex"), 1)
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


if __name__ == "__main__":
    unittest.main()
