"""crash 启动期致命、不可重试错误检测（2026-12-05 真实事故：vmlinux/vmcore 内核
版本不匹配）的回归测试。

背景：生产日志显示同一 (vmcore, vmlinux) 组合在约 3.5 分钟内被反复拉起 8 次
`crash` 子进程，每次都在等待 `crash> ` 提示符阶段死于 `[Errno 5] I/O error`，
而真实死因（`WARNING: kernel version inconsistency between vmlinux and
dumpfile`）从未被记录到日志——`_read_until_prompt` 的 EOF 分支会记录缓冲区
尾部，但 OSError/EIO 分支当时完全没有记录任何缓冲区内容。

本文件覆盖三层修复：
1. `_detect_fatal_crash_startup_error`：纯函数，扫描完整缓冲区（而非尾部切片）
   识别已知致命特征词，跨平台可跑。
2. session/pool 两层"不再重试、不再重建会话"：仅 POSIX 可跑（PersistentCrashSession
   需要真实 PTY），Windows 自动跳过。
3. `collect_crash_init_data` 的 Stage 0 短路收尾 + `TOOL_ERROR_PREFIXES` 新前缀：
   跨平台可跑（mock dispatch_crash_commands，不涉及真实 PTY）。
"""

from __future__ import annotations

import asyncio
import os
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, patch

root = Path(__file__).resolve().parents[1]
src_pkg = types.ModuleType("src")
src_pkg.__path__ = [str(root / "src")]
sys.modules.setdefault("src", src_pkg)
react_pkg = types.ModuleType("src.react")
react_pkg.__path__ = [str(root / "src" / "react")]
sys.modules.setdefault("src.react", react_pkg)

from src.mcp_tools.crash.session_pool import (  # noqa: E402
    CRASH_FATAL_ERROR_PREFIX,
    CrashSessionConfig,
    CrashSessionPool,
    CrashStartupFatalError,
    PersistentCrashSession,
    _detect_fatal_crash_startup_error,
    is_pty_available,
)
from src.react import nodes as nodes_module  # noqa: E402
from src.react.nodes import TOOL_ERROR_PREFIXES, collect_crash_init_data  # noqa: E402


def _base_state(**overrides: object) -> dict:
    state = {
        "vmcore_path": "/var/crash/Case_04018331/vmcore",
        "vmlinux_path": "/usr/lib/debug/lib/modules/4.18.0-425.19.2.el8_7.x86_64/vmlinux",
        "vmcore_dmesg_path": "/var/crash/Case_04018331/vmcore-dmesg.txt",
        "messages": [],
        "step_count": 0,
        "managed_gates": {},
        "gate_transition_history": [],
    }
    state.update(overrides)
    return state


# ---------------------------------------------------------------------------
# 1. _detect_fatal_crash_startup_error：纯函数，跨平台
# ---------------------------------------------------------------------------


class FatalStartupErrorDetectionTests(unittest.TestCase):
    def test_detects_kernel_version_inconsistency_case_insensitively(self) -> None:
        buf = (
            b"crash 8.0.3-1.el9" + bytes([10])
            + b"WARNING: Kernel Version Inconsistency between vmlinux and dumpfile" + bytes([10])
        )
        reason = _detect_fatal_crash_startup_error(buf)
        self.assertEqual(reason, "kernel version inconsistency")

    def test_detects_fatal_line_even_when_followed_by_long_noise_burst(self) -> None:
        # 复现真实事故：致命行之后紧跟几十行不相关的 seek error 刷屏。检测必须扫描
        # 完整缓冲区，不能像旧版 EOF/EIO 分支那样只保留最后 300/500 字节的尾巴，
        # 否则这行真正的根因会被噪音挤出缓冲区窗口之外。
        nl = bytes([10])
        header = (
            b"WARNING: kernel version inconsistency between vmlinux and dumpfile" + nl + nl
        )
        noise = b"".join(
            (
                "crash: seek error: kernel virtual address: ffff985%04x  "
                % i
                + 'type: "current_task (per_cpu)"'
            ).encode() + nl
            for i in range(60)
        )
        buf = header + noise
        self.assertGreater(len(noise), 500)
        reason = _detect_fatal_crash_startup_error(buf)
        self.assertEqual(reason, "kernel version inconsistency")

    def test_returns_none_for_unrelated_output(self) -> None:
        nl = bytes([10])
        buf = (
            b"crash 8.0.3-1.el9" + nl + b"Copyright (C) 2002-2022  Red Hat, Inc." + nl
            + b"For help, type \"help\"." + nl + nl + b"crash> "
        )
        self.assertIsNone(_detect_fatal_crash_startup_error(buf))

    def test_empty_buffer_returns_none(self) -> None:
        self.assertIsNone(_detect_fatal_crash_startup_error(b""))


# ---------------------------------------------------------------------------
# 2. session / pool 两层"命中致命错误后不再重试、不再重建会话"
#    仅 POSIX 可跑（PersistentCrashSession 构造即要求真实 pty/termios）。
# ---------------------------------------------------------------------------

# 模拟真实事故：进程启动后打印版本不匹配警告 + 一截 seek error 噪音，随后立即以
# exit_code=1 退出（不会刷出 `crash> ` 提示符）。每次被拉起时都在 spawn_counter_path
# 追加一行，供测试断言"总共只被拉起过几次"。用 chr(10) 而非字符串里写转义的 \\n，
# 避免多层字符串/文件写入之间的转义歧义。
FATAL_MOCK_CRASH_SCRIPT = chr(10).join([
    "import sys",
    "",
    "vmlinux = sys.argv[-3]",
    "vmcore = sys.argv[-2]",
    "spawn_counter_path = sys.argv[-1]",
    "",
    "with open(spawn_counter_path, 'a', encoding='utf-8') as f:",
    "    f.write('spawned' + chr(10))",
    "",
    "lines = [",
    "    'crash 8.0.3-1.el9',",
    "    'Copyright (C) 2002-2022  Red Hat, Inc.',",
    "    '',",
    '    \'For help, type "help".\',',
    "    '',",
    "    'WARNING: kernel version inconsistency between vmlinux and dumpfile',",
    "    '',",
    '    \'crash: seek error: kernel virtual address: ffff9853bfc15c40  type: "current_task (per_cpu)"\',',
    "]",
    "sys.stdout.write(chr(10).join(lines) + chr(10))",
    "sys.stdout.flush()",
    "sys.exit(1)",
])


@unittest.skipUnless(is_pty_available(), "Requires POSIX pty/termios")
class CrashFatalStartupPtyIntegrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory(prefix="crash_fatal_startup_test_")
        self._script_path = os.path.join(self._tmpdir.name, "fatal_mock_crash.py")
        with open(self._script_path, "w", encoding="utf-8") as f:
            f.write(FATAL_MOCK_CRASH_SCRIPT)
        self._spawn_counter_path = os.path.join(self._tmpdir.name, "spawn_counter.txt")

        self.vmcore = os.path.join(self._tmpdir.name, "vmcore")
        self.vmlinux = os.path.join(self._tmpdir.name, "vmlinux")
        for p in (self.vmcore, self.vmlinux):
            with open(p, "w", encoding="utf-8") as f:
                f.write("dummy")

    def tearDown(self) -> None:
        self._tmpdir.cleanup()

    def _spawn_count(self) -> int:
        if not os.path.exists(self._spawn_counter_path):
            return 0
        with open(self._spawn_counter_path, "r", encoding="utf-8") as f:
            return sum(1 for _ in f)

    def _fatal_cmd_builder(self, _bin: str, vmlinux_path: str, vmcore_path: str) -> list:
        return [
            sys.executable,
            "-u",
            self._script_path,
            vmlinux_path,
            vmcore_path,
            self._spawn_counter_path,
        ]

    def test_session_marks_fatal_without_restart_and_rejects_further_commands(self) -> None:
        cfg = CrashSessionConfig(command_timeout_sec=5.0, startup_timeout_sec=5.0)
        sess = PersistentCrashSession(
            self.vmcore, self.vmlinux, cfg, command_builder=self._fatal_cmd_builder
        )
        try:
            # 只应该被拉起过 1 次：命中致命错误后 _start() 不再走"重启再试一次"的
            # 旧路径。
            self.assertEqual(self._spawn_count(), 1)
            self.assertTrue(sess.is_unusable)
            self.assertIsNotNone(sess._fatal_reason)
            self.assertIn("kernel version inconsistency", sess._fatal_reason)

            out = sess.execute("sys")
            self.assertTrue(out.startswith(CRASH_FATAL_ERROR_PREFIX))
            # execute() 命中 _fatal_reason 后直接返回，不应该再尝试 restart()。
            self.assertEqual(self._spawn_count(), 1)

            out2 = sess.execute("bt")
            self.assertTrue(out2.startswith(CRASH_FATAL_ERROR_PREFIX))
            self.assertEqual(self._spawn_count(), 1)
        finally:
            sess.close()

    def test_pool_remembers_fatal_key_and_never_spawns_again(self) -> None:
        cfg = CrashSessionConfig(command_timeout_sec=5.0, startup_timeout_sec=5.0)
        pool = CrashSessionPool(
            cfg, command_builder=self._fatal_cmd_builder, start_reaper=False
        )
        try:
            out1 = pool.execute("sys", self.vmcore, self.vmlinux)
            self.assertTrue(out1.startswith(CRASH_FATAL_ERROR_PREFIX))
            self.assertEqual(self._spawn_count(), 1)

            # 同一 (vmcore, vmlinux) 组合的后续请求（模拟并发批次里排在后面的
            # sys -t / bt / mod）一律直接短路，不应再拉起任何新的 crash 子进程。
            out2 = pool.execute("sys -t", self.vmcore, self.vmlinux)
            self.assertTrue(out2.startswith(CRASH_FATAL_ERROR_PREFIX))
            out3 = pool.execute("bt", self.vmcore, self.vmlinux)
            self.assertTrue(out3.startswith(CRASH_FATAL_ERROR_PREFIX))
            self.assertEqual(self._spawn_count(), 1)

            key = pool._normalize_key(self.vmcore, self.vmlinux)
            self.assertIn(key, pool._fatal_keys)
            self.assertEqual(pool.stats()["fatal_vmcore_count"], 1)

            # 人工恢复入口：evict() 清除致命标记（例如用户已换上匹配的 vmlinux）。
            pool.evict(self.vmcore, self.vmlinux)
            self.assertNotIn(key, pool._fatal_keys)
        finally:
            pool.close_all()


# ---------------------------------------------------------------------------
# 3. collect_crash_init_data 的 Stage 0 短路收尾 + TOOL_ERROR_PREFIXES
#    跨平台可跑（mock dispatch_crash_commands，不涉及真实 PTY）。
# ---------------------------------------------------------------------------


class PoolToleratesSessionDoublesWithoutFatalReasonTests(unittest.TestCase):
    """P1 回归专项：pool.execute() 读取 fatal 状态时不能假设会话对象实现
    `fatal_reason`——测试替身（见 tests/test_crash_session_pool.py 里大量既有
    用例）本来就没有这个属性，必须用 getattr 兜底，否则会在那些既有测试里
    触发 AttributeError。
    """

    def test_execute_does_not_raise_when_session_double_lacks_fatal_reason(self) -> None:
        import src.mcp_tools.crash.session_pool as sp_mod

        class _FakeSessionWithoutFatalReason:
            def __init__(self, vmcore_path, vmlinux_path, config, command_builder=None):
                self.vmcore_path = vmcore_path
                self.vmlinux_path = vmlinux_path
                self.config = config
                self.last_used_at = 0.0
                self.command_count = 0
                self.restart_count = 0
                self.pid = 999
                self.is_unusable = False
                # 故意不定义 fatal_reason，复现既有测试替身的真实形态。

            def loaded_modules_snapshot(self):
                return []

            def execute(self, cmd, **kw):
                return f"FAKE:{cmd}"

            def close(self, *, reason="unspecified"):
                pass

            def is_alive(self):
                return True

            def rss_kb(self):
                return 0

        orig_cls = sp_mod.PersistentCrashSession
        sp_mod.PersistentCrashSession = _FakeSessionWithoutFatalReason  # type: ignore[assignment]
        try:
            pool = sp_mod.CrashSessionPool(start_reaper=False)
            try:
                out = pool.execute("sys", "/tmp/a.vmcore", "/tmp/a.vmlinux")
            finally:
                pool.close_all()
        finally:
            sp_mod.PersistentCrashSession = orig_cls
        self.assertEqual(out, "FAKE:sys")


class ToolErrorPrefixesSanityTests(unittest.TestCase):
    def test_tool_error_prefixes_cover_both_crash_session_error_variants(self) -> None:
        self.assertIn("[CRASH SESSION ERROR]", TOOL_ERROR_PREFIXES)
        self.assertIn("[CRASH FATAL ERROR]", TOOL_ERROR_PREFIXES)

    def test_tool_error_prefixes_stay_in_sync_with_session_pool_constants(self) -> None:
        # nodes.py 的 TOOL_ERROR_PREFIXES 里这两个字面量，与 session_pool.py 的
        # CRASH_SESSION_ERROR_PREFIX / CRASH_FATAL_ERROR_PREFIX 必须保持一致；
        # 刻意不让 nodes.py 直接 import session_pool 模块（避免 ReAct 执行器层
        # 钻进某个具体 MCP provider 的内部实现），因此靠这条测试在两者漂移时
        # 立刻失败，而不是依赖人工记忆同步两处字面量。
        from src.mcp_tools.crash.session_pool import (
            CRASH_FATAL_ERROR_PREFIX,
            CRASH_SESSION_ERROR_PREFIX,
        )

        self.assertIn(CRASH_SESSION_ERROR_PREFIX, TOOL_ERROR_PREFIXES)
        self.assertIn(CRASH_FATAL_ERROR_PREFIX, TOOL_ERROR_PREFIXES)


class CollectCrashInitDataFatalShortCircuitTests(unittest.TestCase):
    """模拟 Stage 0 并发派发的四个命令里，任一命令命中致命错误即短路收尾。"""

    @staticmethod
    def _run_with_outputs(outputs_by_cmd: dict) -> dict:
        state = _base_state()

        async def fake_dispatch(commands, _state):
            return [(cmd, outputs_by_cmd.get(cmd, "")) for cmd in commands]

        with patch.object(
            nodes_module, "dispatch_crash_commands", AsyncMock(side_effect=fake_dispatch)
        ):
            return asyncio.run(collect_crash_init_data(state))

    def test_fatal_crash_error_short_circuits_before_llm_without_touching_dmesg(self) -> None:
        fatal_text = (
            "[CRASH FATAL ERROR] Crash session for /var/crash/Case_04018331/vmcore "
            "cannot be started: kernel version inconsistency. This is not retryable."
        )
        result = self._run_with_outputs(
            {
                "sys": fatal_text,
                "sys -t": fatal_text,
                "bt": fatal_text,
                "mod": fatal_text,
            }
        )
        self.assertIsNotNone(result.get("error"))
        self.assertTrue(result["error"]["is_error"])
        self.assertEqual(result["error"]["message"], fatal_text)
        self.assertEqual(result["error"]["node"], nodes_module.collect_crash_init_data_node)
        # 短路收尾：不应该产出进入 LLM 轮次用的 HumanMessage prompt。
        self.assertNotIn("messages", result)

    def test_non_fatal_session_error_does_not_short_circuit(self) -> None:
        # [CRASH SESSION ERROR] 只是"可能重试"的会话失效提示，不应触发 Stage 0 的
        # 致命短路——仍按旧逻辑把它当成普通命令输出汇总进 prompt，留给后续 ReAct
        # 循环的 tool_error 识别与 replan 机制处理。
        session_error_text = (
            "[CRASH SESSION ERROR] Crash session for /var/crash/Case_04018331/vmcore "
            "is no longer usable; it must be recreated."
        )
        result = self._run_with_outputs(
            {
                "sys": session_error_text,
                "sys -t": "",
                "bt": "",
                "mod": "",
            }
        )
        self.assertIsNone(result.get("error"))
        self.assertIn("messages", result)


if __name__ == "__main__":
    unittest.main()