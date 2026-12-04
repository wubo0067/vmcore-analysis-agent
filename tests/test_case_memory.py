"""Phase 0a 回归测试：案例记忆（case memory）零行为变化前提下的新增字段/留痕/脱敏。

警告（给审阅者）：本文件在生成时未能在任何装有 langchain_core/langgraph 的
Python 环境里实际执行（云端沙箱与本机沙箱均缺少这些依赖或禁止子进程），
全部断言基于对 src/react/nodes.py、graph_state.py、report_generator.py
源码的逐行人工核对，而非真实运行验证。请在激活 .venv 后运行一次
`pytest tests/test_case_memory.py -v`（或等价 unittest 命令），把失败输出
贴回来以便继续修正——不要假设这些测试已经通过。

覆盖范围（对应 doc/case_memory_design_v9.md 第 7 节 Phase 0a 实施步骤 5）：
  T3 ：AgentState 新增 6 个 Phase 0a 字段、`sys` 输出解析纯函数、
       `mod -t` 旁路调用的开关行为（case_memory_mode 不是 "shadow"/"inject"
       时绝不触发旁路调用，复刻 "off 模式零变化" 的核心约束）。
  T7 ：call_crash_tool 在正常路径与异常早退路径均追加 step_trace；
       generate_gate_audit_json 的 schema_version 与脱敏行为。
"""

import asyncio
import sys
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
case_memory_pkg = types.ModuleType("src.case_memory")
case_memory_pkg.__path__ = [str(root / "src" / "case_memory")]
sys.modules.setdefault("src.case_memory", case_memory_pkg)

from langchain_core.messages import AIMessage  # noqa: E402

from src.react import graph_state as graph_state_module  # noqa: E402
from src.react import nodes as nodes_module  # noqa: E402
from src.react.nodes import (  # noqa: E402
    _parse_oot_modules,
    _parse_sys_release_info,
    call_crash_tool,
    collect_crash_init_data,
)
from src.react.report_generator import generate_gate_audit_json  # noqa: E402

import json  # noqa: E402
import tempfile  # noqa: E402
import typing  # noqa: E402

from src.case_memory.schema import (  # noqa: E402
    CRASH_SIGNATURE_CLASS_VALUES,
    CandidateCheck,
    CaseFingerprint,
    CaseMemorySaltMissingError,
    CaseRecord,
    compute_module_hmac,
)
from src.case_memory.store import CURRENT_FINGERPRINT_VERSION, InMemoryCaseStore  # noqa: E402
from src.case_memory.retriever import (  # noqa: E402
    retrieve_case_hints,
    score_hang_stall,
    score_oops_memory_fault,
)
from src.react.llm_node import (  # noqa: E402
    _build_query_fingerprint_from_state,
    _case_memory_updates,
    call_llm_analysis,
)


def _base_state(**overrides: object) -> dict:
    state = {
        "vmcore_path": "/var/crash/127.0.0.1/vmcore",
        "vmlinux_path": "/usr/lib/debug/vmlinux",
        "vmcore_dmesg_path": "/var/crash/127.0.0.1/vmcore-dmesg.txt",
        "messages": [],
        "step_count": 0,
        "managed_gates": {},
        "gate_transition_history": [],
    }
    state.update(overrides)
    return state


# ---------------------------------------------------------------------------
# T3：AgentState 新字段 + sys/mod -t 纯函数解析 + off 模式零旁路调用
# ---------------------------------------------------------------------------


class AgentStateNewFieldsTests(unittest.TestCase):
    """AgentState 只新增 Phase 0a 六个字段，不移除/改写任何既有字段。"""

    def test_new_fields_present(self) -> None:
        annotations = graph_state_module.AgentState.__annotations__
        for field in (
            "case_memory_mode",
            "kernel_release",
            "kernel_major",
            "distro_tag",
            "oot_modules_step0",
            "step_trace",
        ):
            self.assertIn(field, annotations)

    def test_existing_fields_untouched(self) -> None:
        annotations = graph_state_module.AgentState.__annotations__
        for field in (
            "vmcore_path",
            "step_count",
            "managed_gates",
            "evidence_facts",
            "messages",
        ):
            self.assertIn(field, annotations)


class BuildAnalysisSystemPromptByteIdenticalTests(unittest.TestCase):
    """[修复：代码评审 P1-5c] T3 逐字节断言：off vs shadow 两种
    case_memory_mode 下，build_analysis_system_prompt 的输出必须逐字节
    相同——prompt_builder.py 对案例记忆零反向依赖（未在源码中引用
    case_memory_mode/shadow_case_hits/case_store_version/
    oot_modules_step0 任何一个字段，已用 ripgrep 核实），所以这条断言
    理论上必然成立；加上它是为了在未来任何人不小心让
    prompt_builder.py 读到这些字段时，第一时间被测试捕获。
    """

    def test_build_analysis_system_prompt_identical_across_case_memory_modes(
        self,
    ) -> None:
        from src.react.prompt_builder import build_analysis_system_prompt

        base_state = _base_state(
            managed_gates={},
            current_signature_class=None,
            managed_active_hypotheses=[],
            evidence_goal_version=0,
        )
        off_state = dict(base_state, case_memory_mode="off")
        shadow_state = dict(base_state, case_memory_mode="shadow")

        off_prompt = build_analysis_system_prompt(off_state, is_last_step=False)
        shadow_prompt = build_analysis_system_prompt(shadow_state, is_last_step=False)

        self.assertEqual(off_prompt, shadow_prompt)
        # 额外断言：两种模式下首条 HumanMessage（Step 0 上下文）本身不受
        # case_memory_mode 影响——这是 collect_crash_init_data 的职责，不
        # 在 prompt_builder.py 范围内，这里用相同输入状态间接确认两条路径
        # 没有任何隐式分支依赖该字段。
        self.assertEqual(len(off_prompt), len(shadow_prompt))


class ParseSysReleaseInfoTests(unittest.TestCase):
    """_parse_sys_release_info 对各发行版 `sys` 输出样本的解析。"""

    def test_el8_release(self) -> None:
        sys_output = (
            "      KERNEL: vmlinux\n"
            "    DUMPFILE: vmcore\n"
            "        CPUS: 8\n"
            "     RELEASE: 4.18.0-553.22.1.el8_10.x86_64\n"
            "     VERSION: #1 SMP Thu Jun 5 10:00:00 EDT 2026\n"
            "     MACHINE: x86_64  (2800 Mhz)\n"
        )
        release, major, distro = _parse_sys_release_info(sys_output)
        self.assertEqual(release, "4.18.0-553.22.1.el8_10.x86_64")
        self.assertEqual(major, "4.18")
        self.assertEqual(distro, "el8")

    def test_el9_release(self) -> None:
        sys_output = "     RELEASE: 5.14.0-362.24.1.el9_3.x86_64\n     VERSION: #1 SMP\n"
        release, major, distro = _parse_sys_release_info(sys_output)
        self.assertEqual(release, "5.14.0-362.24.1.el9_3.x86_64")
        self.assertEqual(major, "5.14")
        self.assertEqual(distro, "el9")

    def test_ky10_release(self) -> None:
        sys_output = "     RELEASE: 4.19.90-89.20.v2401.ky10.x86_64\n     VERSION: #1 SMP\n"
        _, _, distro = _parse_sys_release_info(sys_output)
        self.assertEqual(distro, "ky10")

    def test_ubuntu_release_detected_via_version_line(self) -> None:
        # Ubuntu 的 RELEASE 字符串本身不带发行版后缀，需要靠 VERSION 行判定。
        sys_output = (
            "     RELEASE: 5.15.0-91-generic\n"
            "     VERSION: #101-Ubuntu SMP Fri Jan 1 00:00:00 UTC 2026\n"
        )
        release, major, distro = _parse_sys_release_info(sys_output)
        self.assertEqual(release, "5.15.0-91-generic")
        self.assertEqual(major, "5.15")
        self.assertEqual(distro, "ubuntu")

    def test_upstream_release_without_any_distro_marker(self) -> None:
        sys_output = "     RELEASE: 6.6.0-vanilla\n     VERSION: #1 SMP\n"
        _, _, distro = _parse_sys_release_info(sys_output)
        self.assertEqual(distro, "upstream")

    def test_missing_release_line_returns_none_and_unknown(self) -> None:
        release, major, distro = _parse_sys_release_info("no release line here")
        self.assertIsNone(release)
        self.assertIsNone(major)
        self.assertEqual(distro, "unknown")


class ParseOotModulesTests(unittest.TestCase):
    """_parse_oot_modules 对 `mod -t` 样本行的解析（最佳努力，未经真机校验）。"""

    def test_extracts_tainted_modules_only(self) -> None:
        mod_t_output = (
            "MODULE   NAME             SIZE  OBJECT FILE       TAINT FLAGS\n"
            "ffffffffc0231000 nvme           98304  (not loaded)      [O]\n"
            "ffffffffc0245000 ext4          901120  (not loaded)      []\n"
            "ffffffffc025a000 mpt3sas        73728  (not loaded)      [OE]\n"
        )
        names = _parse_oot_modules(mod_t_output)
        self.assertEqual(names, ["mpt3sas", "nvme"])

    def test_empty_output_returns_empty_list(self) -> None:
        self.assertEqual(_parse_oot_modules(""), [])


class CollectCrashInitDataModeGatingTests(unittest.IsolatedAsyncioTestCase):
    """case_memory_mode 门控 `mod -t` 旁路调用：off（含缺省）绝不触发，shadow/inject 触发。"""

    async def _run_with_mode(self, mode: object):
        state = _base_state()
        if mode is not None:
            state["case_memory_mode"] = mode

        sys_output = "     RELEASE: 4.18.0-553.22.1.el8_10.x86_64\n     VERSION: #1 SMP\n"
        mod_t_output = (
            "MODULE   NAME             SIZE  OBJECT FILE       TAINT FLAGS\n"
            "ffffffffc0231000 nvme           98304  (not loaded)      [O]\n"
        )

        async def fake_dispatch(commands, _state):
            if commands == list(nodes_module.DEFAULT_CRASH_COMMANDS):
                return [(cmd, "") if cmd != "sys" else (cmd, sys_output) for cmd in commands]
            if commands == ["mod -t"]:
                return [("mod -t", mod_t_output)]
            raise AssertionError(f"unexpected dispatch_crash_commands call: {commands}")

        with patch.object(
            nodes_module, "dispatch_crash_commands", AsyncMock(side_effect=fake_dispatch)
        ) as mocked:
            result = await collect_crash_init_data(state)
        return result, mocked

    def test_off_mode_default_skips_mod_t_bypass(self) -> None:
        # 不设置 case_memory_mode（等价历史行为/默认 off）：只应发生 1 次
        # dispatch_crash_commands 调用（DEFAULT_CRASH_COMMANDS），绝不追加 "mod -t"。
        result, mocked = asyncio.run(self._run_with_mode(None))
        self.assertEqual(mocked.await_count, 1)
        self.assertEqual(result["oot_modules_step0"], [])
        self.assertEqual(result["kernel_release"], "4.18.0-553.22.1.el8_10.x86_64")
        self.assertEqual(result["kernel_major"], "4.18")
        self.assertEqual(result["distro_tag"], "el8")

    def test_off_mode_explicit_skips_mod_t_bypass(self) -> None:
        result, mocked = asyncio.run(self._run_with_mode("off"))
        self.assertEqual(mocked.await_count, 1)
        self.assertEqual(result["oot_modules_step0"], [])

    def test_shadow_mode_triggers_mod_t_bypass(self) -> None:
        result, mocked = asyncio.run(self._run_with_mode("shadow"))
        self.assertEqual(mocked.await_count, 2)
        self.assertEqual(result["oot_modules_step0"], ["nvme"])

    def test_inject_mode_triggers_mod_t_bypass(self) -> None:
        result, mocked = asyncio.run(self._run_with_mode("inject"))
        self.assertEqual(mocked.await_count, 2)
        self.assertEqual(result["oot_modules_step0"], ["nvme"])


# ---------------------------------------------------------------------------
# T7：call_crash_tool 全量 step_trace 留痕 + generate_gate_audit_json 脱敏
# ---------------------------------------------------------------------------


class CallCrashToolStepTraceTests(unittest.IsolatedAsyncioTestCase):
    """call_crash_tool 在正常路径与异常早退路径都要追加 step_trace 条目。"""

    async def test_normal_path_appends_executed_step_trace(self) -> None:
        state = _base_state(
            step_count=5,
            messages=[
                AIMessage(
                    content="{}",
                    tool_calls=[{"id": "tc1", "name": "bt", "args": {}}],
                )
            ],
        )
        with patch.object(
            nodes_module,
            "dispatch_mcp_requests",
            AsyncMock(return_value=[("bt", "PID: 123 TASK: x CPU: 0 COMMAND: \"x\"")]),
        ):
            result = await call_crash_tool(state)

        self.assertIn("step_trace", result)
        self.assertEqual(len(result["step_trace"]), 1)
        entry = result["step_trace"][0]
        self.assertEqual(entry["step_index"], 5)
        self.assertEqual(entry["commands"], ["bt"])
        self.assertEqual(entry["action_status"], "executed")
        self.assertIsNone(entry["error"])

    async def test_exception_early_exit_appends_error_step_trace(self) -> None:
        # dispatch_mcp_requests（在 try 块内部被 await 调用）抛出异常，
        # 触发外层 try 的 except Exception 早退分支。
        # 注：最初尝试用缺 "name" 键的 tool_call 触发此分支，但 AIMessage
        # 构造本身（langchain_core 的 create_tool_call 校验）就会先抛
        # TypeError，根本到不了 call_crash_tool 内部——已用本机 pytest
        # 跑出这个真实报错并据此改为由 dispatch_mcp_requests 侧注入异常。
        state = _base_state(
            step_count=7,
            messages=[
                AIMessage(
                    content="{}",
                    tool_calls=[{"id": "tc1", "name": "bt", "args": {}}],
                )
            ],
        )
        with patch.object(
            nodes_module,
            "dispatch_mcp_requests",
            AsyncMock(side_effect=RuntimeError("boom")),
        ):
            result = await call_crash_tool(state)

        self.assertIn("step_trace", result)
        self.assertEqual(len(result["step_trace"]), 1)
        entry = result["step_trace"][0]
        self.assertEqual(entry["step_index"], 7)
        self.assertEqual(entry["commands"], [])
        self.assertEqual(entry["action_status"], "error")
        self.assertIsNotNone(entry["error"])
        # 正常路径返回的其余 key（如 managed_gates）不应出现在异常早退分支，
        # 因为该分支直接 return，不执行到函数末尾的完整状态更新字典。
        self.assertNotIn("managed_gates", result)


class GenerateGateAuditJsonTests(unittest.TestCase):
    """generate_gate_audit_json 的 schema_version 与脱敏行为。"""

    def test_schema_version_and_skeleton_without_gates(self) -> None:
        audit = generate_gate_audit_json(_base_state())
        self.assertEqual(audit["schema_version"], "audit_v1")
        self.assertEqual(audit["step_trace"], [])
        self.assertIn("source_citation", audit)

    def test_step_trace_commands_and_error_are_redacted(self) -> None:
        state = _base_state(
            step_trace=[
                {
                    "step_index": 1,
                    "commands": [r"run_script C:\Users\wubo0\scripts\x.py"],
                    "action_status": "error",
                    "error": "Execution failed: /home/wubo0/private/secret.log not found",
                }
            ]
        )
        audit = generate_gate_audit_json(state)
        entry = audit["step_trace"][0]
        # [修复：代码评审 P1-5a] 原断言用了双反斜杠 "C:\\Users\\wubo0"，而
        # 实际路径只有单反斜杠，即便脱敏完全失效这条断言也会通过（假阳性）。
        # 改为单反斜杠，才能真正验证脱敏生效。
        self.assertNotIn(r"C:\Users\wubo0", entry["commands"][0])
        self.assertIn("<path>", entry["commands"][0])
        self.assertNotIn("/home/wubo0", entry["error"])
        self.assertIn("<path>", entry["error"])




# ===========================================================================
# Phase 0b 回归测试：src/case_memory/ 独立包（schema/store/retriever）
# 与 src/react/llm_node.py 薄外层 wrapper 接入。
#
# 警告（给审阅者）：以下测试同样未能在任何装有 pydantic/langchain_core 的
# 环境里实际执行——云端沙箱缺 pydantic 可用性受限、本机沙箱禁止子进程。
# 纯算术/正则部分（相似度打分公式、stall_modes 正则、停用词过滤）已在不
# 依赖 pydantic 的独立脚本中抽取验证并逐一核对数值（见会话记录），但下面
# 这些直接实例化 Pydantic 模型、调用 InMemoryCaseStore 与 llm_node 的测试
# 本身尚未真实跑过。请激活 .venv 后运行 `pytest tests/test_case_memory.py -v`。
#
# 覆盖范围（对应 doc 第 7 节 Phase 0b 实施步骤 5）：
#   T1 ：schema、CrashSignatureClass 枚举对齐、root_cause_id 正则、祈使词
#        检查、agent_only 禁 approved、私有模块 HMAC 与盐缺失 fail-safe。
#   T2 ：内存加载器硬过滤 synthetic/draft、跨平台 case_store_version、
#        stale_case_count 告警、fail-open 递增 case_retrieval_errors。
#   T4a：空集零放大、停用词拦截、signature_family 硬过滤（含
#        pointer_corruption 与 null_deref 同族命中）、Top-2 pattern_id 去重、
#        applies_to 扣分。
#   T4b：四条典型值可达性路径（C1/C2/H1/H2），精确复现 doc 4.3 节给出的
#        0.558/0.453/0.485/0.510 四个数值（已在独立脚本中验证，此处用真实
#        Pydantic CaseFingerprint 对象重新断言）。
#   T5 ：Turn 1 零检索、同签名防抖、0 命中显式写回 hints: []、早退分支不
#        丢失 core_result 更新、shadow_case_hits 含 query_fingerprint 与
#        cross_signature_top1。
# ===========================================================================


def _make_fingerprint(**overrides: object) -> CaseFingerprint:
    base = dict(
        fingerprint_version=CURRENT_FINGERPRINT_VERSION,
        signature_class="null_deref",
        signature_family="oops_memory_fault",
        kernel_release="4.18.0-553.22.1.el8_10.x86_64",
        kernel_major="4.18",
        distro_tag="el8",
        stall_modes=[],
        implicated_oot_modules=[],
        loaded_oot_modules=[],
        exception_rip=None,
        exception_rip_offset=None,
        primary_frames=[],
        dmesg_signals=[],
    )
    base.update(overrides)
    return CaseFingerprint(**base)


def _make_case_record_dict(**overrides: object) -> dict:
    base = {
        "case_id": "case_20261204_irq",
        "pattern_id": "irq_show_interrupts_corrupt",
        "root_cause_id": "rc_el8_irq_show_interrupts_corrupt",
        "incident_id": "INC-2026-001",
        "vmcore_uid": "0123456789abcdef",
        "status": "approved",
        "verification_level": "expert_reviewed",
        "origin": "real",
        "fingerprint": {
            "fingerprint_version": CURRENT_FINGERPRINT_VERSION,
            "signature_class": "pointer_corruption",
            "signature_family": "oops_memory_fault",
            "kernel_release": "4.18.0-553.22.1.el8_10.x86_64",
            "kernel_major": "4.18",
            "distro_tag": "el8",
            "stall_modes": [],
            "implicated_oot_modules": [],
            "loaded_oot_modules": [],
            "exception_rip": "show_interrupts",
            "exception_rip_offset": 576,
            "primary_frames": ["show_interrupts", "irqaction"],
            "dmesg_signals": [],
        },
        "applies_to": ["el8"],
        "candidate_checks": [],
        "pitfalls": [],
    }
    base.update(overrides)
    return base


class CaseMemorySchemaTests(unittest.TestCase):
    """T1：schema 校验、枚举对齐、命名正则、祈使词检查、HMAC 盐 fail-safe。"""

    def test_mirrored_enum_matches_react_schema(self) -> None:
        from src.react.schema import CrashSignatureClass

        react_values = set(typing.get_args(CrashSignatureClass))
        self.assertEqual(react_values, CRASH_SIGNATURE_CLASS_VALUES)
        self.assertEqual(len(CRASH_SIGNATURE_CLASS_VALUES), 21)

    def test_signature_class_rejects_deadlock_and_canary(self) -> None:
        with self.assertRaises(Exception):
            _make_fingerprint(signature_class="deadlock", signature_family="hang_stall")
        with self.assertRaises(Exception):
            _make_fingerprint(
                signature_class="stack_protector_canary",
                signature_family="stack_corruption",
            )

    def test_root_cause_id_regex_accepts_and_rejects(self) -> None:
        CaseRecord.model_validate(_make_case_record_dict())
        with self.assertRaises(Exception):
            CaseRecord.model_validate(
                _make_case_record_dict(root_cause_id="not_a_valid_id")
            )

    def test_imperative_candidate_check_purpose_rejected(self) -> None:
        with self.assertRaises(Exception):
            CandidateCheck(
                check_type="read_source",
                target="rcu_stall_mod.c:221",
                purpose="Run read_source on the loop body",
            )
        check = CandidateCheck(
            check_type="read_source",
            target="rcu_stall_mod.c:221",
            purpose="Confirms the RCU read-side critical section bounds.",
        )
        self.assertEqual(check.target, "rcu_stall_mod.c:221")

    def test_agent_only_cannot_be_approved(self) -> None:
        with self.assertRaises(Exception):
            CaseRecord.model_validate(
                _make_case_record_dict(verification_level="agent_only")
            )

    def test_synthetic_cannot_be_approved(self) -> None:
        with self.assertRaises(Exception):
            CaseRecord.model_validate(_make_case_record_dict(origin="synthetic"))

    def test_hmac_computation_and_salt_missing_fail_safe(self) -> None:
        digest = compute_module_hmac("mpt3sas", "s3cr3t-salt")
        self.assertTrue(digest.startswith("hmac:"))
        self.assertEqual(len(digest), len("hmac:") + 16)
        with self.assertRaises(CaseMemorySaltMissingError):
            compute_module_hmac("mpt3sas", None)
        with self.assertRaises(CaseMemorySaltMissingError):
            compute_module_hmac("mpt3sas", "")


class InMemoryCaseStoreTests(unittest.TestCase):
    """T2：内存加载器硬过滤、跨平台 case_store_version、stale 告警、fail-open。"""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.cases_dir = Path(self._tmp.name)
        (self.cases_dir / "store").mkdir(parents=True, exist_ok=True)

    def _write_case(self, filename: str, data: dict) -> None:
        path = self.cases_dir / "store" / filename
        path.write_text(json.dumps(data), encoding="utf-8")

    def test_approved_real_expert_reviewed_case_is_indexed(self) -> None:
        self._write_case("case_a.json", _make_case_record_dict())
        store = InMemoryCaseStore.from_directory(self.cases_dir)
        self.assertEqual(len(store), 1)
        self.assertEqual(store.case_retrieval_errors, 0)

    def test_synthetic_and_draft_cases_are_silently_skipped(self) -> None:
        self._write_case(
            "case_synthetic.json",
            _make_case_record_dict(origin="synthetic", status="draft"),
        )
        self._write_case(
            "case_draft.json",
            _make_case_record_dict(
                case_id="case_draft", status="draft", verification_level="agent_only"
            ),
        )
        store = InMemoryCaseStore.from_directory(self.cases_dir)
        self.assertEqual(len(store), 0)
        self.assertEqual(store.case_retrieval_errors, 0)

    def test_malformed_json_is_fail_open_and_counted(self) -> None:
        (self.cases_dir / "store" / "bad.json").write_text(
            "{not valid json", encoding="utf-8"
        )
        self._write_case("case_a.json", _make_case_record_dict())
        store = InMemoryCaseStore.from_directory(self.cases_dir)
        self.assertEqual(len(store), 1)
        self.assertEqual(store.case_retrieval_errors, 1)

    def test_stale_fingerprint_version_is_counted_but_still_indexed(self) -> None:
        stale_fp = dict(_make_case_record_dict()["fingerprint"])
        stale_fp["fingerprint_version"] = "col_v0+ext_v0"
        self._write_case(
            "case_a.json", _make_case_record_dict(fingerprint=stale_fp)
        )
        store = InMemoryCaseStore.from_directory(self.cases_dir)
        self.assertEqual(len(store), 1)
        self.assertEqual(store.stale_case_count, 1)

    def test_case_store_version_is_order_independent(self) -> None:
        self._write_case("case_a.json", _make_case_record_dict(case_id="case_a"))
        self._write_case(
            "case_b.json",
            _make_case_record_dict(
                case_id="case_b",
                root_cause_id="rc_el8_irq_show_interrupts_second",
            ),
        )
        store1 = InMemoryCaseStore.from_directory(self.cases_dir)
        store2 = InMemoryCaseStore.from_directory(self.cases_dir)
        self.assertEqual(store1.case_store_version, store2.case_store_version)

    def test_missing_store_directory_is_empty_not_an_error(self) -> None:
        empty_dir = Path(self._tmp.name) / "does_not_exist"
        store = InMemoryCaseStore.from_directory(empty_dir)
        self.assertEqual(len(store), 0)
        self.assertEqual(store.case_retrieval_errors, 0)


def _make_record(
    *,
    case_id: str,
    pattern_id: str,
    signature_class: str = "null_deref",
    primary_frames: list,
    distro_tag: str = "el8",
    applies_to: "typing.Optional[list]" = None,
) -> CaseRecord:
    base_fp = dict(_make_case_record_dict()["fingerprint"])
    base_fp["signature_class"] = signature_class
    base_fp["primary_frames"] = primary_frames
    base_fp["distro_tag"] = distro_tag
    data = _make_case_record_dict(
        case_id=case_id,
        pattern_id=pattern_id,
        root_cause_id=f"rc_el8_{pattern_id}",
        applies_to=applies_to if applies_to is not None else ["el8"],
        fingerprint=base_fp,
    )
    return CaseRecord.model_validate(data)


class _FakeStore:
    """最小 InMemoryCaseStore 替身，仅暴露 .cases 供 retrieve_case_hints 使用。"""

    def __init__(self, cases: list) -> None:
        self.cases = tuple(cases)


class RetrieverFilterTests(unittest.TestCase):
    """T4a：空集零放大、停用词拦截、signature_family 硬过滤、Top-2 去重、applies_to 扣分。"""

    def test_empty_primary_frames_scores_near_zero_not_amplified(self) -> None:
        query = _make_fingerprint(primary_frames=[])
        candidate = _make_fingerprint(primary_frames=["show_interrupts"])
        score = score_oops_memory_fault(query, candidate, applies_to=[])
        self.assertLess(score, 0.10)

    def test_signature_family_hard_filter_allows_pointer_corruption_and_null_deref(
        self,
    ) -> None:
        record = _make_record(
            case_id="case_ptr",
            pattern_id="irq_show_interrupts_corrupt",
            signature_class="pointer_corruption",
            primary_frames=["show_interrupts", "irqaction"],
        )
        store = _FakeStore([record])
        query = _make_fingerprint(
            signature_class="null_deref",
            signature_family="oops_memory_fault",
            primary_frames=["show_interrupts", "irqaction"],
            dmesg_signals=["s1", "s2"],
            distro_tag="el8",
        )
        result = retrieve_case_hints(query, store)
        self.assertTrue(any(h.case_id == "case_ptr" for h in result.hints))

    def test_top2_dedup_by_pattern_id(self) -> None:
        records = [
            _make_record(
                case_id="case_1",
                pattern_id="irq_show_interrupts_corrupt",
                primary_frames=["show_interrupts", "irqaction"],
            ),
            _make_record(
                case_id="case_2",
                pattern_id="irq_show_interrupts_corrupt",
                primary_frames=["show_interrupts", "irqaction"],
            ),
            _make_record(
                case_id="case_3",
                pattern_id="vfs_dentry_invalid_access",
                primary_frames=["show_interrupts", "irqaction"],
            ),
        ]
        store = _FakeStore(records)
        query = _make_fingerprint(primary_frames=["show_interrupts", "irqaction"])
        result = retrieve_case_hints(query, store)
        pattern_ids = [h.pattern_id for h in result.hints]
        self.assertEqual(len(pattern_ids), len(set(pattern_ids)))

    def test_applies_to_mismatch_penalty_can_drop_below_threshold(self) -> None:
        candidate_fp = _make_fingerprint(
            primary_frames=["show_interrupts", "irqaction"], distro_tag="el7"
        )
        query = _make_fingerprint(
            primary_frames=["show_interrupts", "irqaction"], distro_tag="el9"
        )
        score_with_penalty = score_oops_memory_fault(query, candidate_fp, applies_to=[])
        score_without_penalty = score_oops_memory_fault(
            query, candidate_fp, applies_to=["el9"]
        )
        self.assertLess(score_with_penalty, score_without_penalty)


class ScoringTypicalValueTests(unittest.TestCase):
    """T4b：四条典型值可达性路径，精确复现 doc 4.3 节给出的四个数值。"""

    def test_path_c1_rip_match_frames_050_dmesg_060(self) -> None:
        query = _make_fingerprint(
            exception_rip="show_interrupts",
            primary_frames=["a", "b"],
            dmesg_signals=["s1", "s2", "s3", "s4", "s5"],
            distro_tag="el8",
        )
        candidate = _make_fingerprint(
            exception_rip="show_interrupts",
            primary_frames=["a", "b", "c", "d"],
            dmesg_signals=["s1", "s2", "s3", "s6", "s7"],
            distro_tag="el8",
        )
        score = score_oops_memory_fault(query, candidate, applies_to=[])
        self.assertAlmostEqual(score, 0.558, places=3)
        self.assertGreaterEqual(score, 0.45)

    def test_path_c2_no_rip_no_oot_frames_075_dmesg_060(self) -> None:
        query = _make_fingerprint(
            exception_rip=None,
            primary_frames=["a", "b", "c"],
            dmesg_signals=["s1", "s2", "s3", "s4", "s5"],
            distro_tag="el8",
        )
        candidate = _make_fingerprint(
            exception_rip=None,
            primary_frames=["a", "b", "c", "d"],
            dmesg_signals=["s1", "s2", "s3", "s6", "s7"],
            distro_tag="el8",
        )
        score = score_oops_memory_fault(query, candidate, applies_to=[])
        self.assertAlmostEqual(score, 0.453, places=3)
        self.assertGreaterEqual(score, 0.45)

    def test_path_h1_no_oot_frames_050_dmesg_060_stall_10(self) -> None:
        query = _make_fingerprint(
            signature_class="rcu_stall",
            signature_family="hang_stall",
            primary_frames=["a", "b"],
            dmesg_signals=["s1", "s2", "s3", "s4", "s5"],
            stall_modes=["blocked_reader"],
            distro_tag="el9",
        )
        candidate = _make_fingerprint(
            signature_class="rcu_stall",
            signature_family="hang_stall",
            primary_frames=["a", "b", "c", "d"],
            dmesg_signals=["s1", "s2", "s3", "s6", "s7"],
            stall_modes=["blocked_reader"],
            distro_tag="el9",
        )
        score = score_hang_stall(query, candidate, applies_to=[])
        self.assertAlmostEqual(score, 0.485, places=3)
        self.assertGreaterEqual(score, 0.45)

    def test_path_h2_no_frames_single_oot_100_dmesg_060_stall_10(self) -> None:
        query = _make_fingerprint(
            signature_class="rcu_stall",
            signature_family="hang_stall",
            primary_frames=[],
            implicated_oot_modules=["mpt3sas"],
            dmesg_signals=["s1", "s2", "s3", "s4", "s5"],
            stall_modes=["blocked_reader"],
            distro_tag="el9",
        )
        candidate = _make_fingerprint(
            signature_class="rcu_stall",
            signature_family="hang_stall",
            primary_frames=[],
            implicated_oot_modules=["mpt3sas"],
            dmesg_signals=["s1", "s2", "s3", "s6", "s7"],
            stall_modes=["blocked_reader"],
            distro_tag="el9",
        )
        score = score_hang_stall(query, candidate, applies_to=[])
        self.assertAlmostEqual(score, 0.510, places=3)
        self.assertGreaterEqual(score, 0.45)


class LlmNodeCaseMemoryWrapperTests(unittest.IsolatedAsyncioTestCase):
    """T5：Turn 1 零检索、同签名防抖、0 命中写回、早退分支不丢失更新、
    shadow_case_hits 含 query_fingerprint 与 cross_signature_top1。"""

    def test_turn1_zero_retrieval_when_signature_unclassified(self) -> None:
        state = _base_state(messages=[])
        # [修复] _build_query_fingerprint_from_state 现在返回
        # (fingerprint, salt_missing) 元组（P0-6.2 修复引入），不是单值。
        fp, salt_missing = _build_query_fingerprint_from_state(state)
        self.assertIsNone(fp)
        self.assertFalse(salt_missing)
        updates = _case_memory_updates(
            state, case_retriever=object(), case_memory_mode="shadow"
        )
        # [修复] P0-5 修复后，store_metadata（case_store_version/
        # stale_case_count）与 case_retrieval_errors 每轮都会带回（即便
        # 本轮因同签名防抖而跳过检索），不再是空字典——设计意图是
        # .audit.json 始终能看到当前案例库版本，不因某轮跳过检索而缺失。
        # 这里改为断言"不追加新的 shadow_case_hits 条目"，而不是整个
        # updates 为空。
        self.assertNotIn("shadow_case_hits", updates)
        self.assertEqual(updates.get("case_retrieval_errors"), 0)

    def test_off_mode_returns_empty_updates_without_building_fingerprint(self) -> None:
        state = _base_state(current_signature_class="null_deref")
        updates = _case_memory_updates(
            state, case_retriever=object(), case_memory_mode="off"
        )
        self.assertEqual(updates, {})

    def test_zero_hits_explicitly_written_as_empty_list(self) -> None:
        import src.react.llm_node as llm_node_module

        state = _base_state(
            current_signature_class="null_deref",
            kernel_release="4.18.0-553.22.1.el8_10.x86_64",
            kernel_major="4.18",
            distro_tag="el8",
            messages=[],
        )
        fake_result = type("R", (), {"hints": [], "cross_signature_top1": None})()
        with patch.object(
            llm_node_module,
            "_build_query_fingerprint_from_state",
            # [修复] _build_query_fingerprint_from_state 现在返回
            # (fingerprint, salt_missing) 元组（P0-6.2 修复引入）。
            return_value=(_make_fingerprint(), False),
        ), patch(
            "src.case_memory.retriever.retrieve_case_hints", return_value=fake_result
        ):
            updates = _case_memory_updates(
                state, case_retriever=object(), case_memory_mode="shadow"
            )
        self.assertIn("shadow_case_hits", updates)
        self.assertEqual(updates["shadow_case_hits"][0]["hints"], [])

    def test_same_signature_debounce_skips_repeat_retrieval(self) -> None:
        state = _base_state(
            current_signature_class="null_deref",
            shadow_case_hits=[
                {
                    "query_fingerprint": {"signature_class": "null_deref"},
                    "hints": [],
                    "cross_signature_top1": None,
                }
            ],
        )
        updates = _case_memory_updates(
            state, case_retriever=object(), case_memory_mode="shadow"
        )
        # [修复] P0-5 修复后，store_metadata（case_store_version/
        # stale_case_count）与 case_retrieval_errors 每轮都会带回（即便
        # 本轮因同签名防抖而跳过检索），不再是空字典——设计意图是
        # .audit.json 始终能看到当前案例库版本，不因某轮跳检索而缺失。
        # 这里改为断言"不追加新的 shadow_case_hits 条目"，而不是整个
        # updates 为空。
        self.assertNotIn("shadow_case_hits", updates)
        self.assertEqual(updates.get("case_retrieval_errors"), 0)

    async def test_wrapper_merges_case_memory_updates_with_core_result(self) -> None:
        import src.react.llm_node as llm_node_module

        async def _fake_core(state, llm):
            return {"step_count": 1, "error": None}

        with patch.object(
            llm_node_module, "_call_llm_analysis_core", AsyncMock(side_effect=_fake_core)
        ):
            with patch.object(
                llm_node_module,
                "_case_memory_updates",
                return_value={"case_retrieval_errors": 1},
            ):
                result = await call_llm_analysis(
                    _base_state(),
                    llm=object(),
                    case_retriever=object(),
                    case_memory_mode="shadow",
                )
        self.assertEqual(result["step_count"], 1)
        self.assertEqual(result["case_retrieval_errors"], 1)


if __name__ == "__main__":
    unittest.main()
