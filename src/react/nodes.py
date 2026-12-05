#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# nodes.py - VMCore 分析 Agent 节点实现模块
# Author: CalmWU
# Created: 2026-01-09

"""VMCore 分析 Agent 的节点实现。

定义 LangGraph 工作流中的节点逻辑，主要负责：
- ``collect_crash_init_data``：收集 vmcore 初始诊断信息。
- ``call_crash_tool``：执行 LLM 请求的 crash 工具调用。

LLM 分析节点 ``call_llm_analysis`` 定义于 ``llm_node.py``。
"""

import asyncio
import hashlib
import json
import re
from pathlib import Path
from contextlib import AsyncExitStack
from typing import Any, List, Mapping, Optional, Tuple, cast

from langchain_core.messages import AIMessage, HumanMessage, ToolMessage
from langchain_mcp_adapters.tools import load_mcp_tools
from src.utils.logging import logger
from src.mcp_tools import get_registered_tool_provider
from .graph_state import (
    AgentState,
    CONVERGENCE_GUARD_STREAK_THRESHOLD,
    has_committed_root_cause,
)
from .schema import GateEntry, gate_resolution_state
from .consistency import (
    MemoryRead,
    detect_memory_block_correlations,
    detect_value_conflicts,
    format_mechanical_analysis_summary,
    parse_memory_reads,
)
from .prompts import crash_init_data_prompt
from .prompt_phrases import FORCED_CHOICE_CONVERGENCE_RULE
from .action_guard import (
    build_command_fingerprint,
    canonicalize_command_line,
    detect_module_types,
    extract_crash_path_struct_offsets,
    build_fingerprint_from_lines,
    extract_struct_layouts,
    extract_command_lines,
    maybe_rewrite_module_symbol_tool_call,
    module_candidates_for_type,
    validate_tool_call_request,
)
from .evidence import (
    extract_evidence_facts,
    extract_pinned_addresses,
    facts_support_goal,
    update_gate_evidence,
)

# =========================================================================
# 节点名称常量定义
# =========================================================================
crash_tool_node = "crash_tool_node"
collect_crash_init_data_node = "collect_crash_init_data_node"
llm_analysis_node = "llm_analysis_node"
structure_reasoning_node = "structure_reasoning_node"

# 连续无证据进展的工具动作次数上限。达到该上限后，edges.after_crash_tool
# 会路由到 llm_analysis_node 做一次强制收口（而非直接 __end__），由
# llm_analysis_node 置位 force_terminal_wrapup，使报告能给出有界的非结论总结。
# 定义在此处（而非 edges.py）是因为 edges.py 已依赖 nodes.py，反向导入会成环。
NO_PROGRESS_STREAK_LIMIT = 3

# 工具调用失败的输出前缀。除执行器自己包装的 "[error] ..." 外，provider 会把内部异常
# 转成普通文本返回：lock_hang/server.py 返回 "Failed to analyze ..."，
# kernel_source/tools.py 返回 "SOURCE_ERROR ..."。这些都必须计入 tool_error，
# 否则整轮失败会被记成 executed，收尾豁免 A 不会生效。
TOOL_ERROR_PREFIXES = (
    "[error]",
    "Failed to analyze ",
    "SOURCE_ERROR",
    # crash/session_pool.py 返回的会话级错误：前者是可能只是临时抖动、下次还能重试
    # 的会话失效；后者是已确认的致命、不可重试错误（如 vmlinux/vmcore 版本不匹
    # 配）。两者都必须计入 tool_error，否则 ReAct 循环会把失败误判为正常工具输出
    # （日志里显示"✓ 完成"）。字符串必须与 session_pool.py 的
    # CRASH_SESSION_ERROR_PREFIX / CRASH_FATAL_ERROR_PREFIX 保持一致——这里不直接
    # import session_pool 模块（ReAct 执行器层不应钻进某个具体 MCP provider 的内
    # 部实现，项目里没有任何其他模块这样做过），改由
    # tests/test_crash_fatal_startup.py 的交叉一致性测试防止两处字面量漂移。
    "[CRASH SESSION ERROR]",
    "[CRASH FATAL ERROR]",
)


def _is_tool_error_output(content: str) -> bool:
    """只按前缀判断，避免正常输出中恰好出现 "error" 字样时被误判。"""
    return content.lstrip().startswith(TOOL_ERROR_PREFIXES)


def _has_non_echo_output(content: str) -> bool:
    """判断工具输出是否包含真实内容（而非仅 crash 提示符 echo）。

    crash 会话执行命令时会逐行回显命令本身（如 ``crash> log -m | grep foo``），
    若命令无任何输出，ToolMessage.content 仅含这些 echo 行。将此类 echo-only
    输出误判为"有内容"会错误地清零 no_progress_streak，掩盖真实的无进展状态。

    注意：不能按"本次提交的命令行"做精确匹配。run_script 的提交形式是
    ``run_script <vmcore> <vmlinux> <script>``，而回显是脚本内的 crash 命令行
    （``crash> <script line>``），两者永远不相等；多行脚本还会逐行回显。
    因此改为按前缀剔除所有 ``crash>`` 开头的行，只要还剩非空行即为实质输出。

    Args:
        content: ToolMessage 的原始内容字符串。

    Returns:
        True 表示输出中有 echo 之外的实质内容；False 表示仅含 echo 或为空。
    """
    for line in content.splitlines():
        stripped = line.strip()
        if stripped and not stripped.startswith("crash>"):
            return True
    return False


# crash 明确报告"这条命令没跑成"的标记。"没有匹配"不算失败，但"地址无效"、
# "符号不存在"这类必须计入未闭环动作。
_HARD_FAILURE_MARKERS = (
    "invalid kernel virtual address",
    "invalid address",
    "no symbol",
    "symbol not found",
    "command not found",
    "not a valid",
    "unable to find",
)

# "查不到就是结论"的命令形态：grep / search 无匹配属于合法的否定性证据，
# 不能因为输出为空就把整个分析卡住（R3 的 caveat 依赖日志里"没有"某些行）。
_ABSENCE_MEANINGFUL_RE = re.compile(r"\b(grep|search)\b", re.IGNORECASE)


_MODULE_TABLE_ROW_RE = re.compile(
    r"^\s*(?P<base>[0-9a-fA-F]{8,})\s+(?P<name>[A-Za-z_][A-Za-z0-9_-]*)\s"
)

_MISSING_MODULE_MARKERS = (
    "gdb request failed",
    "invalid data structure reference",
)


# Phase 0a（案例记忆，默认 off 不触发）：`sys` 输出的 RELEASE:/VERSION: 行解析。
# 仅用于旁路采集 kernel_release/kernel_major/distro_tag，不参与既有分析流程。
_SYS_RELEASE_LINE_RE = re.compile(r"^\s*RELEASE:\s*(?P<release>\S+)", re.MULTILINE)
_SYS_VERSION_LINE_RE = re.compile(r"^\s*VERSION:\s*(?P<version>.+)$", re.MULTILINE)
_KERNEL_MAJOR_RE = re.compile(r"^(?P<major>\d+\.\d+)")
# 发行版标签判定顺序：先查 RELEASE 字符串里的发行版后缀标记，查不到再查
# VERSION 行的厂商字符串（如 Ubuntu/SUSE 不在 RELEASE 里带标记）。
_DISTRO_RELEASE_MARKERS: tuple[tuple[str, str], ...] = (
    (r"\.el9", "el9"),
    (r"\.el8", "el8"),
    (r"\.el7", "el7"),
    (r"\.ky10", "ky10"),
    (r"\.oe\d", "oe"),
    (r"\.an\d", "an"),
    (r"\.uos", "uos"),
    (r"\.suse", "suse"),
)
_DISTRO_VERSION_MARKERS: tuple[tuple[str, str], ...] = (
    (r"ubuntu", "ubuntu"),
    (r"suse", "suse"),
)


def _parse_sys_release_info(
    sys_output: str,
) -> tuple[Optional[str], Optional[str], str]:
    """从 crash `sys` 输出解析 (kernel_release, kernel_major, distro_tag)。

    最佳努力解析：任何一步失败都返回 (None, None, "unknown")，不抛异常、
    不影响既有流程（调用方仅在 case_memory_mode 旁路采集时使用本函数结果）。
    """
    text = str(sys_output or "")
    release_match = _SYS_RELEASE_LINE_RE.search(text)
    kernel_release = release_match.group("release") if release_match else None

    kernel_major = None
    if kernel_release:
        major_match = _KERNEL_MAJOR_RE.match(kernel_release)
        if major_match:
            kernel_major = major_match.group("major")

    distro_tag = "unknown"
    if kernel_release:
        for pattern, tag in _DISTRO_RELEASE_MARKERS:
            if re.search(pattern, kernel_release, re.IGNORECASE):
                distro_tag = tag
                break
    if distro_tag == "unknown":
        version_match = _SYS_VERSION_LINE_RE.search(text)
        version_text = version_match.group("version") if version_match else ""
        for pattern, tag in _DISTRO_VERSION_MARKERS:
            if re.search(pattern, version_text, re.IGNORECASE):
                distro_tag = tag
                break
        else:
            if kernel_release and not re.search(r"\.el\d|\.ky10|\.oe\d|\.an\d|\.uos", kernel_release, re.IGNORECASE):
                # 没有任何已知发行版后缀标记时，视为上游/未定制内核。
                distro_tag = "upstream"

    return kernel_release, kernel_major, distro_tag


# crash `mod -t` 输出的模块行：末列的 taint 标记列包含 O/E/P/F 中任一字符
# 时视为第三方/污染标记模块。本解析为最佳努力实现，未经真机 `mod -t`
# 输出样本校验，建议落地后用真实 vmcore 核实列对齐是否正确。
# [修复：代码评审 P0-3，依据真实项目 reports/ 目录下的历史 crash 会话输出]
# 真实 `crash> mod -t` 输出只有两列、无地址列、无方括号：
#   NAME            TAINTS
#   knem            OE
#   nvidia_peermem  POE
# （见 reports/127.0.0.1-2025-10-27-22-27-24.md 第 940-945 行）
_MODULE_TAINT_ROW_RE = re.compile(
    r"^\s*(?P<name>[A-Za-z_][A-Za-z0-9_-]*)\s+(?P<taint>[A-Z]+)\s*$"
)
# 兼容可能存在的带方括号/地址列变体（未见于现有真机样本，保留向后兼容）。
_MODULE_TAINT_ROW_RE_BRACKETED = re.compile(
    r"^\s*(?:[0-9a-fA-F]{8,}\s+)?(?P<name>[A-Za-z_][A-Za-z0-9_-]*)\s+.*?\[(?P<taint>[A-Z]*)\]\s*$"
)
# 表头行需要显式排除，否则 "NAME"/"TAINTS" 会被误当作模块名/taint 值。
_MODULE_TAINT_HEADER_RE = re.compile(r"^\s*NAME\s+TAINTS\s*$")

# dmesg `Modules linked in:` 回退解析：模块名后紧跟可选的 "(TAINT)" 标记，
# 空格分隔，续行前缀空白但不重复 "Modules linked in:"（见
# reports/Case_04402897.md 第 205-206 行的真实多行样例）。
# re.M 必需：真实 dmesg 文本里 "Modules linked in:" 行后面往往还有大量其余
# 内容（非文本末尾），没有 re.M 时 "$" 要求匹配到字符串绝对末尾，"." 又不
# 跨行，导致该行不在文本最后一行时永远匹配不上——已用真实多行样本验证过
# 这个问题，修正后才能命中。
_MODULES_LINKED_IN_START_RE = re.compile(r"Modules linked in:\s*(?P<rest>.*)$", re.M)
_MODULE_TOKEN_WITH_TAINT_RE = re.compile(
    r"(?P<name>[A-Za-z_][A-Za-z0-9_]*)\((?P<taint>[A-Z+-]+)\)"
)


def _parse_oot_modules(output: str) -> list[str]:
    """从 crash `mod -t` 输出中提取标有 O/E/P/F 标记的第三方模块名。

    `mod -t` 本身不可用/输出为空时，调用方应改用
    `_parse_oot_modules_from_modules_linked_in` 对 Step 0 dmesg 文本回退解析。
    """
    names: set[str] = set()
    for line in str(output or "").splitlines():
        if _MODULE_TAINT_HEADER_RE.match(line):
            continue
        match = _MODULE_TAINT_ROW_RE.match(line) or _MODULE_TAINT_ROW_RE_BRACKETED.match(
            line
        )
        if match is not None and any(c in match.group("taint") for c in "OEPF"):
            names.add(match.group("name"))
    return sorted(names)


def _parse_oot_modules_from_modules_linked_in(dmesg_text: str) -> list[str]:
    """`mod -t` 不可用/为空时的回退：解析 dmesg `Modules linked in:` 行。

    格式形如 ``modname(OE)``；没有 taint 标记括号的模块名（内建/无 OOT 标记）
    不计入返回结果——这与 `mod -t` 只报告带标记模块的语义一致。续行前缀
    时间戳 + 空白，不重复 "Modules linked in:"，用 token 级正则扫描即可
    覆盖，不需要显式识别续行边界。
    """
    text = str(dmesg_text or "")
    start_match = _MODULES_LINKED_IN_START_RE.search(text)
    if start_match is None:
        return []
    # 从起始行开始，向后再扫描若干行（最佳努力：模块列表续行通常紧随其后，
    # 没有固定的终止标记，这里取后续 10 行作为扫描窗口）。
    start_index = text[: start_match.start()].count("\n")
    lines = text.splitlines()
    window = "\n".join(lines[start_index : start_index + 10])
    names = {
        m.group("name")
        for m in _MODULE_TOKEN_WITH_TAINT_RE.finditer(window)
        if any(c in m.group("taint") for c in "OEPF")
    }
    return sorted(names)
def _parse_module_names(output: str) -> list[str]:
    """从 crash `mod` 输出中提取已加载模块名（首列地址 + 次列名字）。"""

    names: set[str] = set()
    for line in str(output or "").splitlines():
        match = _MODULE_TABLE_ROW_RE.match(line)
        if match is not None:
            names.add(match.group("name"))
    return sorted(names)


def _module_session_hint(
    content: str, args: Any, loaded_modules: Optional[list[str]]
) -> str:
    """输出像"模块符号未加载"且脚本漏了 mod -s 时，追加可执行的提示。"""

    lowered = str(content or "").lower()
    if not any(marker in lowered for marker in _MISSING_MODULE_MARKERS):
        return ""
    script = args.get("script", "") if isinstance(args, dict) else ""
    lines = [line for line in str(script or "").splitlines() if line.strip()]
    if not lines:
        return ""
    if any(canonicalize_command_line(line).startswith("mod -s") for line in lines):
        return ""
    for type_name in detect_module_types(lines):
        if module_candidates_for_type(type_name, loaded_modules):
            return (
                "\n[hint] Module symbols are per-session: each run_script starts a new "
                "crash process, so `mod -s <module>` must be repeated in the same script "
                "that reads module-private types."
            )
    return ""


_MEMORY_CANDIDATE_PAIR_RE = re.compile(
    r"memory_copy_candidate:\s*0x([0-9a-fA-F]+)\s*<->\s*0x([0-9a-fA-F]+)"
)


def _cross_step_candidate_lines(content: str, summary: str) -> list[str]:
    """返回 summary 中尚未在 content 出现的候选关联行。

    按地址对去重而不是整行文本：复合工具可能使用非 128B 的 stride，同一对
    地址的 ``spans ...x64B`` 与 ``x128B`` 文本不同，但仍是同一条关联。
    """

    seen = {
        (int(match.group(1), 16), int(match.group(2), 16))
        for match in _MEMORY_CANDIDATE_PAIR_RE.finditer(content)
    }
    lines: list[str] = []
    for line in summary.splitlines():
        match = _MEMORY_CANDIDATE_PAIR_RE.search(line)
        if match is None:
            continue
        pair = (int(match.group(1), 16), int(match.group(2), 16))
        if pair in seen:
            continue
        seen.add(pair)
        lines.append(line)
    return lines


def _historical_memory_reads(
    prior_tool_outputs: Mapping[str, str],
    cache: Optional[Mapping[str, list[MemoryRead]]],
) -> tuple[list[MemoryRead], dict[str, list[MemoryRead]]]:
    """Parse historical ``rd`` blocks with a per-output incremental cache.

    Long analyses re-read every cached tool output on every step; hashing the
    output once and caching its parsed reads keeps that cost linear.
    """

    read_cache = dict(cache or {})
    historical: list[MemoryRead] = []
    new_cache: dict[str, list[MemoryRead]] = {}
    for cached_output in prior_tool_outputs.values():
        if not isinstance(cached_output, str) or not cached_output:
            continue
        digest = hashlib.sha1(
            cached_output.encode("utf-8", "replace")
        ).hexdigest()
        reads = read_cache.get(digest)
        if reads is None:
            reads = parse_memory_reads(cached_output)
        new_cache[digest] = reads
        historical.extend(reads)
    # 长分析链路里 output cache 只增不减时，给解析缓存一个硬上限。
    if len(new_cache) > 512:
        for stale_key in list(new_cache)[:-512]:
            del new_cache[stale_key]
    return historical, new_cache


def _classify_tool_output(content: str, display: str) -> str:
    """把一次工具执行归类为 ok / negative / failed / empty。

    - failed：crash 明确报了地址/符号错误，命令没有真正执行成功；
    - ok：有 echo 之外的实质输出；
    - negative：空输出，但命令本身是 grep/search（"没匹配"就是结论）；
    - empty：空输出且不属于否定性检索，说明命令可能没跑成。
    """

    lowered = content.lower()
    if any(marker in lowered for marker in _HARD_FAILURE_MARKERS):
        return "failed"
    if _has_non_echo_output(content):
        return "ok"
    if _ABSENCE_MEANINGFUL_RE.search(display or ""):
        return "negative"
    return "empty"


def _update_open_actions(
    open_actions: list[dict[str, object]],
    *,
    fingerprint: str,
    display: str,
    content: str,
    step_index: int,
) -> list[dict[str, object]]:
    """登记/清除"未闭环动作"。

    失败或空输出登记；同一指纹成功（含合法的否定性检索）后清除。同指纹只保留
    一条，避免同一失败命令重复执行时刷屏。
    """

    if not fingerprint:
        return open_actions

    outcome = _classify_tool_output(content, display)
    others = [entry for entry in open_actions if entry.get("fingerprint") != fingerprint]

    if outcome in {"failed", "empty"}:
        others.append(
            {
                "fingerprint": fingerprint,
                "display": display,
                "reason": outcome,
                "step": step_index,
            }
        )
        return others
    return others


def _expire_open_actions(
    open_actions: list[dict[str, object]], step_index: int, *, max_age: int = 3
) -> tuple[list[dict[str, object]], list[dict[str, object]]]:
    """把过期条目移出阻塞列表，并单独返回，交给调用方留痕。

    返回 (仍有效, 本次过期)。过期不等于"问题解决了"：调用方必须把它移入
    expired_unresolved，让报告里出现一条 caveat，否则就是静默擦除。
    """

    fresh: list[dict[str, object]] = []
    expired: list[dict[str, object]] = []
    for entry in open_actions:
        entry_step = entry.get("step", step_index)
        if not isinstance(entry_step, int):
            entry_step = step_index
        if step_index - entry_step <= max_age:
            fresh.append(entry)
        else:
            expired.append(entry)
    return fresh[-5:], expired


def _merge_expired(
    expired_unresolved: list[dict[str, object]],
    newly_expired: list[dict[str, object]],
    resolved_fingerprints: set[str],
    step_index: int,
    *,
    cap: int = 5,
) -> list[dict[str, object]]:
    """合并过期条目；已被成功重跑覆盖的指纹不再保留。"""

    merged = [
        dict(entry)
        for entry in expired_unresolved
        if entry.get("fingerprint") not in resolved_fingerprints
    ]
    known = {entry.get("fingerprint") for entry in merged}
    for entry in newly_expired:
        if entry.get("fingerprint") in resolved_fingerprints:
            continue
        if entry.get("fingerprint") in known:
            continue
        merged.append({**entry, "expired_at": step_index})
        known.add(entry.get("fingerprint"))
    return merged[-cap:]


# L2：收敛护栏阈值 CONVERGENCE_GUARD_STREAK_THRESHOLD 定义在 graph_state.py
#（nodes.py 与 prompt_builder.py 共同的叶子依赖），两条收敛通道共用同一判据。

# 只读"取值/解读值"类命令。run D 的死循环完全由这类命令构成：反复 rd/struct 一个
# 已被证明是被覆盖的字段，试图解读其中残留 ASCII 的协议含义（把覆盖载荷当成 IRQ 号）。
# log/irq/task/search 等重复读取已捕获状态的命令也在列内——在门控全关的前提下它们
# 只会再产出一遍同样的字节。刻意不含 mod（加载符号）、bt/sys（收尾轮报告本身需要）。
_READONLY_VALUE_PROBE_COMMANDS = frozenset(
    {
        "rd",
        "struct",
        "dis",
        "sym",
        "kmem",
        "log",
        "irq",
        "task",
        "p",
        "px",
        "pd",
        "search",
        "detailedsearch",
        "vtop",
        "ptov",
        "ptob",
        "pte",
        "sbitmapq",
    }
)


def _gates_all_closed(
    gates: Optional[Mapping[str, object]],
    signature_class: Optional[str] = None,
) -> bool:
    """Return whether a registered gate policy has only executor-verified terminal gates."""
    normalized_gates = (
        {name: GateEntry.model_validate(gate) for name, gate in gates.items()}
        if gates is not None
        else None
    )
    return gate_resolution_state(signature_class, normalized_gates) == "satisfied"


def _only_read_only_value_probes(lines: List[str]) -> bool:
    """命令行的首 token 全部属于只读取值类命令时返回 True。"""
    commands = []
    for line in lines:
        stripped = re.sub(r"^crash>\s*", "", line.strip())
        if not stripped or stripped.startswith(("#", "echo")):
            continue
        commands.append(stripped.split()[0].lower())
    return bool(commands) and all(
        command in _READONLY_VALUE_PROBE_COMMANDS for command in commands
    )


def _convergence_guard_error(state: AgentState, lines: List[str]) -> str | None:
    """判断该动作是否属于"结论已成立却仍在探测"，是则返回拒绝理由。

    三个条件必须同时成立，避免过早掐断正常取证：
    1. root_cause_class 已确定（结论方向已定）；
    2. 强制门控全部关闭（没有门控可再推进）；
    3. 已连续 CONVERGENCE_GUARD_STREAK_THRESHOLD 步无实质进展（确实在原地打转）。
    """
    if state.get("no_progress_streak", 0) < CONVERGENCE_GUARD_STREAK_THRESHOLD:
        return None
    if not has_committed_root_cause(state):
        return None
    if not _gates_all_closed(
        state.get("managed_gates"), state.get("current_signature_class")
    ):
        return None
    if not _only_read_only_value_probes(lines):
        return None

    return (
        f"root_cause_class={state.get('current_root_cause_class')} is established and every "
        f"mandatory gate is closed, and the last "
        f"{state.get('no_progress_streak', 0)} actions produced no new evidence. This read-only "
        f"value probe cannot strengthen the conclusion: an isolated overwritten scalar is payload, "
        f"not live state. If the evidence already in hand contains at least two aligned records "
        f"with a coherent documented protocol template, evaluate that template under the "
        f"corrupted-payload exception. Emit the final JSON conclusion now "
        f"(is_conclusive=true, confidence=\"low\" is acceptable, action=null) and record the "
        f"residual unknown in final_diagnosis.detailed_analysis."
    )


def _forced_choice_directive(state: AgentState) -> str:
    """P0-1：原地打转时唯一可接受的两种下一步（不依赖根因是否已提交）。

    与 `_convergence_guard_error` 的区别：那条通道要求"根因已提交 + 强制门控
    全部关闭"，而实际耗尽预算的 run 恰恰是在模型**从未提交根因**的状态下空转，
    且重复命令在 dedup 分支就 `continue` 了，根本走不到那条通道。因此这里只
    要求"连续无进展 + 重复的只读取值探测"，把选择压缩成二选一，避免模型继续
    在同一条命令上索取同一份输出。措辞与 replan 菜单共用
    `prompt_phrases.FORCED_CHOICE_CONVERGENCE_RULE`（nodes 与 prompt_builder
    之间已有正向依赖，共享文本只能放在两者都不依赖的叶子模块）。
    """
    return (
        "You have re-requested a read-only value probe that has already been read, and the last "
        f"{state.get('no_progress_streak', 0)} actions produced no new evidence. "
        + FORCED_CHOICE_CONVERGENCE_RULE
    )


def _no_new_evidence_directive(state: AgentState, lines: List[str]) -> str | None:
    """判断 dedup 命中的命令是否属于"无新证据的空转探测"，是则返回强制二选一指令。

    刻意不看 `current_root_cause_class`，也不看门控是否注册/关闭：这两项前提
    正是既有通道在真实死锁场景里失效的原因。
    """
    if state.get("no_progress_streak", 0) < CONVERGENCE_GUARD_STREAK_THRESHOLD:
        return None
    if not _only_read_only_value_probes(lines):
        return None
    return _forced_choice_directive(state)

# =========================================================================
# 默认 crash 命令集合
# =========================================================================
DEFAULT_CRASH_COMMANDS: list[str] = [
    "sys",  # 系统信息
    "sys -t",  # 内核的 taint 状态（kernel taint flags
    "bt",  # 所有线程的堆栈回溯
    # "mod" 用于采集已加载模块名：crash 的 mod -s 只在当前进程内有效，
    # 执行器据此为"引用模块私有类型但漏写 mod -s"的脚本自动补前导。
    "mod",
    # "ps -a",  # 进程列表
    # "runq",  # 运行队列
    # "dev -i",  # 设备信息
    # "swap",  # 交换空间
    # "timer",  # 定时器信息
    # "sig",  # 信号处理
    # "mach",  # 机器相关信息
    # "ipcs",  # IPC 信息
    # "waitq",  # 等待队列
]


async def dispatch_mcp_requests(
    requests: List[dict[str, Any]], state: AgentState
) -> List[Tuple[str, Any]]:
    """
    匹配工具并并发执行 MCP 工具调用。
    此函数会按工具所属 provider 管理 MCP 会话生命周期。

    Args:
        requests: 待执行的 MCP 请求列表。每项至少包含 display/tool_name/args。
        state: 当前 Agent 状态

    Returns:
        List[Tuple[str, Any]]: [(命令，结果)]
    """
    tasks: List[Tuple[str, asyncio.Task]] = []
    tools_by_provider: dict[str, dict[str, Any]] = {}
    providers_in_use = {}

    for request in requests:
        tool_name = request["tool_name"]
        provider = get_registered_tool_provider(tool_name)
        if provider is None:
            logger.warning("No registered MCP provider found for tool: %s", tool_name)
            continue
        providers_in_use[provider.package_name] = provider

    async with AsyncExitStack() as stack:
        for provider in providers_in_use.values():
            session = await stack.enter_async_context(
                provider.client.session(provider.server_name)
            )
            tools = await load_mcp_tools(session)
            logger.info(
                "Retrieved %d tools from MCP provider %s.",
                len(tools),
                provider.package_name,
            )
            tools_by_provider[provider.package_name] = {
                tool.name: tool for tool in tools
            }

        for request in requests:
            display = request["display"]
            tool_name = request["tool_name"]
            args = request["args"]

            provider = get_registered_tool_provider(tool_name)
            if provider is None:
                logger.warning("No provider available for tool call: %s", display)
                continue

            tool = tools_by_provider.get(provider.package_name, {}).get(tool_name)
            if tool is None:
                logger.warning(
                    "Provider %s did not expose tool %s",
                    provider.package_name,
                    tool_name,
                )
                continue

            try:
                payload = provider.build_tool_payload(tool_name, args, dict(**state))
            except Exception as exc:
                logger.error("Failed to build payload for tool %s: %s", tool_name, exc)
                tasks.append(
                    (display, asyncio.create_task(asyncio.sleep(0, result=exc)))
                )
                continue

            tasks.append((display, asyncio.create_task(tool.ainvoke(payload))))
            logger.debug(
                "Matched provider '%s' tool '%s' for request: %s",
                provider.package_name,
                tool_name,
                display[:80],
            )

        results = []
        if tasks:
            logger.info(f"Executing {len(tasks)} tool invocations concurrently...")
            raw_results = await asyncio.gather(
                *(task for _, task in tasks), return_exceptions=True
            )

            # 处理 MCP 工具返回的结果格式（通常是 [{'type': 'text', 'text': '...'}]）
            for res in raw_results:
                if isinstance(res, Exception):
                    results.append(res)
                elif isinstance(res, list):
                    text_parts = [
                        item.get("text", "")
                        for item in res
                        if isinstance(item, dict) and item.get("type") == "text"
                    ]
                    # 如果提取到了文本块，拼接并去除首尾空白
                    if text_parts:
                        results.append("".join(text_parts).strip())
                    else:
                        # 列表非空但未匹配到标准 text 块，兜底转字符串
                        results.append(str(res).strip() if res else "")
                else:
                    results.append(str(res).strip())

    return list(zip([display for display, _ in tasks], results))


async def dispatch_crash_commands(
    commands: List[str], state: AgentState
) -> List[Tuple[str, Any]]:
    """
    解析并分发崩溃分析相关的指令列表。

    该函数负责将输入的字符串指令字符串解析为 MCP (Model Context Protocol)
    可理解的工具调用请求格式。它能够识别特定的 'run_script' 指令并对其进行
    参数提取，对于其他指令则将其视为通用的工具命令。

    Args:
        commands (List[str]): 待执行的指令字符串列表。
            例如：["run_script path/to/script.py", "get_logs"]
        state (AgentState): 当前代理的状态对象，用于上下文传递。

    Returns:
        List[Tuple[str, Any]]: 返回执行结果列表。每个元素是一个元组，
            包含 (原始指令字符串，工具执行后的响应内容)。
    """
    requests = []
    for cmd in commands:
        # 将指令按第一个空格分隔，从而分离工具名称和参数
        parts = cmd.split(" ", 1)
        tool_name = parts[0]

        if tool_name == "run_script":
            # 如果是 run_script 指令，将剩余部分作为 'script' 参数
            args = {"script": parts[1] if len(parts) > 1 else ""}
        else:
            # 对于其他所有指令，将其整个字符串作为 'command' 参数
            args = {"command": cmd}

        # 构建符合 dispatch_mcp_requests 要求的请求结构
        requests.append({"display": cmd, "tool_name": tool_name, "args": args})

    # 异步分发所有解析后的请求并等待结果返回
    return await dispatch_mcp_requests(requests, state)


async def collect_crash_init_data(
    state: AgentState, *, case_memory_mode: str = "off"
) -> dict:
    """
    执行默认 crash 命令集合并汇总输出为 ToolMessage。

    此节点是分析流程的第一步，负责收集 vmcore 的基础诊断信息。
    采用并发执行策略提升性能，并对工具缺失和执行异常进行健壮处理。

    执行流程：
    1. 获取 MCP 会话和工具列表
    2. 为每个默认命令匹配对应的工具
    3. 并发执行所有工具调用
    4. 汇总所有输出结果
    5. 格式化为 prompt 并包装成 ToolMessage

    Args:
        state: AgentState，包含 vmcore_path 和 vmlinux_path
        case_memory_mode: [修复：代码评审 P0-4] graph.py 通过
            partial(collect_crash_init_data, case_memory_mode=...) 注入的
            参数值；`state.get("case_memory_mode")` 优先于此参数（允许
            initial_state 显式设置时覆盖图级默认值），两者都缺省时为 "off"。

    Returns:
        dict: 包含 messages、error 和 step_count 的状态更新
    """
    crash_output_parts: List[str] = []
    logger.info(f"Starting {collect_crash_init_data_node} node execution...")

    pid = 0
    cpu = 0
    command = ""
    found_panic_task = False
    # 已加载模块名：用于给"引用模块私有类型但漏写 mod -s"的脚本自动补前导。
    loaded_modules: List[str] = []
    # Phase 0a 旁路字段：默认不触发既有流程，仅在 case_memory_mode != "off" 时
    # 从 `sys` 输出解析，以及条件性旁路调用 `mod -t`。
    kernel_release: Optional[str] = None
    kernel_major: Optional[str] = None
    distro_tag: str = "unknown"
    oot_modules_step0: List[str] = []
    # [修复：代码评审 P0-4] state.get("case_memory_mode") 优先于函数参数，
    # 两者都缺省时为 "off"；本函数内两处判断都复用这个统一计算结果。
    effective_case_memory_mode = (
        state.get("case_memory_mode") or case_memory_mode or "off"
    )

    try:
        # 委托给 dispatch_crash_commands 处理工具加载和执行
        matched_results = await dispatch_crash_commands(DEFAULT_CRASH_COMMANDS, state)

        # [新增] 若任一 Stage 0 命令命中已知致命、不可重试的 crash 启动错误（如
        # vmlinux/vmcore 内核版本不匹配），直接短路收尾：不解析剩余命令输出、不触
        # 碰 dmesg、不进入 LLM 分析轮次。这类组合重试/继续分析都毫无意义，而且
        # session_pool 已经按 (vmcore, vmlinux) 记住了这个致命状态，本函数并发派发
        # 的其余 Stage 0 命令此时大概率也会拿到同一条错误。
        fatal_crash_error: Optional[str] = None
        if matched_results:
            for _fatal_cmd, _fatal_output in matched_results:
                if isinstance(_fatal_output, str) and _fatal_output.startswith(
                    "[CRASH FATAL ERROR]"
                ):
                    fatal_crash_error = _fatal_output
                    break

        if fatal_crash_error is not None:
            logger.error(
                "Stage 0 hit a fatal, non-retryable crash startup error; aborting "
                "analysis without calling the LLM: %s",
                fatal_crash_error,
            )
            return {
                "step_count": 0,
                "error": {
                    "message": fatal_crash_error,
                    "node": collect_crash_init_data_node,
                    "is_error": True,
                },
            }

        if matched_results:
            # 汇总结果
            for cmd, output in matched_results:
                if isinstance(output, Exception):
                    error_msg = f"$ {cmd}\n[error] Execution failed: {str(output)}\n\n"
                    crash_output_parts.append(error_msg)
                    logger.error(f"Tool execution failed for '{cmd}': {output}")
                    continue

                # 从 bt 输出中提取 vmcore-dmesg.txt 的查找特征
                if cmd.strip() == "mod":
                    loaded_modules = _parse_module_names(output)
                    logger.info(
                        "Loaded %d kernel module names from 'mod'.",
                        len(loaded_modules),
                    )

                if cmd.strip() == "sys":
                    kernel_release, kernel_major, distro_tag = (
                        _parse_sys_release_info(output)
                    )

                if cmd.startswith("bt") and not found_panic_task:
                    for line in output.splitlines():
                        if line.startswith("PID:"):
                            match = re.search(
                                r"PID:\s+(\d+)\s+TASK:\s+\S+\s+CPU:\s+(\d+)\s+COMMAND:\s+\"([^\"]+)\"",
                                line,
                            )
                            if match:
                                pid = int(match.group(1))
                                cpu = int(match.group(2))
                                command = match.group(3)
                                found_panic_task = True
                                logger.debug(
                                    f"Extracted from bt - PID: {pid}, CPU: {cpu}, COMMAND: {command}"
                                )
                                break  # 只提取第一个（通常是崩溃现场）

                crash_output_parts.append(f"$ {cmd}\n{output}\n\n")

            logger.info(
                f"Successfully executed tools. Valid results: {len(crash_output_parts)}"
            )
        else:
            logger.warning("No tools were executed (all commands failed to match).")

        # Phase 0a 条件旁路：仅在案例记忆模式开启时才多发一条 `mod -t`，
        # "off"（默认）完全跳过，不产生额外 crash 调用、不影响 crash_output_parts。
        if effective_case_memory_mode in ("shadow", "inject"):
            try:
                oot_matched = await dispatch_crash_commands(["mod -t"], state)
                for oot_cmd, oot_output in oot_matched:
                    if isinstance(oot_output, Exception):
                        logger.warning(
                            "Case-memory bypass '%s' failed: %s", oot_cmd, oot_output
                        )
                        continue
                    oot_modules_step0 = _parse_oot_modules(oot_output)
            except Exception as oot_exc:
                # fail-open：旁路采集失败绝不影响主流程，仅记录日志。
                logger.warning("Case-memory 'mod -t' bypass failed: %s", oot_exc)

    except Exception as exc:
        # 严重错误：返回错误状态
        error_msg = f"Critical error in {collect_crash_init_data_node}: {exc}"
        logger.error(error_msg, exc_info=True)
        return {
            "step_count": 0,
            "error": {
                "message": str(exc),
                "node": collect_crash_init_data_node,
                "is_error": True,
            },
        }

    # 只有在成功提取到关键信息后，才去处理 dmesg
    if found_panic_task:

        def _read_dmesg_context(path: str, t_cpu: int, t_pid: int, t_comm: str) -> str:
            """Synchronous helper to read dmesg, to be run in a thread."""
            try:
                # 读取 vmcore-dmesg.txt 全部内容
                with open(path, "r", encoding="utf-8", errors="ignore") as f:
                    dmesg_lines = f.readlines()

                # 对进程名进行正则转义，防止特殊字符干扰匹配
                esc_comm = re.escape(t_comm)
                # 构建正则：匹配包含指定 CPU、PID 和进程名的 dmesg 行，
                # 用于定位崩溃现场在 dmesg 日志中的位置
                pattern = re.compile(
                    rf"CPU:\s*{t_cpu}.*PID:\s*{t_pid}.*Comm:\s*{esc_comm}"
                )

                # 逐行扫描，找到匹配行后提取上下文窗口
                for i, line in enumerate(dmesg_lines):
                    if pattern.search(line):
                        # 默认向前取 50 行；若起点落在 Call Trace / 寄存器块中间，
                        # 继续向上回溯至对应的 WARNING/BUG/cut here 头部行（上限 150 行），
                        # 避免截断前置告警头行与模块启动日志。
                        start = max(0, i - 50)
                        min_start = max(0, i - 150)
                        _block_header_re = re.compile(
                            r"(?:---+\[\s*cut here\s*\]---+|WARNING:|BUG:|Oops:|kernel BUG at)"
                        )
                        _mid_trace_re = re.compile(
                            r"(?:Call Trace:|<TASK>|</TASK>|\bRIP:|\bRSP:|\bFS:|\bCS:|\bCR2:|\s+\?\s+|\+0x[0-9a-f]+/0x[0-9a-f]+)"
                        )
                        if start > min_start and _mid_trace_re.search(dmesg_lines[start]):
                            probe = start - 1
                            while probe >= min_start:
                                if _block_header_re.search(dmesg_lines[probe]):
                                    start = max(min_start, probe - 2)
                                    break
                                probe -= 1

                        end = min(len(dmesg_lines), i)
                        parts = [
                            f"$ vmcore-dmesg (extracted around CPU:{t_cpu} PID:{t_pid} Comm:{t_comm})\n",
                            "".join(dmesg_lines[start:end]),
                        ]

                        # 补充提取末尾 2000 行中的关键时间线信号（WARNING/BUG/RCU/第三方模块日志），
                        # 避免窗口外的前置关键日志（如模块参数、起始时间戳、WARNING 头行）丢失。
                        extra_mod_names = [
                            Path(p).stem.split(".")[0]
                            for p in (state.get("debug_symbol_paths") or [])
                            if p
                        ]
                        sig_tokens = [r"WARNING:", r"BUG:", r"rcu:", r"RCU Stall"]
                        sig_tokens.extend(re.escape(m) for m in extra_mod_names if m)
                        sig_re = re.compile("|".join(sig_tokens))
                        scan_from = max(0, start - 2000)
                        highlights: list[str] = []
                        for idx_line in range(scan_from, start):
                            ln = dmesg_lines[idx_line]
                            if sig_re.search(ln):
                                highlights.append(ln)
                                if len(highlights) >= 30:
                                    break
                        if highlights:
                            parts.append(
                                "\n$ vmcore-dmesg (earlier key signals before window)\n"
                                + "".join(highlights)
                            )

                        return "".join(parts) + "\n\n"
                # 未找到匹配行，返回空字符串
                return ""
            except Exception as e:
                logger.error(f"Failed to read dmesg: {e}")
                return ""

        # 在线程池中执行文件 IO，避免阻塞事件循环
        try:
            dmesg_output = await asyncio.to_thread(
                _read_dmesg_context, state["vmcore_dmesg_path"], cpu, pid, command
            )

            if dmesg_output:
                crash_output_parts.append(dmesg_output)
                logger.info(
                    f"Extracted vmcore-dmesg content around CPU:{cpu} PID:{pid} Comm:{command}. dmesg_output: {dmesg_output}"
                )
                # [修复：代码评审 P0-3] `mod -t` 旁路未命中任何带标记模块时
                # （命令失败、工具不可用、或该内核版本的 `mod -t` 输出格式
                # 与解析器假设不符），回退到 Step 0 dmesg 的
                # `Modules linked in:` 行解析，避免 oot_modules_step0 在
                # 这些情况下静默保持为空列表。
                if (
                    effective_case_memory_mode in ("shadow", "inject")
                    and not oot_modules_step0
                ):
                    oot_modules_step0 = _parse_oot_modules_from_modules_linked_in(
                        dmesg_output
                    )
            else:
                logger.warning(
                    f"No matching line found in vmcore-dmesg for CPU:{cpu} PID:{pid} Comm:{command}."
                )
        except Exception as exc:
            logger.error(f"Error during dmesg extraction: {exc}", exc_info=True)
    else:
        logger.warning(
            "Skipping vmcore-dmesg extraction: match info (PID/CPU/COMMAND) not found in 'bt' output."
        )

    if state.get("debug_symbol_paths"):
        crash_output_parts.append(
            "$ Third-Party Kernel Modules with Debugging Symbols:\n"
        )
        for module_path in state["debug_symbol_paths"]:
            crash_output_parts.append(f"- {module_path}\n")
        crash_output_parts.append("\n")

    # 格式化输出为 prompt
    vmcore_init_info = "".join(crash_output_parts)
    prompt = crash_init_data_prompt().format(init_info=vmcore_init_info)

    logger.info(f"{collect_crash_init_data_node} completed successfully.")
    return {
        "messages": [HumanMessage(content=prompt)],
        "error": None,
        "step_count": 0,
        "tool_call_count": 0,
        "loaded_modules": loaded_modules,
        # Phase 0a 旁路字段：off 模式下 kernel_release/kernel_major 为 None、
        # distro_tag 为 "unknown"、oot_modules_step0 为空列表，均是本函数默认初始值，
        # 对 state 的写入与 off 模式下历史行为逐字节一致（T3 基线对比覆盖此点）。
        "kernel_release": kernel_release,
        "kernel_major": kernel_major,
        "distro_tag": distro_tag,
        "oot_modules_step0": oot_modules_step0,
    }


async def call_crash_tool(state: AgentState) -> dict:
    """
    根据 LLM 返回的分析决策，执行具体的 crash 工具调用。
    支持处理一次响应中的多个工具调用。

    此节点从 LLM 的响应中提取所有工具调用请求，并发执行对应的 crash 命令，
    并为每个调用生成对应的 ToolMessage 返回给 LLM。
    包含命令去重检测：如果本次命令的实质部分（排除 mod -s 前缀）与历史已执行命令完全一致，
    则直接返回历史输出而不重复执行。

    Args:
        state: AgentState，包含 LLM 的工具调用请求

    Returns:
        dict: 包含 messages、error 和 step_count 的状态更新
    """
    current_step = state.get("step_count", 0)
    logger.info(f"Starting {crash_tool_node} node execution (step {current_step})...")

    last_message = state["messages"][-1]
    tool_messages = []
    allow_bt_a = False

    if isinstance(last_message, AIMessage) and isinstance(last_message.content, str):
        try:
            parsed_content = json.loads(last_message.content)
            allow_bt_a = parsed_content.get("signature_class") == "hard_lockup"
        except (TypeError, json.JSONDecodeError):
            logger.debug(
                "Failed to decode AIMessage content for executor guard context; bt -a will remain forbidden."
            )

    prior_fingerprints = set(state.get("executed_fingerprints", []))
    prior_tool_outputs = dict(state.get("tool_output_cache", {}))
    # 已经回放过一次的指纹：第二次命中同一命令时不再回放，改发硬拒。
    prior_replayed = set(state.get("replayed_fingerprints", []))
    previous_action_fingerprint = state.get("last_action_fingerprint", "")
    crash_path_struct_offsets = state.get("crash_path_struct_offsets")
    struct_layout_cache = dict(state.get("struct_layout_cache", {}))
    prior_evidence_facts = set(state.get("evidence_facts", []))
    observed_evidence_facts: set[str] = set()
    observed_nonempty_output = False
    executed_cmd_count = 0
    tool_error_count = 0
    source_citation_retry_used = bool(state.get("source_citation_retry_used", False))
    # 本步读到的内存快照，用于与已缓存的结构体布局做取值级一致性检查，
    # 并与历史缓存中的内存读取合并以执行跨步内存拷贝/偏移关联计算。
    observed_memory_reads: list[MemoryRead] = []
    historical_memory_reads, new_reads_cache = _historical_memory_reads(
        prior_tool_outputs,
        cast(
            Optional[Mapping[str, list[MemoryRead]]],
            state.get("memory_reads_cache") or {},
        ),
    )

    # 提取所有工具调用的命令，准备批量执行
    # 为了后续能将结果匹配回 tool_call_id，我们需要维护一个映射或顺序
    tool_calls_data = []  # List[(tool_call_id, tool_name, command_string, fingerprint)]
    commands_to_run = []  # List[str]
    new_tool_output_cache: dict[str, str] = {}
    new_fingerprints: list[str] = []
    duplicate_fingerprints: list[str] = []
    # 本步首次回放的指纹，写入 replayed_fingerprints 供后续步骤判定"第二次索取"
    new_replayed_fingerprints: list[str] = []
    current_fingerprints: list[str] = []
    # 本步及最近几步里"执行了但没有任何可用输出"的动作。空输出不等于验证通过：
    # 这些动作会一直留在这里，直到同一指纹成功产出内容，或在 3 步后过期。
    step_index = int(state.get("step_count", 0))
    open_actions: list[dict[str, object]] = [
        dict(item) for item in (state.get("unanswered_actions") or [])
    ]
    # 本步被成功重跑（有输出或合法否定性结果）覆盖的指纹：
    # 既用于清除阻塞列表，也用于清除已经过期的留痕条目。
    resolved_fingerprints: set[str] = set()
    rejected_count = 0

    try:
        if isinstance(last_message, AIMessage) and last_message.tool_calls:
            for tool_call in last_message.tool_calls:
                tool_call_id = tool_call["id"]
                name = tool_call["name"]
                args = tool_call.get("args", {})

                rewritten_call = maybe_rewrite_module_symbol_tool_call(
                    name,
                    args,
                    debug_symbol_paths=state.get("debug_symbol_paths"),
                )
                if rewritten_call is not None:
                    name, args = rewritten_call
                    logger.info(
                        "Auto-rewrote tool call %s (ID: %s) to run_script with mod -s prelude.",
                        tool_call.get("name"),
                        tool_call_id,
                    )

                # 拼接命令：假设 args 的值即为参数，按顺序拼接
                args_str = (
                    " ".join(str(v) for v in args.values())
                    if isinstance(args, dict)
                    else str(args)
                )
                full_cmd = f"{name} {args_str}".strip()

                # 1. 【核心校验步骤】：调用工具调用请求验证器 (Validator)
                # 此函数会检查 LLM 生成的参数是否与当前 crash 上下文中的结构体布局、调试符号等信息冲突。
                # 例如：如果 LLM 试图访问一个偏移量为 0x200 的成员，但校验器发现目标结构体总大小仅为 0x80，则会返回错误字符串。
                validation_error = validate_tool_call_request(
                    name,
                    args,
                    allow_bt_a=allow_bt_a,
                    observed_struct_offsets=crash_path_struct_offsets,
                    struct_layout_cache=struct_layout_cache,
                    debug_symbol_paths=state.get("debug_symbol_paths"),
                )
                # 2. 【拦截逻辑】：如果校验器返回了非空错误 (validation_error != None)
                if validation_error is not None:
                    rejected_count += 1
                    # A. 构建一个“拒绝通知”的消息对象 (ToolMessage)
                    # 我们不直接丢弃这个请求，而是将其包装成一个 ToolMessage 返回给 LLM。
                    # 这样做的目的是：让 LLM 明确知道它的指令为什么失败了（即 [executor-guard] 错误信息），
                    # 从而驱动它进行“重规划”（Replan），尝试生成一个新的、符合逻辑的命令。
                    tool_messages.append(
                        ToolMessage(
                            content=f"[executor-guard] Rejected action: {validation_error}",
                            tool_call_id=tool_call_id,  # 关联原始的 tool_call_id，确保消息链条完整
                            name=name,  # 指明是哪个工具请求被拒绝了
                        )
                    )
                    # B. 记录系统日志
                    # 在服务端日志中打印警告，方便开发者追踪 LLM 的错误决策路径和系统的拦截逻辑。
                    logger.warning(
                        "Executor guard rejected tool call %s (ID: %s): %s",
                        name,
                        tool_call_id,
                        validation_error,
                    )
                    # C. 终止当前循环迭代 (Continue)
                    # 【关键点】：通过 continue 跳过后续的真正的工具执行逻辑 (如 subprocess.run 或 mcp 调用)。
                    # 这确保了错误的、可能导致分析幻觉或系统崩溃的指令永远不会到达真实的 Executor。
                    continue

                # ---- 去重检测 ----
                current_fingerprint = build_command_fingerprint(name, args)
                prior_output = prior_tool_outputs.get(current_fingerprint)

                goal_version_changed = state.get(
                    "evidence_goal_version"
                ) is not None and state.get("evidence_goal_version") != state.get(
                    "last_action_goal_version"
                )
                if (
                    current_fingerprint
                    and not goal_version_changed
                    and (
                        current_fingerprint in prior_fingerprints
                        or prior_output is not None
                    )
                ):
                    # 判断历史输出是否有实质证据内容：排除 echo-only 输出，并把
                    # 缓存的工具报错 / [TIMEOUT] 失败结果也视为无证据——失败命令不应
                    # 被当作"有证据"回放，否则 LLM 会反复收到同一份失败输出而
                    # 得不到"换方向"的信号。
                    cached_has_evidence = bool(prior_output) and \
                        not _is_tool_error_output(prior_output) and \
                        not prior_output.startswith("[TIMEOUT]") and \
                        _has_non_echo_output(prior_output)
                    # 同一指纹已经回放过一次，说明 LLM 拿到过这份输出又原样索取。
                    # 此时不再回放（否则"有证据"的重复命令可以无限次骗取同一份输出），
                    # 而是与"无证据"分支一样硬拒，强制其更换命令或证据目标。
                    # 依据：run D 在步骤 60/62/64 连续三次索取同一条
                    # `rd -x ff292187ae124a80 16`，直到 no_progress_streak 触顶才被掐停。
                    already_replayed = current_fingerprint in prior_replayed
                    if cached_has_evidence and not already_replayed:
                        # 有证据：首次重复时回放历史输出，让 LLM 重新利用已有结果
                        dedup_msg = (
                            f"[DEDUP] This command was already executed in a prior step. "
                            f"Reusing prior output to save budget.\n"
                            f"---\n{prior_output}"
                        )
                        tool_messages.append(
                            ToolMessage(
                                content=dedup_msg,
                                tool_call_id=tool_call_id,
                                name=name,
                            )
                        )
                        logger.warning(
                            "Command deduplication (cached evidence): '%s...' already executed. "
                            "Returning cached output.",
                            current_fingerprint[:80],
                        )
                        duplicate_fingerprints.append(current_fingerprint)
                        prior_replayed.add(current_fingerprint)
                        new_replayed_fingerprints.append(current_fingerprint)
                    else:
                        # 无证据、或有证据但已回放过：视为错误，要求 LLM 换方向
                        if already_replayed:
                            dedup_msg = (
                                "[DEDUP-BLOCKED] This command was already executed, and its cached "
                                "output was already replayed to you once. Requesting it a second time "
                                "is refused: re-reading the same bytes cannot produce new evidence. "
                                "Select a different command, a different address/length, or a "
                                "different evidence target (see the replan menu), or terminate with "
                                "bounded uncertainty."
                            )
                        else:
                            dedup_msg = (
                                "[DEDUP-BLOCKED] This command was already executed and produced "
                                "no usable evidence. It is now unavailable. "
                                "You must select a different command or a different evidence target."
                            )
                        # P0-1：硬拒本身不足以止损。模型在"从未提交根因"的状态下
                        # 反复索取同一条只读探测时，既有收敛护栏（要求根因已提交且
                        # 门控全部关闭）永远不触发，硬拒措辞又只说"换个方向"而不
                        # 给出可执行的收敛出口，预算就在重复命令上耗尽。这里追加
                        # 与根因/门控无关的强制二选一。
                        spin_directive = _no_new_evidence_directive(
                            state, extract_command_lines(name, args)
                        )
                        if spin_directive is not None:
                            dedup_msg = f"{dedup_msg}\n\n{spin_directive}"
                            logger.warning(
                                "Dedup spin guard escalated to forced choice for '%s...' (streak=%s).",
                                current_fingerprint[:80],
                                state.get("no_progress_streak", 0),
                            )
                        tool_messages.append(
                            ToolMessage(
                                content=dedup_msg,
                                tool_call_id=tool_call_id,
                                name=name,
                            )
                        )
                        logger.warning(
                            "Command deduplication (no evidence): '%s...' blocked, forcing replan.",
                            current_fingerprint[:80],
                        )
                        rejected_count += 1
                    current_fingerprints.append(current_fingerprint)
                    continue

                current_lines = extract_command_lines(name, args)

                # ---- 收敛护栏（L2）----
                # 结论方向已定、门控全关、且已连续多步无进展时，掐断只读取值类
                # 探测：这类命令只会再产出一段"被覆盖内存里的残留字节"，模型会把
                # 它当成待解读的协议字段而无限循环（run D 即在此耗尽预算）。
                convergence_error = _convergence_guard_error(state, current_lines)
                if convergence_error is not None:
                    rejected_count += 1
                    tool_messages.append(
                        ToolMessage(
                            content=f"[convergence-guard] Blocked action: {convergence_error}",
                            tool_call_id=tool_call_id,
                            name=name,
                        )
                    )
                    logger.warning(
                        "Convergence guard blocked action '%s' (streak=%s, root_cause_class=%s).",
                        current_fingerprint[:80] if current_fingerprint else name,
                        state.get("no_progress_streak", 0),
                        state.get("current_root_cause_class"),
                    )
                    continue

                logger.debug(
                    "Validated tool call %s (ID: %s): lines=%s, fingerprint=%s",
                    name,
                    tool_call_id,
                    current_lines,
                    current_fingerprint,
                )

                tool_calls_data.append(
                    (tool_call_id, name, full_cmd, current_fingerprint, args)
                )
                if current_fingerprint:
                    current_fingerprints.append(current_fingerprint)
                commands_to_run.append(
                    {"display": full_cmd, "tool_name": name, "args": args}
                )

                logger.debug(
                    f"Processing tool call: {name} (ID: {tool_call_id}) -> Cmd: {full_cmd}"
                )

            # 使用公共函数批量执行命令
            if commands_to_run:
                matched_results = await dispatch_mcp_requests(commands_to_run, state)
                # matched_results 是 List[(cmd, output)]，只包含成功匹配并执行的结果

                # 将结果映射回 ToolMessage
                for (
                    tool_call_id,
                    tool_name,
                    original_cmd,
                    fingerprint,
                    _raw_args,
                ) in tool_calls_data:
                    found_result = False

                    # 在执行结果中查找匹配的命令
                    # 注意：如果命令重复，这里可能会总是取到第一个结果。
                    # 但对于 crash 工具来说，只要命令完全一致，结果通常是一样的。
                    for r_cmd, r_output in matched_results:
                        if r_cmd == original_cmd:
                            content = str(r_output)
                            if isinstance(r_output, Exception):
                                content = f"[error] Execution failed: {r_output}"
                            hint = _module_session_hint(
                                content,
                                _raw_args,
                                state.get("loaded_modules") or [],
                            )
                            if hint and hint not in content:
                                content = f"{content}{hint}"
                            current_step_reads = parse_memory_reads(content)
                            observed_memory_reads.extend(current_step_reads)
                            if current_step_reads:
                                all_reads_so_far = (
                                    historical_memory_reads + observed_memory_reads
                                )
                                # 只算一次关联：summary 与证据消费同一结果，避免每步
                                # 在 summary / facts / _parse_rd 中重复做 O(块²) 配对。
                                correlations = detect_memory_block_correlations(
                                    all_reads_so_far
                                )
                                mech_summary = format_mechanical_analysis_summary(
                                    content,
                                    all_reads_so_far,
                                    correlations=correlations,
                                )
                                if mech_summary:
                                    if "[mechanical-analysis]" in content:
                                        # 复合工具已带单次输出的 summary；这里只补
                                        # 它与历史 rd 块之间的跨步候选关联，避免重复。
                                        cross_lines = _cross_step_candidate_lines(
                                            content, mech_summary
                                        )
                                        if cross_lines:
                                            content = (
                                                f"{content.rstrip()}\n\n"
                                                "[mechanical-analysis-cross-step]\n"
                                                + "\n".join(cross_lines)
                                            )
                                    else:
                                        content = f"{content.rstrip()}\n\n{mech_summary}"
                            executed_cmd_count += 1
                            # 只有会打印 SOURCE_REF 的工具才消耗"源码引用补救"机会；
                            # 早先用过 grep_source / list_writers 不应让豁免 B 失效。
                            if tool_name in {"read_source", "find_struct"}:
                                source_citation_retry_used = True
                            # 只认前缀（见 TOOL_ERROR_PREFIXES）：执行器包装的 "[error]"、
                            # lock_hang 的 "Failed to analyze ..."、kernel_source 的 "SOURCE_ERROR ..."。
                            # [TIMEOUT] 是执行环境问题，重试大概率仍超时，不计入 tool_error。
                            is_tool_error = isinstance(r_output, Exception) or _is_tool_error_output(
                                content
                            )
                            if is_tool_error:
                                tool_error_count += 1
                            if (
                                not is_tool_error
                                and not content.startswith("[TIMEOUT]")
                                and _has_non_echo_output(content)
                            ):
                                observed_nonempty_output = True
                            if fingerprint:
                                open_actions = _update_open_actions(
                                    open_actions,
                                    fingerprint=fingerprint,
                                    display=original_cmd,
                                    content=content,
                                    step_index=step_index,
                                )
                                if _classify_tool_output(content, original_cmd) in {
                                    "ok",
                                    "negative",
                                }:
                                    resolved_fingerprints.add(fingerprint)
                            tool_messages.append(
                                ToolMessage(
                                    content=content,
                                    tool_call_id=tool_call_id,
                                    name=tool_name,
                                )
                            )
                            if fingerprint:
                                prior_tool_outputs[fingerprint] = content
                                new_tool_output_cache[fingerprint] = content
                                if fingerprint not in prior_fingerprints:
                                    prior_fingerprints.add(fingerprint)
                                    new_fingerprints.append(fingerprint)

                            observed_offsets = extract_crash_path_struct_offsets(
                                content
                            )
                            if observed_offsets:
                                crash_path_struct_offsets = observed_offsets

                            discovered_layouts = extract_struct_layouts(content)
                            if discovered_layouts:
                                struct_layout_cache.update(discovered_layouts)
                            observed_evidence_facts.update(
                                extract_evidence_facts(tool_name, _raw_args, content)
                            )
                            found_result = True
                            # 找到一个就可以停止内层循环，进入下一个 tool_call
                            # 实际上这可以处理重复命令的情况：每个 tool_call 都能匹配到结果
                            break

                    if not found_result:
                        # 没在结果里找到，说明 tool 没匹配上（因为 dispatch_crash_commands 会忽略未匹配的命令）
                        msg = f"[error] No matching crash tool found for command: {original_cmd}"
                        # 未匹配到工具同样是"本轮命令失败"，必须计入 tool_error 统计，
                        # 否则整轮只有这一种错误时会被记成 executed。
                        executed_cmd_count += 1
                        tool_error_count += 1
                        tool_messages.append(
                            ToolMessage(
                                content=msg, tool_call_id=tool_call_id, name=tool_name
                            )
                        )

    except Exception as exc:
        logger.error(f"Critical error in call_crash_tool: {exc}", exc_info=True)
        # 即使发生严重错误，也尽量返回一个空的或错误的消息以避免流程卡死
        return {
            "step_count": 0,
            "tool_call_count": 1,
            "error": {"message": str(exc), "node": crash_tool_node, "is_error": True},
            # Phase 0a：异常早退分支也要全量留痕，供 .audit.json 导出与未来离线
            # 蒸馏消费；不触碰 messages/evidence_facts/managed_gates。
            "step_trace": [
                {
                    "step_index": int(state.get("step_count", 0)),
                    "commands": [],
                    "action_status": "error",
                    "rejected_count": 0,
                    "tool_error_count": 0,
                    # 异常早退没有任何已知证据增量；[修复：代码评审发现此字段
                    # 原先遗漏，Phase 1 蒸馏器依赖它筛选推进门控的关键步]。
                    "evidence_delta": [],
                    "error": str(exc),
                }
            ],
        }

    logger.info(f"Generated {len(tool_messages)} tool messages.")
    all_duplicate = (
        bool(current_fingerprints)
        and not commands_to_run
        and bool(duplicate_fingerprints)
    )
    if all_duplicate:
        duplicate_streak = (
            state.get("duplicate_streak", 0) + 1
            if len(current_fingerprints) == 1
            and current_fingerprints[0] == previous_action_fingerprint
            else 1
        )
        no_progress_streak = state.get("no_progress_streak", 0) + 1
        action_status = "duplicate"
        evidence_delta: list[str] = []
    elif commands_to_run:
        duplicate_streak = 0
        all_tool_errors = executed_cmd_count > 0 and tool_error_count == executed_cmd_count
        if all_tool_errors:
            no_progress_streak = state.get("no_progress_streak", 0) + 1
            action_status = "tool_error"
            evidence_delta = []
        else:
            no_progress_streak = (
                0
                if observed_evidence_facts - prior_evidence_facts
                or observed_nonempty_output
                else state.get("no_progress_streak", 0) + 1
            )
            action_status = "executed"
            evidence_delta = sorted(observed_evidence_facts - prior_evidence_facts)
    elif rejected_count:
        duplicate_streak = 0
        no_progress_streak = state.get("no_progress_streak", 0) + 1
        action_status = "rejected"
        evidence_delta = []
    else:
        duplicate_streak = 0
        no_progress_streak = state.get("no_progress_streak", 0) + 1
        action_status = "no_progress"
        evidence_delta = []

    last_action_fingerprint = (
        current_fingerprints[0] if len(current_fingerprints) == 1 else ""
    )
    # 这个返回字典会被 LangGraph 用来更新当前运行中的 AgentState 状态；
    # 它不是更新 nodes.py 里的某个本地变量，而是更新整个状态图在这一轮执行中的共享 state。
    evidence_facts = sorted(prior_evidence_facts | observed_evidence_facts)
    # 保留发现顺序：旧矛盾在前、本步新发现的在后，避免字典序把
    # 高地址（通常是最新调查对象）的矛盾挤出提示词渲染窗口。
    value_conflicts = list(
        dict.fromkeys(
            list(state.get("value_conflicts", []))
            + detect_value_conflicts(observed_memory_reads, struct_layout_cache)
        )
    )
    pinned_addresses = extract_pinned_addresses(state)
    managed_gates = update_gate_evidence(
        state.get("managed_gates"),
        evidence_delta,
        pinned_addresses=pinned_addresses,
    )
    goal_advanced = facts_support_goal(
        evidence_delta, state.get("current_evidence_goal")
    )
    # 过期清理：超过 3 步仍未重跑成功的失败/空输出动作不再阻塞结论，
# 但必须转入 expired_unresolved 留痕，由审计写进报告的附加说明。
    open_actions, newly_expired = _expire_open_actions(open_actions, step_index)
    expired_unresolved = _merge_expired(
        [dict(entry) for entry in (state.get("expired_unresolved") or [])],
        newly_expired,
        resolved_fingerprints,
        step_index,
    )
    return {
        "step_count": 0,
        "tool_call_count": 1,
        "messages": tool_messages,
        "executed_fingerprints": new_fingerprints,
        "replayed_fingerprints": new_replayed_fingerprints,
        "tool_output_cache": {
            **state.get("tool_output_cache", {}),
            **new_tool_output_cache,
        },
        "memory_reads_cache": new_reads_cache,
        "last_action_status": action_status,
        "last_action_fingerprint": last_action_fingerprint,
        "duplicate_streak": duplicate_streak,
        "no_progress_streak": no_progress_streak,
        "evidence_delta": evidence_delta,
        "evidence_facts": evidence_facts,
        "value_conflicts": value_conflicts,
        "unanswered_actions": open_actions,
        "expired_unresolved": expired_unresolved,
        "replan_required": all_duplicate
        or (bool(commands_to_run) and not evidence_delta)
        # C1：DEDUP-BLOCKED（无证据的重复命令）走 rejected 分支，
        # tool_error（参数校验/工具调用报错）同样需要触发 replan 并由豁免 A 给予纠错重试。
        or action_status in {"rejected", "tool_error"},
        "source_citation_retry_used": source_citation_retry_used,
        "managed_gates": managed_gates,
        "evidence_goal_status": (
            "advanced" if goal_advanced else state.get("evidence_goal_status")
        ),
        "evidence_goal_progress": (
            "new evidence facts extracted"
            if goal_advanced
            else state.get("evidence_goal_progress")
        ),
        "last_action_goal_version": state.get("evidence_goal_version"),
        # current_action_intent 可能被显式写入 None（并非只是缺键），因此用
        # `or {}` 兜底后再取字段，避免在 None 上调用 .get
        # （reportOptionalMemberAccess）。
        "last_evidence_types": (
            [
                (state.get("current_action_intent") or {}).get(
                    "intended_evidence_type"
                )
            ]
            if (state.get("current_action_intent") or {}).get("intended_evidence_type")
            else []
        ),
        "crash_path_struct_offsets": crash_path_struct_offsets,
        "struct_layout_cache": struct_layout_cache,
        # Phase 0a：全量结构化轨迹留痕，覆盖正常路径的 5 个 action_status 分支
        # （duplicate/tool_error/executed/rejected/no_progress）；不参与门控判定、
        # 不改写 messages/evidence_facts，仅供 .audit.json 导出与未来离线蒸馏消费。
        "step_trace": [
            {
                "step_index": step_index,
                "commands": [c["display"] for c in commands_to_run],
                "action_status": action_status,
                "rejected_count": rejected_count,
                "tool_error_count": tool_error_count,
                # [修复：代码评审发现此字段原先遗漏] evidence_delta 本步新增的
                # 证据事实列表，与下方 "evidence_delta" state 更新值一致，供
                # Phase 1 蒸馏器用 set(step["evidence_delta"]) & E_gate 筛选
                # 推进门控的关键步。
                "evidence_delta": list(evidence_delta),
                "error": None,
            }
        ],
        "error": None,
    }
