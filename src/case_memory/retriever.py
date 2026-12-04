#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# retriever.py - Case Memory 纯 Step 0 指纹提取与 Crash/Hang 双配置打分
#
# 设计依据：doc/case_memory_design_v9.md 第 4 节（4.1 签名家族映射与硬过滤、
# 4.2 停用词表与 dmesg 聚合、4.3 双配置打分）。
#
# 【零反向依赖 react】本文件不导入任何 src.react.* 内容。
#
# 重要设计声明（给审阅者）：
#   1. doc 4.3 节的"门禁路径 C1/C2/H1/H2"是测试工程推导（用于 T4b 构造典型输入验证
#      阈值可达性），不是运行时的分支逻辑——运行时只有一个统一的加权打分公式，达到
#      阈值即命中，路径命名只是对"哪些证据组合能达标"的设计期描述。
#   2. doc 4.3 节 cpu_busy 正则的"A 且匹配 B 或 C 或 D"这句话存在歧义：本文件按
#      "A/B/C/D 四者任意之一命中即认定 cpu_busy"（OR 语义，对应不同内核版本的 RCU stall
#      dmesg 打印差异）实现，而非要求 A 与其余三者同时命中——该读法在工程上更合理（不同
#      内核版本对同一现象打印格式不同，应该是"哪种都行"而不是"必须同时存在"），若评审
#      认为本读法错误请显式指正。
#   3. dmesg 多任务栈聚合（doc 4.2）本文件实现了基于 "INFO: task ... blocked" 头行切分
#      区块的最佳努力解析，尚未用真实 el7/el8/el9 hung_task dmesg fixture 验证；
#      doc 第 7 节 Phase 0b 交付前要求备齐这类 fixture 再校准。

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Optional

from .schema import CaseFingerprint, CaseHint, CaseRecord, derive_signature_family
from .store import InMemoryCaseStore

# ---------------------------------------------------------------------------
# 统一停用词表（同时作用于 exception_rip 与 primary_frames，doc 第 4.2 节）
# ---------------------------------------------------------------------------

_GENERIC_EXCEPTION_DETECTOR_STOPWORDS: frozenset[str] = frozenset(
    {
        "machine_kexec",
        "__crash_kexec",
        "crash_kexec",
        "oops_end",
        "no_context",
        "__bad_area_nosemaphore",
        "page_fault_oops",
        "exc_page_fault",
        "__do_page_fault",
        "exc_general_protection",
        "asm_exc_general_protection",
        "do_error_trap",
        "__stack_chk_fail",
        "panic",
        "panic_on_rcu_stall",
        "print_other_cpu_stall",
        "check_cpu_stall",
        "rcu_pending",
        "rcu_sched_clock_irq",
        "update_process_times",
        "tick_sched_timer",
    }
)

_GENERIC_LEAF_MEMORY_LOCK_STOPWORDS: frozenset[str] = frozenset(
    {
        "memcpy",
        "memset",
        "strlen",
        "strcmp",
        "list_del",
        "__list_del_entry_valid",
        "_raw_spin_lock",
        "_raw_spin_lock_irqsave",
        "kmem_cache_alloc",
        "__kmalloc",
    }
)

_HANG_WAIT_PRIMITIVE_STOPWORDS: frozenset[str] = frozenset(
    {
        "__schedule",
        "schedule",
        "schedule_timeout",
        "schedule_preempt_disabled",
        "io_schedule",
        "io_schedule_timeout",
        "mutex_lock",
        "__mutex_lock",
        "__mutex_lock_slowpath",
        "down_read",
        "down_write",
        "rwsem_down_read_slowpath",
        "rwsem_down_write_slowpath",
        "wait_for_completion",
        "__wait_for_common",
        "ret_from_fork",
        "kthread",
    }
)

_SYSCALL_VFS_STOPWORDS: frozenset[str] = frozenset(
    {
        "do_syscall_64",
        "entry_SYSCALL_64_after_hwframe",
        "ksys_read",
        "ksys_write",
        "vfs_read",
        "vfs_write",
        "seq_read",
        "seq_read_iter",
    }
)

# __x64_sys_* 为前缀匹配，不是精确字符串，单独处理。
_SYSCALL_PREFIX_STOPWORDS: tuple[str, ...] = ("__x64_sys_",)

UNIFIED_STOPWORDS: frozenset[str] = (
    _GENERIC_EXCEPTION_DETECTOR_STOPWORDS
    | _GENERIC_LEAF_MEMORY_LOCK_STOPWORDS
    | _HANG_WAIT_PRIMITIVE_STOPWORDS
    | _SYSCALL_VFS_STOPWORDS
)


def is_stopword_frame(frame: str) -> bool:
    """判定单个调用栈符号是否属于统一停用词表（含 __x64_sys_* 前缀匹配）。"""
    bare = frame.strip()
    if bare in UNIFIED_STOPWORDS:
        return True
    # [修复：代码评审 P1，用真实项目 reports/ 样本核实] GCC 冷路径/拆分
    # 符号（如 print_other_cpu_stall.cold、foo.isra.0、foo.part.1）需要
    # 先剥离 ".cold"/".isra.N"/".part.N" 等编译器后缀再比对停用词表，
    # 否则 print_other_cpu_stall.cold 这类本应拦截的检测者帧会漏判。
    base_symbol = bare.split(".", 1)[0]
    if base_symbol in UNIFIED_STOPWORDS:
        return True
    return any(bare.startswith(prefix) for prefix in _SYSCALL_PREFIX_STOPWORDS)


def filter_exception_rip(raw_rip: Optional[str]) -> Optional[str]:
    """剥离偏移后的 [exception RIP] 符号名命中统一停用词表时强制置 None。"""
    if raw_rip is None:
        return None
    bare = raw_rip.strip()
    if not bare or is_stopword_frame(bare):
        return None
    return bare


# ---------------------------------------------------------------------------
# dmesg Call Trace 清洗与多任务栈聚合（doc 第 4.2 节）
# ---------------------------------------------------------------------------

_UNRELIABLE_FRAME_PREFIX_RE = re.compile(r"^\?\s+")
_PFX_SYMBOL_RE = re.compile(r"^__pfx_")
_HUNG_TASK_BLOCK_START_RE = re.compile(
    r"^INFO: task (?P<comm>\S+):(?P<pid>\d+) blocked for more than \d+ seconds"
)
# [修复：代码评审 P0-2，依据真实项目 reports/ 目录下历史 crash 会话输出
# 核实] dmesg 行常带内核时间戳前缀 "[12345.678901] "，需先剥离；真实
# `crash bt` 帧行格式是 "#N [地址] symbol at 地址"（没有 "+0x../0x.." 偏移
# 后缀），与 dmesg 的 "symbol+0x../0x.." 完全是两种不同格式，必须分开匹配。
_TIMESTAMP_PREFIX_RE = re.compile(r"^\[\s*\d+\.\d+\]\s*")
# [修复：代码评审 P1，用真实项目 reports/ 样本核实：
# reports/127.0.0.1-2026-11-24-12-01-20-20261127-232606.md 第 82 行
# "#4 [ffffb09bc060ce48] print_other_cpu_stall.cold at ffffffffab00c5db"
# 是没有 "?" 不可靠前缀的真实可靠帧，但符号字符集不含 "."，导致整行
# 匹配失败被丢弃，而不是先提取出 print_other_cpu_stall 再命中停用词表]
# 符号字符集补上 "."，覆盖 GCC 冷路径/拆分符号（*.cold、*.isra.N、*.part.N）。
_CRASH_BT_FRAME_RE = re.compile(
    r"^#?\d+\s+\[[0-9a-fA-F]+\]\s+([A-Za-z_][A-Za-z0-9_.]*)\s+at\s+"
)
_OFFSET_FRAME_RE = re.compile(
    r"^([A-Za-z_][A-Za-z0-9_.]*)\+0x[0-9a-fA-F]+/0x[0-9a-fA-F]+"
)


def _clean_frame_token(line: str) -> Optional[str]:
    """从单行栈帧文本中提取符号名；丢弃 ``? `` 前缀与 ``__pfx_*`` 符号。

    先剥离可选的 dmesg 内核时间戳前缀，再依次尝试两种真实栈帧格式：
    ``crash bt`` 的 ``#N [地址] symbol at 地址``，以及 dmesg 的
    ``symbol+0x.../0x...``。两者都不匹配时返回 None，借此排除
    ``INFO: task ...``、``Call Trace:`` 等区块头行被误判为栈帧符号。
    """
    stripped = line.strip()
    if not stripped:
        return None
    if _UNRELIABLE_FRAME_PREFIX_RE.match(stripped):
        return None
    stripped = _TIMESTAMP_PREFIX_RE.sub("", stripped).strip()
    if _UNRELIABLE_FRAME_PREFIX_RE.match(stripped):
        return None
    match = _CRASH_BT_FRAME_RE.match(stripped) or _OFFSET_FRAME_RE.match(stripped)
    if match is None:
        return None
    symbol = match.group(1)
    if _PFX_SYMBOL_RE.match(symbol):
        return None
    return symbol


def extract_primary_frames_single(call_trace_lines: list[str], *, cap: int = 10) -> list[str]:
    """单任务场景：按原始顺序提取前 ``cap`` 个非停用词业务帧（保序去重）。"""
    frames: list[str] = []
    seen: set[str] = set()
    for line in call_trace_lines:
        symbol = _clean_frame_token(line)
        if symbol is None or is_stopword_frame(symbol):
            continue
        if symbol in seen:
            continue
        seen.add(symbol)
        frames.append(symbol)
        if len(frames) >= cap:
            break
    return frames


def extract_primary_frames_multi_task(
    dmesg_text: str, *, max_tasks: int = 3, frames_per_task: int = 4, cap: int = 10
) -> list[str]:
    """多任务 hung_task dmesg 场景：按 dmesg 中首次出现顺序取前 N 个任务，
    每个任务提取前 M 个非停用词业务帧，全局保序去重后封顶 ``cap`` 帧（doc 4.2 节）。

    块切分依据 ``INFO: task <comm>:<pid> blocked for more than N seconds`` 起始行
    （最佳努力实现，尚未用真实 el7/el8/el9 hung_task fixture 校验）。
    """
    lines = dmesg_text.splitlines()
    block_starts: list[int] = [
        i for i, line in enumerate(lines) if _HUNG_TASK_BLOCK_START_RE.match(line.strip())
    ]
    if not block_starts:
        return extract_primary_frames_single(lines, cap=cap)

    blocks: list[list[str]] = []
    for idx, start in enumerate(block_starts[:max_tasks]):
        end = block_starts[idx + 1] if idx + 1 < len(block_starts) else len(lines)
        blocks.append(lines[start:end])

    frames: list[str] = []
    seen: set[str] = set()
    for block in blocks:
        task_frame_count = 0
        for line in block:
            if task_frame_count >= frames_per_task:
                break
            symbol = _clean_frame_token(line)
            if symbol is None or is_stopword_frame(symbol):
                continue
            task_frame_count += 1
            if symbol in seen:
                continue
            seen.add(symbol)
            frames.append(symbol)
            if len(frames) >= cap:
                return frames
    return frames


# ---------------------------------------------------------------------------
# stall_modes 正则（兼容 el7 / el8 / el9，doc 第 4.2 节）
# ---------------------------------------------------------------------------

_STALL_MODE_PATTERNS: dict[str, tuple[re.Pattern, ...]] = {
    "blocked_reader": (re.compile(r"Tasks blocked on level-\d+", re.S | re.M),),
    "hung_task": (
        re.compile(r"INFO: task .+ blocked for more than \d+ seconds", re.S | re.M),
    ),
    "soft_lockup": (re.compile(r"(?:watchdog:\s*)?BUG: soft lockup", re.S | re.M),),
    "hard_lockup": (
        re.compile(r"NMI watchdog:\s*Watchdog detected hard LOCKUP", re.S | re.M),
    ),
}

# [修复：代码评审 P1-2，用项目真实样本验证] 原实现的
# "detected stalls on CPUs/tasks:.*?\(detected by"在 re.S 下跨行范围太宽，
# 真实的纯 blocked_reader 场景（reports/
# 127.0.0.1-2026-11-24-12-01-20-20261127-232606.md 第 247-249 行：
# rcu_preempt 打印了相同的 header + "Tasks blocked on level-1" +
# "(detected by ...)" 三行，但它实际上是纯 blocked_reader，不是
# cpu_busy）会被这个过宽正则误标。修正为：必须同时命中
# header 与（老内核 { N- } 或 el8/el9 每 CPU GPs behind idle= 行）之一，
# 或单独命中 self-detected stall on CPU（该标识本身无歧义，不存在
# 跨行跳问题，单独 OR 即可）。
_CPU_BUSY_HEADER_RE = re.compile(r"detected stalls on CPUs/tasks:", re.M)
_CPU_BUSY_OLD_KERNEL_RE = re.compile(r"CPUs/tasks:\s*\{\s*\d+-", re.S | re.M)
_CPU_BUSY_NEW_KERNEL_RE = re.compile(
    r"^\s*\d+-[.O]+:\s*\(\d+\s+GPs?\s+behind\)\s+idle=", re.M
)
_CPU_BUSY_SELF_DETECTED_RE = re.compile(r"self-detected stall on CPU", re.S | re.M)


def _is_cpu_busy(text: str) -> bool:
    if _CPU_BUSY_SELF_DETECTED_RE.search(text):
        return True
    return bool(
        _CPU_BUSY_HEADER_RE.search(text)
        and (
            _CPU_BUSY_OLD_KERNEL_RE.search(text) or _CPU_BUSY_NEW_KERNEL_RE.search(text)
        )
    )


def extract_stall_modes(dmesg_text: str) -> list[str]:
    """提取集合语义（去重有序）的 stall_modes 标签列表。"""
    text = str(dmesg_text or "")
    modes: list[str] = []
    for mode_name, patterns in _STALL_MODE_PATTERNS.items():
        if any(p.search(text) for p in patterns):
            modes.append(mode_name)
    if _is_cpu_busy(text):
        modes.append("cpu_busy")
    return modes


# ---------------------------------------------------------------------------
# dmesg_signals 封闭词表（doc 第 3.1 节仅写"封闭正则词表归一化标签"，未给出
# 具体词表内容——以下词表为本模块自行补充的设计决策，与 stall_modes 互补
# 覆盖、不重复编码停滞类信号，供审阅者核实/调整）。
# ---------------------------------------------------------------------------

_DMESG_SIGNAL_PATTERNS: dict[str, re.Pattern] = {
    "null_pointer_dereference": re.compile(
        r"unable to handle kernel NULL pointer dereference", re.I
    ),
    "paging_request": re.compile(
        r"unable to handle kernel paging request", re.I
    ),
    "general_protection_fault": re.compile(r"general protection fault", re.I),
    "kernel_bug": re.compile(r"kernel BUG at", re.I),
    "warn_on": re.compile(r"\bWARNING:\s*CPU:", re.I),
    "oom_killer": re.compile(r"Out of memory:|oom-kill", re.I),
    "nmi_watchdog": re.compile(r"NMI watchdog:", re.I),
    "machine_check": re.compile(r"Machine Check (?:Exception|Event)", re.I),
    "stack_protector": re.compile(r"stack-protector:|Kernel panic.*stack is corrupted", re.I),
    "use_after_free_hint": re.compile(r"KASAN:|slab-use-after-free", re.I),
}


def extract_dmesg_signals(dmesg_text: str) -> list[str]:
    """提取封闭词表归一化标签（与 stall_modes 互补，不编码停滞类信号）。"""
    text = str(dmesg_text or "")
    return [name for name, pattern in _DMESG_SIGNAL_PATTERNS.items() if pattern.search(text)]


# ---------------------------------------------------------------------------
# 相似度基础函数
# ---------------------------------------------------------------------------


def _jaccard(a: list[str] | set[str], b: list[str] | set[str]) -> float:
    set_a, set_b = set(a), set(b)
    if not set_a or not set_b:
        return 0.0
    return len(set_a & set_b) / len(set_a | set_b)


def _dice(a: list[str] | set[str], b: list[str] | set[str]) -> float:
    set_a, set_b = set(a), set(b)
    if not set_a or not set_b:
        return 0.0
    return 2 * len(set_a & set_b) / (len(set_a) + len(set_b))


def _exception_rip_score(
    query: CaseFingerprint, candidate: CaseFingerprint, *, base: float, bonus: float
) -> float:
    if query.exception_rip is None or candidate.exception_rip is None:
        return 0.0
    if query.exception_rip != candidate.exception_rip:
        return 0.0
    score = base
    if (
        query.kernel_release
        and query.kernel_release == candidate.kernel_release
        and query.exception_rip_offset is not None
        and query.exception_rip_offset == candidate.exception_rip_offset
    ):
        score += bonus
    return score


def _distro_adjustment(
    query: CaseFingerprint,
    candidate: CaseFingerprint,
    applies_to: list[str],
    *,
    major_bonus: float,
    minor_bonus: float,
    penalty: float,
) -> float:
    """distro_tag / applies_to / kernel_major 加分扣分（doc 4.3 节表格最后一行）。

    设计决策：显式跨发行版扣分仅在双方 distro_tag 均已知（非 "unknown"）且
    不相等、且候选案例的 applies_to 未显式声明支持查询方 distro_tag 时触发；
    任一方 distro_tag 未知时不扣分（避免对信息缺失的查询方过度惩罚）。
    """
    if query.distro_tag and (
        query.distro_tag in applies_to or query.distro_tag == candidate.distro_tag
    ):
        return major_bonus
    if (
        query.kernel_major
        and candidate.kernel_major
        and query.kernel_major == candidate.kernel_major
    ):
        return minor_bonus
    if (
        query.distro_tag
        and query.distro_tag != "unknown"
        and candidate.distro_tag
        and candidate.distro_tag != "unknown"
        and query.distro_tag != candidate.distro_tag
    ):
        return -penalty
    return 0.0


# ---------------------------------------------------------------------------
# 配置 A / B 打分（doc 第 4.3 节）
# ---------------------------------------------------------------------------

CONFIG_A_THRESHOLD = 0.45
CONFIG_B_THRESHOLD = 0.45


def score_oops_memory_fault_breakdown(
    query: CaseFingerprint, candidate: CaseFingerprint, applies_to: list[str]
) -> "tuple[float, dict[str, float]]":
    """配置 A（Crash 族）相似度打分，doc 4.3 节表格权重，附带逐维分。

    [P1-3 修复] 返回 (total_score, breakdown)：breakdown 的 key 与权重表
    的维度名一一对应，供 shadow_case_hits 留痕与 Phase 2 阈值校准使用。
    """
    breakdown = {
        "exception_rip": _exception_rip_score(query, candidate, base=0.22, bonus=0.04),
        "primary_frames": _jaccard(query.primary_frames, candidate.primary_frames) * 0.46,
        "implicated_oot_modules": _jaccard(
            query.implicated_oot_modules, candidate.implicated_oot_modules
        )
        * 0.14,
        "dmesg_signals": _dice(query.dmesg_signals, candidate.dmesg_signals) * 0.08,
        "distro_adjustment": _distro_adjustment(
            query, candidate, applies_to, major_bonus=0.06, minor_bonus=0.03, penalty=0.05
        ),
    }
    total = max(0.0, sum(breakdown.values()))
    return total, breakdown


def score_oops_memory_fault(
    query: CaseFingerprint, candidate: CaseFingerprint, applies_to: list[str]
) -> float:
    """配置 A（Crash 族）相似度打分，doc 4.3 节表格权重（仅返回总分的
    向后兼容包装；需要逐维分时调用 score_oops_memory_fault_breakdown）。"""
    total, _breakdown = score_oops_memory_fault_breakdown(query, candidate, applies_to)
    return total


def score_hang_stall_breakdown(
    query: CaseFingerprint, candidate: CaseFingerprint, applies_to: list[str]
) -> "tuple[float, dict[str, float]]":
    """配置 B（Hang 族）相似度打分，doc 4.3 节表格权重，附带逐维分。"""
    breakdown = {
        "primary_frames": _jaccard(query.primary_frames, candidate.primary_frames) * 0.45,
        "implicated_oot_modules": _jaccard(
            query.implicated_oot_modules, candidate.implicated_oot_modules
        )
        * 0.25,
        "dmesg_signals": _dice(query.dmesg_signals, candidate.dmesg_signals) * 0.10,
        "stall_modes": _jaccard(query.stall_modes, candidate.stall_modes) * 0.12,
        "distro_adjustment": _distro_adjustment(
            query, candidate, applies_to, major_bonus=0.08, minor_bonus=0.04, penalty=0.05
        ),
    }
    total = max(0.0, sum(breakdown.values()))
    return total, breakdown


def score_hang_stall(
    query: CaseFingerprint, candidate: CaseFingerprint, applies_to: list[str]
) -> float:
    """配置 B（Hang 族）相似度打分，doc 4.3 节表格权重（向后兼容包装）。"""
    total, _breakdown = score_hang_stall_breakdown(query, candidate, applies_to)
    return total


_FAMILY_SCORERS = {
    "oops_memory_fault": (score_oops_memory_fault_breakdown, CONFIG_A_THRESHOLD),
    "hang_stall": (score_hang_stall_breakdown, CONFIG_B_THRESHOLD),
}


# ---------------------------------------------------------------------------
# 检索入口
# ---------------------------------------------------------------------------


@dataclass
class RetrievalResult:
    """单次检索的完整结果，供 llm_node.py 薄外层 wrapper 消费并写入
    shadow_case_hits（doc 第 5 节：追加 query_fingerprint、逐维分与
    cross_signature_top1）。
    """

    hints: list[CaseHint] = field(default_factory=list)
    cross_signature_top1: Optional[dict[str, object]] = None
    retrieval_error: Optional[str] = None
    # [P1-3 修复] case_id -> 逐维分字典，与 hints 并列但不进入 CaseHint
    # 模型本身（CaseHint 是 extra="forbid" 的精简视图，不适合塞调试字段）。
    score_breakdowns: dict[str, dict[str, float]] = field(default_factory=dict)


def retrieve_case_hints(
    query_fingerprint: CaseFingerprint,
    store: InMemoryCaseStore,
    *,
    top_k: int = 2,
) -> RetrievalResult:
    """主检索：按 signature_family 硬过滤 + 对应配置打分 + 阈值过滤 + Top-K 去重。

    Shadow 模式下同时执行一次无 signature_family 过滤的对照检索（跨家族
    全量候选），记录 cross_signature_top1（doc 4.1 节）。
    """
    scorer_entry = _FAMILY_SCORERS.get(query_fingerprint.signature_family)
    hints: list[CaseHint] = []
    score_breakdowns: dict[str, dict[str, float]] = {}

    if scorer_entry is not None:
        scorer, threshold = scorer_entry
        scored: list[tuple[float, dict[str, float], CaseRecord]] = []
        for record in store.cases:
            if record.fingerprint.signature_family != query_fingerprint.signature_family:
                continue
            score, breakdown = scorer(
                query_fingerprint, record.fingerprint, record.applies_to
            )
            if score >= threshold:
                scored.append((score, breakdown, record))
        scored.sort(key=lambda triple: triple[0], reverse=True)

        seen_pattern_ids: set[str] = set()
        for score, breakdown, record in scored:
            if record.pattern_id in seen_pattern_ids:
                continue
            seen_pattern_ids.add(record.pattern_id)
            hints.append(CaseHint.from_case_record(record, score=score))
            score_breakdowns[record.case_id] = breakdown
            if len(hints) >= top_k:
                break

    # 跨签名对照检索（无 signature_family 过滤），仅记录 top1 供 Shadow 分析。
    cross_signature_top1: Optional[dict[str, object]] = None
    best_score = -1.0
    best_record: Optional[CaseRecord] = None
    for record in store.cases:
        family = record.fingerprint.signature_family
        scorer_entry_cross = _FAMILY_SCORERS.get(family)
        if scorer_entry_cross is None:
            continue
        scorer_cross, _threshold_cross = scorer_entry_cross
        # 对照检索复用该候选自身家族对应的打分函数（不要求与 query 同族）。
        score, _cross_breakdown = scorer_cross(
            query_fingerprint, record.fingerprint, record.applies_to
        )
        if score > best_score:
            best_score = score
            best_record = record
    if best_record is not None:
        cross_signature_top1 = {
            "case_id": best_record.case_id,
            "pattern_id": best_record.pattern_id,
            "signature_family": best_record.fingerprint.signature_family,
            "score": best_score,
        }

    return RetrievalResult(
        hints=hints,
        cross_signature_top1=cross_signature_top1,
        score_breakdowns=score_breakdowns,
    )
