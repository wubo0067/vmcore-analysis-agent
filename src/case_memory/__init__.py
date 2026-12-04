#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# __init__.py - Case Memory 包初始化
#
# 导出数据模型、内存只读检索器与指纹提取接口。
# 本包对 src.react.* 零反向依赖，不在此处或包内其他文件导入 src.react 任何内容。

from .schema import (
    CandidateCheck,
    CaseFingerprint,
    CaseHint,
    CaseMemorySaltMissingError,
    CaseRecord,
    CRASH_SIGNATURE_CLASS_VALUES,
    INJECTABLE_SIGNATURE_FAMILIES,
    SIGNATURE_TO_FAMILY,
    compute_module_hmac,
    derive_signature_family,
)
from .store import CURRENT_FINGERPRINT_VERSION, InMemoryCaseStore
from .retriever import (
    RetrievalResult,
    extract_dmesg_signals,
    extract_primary_frames_multi_task,
    extract_primary_frames_single,
    extract_stall_modes,
    filter_exception_rip,
    is_stopword_frame,
    retrieve_case_hints,
    score_hang_stall,
    score_hang_stall_breakdown,
    score_oops_memory_fault,
    score_oops_memory_fault_breakdown,
)

__all__ = [
    "CandidateCheck",
    "CaseFingerprint",
    "CaseHint",
    "CaseMemorySaltMissingError",
    "CaseRecord",
    "CRASH_SIGNATURE_CLASS_VALUES",
    "INJECTABLE_SIGNATURE_FAMILIES",
    "SIGNATURE_TO_FAMILY",
    "compute_module_hmac",
    "derive_signature_family",
    "CURRENT_FINGERPRINT_VERSION",
    "InMemoryCaseStore",
    "RetrievalResult",
    "extract_dmesg_signals",
    "extract_primary_frames_multi_task",
    "extract_primary_frames_single",
    "extract_stall_modes",
    "filter_exception_rip",
    "is_stopword_frame",
    "retrieve_case_hints",
    "score_hang_stall",
    "score_hang_stall_breakdown",
    "score_oops_memory_fault",
    "score_oops_memory_fault_breakdown",
]
