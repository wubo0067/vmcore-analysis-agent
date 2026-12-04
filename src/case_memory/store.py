#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# store.py - Case Memory 内存只读加载器
#
# 设计依据：doc/case_memory_design_v9.md 第 3.1 节（生产索引过滤条件）、第 7 节 Phase 0b
# 实施步骤 2（内存只读加载、硬过滤 synthetic、跨平台 case_store_version、
# stale_case_count 与 fail-open 计数）。
#
# 【零反向依赖 react】本文件不导入任何 src.react.* 内容。
#
# 设计补充说明（doc 未给出具体算法，以下为本模块自行设计决定，待后续交付时评审）：
#   - case_store_version: 对全量生产索引案例（按 case_id 排序后）的
#     (case_id, fingerprint_version) 元组序列执行 sha256，输入在哈希前统一
#     规范化为 LF 换行与 POSIX 风格分隔符，确保 Windows/Linux 两侧计算结果
#     一致（"跨平台规范化"）。
#   - stale_case_count: 已加载案例中 fingerprint.fingerprint_version 与当前
#     CURRENT_FINGERPRINT_VERSION 常量不一致的条数——表示提取器/词表升级后
#     这些案例尚未用 `distill_case.py reindex --recompute` 重算。
#   - fail-open: 单个案例文件解析/校验失败不中止整体加载，记录 ERROR 日志并
#     跳过该文件，递增 case_retrieval_errors。

from __future__ import annotations

import hashlib
import json
import logging
from pathlib import Path
from typing import Optional

from pydantic import ValidationError

from .schema import CaseRecord

logger = logging.getLogger("case_memory.store")

# 当前指纹提取器/schema 版本，与 CaseFingerprint.fingerprint_version 对比以判定
# 是否 stale。格式与 doc 3.1 节示例一致："<collector_ver>+<extractor_ver>"。
CURRENT_FINGERPRINT_VERSION = "col_v1+ext_v1"


class InMemoryCaseStore:
    """启动时一次性加载到内存的只读案例集合。

    运行态对案例库零写入（doc 四条工程红线第 1 条），所有属性在
    from_directory 返回后即为最终形态，调用方不应再对 .cases 列表做就地修改。
    """

    def __init__(
        self,
        cases: list[CaseRecord],
        *,
        case_store_version: str,
        stale_case_count: int,
        case_retrieval_errors: int,
    ) -> None:
        self._cases: tuple[CaseRecord, ...] = tuple(cases)
        self.case_store_version = case_store_version
        self.stale_case_count = stale_case_count
        self.case_retrieval_errors = case_retrieval_errors

    @property
    def cases(self) -> tuple[CaseRecord, ...]:
        return self._cases

    def __len__(self) -> int:
        return len(self._cases)

    @classmethod
    def from_directory(cls, cases_dir: str | Path) -> "InMemoryCaseStore":
        """从 ``cases_dir/store/*.json`` 加载全部已审批案例进入内存。

        硬过滤规则（doc 第 3.1 节 CaseRecord.status 行）：仅 ``status == "approved"``
        且 ``verification_level`` 在 ``{"confirmed_by_fix", "expert_reviewed"}`` 且
        ``origin == "real"`` 的记录进入生产索引；其余（含全部 ``synthetic``、
        ``draft``、``agent_only``）被静默跳过、不计入 case_retrieval_errors（这是
        预期的硬过滤，不是错误）。

        fail-open：单个文件 JSON 解析失败或 Pydantic 校验失败时，记录 ERROR
        并跳过，不中止整体加载，计入 case_retrieval_errors。
        """
        store_dir = Path(cases_dir) / "store"
        approved_cases: list[CaseRecord] = []
        case_retrieval_errors = 0
        stale_case_count = 0

        if not store_dir.is_dir():
            logger.warning(
                "Case store directory does not exist: %s (treating as empty store).",
                store_dir,
            )
            return cls(
                [],
                case_store_version=_compute_case_store_version([]),
                stale_case_count=0,
                case_retrieval_errors=0,
            )

        for json_path in sorted(store_dir.glob("*.json")):
            try:
                raw_text = json_path.read_text(encoding="utf-8")
            except OSError as exc:
                logger.error("Failed to read case file %s: %s", json_path, exc)
                case_retrieval_errors += 1
                continue

            try:
                raw_dict = json.loads(raw_text)
            except json.JSONDecodeError as exc:
                logger.error("Malformed JSON in case file %s: %s", json_path, exc)
                case_retrieval_errors += 1
                continue

            try:
                record = CaseRecord.model_validate(raw_dict)
            except ValidationError as exc:
                logger.error("Schema validation failed for %s: %s", json_path, exc)
                case_retrieval_errors += 1
                continue

            # 硬过滤：仅 approved + confirmed_by_fix/expert_reviewed + origin=="real"
            # 进生产索引（doc 第 3.1 节 CaseRecord.status 行）。这些被跳过的案例
            # 不计入 case_retrieval_errors：未通过审批是预期状态，不是加载错误。
            if record.origin != "real":
                continue
            if record.status != "approved":
                continue
            if record.verification_level not in ("confirmed_by_fix", "expert_reviewed"):
                continue

            if record.fingerprint.fingerprint_version != CURRENT_FINGERPRINT_VERSION:
                stale_case_count += 1

            approved_cases.append(record)

        case_store_version = _compute_case_store_version(approved_cases)

        if stale_case_count:
            logger.warning(
                "%d case(s) carry a stale fingerprint_version (!= %s); "
                "run `distill_case.py reindex --recompute` before relying on them.",
                stale_case_count,
                CURRENT_FINGERPRINT_VERSION,
            )

        return cls(
            approved_cases,
            case_store_version=case_store_version,
            stale_case_count=stale_case_count,
            case_retrieval_errors=case_retrieval_errors,
        )


def _compute_case_store_version(cases: list[CaseRecord]) -> str:
    """对已加载案例集合计算跨平台一致的索引指纹。

    [修复：代码评审 P1-1] 原实现只哈希 "<case_id>|<fingerprint_version>"，
    修改案例的 primary_frames/pitfalls/candidate_checks 等内容后版本号完全
    不变，无法感知案例内容的实质变更。改为对每条案例的完整规范化 JSON
    （model_dump(mode="json") + sort_keys=True + 无多余空白）做哈希，任何
    字段变化都会反映到版本号上。

    [回归修复：上一版把 created_at 也哈希进去了——该字段用
    default_factory=datetime.now(...) 生成，若案例 JSON 文件里没有显式持久化
    这个字段（真实场景里 distill_case.py 会写入固定值，但测试/手工构造的
    记录常常不带），每次 from_directory() 重新加载都会生成不同的时间戳，
    导致内容完全没变的情况下版本号也会跳变（已被
    test_case_store_version_is_order_independent 捕获）。created_at 是
    记录创建时间的元数据，不是案例检索语义的一部分，显式排除。
    """
    lines = sorted(
        json.dumps(
            {k: v for k, v in record.model_dump(mode="json").items() if k != "created_at"},
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
        )
        for record in cases
    )
    digest_input = "\n".join(lines).encode("utf-8")
    return hashlib.sha256(digest_input).hexdigest()[:16]
