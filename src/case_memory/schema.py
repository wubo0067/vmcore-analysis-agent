#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# schema.py - Case Memory 数据模型（Pydantic）
#
# 设计依据：doc/case_memory_design_v9.md 第 3 节、第 4.1 节。
#
# 【零反向依赖 react】本包（src/case_memory/）不得 import 任何 src.react.* 内容。
# CrashSignatureClass 的 21 个枚举值与 SIGNATURE_TO_FAMILY 映射表因此在本文件内
# 独立镜嵌一份只读副本，而不是从 src/react/schema.py 导入——两处定义必须手工保持
# 同步；tests/test_case_memory.py 的 T1 用例会断言两份枚举集合完全相等，一旦
# src/react/schema.py 新增/删除签名而本文件未同步更新，测试会先于生产失败。

from __future__ import annotations

import re
import unicodedata
from datetime import datetime, timezone
from typing import Any, Literal, Optional

from pydantic import BaseModel, Field, field_validator, model_validator

# ---------------------------------------------------------------------------
# 签名枚举镜像（必须与 src/react/schema.CrashSignatureClass 逐项一致，21 项）
# ---------------------------------------------------------------------------

CrashSignatureClassMirror = Literal[
    "null_deref",
    "use_after_free",
    "pointer_corruption",
    "bug_on",
    "warn_on",
    "soft_lockup",
    "hard_lockup",
    "rcu_stall",
    "hung_task",
    "atomic_sleep",
    "divide_error",
    "invalid_opcode",
    "oom_panic",
    "mce",
    "general_protection_fault",
    "stack_corruption",
    "invalid_address_access",
    "write_protection_violation",
    "page_not_present",
    "smap_smep_violation",
    "unknown",
]

# frozenset 形式供集合运算/成员检查使用（与上面的 Literal 元组保持同步）。
CRASH_SIGNATURE_CLASS_VALUES: frozenset[str] = frozenset(
    {
        "null_deref",
        "use_after_free",
        "pointer_corruption",
        "bug_on",
        "warn_on",
        "soft_lockup",
        "hard_lockup",
        "rcu_stall",
        "hung_task",
        "atomic_sleep",
        "divide_error",
        "invalid_opcode",
        "oom_panic",
        "mce",
        "general_protection_fault",
        "stack_corruption",
        "invalid_address_access",
        "write_protection_violation",
        "page_not_present",
        "smap_smep_violation",
        "unknown",
    }
)

# 显式排除：deadlock 属于 RootCauseClass（根因维度），不是 signature_class；
# stack_protector_canary 不是独立枚举值，运行时落在 "stack_corruption"。
_EXPLICITLY_EXCLUDED_SIGNATURE_VALUES = frozenset({"deadlock", "stack_protector_canary"})

# ---------------------------------------------------------------------------
# signature_class -> signature_family 确定性映射（doc 第 4.1 节，21 项全覆盖）
# ---------------------------------------------------------------------------

SIGNATURE_TO_FAMILY: dict[str, str] = {
    # Crash 族（配置 A：支持 Shadow + Phase 2 注入）
    "null_deref": "oops_memory_fault",
    "invalid_address_access": "oops_memory_fault",
    "pointer_corruption": "oops_memory_fault",
    "general_protection_fault": "oops_memory_fault",
    "page_not_present": "oops_memory_fault",
    "write_protection_violation": "oops_memory_fault",
    "smap_smep_violation": "oops_memory_fault",
    # Hang 族（配置 B：支持 Shadow + Phase 2 注入）
    "rcu_stall": "hang_stall",
    "hung_task": "hang_stall",
    "soft_lockup": "hang_stall",
    "hard_lockup": "hang_stall",
    # 未覆盖家族（默认仅 Shadow 记录，永不注入）
    "stack_corruption": "stack_corruption",
    "use_after_free": "use_after_free",
    "oom_panic": "oom_panic",
    "mce": "mce",
    "bug_on": "other",
    "warn_on": "other",
    "atomic_sleep": "other",
    "divide_error": "other",
    "invalid_opcode": "other",
    "unknown": "other",  # 实际在 Turn 1/unknown 拦截，不进入检索
}

# 已配置专用打分与注入能力的家族（doc 第 4.1 节）；其余家族仅 Shadow 记录。
INJECTABLE_SIGNATURE_FAMILIES: frozenset[str] = frozenset({"oops_memory_fault", "hang_stall"})


def derive_signature_family(signature_class: str) -> str:
    """将 CrashSignatureClass 确定性映射为检索硬过滤使用的 signature_family。"""
    if signature_class not in SIGNATURE_TO_FAMILY:
        raise ValueError(f"Unsupported CrashSignatureClass: {signature_class!r}")
    return SIGNATURE_TO_FAMILY[signature_class]


# ---------------------------------------------------------------------------
# root_cause_id / pattern_id 命名规范
# ---------------------------------------------------------------------------

# 受控命名规范（与 doc/case_memory_design_v9.md 第 3.1 节一致）。
_ROOT_CAUSE_ID_RE = re.compile(
    r"^rc_(all|el[7-9]|ky10|oe|an|uos|ubuntu|suse)_[a-z0-9]+_[a-z0-9_]{3,40}$"
)
_PATTERN_ID_RE = re.compile(r"^[a-z][a-z0-9_]{2,63}$")
_INCIDENT_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{2,63}$")

# 祈使词检查（最佳努力的启发式规则）：purpose/pitfalls 等单行意图说明应该陈述
# "做什么/为什么"，而不是直接下达命令式指令（这类文本更适合写进
# candidate_checks 的 target/check_type，而不是放进自由文本意图说明里，
# 否则容易被误当作可执行的操作序列直接回放。只检查开头词，不做全文语义分析。
_IMPERATIVE_LEAD_WORDS = frozenset(
    {
        "run",
        "execute",
        "call",
        "invoke",
        "do",
        "perform",
        "please",
        "执行",
        "运行",
        "调用",
        "请执行",
        "请运行",
    }
)


def _check_not_imperative(text: str, *, field_name: str) -> str:
    """祈使词检查：拒绝以命令式动词开头的单行意图说明。"""
    normalized = unicodedata.normalize("NFKC", text).strip()
    if not normalized:
        raise ValueError(f"{field_name} must not be empty")
    first_token = re.split(r"[\s，,：:]+", normalized, maxsplit=1)[0].lower()
    if first_token in _IMPERATIVE_LEAD_WORDS:
        raise ValueError(
            f"{field_name} reads as an imperative instruction ('{first_token}'); "
            "describe the check's intent instead (e.g. 'Confirms ...', '确认...'), "
            "or move the actionable step into CandidateCheck.check_type/target."
        )
    return normalized


# ---------------------------------------------------------------------------
# 私有模块名 HMAC 摘要（盐缺失 fail-safe）
# ---------------------------------------------------------------------------

_HMAC_DIGEST_RE = re.compile(r"^hmac:[0-9a-f]{16}$")


class CaseMemorySaltMissingError(RuntimeError):
    """VMCORE_CASE_HMAC_SALT 缺失或为空，且调用方要求严格模式（fail-fast）时抛出。"""


def compute_module_hmac(module_name: str, salt: Optional[str]) -> str:
    """对客户私有模块名计算 HMAC 摘要，返回 ``"hmac:<16hex>"``。

    盐缺失/为空时的 fail-safe 策略由调用方决定：本函数本身只负责"不用空盐
    静默计算"——盐缺失时直接抛 :class:`CaseMemorySaltMissingError`，调用方
    （retriever/distiller）捕获后执行 doc 第 3.2 节描述的 fail-open 策略
    （记录 ERROR 日志、跳过 OOT 模块维度匹配、递增 case_retrieval_errors）。
    """
    if not salt or not salt.strip():
        raise CaseMemorySaltMissingError(
            "VMCORE_CASE_HMAC_SALT is not configured; refusing to compute HMAC "
            "with an empty salt (would make the digest trivially reversible)."
        )
    import hashlib
    import hmac as hmac_module

    digest = hmac_module.new(
        salt.encode("utf-8"), module_name.encode("utf-8"), hashlib.sha256
    ).hexdigest()[:16]
    return f"hmac:{digest}"


# ---------------------------------------------------------------------------
# Pydantic 模型
# ---------------------------------------------------------------------------


class CaseFingerprint(BaseModel):
    """Step 0 指纹：检索键与相似度打分的唯一输入来源（doc 第 3.1/4 节）。"""

    model_config = {"extra": "forbid"}

    fingerprint_version: str = Field(..., min_length=1, max_length=64)
    signature_class: str
    signature_family: str
    kernel_release: Optional[str] = None
    kernel_major: Optional[str] = None
    distro_tag: str = "unknown"
    stall_modes: list[str] = Field(default_factory=list)
    implicated_oot_modules: list[str] = Field(default_factory=list)
    loaded_oot_modules: list[str] = Field(default_factory=list)
    exception_rip: Optional[str] = None
    exception_rip_offset: Optional[int] = None
    primary_frames: list[str] = Field(default_factory=list, max_length=10)
    dmesg_signals: list[str] = Field(default_factory=list)

    @field_validator("signature_class")
    @classmethod
    def _validate_signature_class(cls, value: str) -> str:
        if value in _EXPLICITLY_EXCLUDED_SIGNATURE_VALUES:
            raise ValueError(
                f"{value!r} is not a valid signature_class: 'deadlock' belongs to "
                "RootCauseClass, and 'stack_protector_canary' is not an independent "
                "CrashSignatureClass value (runtime signature_class is 'stack_corruption')."
            )
        if value not in CRASH_SIGNATURE_CLASS_VALUES:
            raise ValueError(
                f"{value!r} is not one of the 21 CrashSignatureClass values "
                "mirrored in src/case_memory/schema.py."
            )
        return value

    @model_validator(mode="after")
    def _validate_family_matches_class(self) -> "CaseFingerprint":
        expected = derive_signature_family(self.signature_class)
        if self.signature_family != expected:
            raise ValueError(
                f"signature_family {self.signature_family!r} does not match the "
                f"deterministic mapping for signature_class {self.signature_class!r} "
                f"(expected {expected!r})."
            )
        return self

    @field_validator("implicated_oot_modules", "loaded_oot_modules")
    @classmethod
    def _validate_oot_module_names(cls, values: list[str]) -> list[str]:
        for entry in values:
            if entry.startswith("hmac:") and not _HMAC_DIGEST_RE.match(entry):
                raise ValueError(
                    f"malformed HMAC digest {entry!r}; expected 'hmac:<16hex>'."
                )
        return values


class CandidateCheck(BaseModel):
    """受控动作建议（doc 第 3.1 节）：枚举化动作 + 安全字符集对象 + 单行意图说明。"""

    model_config = {"extra": "forbid"}

    check_type: Literal[
        "read_source",
        "grep_source",
        "find_struct",
        "list_writers",
        "git_history",
        "crash_command",
        "lock_hang_analyzer",
        "manual_review",
    ]
    target: str = Field(..., min_length=1, max_length=64)
    purpose: str = Field(..., min_length=1, max_length=120)

    @field_validator("target")
    @classmethod
    def _validate_target_charset(cls, value: str) -> str:
        normalized = unicodedata.normalize("NFKC", value).strip()
        if not re.match(r"^[A-Za-z0-9_./:\-]+$", normalized):
            raise ValueError(
                f"target {value!r} contains characters outside the safe set "
                "[A-Za-z0-9_./:-]; CandidateCheck.target must not carry free text."
            )
        return normalized

    @field_validator("purpose")
    @classmethod
    def _validate_purpose(cls, value: str) -> str:
        return _check_not_imperative(value, field_name="purpose")


class CaseRecord(BaseModel):
    """单案例完整记录（doc 第 3.1 节），对应 cases/store/case_<date>_<slug>.json。"""

    model_config = {"extra": "forbid"}

    case_id: str = Field(..., min_length=1, max_length=128)
    pattern_id: str
    root_cause_id: str
    incident_id: str
    vmcore_uid: str = Field(..., min_length=16, max_length=16)

    status: Literal["draft", "approved", "deprecated"] = "draft"
    verification_level: Literal["agent_only", "expert_reviewed", "confirmed_by_fix"] = (
        "agent_only"
    )
    origin: Literal["real", "synthetic"] = "real"

    fingerprint: CaseFingerprint
    applies_to: list[str] = Field(default_factory=list)
    step0_snapshot: Optional[str] = None
    private_archive_ref: Optional[str] = None

    provenance: Optional[str] = None
    superseded_by: Optional[str] = None
    candidate_checks: list[CandidateCheck] = Field(default_factory=list)
    pitfalls: list[str] = Field(default_factory=list, max_length=20)
    outcome_summary: Optional[str] = None
    source_refs: list[str] = Field(default_factory=list)
    reviewed_by: Optional[str] = None
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

    @field_validator("pattern_id")
    @classmethod
    def _validate_pattern_id(cls, value: str) -> str:
        if not _PATTERN_ID_RE.match(value):
            raise ValueError(
                f"pattern_id {value!r} must match {_PATTERN_ID_RE.pattern!r} "
                "(lowercase snake_case, 3-64 chars)."
            )
        return value

    @field_validator("root_cause_id")
    @classmethod
    def _validate_root_cause_id(cls, value: str) -> str:
        if not _ROOT_CAUSE_ID_RE.match(value):
            raise ValueError(
                f"root_cause_id {value!r} must match {_ROOT_CAUSE_ID_RE.pattern!r} "
                "(e.g. 'rc_el9_xfs_agf_deadlock')."
            )
        return value

    @field_validator("incident_id")
    @classmethod
    def _validate_incident_id(cls, value: str) -> str:
        if not _INCIDENT_ID_RE.match(value):
            raise ValueError(f"incident_id {value!r} has an invalid format.")
        return value

    @field_validator("pitfalls")
    @classmethod
    def _validate_pitfalls(cls, values: list[str]) -> list[str]:
        return [
            _check_not_imperative(v, field_name="pitfalls[]") for v in values
        ]

    @model_validator(mode="after")
    def _validate_agent_only_cannot_be_approved(self) -> "CaseRecord":
        if self.verification_level == "agent_only" and self.status == "approved":
            raise ValueError(
                "verification_level='agent_only' can never carry status='approved'; "
                "promotion to 'approved' requires 'expert_reviewed' or "
                "'confirmed_by_fix' (doc 第 3.1 节 CaseRecord.status 约束)."
            )
        return self

    @model_validator(mode="after")
    def _validate_synthetic_cannot_be_approved(self) -> "CaseRecord":
        # doc 第 3.1 节：仅 approved + confirmed_by_fix/expert_reviewed + origin=="real"
        # 进生产索引（synthetic 默认强过滤）。这里在 schema 层再加一道防线：
        # synthetic 起源的记录直接禁止标记为 approved，防止合成样本意外流入生产库。
        if self.origin == "synthetic" and self.status == "approved":
            raise ValueError(
                "origin='synthetic' records must never be marked status='approved'; "
                "synthetic samples are reference-only and must stay 'draft'."
            )
        return self


class CaseHint(BaseModel):
    """检索命中后交付给提示词渲染的精简视图（Phase 2 才会真正注入）。

    与 CaseRecord 的关键区别：strip 掉 outcome_summary（doc 第 3.1 节要求
    "转换 CaseHint 时强制剥离"），只保留检索排序与候选动作所需的字段。
    """

    model_config = {"extra": "forbid"}

    case_id: str
    pattern_id: str
    root_cause_id: str
    score: float = Field(..., ge=0.0, le=1.5)
    applies_to: list[str] = Field(default_factory=list)
    candidate_checks: list[CandidateCheck] = Field(default_factory=list)
    pitfalls: list[str] = Field(default_factory=list)
    source_refs: list[str] = Field(default_factory=list)

    @classmethod
    def from_case_record(cls, record: CaseRecord, *, score: float) -> "CaseHint":
        return cls(
            case_id=record.case_id,
            pattern_id=record.pattern_id,
            root_cause_id=record.root_cause_id,
            score=score,
            applies_to=record.applies_to,
            candidate_checks=record.candidate_checks,
            pitfalls=record.pitfalls,
            source_refs=record.source_refs,
        )
