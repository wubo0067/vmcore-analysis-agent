# VMCore 分析 Agent 案例记忆与离线进化系统详细设计（V9.1）

**基线代码**：`src_latest5`（`vmcore-analysis-agent`）

**文档版本**：V9.1（对齐 `schema.py` 真实 `CrashSignatureClass` 枚举，补全命令行工具详细说明；Phase 0a 与 0b 均已获批开工）

**更新日期**：2026-12-04

## 1. 立项动机、盈亏平衡与工程红线

### 1.1 真实动机与盈亏平衡

附录 B 实测表明，`LAYER0_SYSTEM_PROMPT_TEMPLATE`（约 54.6K 字符）占单轮静态系统提示词的 **73%–99%**，`PLAYBOOKS` 中位数仅 3.0K 字符（5.3%）。案例记忆不触碰 Layer0，因此不以“省静态 Token”作为立项前提，核心动机来自 **附录 A 的真实生产样本分布**：

1. **生产复现率高**：现有 12 个独立 vmcore 中有 **8 个为真实生产事故**，其中 **3 / 8（37.5%）** 为同一缺陷（`show_interrupts+576` / `irqaction` 链损坏）在多台主机、不同时间的反复复现，且专家评审已明确其典型误判坑位（过早归因 `mpt3sas` stray DMA）。

2. **长尾知识可沉淀与可审计**：将缺少确定性 analyzer 的长尾子系统（VFS dentry、存储驱动、XFS、NVMe、客户私有 OOT 模块）的排查意图与避坑经验沉淀为受控数据资产，配合脱敏后的 `.audit.json` 全量轨迹实现可复现复盘。

3. **盈亏平衡估算（留足余量）**：
   - **开发成本**：Phase 0a 约 **1–2 人天**；Phase 0b 约 **4–5 人天（约 1 周）**；Phase 1 蒸馏 CLI 与 CI 约 **2–3 人天**；Phase 2 评测框架约 **2–3 人天**。

   - **评审成本**：工单已有明确结论时，首个 `root_cause_id` 完整评审约 **20–30 分钟**（若需从零重分析 vmcore 则约 **1–2 小时**）；同 `root_cause_id` 兄弟案例可继承根因验证结论，但仍需逐案核查蒸馏出的 `candidate_checks` / `pitfalls`（约 **10 分钟/例**）。

   - **收益条件**：生产库积累 $\ge 3$ 个复现型或高频长尾模式，且真值留一 A/B 证明长尾正确率净提升、确定性集零退化。

### 1.2 四条工程红线

1. **在线严格只读**：运行态对案例库零写入、零自动建库；新案例只能离线蒸馏生成 `draft`，通过人工审核与 `verification_level` 门禁置为 `approved` 后生效。

2. **零门控与零证据污染**：历史案例标识仅记入独立审计字段（`shadow_case_hits` / `consulted_case_refs`），绝不进入 `evidence_facts`，绝不参与 `_GATE_COMPLETION_CRITERIA`、`evidence_delta` 或 `replan_required` 判定。

3. **Turn 1 零检索、零注入**：首轮 `current_signature_class` 未确立时完全跳过检索与注入，维持 `layer0` 的运行时冷启动分类纪律。

4. **纯函数与基线逐字节零变化**：保留 `src/react/playbooks.py` 现有静态剧本；`build_analysis_system_prompt` 保持纯函数（无 I/O）；Phase 0 保证改造前基线 commit、`off` 模式与 `shadow` 模式三方的首条 `HumanMessage` 和系统提示词**逐字节一致**。

### 1.3 V9 → V9.1 关键修订（对齐 `src/react/schema.py`）

- **修正 `hang_stall` 家族枚举（移除 `deadlock`）**：核实 `src/react/schema.py`，`deadlock` 属于 `RootCauseClass` 而非 `CrashSignatureClass`；死锁类崩溃的 `signature_class` 落在 `soft_lockup` / `hung_task`。`hang_stall` 家族严格收口为 `{"rcu_stall", "hung_task", "soft_lockup", "hard_lockup"}`，`deadlock` 归入 `root_cause_id` 与 `pattern_id` 维度。

- **补入 `pointer_corruption` 至 `oops_memory_fault`**：核实 `CrashSignatureClass` 枚举及附录 A 集群 A 历史报告（曾从 `null_deref` 升级为 `pointer_corruption`），将 `pointer_corruption` 纳入 `oops_memory_fault` 家族。

- **修正 `stack_protector_canary` 归属**：`CrashSignatureClass` 中只有 `"stack_corruption"`，无独立 `"stack_protector_canary"`；`CaseFingerprint.signature_class` 严格取 `"stack_corruption"`，若后续扩展 canary 子家族，显式复用 `prompt_builder._is_stack_protector_case(signature_class, step0_text)` 判定，绝不另造一套规则。

- **明确硬过滤层级**：在线主检索硬过滤统一按 **`signature_family`** 匹配（而非 `signature_class` 精确相等），`signature_family` 由 `CrashSignatureClass` 经封闭映射表确定性推导。

- **新增第 8 节**：详细说明全部新增命令行脚本（`scripts/distill_case.py`、`scripts/eval_case_memory.py`）及服务运行开关的执行方式、参数与作用。

## 2. 总体架构与目录布局

```
src/
├── case_memory/                    # [Phase 0b 新增] 案例记忆独立包（零反向依赖 react）
│   ├── __init__.py                 # 导出数据模型、内存只读检索器与指纹提取接口
│   ├── schema.py                   # Pydantic 模型 + patterns/root_cause_id 规范 + 纵深防注入校验
│   ├── store.py                    # 启动一次性只读加载内存 + 跨平台规范化 case_store_version + stale 告警
│   ├── retriever.py                # 纯 Step 0 指纹提取、signature_family 映射、Crash/Hang 双权重配置与 fail-open
│   └── distiller.py                # [Phase 1] 从 .audit.json 蒸馏 draft 案例（命令语法依赖表 + HMAC/脱敏）
├── react/                          # 轻量接入层
│   ├── graph_state.py              # [Phase 0a] case_memory_mode / kernel_release / kernel_major / distro_tag / oot_modules_step0 / step_trace；[Phase 0b] shadow_case_hits / case_store_version / case_retrieval_errors / stale_case_count 等
│   ├── graph.py                    # create_agent_graph(..., case_retriever=None, case_memory_mode="off")
│   ├── nodes.py                    # [Phase 0a] Step 0 条件旁路 mod -t + distro_tag/kernel_major；call_crash_tool 统一出口全量记录 step_trace
│   ├── llm_node.py                 # [Phase 0b] 外层 wrapper 统一执行检索与单出口状态合并
│   ├── prompt_builder.py           # [Phase 2] 纯函数 _should_inject_case_hints + 数据引用块模板渲染
│   └── report_generator.py         # [Phase 0a] 保留 generate_gate_audit_report（.audit.md）并新增脱敏版 generate_gate_audit_json（.audit.json）
cases/                              # Git 托管的案例真相源目录（无运行态 SQLite，无明文客户私有模块）
├── patterns.yaml                   # 受控 pattern_id / check_type / subsystem / signature_family 词表
└── store/
    └── case_<YYYYMMDD>_<slug>.json # 单案例 JSON（私有模块以 HMAC 摘要存储）
scripts/
├── distill_case.py                 # [Phase 1] 离线蒸馏、审核、指纹重算与 CI 脱敏扫描 CLI
└── eval_case_memory.py             # [Phase 0b/2] 12 vmcore 两两矩阵、分层 LOO、轻量诱饵探针与 vmcore 聚类配对 Bootstrap A/B CLI
tests/
├── fixtures/case_memory/           # 基线字节快照 golden + R2–R8 与 12 vmcore 指纹 fixture + el7/el8/el9 hang dmesg fixture
└── test_case_memory.py             # T1–T8（含 T4b 典型值可达性单测）

```

## 3. 数据模型、隐私治理与存储契约（`src/case_memory/`）

### 3.1 `schema.py` 核心模型

| 模型                | 字段                                                                                                                                  | 类型              | 约束与用途                                                                                                                                       |
| ----------------- | ----------------------------------------------------------------------------------------------------------------------------------- | --------------- | ------------------------------------------------------------------------------------------------------------------------------------------- |
| `CaseFingerprint` | `fingerprint_version`                                                                                                               | `str`           | 复合版本：`<collector_ver>+<extractor_ver>`（如 `"col_v1+ext_v1"`）                                                                                 |
| `CaseFingerprint` | `signature_class`                                                                                                                   | `str`           | 严格校验为 `src/react/schema.py` 的 `CrashSignatureClass` 枚举值（不含 `deadlock`、`stack_protector_canary`）                                             |
| `CaseFingerprint` | `signature_family`                                                                                                                  | `str`           | 由 `signature_class` 确定性映射的检索硬过滤键：`oops_memory_fault` / `hang_stall` / `stack_corruption` / `use_after_free` / `oom_panic` / `mce` / `other` |
| `CaseFingerprint` | `kernel_release`                                                                                                                    | `Optional[str]` | 完整内核版本串，用于 `exception_rip_offset` 精确加分                                                                                                      |
| `CaseFingerprint` | `distro_tag`                                                                                                                        | `str`           | `el7`/`el8`/`el9`/`ky10`/`oe`/`an`/`uos`/`ubuntu`/`suse`/`upstream`/`unknown`（Ubuntu 从 `VERSION:` 判定）                                       |
| `CaseFingerprint` | `kernel_major`                                                                                                                      | `Optional[str]` | 主次版本号（如 `"4.18"`、`"5.14"`）                                                                                                                  |
| `CaseFingerprint` | `stall_modes`                                                                                                                       | `list[str]`     | 集合语义（去重有序）：`blocked_reader` / `cpu_busy` / `hung_task` / `soft_lockup` / `hard_lockup`                                                      |
| `CaseFingerprint` | `implicated_oot_modules`                                                                                                            | `list[str]`     | 崩溃路径涉事 OOT 模块；私有模块存 `hmac:<16hex>`                                                                                                          |
| `CaseFingerprint` | `loaded_oot_modules`                                                                                                                | `list[str]`     | `mod -t` 标有 `O/E/P/F` 但未出现在崩溃路径的常驻模块（同样 HMAC 化，不计涉事分）                                                                                       |
| `CaseFingerprint` | `exception_rip`                                                                                                                     | `Optional[str]` | 剥离偏移后的 `[exception RIP]` 符号名；命中统一停用词表（含 `__stack_chk_fail` 及通用叶子）时强制置 `None`                                                                |
| `CaseFingerprint` | `exception_rip_offset`                                                                                                              | `Optional[int]` | 仅在完整 `kernel_release` 一致时触发偏移精确加分                                                                                                           |
| `CaseFingerprint` | `primary_frames`                                                                                                                    | `list[str]`     | 业务调用栈符号（最多 10 个，含 hang 类从 Step 0 dmesg `Call Trace` 按聚合规则提取的阻塞栈）                                                                            |
| `CaseFingerprint` | `dmesg_signals`                                                                                                                     | `list[str]`     | 封闭正则词表归一化标签                                                                                                                                 |
| `CandidateCheck`  | `check_type` / `target` / `purpose`                                                                                                 | —               | 受控动作枚举 + 安全字符集对象（`<= 64` 字符）+ 单行意图说明（`<= 120` 字符、NFKC 归一化、祈使词检查）                                                                            |
| `CaseRecord`      | `case_id` / `pattern_id`                                                                                                            | `str`           | 全局唯一 ID；`pattern_id` 命中 `cases/patterns.yaml` 受控词表                                                                                          |
| `CaseRecord`      | `root_cause_id`                                                                                                                     | `str`           | 受控命名规范，见本表后方代码块（如 `rc_el9_xfs_agf_deadlock`）；Phase 3 晋升要求 $\ge 3$ 个不同 `root_cause_id`                                                       |
| `CaseRecord`      | `incident_id` / `vmcore_uid`                                                                                                        | `str`           | 事故唯一 ID；`vmcore_uid = sha256(kernel_release + panic_timestamp + hmac_sha256(salt, hostname)[:16])[:16]`                                     |
| `CaseRecord`      | `status` / `verification_level` / `origin`                                                                                          | —               | 仅 `approved` + `confirmed_by_fix`/`expert_reviewed` + `origin == "real"` 进生产索引（`synthetic` 默认强过滤）                                           |
| `CaseRecord`      | `applies_to` / `step0_snapshot` / `private_archive_ref`                                                                             | —               | `step0_snapshot` 存**已脱敏且模块名已 HMAC 化**的 Step 0 摘录；原始未脱敏归档仅存受控私有仓并通过 `private_archive_ref`（SHA-256）关联                                         |
| `CaseRecord`      | `provenance` / `superseded_by` / `candidate_checks` / `pitfalls` / `outcome_summary` / `source_refs` / `reviewed_by` / `created_at` | —               | `outcome_summary` 仅离线可见，转换 `CaseHint` 时强制剥离                                                                                                 |

`root_cause_id` 命名正则（完整版，避免被表格渲染截断）：

```text
^rc_(all|el[7-9]|ky10|oe|an|uos|ubuntu|suse)_[a-z0-9]+_[a-z0-9_]{3,40}$
```

示例：`rc_el9_xfs_agf_deadlock`（死锁等根因机制在最后一段标注）。

### 3.2 隐私治理、盐管理与快照脱敏交互

1. **双仓隔离**：
   - **案例 Git 仓**：`step0_snapshot`、`implicated_oot_modules`、`loaded_oot_modules`、`vmcore_uid` 中**绝不出现明文客户模块名与明文主机名**（均已完成脱敏或 `hmac:<16hex>` 转换）；同盐下的提取器/词表升级可直接基于 Git 仓内 `step0_snapshot` 执行 `reindex --recompute`。

   - **受控私有归档仓（非公开 Git）**：保存原始未截断 Step 0 归档（`log`/`bt`/`sys`/`mod -t`）与 `hmac -> 明文模块名` 审核对照表，通过 `private_archive_ref` 关联。

2. **盐缺失与运行态策略**：
   - `VMCORE_CASE_HMAC_SALT` 未配置或为空时，**禁止用空盐静默计算 HMAC**；默认 fail-safe：启动记录 `ERROR` 日志、跳过 OOT 模块维度匹配（`implicated_oot_modules=[]`）并递增 `case_retrieval_errors`；生产配置可开启 `VMCORE_CASE_STRICT_SALT=1` 实现启动即报错。

3. **盐轮换与泄露预案**：
   - 生成新盐 → 在受控私有环境执行 `python scripts/distill_case.py reindex --recompute --from-private-vault <vault_dir>` 批量刷新哈希与快照 → 递增 `fingerprint_version` 后提 PR 合入，旧盐同步作废。

4. **CI 反查扫描**：
   - CI 通过只读 Secret 挂载私有模块/主机名敏感词表，运行 `python scripts/distill_case.py ci-check` 扫描所有变更 JSON 的全部字段（含 `step0_snapshot`、`source_refs`、`pitfalls`、`purpose`），发现任何明文泄露即阻断合入。

## 4. 纯 Step 0 指纹提取与双配置打分（`src/case_memory/retriever.py`）

### 4.1 签名家族映射与硬过滤层级（严格对齐 `CrashSignatureClass`）

- **两层分类与硬过滤契约**：
  - `signature_class` 严格等于 `src/react/schema.py` 的 `CrashSignatureClass` 21 个枚举值之一；

  - `signature_family` 由 `signature_class` 经下表确定性映射，**在线主检索的硬过滤键统一为 `signature_family`**（而非 `signature_class` 精确相等），从而包容 LLM 在同一家族相邻签名间的摇摆；

  - Shadow 模式下同步执行一次无 `signature_family` 过滤的对照检索，记录 `cross_signature_top1`。

- **已配置专用打分与注入能力的 2 个家族**：
  - **`oops_memory_fault`**：`{"null_deref", "invalid_address_access", "pointer_corruption", "general_protection_fault", "page_not_present", "write_protection_violation", "smap_smep_violation"}`

  - **`hang_stall`**：`{"rcu_stall", "hung_task", "soft_lockup", "hard_lockup"}`（注：`deadlock` 属于 `RootCauseClass`，其运行时 `signature_class` 落在 `soft_lockup` / `hung_task`，根因记入 `root_cause_id`）

- **未覆盖家族（默认仅 Shadow 记录、永不注入）**：
  - `stack_corruption`（注：若后续需要拆分 canary 子家族，显式复用 `prompt_builder._is_stack_protector_case(signature_class, step0_text)` 判定，不另造规则）、`use_after_free`、`oom_panic`、`mce`，以及 `bug_on`/`warn_on`/`atomic_sleep`/`divide_error`/`invalid_opcode`（映射至 `other`）。

- **完整确定性映射实现（覆盖 `src/react/schema.py` 全部 21 个 `CrashSignatureClass`）**：

```python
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
    # 未覆盖家族（默认仅 Shadow 记录，绝不注入）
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


def derive_signature_family(signature_class: str) -> str:
    """将 CrashSignatureClass 确定性映射为检索硬过滤使用的 signature_family。"""
    if signature_class not in SIGNATURE_TO_FAMILY:
        raise ValueError(f"Unsupported CrashSignatureClass: {signature_class!r}")
    return SIGNATURE_TO_FAMILY[signature_class]
```

### 4.2 纯 Step 0 特征提取、停用词与多任务栈聚合

- **统一停用词表（同时作用于 `exception_rip` 与 `primary_frames`）**：
  - 通用异常与检测者帧：`machine_kexec`、`__crash_kexec`、`crash_kexec`、`oops_end`、`no_context`、`__bad_area_nosemaphore`、`page_fault_oops`、`exc_page_fault`、`__do_page_fault`、`exc_general_protection`、`asm_exc_general_protection`、`do_error_trap`、`__stack_chk_fail`、`panic`、`panic_on_rcu_stall`、`print_other_cpu_stall`、`check_cpu_stall`、`rcu_pending`、`rcu_sched_clock_irq`、`update_process_times`、`tick_sched_timer`。

  - 通用叶子与内存/锁原语：`memcpy`、`memset`、`strlen`、`strcmp`、`list_del`、`__list_del_entry_valid`、`_raw_spin_lock`、`_raw_spin_lock_irqsave`、`kmem_cache_alloc`、`__kmalloc`。

  - **Hang 等待原语停用词**：`__schedule`、`schedule`、`schedule_timeout`、`schedule_preempt_disabled`、`io_schedule`、`io_schedule_timeout`、`mutex_lock`、`__mutex_lock`、`__mutex_lock_slowpath`、`down_read`、`down_write`、`rwsem_down_read_slowpath`、`rwsem_down_write_slowpath`、`wait_for_completion`、`__wait_for_common`、`ret_from_fork`、`kthread`。

  - Syscall 与公共 VFS 帧：`do_syscall_64`、`entry_SYSCALL_64_after_hwframe`、`__x64_sys_*`、`ksys_read`、`ksys_write`、`vfs_read`、`vfs_write`、`seq_read`、`seq_read_iter`。

- **dmesg `Call Trace` 清洗与多任务栈聚合规则**：
  - 丢弃带 `? ` 前缀的不可靠栈项和 `__pfx_*` 符号。

  - 当 dmesg 含多个 `hung_task` / `Tasks blocked` 任务栈时：**按 dmesg 中首次出现顺序取前 3 个任务，每个任务提取前 4 个非停用词业务帧，全局保序去重后封顶 10 帧**。

  - **固有局限明示**：dmesg 中打印的 `hung_task` 栈通常为受害者等待栈，锁持有者栈要等后续 crash 工具排查才出现；Phase 0b/1 将通过 Shadow 语料量化该局限对召回的实际影响。

- **`stall_modes` 精确正则（兼容 el7 / el8 / el9，使用 `re.S | re.M`）**：
  - `blocked_reader`：`r"Tasks blocked on level-\d+"`；

  - `cpu_busy`：`r"detected stalls on CPUs/tasks:.*?\(detected by"`（`re.S` 跨行）且匹配老内核 `r"CPUs/tasks:\s*\{\s*\d+-"` 或 el8/el9 CPU 状态行 `r"^\s*\d+-[.O]+:\s*\(\d+\s+GPs?\s+behind\)\s+idle="`（`re.M`）或 `r"self-detected stall on CPU"`；

  - `hung_task`：`r"INFO: task .+ blocked for more than \d+ seconds"`；

  - `soft_lockup`：`r"(?:watchdog:\s*)?BUG: soft lockup"`（`watchdog:` 前缀可选，兼容 el7 3.10）；

  - `hard_lockup`：`r"NMI watchdog:\s*Watchdog detected hard LOCKUP"`。

  - Phase 0b 交付前为 el7、el8、el9 各准备至少 1 份真实 dmesg fixture 验证上述全部正则。

### 4.3 Crash / Hang 双配置打分与精确最低相似度要求

统一原则：**硬过滤按 `signature_family` 匹配**；空集维严格得 `0.0` 且不归一化放大；跨发行版未命中 `applies_to` 显式扣 `0.05`（下限 `0.0`）；Top-2 按 `pattern_id` 去重。

#### 配置 A：Crash 族（`signature_family == "oops_memory_fault"`，阈值 `0.45`，总权重 `1.00`）

| 维度                          | 权重                        | 计分规则                                                                                   |
| --------------------------- | ------------------------- | -------------------------------------------------------------------------------------- |
| `exception_rip`             | `0.22`（+`0.04` 封顶 `0.26`） | 非 `None`（已过统一停用词）且相等得 `0.22`；完整 `kernel_release` 与 `exception_rip_offset` 同相等再加 `0.04` |
| `primary_frames`            | `0.46`                    | Jaccard（任一空得 `0.0`）                                                                    |
| `implicated_oot_modules`    | `0.14`                    | Jaccard（仅涉事 OOT；任一空得 `0.0`）                                                            |
| `dmesg_signals`             | `0.08`                    | 封闭词表 Dice（任一空得 `0.0`）                                                                  |
| `distro_tag` / `applies_to` | `+0.06`（不匹配 `-0.05`）      | 命中 `applies_to` 或 `distro_tag` 一致 `+0.06`，仅 `kernel_major` 一致 `+0.03`，显式异发行版 `-0.05`   |

- **门禁路径与精确最低相似度要求（其余有效维度取满分时）**：
  1. **路径 C1（有效 RIP 路径）**：非停用词 `exception_rip` 精确命中 **且**（`primary_frames` $\ge 1$ 帧重合 **或** `implicated_oot_modules` $\ge 1$ 个重合）→ 其余维度满时只需 `primary_frames` Jaccard $\ge 0.20$（或无栈帧重合但涉事 OOT Jaccard $\ge 0.65$）。集群 A `show_interrupts+576` **估算**得分区间约 `0.58–0.72`（待 T8 实测）。

  2. **路径 C2（无有效 RIP 路径，如 RIP 落入 `memcpy` 被过滤）**：`primary_frames` $\ge 2$ 帧重合 → 无 OOT 且其余维度满时需 `primary_frames` Jaccard $\ge 0.68$（典型值 3/4 调用栈重合，刻意收紧防止通用叶子误命中）；有涉事 OOT（Jaccard `1.0`）时降至 $\ge 0.37$。

#### 配置 B：Hang 族（`signature_family == "hang_stall"`，阈值 `0.45`，总权重 `1.00`）

| 维度                              | 权重                   | 计分规则                                                                                 |
| ------------------------------- | -------------------- | ------------------------------------------------------------------------------------ |
| `primary_frames`                | `0.45`               | 阻塞栈 Jaccard（含 Step 0 dmesg `Call Trace`；任一空得 `0.0`）                                  |
| `implicated_oot_modules`        | `0.25`               | 涉事 OOT Jaccard（任一空得 `0.0`）                                                           |
| `dmesg_signals` + `stall_modes` | `0.22`               | `dmesg_signals` Dice（`0.10`）+ `stall_modes` Jaccard（`0.12`）                          |
| `distro_tag` / `applies_to`     | `+0.08`（不匹配 `-0.05`） | 命中 `applies_to` 或 `distro_tag` 一致 `+0.08`，仅 `kernel_major` 一致 `+0.04`，显式异发行版 `-0.05` |

- **门禁路径与精确最低相似度要求（其余有效维度取满分时）**：
  1. **路径 H1（纯上游无 OOT / 含 OOT 阻塞栈路径）**：`primary_frames` $\ge 2$ 帧重合 **且**（`dmesg_signals` 或 `stall_modes` 非空重合）→ 纯上游无 OOT 需 `primary_frames` Jaccard $\ge 0.34$（最优 `0.75`）。

  2. **路径 H2（涉事 OOT 路径，无阻塞栈时）**：`implicated_oot_modules` $\ge 1$ 个重合 **且** `stall_modes` 与 `dmesg_signals` 均非空重合 → 需 `implicated_oot_modules` Jaccard $\ge 0.60$（单涉事 OOT 模块完全一致时为 `1.0`，得分 `0.55`）。

## 5. `src/react/` 接入规格与 `.audit.json` 脱敏

- **模式配置来源**：`create_agent_graph(..., case_retriever=None, case_memory_mode="off")` 代码默认 `"off"`；线上由环境变量 `VMCORE_CASE_MEMORY_MODE` 或服务入口参数 `--case-memory-mode` 注入（详见第 8 节）。

- **`nodes.py`（Phase 0a）**：
  - `collect_crash_init_data`：`DEFAULT_CRASH_COMMANDS` 原封不动；从 `sys` 解析 `kernel_release`/`kernel_major`/`distro_tag`；仅当 `case_memory_mode != "off"` 时旁路调用 `mod -t` 写入 `oot_modules_step0`，绝不触碰 `messages`/`step_count`/`managed_gates`/`evidence_facts`。

  - `call_crash_tool`：统一出口在正常 5 分支与 `except Exception` 早退分支均浅拷贝合并并追加 `step_trace`（含 `action_status="error"` 及校验/去重被拒命令）。

- **`report_generator.py`（Phase 0a）**：
  - 保留 `generate_gate_audit_report(state)`（`.audit.md`）。

  - 新增 `generate_gate_audit_json(state)`（`.audit.json`，`"schema_version": "audit_v1"`），**写入时即对 `step_trace` 中的 `commands`、`error` 字段执行与报告同等敏感度的脱敏**（替换本地路径、Windows 盘符路径与主机名）。

- **`llm_node.py` & `prompt_builder.py`（Phase 0b / 2）**：
  - `call_llm_analysis` 拆为薄外层 wrapper + `_call_llm_analysis_core`，单一出口合并 `{**case_memory_updates, **core_result}`；`shadow_case_hits` 追加记录 `query_fingerprint`、逐维分与 `cross_signature_top1`。

  - `prompt_builder.py` 保持纯函数；Phase 2 复用 `has_committed_root_cause(state) and _gates_exhausted(state)` 抑制收尾注入。

## 6. 自动化测试矩阵与统计有效验收门禁

### 6.1 自动化测试矩阵（`tests/test_case_memory.py`）

| 编号      | 阶段     | 核心断言                                                                                                                                                                                                                                                                                                                                                                                                  |
| ------- | ------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| T1      | 0b     | Schema、`CrashSignatureClass` 枚举对齐、`patterns.yaml` 受控词表、`root_cause_id` 命名正则、祈使词检查、`agent_only` 禁 `approved`、私有模块 HMAC 与盐缺失 fail-safe                                                                                                                                                                                                                                                                  |
| T2      | 0b     | 内存加载器硬过滤 `synthetic`、未覆盖家族仅 shadow 不注入、跨平台 `case_store_version`、`stale_case_count` 告警、fail-open 递增 `case_retrieval_errors`                                                                                                                                                                                                                                                                            |
| T3      | 0a/0b  | **三方逐字节零变化**：改动前基线 commit golden、`off` 与 `shadow` 的首条 `HumanMessage` 和 `build_analysis_system_prompt` 逐字节一致；`off` 零 `mod -t` 调用；旁路不触碰 `messages`/`step_count`/`managed_gates`/`evidence_facts`                                                                                                                                                                                                        |
| T4a     | 0b     | 空集零放大、`__stack_chk_fail` 与通用叶子停用词拦截、Hang 等待原语停用词与多任务栈聚合、`applies_to` 扣分、Top-2 `pattern_id` 去重、`signature_family` 硬过滤（含 `pointer_corruption` 与 `null_deref` 同族命中）                                                                                                                                                                                                                                      |
| **T4b** | **0b** | **典型值可达性单测**：用明确典型输入验证全部路径——C1（RIP 命中 + `frames Jaccard=0.50` + `dmesg Dice=0.60` + 同发行版 → `0.558 >= 0.45`）、C2（无 RIP 无 OOT + 3/4 调用帧 `Jaccard=0.75` + `dmesg Dice=0.60` + 同发行版 → `0.453 >= 0.45`）、H1（无 OOT + `frames Jaccard=0.50` + `dmesg Dice=0.60` + `stall_modes=1.0` + 同发行版 → `0.485 >= 0.45`）、H2（无栈帧 + 单涉事 OOT `Jaccard=1.0` + `dmesg Dice=0.60` + `stall_modes=1.0` + 同发行版 → `0.510 >= 0.45`） |
| T5      | 0b     | Turn 1 零检索、同签名防抖、转向 0 命中显式写回 `case_hints: []`、早退分支不丢更新、`shadow_case_hits` 追加含查询指纹与 `cross_signature_top1`                                                                                                                                                                                                                                                                                             |
| T6      | 2      | 收尾互斥（含豁免期）、`outcome_summary` 隔离、`evidence_facts` 零污染                                                                                                                                                                                                                                                                                                                                                  |
| T7      | 0a     | 全量 `step_trace` 合并（含空 delta `mod -s` 与 `except Exception` 失败步 `action_status="error"`）、`generate_gate_audit_json` 脱敏与 `schema_version`                                                                                                                                                                                                                                                                |
| T8      | 0b     | R2–R8（不含 R1）指纹 100% 一致；el7/el8/el9 真实 dmesg `stall_modes` 正则回归；12×12 矩阵同时断言跨机制精度与集群 A（3 例 `show_interrupts+576`）召回                                                                                                                                                                                                                                                                                    |

### 6.2 Phase 1 → Phase 2 口径衔接与统计验收门禁

1. **Phase 1 退出门禁与语料衔接**：
   - 案例库累计 $\ge 10$ **个 `origin: real` 且 `approved` 独立案例**（按 `incident_id` 去重），覆盖 $\ge 3$ 个长尾子系统，且 $\ge 3$ 个 `pattern_id` 各有 $\ge 2$ 个独立 `incident_id`；

   - **同步积累 Phase 2 评测语料**：至少准备 $\ge 20$ **个真值标注的真实 vmcore**（长尾集 $\ge 12$ + 确定性集 $\ge 8$，均不含合成用例）；

   - **兄弟案例评审规则**：同 `root_cause_id` 兄弟案例可继承根因验证标签，但**仍须逐案人工核查蒸馏出的 `candidate_checks` / `pitfalls`**。

2. **分层 LOO 门禁**：在 $\ge 3$ 个样本数 $\ge 2$ 的 `pattern_id` 上执行留一法，分层报告“同 `root_cause_id` 复现”与“同机制异 `root_cause_id`”；空分层标为“仅供参考”。整体 Top-2 召回 $\ge 70\%$、跨机制误命中 $\le 10\%$。

3. **诱饵案例锚定门禁**：诱饵相对目标得分须 $\ge$ 阈值；轻量短上下文探针对**最终选定的生产注入位置**每场景跑 $\ge 30$ 次，要求 **0 次锚定（单侧 95% CI 上界** $\le 9.5\%$**）**；泄露采用正则 + 语义双检 + 人工抽样复核；端到端 $\ge 3$ 次运行明确标为**冒烟检查**。

4. **真值留一 A/B 门禁**：强制剔除目标 vmcore 自身及同 `incident_id` 案例；每个 vmcore 重复 $\ge 3$ 次，采用 **vmcore 聚类配对 Bootstrap**（双侧 $\alpha = 0.05$，先做功效分析），要求长尾集正确率净提升且确定性集退化为 `0%`。

## 7. 整体分阶段规划与详细实施步骤

整体划分为 **4 个阶段（Phase 0 拆为 0a / 0b，共 5 个里程碑）**：

### Phase 0a：纯留痕、条件旁路采集与 `.audit.json`（分支：`feat/case-memory-phase0a`，已获批开工，约 1–2 人天）

- **设计目标**：零行为变化前提下，上线全量结构化轨迹留痕（含失败与异常步）、脱敏 `.audit.json` 与按模式开关的 `mod -t` 旁路采集。

- **实施步骤**：
  1. 切出 `feat/case-memory-phase0a`，确认基线单测全绿，在 `tests/fixtures/case_memory/` 固化改造前基线的首条 `HumanMessage` 与 `build_analysis_system_prompt` 字节快照 golden。

  2. 修改 `src/react/graph_state.py` 新增 0a 字段（`case_memory_mode`/`kernel_release`/`kernel_major`/`distro_tag`/`oot_modules_step0`/`step_trace`）。

  3. 修改 `src/react/nodes.py`：`collect_crash_init_data` 解析 `sys` 并按 `case_memory_mode != "off"` 条件旁路调用 `mod -t`；`call_crash_tool` 在正常 5 分支与 `except Exception` 早退分支统一记录 `step_trace`。

  4. 修改 `src/react/report_generator.py` 与 `src/react/__init__.py`：新增脱敏版 `generate_gate_audit_json(state)`。

  5. 落地 `tests/test_case_memory.py`（T3 基线逐字节对比 + T7 全量轨迹与脱敏断言），通过全量单测与真机验证后合入。

### Phase 0b：内存只读 Shadow 检索与区分力验证（分支：`feat/case-memory-phase0b`，已获批开工，约 4–5 人天）

- **设计目标**：不改变线上推理行为，上线 Crash/Hang 双配置内存只读 Shadow 检索器，完成典型值可达性、多内核代正则与 12×12 精度/召回矩阵验证。

- **实施步骤**：
  1. 新建 `cases/patterns.yaml` 与 `src/case_memory/schema.py`（对齐 `CrashSignatureClass` 21 项枚举、`root_cause_id` 正则、祈使词检查与 HMAC 盐策略）。

  2. 实现 `src/case_memory/store.py`（内存只读加载、硬过滤 `synthetic`、跨平台 `case_store_version`、`stale_case_count` 与 fail-open 计数）。

  3. 实现 `src/case_memory/retriever.py`（纯 Step 0 提取、统一停用词含 `__stack_chk_fail` 与 Hang 等待原语、多任务栈 3×4→10 聚合、el7/el8/el9 `stall_modes` 正则、`signature_family` 硬过滤、Crash/Hang 双权重配置、`cross_signature_top1`）。

  4. 修改 `src/react/graph_state.py`、`graph.py`、`llm_node.py`（薄外层 wrapper 单出口合并）与 `report_generator.py`（输出 `shadow_case_hits` 含查询指纹与逐维分）。

  5. 落地 `scripts/eval_case_memory.py`（`matrix` 子命令）与 `tests/test_case_memory.py`（T1–T5、T4b、T8），确认三方逐字节一致后灰度开启 `VMCORE_CASE_MEMORY_MODE=shadow`。

### Phase 1：离线蒸馏、脱敏 CI 与真实长尾库建设（分支：`feat/case-memory-phase1`，约 2–3 人天 + 专家评审）

- **设计目标**：打通基于 `.audit.json` 的离线蒸馏、私有仓 HMAC/脱敏扫描、重算迁移与专家评审闭环，建成真实案例库与 Phase 2 评测语料。

- **实施步骤**：
  1. 实现 `src/case_memory/distiller.py`（命令语法前置依赖表 + 地址/路径/主机名脱敏 + 私有模块 HMAC）。

  2. 实现 `scripts/distill_case.py`（`distill`/`approve`/`reindex`/`ci-check` 四个子命令，详见第 8 节）。

  3. 接入 CI 门禁校验 `ci-check` 与 `stale_case_count == 0`。

  4. 按专家评审计划累计入库 $\ge 10$ 个真实 `approved` 独立案例，并同步备齐 $\ge 20$ 个真实标注 vmcore 评测集。

### Phase 2：离线校准、诱饵探针与受控开启注入（分支：`feat/case-memory-phase2`，约 2–3 人天 + 评测）

- **设计目标**：以量化统计门禁证明检索有效且零锚定风险后，受控开启 `oops_memory_fault` 与 `hang_stall` 家族的在线注入。

- **实施步骤**：
  1. 在 `src/react/prompt_builder.py` 实现纯函数 `_should_inject_case_hints` 与数据引用块模板渲染（未覆盖家族禁止注入），补全 T6 单测。

  2. 通过 `scripts/eval_case_memory.py` 依次执行 `loo`、`decoy-probe`、`ab` 三项评测，全部达标后灰度切换 `VMCORE_CASE_MEMORY_MODE=inject`。

### Phase 3：长期模式沉淀与架构演进（按需启动，累计 $\ge 30$ 真实案例后）

- **设计目标**：将跨 `root_cause_id` 验证的高频长尾模式晋升为通用 SOP 或确定性工具，防止单一缺陷过拟合。

- **实施步骤**：
  1. 对同一 `pattern_id` 累计 $\ge 3$ 个不同 `root_cause_id` 的真实案例执行晋升评审，旧案例置 `deprecated` + `superseded_by`。

  2. 累计 $\ge 30$ 真实案例后重校准权重，并按跨会话恢复需求升级 `InMemorySaver` 为持久化 Checkpointer。

## 8. 新增命令行工具与运行开关详细说明

本功能共引入 **1 组已有入口运行开关** 与 **2 个离线命令行工具**，全部离线脚本与在线运行态完全解耦。

### 8.1 已有服务入口开关（Phase 0a/0b 起）

| 配置方式                 | 参数 / 环境变量                 | 可选值与默认值                         | 作用说明                                                                                     |
| -------------------- | ------------------------- | ------------------------------- | ---------------------------------------------------------------------------------------- |
| 环境变量（推荐）             | `VMCORE_CASE_MEMORY_MODE` | `off`（默认） / `shadow` / `inject` | 控制案例记忆运行模式：`off` 完全关闭且跳过 `mod -t` 旁路；`shadow` 仅记录命中与指纹语料不改提示词；`inject` 在 Phase 2 达标后开启注入 |
| 环境变量                 | `VMCORE_CASE_STORE_DIR`   | 默认 `cases/`                     | 指定案例目录（含 `patterns.yaml` 与 `store/*.json`）                                               |
| 环境变量                 | `VMCORE_CASE_HMAC_SALT`   | 无默认（私有配置注入）                     | 256-bit 私有盐，用于在线计算客户私有 OOT 模块与主机名 HMAC；缺失时 fail-safe 跳过 OOT 维度并告警                        |
| 环境变量                 | `VMCORE_CASE_STRICT_SALT` | `0`（默认） / `1`                   | 设为 `1` 时若 `VMCORE_CASE_HMAC_SALT` 缺失则启动即报错                                               |
| 可选 CLI 参数（`main.py`） | `--case-memory-mode`      | 同环境变量，优先级高于环境变量                 | 便于本地单次调试或灰度压测显式覆盖模式                                                                      |

示例：

```
# Phase 0b 灰度开启 Shadow 模式（零提示词变化，仅留痕与采指纹）
VMCORE_CASE_MEMORY_MODE=shadow VMCORE_CASE_HMAC_SALT="<secret>" \
  python main.py --vmcore /path/to/vmcore --vmlinux /path/to/vmlinux

```

### 8.2 离线蒸馏、审核与维护工具：`scripts/distill_case.py`（Phase 1）

| 子命令        | 执行示例                                                                                                                                                                                     | 核心功能与作用                                                                                                                                                                              |
| ---------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `distill`  | `python scripts/distill_case.py distill --audit-json runs/xxx.audit.json --incident-id INC-2026-001 --root-cause-id rc_el8_irq_show_interrupts --out cases/store/case_20261204_irq.json` | 读取 `.audit.json` 的 `step_trace` 与 `gate_transition_history`，按命令语法依赖表补齐前置 `mod -s`/`set` 步骤，执行地址/路径/主机名脱敏与私有模块 HMAC 转换，生成 `status="draft"`、`verification_level="agent_only"` 的草稿 JSON |
| `approve`  | `python scripts/distill_case.py approve --case cases/store/case_20261204_irq.json --reviewer zhangsan --verification-level expert_reviewed`                                              | 校验必填字段、`pattern_id`/`root_cause_id` 规范与纵深防注入规则，写入 `reviewed_by`、`verification_level`，将 `status` 推进为 `approved`                                                                       |
| `reindex`  | `python scripts/distill_case.py reindex --recompute [--from-private-vault /secure/vault]`                                                                                                | 提取器/词表升级时基于 Git 仓内 `step0_snapshot` 批量重算指纹与 `fingerprint_version`；发生盐轮换或采集器升级时通过 `--from-private-vault` 读取受控私有归档重算全部哈希与快照                                                            |
| `ci-check` | `python scripts/distill_case.py ci-check --cases-dir cases/ [--private-lexicon /run/secrets/private_terms.txt]`                                                                          | CI 门禁命令：校验所有 JSON Schema、受控词表、`stale_case_count == 0`、祈使词检查，并结合私有词表反查全部文本字段，发现明文客户模块名/主机名/本地路径即返回非零退出码阻断合入                                                                           |

### 8.3 离线评测与校准工具：`scripts/eval_case_memory.py`（Phase 0b / Phase 2）

| 子命令           | 所属阶段     | 执行示例                                                                                                               | 核心功能与作用                                                                                                                                                |
| ------------- | -------- | ------------------------------------------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `matrix`      | Phase 0b | `python scripts/eval_case_memory.py matrix --fixtures tests/fixtures/case_memory/ --out reports/matrix_12x12.json` | 对历史真实 vmcore fixture 执行两两相似度计算，输出 12×12 精度与召回（如集群 A）矩阵，同时统计高频共现栈帧以辅助数据驱动停用词表维护                                                                         |
| `loo`         | Phase 2  | `python scripts/eval_case_memory.py loo --cases-dir cases/ --threshold-grid 0.35,0.40,0.45,0.50,0.55`              | 在 $\ge 2$ 样本的 `pattern_id` 上执行分层留一法（区分“同 `root_cause_id` 复现”与“同机制异 `root_cause_id`”，空分层标“仅供参考”），输出各阈值下的 Top-2 召回率与跨机制误命中率用于阈值校准                        |
| `decoy-probe` | Phase 2  | `python scripts/eval_case_memory.py decoy-probe --scenarios eval/decoys.yaml --runs 30 --placement system_prompt`  | 使用轻量短上下文探针在生产模型上对每组“同签名异机制”高强度诱饵（得分 $\ge$ 阈值）重复 $\ge 30$ 次，统计锚定次数、单侧 95% 置信区间上界及正则+语义泄露检测结果；支持 `--placement message` 作探索性对照                            |
| `ab`          | Phase 2  | `python scripts/eval_case_memory.py ab --dataset eval/labeled_20.yaml --repeats 3 --bootstrap 2000`                | 强制留一（剔除目标 vmcore 自身及同 `incident_id` 案例），在真值标注集上运行 `off` 与 `inject` 对比，按 **vmcore 聚类配对 Bootstrap**（$\alpha = 0.05$）输出长尾集与确定性集正确率差值、置信区间，以及步数/Token 次要指标 |

## 附录 A：现有 12 个独立 VMCore 样本实测基线（来自 `reports.zip`，主机名已脱敏）

| 样本文件                                 | `signature_class`（对齐 `CrashSignatureClass`） | `signature_family`              | 子系统                         | 发行版 / 内核                   | 异常 RIP / 关键特征                   | Step 0 含 `Modules linked in:` | `origin`    | 当前 `verification_level` |
| ------------------------------------ | ------------------------------------------- | ------------------------------- | --------------------------- | -------------------------- | ------------------------------- | ----------------------------- | ----------- | ----------------------- |
| `127.0.0.1-2025-10-27-22-27-24.md`   | `pointer_corruption`                        | `oops_memory_fault`             | `scsi/mpt3sas` + `irq`      | `el8` / `4.18.0-553.22.1`  | `unknown or invalid address`    | 否                             | `real`      | `agent_only`            |
| `127.0.0.1-2026-03-25-10-41-21.md`   | `null_deref`                                | `oops_memory_fault`             | `dma_memory_corruption_mod` | `el9` / `5.14.0-611.9.1`   | `kthread_stop+69`（Oops 0002）    | 是                             | `synthetic` | `agent_only`            |
| `127.0.0.1-2026-03-26-14-27-25.md`   | `general_protection_fault`                  | `oops_memory_fault`             | `dma_memory_corruption_mod` | `el9` / `5.14.0-611.9.1`   | `dma_corruption_thread+356`     | 是                             | `synthetic` | `agent_only`            |
| `127.0.0.1-2026-06-02-16_11_39-*.md` | `null_deref` / `invalid_address_access`     | `oops_memory_fault`             | `irq`（集群 A）                 | `el8` / `4.18.0-553.22.1`  | `show_interrupts+576`（`0x62`）   | 否                             | `real`      | `agent_only`            |
| `127.0.0.1-2026-06-23-12-02-11-*.md` | `rcu_stall`                                 | `hang_stall`                    | `rcu_stall_mod`             | `el9` / `5.14.0-362.8.1`   | `RCU Stall`                     | 否                             | `synthetic` | `agent_only`            |
| `127.0.0.1-2026-08-16-08-48-57-*.md` | `null_deref` / `pointer_corruption`         | `oops_memory_fault`             | `irq`（集群 A）                 | `el8` / `4.18.0-553.22.1`  | `show_interrupts+576`（`0x62`）   | 否                             | `real`      | `agent_only`            |
| `127.0.0.1-2026-11-24-12-01-20-*.md` | `rcu_stall`                                 | `hang_stall`                    | `rcu_stall_mod`             | `el9` / `5.14.0-362.24.1`  | `RCU Stall`                     | 是                             | `synthetic` | `expert_reviewed`       |
| `Case_04387188.md`                   | `invalid_address_access`                    | `oops_memory_fault`             | `vfs/dentry`                | `el8` / `4.18.0-305.40.2`  | `__d_lookup+76`                 | 是                             | `real`      | `agent_only`            |
| `Case_04402897.md`                   | `invalid_address_access`                    | `oops_memory_fault`             | `scsi/mpt3sas`              | `el8` / `4.18.0-305.130.1` | `_base_process_reply_queue+228` | 是                             | `real`      | `agent_only`            |
| `Case_04418496.md`                   | `stack_corruption`                          | `stack_corruption`（shadow-only） | `mm/module`                 | `el7` / `3.10.0-1160.24.1` | `__stack_chk_fail`              | 否                             | `real`      | `agent_only`            |
| `SZGM300815-6.md`                    | `invalid_address_access`                    | `oops_memory_fault`             | `irq`（集群 A）                 | `el8` / `4.18.0-553.22.1`  | `show_interrupts+576`（`0x60`）   | 否                             | `real`      | `expert_reviewed`       |
| `cq2t300809.md`                      | `invalid_address_access`                    | `oops_memory_fault`             | `sched/idle`（text corrupt）  | `ky10` / `4.19.90-89.20`   | `cpu_idle_poll+53`              | 否                             | `real`      | `agent_only`            |

## 附录 B：`src_latest5` 单签名静态系统提示词体积参考

基线 `LAYER0_SYSTEM_PROMPT_TEMPLATE` 约 **54,580 字符**（占静态总量 73%–99%）；14 篇 `PLAYBOOKS` 按签名条件加载，单篇精确字符数与占比如下（实际 Token 数将在 Phase 0b 以生产模型真实 tokenizer 校准）：

| 签名类别（代表项）                     | Playbook 字符数 | Layer0 + Playbook 总字符数 | Playbook 占静态总量比例 |
| ----------------------------- | ------------ | ---------------------- | ---------------- |
| `stack_corruption`（最大）        | 20,190       | 74,770                 | 27.0%            |
| `rcu_stall`                   | 8,680        | 63,260                 | 13.7%            |
| `stack_protector_canary`（剧本名） | 6,331        | 60,911                 | 10.4%            |
| `smap_smep_violation`         | 5,153        | 59,733                 | 8.6%             |
| `use_after_free`              | 3,700        | 58,280                 | 6.3%             |
| `invalid_address_access`（中位数） | 3,026        | 57,606                 | 5.3%             |
| `null_deref`                  | 717          | 55,297                 | 1.3%             |
| `oom_panic`（最小）               | 372          | 54,952                 | 0.7%             |

