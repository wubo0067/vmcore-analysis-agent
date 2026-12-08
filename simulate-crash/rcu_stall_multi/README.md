# RCU Stall 多场景模拟器（`rcu_stall_multi.ko`）

## 1. 这个 ko 是干什么用的

`rcu_stall_multi.ko` 是一个**故意制造 RCU stall 的内核模块**，只用于专用测试虚拟机。
它是同目录上层 `../rcu_stall/`（单读者场景）的扩展版，用一组 insmod 参数在同一套
代码里覆盖多个 PREEMPT_RCU blocked-reader 场景，为 vmcore-analysis-agent 生成
多样化、可复现的 vmcore 样本：

| 场景 | 参数 | 想验证的分析能力 |
| --- | --- | --- |
| 多个阻塞读者 | `readers=N`（默认 3） | stall 报告里 `Tasks blocked on level-N rcu_node` 出现**多个** `P<pid>/<nest>` 条目时，`analyze_cpu_lockup_rcu` 能否把 `blkd_tasks` 全树枚举干净（`discovered_not_in_dmesg`），而不是只信 dmesg 点名的那几个 |
| 迟到"旁观"读者 | `late_readers=N late_delay_ms=2000` | 迟到读者也进入 `blkd_tasks` 但**不阻塞当前 GP**（其 CPU 已对当前 GP 报过静止状态），考察 agent 能否区分"在链表上"与"真正挡住 GP"的任务 |
| 跨 rcu_node 分布 | `first_cpu` / `cpu_stride` | 把读者散布到不同 CPU，使其可能落在不同叶子 `rcu_node`，验证全树扫描而非只看 level-0 |
| 读侧嵌套 | `nest=2..8` | stall 报告 `P<pid>/<nest>` 与 vmcore 里 `rcu_read_lock_nesting` 字段的一致性 |
| expedited 宽限期 | `expedited=1` | `synchronize_rcu_expedited()` 被阻塞时的"expedited stall"形态（`rcu: INFO: ... detected expedited stalls on tasks`），以及回退到普通 GP 的路径 |
| 盲测 | `blind=1` | 线程名中性化（`bench/<i>`、`bench/gp`）且不打印角色日志，避免把答案泄露给被评测的 agent |

需要内核开启 `CONFIG_PREEMPT_RCU`（只有它才有 blocked reader / `blkd_tasks`）：
源码里有编译期校验，配置不对时 `make` 直接失败。原理详解见
[`../rcu_stall/README.md`](../rcu_stall/README.md) 的"名词解释 · PREEMPT_RCU"一节。

> 源码已在 el9 `5.14.0-362.24.1` 内核上编译通过；换用其他内核版本时请先在目标机 `make` 一遍。

## 2. 故障模型

模块创建 `readers + late_readers` 个读者线程和 1 个宽限期等待者线程：

```text
早到读者 rcu_rd/0..N-1          迟到读者 rcu_late/N..      rcu_gp_waiter
------------------------        ----------------------     ------------------
rcu_read_lock() × nest          50ms 分片睡眠               msleep(200)
（立即进入读侧临界区）           （共 late_delay_ms）         synchronize_rcu[_expedited]()
complete(&all_entered)          rcu_read_lock() × nest       → GP 不结束 → 阻塞
50ms 分片睡眠直到 end_jiffies   50ms 分片睡眠
  → 挂入 blkd_tasks，阻塞 GP      → 也进 blkd_tasks，
                                   但不阻塞当前 GP

init 本身：等所有早到读者 complete 后才创建并唤醒 rcu_gp_waiter
          （wait_for_completion_interruptible_timeout，上限 10 s）
```

因果关系与单读者版相同：被卡住的是**任务**（挂在 `rcu_node->blkd_tasks` 上），
不是 CPU——读者睡眠时已让出 CPU，该 CPU 的静止状态照常上报。因此 dmesg 里是
`detected stalls on CPUs/tasks` 点名 PID 的形态，而不是 `3-...!` 这种 stall CPU 行。
超过 `rcu_cpu_stall_timeout`（默认 21 s）后，`kernel.panic_on_rcu_stall=1` 使内核
`panic("RCU Stall")`，kdump 生成 vmcore。

关键设计点：

- 读者用 `schedule_timeout_interruptible()` 分片睡眠（50 ms 步长），CPU 调度正常，
  **不会**顺带触发 soft lockup；读者是 `S` 态，也不会触发 hung task；
- 握手在 `init` 里完成（不是等待者线程）：所有早到读者进入临界区后才唤醒等待者，
  上限 10 s。因此 `insmod` 本身可能阻塞数秒，超时/被 Ctrl-C 打断时**加载直接失败**
  （`-ETIMEDOUT` / `-ERESTARTSYS`），而不是静默退化成"没有 stall"；
- 首次进入读侧临界区后的第一次调度会命中 `rcu_note_context_switch()` 里的
  `WARN_ON_ONCE`（自愿切换进 RCU 读侧临界区），这是**预期现象**——正是它把任务
  登记进 `blkd_tasks`。因此必须 `kernel.panic_on_warn=0`，否则会在 stall 出现之前
  就 panic，拿不到预期样本；
- `hold_ms` 是**从模块加载算起**的截止时刻：迟到读者实际持锁时长约为
  `hold_ms - late_delay_ms`，请保证它仍大于 `rcu_cpu_stall_timeout`。

## 3. 参数

| 参数 | 默认 | 说明 |
| --- | --- | --- |
| `readers` | 3 | 早到读者数量（≥1，阻塞当前 GP），与 `late_readers` 之和 ≤ 64 |
| `late_readers` | 0 | 迟到"旁观"读者数量，延迟进入读侧，进 `blkd_tasks` 但不阻塞当前 GP |
| `late_delay_ms` | 2000 | 迟到读者进入读侧前的睡眠时长（ms），从线程启动算起；有迟到读者时必须 < `hold_ms`。设为 0 不会报错，但迟到读者会与早到读者同时进入读侧、同样阻塞 GP，"旁观者"语义消失（见 §8） |
| `hold_ms` | 70000 | 读者在读侧临界区的截止时长（ms），加载时校验范围 [1000, 300000]，且必须明显大于 `rcu_cpu_stall_timeout`（源码注释同样说明该阈值不是稳定导出接口，需手工确认） |
| `first_cpu` | 0 | 读者 0 绑定的 CPU |
| `cpu_stride` | 1 | 读者 i 绑定到 `first_cpu + i * cpu_stride`；调大可与 `readers` 配合覆盖多个叶子 `rcu_node`（默认扇出 16） |
| `nest` | 1 | `rcu_read_lock()` 嵌套深度（1..8），对应 stall 报告里的 `P<pid>/<nest>` |
| `expedited` | 0 | 等待者改用 `synchronize_rcu_expedited()`；被阻塞时 dmesg 是 expedited stall 形态，且 `hold_ms` 需大于 expedited 超时（`rcu_exp_cpu_stall_timeout`，默认约 3 倍） |
| `blind` | 0 | 盲测模式：线程名改为 `bench/<i>` / `bench/gp`，加载后不打印角色信息（模块名 `rcu_stall_multi` 本身仍会出现在 dmesg 前缀里，如需彻底隐藏请配合改名编译） |

所有参数 `0444`，加载后只能读（`/sys/module/rcu_stall_multi/parameters/`），改参数需重新 insmod。

## 4. 编译

```bash
make
# 交叉/指定内核：
make KERNEL_DIR=/usr/src/kernels/5.14.0-362.24.1.el9_3.x86_64
# 确认 vermagic 与测试机内核一致：
make vermagic
```

需要与运行内核严格匹配的 `kernel-devel` / `linux-headers`（`/lib/modules/$(uname -r)/build` 存在）。
`.ko` 不要 strip，分析时用 `--debug-symbols` 传给 agent。

## 5. 触发测试

**前提：只在测试虚拟机执行，会 panic 并可能丢失未保存数据。**

```bash
# 5.1 确认 kdump 可用
systemctl status kdump

# 5.2 让 RCU stall 直接 panic，以便生成 vmcore
sudo sysctl -w kernel.panic_on_rcu_stall=1
# 必须为 0，否则读者第一次调度就因 WARN_ON_ONCE 提前 panic
sudo sysctl -w kernel.panic_on_warn=0

# 5.3 确认检测阈值，hold_ms 必须明显大于它
cat /sys/module/rcupdate/parameters/rcu_cpu_stall_timeout

# 5.4 确认 PREEMPT_RCU 已开启
zgrep CONFIG_PREEMPT_RCU /proc/config.gz   # 或 grep /boot/config-$(uname -r)
```

### 场景配方

```bash
# 基线：3 个阻塞读者（默认参数即可）
sudo insmod rcu_stall_multi.ko
# 等价：make load

# 多读者 + 嵌套：期望 stall 行出现 3 个 P<pid>/2
sudo insmod rcu_stall_multi.ko readers=3 nest=2

# 迟到旁观读者：2 个早到（阻塞 GP）+ 2 个迟到（只进 blkd_tasks）
sudo insmod rcu_stall_multi.ko readers=2 late_readers=2 late_delay_ms=2000

# 跨 rcu_node：读者散布到 CPU 0/16/32...（每 16 个 CPU 一个叶子节点）
sudo insmod rcu_stall_multi.ko readers=3 first_cpu=0 cpu_stride=16

# expedited 宽限期
sudo insmod rcu_stall_multi.ko readers=2 expedited=1 hold_ms=80000

# 盲测（喂给被评测 agent 前用）
sudo insmod rcu_stall_multi.ko readers=4 blind=1
```

预期现象（以非盲基线为例）：

1. 加载日志逐条打印 `early reader <i> pid <pid> bound to cpu <cpu>`，随后
   `normal grace-period wait starts`（expedited 场景是 `expedited grace-period wait starts`）；
2. 约 `rcu_cpu_stall_timeout` 后 dmesg 出现：

   ```text
   rcu: INFO: rcu_preempt detected stalls on CPUs/tasks:
   rcu: 	Tasks blocked on level-0 rcu_node (CPUs 0-15): P1234/2:b..l P1235/2:b..l P1236/2:b..l
   rcu: 	(detected by 3, t=21002 jiffies, g=..., q=..., ncpus=...)
   ```

   多个 PID 并列正是本模块相对单读者版的差异点；`/2` 来自 `nest=2`；
3. 每个被点名 PID 后面跟着 `sched_show_task()` 打出的 `task:rcu_rd/0 state:S ...` 栈
   （comm 截断为 15 字符），等待者 `rcu_gp_waiter` 的栈停在 `synchronize_rcu` 路径；
4. `kernel.panic_on_rcu_stall=1` 时打印 `Kernel panic - not syncing: RCU Stall`；
5. kdump 在 `/var/crash/<host>-<time>/vmcore` 生成转储。

expedited 场景的 dmesg 形态不同（`detected expedited stalls on tasks`，含
`<pid> [s] ...` 列表与 `expdef` 标志），且检测更快；若读者在 expedited GP 中途才入队，
内核也可能回退普通 GP 后再报普通 stall——以实机输出为准。

## 6. vmcore 采集与分析

崩溃重启后：

```bash
ls /var/crash/
```

把 vmcore 交给 agent 分析时传入本模块 `.ko` 作为调试符号，期望
`signature_class` 为 `rcu_stall`：

```bash
cd client
uv run main.py --url http://<server>:8000 --stream \
  --vmcore-path /var/crash/127.0.0.1-<time>/vmcore \
  --vmlinux-path /usr/lib/debug/lib/modules/5.14.0-362.24.1.el9_3.x86_64/vmlinux \
  --vmcore-dmesg-path /var/crash/127.0.0.1-<time>/vmcore-dmesg.txt \
  --debug-symbols <repo>/simulate-crash/rcu_stall_multi/rcu_stall_multi.ko
```

agent 的 `rcu_stall` 剧本要求先调 `analyze_cpu_lockup_rcu --rcu-pids <pid1,pid2,...>`：
**读者与 GP 等待者的 PID 都要传**。本模块的多读者场景正是用来检验
`discovered_not_in_dmesg` / `is_sole_blocker_confirmed` 在"多个阻塞者"下不给出
sole-blocker 误判的样本。验收要点：

- `nodes_with_blkd_tasks` 里能看到全部 `rcu_rd/*`（以及迟到场景的 `rcu_late/*`）；
- 早到读者 `is_gp_tasks_head` 至少有一个为真；迟到读者在链表上但排在 GP 快照点之后；
- 等待者 `rcu_gp_waiter`（盲测时 `bench/gp`）角色为 `waiter_confirmed`。

## 7. 卸载与提前终止

```bash
sudo rmmod rcu_stall_multi     # 或 make unload
```

退出流程先停读者（释放读侧临界区），GP 才能结束、等待者才返回，`rmmod` 可能阻塞数秒，
属预期。读者的延迟睡眠与读侧内睡眠都是 50 ms 分片、每片都检查停止请求，所以即使
`late_delay_ms` 很大，`rmmod` 也不会被尚未进入读侧的迟到读者拖住。若 panic 已触发则无需卸载。

加载失败（`insmod: ERROR ... could not insert module`）通常来自参数校验，返回码与原因：

| errno | 触发条件 |
| --- | --- |
| `-EINVAL` | `readers`/`late_readers`/`nest` 越界；`hold_ms` 不在 [1000, 300000]；`late_delay_ms >= hold_ms`；`first_cpu`/`cpu_stride` 超出 `nr_cpu_ids`；目标 CPU 不在线 |
| `-ENOMEM` | 分配读者数组或创建内核线程失败 |
| `-ETIMEDOUT` | 10 s 内早到读者没有全部进入读侧（样本会无效，故直接失败） |
| `-ERESTARTSYS` | 握手等待期间 `insmod` 被信号打断（内核内部返回码；默认 SIGINT 会直接终止 `insmod`，用户态通常看不到该值） |

> 不要用 `kill -9` 杀这些内核线程：SIGKILL 会绕过 `rcu_read_unlock()`，
> 使该任务的 RCU 状态永久失衡，后续测试结果不再可信。

## 8. 注意事项

- `panic_on_rcu_stall=1` / `panic_on_warn=0` 是全局 sysctl，测试后记得改回；
- `hold_ms` 超过 `hung_task_timeout_secs`（默认 120 s）时，vmcore 里会**多**一条
  hung task 报告（被检查的是阻塞在 `synchronize_rcu()` 里的等待者，不是 `S` 态读者），
  默认 70 s 不会命中；
- `readers + late_readers` 建议 ≤ 8：`analyze_cpu_lockup_rcu` 的树扫描每节点最多
  收 16 个、总共 32 个阻塞任务，且逐 PID 深查只取前 8 个，读者过多会被截断；
- 迟到读者是否真的落入"当前 GP 的 `blkd_tasks` 但不阻塞它"，取决于
  `late_delay_ms` 与 GP 启动时刻的赛跑，**以 vmcore 为准验证**（源码注释同样声明了这一点）；
  建议 `late_delay_ms` ≤ 5000，给它在等待者入 GP 前后一段明确的窗口；
- **`late_readers > 0` 时 `late_delay_ms=0` 没有意义**：延迟为 0 时迟到读者与早到读者
  行为完全相同——同时进入读侧、同样阻塞 GP。握手只统计早到读者（按序号 `idx < readers`
  区分），仍能保证等待者启动前已有 `readers` 个任务持锁，样本有效，但"迟到旁观者"场景
  不复存在，得到的只是 `readers + late_readers` 个普通阻塞者；
- 默认 `makedumpfile -d 31` 会丢弃大量页面，若需要模块代码页/完整栈，可调整过滤级别
  （见 `../rcu_stall/issue.txt`），并保证 `rcu_stall_multi.ko` 能被 crash `mod -s` 加载；
- 与 `rcu_stall_mod.ko` 的区分：两者 comm 前缀不同（`rcu_rd/`、`rcu_late/`、
  `rcu_blocked_rea`），dmesg 模块前缀也不同；同时只加载一个，避免证据混淆；
- 盲测模式只中性化线程名与角色日志，`pr_fmt` 前缀 `rcu_stall_multi:` 仍在，
  评测前可考虑临时改模块名编译。
