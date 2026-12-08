// SPDX-License-Identifier: GPL-2.0
/*
 * rcu_stall_multi.c - RCU stall 多场景模拟（多个 blkd_tasks / 旁观读者 / 嵌套 / expedited GP）
 *
 * 需要 CONFIG_PREEMPT_RCU（只有它才有 blocked reader / blkd_tasks）。
 * 已在 el9 5.14.0-362.24.1 内核上编译通过；其他内核版本请先 make 一遍。
 *
 * 前置条件：
 *   sysctl -w kernel.panic_on_rcu_stall=1
 *   sysctl -w kernel.panic_on_warn=0
 *   hold_ms 必须大于 rcu_cpu_stall_timeout（expedited 场景还要大于其 expedited 超时）。
 *   模块内只校验 hold_ms 在 [1000, 300000]：rcu_cpu_stall_timeout 不是稳定导出的接口，
 *   二者的大小关系请在运行前用 /sys/module/rcupdate/parameters/ 检查。
 *   盲测时用中性的目标文件名构建（如 bench_mod.ko），pr_fmt 前缀才不会暴露模块名。
 *
 * 场景参数：
 *   readers       早到读者：在 GP 开始前进入读侧并睡眠，都会阻塞 GP
 *   late_readers  迟到读者：延迟 late_delay_ms 后才进入读侧并睡眠。此时其所在 CPU 已
 *                 对当前 GP 报告过静止状态，按 rcu_preempt_ctxt_queue() 的入队规则，
 *                 它们进入 blkd_tasks，但不应阻塞当前 GP（以 vmcore 为准验证）
 *   first_cpu / cpu_stride
 *                 读者 i 绑定到 CPU first_cpu + i * cpu_stride，决定它们落在哪个 rcu_node
 *   nest          读侧 rcu_read_lock 嵌套深度，对应 stall 报告里 P<pid>/<nest>
 *   expedited     waiter 用 synchronize_rcu_expedited() 代替 synchronize_rcu()
 *   blind         盲测：线程名中性化，不打印角色信息（避免答案泄露给被评测的 agent）
 */
#define pr_fmt(fmt) KBUILD_MODNAME ": " fmt

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/kconfig.h>
#include <linux/kthread.h>
#include <linux/sched.h>
#include <linux/sched/task.h>
#include <linux/delay.h>
#include <linux/jiffies.h>
#include <linux/completion.h>
#include <linux/rcupdate.h>
#include <linux/slab.h>
#include <linux/atomic.h>
#include <linux/cpumask.h>

#if !IS_ENABLED(CONFIG_PREEMPT_RCU)
#error "rcu_stall_multi requires CONFIG_PREEMPT_RCU"
#endif

#define STEP_MS 50
#define MAX_READERS 64
#define HOLD_MS_MIN 1000U
#define HOLD_MS_MAX 300000U /* 与 rcu_stall_mod 的上限一致；防止误填导致测试机长时间挂住 */

static unsigned int readers = 3;
module_param(readers, uint, 0444);
MODULE_PARM_DESC(readers, "early readers that block the grace period");

static unsigned int late_readers;
module_param(late_readers, uint, 0444);
MODULE_PARM_DESC(late_readers, "late readers (queued in blkd_tasks, not blocking the current GP)");

static unsigned int late_delay_ms = 2000;
module_param(late_delay_ms, uint, 0444);
MODULE_PARM_DESC(late_delay_ms, "delay before late readers enter the read-side section");

static unsigned int hold_ms = 70000;
module_param(hold_ms, uint, 0444);
MODULE_PARM_DESC(hold_ms, "how long readers stay in the read-side section (ms)");

static unsigned int first_cpu;
module_param(first_cpu, uint, 0444);

static unsigned int cpu_stride = 1;
module_param(cpu_stride, uint, 0444);

static unsigned int nest = 1;
module_param(nest, uint, 0444);
MODULE_PARM_DESC(nest, "rcu_read_lock() nesting depth (1..8)");

static bool expedited;
module_param(expedited, bool, 0444);

static bool blind;
module_param(blind, bool, 0444);

struct rd
{
	struct task_struct *task;
	unsigned int idx;
	unsigned int cpu;
	unsigned int delay_ms; /* 0 = early reader */
};

static struct rd *rds;
static unsigned int nr_rds;
static struct task_struct *waiter;
static atomic_t entered = ATOMIC_INIT(0);
static DECLARE_COMPLETION(all_entered);
static unsigned long end_jiffies;

static int reader_fn(void *arg)
{
	struct rd *r = arg;
	unsigned int i;

	/* 读侧之外睡眠：让本 CPU 先对当前 GP 报告静止状态；分片睡眠以便及时响应 kthread_stop() */
	while (r->delay_ms && !kthread_should_stop())
	{
		unsigned int step = min_t(unsigned int, r->delay_ms, STEP_MS);

		schedule_timeout_interruptible(msecs_to_jiffies(step));
		r->delay_ms = r->delay_ms > step ? r->delay_ms - step : 0;
	}

	for (i = 0; i < nest; i++)
		rcu_read_lock();

	/* 只有早到读者参与握手；late_delay_ms=0 时迟到读者也不能被计入 */
	if (r->idx < readers && atomic_inc_return(&entered) == readers)
		complete(&all_entered);

	/* 读侧内主动睡眠：PREEMPT_RCU 下成为 blocked reader（内核会 WARN 一次） */
	while (time_before(jiffies, end_jiffies) && !kthread_should_stop())
		schedule_timeout_interruptible(msecs_to_jiffies(STEP_MS));

	for (i = 0; i < nest; i++)
		rcu_read_unlock();
	return 0;
}

static int waiter_fn(void *arg)
{
	/* 握手已在 init 里完成（所有早到读者都已进入读侧） */
	msleep(200); /* 让读者真正睡下并入队 blkd_tasks */

	if (!blind)
		pr_info("%s grace-period wait starts\n",
				expedited ? "expedited" : "normal");
	if (expedited)
		synchronize_rcu_expedited();
	else
		synchronize_rcu();
	if (!blind)
		pr_info("grace period completed\n");
	return 0;
}

static void stop_all(void)
{
	unsigned int i;

	/* 先停读者释放读锁，GP 才能结束，waiter 才能退出 */
	for (i = 0; i < nr_rds; i++)
	{
		if (rds[i].task)
		{
			kthread_stop(rds[i].task);
			put_task_struct(rds[i].task);
		}
	}
	if (waiter)
	{
		kthread_stop(waiter);
		put_task_struct(waiter);
		waiter = NULL;
	}
	kfree(rds);
	rds = NULL;
	nr_rds = 0;
}

static int __init rcu_stall_multi_init(void)
{
	unsigned int i, total;
	char name[TASK_COMM_LEN];
	long left;
	int ret;

	/* 逐项校验，避免 readers + late_readers 无符号回绕、CPU 号计算溢出 */
	if (!readers || readers > MAX_READERS || late_readers > MAX_READERS ||
		readers + late_readers > MAX_READERS)
		return -EINVAL;
	if (!nest || nest > 8)
		return -EINVAL;
	if (first_cpu >= nr_cpu_ids || !cpu_stride || cpu_stride > nr_cpu_ids)
		return -EINVAL;
	if (hold_ms < HOLD_MS_MIN || hold_ms > HOLD_MS_MAX)
	{
		pr_err("hold_ms must be in [%u, %u]\n", HOLD_MS_MIN, HOLD_MS_MAX);
		return -EINVAL;
	}
	/* 所有读者共用同一释放时刻，迟到读者实际持锁 hold_ms - late_delay_ms */
	if (late_readers && late_delay_ms >= hold_ms)
	{
		pr_err("late_delay_ms must be smaller than hold_ms\n");
		return -EINVAL;
	}

	total = readers + late_readers;
	rds = kcalloc(total, sizeof(*rds), GFP_KERNEL);
	if (!rds)
		return -ENOMEM;
	nr_rds = total;

	atomic_set(&entered, 0);
	reinit_completion(&all_entered);
	end_jiffies = jiffies + msecs_to_jiffies(hold_ms);

	for (i = 0; i < total; i++)
	{
		struct rd *r = &rds[i];

		r->idx = i;
		r->cpu = first_cpu + i * cpu_stride;
		r->delay_ms = i < readers ? 0 : late_delay_ms;
		if (r->cpu >= nr_cpu_ids || !cpu_online(r->cpu))
		{
			pr_err("cpu %u is not online\n", r->cpu);
			ret = -EINVAL;
			goto err;
		}

		snprintf(name, sizeof(name), blind ? "bench/%u" : (r->delay_ms ? "rcu_late/%u" : "rcu_rd/%u"), i);
		r->task = kthread_create(reader_fn, r, "%s", name);
		if (IS_ERR(r->task))
		{
			ret = PTR_ERR(r->task);
			r->task = NULL;
			goto err;
		}
		get_task_struct(r->task);
		kthread_bind(r->task, r->cpu);
		wake_up_process(r->task);

		if (!blind)
			pr_info("%s reader %u pid %d bound to cpu %u\n",
					r->delay_ms ? "late" : "early", i,
					r->task->pid, r->cpu);
	}

	/*
	 * 握手：等所有早到读者进入读侧。超时说明没有读者真正阻塞，GP 会瞬间完成，
	 * 样本作废，所以直接让加载失败，而不是静默退化成"无 stall"。
	 * 可中断版本：insmod 期间 Ctrl-C 可退出。
	 */
	left = wait_for_completion_interruptible_timeout(&all_entered, 10 * HZ);
	if (left < 0)
	{
		ret = left;
		goto err;
	}
	if (left == 0)
	{
		pr_err("early readers did not all enter the read-side section\n");
		ret = -ETIMEDOUT;
		goto err;
	}

	/* create + get_task_struct + wake：线程若自行 do_exit，task_struct 也不会先被释放 */
	waiter = kthread_create(waiter_fn, NULL, blind ? "bench/gp" : "rcu_gp_waiter");
	if (IS_ERR(waiter))
	{
		ret = PTR_ERR(waiter);
		waiter = NULL;
		goto err;
	}
	get_task_struct(waiter);
	wake_up_process(waiter);
	return 0;

err:
	stop_all();
	return ret;
}

static void __exit rcu_stall_multi_exit(void)
{
	stop_all();
}

module_init(rcu_stall_multi_init);
module_exit(rcu_stall_multi_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("vmcore-analysis-agent test suite");
MODULE_DESCRIPTION("RCU stall scenarios: multiple blkd_tasks, bystanders, nesting, expedited GP");
