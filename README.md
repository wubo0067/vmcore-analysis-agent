# VMCore Analysis Agent

[简体中文](./README.zh-CN.md) | English

![VMCore Analysis Agent](./doc/vmcore-analysis-agent-logo.svg)

A vmcore analysis service built with LangGraph, MCP, and the Linux `crash` utility. This README explains its workflow, deployment, and outputs.

## What it does

The service accepts a vmcore, its matching `vmlinux`, `vmcore-dmesg.txt`, and optional module debug symbols. It runs an agent loop that invokes `crash` commands and produces a Markdown analysis report. Treat the result as diagnostic assistance: verify it against the kernel version, debug symbols, and incident context.

Key capabilities:

- Collects crash basics first (including loaded kernel modules via `mod`), then selects diagnostic actions from the current analysis state.
- Calls `crash` and related tools through MCP with action guards and command deduplication; strictly enforces `run_script` syntax (executing pure crash commands, rejecting shell control flow, and guiding loop unrolling and multi-command batch forensics).
- Automatically detects and provides actionable hints when module-private struct references miss per-session `mod -s <module>` symbol loading.
- Fast structure definition lookup (`find_struct`), disassembly line mapping, and patch verification via kernel source trees.
- Tracks hypotheses and verification gates. Gate closure is evaluated by the executor against tool evidence rather than accepted from the model directly.
- Bounds gate evidence by category with pinned critical target addresses and slims historical message payloads, curbing token and memory bloat during long-running analyses.
- Runs `crash` via a persistent PTY session pool engine owned by a cross-process shared daemon (`daemon` mode), eliminating per-step cold starts, deduplicating `mod -s` module loads, recovering timed-out commands via SIGINT, and supporting multi-client concurrency with global LRU/TTL memory bounds.
- Ships a deterministic lock/hang analyzer: it decodes mutex/rwsem owner pointers, builds a Wait-For Graph to detect deadlock cycles and root blockers, and aggregates per-CPU spinlock contention, softirq/watchdog, and RCU stall state without flooding context with raw `bt -a` output.
- Shadow-retrieves similar historical cases from a local case store (`src/case_memory/`) and records the match quality for observability; disabled by default and, when enabled, never changes the prompt sent to the model (see "Case memory (shadow mode)" below).
- Provides synchronous and SSE streaming APIs; a separate Gate audit file can accompany the report.

## How it works

![Analysis workflow](./doc/workflow-en.svg)

An analysis follows these steps:

1. FastAPI validates the supplied paths and creates the initial agent state.
2. LangGraph runs initial `crash` commands to collect system, taint, and backtrace information.
3. The LLM selects the next diagnostic step or tool call; `action_guard` and the executor constrain and run tool actions.
4. The evidence evaluator extracts facts from tool output and updates gates. The analysis cannot be marked conclusive while required gates have not reached `closed` or `n/a`.
5. The service returns the analysis. The client saves a Markdown report by default and, when Gate data is present, a companion `.audit.md` file.

### Core directories

| Path | Responsibility |
|---|---|
| [`main.py`](./main.py) | FastAPI service, analysis APIs, and lifecycle initialization |
| [`client/`](./client/) | HTTP/SSE client and CLI entry point |
| [`src/react/`](./src/react/) | LangGraph nodes, routing, state, prompts, evidence evaluation, and report generation |
| [`src/llm/`](./src/llm/) | LLM client creation |
| [`src/mcp_tools/`](./src/mcp_tools/) | MCP tool registration plus crash, source-patch, stack-canary, and lock/hang tools |
| [`tests/`](./tests/) | Unit and integration tests (including `test_lock_hang_analyzer.py`, `test_lock_hang_client.py`, and `test_crash_session_pool.py`) |
| [`doc/`](./doc/) | Architecture flow diagrams and project documentation |
| [`reports/`](./reports/) | Local report output directory |

## Prerequisites

Run the service on a Linux host that can access the vmcore files. Prepare:

- Python 3.11 or later and [`uv`](https://docs.astral.sh/uv/).
- The Linux `crash` utility and the `vmlinux` debug symbols matching the vmcore's kernel.
- The corresponding `vmcore-dmesg.txt`.
- Optional debug symbols (`.ko`) for third-party kernel modules under investigation.
- An accessible OpenAI-compatible model service and API key.

The repository's mpykdump installer targets x86_64 and includes extensions for crash 8.0 and 9.0. For other crash versions, provide a compatible extension yourself.

## Quick start

Commands below use a Linux shell.

### 1. Install dependencies

From the repository root:

```bash
uv sync
```

To install the bundled mpykdump extension, run this from the repository root. The script writes to the system crash extension directory and may require `sudo`:

```bash
bash tools/install_mpykdump.sh
```

### 2. Configure the model

Copy the template:

```bash
cp .env.example .env
```

Edit `.env` with valid model credentials and endpoint details:

```dotenv
REASONING_API_KEY=replace-with-your-api-key
REASONING_BASE_URL=https://token-plan.cn-beijing.maas.aliyuncs.com/compatible-mode/v1
REASONING_MODEL=deepseek-v4.1-flash-1017
REASONING_PARAM_PROFILE=deepseek

REASONING_THINKING=enabled
REASONING_EFFORT=max
REASONING_TEMPERATURE=0.1
REASONING_CONTEXT_WINDOW=524288
REASONING_MAX_OUTPUT_TOKENS=48000
REASONING_MIN_THINKING_OUTPUT_TOKENS=40960
REASONING_HISTORY_KEEP=2
LANGSMITH_TRACING=false

# Length-failure circuit breaker and degraded budget
REASONING_LENGTH_FAILURE_THRESHOLD=2
REASONING_DEGRADED_MAX_OUTPUT_TOKENS=16000
REASONING_DEGRADED_REASONING_EFFORT=low
REASONING_DEGRADED_THINKING=false

# Optional: kernel source tree used for source-level verification.
# KERNEL_SOURCE_ROOT=/data/kernel-src/4.18.0-305.130.1.el8_4.x86_64
KERNEL_SOURCE_ROOT=

# Persistent crash session pool & shared daemon
CRASH_EXECUTION_MODE=daemon
CRASH_DAEMON_ENDPOINT=unix:///tmp/vmcore_crashd.sock
CRASH_POOL_MAX_SESSIONS=4
CRASH_POOL_SLOTS_PER_VMCORE=1
CRASH_POOL_IDLE_TTL_SEC=900
CRASH_COMMAND_TIMEOUT_SEC=180
CRASH_STARTUP_TIMEOUT_SEC=120
CRASH_MCP_MAX_CONCURRENCY=8
```

| Variable | Required | Description |
|---|---:|---|
| `REASONING_API_KEY` | Yes | API key for the model service |
| `REASONING_BASE_URL` | Yes | OpenAI-compatible model API endpoint |
| `REASONING_MODEL` | Yes | Model name used by the service |
| `REASONING_PARAM_PROFILE` | No | Gateway parameter profile: `deepseek` (default; uses `ChatDeepSeek` and sends the `thinking` extension field) or `openai` (for gateways that strictly validate `/v1/chat/completions`, uses `ChatOpenAI` and omits `thinking`) |
| `REASONING_THINKING` | No | `enabled` or `disabled`; defaults to `disabled` |
| `REASONING_EFFORT` | No | Reasoning effort (`minimal`, `low`, `medium`, `high`, or `max` under `deepseek`; `minimal`, `low`, `medium`, `high`, or `xhigh` under `openai`); defaults to `max` |
| `REASONING_TEMPERATURE` | No | Sampling temperature; defaults to `0.1` |
| `REASONING_CONTEXT_WINDOW` | No | Context budget; defaults to `524288`. Set it according to the provider's actual limits. |
| `REASONING_MAX_OUTPUT_TOKENS` | No | Maximum completion budget; defaults to `48000` |
| `REASONING_MIN_THINKING_OUTPUT_TOKENS` | No | Minimum remaining output budget for thinking mode; defaults to `40960` |
| `REASONING_HISTORY_KEEP` | No | Number of reasoning history items to keep during compression; defaults to `2` |
| `REASONING_LENGTH_FAILURE_THRESHOLD` | No | Consecutive length failure (max_tokens) threshold before switching to degraded budget in a single run; defaults to `2` (`0` disables circuit breaker) |
| `REASONING_DEGRADED_MAX_OUTPUT_TOKENS` | No | Maximum completion budget under degraded mode; defaults to `16000` |
| `REASONING_DEGRADED_REASONING_EFFORT` | No | Reasoning effort under degraded mode; defaults to `low` |
| `REASONING_DEGRADED_THINKING` | No | Whether thinking is enabled under degraded mode; defaults to `false` |
| `KERNEL_SOURCE_ROOT` | No | Kernel source tree matching the analysed dump (or a directory of per-version trees). Used only when a request does not carry `kernel_source_root`. Enables `read_source` / `list_writers` / `git_history` / `find_struct`; when empty, the agent reports that source could not be verified instead of quoting kernel code from memory |
| `LANGSMITH_TRACING` | No | Enable LangSmith tracing; defaults to `false` |
| `CRASH_EXECUTION_MODE` | No | Crash execution backend: `daemon` (default, cross-process shared daemon; shared persistent crash across rounds/MCP servers) or `oneshot` (legacy one-shot subprocess fallback); the old `pool` value is removed and maps to `daemon` |
| `CRASH_DAEMON_ENDPOINT` | No | Local endpoint for `daemon` mode: `unix:///tmp/vmcore_crashd.sock` (default; socket permissions enforced to `0600`) or `http://127.0.0.1:8765` (trusted single-tenant hosts only); unreachable daemon fails fast with a startup hint |
| `CRASH_POOL_MAX_SESSIONS` | No | Global cap on resident `crash` processes (evicts least-recently-used idle slots when exceeded); defaults to `4`; read by the daemon process |
| `CRASH_POOL_SLOTS_PER_VMCORE` | No | Concurrent resident `crash` slots allowed per `(vmcore, vmlinux)` pair; defaults to `1` |
| `CRASH_POOL_IDLE_TTL_SEC` | No | Idle timeout in seconds before the background reaper closes a resident session; defaults to `900` |
| `CRASH_COMMAND_TIMEOUT_SEC` | No | Per-command timeout in seconds (attempts 3s `SIGINT` recovery before killing and respawning); defaults to `180` |
| `CRASH_STARTUP_TIMEOUT_SEC` | No | Cold-start timeout in seconds for initial symbol loading; defaults to `120` |
| `CRASH_MCP_MAX_CONCURRENCY` | No | Per-event-loop concurrency limit in `crash` MCP server (`asyncio.to_thread`); defaults to `8` (tune down in `daemon` mode to align with `CRASH_POOL_MAX_SESSIONS`) |
| `CRASH_MCP_TRANSPORT` / `CRASH_MCP_URL` | No | Optional persistent HTTP MCP server/client mode (`streamable-http`); defaults to `stdio` when unset |
| `VMCORE_CASE_MEMORY_MODE` | No | Case memory shadow retrieval: `off` (default, zero cost), `shadow` (retrieve and record `shadow_case_hits` for observability only, never injected into the prompt), or `inject` (reserved for a future phase); any unrecognized value falls back to `off` |
| `VMCORE_CASE_STORE_DIR` | No | Directory the case store is loaded from at startup; defaults to `cases`, resolved relative to the process working directory (i.e. the repository root when started from there) |
| `VMCORE_CASE_HMAC_SALT` | No | Salt used to HMAC out-of-tree module names before matching. If unset, the OOT-module scoring dimension is silently skipped and the skip is counted in `case_retrieval_errors` (fail-open; does not block the rest of case memory) |

The length-failure circuit breaker is configurable: `REASONING_LENGTH_FAILURE_THRESHOLD` (default `2`; `0` disables it), `REASONING_DEGRADED_MAX_OUTPUT_TOKENS` (default `16000`), `REASONING_DEGRADED_REASONING_EFFORT` (default `low`) and `REASONING_DEGRADED_THINKING` (default `false`). Once the threshold is reached, later calls in the same run use the degraded budget, so an output rejected for length is not retried at full cost.

Process environment variables take precedence over `.env`. The service fails during startup if a required model variable is missing or a setting is invalid. Do not commit `.env` files containing real credentials. MCP tools are discovered by the code; MCP server paths do not need to be added to `.env`.

### 3. Start the service

From the repository root, use `vmcore_agent.bash` to start and manage the service (under the default `CRASH_EXECUTION_MODE=daemon`, it automatically starts and health-checks `crash-daemon` before launching the agent on `0.0.0.0:8000`):

```bash
# Background mode (recommended): starts crash-daemon (if daemon mode) + agent
bash vmcore_agent.bash start

# Or foreground mode: auto-starts/reuses crash-daemon and runs agent in the foreground
bash vmcore_agent.bash run

# Common lifecycle operations
bash vmcore_agent.bash status   # check PIDs and log paths
bash vmcore_agent.bash health   # check crash-daemon session pool health
bash vmcore_agent.bash logs     # tail agent + daemon logs (Ctrl-C only exits log view)
bash vmcore_agent.bash restart  # stop and restart (use after editing .env or updating code)
bash vmcore_agent.bash stop     # gracefully stop agent and crash-daemon
```

- Health check: <http://localhost:8000/health>
- API documentation: <http://localhost:8000/docs>
- Metrics: <http://localhost:8000/metrics>

The API currently has no built-in authentication. Restrict network access in production or put it behind a protected reverse proxy/API gateway.

### 4. Run an analysis

The client must be able to reach the service, and paths in the request must be **accessible on the server host** (the client does not upload vmcore files).

```bash
cd client
uv run main.py --health --url http://localhost:8000

uv run main.py --url http://192.168.2.130:8000 --stream \
  --vmcore-path /var/crash/127.0.0.1-2026-11-24-12:01:20/vmcore \
  --vmlinux-path /usr/lib/debug/lib/modules/5.14.0-362.24.1.el9_3.x86_64/vmlinux \
  --vmcore-dmesg-path /var/crash/127.0.0.1-2026-11-24-12:01:20/vmcore-dmesg.txt \
  --debug-symbols /home/calmwu/Program/vmcore-analysis-agent/simulate-crash/rcu_stall/rcu_stall_mod.ko \
  --kernel-source-root /root/kernel-sources/9/5.14.0-362.24.1.el9_3/BUILD/kernel-5.14.0-362.24.1.el9_3/linux-5.14.0-362.24.1.el9.x86_64
```

`--kernel-source-root` is optional; step 5 shows how to prepare the source directory it points at.

Common CLI options:

| Option | Description |
|---|---|
| `--url` | API service URL; defaults to `http://localhost:8000` |
| `--health` | Only check service health |
| `--stream` | Use the SSE endpoint; without it, use the synchronous endpoint |
| `--vmcore-path` | Path to the vmcore |
| `--vmlinux-path` | Path to the matching `vmlinux` |
| `--vmcore-dmesg-path` | Path to `vmcore-dmesg.txt` |
| `--debug-symbols` | Optional module debug-symbol paths; accepts multiple paths |
| `--kernel-source-root` | Kernel source tree visible on the server, normally the directory produced by `rpmbuild -bp kernel.spec` (containing `Makefile` plus `kernel/` or `include/linux/`). Overrides `KERNEL_SOURCE_ROOT`; when empty, the deployment default is used |
| `--timeout` | Request timeout in seconds; defaults to `600` |
| `--output-dir` | Report directory; defaults to `../reports` relative to the current `client` directory |
| `--no-save` | Do not save report files |

### 5. Prepare the kernel source (optional, enables source-level verification)

With a matching source tree, the agent can read the exact code behind a `file:line` returned by `dis -s`, look up struct definitions by type name (`find_struct`, eliminating back-and-forth grep and read cycles to inspect member declarations), enumerate the code paths that can write a field, and check whether this tree already carries a fix. Without it, the agent states that the source could not be verified instead of quoting kernel code from memory.

Prepare the tree **on the server host** with [`tools/get-kernel-source.sh`](tools/get-kernel-source.sh):

```bash
# 1) from a source RPM that is already on disk
SRC=$(bash tools/get-kernel-source.sh -s /home/user/Downloads/kernel-4.18.0-553.22.1.el8_10.src.rpm)

# 2) or download the source RPM for a kernel version (needs source repositories)
SRC=$(bash tools/get-kernel-source.sh 5.14.0-362.24.1.el9_3)

# 3) or only locate a tree that was prepared earlier
SRC=$(SKIP_PREPARE=1 bash tools/get-kernel-source.sh 5.14.0-362.24.1.el9_3)
```

The script enables the matching source repository, installs the SRPM into an isolated `_topdir`, runs `rpmbuild -bp`, and prints **only** the prepared directory on stdout (all logs go to stderr), so `SRC=$(...)` is safe to script. RHEL 7/8/9/10 are supported. Workspace layout:

```text
${SOURCE_ROOT:-/root/kernel-sources}/<rhel-major>/<kernel-version>/BUILD/kernel-<ver>/linux-<ver>.<arch>/
```

Options: `SOURCE_ROOT=/var/lib/kernel-sources` relocates the workspace, `SKIP_PREPARE=1` reuses an existing tree, `--uninstall` removes one.

Requirements and caveats:

- Run the script as root, or as a user allowed to enable repositories and install RPMs.
- The **server process** must be able to read the tree. `/root/kernel-sources` is readable by root only; if the service runs as an unprivileged user, prepare under a shared path such as `SOURCE_ROOT=/var/lib/kernel-sources` and grant read access.
- `rpmbuild` names the tree with the **host's** `%{?dist}`, so an el8 SRPM prepared on an el9 host yields a `linux-...el9...` directory. The agent tolerates that as long as the upstream kernel version matches, and records a `note` in the tool output.

Pass the printed directory to the client:

```bash
uv run main.py --url http://localhost:8000 --stream \
  ... \
  --kernel-source-root "$SRC"
```

Precedence: the request field `kernel_source_root` (`--kernel-source-root`) wins; otherwise the deployment default `KERNEL_SOURCE_ROOT` is used. When neither is set, source-level verification stays disabled and the agent must say so explicitly.

Version safety: the agent compares the tree version with the kernel reported by `sys`. A different kernel release is rejected, so code from the wrong tree is never read; a difference limited to the `el` dist tag or the architecture suffix is accepted with a note.

## API and outputs

### API endpoints

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/health` | Return service, LLM, and tool initialization status |
| `POST` | `/analyze` | Run an analysis synchronously |
| `POST` | `/analyze/stream` | Return progress and results as Server-Sent Events |

Both analysis endpoints use the same JSON request fields:

```json
{
  "vmcore_path": "/data/case/vmcore",
  "vmlinux_path": "/data/case/vmlinux",
  "vmcore_dmesg_path": "/data/case/vmcore-dmesg.txt",
  "debug_symbol_paths": ["/data/case/driver.ko"],
  "kernel_source_root": "/root/kernel-sources/8/4.18.0-553.22.1.el8_10/BUILD/kernel-4.18.0-553.22.1.el8_10/linux-4.18.0-553.22.1.el8_10.x86_64"
}
```

The first three fields are required; `debug_symbol_paths` is optional and may be an empty array. `kernel_source_root` is optional and falls back to the server-side `KERNEL_SOURCE_ROOT`. Paths are checked by the server. The synchronous response includes `success`, `task_id`, `agent_answer`, and `token_usage`, with optional `error` and `audit_report` fields. The streaming endpoint sends progress over SSE; its completion event includes the analysis and audit content.

### Report files

The service currently generates reports in English by default. The client saves the Markdown analysis report by default. If Gate data is present, it also saves a sibling `.audit.md` file. `--no-save` skips both files. The audit file records gate states, evidence, and state transitions for traceability; for ordinary reading, start with the verification summary in the main report.

## Crash classification and verification gates

`CrashSignatureClass` describes an initial classification from the crash context and is used to select a diagnostic path. `RootCauseClass` describes the root-cause category determined after investigation. They represent different levels of classification.

A Gate is a verification checkpoint in the analysis state machine. The executor evaluates gate closure against structured evidence from tool output; a gate status returned by the model is only advisory. The analysis is not marked conclusive until all gates required for the current signature reach a terminal state.

| State | Meaning |
|---|---|
| `open` | Verification is incomplete |
| `blocked` | A prerequisite gate is not satisfied |
| `closed` | The required evidence criteria have been met |
| `n/a` | Confirmed not applicable, with a reason |

Examples:

- `register_provenance`: trace a faulting register value to its instruction, object, or field source.
- `object_lifetime`: assess the current state of an object or memory slot in the dump. For example, `[ALLOCATED]` from `kmem -S` only describes the slot at dump time; it does not rule out an earlier free and reuse.
- `local_corruption_exclusion`: use disassembly and memory observations to check whether local code could have written the unexpected value.

The required gates and completion criteria are defined in [`schema.py`](./src/react/schema.py) and [`evidence.py`](./src/react/evidence.py).

### Long-run analysis and evidence bounding

In long-running and complex vmcore analyses, commands such as `kmem`, `rd`, and `dis` can generate hundreds to thousands of structured facts. To prevent context window exhaustion and message history serialization bloat, the agent employs several evidence controls:

- **Categorized gate evidence bounding**: Evidence in the presentation layer (`gate.evidence`) is grouped by fact prefix and capped at 8 facts per category by default. Excess facts are idempotently summarized into `<category>: ... (+N more)`, and audit reports explicitly indicate when a truncated view is rendered.
- **Critical target address pinning**: Hexadecimal target addresses from `current_evidence_goal` and `current_action_intent.target_object` (including `object_lifetime` closure intersection addresses) are pinned, preventing critical evidence from being squeezed out by lexicographical sorting.
- **Slimmed historical message payloads**: Gate structures serialized into `AIMessage` history retain only `required_for`, `status`, and `closure_basis`, stripping raw evidence text and completion criteria to eliminate MB-level per-step serialization and parsing overhead.
- **Preserved closure fidelity**: Full facts are always preserved in the state's `evidence_facts` collection, ensuring gate closure evaluation remains completely accurate.

## Deterministic lock/hang analysis (`lock_hang` package)

[`src/mcp_tools/lock_hang/`](./src/mcp_tools/lock_hang/) is a self-contained MCP provider, auto-discovered by the directory convention in [`registry.py`](./src/mcp_tools/registry.py) — no registry edits required. It collapses the "dump `bt -a` / `ps -m` / `runq` for every CPU" step into structured JSON, shrinking context usage and removing the model's hand-interpretation of stack frames.

### Two tools

| Tool | Use when | Command arguments |
|---|---|---|
| `analyze_lock_wait_graph` | hung_task, AB-BA deadlock, multiple `UN`-state tasks, `blocked for more than N seconds` | `[--pids <pid1,pid2,...>] [--top <int>] [--max-depth <int>] [--lock-addr <hex>] [--lock-type <mutex\|rwsem>]` |
| `analyze_cpu_lockup_rcu` | soft/hard lockup, spinlock storm, RCU stall | `[--cpus <cpu1,cpu2,...>] [--include-idle]` |

Both accept an empty string. In that case the former targets the 12 longest-blocked `UN` tasks from `ps -m` (`--top` defaults to 12) and the latter analyzes every non-idle CPU.

### What `analyze_lock_wait_graph` does

1. Runs a single `ps -m` to fetch the task table (skipped when `--pids` is given);
2. Batches all target `bt -f` into one `run_crash_script` call, avoiding a crash process per task;
3. Decodes kernel lock structures in Python — the low 3 bits of `mutex.owner` and `rw_semaphore.owner` are flags (`MUTEX_FLAG_WAITERS/HANDOFF/PICKUP`, `RWSEM_READER_OWNED/RD_NONSPINNABLE/WR_NONSPINNABLE`) under mask `0x7`, and only the masked value is the `task_struct` address;
4. Builds the Wait-For Graph, runs DFS to detect deadlock cycles, and separately ranks root blockers by blocked-task count;
5. Walks further down the owner chain (`--max-depth`, default 6) until it hits a cycle or reaches an owner that is not itself waiting.

Output includes `status` (`deadlock_detected` / `wait_graph_built` / `no_uninterruptible_tasks`), `wait_category_counts`, `deadlock_cycles`, `root_blockers`, `wait_edges`, `non_sleep_lock_or_unresolved_tasks`, and `recommended_next_commands`.

Stack classification scans in a fixed priority order (`_CLASSIFY_PRIORITY`): `mutex` → `rwsem` → `spinlock` → `io_wait` → `irq_softirq`. The priority is load-bearing: in real stacks, hardware-interrupt entry frames such as `asm_common_interrupt` sit **above** spinlock frames, so a frame-order-first match would swallow genuine lock waits.

### What `analyze_cpu_lockup_rcu` does

One script runs `bt -a` (or `bt -c <cpus>`), then `runq`, then `p rcu_state`, split by two markers. It then:

- Classifies each CPU's `wait_category` and collects `spinlock_contenders`;
- Decides idleness as: one of `_IDLE_FUNCS` within the top 6 frames **and** no spinlock or softirq/watchdog primitive within the top 8 — seeing `do_idle`/`cpu_idle` alone is not enough;
- Excludes hardware-interrupt entry frames (`asm_common_interrupt`, `common_interrupt`, `irq_exit`, `nmi_handle`) from `wait_category`, otherwise an idle CPU parked in an interrupt would be misreported as a softirq hang;
- Routes softirq/stall primitives (`__do_softirq`, `do_softirq`, `watchdog_timer_fn`, `watchdog_overflow_callback`, `rcu_dump_cpu_stacks`) into `irq_or_softirq_cpus`, and records non-idle CPUs sitting in hardware-interrupt entry frames separately for fallback recommendations;
- Marks `suspected` (output key `active_or_suspected_cpus`) only on concrete anomaly indicators: a spinlock wait, a watchdog/RCU-stall dump, `runq` backlog ≥ 4, or a non-idle CPU in spinlock/softirq context.

Output fields: `total_cpus_parsed`, `idle_cpu_count`, `spinlock_contender_count`, `spinlock_contenders`, `irq_or_softirq_cpus`, `active_or_suspected_cpus`, `rcu_state_summary`, `recommended_next_commands`.

> Note: `irq_or_softirq_cpus` now covers **soft** IRQ and stall-detection primitives only, not hardware interrupts. The field name is retained for compatibility with existing consumers.

### Suggested usage order

The lock/hang fast path is **enabled**. The prompt steers the model to call the analyzers before dumping `bt -a` / `foreach UN bt`, at three layers (details in [`INTEGRATION.md`](./INTEGRATION.md)):

- **layer0 (every turn)**: section `3.7a Deterministic Lock / Hang Analyzers` lists both analyzers with their syntax and ranks them ahead of the manual commands in 3.5 and the extension commands in 3.8 such as `hanginfo`; fall back only when an analyzer is unavailable or returns nothing.
- **Playbooks (once the signature is set)**: the `hung_task` playbook requires `analyze_lock_wait_graph` first; the shared `soft_lockup` / `hard_lockup` playbook requires `analyze_cpu_lockup_rcu` first; the `rcu_stall` playbook already required `analyze_cpu_lockup_rcu` first.
- **SOP fallback (first-turn triage only)**: while the signature is unclassified (`None` / empty / `unknown`) and the full initial context contains a strong signal such as `blocked for more than`, `soft lockup`, `hard lockup`, `detected stalls on cpus` or `self-detected stall`, the `lock_hang_fast_path` fragment is injected; it drops out once the signature is classified.

Recommended order:

1. Call `analyze_lock_wait_graph` (wait relationships) or `analyze_cpu_lockup_rcu` (CPU side) first to obtain the structured graph/summary;
2. Then run targeted `bt -f <task_addr>`, `bt -c <cpu>`, `struct`, or `dis -rl` against deadlock cycle members or the root-blocking CPU;
3. To confirm one specific lock address in isolation, use `--lock-addr <hex>` to enter the single-lock owner-tracing branch (`--lock-type` defaults to `mutex` when omitted; pass `rwsem` explicitly for read/write semaphores).

## Persistent crash session pool and shared daemon

[`src/mcp_tools/crash/`](./src/mcp_tools/crash/) provides a persistent PTY session pool (`session_pool.py`) and an optional cross-process daemon (`daemon.py`), keeping the `run_crash_command` / `run_crash_script` signatures unchanged so `crash`, `stack_canary`, `lock_hang`, and `scsishow` all benefit transparently.

### Execution modes

| Mode | How it runs | Best for |
|---|---|---|
| `daemon` (default) | A single `python -m src.mcp_tools.crash.daemon` process owns the global `CrashSessionPool`; all MCP servers (`crash`, `stack_canary`, `lock_hang`) and concurrent workers share it over Unix Domain Socket (`0600`) or HTTP | Multi-client production services and multi-MCP workloads (1x memory, single cold start per vmcore) |
| `oneshot` | Legacy one-shot `subprocess.Popen` per command | Emergency rollback or non-POSIX development/CI hosts |

> The old `pool` value has been removed: under the stdio architecture each MCP subprocess is started and stopped per `async with session()` turn, so an in-process pool cannot survive across ReAct rounds (only `daemon` achieves "one cold start per analysis"). Explicitly setting `pool` falls back to `daemon`; the `CrashSessionPool` class remains, used only as the daemon process's core engine. When the daemon is unreachable, tool calls fail fast with a startup hint — there is no in-process pool fallback.

### Starting the shared daemon (required for daemon mode)

`daemon` is the default execution mode — **complete this section before starting the agent service** (keep `CRASH_EXECUTION_MODE=daemon` in `.env` and leave `CRASH_MCP_URL` empty for stdio). If the daemon is not running, crash tool calls fail fast with a startup hint (no silent fallback to an in-process pool, preventing split pools and doubled memory).

```bash
# 1) Start the shared crash session daemon (or start both daemon and agent together)
#    (Unix socket permissions locked to 0600; safe to re-run; for TCP, first
#     export CRASH_DAEMON_ENDPOINT=http://127.0.0.1:8765)
bash vmcore_agent.bash start daemon   # or: bash vmcore_agent.bash start

# Inspect the process, pool health, and daemon logs
bash vmcore_agent.bash status        # PID / endpoint / running state
bash vmcore_agent.bash health        # /health: sessions, VmRSS, hits/evictions
bash vmcore_agent.bash logs daemon   # tail -f the log (Ctrl-C leaves the daemon running)

# Verify the fix is active — startup log should show:
#   [crash spawner] resident spawner thread started (tid=...)
# After an analysis run, health should show restart_count == 0 (crash no longer exits)
bash vmcore_agent.bash logs daemon | grep "crash spawner"
```

| Script subcommand | Description |
|---|---|
| `start [all\|daemon\|agent]` | Background start (`setsid` + PID-file duplicate guard; prints the last 50 log lines on failure) |
| `stop [all\|daemon\|agent]` | Graceful `SIGTERM` shutdown (waits up to 30s before `SIGKILL`); stops agent then crash-daemon |
| `restart [all\|daemon\|agent]` | `stop` + `start`; closes and recreates crash sessions (use after code updates) |
| `run [agent\|daemon]` | Foreground mode (default `agent` auto-starts/reuses daemon; `daemon` for systemd or debugging) |
| `status` / `health` / `logs [agent\|daemon\|all]` | Process state / pool health / log tailing |

Optional script environment variables: `CRASH_DAEMON_ENDPOINT` (default `unix:///tmp/vmcore_crashd.sock`, also `http://127.0.0.1:8765`), `VMCORE_RUN_DIR` (PID dir, default `logs/`), `CRASH_DAEMON_LOG_FILE` (default `logs/crash-daemon.log`), `VMCORE_STOP_TIMEOUT` (default 30s).

```bash
# Foreground startup without the helper script
uv run python -m src.mcp_tools.crash.daemon --endpoint unix:///tmp/vmcore_crashd.sock
```

```bash
# Standard flow after a code update (restart the daemon to pick up new code)
bash vmcore_agent.bash restart daemon
bash vmcore_agent.bash health   # confirm the pool is healthy

# 3) Optional: run the crash MCP server as a persistent streamable-http service
CRASH_MCP_TRANSPORT=streamable-http CRASH_MCP_HOST=127.0.0.1 CRASH_MCP_PORT=8766 \
  uv run python -m src.mcp_tools.crash.server
```

Daemon endpoints: `GET /health` (active sessions, `VmRSS`, hits/misses/evictions), `POST /execute`, and `POST /evict` (alias `DELETE /sessions`) to release a vmcore's idle sessions immediately.

### Key engineering safeguards

- **Sentinel framing & echo suppression**: Disables slave PTY `ECHO`, consumes the startup banner once during handshake, and frames every command with `!echo __CRASH_DONE_<uuid>__` plus the trailing `crash> ` prompt - eliminating banner-filter false drops and fake-prompt desyncs.
- **Idempotent `mod -s` caching**: Normalizes bare/`auto`/explicit paths and checks errors per module line so failed loads never poison the cache, while already-loaded modules are skipped automatically.
- **Two-stage timeout recovery**: Sends `SIGINT` to the `crash` process group within a strict 3s budget to preserve loaded symbols; only kills and respawns (with `exit_code` diagnostics and cleared module cache) if recovery fails.
- **Concurrency & OOM control**: Different vmcores run in parallel; `server.py` offloads blocking calls via `asyncio.to_thread` with loop-scoped `WeakKeyDictionary` semaphores; global LRU eviction (by `last_used_at`) and a background idle-TTL reaper bound host memory.

## Crash reproduction scenarios (`simulate-crash/`)

`simulate-crash/` contains kernel modules that **deliberately create crash scenes**, producing reproducible vmcores for testing and demonstrating the agent's analysis playbooks. Use them only on test machines or VMs. Each directory has its own README covering build, trigger and analysis steps.

| Directory | Module | Scenario | Main parameters | Expected `signature_class` |
|---|---|---|---|---|
| [`soft_lockup/`](./simulate-crash/soft_lockup/) | `soft_lockup_module.ko` | Four CPU lockup modes selected by `mode`: `busy` (busy-wait with preemption off), `spinlock` (hold a lock while another CPU contends for it), `softirq` (busy-wait in a timer softirq), `irqoff` (busy-wait with interrupts off; requires `allow_irqoff=1`) | `mode`, `cpu_number`, `contender_cpu`, `enable_soft_lockup` (switchable at runtime) | `soft_lockup`; `hard_lockup` for `irqoff` |
| [`rcu_stall/`](./simulate-crash/rcu_stall/) | `rcu_stall_mod.ko` | A reader thread sleeps for a long time inside `rcu_read_lock()` while a grace-period waiter blocks, producing an RCU stall | `stall_duration_ms` | `rcu_stall` |
| [`rcu_stall_multi/`](./simulate-crash/rcu_stall_multi/) | `rcu_stall_multi.ko` | Multi-scenario PREEMPT_RCU stall: multiple blocked readers in `blkd_tasks`, late "bystander" readers that queue but don't block the current GP, cross-`rcu_node` CPU placement, read-side nesting, expedited GP, and a blind mode with neutralized thread names | `readers`, `late_readers`, `late_delay_ms`, `hold_ms`, `first_cpu`, `cpu_stride`, `nest`, `expedited`, `blind` | `rcu_stall` |
| [`dma_memory_corruption/`](./simulate-crash/dma_memory_corruption/) | `dma_memory_corruption_mod.ko` | Simulates a DMA overrun that overwrites a function pointer in an object on the adjacent page; optionally also corrupts that page's `struct page` and crashes in the free path | `enable_dma_corruption`, `corrupt_page_struct`, `corruption_len`, `start_delay_ms` | Pointer-corruption class for the function-pointer mode; the `struct page` mode usually crashes in the page-free path |

Conventions:

- **Build flags**: all four Makefiles use `ccflags-y := -g` and build at the kernel's default `-O2`; **`-O0` / `-Og` are no longer used** (the kernel only supports `-O2` / `-Os`). Functions that must keep their own stack frame are marked `noinline` in the source. Do not strip the `.ko`; pass it to the agent with `--debug-symbols`.
- **Version match**: after building, run `make vermagic` to confirm the `.ko` matches the test machine's kernel (the example environment is `5.14.0-362.24.1.el9_3.x86_64`).
- **Baseline change**: with `-O2`, instruction offsets and register allocation differ from earlier builds. Reports in `reports/` produced with the old `.ko` files cannot be compared directly; regenerate the vmcores.
- **Triggering a panic**: soft lockup needs `kernel.softlockup_panic=1`, hard lockup needs `kernel.nmi_watchdog=1` and `kernel.hardlockup_panic=1`, RCU stall needs `kernel.panic_on_rcu_stall=1`, and kdump must be working. See each directory's README for details.

## Case memory (shadow mode)

[`src/case_memory/`](./src/case_memory/) is a self-contained package with zero reverse dependency on `src/react/*` — it imports nothing from the agent graph, and the graph only calls into it through a narrow entry surface (`InMemoryCaseStore.from_directory`, `retrieve_case_hints`). It implements the first phase of a longer-term case-memory roadmap: retrieving similar historical cases and recording the match quality for later analysis, without ever changing what the model sees.

- **What it does today**: once the crash signature is classified, the agent builds a `CaseFingerprint` from the Step 0 context — RIP symbol/offset, primary stack frames, stall mode, dmesg signals, and out-of-tree module names (HMAC'd, and split into *implicated* vs. *loaded*) — and scores it against the cases loaded from [`cases/`](./cases/) under the current `signature_family`. Hits above the threshold are written to `shadow_case_hits` in the analysis state with a per-dimension score breakdown, purely for observability. **The prompt sent to the model is byte-identical whether this is enabled or not.**
- **Enabling it**: set `VMCORE_CASE_MEMORY_MODE=shadow` in `.env` (default `off` skips all of this at zero cost). There is no model-visible behavior change in `shadow` mode besides the extra state field; it exists to validate retrieval quality before any future phase injects hints into the prompt.
- **Case records**: the retrieval index only loads records with `status="approved"`, `verification_level` in `{"confirmed_by_fix", "expert_reviewed"}`, and `origin="real"`; everything else is skipped. A malformed case file is skipped individually (fail-open) rather than aborting the whole load.
- **Privacy**: out-of-tree module names are HMAC'd (`compute_module_hmac`) before being used for matching; Windows/POSIX home paths and the local hostname are redacted from `step_trace` before it reaches `.audit.json`.
- Core files: `schema.py` (fingerprint/case/hint Pydantic models, the signature-to-family map, naming regexes), `store.py` (`InMemoryCaseStore`, content-hashed `case_store_version`), `retriever.py` (stopword-filtered frame extraction, stall-mode/dmesg-signal regexes, the weighted scoring functions).

## Project layout

```text
vmcore-analysis-agent/            # Repository root
├── README.md
├── README.zh-CN.md
├── main.py                   # FastAPI entry point
├── vmcore_agent.bash         # Unified start/stop/status/health/logs script (agent + crash-daemon)
├── client/                   # CLI and HTTP/SSE client
├── src/
│   ├── llm/                  # Model initialization
│   ├── react/                # Agent graph, prompts, state, evidence, reports
│   ├── mcp_tools/            # MCP tools
│   ├── case_memory/          # Shadow case-memory retrieval (schema/store/retriever); zero dependency on react/*
│   └── utils/                # Settings and logging
├── tests/                    # Tests
├── tools/                    # Operations and debug helper scripts
├── doc/                      # Flow diagrams and documentation
├── cases/                    # Case memory seed data (only patterns.yaml so far; approved case JSON files go in cases/store/)
├── simulate-crash/           # Crash reproduction scenarios (see the section above)
│   ├── soft_lockup/          # soft/hard lockup: busy / spinlock / softirq / irqoff
│   ├── rcu_stall/            # RCU stall
│   ├── rcu_stall_multi/      # RCU stall: multiple blocked readers / bystanders / nesting / expedited
│   └── dma_memory_corruption/  # DMA overrun / struct page corruption
├── reports/                  # Report output directory
├── ARCHITECTURE.md           # Architecture and core logic (maintainer's code map)
├── INTEGRATION.md            # lock_hang integration guide
├── pyproject.toml
├── uv.lock
└── .env.example
```

## Troubleshooting

- **Missing configuration on startup:** Check `REASONING_API_KEY`, `REASONING_BASE_URL`, and `REASONING_MODEL` in `.env` or the process environment.
- **`400 unsupported_parameter: 'thinking'` from the LLM gateway:** Set `REASONING_PARAM_PROFILE=openai` and choose a supported effort value when using gateways that strictly validate `/v1/chat/completions`.
- **Script rejected with `shell control flow is not executable by crash`:** `run_script` runs each argument as a single native crash command; it does not support `for`/`while`/`if` loops, `;`, `&&`, redirection (e.g. `2>/dev/null`), or shell variables. Expand loops into individual sequential crash commands per line (batching multiple commands in a single `run_script` call is encouraged to reduce ReAct steps).
- **Running `daemon` (`unix://`) on Windows / non-POSIX hosts:** Persistent PTY sessions require POSIX `pty`/`termios`, and `unix://` requires `AF_UNIX`. Set `CRASH_EXECUTION_MODE=oneshot` for local Windows development/CI (or `http://` for TCP daemon testing).
- **Acquire timeout in `daemon` mode under high concurrency:** All MCP servers share `CRASH_POOL_MAX_SESSIONS` on the daemon side; align `CRASH_MCP_MAX_CONCURRENCY` with the pool capacity or increase `CRASH_POOL_MAX_SESSIONS` according to available host RAM.
- **Script fails with `gdb request failed` or unknown structure reference:** When inspecting private structures of a kernel module, remember that each `run_script` call runs in a separate crash process session; the script must explicitly include `mod -s <module>` before referencing the module's private types.
- **File not found:** API paths are resolved on the server, not on the machine running the CLI.
- **Unavailable crash command or extension:** Confirm that `crash` is installed on the service host and that symbols match the vmcore; the bundled installer supports x86_64 crash 8.0/9.0 only.
- **Missing module source/symbol information:** Prepare debug symbols matching the kernel and module; see the appendix below.
- **Lock/hang analysis returns `no_uninterruptible_tasks` or an empty graph:** Confirm the vmcore strictly matches the supplied `vmlinux` and that target tasks really are in `UN` state; if `ps -m` is unusable, pass `--pids` explicitly. Tasks whose owner could not be resolved appear in `non_sleep_lock_or_unresolved_tasks` and usually need manual `bt -f` + `dis` confirmation of the stack slot.
- **Long-running request:** Use `--stream` to observe progress and increase the client `--timeout` if needed. If the model frequently runs out of tokens, verify that the `REASONING_LENGTH_FAILURE_THRESHOLD` circuit breaker is active.

## Appendix: Third-party Driver Debug Symbol Compilation Guide (mlx5_core example)

When analyzing vmcores involving third-party drivers (e.g., Mellanox NIC drivers), if the default driver lacks debug symbols, you need to manually install the source code and recompile. Below is the standard operating procedure:

### 1. Environment Preparation

Install the driver source package and corresponding kernel development package:

```bash
# Install Mellanox driver source
rpm -ivh mlnx-ofa_kernel-source-5.8-OFED.5.8.3.0.7.1.rhel8u4.x86_64.rpm

# Install corresponding kernel development package (must match vmcore kernel version)
rpm -ivh --oldpackage kernel-devel-4.18.0-305.130.1.el8.x86_64.rpm
```

### 2. Compile the module with debug information

Enter the source directory and configure the build:

```bash
cd /usr/src/ofa_kernel-5.8/source

# Enable debug info and specify the kernel source path
./configure --with-debug-info --with-mlx5-mod \
                 --kernel-sources /usr/src/kernels/4.18.0-305.130.1.el8_4.x86_64 \
                 --cache-file=my_config.cache

# Build
make -j$(nproc)
```

### 3. Verify debug symbols

After compilation, verify that the module contains debug information:

```bash
# 1. Check for debug sections
readelf -S drivers/net/ethernet/mellanox/mlx5/core/mlx5_core.ko | grep debug

# 2. Disassemble and include source, when available
objdump -S -d drivers/net/ethernet/mellanox/mlx5/core/mlx5_core.ko > mlx5_debug.asm

# 3. Verify symbol resolution with the project helper
# Run from the repository root
cd /path/to/vmcore-analysis-agent
bash tools/show_first_global_func.sh /usr/src/ofa_kernel-5.8/source/drivers/net/ethernet/mellanox/mlx5/core/mlx5_core.ko
```

## Contributing and license

Issues and pull requests are welcome. This project is fully open source under the MIT License; include the corresponding license text in distributions.

## 联系方式与反馈

- 提交 Issue 或 PR：[GitHub Issues](https://github.com/wubo0067/vmcore-analysis-agent/issues) / [Pull Requests](https://github.com/wubo0067/vmcore-analysis-agent/pulls)
- 反馈邮箱：[wubo0067@hotmail.com](mailto:wubo0067@hotmail.com)
