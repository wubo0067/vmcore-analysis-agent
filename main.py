#!/usr/bin/env python3
import os
import uuid
import json
import asyncio
from pathlib import Path
from typing import cast, Optional, Any
from contextlib import asynccontextmanager
from fastapi import FastAPI, HTTPException
from fastapi.responses import StreamingResponse
from prometheus_fastapi_instrumentator import Instrumentator
from pydantic import BaseModel, Field
from langchain_core.runnables import RunnableConfig
from src.utils.logging import logger
from src.utils.settings import get_settings
from src.llm.model import create_reasoning_llm
from src.react import (
    AgentState,
    create_agent_graph,
    generate_gate_audit_report,
    generate_markdown_report,
    graph_logging_callback,
)
from src.mcp_tools import initialize_all_mcp_tools
from src.mcp_tools.kernel_source.resolver import find_kernel_trees

# Agent 图最大递归轮次（LangGraph superstep 上限）
# 注意：每轮可见分析消耗 3 个 superstep：
#   llm_analysis_node (1) + structure_reasoning_node (1) + crash_tool_node (1)
# 加上初始 collect_crash_init_data_node (1)，公式为：1 + N_rounds × 3
# 例如：支持 ~30 轮分析 → 1 + 30×3 = 91；支持 ~40 轮 → 1 + 40×3 = 121
AGENT_RECURSION_LIMIT = 151

# 分析报告输出语言：eng=英文（默认），zh=中文。
# 由命令行参数 --language 设置；为 zh 时在系统提示词中注入中文输出规则。
ANALYSIS_LANGUAGE = "eng"

STARTUP_LOGO = r"""
  .------------------.
  |   +----------+   |
  |   |  VMCORE  |---O
  |   |  ~~~~~~  |   |
  |   +----------+   |
  '------------------'
   VMCORE ANALYSIS AGENT
"""


# 请求模型
class VmcoreAnalysisRequest(BaseModel):
    vmcore_path: str = Field(..., description="vmcore 文件路径")
    vmlinux_path: str = Field(..., description="vmlinux 调试符号路径")
    vmcore_dmesg_path: str = Field(..., description="vmcore-dmesg.txt 文件路径")
    debug_symbol_paths: list[str] = Field(
        default_factory=list, description="额外的调试符号路径列表"
    )
    kernel_source_root: str = Field(
        default="",
        description=(
            "内核源码树路径（服务端可见），通常为 rpmbuild -bp kernel.spec 的产物目录。"
            "为空时回落到服务端 KERNEL_SOURCE_ROOT 配置。"
        ),
    )


# 响应模型
class VmcoreAnalysisResponse(BaseModel):
    success: bool
    task_id: str
    agent_answer: str
    token_usage: int
    error: Optional[str] = None
    audit_report: Optional[str] = None


def validate_file_paths(request: VmcoreAnalysisRequest) -> Optional[str]:
    """
    验证请求中的所有文件路径是否存在。

    Args:
        request: VmcoreAnalysisRequest 请求对象

    Returns:
        Optional[str]: 如果验证失败返回错误信息，成功返回 None
    """
    # 检查 vmcore 文件
    if not Path(request.vmcore_path).exists():
        error_msg = f"vmcore file not found: {request.vmcore_path}"
        logger.error(error_msg)
        return error_msg

    # 检查 vmlinux 文件
    if not Path(request.vmlinux_path).exists():
        error_msg = f"vmlinux file not found: {request.vmlinux_path}"
        logger.error(error_msg)
        return error_msg

    # 检查 vmcore-dmesg 文件
    if not Path(request.vmcore_dmesg_path).exists():
        error_msg = f"vmcore-dmesg file not found: {request.vmcore_dmesg_path}"
        logger.error(error_msg)
        return error_msg

    # 检查调试符号文件列表
    for debug_symbol_path in request.debug_symbol_paths:
        if not Path(debug_symbol_path).exists():
            error_msg = f"Debug symbol file not found: {debug_symbol_path}"
            logger.error(error_msg)
            return error_msg

    # 检查内核源码树（可选）
    kernel_source_root = (request.kernel_source_root or "").strip()
    if kernel_source_root:
        source_path = Path(kernel_source_root)
        if not source_path.is_dir():
            error_msg = (
                f"kernel source root not found or not a directory: {kernel_source_root}"
            )
            logger.error(error_msg)
            return error_msg
        if not find_kernel_trees(source_path):
            error_msg = (
                "kernel source root does not look like a kernel source tree: "
                f"{kernel_source_root}. Expected the directory produced by "
                "'rpmbuild -bp kernel.spec' (containing Makefile plus kernel/ or "
                "include/linux/)."
            )
            logger.error(error_msg)
            return error_msg

    logger.info("All file paths validated successfully")
    return None


# 全局变量存储初始化的组件
app_state: dict[str, Any] = {
    "reasoning_llm": None,
    "mcp_tools": None,
    "agent_graph": None,
}


@asynccontextmanager
async def lifespan(app: FastAPI):
    """应用生命周期管理"""
    logger.info("Starting vmcore-analysis-agent server...")
    logger.info(STARTUP_LOGO)
    logger.info(f"settings: {get_settings().masked_summary()}")

    # 初始化推理 LLM
    app_state["reasoning_llm"] = create_reasoning_llm()
    logger.info(f"LLM Model: {app_state['reasoning_llm'].model_name}")

    # 初始化工具
    logger.info("Initializing MCP tools via auto discovery...")
    app_state["mcp_tools"] = await initialize_all_mcp_tools()

    if not app_state["mcp_tools"]:
        logger.error("No MCP tools available. Please check MCP server configuration.")
    else:
        logger.info(f"Loaded {len(app_state['mcp_tools'])} MCP tools successfully.")

    # 创建 agent 图（推理与结构化兜底共用同一个 LLM 实例）
    # [修复：代码评审 P0-4 附带发现] 此前 case_memory_mode 完全没有从环境
    # 读取、也没有传给 create_agent_graph，导致哪怕 graph.py/nodes.py 都
    # 支持了这个参数，生产环境也无法触发 shadow/inject 模式——端到端链路
    # 从未接通过。默认 "off"，与改造前行为完全一致，不强制要求案例记忆
    # 相关的环境变量存在。
    case_memory_mode = os.environ.get("VMCORE_CASE_MEMORY_MODE", "off").strip().lower()
    if case_memory_mode not in ("off", "shadow", "inject"):
        logger.warning(
            "Unrecognized VMCORE_CASE_MEMORY_MODE=%r; falling back to 'off'.",
            case_memory_mode,
        )
        case_memory_mode = "off"
    app_state["case_memory_mode"] = case_memory_mode

    # case_memory_mode != "off" 时才加载案例库到内存：本身就是 fail-open
    # 设计（InMemoryCaseStore.from_directory 对缺失目录/损坏文件静默跳过），
    # 加载失败也不应阻塞服务启动，这里额外包一层 try/except 兜底。
    case_retriever = None
    if case_memory_mode != "off":
        try:
            from src.case_memory.store import InMemoryCaseStore

            cases_dir = os.environ.get("VMCORE_CASE_STORE_DIR", "cases")
            case_retriever = InMemoryCaseStore.from_directory(cases_dir)
            logger.info(
                "Case memory store loaded: %d case(s), case_store_version=%s, "
                "stale_case_count=%d, case_retrieval_errors=%d.",
                len(case_retriever),
                case_retriever.case_store_version,
                case_retriever.stale_case_count,
                case_retriever.case_retrieval_errors,
            )
        except Exception as exc:
            logger.error("Failed to load case memory store: %s", exc, exc_info=True)
            case_retriever = None
    app_state["case_retriever"] = case_retriever

    app_state["agent_graph"] = create_agent_graph(
        app_state["reasoning_llm"],
        app_state["mcp_tools"] or [],
        case_memory_mode=case_memory_mode,
        case_retriever=case_retriever,
    )
    logger.info("Agent graph created successfully.")

    # 这里的 yield 出现在 asynccontextmanager 修饰的 lifespan 函数里，
    # 它不是“返回结果给调用方继续用”的普通生成器用法，而是把这个函数一分为二：
    # yield 之前：应用启动阶段执行
    # yield 之后：应用关闭阶段执行
    # 它等价于“异步上下文管理器”的中间分界点。FastAPI 在启动时进入这个上下文，在关闭时退出这个上下文。

    # 放到这段代码里，语义基本就是：
    # 启动时：
    #   初始化 reasoning_llm、mcp_tools、agent_graph
    # 服务运行中：
    #   应用开始接收 /health、/analyze、/analyze/stream 请求
    # 关闭时：
    #   执行清理资源、打印 shutdown 日志，后续如果你要关闭 MCP 连接、释放客户端、停止后台任务，也应该写在 yield 后面
    yield

    # 清理资源
    logger.info("Shutting down vmcore-analysis-agent server...")


app = FastAPI(
    title="Vmcore Analysis Agent API",
    description="基于 LangGraph 的 vmcore 分析智能代理 API",
    version="1.0.0",
    lifespan=lifespan,
)


# Initialize Prometheus instrumentation
Instrumentator().instrument(app).expose(app)


@app.get("/health")
async def health_check():
    """健康检查接口"""
    return {
        "status": "healthy",
        "llm_ready": app_state["reasoning_llm"] is not None,
        "tools_ready": app_state["mcp_tools"] is not None,
    }


@app.post("/analyze", response_model=VmcoreAnalysisResponse)
async def analyze_vmcore(request: VmcoreAnalysisRequest):
    """
    分析 vmcore 文件

    接收 vmcore 相关路径参数，执行分析并返回结果
    """
    if app_state["agent_graph"] is None:
        raise HTTPException(status_code=503, detail="Agent graph not initialized")

    task_id = str(uuid.uuid4())
    logger.info(f"Starting analysis task: {task_id}")
    logger.info(f"Request: vmcore_path={request.vmcore_path}")

    # 验证文件路径
    validation_error = validate_file_paths(request)
    if validation_error:
        return VmcoreAnalysisResponse(
            success=False,
            task_id=task_id,
            agent_answer="",
            token_usage=0,
            error=validation_error,
        )

    # 使用回调配置
    thread = {"configurable": {"thread_id": task_id}}
    config = cast(
        RunnableConfig,
        {
            "recursion_limit": AGENT_RECURSION_LIMIT,
            "callbacks": [graph_logging_callback],
            **thread,
        },
    )

    try:
        initial_state: AgentState = {
            "vmcore_path": request.vmcore_path,
            "vmlinux_path": request.vmlinux_path,
            "vmcore_dmesg_path": request.vmcore_dmesg_path,
            "debug_symbol_paths": request.debug_symbol_paths,
            "loaded_modules": [],
            "kernel_source_root": (
                request.kernel_source_root or get_settings().kernel_source_root or ""
            ),
            "report_language": ANALYSIS_LANGUAGE,
            "messages": [],
            "step_count": 0,
            "token_usage": 0,
            "is_last_step": False,
            "reasoning_to_structure": None,
            "reasoning_additional_kwargs": None,
            "agent_answer": "",
            "executed_fingerprints": [],
            "replayed_fingerprints": [],
            "tool_output_cache": {},
            "last_action_status": None,
            "last_action_fingerprint": "",
            "duplicate_streak": 0,
            "no_progress_streak": 0,
            "force_terminal_wrapup": False,
            "evidence_delta": [],
            "evidence_facts": [],
            "memory_reads_cache": {},
            "value_conflicts": [],
            "unanswered_actions": [],
            "expired_unresolved": [],
            "length_failure_streak": 0,
            "value_conflict_audit_counts": {},
            "replan_required": False,
            "current_evidence_goal": None,
            "evidence_goal_version": 0,
            "evidence_goal_status": None,
            "evidence_goal_progress": None,
            "last_evidence_types": [],
            "current_action_intent": None,
            "last_action_goal_version": None,
            "managed_active_hypotheses": None,
            "managed_gates": None,
            "gate_transition_history": [],
            "current_signature_class": None,
            "current_root_cause_class": None,
            "current_partial_dump": None,
            "crash_path_struct_offsets": None,
            "struct_layout_cache": {},
            # [修复：代码评审 P0-4] 若不显式写入，collect_crash_init_data
            # 的 state.get("case_memory_mode") 读到 None，即便 graph.py 的
            # partial 注入了图级默认值，initial_state 这边仍需带上同一个
            # 值才能让 state 内判断保持一致（两处判断逻辑见
            # nodes.py:effective_case_memory_mode 的优先级规则）。
            "case_memory_mode": app_state.get("case_memory_mode", "off"),
            "error": None,
        }

        async for event in app_state["agent_graph"].astream(
            initial_state,
            config=config,
        ):
            for k, v in event.items():
                if k != "__end__":
                    logger.info(f"📍 Node: {k} execute complete.")
                    token_usage = (
                        app_state["agent_graph"]
                        .get_state(cast(RunnableConfig, thread))
                        .values.get("token_usage", 0)
                    )
                    logger.info(f"   Token usage so far: {token_usage}")

        # 获取最终状态
        snapshot = app_state["agent_graph"].get_state(cast(RunnableConfig, thread))
        final_values = snapshot.values

        # 生成 markdown 报告（面向读者）与独立的 Gate 审计记录
        markdown_report = generate_markdown_report(final_values)
        audit_report = generate_gate_audit_report(final_values)
        logger.info(f"Task {task_id} completed successfully")
        logger.debug(f"Generated markdown report (length: {len(markdown_report)})")
        logger.info(f"Task {task_id} finished, report generation complete.")

        return VmcoreAnalysisResponse(
            success=True,
            task_id=task_id,
            agent_answer=markdown_report,
            token_usage=final_values.get("token_usage", 0),
            error=final_values.get("error"),
            audit_report=audit_report or None,
        )

    except asyncio.CancelledError:
        logger.warning(f"Task {task_id} was cancelled by system/user.")
        # 重新抛出以便 server 处理关闭
        raise

    except Exception as e:
        logger.error(f"Agent execution failed: {e}", exc_info=True)
        return VmcoreAnalysisResponse(
            success=False,
            task_id=task_id,
            agent_answer="",
            token_usage=0,
            error=str(e),
        )


@app.post("/analyze/stream")
async def analyze_vmcore_stream(request: VmcoreAnalysisRequest):
    """
    流式分析 vmcore 文件

    以 Server-Sent Events 格式返回分析进度
    """
    if app_state["agent_graph"] is None:
        raise HTTPException(status_code=503, detail="Agent graph not initialized")

    task_id = str(uuid.uuid4())
    logger.info(f"Starting stream analysis task: {task_id}")
    logger.info(f"Request: vmcore_path={request.vmcore_path}")

    # 验证文件路径
    validation_error = validate_file_paths(request)
    if validation_error:

        async def error_generate():
            yield f"data: {json.dumps({'event': 'error', 'error': validation_error})}\n\n"

        return StreamingResponse(error_generate(), media_type="text/event-stream")

    async def generate():
        thread = {"configurable": {"thread_id": task_id}}
        config = cast(
            RunnableConfig,
            {
                "recursion_limit": AGENT_RECURSION_LIMIT,
                "callbacks": [graph_logging_callback],
                **thread,
            },
        )

        try:
            initial_state: AgentState = {
                "vmcore_path": request.vmcore_path,
                "vmlinux_path": request.vmlinux_path,
                "vmcore_dmesg_path": request.vmcore_dmesg_path,
                "debug_symbol_paths": request.debug_symbol_paths,
                "loaded_modules": [],
                "kernel_source_root": (
                    request.kernel_source_root
                    or get_settings().kernel_source_root
                    or ""
                ),
                "report_language": ANALYSIS_LANGUAGE,
                "messages": [],
                "step_count": 0,
                "token_usage": 0,
                "is_last_step": False,
                "agent_answer": "",
                "reasoning_to_structure": None,
                "reasoning_additional_kwargs": None,
                "executed_fingerprints": [],
                "replayed_fingerprints": [],
                "tool_output_cache": {},
                "last_action_status": None,
                "last_action_fingerprint": "",
                "duplicate_streak": 0,
                "no_progress_streak": 0,
                "force_terminal_wrapup": False,
                "evidence_delta": [],
                "value_conflicts": [],
                "unanswered_actions": [],
                "expired_unresolved": [],
                "length_failure_streak": 0,
                "value_conflict_audit_counts": {},
                "evidence_facts": [],
                "memory_reads_cache": {},
                "replan_required": False,
                "current_evidence_goal": None,
                "evidence_goal_version": 0,
                "evidence_goal_status": None,
                "evidence_goal_progress": None,
                "last_evidence_types": [],
                "current_action_intent": None,
                "last_action_goal_version": None,
                "managed_active_hypotheses": None,
                "managed_gates": None,
                "gate_transition_history": [],
                "current_signature_class": None,
                "current_root_cause_class": None,
                "current_partial_dump": None,
                "crash_path_struct_offsets": None,
                "struct_layout_cache": {},
                # [修复：代码评审 P0-4] 与上面非流式端点同一处理，确保两个
                # 入口的 initial_state 行为一致。
                "case_memory_mode": app_state.get("case_memory_mode", "off"),
                "error": None,
            }

            yield f"data: {json.dumps({'event': 'start', 'task_id': task_id})}\n\n"

            # 使用队列 + 心跳机制：将 astream 放入独立 Task，
            # 每 15s 发送一个 SSE 注释心跳，防止客户端因"无数据"断连。
            # （crash 工具执行 log / search 等大命令时可能超过 2 分钟，
            #   executor 的 COMMAND_TIMEOUT=120s 会终止进程，但在此期间
            #   SSE 连接需保持活跃。）
            event_queue: asyncio.Queue = asyncio.Queue()
            graph_task = None
            last_node = "<not started>"

            async def _run_graph():
                try:
                    async for ev in app_state["agent_graph"].astream(
                        initial_state,
                        config=config,
                        stream_mode="updates",
                    ):
                        await event_queue.put(("event", ev))
                except asyncio.CancelledError:
                    logger.info("[analysis] graph task cancelled: task_id=%s", task_id)
                    raise
                except Exception as exc:
                    logger.exception("[analysis] graph task failed: task_id=%s", task_id)
                    await event_queue.put(("error", exc))
                finally:
                    await event_queue.put(("done", None))

            graph_task = asyncio.create_task(_run_graph())

            HEARTBEAT_INTERVAL = 15  # 秒
            while True:
                try:
                    kind, payload = await asyncio.wait_for(
                        event_queue.get(), timeout=HEARTBEAT_INTERVAL
                    )
                except asyncio.TimeoutError:
                    # 心跳：SSE 注释行，客户端忽略，但可刷新 TCP keep-alive
                    yield ": heartbeat\n\n"
                    continue

                if kind == "done":
                    break
                elif kind == "error":
                    raise payload
                else:
                    # kind == "event"
                    for node_name, node_output in payload.items():
                        if node_name != "__end__":
                            last_node = node_name
                            snapshot = app_state["agent_graph"].get_state(
                                cast(RunnableConfig, thread)
                            )
                            token_usage = snapshot.values.get("token_usage", 0)
                            step_count = snapshot.values.get("step_count", 0)
                            yield f"data: {json.dumps({'event': 'node_complete', 'node': node_name, 'token_usage': token_usage, 'step': step_count})}\n\n"

            await graph_task  # 确保异常被传播

            snapshot = app_state["agent_graph"].get_state(cast(RunnableConfig, thread))
            final_values = snapshot.values

            # 生成 markdown 报告（面向读者）与独立的 Gate 审计记录
            markdown_report = generate_markdown_report(final_values)
            audit_report = generate_gate_audit_report(final_values)
            logger.info(f"Task {task_id} finished, report generation complete.")

            yield f"data: {json.dumps({'event': 'complete', 'agent_answer': markdown_report, 'audit_report': audit_report, 'token_usage': final_values.get('token_usage', 0), 'error': final_values.get('error')})}\n\n"

        except asyncio.CancelledError:
            logger.warning(
                "[analysis] SSE stream cancelled: task_id=%s last_node=%s "
                "graph_task_done=%s",
                task_id,
                last_node,
                graph_task.done() if graph_task is not None else None,
            )
            if graph_task is not None and not graph_task.done():
                graph_task.cancel()
                await asyncio.gather(graph_task, return_exceptions=True)
                logger.info(
                    "[analysis] graph task cleanup complete: task_id=%s cancelled=%s",
                    task_id,
                    graph_task.cancelled(),
                )
            yield f"data: {json.dumps({'event': 'error', 'error': 'Task cancelled'})}\n\n"
            raise

        except Exception as e:
            yield f"data: {json.dumps({'event': 'error', 'error': str(e)})}\n\n"

    return StreamingResponse(generate(), media_type="text/event-stream")


if __name__ == "__main__":
    import argparse
    import uvicorn

    parser = argparse.ArgumentParser(description="Vmcore Analysis Agent 服务端")
    parser.add_argument(
        "--language",
        choices=["eng", "zh"],
        default="eng",
        help="分析报告语言：eng=英文（默认），zh=中文（在 prompt 中注入中文输出规则）",
    )
    args = parser.parse_args()
    ANALYSIS_LANGUAGE = args.language

    # 配置 uvicorn 以支持长时间运行的请求
    uvicorn.run(
        app,
        host="0.0.0.0",
        port=8000,
        timeout_keep_alive=3600,  # 保持连接 1 小时（针对长时间分析任务）
        timeout_graceful_shutdown=60,  # 优雅关闭超时 60 秒
    )
