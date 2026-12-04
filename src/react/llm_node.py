#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# llm_node.py - LLM 分析节点实现模块
# Author: CalmWU
# Created: 2026-01-19

import json
import os
import re
import openai
from dataclasses import replace
from typing import Any, Optional, cast
from langchain_core.messages import AIMessage, SystemMessage, ToolMessage, HumanMessage
from .graph_state import AgentState
from .nodes import NO_PROGRESS_STREAK_LIMIT, llm_analysis_node, structure_reasoning_node
from .output_parser import (
    apply_executor_consistency_audit,
    apply_fallback_conclusion_synthesis,
    apply_value_conflict_audit,
    build_tool_calls,
    repair_analysis_step,
    repair_structured_output,
    select_analysis_content,
    unresolved_value_conflicts,
)
from .llm_runtime import (
    ContextBudgetError,
    LLMBudgetConfig,
    OutputBudget,
    ainvoke_with_retry,
    calibrate_chars_per_token,
    prepare_messages_for_llm,
)
from .prompt_builder import (
    build_analysis_system_prompt,
    build_executor_state_section,
    issued_terminate_exemption,
)
from .prompts import (
    build_structure_reasoning_force_conclusion,
    crash_init_data_prompt,
    simplified_structure_reasoning_prompt,
)
from .schema import VMCoreAnalysisStep, VMCoreLLMAnalysisStep
from .state_manager import project_managed_analysis_step
from langchain_deepseek.chat_models import ChatDeepSeek
from src.utils.logging import logger
from src.utils.settings import get_settings


def _build_structured_chain(
    llm,
    budget: OutputBudget,
    *,
    send_thinking_field: bool | None = None,
):
    """按真实预算构造结构化输出链。

    max_tokens/thinking/effort 必须作为 with_structured_output 的参数传入，
    由其内部与 response_format 一起 bind 到底层模型；如果再套一层
    `.bind(...)`，RunnableSequence 不会把这些 kwargs 传给底层 chat model。

    仅在 deepseek 档位（或底层模型为 ChatDeepSeek 子类）时附带私有顶层字段
    ``extra_body={"thinking": ...}``；严格 OpenAI 兼容网关会因未知参数返回 400。
    """
    if budget.max_tokens is None:
        raise ContextBudgetError("Cannot build LLM chain without an output budget")
    if send_thinking_field is None:
        send_thinking_field = isinstance(llm, ChatDeepSeek)

    bind_kwargs: dict[str, Any] = {
        "max_tokens": budget.max_tokens,
        "reasoning_effort": budget.reasoning_effort,
    }
    if send_thinking_field:
        bind_kwargs["extra_body"] = {
            "thinking": {"type": "enabled" if budget.thinking else "disabled"}
        }

    return llm.with_structured_output(
        VMCoreLLMAnalysisStep,
        method="json_mode",
        include_raw=True,
        **bind_kwargs,
    )


_LENGTH_RECOVERY_DIRECTIVE = (
    "\n\n## CRITICAL OUTPUT LENGTH LIMIT RECOVERY\n"
    "Your previous response was terminated because the structured JSON output "
    "exceeded the maximum completion token limit (LengthFinishReasonError). "
    "Do NOT repeat sentences, paragraphs, or raw command dumps. "
    "Keep `reasoning` under 300 words, `detailed_analysis` under 500 words, "
    "and cite only compact key addresses/lines in `evidence` and `root_cause`."
)


_DEGRADED_MAX_OUTPUT_TOKENS = 16_000
_LENGTH_FAILURE_DEGRADE_THRESHOLD = 2


def _budget_config_for_length_failures(
    config: LLMBudgetConfig,
    streak: int,
    *,
    threshold: int = _LENGTH_FAILURE_DEGRADE_THRESHOLD,
    max_output_tokens: int = _DEGRADED_MAX_OUTPUT_TOKENS,
    reasoning_effort: str = "low",
    thinking: bool = False,
) -> LLMBudgetConfig:
    """连续 length 失败达到阈值后，预先把本步降级。

    日志显示：命中 48K 的请求要烧 200 秒以上，而关闭 thinking 后同一提示
    7-15 秒就能返回。因此阈值之后本 run 剩余步骤保持降级（不因单次成功而
    回到可能再次爆炸的预算），代价是后续分析质量下降，换来不再反复空烧。

    ``threshold <= 0`` 关闭熔断，始终返回原配置。阈值、降级预算与 effort
    由 settings 注入，便于按部署策略调整。
    """

    if threshold <= 0 or streak < threshold:
        return config
    return replace(
        config,
        thinking_enabled=thinking,
        max_output_tokens=min(config.max_output_tokens, max_output_tokens),
        reasoning_effort=reasoning_effort,
    )


def _log_truncated_completion(exc: object) -> None:
    """记录 length 失败响应的首尾片段，用于区分 JSON 复读与正文膨胀。

    completion / choices / message 都可能缺失（上游网关或 SDK 版本差异），
    因此逐层判空；否则宽泛的 except 会把整个日志功能静默变成空内容。
    """

    completion = getattr(exc, "completion", None)
    choices = getattr(completion, "choices", None) or []
    content = ""
    reasoning = ""
    if choices:
        message = getattr(choices[0], "message", None)
        raw_content = getattr(message, "content", None)
        if isinstance(raw_content, str):
            content = raw_content
        elif raw_content is not None:
            content = str(raw_content)
        raw_reasoning = getattr(message, "reasoning_content", None)
        if isinstance(raw_reasoning, str):
            reasoning = raw_reasoning

    head = content[:2000]
    tail = content[-2000:] if len(content) > 2000 else ""
    logger.error(
        "Length-limit partial content (%s chars, reasoning %s chars) head=%r tail=%r",
        len(content),
        len(reasoning),
        head,
        tail,
    )


def _reasoning_signals_convergence(reasoning: str) -> bool:
    lowered = (reasoning or "").lower()
    return any(
        marker in lowered
        for marker in (
            "i now have enough to conclude",
            "enough to conclude",
            "all evidence converges",
            "convergence criteria are satisfied",
            "i can now conclude",
            "root cause is identified",
        )
    )


def _exemption_flag_updates(state: AgentState, issued: str | None) -> dict:
    """把本轮发出的一次性豁免写回状态（已置位的标记保持为 True）。"""
    return {
        "tool_error_retry_used": bool(state.get("tool_error_retry_used"))
        or issued == "tool_error_retry",
        "source_citation_retry_used": bool(state.get("source_citation_retry_used"))
        or issued == "missing_source_ref",
    }


def _serialize_step_for_message(step: VMCoreAnalysisStep) -> str:
    """将分析步骤序列化为 AIMessage.content，仅保留精简版 gate 状态（不携带 evidence 与 completion_criteria）。"""
    if not step.gates:
        return step.model_dump_json()
    slim_gates = {
        name: gate.model_copy(
            update={"evidence": None, "completion_criteria": []}
        )
        for name, gate in step.gates.items()
    }
    return step.model_copy(update={"gates": slim_gates}).model_dump_json()


async def _call_llm_analysis_core(state: AgentState, llm) -> dict:
    """
    调用 LLM 分析节点，根据收集到的 vmcore 信息进行智能分析。

    此节点接收前序节点收集的诊断信息，通过 LLM 进行分析并决定：
    1. 是否需要执行更多 crash 命令获取详细信息
    2. 是否已有足够信息给出诊断结论

    [Phase 0b] 本函数是 `call_llm_analysis` 的核心实现，被其薄外层 wrapper
    调用；本函数本身不感知案例记忆（case memory），不要直接把它注册为
    LangGraph 节点。

    Args:
        state: AgentState，包含历史消息和上下文
        llm: 原始推理 LLM 实例；结构化输出链在本节点内按预算构造

    Returns:
        dict: 包含 messages、error 和 step_count 的状态更新
    """
    # 计算当前步数（之前的累加值 + 本次的 1）
    current_step = state.get("step_count", 0)

    logger.info(f"Starting {llm_analysis_node} node execution (step {current_step})...")
    curr_token_usage = 0

    # 准备系统消息，包含诊断知识库和输出格式
    # 检查是否是最后一步 (LangGraph recursion_limit 触发前)
    # 如果是最后一步，要求 LLM 停止工具调用并给出终止响应；该响应可以是有界的非结论总结
    is_last_step = state.get("is_last_step", False)
    # 强制收口：no_progress_streak 达到上限时，after_crash_tool 会把控制权
    # 交回本节点做最后一次有界总结。此时按"最后一步"语义处理（渲染
    # CRITICAL WARNING、剥离 tool_calls），并置位 force_terminal_wrapup
    # 使后续路由直接 __end__，保证本机制最多触发一次。
    wrapup_triggered = (
        int(state.get("no_progress_streak", 0)) >= NO_PROGRESS_STREAK_LIMIT
    )
    effective_last_step = bool(is_last_step) or wrapup_triggered
    if is_last_step:
        logger.warning(
            f"Agent reached the last step (is_last_step=True). Forcing a terminal response with no further tool calls."
        )
    elif wrapup_triggered:
        logger.warning(
            "no_progress_streak reached %s. Forcing a terminal wrap-up response "
            "with no further tool calls.",
            NO_PROGRESS_STREAK_LIMIT,
        )

    system_message = build_analysis_system_prompt(
        state,
        is_last_step=effective_last_step,
    )
    # 豁免（工具报错重试 / 源码引用补救）在"发出"的这一轮就消耗掉，与模型下一步
    # 调用什么工具无关，保证各自最多触发一次。
    issued_exemption = None if effective_last_step else issued_terminate_exemption(state)

    # 压缩消息历史后按真实预算规划输出；thinking 预算不足时 plan 会关闭 thinking，
    # 而不是静默回落到 4,096。
    settings = get_settings()
    budget_config = LLMBudgetConfig(
        context_window=settings.reasoning_context_window,
        max_output_tokens=settings.reasoning_max_output_tokens,
        min_thinking_output_tokens=settings.reasoning_min_thinking_output_tokens,
        thinking_enabled=settings.reasoning_thinking == "enabled",
        reasoning_effort=settings.reasoning_effort,
        reasoning_history_keep=settings.reasoning_history_keep,
    )
    # 本 run 内连续命中 max_tokens 的次数。达到阈值后预先把后续步骤降级，
    # 避免每次都先烧 200 秒才发现输出再次爆炸。
    length_failures = int(state.get("length_failure_streak", 0) or 0)
    budget_config = _budget_config_for_length_failures(
        budget_config,
        length_failures,
        threshold=settings.reasoning_length_failure_threshold,
        max_output_tokens=settings.reasoning_degraded_max_output_tokens,
        reasoning_effort=settings.reasoning_degraded_reasoning_effort,
        thinking=settings.reasoning_degraded_thinking,
    )
    if (
        settings.reasoning_length_failure_threshold > 0
        and length_failures >= settings.reasoning_length_failure_threshold
    ):
        logger.warning(
            "length_failure_streak=%s: degraded budget active "
            "(thinking=%s, max_tokens<=%s, effort=%s).",
            length_failures,
            settings.reasoning_degraded_thinking,
            settings.reasoning_degraded_max_output_tokens,
            settings.reasoning_degraded_reasoning_effort,
        )
    system_message_obj = SystemMessage(content=system_message)
    try:
        compressed_messages, budget = prepare_messages_for_llm(
            system_message_obj,
            state["messages"],
            budget_config,
        )
    except ContextBudgetError as exc:
        logger.error(f"Context budget error before LLM call: {exc}")
        return {
            "step_count": 1,
            "token_usage": 0,
            "length_failure_streak": length_failures,
            "error": {
                "message": str(exc),
                "node": llm_analysis_node,
                "is_error": True,
            },
        }
    messages_to_send = [system_message_obj, *compressed_messages]

    logger.info(
        f"Prepared messages for LLM analysis (step {current_step}): "
        f"{[type(m).__name__ for m in messages_to_send]} "
        f"system_prompt_chars={len(system_message)} "
        f"prompt_est_tokens={budget.prompt_tokens} "
        f"max_tokens={budget.max_tokens} thinking={budget.thinking} "
        f"effort={budget.reasoning_effort}"
    )

    # 这段代码既不是单纯让 LLM 终止推理，也不是单纯让它继续推理。它的真实作用是防止 agent 空转，并根据 is_last_step 决定：
    # is_last_step=false：优先推动继续诊断，必要时允许有边界地收口
    # is_last_step=true：强制停止继续查工具，要求输出终态结果
    extra_tail_messages: list = []
    last_msg = messages_to_send[-1] if messages_to_send else None
    if isinstance(last_msg, AIMessage) and not last_msg.tool_calls:
        last_step = None
        try:
            raw = (
                last_msg.content
                if isinstance(last_msg.content, str)
                else json.dumps(last_msg.content) if last_msg.content is not None else ""
            )
            last_step = VMCoreAnalysisStep.model_validate_json(raw)
        except Exception:
            last_step = None

        logger.warning(
            "Last message was an AIMessage without tool calls. Injecting HumanMessage to force progress."
        )
        progress_msg = HumanMessage(
            content=(
                (
                    "Your previous response already states that the evidence is sufficient to conclude. "
                    "Do NOT request more tools. Convert the current evidence into a final structured conclusion now. "
                    "If your remaining blocker is only gate bookkeeping, emit the specific gate updates needed to close the required gates, set action=null, set is_conclusive=true, and provide final_diagnosis. "
                    if last_step is not None
                    and last_step.root_cause_class not in {None, "unknown"}
                    and _reasoning_signals_convergence(last_step.reasoning)
                    else "Your previous response neither invoked any tools nor provided a valid terminal state. "
                    "You cannot remain in this state. "
                )
                + (
                    "This is the last step: do not call tools; either return a conclusive result with final_diagnosis, "
                    "or return a bounded non-conclusive result with action=null and explicit verification gaps."
                    if effective_last_step
                    else "Please EITHER call a compliant tool out of the available options to gather more information, "
                    "OR, if no further tool can reduce uncertainty, return a bounded non-conclusive result with "
                    "action=null and explicit verification gaps. Set 'is_conclusive'=true with final_diagnosis "
                    "ONLY if the convergence criteria are actually satisfied."
                )
            )
        )
        extra_tail_messages.append(progress_msg)
        messages_to_send.append(progress_msg)

    audit_counts = dict(state.get("value_conflict_audit_counts") or {})

    def _audit_and_project(step: VMCoreLLMAnalysisStep, raw_msg: AIMessage):
        """一致性审计 + 状态投影：首次解析与收口强制重试共用同一条链路。"""
        step = apply_executor_consistency_audit(
            step,
            cast(dict[str, Any], state),
            log_prefix=llm_analysis_node,
        )
        step = apply_value_conflict_audit(
            step,
            cast(dict[str, Any], state),
            log_prefix=llm_analysis_node,
            force_wrapup=effective_last_step,
            audit_counts=audit_counts,
        )
        # 模型已显式核对的矛盾从状态中剔除，避免追加式列表在后续步数里
        # 持续把根因压回 unknown、永久阻塞收敛。
        remaining = unresolved_value_conflicts(step, cast(dict[str, Any], state))
        projected, updates = project_managed_analysis_step(
            step,
            cast(dict[str, Any], state),
            original_reasoning=raw_msg.additional_kwargs.get(
                "reasoning_content", ""
            )
            or str(raw_msg.content),
        )
        return step, remaining, projected, updates

    # 结构化输出，设置 include_raw=True 以获取 token 消耗等元数据。
    # 链在预算确定后构造，确保 max_tokens/thinking/effort 真正进入请求。
    try:
        llm_analysis = _build_structured_chain(
            llm,
            budget,
            send_thinking_field=settings.sends_thinking_field,
        )
        try:
            # 使用 include_raw=True 后，ainvoke 返回包含 'parsed' 和 'raw' 的字典
            output_data = await ainvoke_with_retry(llm_analysis, messages_to_send)
        except openai.LengthFinishReasonError as exc:
            logger.warning(
                f"LLM output hit max_tokens (completion budget exhausted): {exc}"
            )
            length_failures += 1
            _log_truncated_completion(exc)
            exc_usage = getattr(getattr(exc, "completion", None), "usage", None)
            exc_prompt_tokens = getattr(exc_usage, "prompt_tokens", None)
            if isinstance(exc_prompt_tokens, int) and exc_prompt_tokens > 0:
                calibrate_chars_per_token(budget.prompt_chars, exc_prompt_tokens)

            if not budget.thinking:
                raise ContextBudgetError(
                    f"LLM output hit max_tokens with thinking disabled; "
                    f"prompt_est={budget.prompt_tokens}, "
                    f"max_tokens={budget.max_tokens}"
                ) from exc

            # 输出预算耗尽（可能是 thinking 或正文复读过长）：关闭 thinking 并注入精简指令，
            # 基于原始未压缩历史重新准备消息，避免二次截断 ToolMessage。
            fallback_system_message = SystemMessage(
                content=system_message + _LENGTH_RECOVERY_DIRECTIVE
            )
            fallback_config = replace(budget_config, thinking_enabled=False)
            fallback_messages, budget = prepare_messages_for_llm(
                fallback_system_message,
                [*state["messages"], *extra_tail_messages],
                fallback_config,
            )
            compressed_messages = fallback_messages
            messages_to_send = [fallback_system_message, *compressed_messages]
            llm_analysis = _build_structured_chain(
                llm,
                budget,
                send_thinking_field=settings.sends_thinking_field,
            )
            logger.info(
                f"Retrying once with thinking disabled: "
                f"prompt_est={budget.prompt_tokens} "
                f"max_tokens={budget.max_tokens} "
                f"effort={budget.reasoning_effort}"
            )
            output_data = await ainvoke_with_retry(llm_analysis, messages_to_send)

        if output_data is None:
            logger.error("LLM output_data is None")
            raise ValueError("LLM returned None output")
        llm_step = cast(VMCoreLLMAnalysisStep, output_data["parsed"])
        raw_message = cast(AIMessage, output_data["raw"])

        # 获取并记录 token 消耗数量；用真实 prompt_tokens 校准字符/token 估算。
        usage_metadata = getattr(raw_message, "usage_metadata", {}) or {}
        curr_token_usage = usage_metadata.get("total_tokens", 0)
        prompt_tokens_actual = usage_metadata.get("input_tokens") or usage_metadata.get(
            "prompt_tokens"
        )
        if prompt_tokens_actual:
            calibrate_chars_per_token(
                budget.prompt_chars, int(prompt_tokens_actual)
            )
        logger.info(
            f"[llm] usage prompt={prompt_tokens_actual} "
            f"completion={usage_metadata.get('output_tokens')} "
            f"total={curr_token_usage} "
            f"budget_max_tokens={budget.max_tokens} "
            f"thinking={budget.thinking}"
        )

        # 检查解析结果是否为空
        if llm_step is None:
            # 尝试修复常见的 JSON 格式错误
            logger.warning(
                "LLM output is empty or could not be parsed. Attempting to repair JSON..."
            )
            reasoning = raw_message.additional_kwargs.get("reasoning_content", "")
            content_str, reasoning_fallback = select_analysis_content(
                raw_message.content,
                reasoning,
            )
            logger.debug(
                f"use reasoning content: '{reasoning[:50] if reasoning else ''}' to attempt JSON repair"
            )

            if reasoning_fallback:
                logger.warning(
                    "Content is empty and reasoning_content is plain text (no JSON). "
                    "Routing to structure_reasoning_node for structuring."
                )
                return {
                    "step_count": 1,
                    "token_usage": curr_token_usage,
                    "reasoning_to_structure": reasoning_fallback,
                    "reasoning_additional_kwargs": raw_message.additional_kwargs.copy(),
                    "error": None,
                }

            if content_str:
                llm_step = repair_structured_output(
                    content_str,
                    model_class=VMCoreLLMAnalysisStep,
                )

            if llm_step is None:
                if reasoning and len(reasoning) > 50:
                    logger.warning(
                        "JSON repair failed but reasoning_content available. "
                        "Routing to structure_reasoning_node for structuring."
                    )
                    return {
                        "step_count": 1,
                        "token_usage": curr_token_usage,
                        "reasoning_to_structure": reasoning,
                        "reasoning_additional_kwargs": raw_message.additional_kwargs.copy(),
                        "error": None,
                    }

                parsing_error = output_data.get("parsing_error")
                error_msg = f"Failed to parse LLM output. Raw content: {repr(raw_message.content)}"
                if parsing_error:
                    error_msg += f". Parsing error: {parsing_error}"
                logger.error(error_msg)
                raise ValueError(error_msg)

        (
            llm_step,
            remaining_value_conflicts,
            analysis_result,
            managed_updates,
        ) = _audit_and_project(llm_step, raw_message)

        logger.debug(
            f"LLM Analysis Result: {analysis_result.model_dump_json(indent=2)}"
        )

        # 手动构造 AIMessage 以便 edges.py 识别路由。
        # 如果 LLM 决定调用工具 (action 不为空)，我们需要手动填充 tool_calls
        # 安全屏障：当 effective_last_step=True（is_last_step 或强制收口）时，
        # 强制清除 action，阻止生成 tool_calls。
        # 最后一步允许 bounded non-conclusive 结束，但不允许继续请求工具。
        requested_action = analysis_result.action is not None
        tool_calls = build_tool_calls(analysis_result, is_last_step=effective_last_step)

        # 收口轮强制重试：在已经明令"禁止调用工具"的这一轮里模型仍请求工具，
        # 说明它并未真正进入终止状态。若就此结束，整轮被浪费、报告只能以
        # "未得出正式结论"收尾，因此追加一条硬性指令后再给且仅给一次机会。
        if effective_last_step and requested_action:
            logger.warning(
                "Wrap-up turn still requested a tool call. Retrying once with a "
                "terminal-only directive."
            )
            retry_messages = [
                *messages_to_send,
                raw_message,
                HumanMessage(
                    content=(
                        "You violated the explicit no-tools directive of this wrap-up "
                        "turn by requesting another tool call. No further tool output "
                        "will ever be provided. Respond again with a terminal structured "
                        "result only: action=null, and either is_conclusive=true with a "
                        "complete final_diagnosis, or a bounded non-conclusive result "
                        "with explicit verification gaps. Confidence 'low' is acceptable "
                        "and preferred over another request for evidence. Interpreting "
                        "the semantics of already-overwritten memory contents is never a "
                        "prerequisite for concluding."
                    )
                ),
            ]
            retry_data = await ainvoke_with_retry(llm_analysis, retry_messages)
            retry_step = (
                cast(VMCoreLLMAnalysisStep, retry_data.get("parsed"))
                if retry_data is not None
                else None
            )
            if retry_data is not None and retry_step is not None:
                retry_raw = cast(AIMessage, retry_data.get("raw"))
                retry_usage = getattr(retry_raw, "usage_metadata", {}) or {}
                curr_token_usage += retry_usage.get("total_tokens", 0)
                (
                    llm_step,
                    remaining_value_conflicts,
                    analysis_result,
                    managed_updates,
                ) = _audit_and_project(retry_step, retry_raw)
                raw_message = retry_raw
                tool_calls = build_tool_calls(
                    analysis_result, is_last_step=effective_last_step
                )
            else:
                logger.warning(
                    "Wrap-up retry produced no parseable result; keeping the "
                    "original wrap-up response."
                )

        # 收口轮兜底：重试后仍没有终止结论时，把已闭合的证据确定性地渲染成
        # 有界的 low-confidence 结论（仅当收敛契约确实已满足时生效）。
        if effective_last_step and not tool_calls:
            analysis_result = apply_fallback_conclusion_synthesis(
                analysis_result,
                cast(dict[str, Any], state),
                log_prefix=f"{llm_analysis_node}:",
            )

        # 将结构化后的对象序列化存入 content，并携带调用的工具信息
        # 必须保留 additional_kwargs 中的 reasoning_content，否则下一轮对话 DeepSeek-Reasoner 会报错 (Error 400)
        # DeepSeek-Reasoner 模式下，之前的 assistant 消息必须包含 reasoning_content
        # 如果 reasoning_content 存在，日志记录 reasoning_content 的前 100 字符以供调试

        reasoning_content = raw_message.additional_kwargs.get("reasoning_content")
        if reasoning_content:
            logger.debug(f"reasoning_content: {reasoning_content[:50]}...")
        else:
            logger.warning(
                f"No reasoning_content found in additional_kwargs. additional_kwargs keys: {raw_message.additional_kwargs.keys()}"
            )

        response = AIMessage(
            content=_serialize_step_for_message(analysis_result),
            tool_calls=tool_calls,
            additional_kwargs=raw_message.additional_kwargs.copy(),
        )

    except Exception as e:
        logger.error(f"Error during LLM analysis: {e}", exc_info=True)
        return {
            "step_count": 1,
            "token_usage": curr_token_usage,
            "length_failure_streak": length_failures,
            "error": {
                "message": str(e),
                "node": llm_analysis_node,
                "is_error": True,
            },
        }

    return {
        "step_count": 1,
        "token_usage": curr_token_usage,
        "messages": [response],
        **managed_updates,
        "length_failure_streak": length_failures,
        # 模型已显式核对的取值级矛盾不再保留在状态中（见 unresolved_value_conflicts）。
        "value_conflicts": remaining_value_conflicts,
        "value_conflict_audit_counts": audit_counts,
        # 置位后 after_crash_tool / should_continue 不再给予额外轮次，
        # 保证强制收口最多发生一次。
        "force_terminal_wrapup": wrapup_triggered,
        **_exemption_flag_updates(state, issued_exemption),
        "error": None,
    }


# ---------------------------------------------------------------------------
# [Phase 0b] 案例记忆（case memory）薄外层 wrapper
#
# 下面这组函数全部是 call_llm_analysis 的外壳：_call_llm_analysis_core 完全
# 不感知案例记忆，案例记忆的全部副作用（Shadow 检索、指纹构建、fail-open
# 错误计数）都收敛在 _case_memory_updates 一个函数里，单一出口与核心推理
# 结果合并。case_memory_mode == "off"（默认）或未传入 case_retriever 时，
# _case_memory_updates 直接返回空字典——零旁路调用、零状态变化。
#
# 已知简化（供后续阶段/审阅者核实）：
#   1. implicated_oot_modules 直接复用 Phase 0a 采集的 oot_modules_step0
#      （已加载的带 taint 标记第三方模块），而非严格意义上"崩溃路径涉及"
#      的模块集合——这是 Shadow 模式下的近似，真正的涉事判定需要结合
#      crash_path_struct_offsets 等运行时证据，留待后续阶段精确化。
#   2. exception_rip_offset 当前始终为 None（未实现偏移解析），因此
#      doc 4.3 节 exception_rip 维度的 "+0.04 封顶 0.26" 加分分支在 Phase 0b
#      阶段不会触发，只会拿到基础的 0.22。
#   3. _extract_exception_rip_candidate 用简单正则在 Step 0 文本中查找
#      "[exception RIP]" 标记或 "RIP: seg:symbol+0x.." 行，未经真实
#      crash bt 输出样本校验，Phase 0b 交付前需要用真机样本核实格式。
# ---------------------------------------------------------------------------

# [修复：代码评审 P0-2，依据真实项目 reports/ 目录下历史 crash 会话输出
# 核实] crash 工具真实输出是 "[exception RIP: show_interrupts+576]"——
# 冒号在方括号内、紧跟 "RIP"，且偏移是十进制（不是 0x 十六进制）；旧正则
# 要求 "]" 紧跟 "RIP" 之后、冒号在括号外，与真实格式完全不匹配。
# "[exception RIP: unknown or invalid address]" 这类不可解析占位符会被
# 正确地匹配不上（第二个捕获组此时为 None，调用方应保留 exception_rip=None）。
_EXCEPTION_RIP_BRACKET_RE = re.compile(
    r"\[exception RIP:\s*([A-Za-z_][A-Za-z0-9_.]*)(?:\+(\d+))?\]"
)
_EXCEPTION_RIP_LINE_RE = re.compile(r"RIP:\s*\S+:([A-Za-z_][A-Za-z0-9_]*)\+0x")


def _initial_step0_text(state: AgentState) -> str:
    """Step 0 HumanMessage 全文（独立实现，案例记忆零反向依赖 react，
    不能复用 prompt_builder._initial_context_text）。"""
    for msg in state.get("messages", []) or []:
        if isinstance(msg, HumanMessage):
            content = msg.content
            return content if isinstance(content, str) else str(content)
    return ""


def _extract_exception_rip_candidate(
    text: str,
) -> tuple[Optional[str], Optional[int]]:
    """从 Step 0 文本中提取裸符号名候选（未过统一停用词）与十进制偏移，
    最佳努力实现。返回 (symbol, offset)；无法解析时各自为 None。

    [修复：代码评审 P0-2] 优先匹配 crash 的 "[exception RIP: sym+N]" 格式
    （真实格式，偏移为十进制），回退匹配 dmesg 的 "RIP: seg:sym+0xN" 行
    （该行偏移是十六进制，与前者不同进制，分开两个正则各自处理，不能
    混用同一个 int() 转换）。
    """
    match = _EXCEPTION_RIP_BRACKET_RE.search(text)
    if match:
        symbol = match.group(1)
        offset = int(match.group(2)) if match.group(2) is not None else None
        return symbol, offset
    match = _EXCEPTION_RIP_LINE_RE.search(text)
    if match:
        return match.group(1), None
    return None, None


def _build_query_fingerprint_from_state(
    state: AgentState,
) -> "tuple[object | None, bool]":
    """从 AgentState 构建本轮查询用的 CaseFingerprint；签名未分类/unknown
    或映射失败时返回 (None, False)（调用方据此判定"预期跳过"而非"错误"）。

    返回 (fingerprint, salt_missing)：salt_missing 为 True 时表示
    VMCORE_CASE_HMAC_SALT 未配置，OOT 模块维度已按 doc 第 3.2 节 fail-safe
    策略跳过（fingerprint.implicated_oot_modules 为空列表），调用方应据此
    递增 case_retrieval_errors（这不是"检索失败"，是预期的降级，但仍需
    留痕供运维发现盐缺失问题）。
    """
    # 直接从子模块导入（而非从包 __init__ 做属性转发）：测试文件用
    # sys.modules.setdefault("src.case_memory", stub_module) 手搭命名空间
    # 包以隔离加载 src.react.*，这个空壳模块没有真正执行 __init__.py，
    # `from src.case_memory import X` 会在该场景下找不到属性而报错；
    # 子模块导入（Python 会按 __path__ 单独定位 schema.py 文件）不受影响。
    from src.case_memory.schema import (
        CaseFingerprint,
        CaseMemorySaltMissingError,
        compute_module_hmac,
        derive_signature_family,
    )
    from src.case_memory.retriever import (
        extract_dmesg_signals,
        extract_primary_frames_multi_task,
        extract_primary_frames_single,
        extract_stall_modes,
        filter_exception_rip,
    )
    from src.case_memory.store import CURRENT_FINGERPRINT_VERSION

    signature_class = state.get("current_signature_class")
    if not signature_class or signature_class == "unknown":
        return None, False
    try:
        signature_family = derive_signature_family(signature_class)
    except ValueError:
        return None, False

    step0_text = _initial_step0_text(state)
    rip_candidate, exception_rip_offset = _extract_exception_rip_candidate(step0_text)
    exception_rip = filter_exception_rip(rip_candidate)
    # [修复：代码评审 P0-2.3] hang_stall 家族（多任务 hung_task dmesg 场景）
    # 需要用 extract_primary_frames_multi_task 做"按任务分组、每任务取前 N
    # 帧"的聚合，而不是对整段文本做单任务提取——否则多个任务栈会被当作
    # 一条连续栈处理，帧数配额被第一个任务耗尽，后续任务的帧完全丢失。
    if signature_family == "hang_stall":
        primary_frames = extract_primary_frames_multi_task(step0_text)
    else:
        primary_frames = extract_primary_frames_single(step0_text.splitlines())
    stall_modes = extract_stall_modes(step0_text)
    dmesg_signals = extract_dmesg_signals(step0_text)

    # [修复：代码评审 P0-6.2] 查询侧（本次分析的 vmcore）的 OOT 模块名来自
    # Step 0 旁路采集，是明文；但按 schema.py 文档字符串的设计，案例库里
    # 蒸馏出的历史案例 implicated_oot_modules 存的是 "hmac:<16hex>"。两边
    # 格式不一致会导致 Jaccard 永远算不出任何交集——这不只是隐私问题，是
    # 检索功能性失效。这里对查询侧同样做 HMAC 摘要，与案例库格式对齐。
    raw_oot_modules = sorted(set(state.get("oot_modules_step0") or []))
    salt = os.environ.get("VMCORE_CASE_HMAC_SALT")
    salt_missing = False
    implicated_oot_modules: list[str] = []
    loaded_oot_modules: list[str] = []
    if raw_oot_modules:
        # [修复：代码评审 P0-2.2，doc 第 3.1 节 CaseFingerprint 字段设计]
        # schema.py 明确要求 implicated_oot_modules 只存"崩溃路径涉事"
        # 模块，loaded_oot_modules 存"带 taint 标记但未出现在崩溃路径"的
        # 常驻模块——之前全部无区分地塞进 implicated_oot_modules，在装有
        # 常驻安全/监控 OOT agent 的生产机群上会虑高打分。
        # 区分依据：模块名是否以 "[modname]" 形式（真实 crash bt/dmesg
        # Call Trace 帧尾部标记模块来源的语法，已用项目 reports/
        # 127.0.0.1-2026-11-24-12-01-20-20261127-232606.md 第 234/239 行的
        # "rcu_stall_thread+0xed/0x210 [rcu_stall_mod]" 此类真实格式核实）
        # 出现在 Step 0 文本中。
        # step0_text 在上文已计算，直接复用，不重复调用 _initial_step0_text。
        raw_implicated: list[str] = []
        raw_loaded: list[str] = []
        for module_name in raw_oot_modules:
            bracket_pattern = re.compile(r"\[" + re.escape(module_name) + r"\]")
            if bracket_pattern.search(step0_text):
                raw_implicated.append(module_name)
            else:
                raw_loaded.append(module_name)

        try:
            implicated_oot_modules = sorted(
                compute_module_hmac(name, salt) for name in raw_implicated
            )
            loaded_oot_modules = sorted(
                compute_module_hmac(name, salt) for name in raw_loaded
            )
        except CaseMemorySaltMissingError:
            # fail-safe（doc 第 3.2 节）：跳过 OOT 维度匹配，不中断指纹构建。
            salt_missing = True
            implicated_oot_modules = []
            loaded_oot_modules = []

    fingerprint = CaseFingerprint(
        fingerprint_version=CURRENT_FINGERPRINT_VERSION,
        signature_class=signature_class,
        signature_family=signature_family,
        kernel_release=state.get("kernel_release"),
        kernel_major=state.get("kernel_major"),
        distro_tag=state.get("distro_tag") or "unknown",
        stall_modes=stall_modes,
        implicated_oot_modules=implicated_oot_modules,
        loaded_oot_modules=loaded_oot_modules,
        exception_rip=exception_rip,
        # exception_rip_offset=None 时视为"未知"，_exception_rip_score 的
        # +0.04 加分分支只在两侧都非 None 且相等时触发（配合 kernel_release
        # 同样精确相等），仅当 exception_rip 本身被统一停用词过滤为 None 时
        # 才一并置空，避免孤立的偏移数字脱离符号名语境被误用于打分。
        exception_rip_offset=exception_rip_offset if exception_rip else None,
        primary_frames=primary_frames,
        dmesg_signals=dmesg_signals,
    )
    return fingerprint, salt_missing


def _case_memory_updates(
    state: AgentState, case_retriever: object | None, case_memory_mode: str
) -> dict:
    """案例记忆 Shadow 检索的全部副作用收敛在此；off 模式或无检索器时零成本跳过。"""
    if case_memory_mode not in ("shadow", "inject") or case_retriever is None:
        return {}

    # [修复：代码评审 P0-5] case_store_version/stale_case_count 该检索器在
    # 启动时就已确定，与本次检索是否命中无关；每轮都将其带回，草不
    # 需要"只在首轮写回"的逻辑：state 对这两个字段是覆盖语义，每轮写
    # 同样的值不会产生副作用。
    store_metadata = {
        "case_store_version": getattr(case_retriever, "case_store_version", None),
        "stale_case_count": getattr(case_retriever, "stale_case_count", 0),
    }
    # [修复：代码评审发现的新引入 P0] case_retrieval_errors 是覆盖语义
    # （非 Annotated add，见 graph_state.py 注释），上一版每轮都把
    # case_retriever.case_retrieval_errors（启动加载期固定不变的常量）
    # 重新加到已经写回过的 state 值上，导致同一个启动错误被跨轮重复计数、
    # 线性膨胀（5 轮后 1 个真实错误会报告成 5 个）。
    # 修复：只在 state 里还没有这个字段时（本次运行的第一轮）才用
    # store 的值作为起点；后续轮次只以 state 里已有的值为基础递增，
    # 不再重新叠加 store 的常量。
    if state.get("case_retrieval_errors") is None:
        base_errors = int(getattr(case_retriever, "case_retrieval_errors", 0) or 0)
    else:
        base_errors = int(state.get("case_retrieval_errors") or 0)

    try:
        query_fingerprint, salt_missing = _build_query_fingerprint_from_state(state)
    except Exception as exc:  # fail-open：指纹构建失败不影响核心推理
        logger.warning("Case-memory fingerprint construction failed: %s", exc)
        return {**store_metadata, "case_retrieval_errors": base_errors + 1}

    if query_fingerprint is None:
        # 签名未分类/unknown：按 Turn 1 零检索规则静默跳过，这是预期状态，
        # 不额外递增 case_retrieval_errors（base_errors 本身可能已因
        # case_retriever 启动时的 fail-open 累计而非零，这里原样带回，
        # 不是强制置 0）。仍要带回 store_metadata 与 case_retrieval_errors，
        # 保证本函数所有分支的返回字典形状一致，.audit.json 不会因为
        # 走了哪条分支而缺字段。
        return {**store_metadata, "case_retrieval_errors": base_errors}

    if salt_missing:
        # [修复：代码评审 P0-6.2 / doc 第 3.2 节 fail-safe] 盐缺失时 OOT
        # 维度已在 _build_query_fingerprint_from_state 里跳过匹配，这里只需
        # 递增计数、记录日志，仍继续执行检索（其余维度仍有效）。
        logger.error(
            "VMCORE_CASE_HMAC_SALT is not configured; OOT module dimension "
            "skipped for this turn's case-memory query."
        )
        base_errors += 1

    # 同签名防抖：_initial_step0_text 每轮读取的是固定不变的首条消息，一旦
    # signature_class 确定下来，后续每一轮的查询指纹在 Phase 0b 当前实现下
    # 实质不变（oot_modules_step0 同样在 Step 0 之后不再变化）。若不防抖，
    # shadow_case_hits 会每轮追加一条内容完全重复的记录，徒增审计文件体积、
    # 不提供任何新信息。这里只在"签名类别变化"时才重新检索；同签名类别
    # 下的后续轮次直接跳过，不追加新的 shadow_case_hits 条目。
    prior_hits = state.get("shadow_case_hits") or []
    if prior_hits:
        last_signature_class = (prior_hits[-1].get("query_fingerprint") or {}).get(
            "signature_class"
        )
        if last_signature_class == query_fingerprint.signature_class:
            return {**store_metadata, "case_retrieval_errors": base_errors}

    try:
        from src.case_memory.retriever import retrieve_case_hints

        result = retrieve_case_hints(query_fingerprint, case_retriever)
    except Exception as exc:  # fail-open：检索失败不影响核心推理
        logger.warning("Case-memory retrieval failed: %s", exc)
        return {**store_metadata, "case_retrieval_errors": base_errors + 1}

    # [P1-3 修复] 逐维分随 hints 一并带回 shadow_case_hits，不进入 CaseHint
    # 模型本身（extra="forbid"的精简视图，调试字段不应混入其中）。
    hints_with_breakdown = []
    for hint in result.hints:
        hint_dump = hint.model_dump()
        hint_dump["score_breakdown"] = result.score_breakdowns.get(hint.case_id, {})
        hints_with_breakdown.append(hint_dump)

    hit_entry = {
        "query_fingerprint": query_fingerprint.model_dump(),
        "hints": hints_with_breakdown,
        "cross_signature_top1": result.cross_signature_top1,
    }
    return {
        **store_metadata,
        "case_retrieval_errors": base_errors,
        "shadow_case_hits": [hit_entry],
    }


async def call_llm_analysis(
    state: AgentState,
    llm,
    *,
    case_retriever: object | None = None,
    case_memory_mode: str = "off",
) -> dict:
    """``call_llm_analysis`` 薄外层 wrapper（Phase 0b，doc 第 5 节）。

    先执行既有核心推理逻辑（``_call_llm_analysis_core``，完全不感知案例
    记忆），再按需叠加案例记忆 Shadow 检索的只读副作用，单一出口合并
    ``{**case_memory_updates, **core_result}``。``case_memory_mode == "off"``
    （默认）或未传入 ``case_retriever`` 时与改造前逐字节一致。
    """
    core_result = await _call_llm_analysis_core(state, llm)
    case_memory_updates = _case_memory_updates(state, case_retriever, case_memory_mode)
    return {**case_memory_updates, **core_result}


async def structure_reasoning_content(state: AgentState, llm) -> dict:
    """
    使用推理 LLM 将纯文本 reasoning_content 结构化为 VMCoreAnalysisStep。

    当模型返回空 content 但有纯文本 reasoning_content 时，
    此节点接收该文本并通过同一个推理 LLM 将其转换为结构化的分析步骤。

    Args:
        state: AgentState，包含 reasoning_to_structure 和 reasoning_additional_kwargs
        llm: 推理 LLM 实例（与主分析节点共用）

    Returns:
        dict: 包含 messages、reasoning_to_structure(清空) 等状态更新
    """
    reasoning = state.get("reasoning_to_structure", "")
    original_kwargs = state.get("reasoning_additional_kwargs", {}) or {}
    current_step = state.get("step_count", 0)
    is_last_step = state.get("is_last_step", False)
    # 与 call_llm_analysis 相同的强制收口判定：本节点可能经由
    # reasoning_to_structure 早退路径进入，此时 flag 尚未置位，
    # 因此直接根据 no_progress_streak 重新计算。
    wrapup_triggered = (
        int(state.get("no_progress_streak", 0)) >= NO_PROGRESS_STREAK_LIMIT
    )
    effective_last_step = bool(is_last_step) or wrapup_triggered

    logger.info(
        f"Starting {structure_reasoning_node} node execution (step {current_step})..."
    )
    logger.debug(
        f"Reasoning to structure (first 200 chars): {(reasoning or '')[:200]}..."
    )

    curr_token_usage = 0

    # 构建简化结构化提示（只提取核心字段）

    force_conclusion = build_structure_reasoning_force_conclusion(
        is_last_step=effective_last_step
    )

    system_prompt = simplified_structure_reasoning_prompt().format(
        current_step=current_step,
        force_conclusion=force_conclusion,
    )
    system_prompt += "\n\n" + build_executor_state_section(state)
    issued_exemption = None if effective_last_step else issued_terminate_exemption(state)
    if str(state.get("report_language", "eng")).lower() == "zh":
        from .prompt_builder import CHINESE_REPORT_RULE

        system_prompt += "\n\n" + CHINESE_REPORT_RULE

    # 只发送最小上下文：系统提示 + 待结构化的 reasoning 文本。
    # 该节点只做"文本 reasoning → JSON"的转换，强制关闭 thinking，避免再耗输出预算。
    settings = get_settings()
    budget_config = LLMBudgetConfig(
        context_window=settings.reasoning_context_window,
        max_output_tokens=8192,
        min_thinking_output_tokens=2048,
        thinking_enabled=False,
        reasoning_effort="low",
        safety_margin_tokens=2048,
        min_output_tokens=2048,
        max_text_output_tokens=8192,
        reasoning_history_keep=0,
    )
    system_message_obj = SystemMessage(content=system_prompt)
    try:
        compressed, budget = prepare_messages_for_llm(
            system_message_obj,
            [HumanMessage(content=reasoning)],
            budget_config,
        )
        messages_to_send = [system_message_obj, *compressed]
        chat_with_structured = _build_structured_chain(
            llm,
            budget,
            send_thinking_field=settings.sends_thinking_field,
        )
    except ContextBudgetError as exc:
        logger.error(f"Context budget error in structure node: {exc}")
        return {
            "step_count": 0,
            "token_usage": 0,
            "reasoning_to_structure": None,
            "reasoning_additional_kwargs": None,
            "error": {
                "message": str(exc),
                "node": structure_reasoning_node,
                "is_error": True,
            },
        }
    logger.info(
        f"Prepared structured reasoning request: prompt_est={budget.prompt_tokens} "
        f"max_tokens={budget.max_tokens} thinking={budget.thinking}"
    )

    try:
        output_data = await ainvoke_with_retry(chat_with_structured, messages_to_send)
        if output_data is None:
            raise ValueError(
                f"ainvoke_with_retry returned None for structured output. "
                f"Reasoning length: {len(reasoning or '')} chars."
            )
        llm_step = cast(VMCoreLLMAnalysisStep, output_data["parsed"])
        raw_chat_message = cast(AIMessage, output_data["raw"])

        usage_metadata = getattr(raw_chat_message, "usage_metadata", {}) or {}
        curr_token_usage = usage_metadata.get("total_tokens", 0)
        prompt_tokens_actual = usage_metadata.get("input_tokens") or usage_metadata.get(
            "prompt_tokens"
        )
        if prompt_tokens_actual:
            calibrate_chars_per_token(
                budget.prompt_chars, int(prompt_tokens_actual)
            )
        logger.info(
            f"[llm] structure usage prompt={prompt_tokens_actual} "
            f"completion={usage_metadata.get('output_tokens')} "
            f"total={curr_token_usage} max_tokens={budget.max_tokens}"
        )

        if llm_step is None:
            content = raw_chat_message.content
            content_str = content if isinstance(content, str) else json.dumps(content)
            llm_step = repair_structured_output(
                content_str,
                model_class=VMCoreLLMAnalysisStep,
                log_prefix=structure_reasoning_node,
            )

        if llm_step is None:
            raise ValueError(
                f"Chat model failed to structure reasoning. "
                f"Raw: {repr(raw_chat_message.content[:200])}"
            )

        audit_counts = dict(state.get("value_conflict_audit_counts") or {})
        llm_step = apply_executor_consistency_audit(
            llm_step,
            cast(dict[str, Any], state),
            log_prefix=structure_reasoning_node,
        )
        llm_step = apply_value_conflict_audit(
            llm_step,
            cast(dict[str, Any], state),
            log_prefix=structure_reasoning_node,
            force_wrapup=effective_last_step,
            audit_counts=audit_counts,
        )
        remaining_value_conflicts = unresolved_value_conflicts(
            llm_step, cast(dict[str, Any], state)
        )

        # 强制覆盖 step_id 为当前实际步数，chat 模型可能输出错误值
        llm_step.step_id = current_step

        analysis_result, managed_updates = project_managed_analysis_step(
            llm_step,
            cast(dict[str, Any], state),
            original_reasoning=reasoning or "",
        )

        logger.info(
            f"structure_reasoning_node: Successfully structured reasoning content. "
            f"LLM Analysis Result: {analysis_result.model_dump_json(indent=2)}"
        )

        # 构建 tool_calls（与 call_llm_analysis 相同逻辑）
        tool_calls = build_tool_calls(
            analysis_result,
            is_last_step=effective_last_step,
            log_prefix=structure_reasoning_node,
        )

        # 收口轮兜底：本节点是"纯文本 reasoning → 结构化"的降级通路，
        # 更容易丢失终止字段；此处不再追加 LLM 调用，只做确定性合成。
        if effective_last_step and not tool_calls:
            analysis_result = apply_fallback_conclusion_synthesis(
                analysis_result,
                cast(dict[str, Any], state),
                log_prefix=f"{structure_reasoning_node}:",
            )

        # 使用原始的 additional_kwargs（含 reasoning_content）以确保
        # 下一轮 DeepSeek-Reasoner 调用时 assistant 消息包含 reasoning_content
        response = AIMessage(
            content=_serialize_step_for_message(analysis_result),
            tool_calls=tool_calls,
            additional_kwargs=original_kwargs,
        )

    except Exception as e:
        logger.error(f"Error in structure_reasoning_node: {e}", exc_info=True)
        return {
            "step_count": 0,
            "token_usage": curr_token_usage,
            "reasoning_to_structure": None,
            "reasoning_additional_kwargs": None,
            "error": {
                "message": str(e),
                "node": structure_reasoning_node,
                "is_error": True,
            },
        }

    return {
        "step_count": 0,  # 步数已在 llm_analysis_node 中计入
        "token_usage": curr_token_usage,
        "messages": [response],
        "reasoning_to_structure": None,
        "reasoning_additional_kwargs": None,
        **managed_updates,
        # 模型已显式核对的取值级矛盾不再保留在状态中（见 unresolved_value_conflicts）。
        "value_conflicts": remaining_value_conflicts,
        "value_conflict_audit_counts": audit_counts,
        # 强制收口标志：保证 should_continue 不再重试，直接 __end__。
        "force_terminal_wrapup": wrapup_triggered,
        **_exemption_flag_updates(state, issued_exemption),
        "error": None,
    }
