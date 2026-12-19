"""Primary + Secondary Dual-Model Router for Skydiving.

Default assignment:
- Primary (主模型): Gemini 4 Neon (`thinking_level="high"`)
  Handles high-level planning, complex reasoning, UI/screen strategy, and error recovery.
- Secondary (副模型): Gemini Helium (`thinking_level="medium"`)
  Handles fast action execution, code/text edits, routine tool calls, and parallel subtasks.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any

from .config import ModelSlotConfig, SkydivingConfig


class TaskKind(str, Enum):
    PLANNING = "planning"
    REASONING = "reasoning"
    SCREEN_STRATEGY = "screen_strategy"
    ERROR_RECOVERY = "error_recovery"
    ACTION_EXECUTION = "action_execution"
    TEXT_EDIT = "text_edit"
    CODE_EDIT = "code_edit"
    TOOL_CALL = "tool_call"
    PARALLEL_SUBTASK = "parallel_subtask"


PRIMARY_TASK_KINDS = frozenset(
    {
        TaskKind.PLANNING,
        TaskKind.REASONING,
        TaskKind.SCREEN_STRATEGY,
        TaskKind.ERROR_RECOVERY,
    }
)

SECONDARY_TASK_KINDS = frozenset(
    {
        TaskKind.ACTION_EXECUTION,
        TaskKind.TEXT_EDIT,
        TaskKind.CODE_EDIT,
        TaskKind.TOOL_CALL,
        TaskKind.PARALLEL_SUBTASK,
    }
)


@dataclass(slots=True)
class RouteDecision:
    role: str  # "primary" | "secondary"
    task_kind: str
    provider: str
    model: str
    thinking_level: str | None
    reason: str
    escalated: bool = False
    max_output_tokens: int = 65536
    timeout_seconds: int = 120
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "role": self.role,
            "task_kind": self.task_kind,
            "provider": self.provider,
            "model": self.model,
            "thinking_level": self.thinking_level,
            "reason": self.reason,
            "escalated": self.escalated,
            "max_output_tokens": self.max_output_tokens,
            "timeout_seconds": self.timeout_seconds,
            "metadata": self.metadata,
        }


class DualModelRouter:
    """Routes tasks cleanly between Primary and Secondary model slots with escalation."""

    def __init__(self, config: SkydivingConfig) -> None:
        self.config = config

    def route(
        self,
        task_kind: str | TaskKind,
        *,
        previous_error: str | None = None,
        confidence: float | None = None,
        retry_count: int = 0,
        force_role: str | None = None,
        provider_override: str | None = None,
        model_override: str | None = None,
        thinking_level_override: str | None = None,
    ) -> RouteDecision:
        kind_str = task_kind.value if isinstance(task_kind, TaskKind) else str(task_kind).strip().lower()
        dm = self.config.dual_model

        if not dm.enabled:
            return self._build(
                dm.primary,
                kind_str,
                reason="dual_model disabled; routing all tasks to primary",
                escalated=False,
                provider_override=provider_override,
                model_override=model_override,
                thinking_level_override=thinking_level_override,
            )

        if force_role in ("primary", "secondary"):
            slot = dm.primary if force_role == "primary" else dm.secondary
            return self._build(
                slot,
                kind_str,
                reason=f"explicit force_role='{force_role}'",
                escalated=False,
                provider_override=provider_override,
                model_override=model_override,
                thinking_level_override=thinking_level_override,
            )

        # Escalation paths from Secondary -> Primary
        if previous_error and dm.escalate_on_error:
            return self._build(
                dm.primary,
                kind_str,
                reason="escalated to primary after secondary error",
                escalated=True,
                provider_override=provider_override,
                model_override=model_override,
                thinking_level_override=thinking_level_override,
                metadata={"previous_error_present": True},
            )
        if confidence is not None and confidence < dm.escalate_on_low_confidence:
            return self._build(
                dm.primary,
                kind_str,
                reason=(
                    f"escalated to primary: confidence {confidence:.2f} < "
                    f"threshold {dm.escalate_on_low_confidence:.2f}"
                ),
                escalated=True,
                provider_override=provider_override,
                model_override=model_override,
                thinking_level_override=thinking_level_override,
            )
        if retry_count > dm.max_secondary_retries:
            return self._build(
                dm.primary,
                kind_str,
                reason=(
                    f"escalated to primary: retry_count {retry_count} > "
                    f"max_secondary_retries {dm.max_secondary_retries}"
                ),
                escalated=True,
                provider_override=provider_override,
                model_override=model_override,
                thinking_level_override=thinking_level_override,
            )

        if kind_str in {k.value for k in SECONDARY_TASK_KINDS}:
            return self._build(
                dm.secondary,
                kind_str,
                reason=f"routine/fast task '{kind_str}' assigned to secondary",
                escalated=False,
                provider_override=provider_override,
                model_override=model_override,
                thinking_level_override=thinking_level_override,
            )

        if kind_str in {k.value for k in PRIMARY_TASK_KINDS}:
            return self._build(
                dm.primary,
                kind_str,
                reason=f"complex/strategic task '{kind_str}' assigned to primary",
                escalated=False,
                provider_override=provider_override,
                model_override=model_override,
                thinking_level_override=thinking_level_override,
            )

        # Safe default for unknown task kinds: Primary handles ambiguity
        return self._build(
            dm.primary,
            kind_str,
            reason=f"unknown task_kind '{kind_str}'; defaulting to primary",
            escalated=False,
            provider_override=provider_override,
            model_override=model_override,
            thinking_level_override=thinking_level_override,
        )

    def _build(
        self,
        slot: ModelSlotConfig,
        kind_str: str,
        *,
        reason: str,
        escalated: bool,
        provider_override: str | None = None,
        model_override: str | None = None,
        thinking_level_override: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> RouteDecision:
        provider = provider_override or slot.provider
        if provider not in self.config.providers:
            raise ValueError(f"unknown provider override: '{provider}'")
        return RouteDecision(
            role=slot.role,
            task_kind=kind_str,
            provider=provider,
            model=model_override or slot.model,
            thinking_level=thinking_level_override or slot.thinking_level,
            reason=reason,
            escalated=escalated,
            max_output_tokens=slot.max_output_tokens,
            timeout_seconds=slot.timeout_seconds,
            metadata=metadata or {},
        )
