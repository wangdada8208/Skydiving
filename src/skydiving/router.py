"""Provider-agnostic router with optional Primary + Secondary dual-model routing."""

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


PRIMARY_TASK_KINDS = frozenset({TaskKind.PLANNING, TaskKind.REASONING, TaskKind.SCREEN_STRATEGY, TaskKind.ERROR_RECOVERY})
SECONDARY_TASK_KINDS = frozenset({
    TaskKind.ACTION_EXECUTION, TaskKind.TEXT_EDIT, TaskKind.CODE_EDIT, TaskKind.TOOL_CALL, TaskKind.PARALLEL_SUBTASK,
})
_PRIMARY_VALUES: frozenset[str] = frozenset(k.value for k in PRIMARY_TASK_KINDS)
_SECONDARY_VALUES: frozenset[str] = frozenset(k.value for k in SECONDARY_TASK_KINDS)


@dataclass(slots=True)
class RouteDecision:
    role: str
    task_kind: str
    provider: str
    model: str
    thinking_level: str | None
    reason: str
    escalated: bool = False
    max_output_tokens: int = 16384
    timeout_seconds: int = 120
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "role": self.role, "task_kind": self.task_kind, "provider": self.provider,
            "model": self.model, "thinking_level": self.thinking_level, "reason": self.reason,
            "escalated": self.escalated, "max_output_tokens": self.max_output_tokens,
            "timeout_seconds": self.timeout_seconds, "metadata": self.metadata,
        }


class DualModelRouter:
    """Routes to primary by default, or splits tasks with secondary when enabled."""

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
        dm = self.config.dual_model
        kind = task_kind.value if isinstance(task_kind, TaskKind) else task_kind.strip().lower()
        overrides = (provider_override, model_override, thinking_level_override)

        if not dm.enabled:
            if not any(overrides):
                s = dm.primary
                return RouteDecision(s.role, kind, s.provider, s.model, s.thinking_level, "dual_model disabled; routing all tasks to primary", False, s.max_output_tokens, s.timeout_seconds)
            return self._build(dm.primary, kind, "dual_model disabled; routing all tasks to primary", False, overrides)

        if force_role in ("primary", "secondary"):
            return self._build(dm.primary if force_role == "primary" else dm.secondary, kind, f"explicit force_role='{force_role}'", False, overrides)
        if previous_error and dm.escalate_on_error:
            return self._build(dm.primary, kind, "escalated to primary after secondary error", True, overrides, {"previous_error_present": True})
        if confidence is not None and confidence < dm.escalate_on_low_confidence:
            return self._build(dm.primary, kind, f"escalated to primary: confidence {confidence:.2f} < threshold {dm.escalate_on_low_confidence:.2f}", True, overrides)
        if retry_count > dm.max_secondary_retries:
            return self._build(dm.primary, kind, f"escalated to primary: retry_count {retry_count} > max_secondary_retries {dm.max_secondary_retries}", True, overrides)
        if kind in _SECONDARY_VALUES:
            return self._build(dm.secondary, kind, f"routine/fast task '{kind}' assigned to secondary", False, overrides)
        if kind in _PRIMARY_VALUES:
            return self._build(dm.primary, kind, f"complex/strategic task '{kind}' assigned to primary", False, overrides)
        return self._build(dm.primary, kind, f"unknown task_kind '{kind}'; defaulting to primary", False, overrides)

    def _build(
        self,
        slot: ModelSlotConfig,
        kind: str,
        reason: str,
        escalated: bool,
        overrides: tuple[str | None, str | None, str | None],
        metadata: dict[str, Any] | None = None,
    ) -> RouteDecision:
        prov_ov, model_ov, think_ov = overrides
        provider = prov_ov or slot.provider
        if provider not in self.config.providers:
            raise ValueError(f"unknown provider override: '{provider}'")
        return RouteDecision(
            slot.role, kind, provider, model_ov or slot.model, think_ov or slot.thinking_level,
            reason, escalated, slot.max_output_tokens, slot.timeout_seconds, metadata or {},
        )
