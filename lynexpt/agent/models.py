"""
Domain types for agentic finding validation.

Kept independent of both the provider wire formats (Anthropic vs OpenAI) and
the tool implementations, so the control loop in `validator.py` can be tested
against a fake provider with no network access and no API key.
"""

from __future__ import annotations

import enum
from dataclasses import dataclass, field
from typing import Any


class Verdict(str, enum.Enum):
    CONFIRMED = "confirmed"
    FALSE_POSITIVE = "false_positive"
    # The agent ran out of budget, the provider errored, or the model
    # declined to commit to a verdict. Never silently treated as either
    # CONFIRMED or FALSE_POSITIVE — it is its own state.
    INCONCLUSIVE = "inconclusive"


@dataclass
class ToolCall:
    """One tool invocation the model requested, in normalized form."""

    id: str
    name: str
    arguments: dict[str, Any]


@dataclass
class ToolResult:
    call_id: str
    name: str
    output: str
    is_error: bool = False


@dataclass
class AssistantTurn:
    """What a provider's `complete()` returns for one round of the loop."""

    text: str | None
    tool_calls: list[ToolCall] = field(default_factory=list)
    stop_reason: str = "end_turn"  # "tool_use" | "end_turn" | "max_tokens" | "error"


@dataclass
class TranscriptStep:
    """One round of the agent loop. Kept verbatim for the audit trail."""

    role: str  # "assistant" | "tool_results"
    text: str | None = None
    tool_calls: list[ToolCall] = field(default_factory=list)
    tool_results: list[ToolResult] = field(default_factory=list)


@dataclass
class ValidationOutcome:
    finding_id: int
    verdict: Verdict
    reasoning: str
    transcript: list[TranscriptStep] = field(default_factory=list)
    tool_call_count: int = 0
    provider: str = ""
    model: str = ""
    error: str | None = None
