"""
Provider abstraction: the validator's control loop (`validator.py`) never
imports an SDK directly. It only talks to this interface, so switching models
— or running two providers side by side to cross-check a verdict — never
touches the loop or the tool safety layer.

Wire format note: `messages` is a normalized, provider-agnostic transcript —
list of {"role": "user" | "assistant" | "tool_results", ...} dicts — built by
the validator. Each adapter is responsible for translating it to and from its
own SDK's native format on every call; nothing about that translation is
shared, because Anthropic's tool_use/tool_result blocks and OpenAI's
tool_calls/tool role are different enough that a shared abstraction would
just be a leaky third format.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any

from lynexpt.agent.models import AssistantTurn


class ProviderUnavailable(Exception):
    """SDK not installed, or no API key configured for it."""


class LLMProvider(ABC):
    name: str

    @abstractmethod
    async def complete(
        self,
        messages: list[dict[str, Any]],
        tool_specs: list[dict[str, Any]],
        system: str,
    ) -> AssistantTurn: ...
