from __future__ import annotations

from typing import Any

from lynexpt.agent.models import AssistantTurn, ToolCall
from lynexpt.agent.providers.base import LLMProvider, ProviderUnavailable
from lynexpt.core.logging import get_logger

logger = get_logger(__name__)

DEFAULT_MODEL = "claude-sonnet-5-5"


class AnthropicProvider(LLMProvider):
    name = "anthropic"

    def __init__(self, api_key: str, model: str | None = None):
        try:
            import anthropic  # noqa: F401 (import error is the actual check)
        except ImportError as exc:
            raise ProviderUnavailable(
                "anthropic package is not installed — `uv sync --extra agent`"
            ) from exc
        if not api_key:
            raise ProviderUnavailable("ANTHROPIC_API_KEY is not set")
        self._client = anthropic.AsyncAnthropic(api_key=api_key)
        self.model = model or DEFAULT_MODEL

    def _to_native_messages(self, messages: list[dict[str, Any]]) -> list[dict[str, Any]]:
        native: list[dict[str, Any]] = []
        for msg in messages:
            role = msg["role"]
            if role == "user":
                native.append({"role": "user", "content": msg["content"]})
            elif role == "assistant":
                blocks: list[dict[str, Any]] = []
                if msg.get("text"):
                    blocks.append({"type": "text", "text": msg["text"]})
                for tc in msg.get("tool_calls", []):
                    blocks.append(
                        {
                            "type": "tool_use",
                            "id": tc.id,
                            "name": tc.name,
                            "input": tc.arguments,
                        }
                    )
                native.append({"role": "assistant", "content": blocks})
            elif role == "tool_results":
                blocks = [
                    {
                        "type": "tool_result",
                        "tool_use_id": r.call_id,
                        "content": r.output,
                        "is_error": r.is_error,
                    }
                    for r in msg["results"]
                ]
                native.append({"role": "user", "content": blocks})
        return native

    async def complete(
        self,
        messages: list[dict[str, Any]],
        tool_specs: list[dict[str, Any]],
        system: str,
    ) -> AssistantTurn:
        response = await self._client.messages.create(
            model=self.model,
            max_tokens=1024,
            system=system,
            tools=tool_specs,
            messages=self._to_native_messages(messages),
        )
        text_parts: list[str] = []
        tool_calls: list[ToolCall] = []
        for block in response.content:
            if block.type == "text":
                text_parts.append(block.text)
            elif block.type == "tool_use":
                tool_calls.append(
                    ToolCall(id=block.id, name=block.name, arguments=block.input or {})
                )
        return AssistantTurn(
            text="\n".join(text_parts) or None,
            tool_calls=tool_calls,
            stop_reason=response.stop_reason or "end_turn",
        )
