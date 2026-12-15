from __future__ import annotations

import json
from typing import Any

from lynexpt.agent.models import AssistantTurn, ToolCall
from lynexpt.agent.providers.base import LLMProvider, ProviderUnavailable
from lynexpt.core.logging import get_logger

logger = get_logger(__name__)

DEFAULT_MODEL = "gpt-4.1"


class OpenAIProvider(LLMProvider):
    name = "openai"

    def __init__(self, api_key: str, model: str | None = None):
        try:
            import openai  # noqa: F401 (import error is the actual check)
        except ImportError as exc:
            raise ProviderUnavailable(
                "openai package is not installed — `uv sync --extra agent`"
            ) from exc
        if not api_key:
            raise ProviderUnavailable("OPENAI_API_KEY is not set")
        self._client = openai.AsyncOpenAI(api_key=api_key)
        self.model = model or DEFAULT_MODEL

    @staticmethod
    def _to_function_tools(tool_specs: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return [
            {
                "type": "function",
                "function": {
                    "name": spec["name"],
                    "description": spec["description"],
                    "parameters": spec["input_schema"],
                },
            }
            for spec in tool_specs
        ]

    def _to_native_messages(
        self, messages: list[dict[str, Any]], system: str
    ) -> list[dict[str, Any]]:
        native: list[dict[str, Any]] = [{"role": "system", "content": system}]
        for msg in messages:
            role = msg["role"]
            if role == "user":
                native.append({"role": "user", "content": msg["content"]})
            elif role == "assistant":
                entry: dict[str, Any] = {"role": "assistant", "content": msg.get("text") or None}
                if msg.get("tool_calls"):
                    entry["tool_calls"] = [
                        {
                            "id": tc.id,
                            "type": "function",
                            "function": {"name": tc.name, "arguments": json.dumps(tc.arguments)},
                        }
                        for tc in msg["tool_calls"]
                    ]
                native.append(entry)
            elif role == "tool_results":
                for r in msg["results"]:
                    native.append({"role": "tool", "tool_call_id": r.call_id, "content": r.output})
        return native

    async def complete(
        self,
        messages: list[dict[str, Any]],
        tool_specs: list[dict[str, Any]],
        system: str,
    ) -> AssistantTurn:
        response = await self._client.chat.completions.create(
            model=self.model,
            messages=self._to_native_messages(messages, system),
            tools=self._to_function_tools(tool_specs),
            tool_choice="auto",
        )
        choice = response.choices[0]
        message = choice.message
        tool_calls: list[ToolCall] = []
        for tc in message.tool_calls or []:
            try:
                args = json.loads(tc.function.arguments or "{}")
            except json.JSONDecodeError:
                args = {}
            tool_calls.append(ToolCall(id=tc.id, name=tc.function.name, arguments=args))
        stop_reason = "tool_use" if tool_calls else (choice.finish_reason or "end_turn")
        return AssistantTurn(text=message.content, tool_calls=tool_calls, stop_reason=stop_reason)
