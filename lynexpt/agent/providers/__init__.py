from __future__ import annotations

from lynexpt.agent.providers.base import LLMProvider, ProviderUnavailable

_REGISTRY = {"anthropic", "openai"}


def get_provider(name: str, api_key: str | None, model: str | None = None) -> LLMProvider:
    """
    Instantiate a provider by name. Raises ProviderUnavailable (not a generic
    exception) whenever the caller's fault is "wrong config", so the
    orchestrator can log it as a configuration problem rather than a scan
    failure and skip validation for the run instead of crashing it.
    """
    if name == "anthropic":
        from lynexpt.agent.providers.anthropic_provider import AnthropicProvider

        return AnthropicProvider(api_key=api_key, model=model)
    if name == "openai":
        from lynexpt.agent.providers.openai_provider import OpenAIProvider

        return OpenAIProvider(api_key=api_key, model=model)
    raise ProviderUnavailable(
        f"Unknown agent provider {name!r}. Known providers: {', '.join(sorted(_REGISTRY))}"
    )


__all__ = ["LLMProvider", "ProviderUnavailable", "get_provider"]
