"""
FindingValidator control-loop tests, using a scripted FakeProvider so they
run with no network access and no API key — the loop's termination logic is
what's under test, not any real model's behavior.
"""

from lynexpt.agent.models import AssistantTurn, ToolCall, Verdict
from lynexpt.agent.providers.base import LLMProvider
from lynexpt.agent.tools import ToolContext
from lynexpt.agent.validator import FindingValidator
from lynexpt.core.scope import ScopeEngine


class FakeProvider(LLMProvider):
    """Replays a fixed script of AssistantTurns, one per `complete()` call."""

    name = "fake"

    def __init__(self, script: list[AssistantTurn] | None = None, exc: Exception | None = None):
        self.script = script or []
        self.exc = exc
        self.calls = 0

    async def complete(self, messages, tool_specs, system):
        if self.exc is not None:
            raise self.exc
        turn = self.script[min(self.calls, len(self.script) - 1)]
        self.calls += 1
        return turn


def _scope() -> ScopeEngine:
    return ScopeEngine(["allowed.test"], [], [])


def _ctx(max_calls=8) -> ToolContext:
    return ToolContext(scope_engine=_scope(), max_calls=max_calls)


async def test_immediate_verdict_ends_loop_in_one_round():
    provider = FakeProvider(
        [
            AssistantTurn(
                text=None,
                tool_calls=[
                    ToolCall(
                        id="1",
                        name="submit_verdict",
                        arguments={
                            "verdict": "false_positive",
                            "reasoning": "no reflection observed",
                        },
                    ),
                ],
                stop_reason="tool_use",
            ),
        ]
    )
    validator = FindingValidator(provider, max_tool_calls=8)
    outcome = await validator.validate(42, "some finding", _ctx())

    assert outcome.verdict == Verdict.FALSE_POSITIVE
    assert outcome.reasoning == "no reflection observed"
    assert provider.calls == 1


async def test_tool_call_then_verdict():
    provider = FakeProvider(
        [
            AssistantTurn(
                text=None,
                tool_calls=[
                    ToolCall(id="1", name="dns_lookup", arguments={"hostname": "allowed.test"}),
                ],
                stop_reason="tool_use",
            ),
            AssistantTurn(
                text=None,
                tool_calls=[
                    ToolCall(
                        id="2",
                        name="submit_verdict",
                        arguments={"verdict": "confirmed", "reasoning": "resolves as expected"},
                    ),
                ],
                stop_reason="tool_use",
            ),
        ]
    )
    validator = FindingValidator(provider, max_tool_calls=8)
    outcome = await validator.validate(1, "finding", _ctx())

    assert outcome.verdict == Verdict.CONFIRMED
    assert outcome.tool_call_count == 1
    assert provider.calls == 2


async def test_model_stops_without_verdict_is_inconclusive_not_a_guess():
    provider = FakeProvider(
        [
            AssistantTurn(text="I'm not sure, giving up.", tool_calls=[], stop_reason="end_turn"),
        ]
    )
    validator = FindingValidator(provider, max_tool_calls=8)
    outcome = await validator.validate(1, "finding", _ctx())

    assert outcome.verdict == Verdict.INCONCLUSIVE
    assert "giving up" in outcome.reasoning


async def test_provider_error_is_inconclusive_with_error_set():
    provider = FakeProvider(exc=RuntimeError("connection reset"))
    validator = FindingValidator(provider, max_tool_calls=8)
    outcome = await validator.validate(1, "finding", _ctx())

    assert outcome.verdict == Verdict.INCONCLUSIVE
    assert outcome.error == "connection reset"


async def test_tool_budget_exhaustion_still_forces_a_terminating_round():
    # The model keeps trying to call tools forever; the loop must still end
    # (via the tool-budget-exhausted message telling it to submit) rather than
    # spin, and the tool context's own budget must never be exceeded.
    endless_tool_call = AssistantTurn(
        text=None,
        tool_calls=[ToolCall(id="x", name="dns_lookup", arguments={"hostname": "allowed.test"})],
        stop_reason="tool_use",
    )
    provider = FakeProvider(
        [endless_tool_call]
    )  # FakeProvider repeats the last script entry forever
    ctx = _ctx(max_calls=2)
    validator = FindingValidator(provider, max_tool_calls=2)
    outcome = await validator.validate(1, "finding", ctx)

    assert outcome.verdict == Verdict.INCONCLUSIVE
    assert ctx.calls_made <= 2  # never exceeded, even though the model asked for far more


async def test_malformed_verdict_value_falls_back_to_inconclusive():
    provider = FakeProvider(
        [
            AssistantTurn(
                text=None,
                tool_calls=[
                    ToolCall(
                        id="1",
                        name="submit_verdict",
                        arguments={"verdict": "definitely_yes", "reasoning": "x"},
                    ),
                ],
                stop_reason="tool_use",
            ),
        ]
    )
    validator = FindingValidator(provider, max_tool_calls=8)
    outcome = await validator.validate(1, "finding", _ctx())

    assert outcome.verdict == Verdict.INCONCLUSIVE
