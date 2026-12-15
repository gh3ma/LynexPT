"""
Wires FindingValidator into a scan: picks which findings are worth validating,
builds their context, runs the loop, and persists the result.

Kept out of validator.py so the loop stays testable with no DB and no scope
engine. Kept out of engine.py so the orchestration engine doesn't need to know
anything about LLM providers — it only calls `run_agent_validation()` and gets
back a plain summary to log.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from lynexpt.agent.providers import ProviderUnavailable, get_provider
from lynexpt.agent.tools import ToolContext
from lynexpt.agent.validator import FindingValidator
from lynexpt.core.logging import get_logger
from lynexpt.core.scope import ScopeEngine
from lynexpt.models.evidence import Evidence, EvidenceType
from lynexpt.models.finding import Confidence, Finding, FindingStatus

logger = get_logger(__name__)

_SEVERITY_ORDER = ["info", "low", "medium", "high", "critical"]


@dataclass
class AgentValidationConfig:
    enabled: bool = False
    provider: str = "anthropic"
    model: str | None = None
    api_key: str | None = None
    max_findings: int = 5
    min_severity: str = "medium"
    max_tool_calls: int = 8
    timeout_seconds: int = 15


@dataclass
class AgentValidationSummary:
    attempted: int = 0
    confirmed: int = 0
    false_positive: int = 0
    inconclusive: int = 0
    skipped_reason: str | None = None
    log_lines: list[str] = field(default_factory=list)


def _build_finding_context(finding: Finding, evidence_rows: list[Evidence]) -> str:
    lines = [
        f"tool: {finding.tool}",
        f"title: {finding.title}",
        f"severity: {finding.severity.value if finding.severity else 'unknown'}",
        f"host: {finding.host or 'n/a'}",
        f"url: {finding.url or 'n/a'}",
        f"template/matcher: {finding.template or 'n/a'} / {finding.matcher or 'n/a'}",
    ]
    if finding.description:
        lines.append(f"description: {finding.description}")
    if evidence_rows:
        lines.append("scanner-reported evidence (unverified — this is what you are checking):")
        for ev in evidence_rows[:5]:
            lines.append(f"  [{ev.evidence_type.value}] {(ev.content or '')[:500]}")
    return "\n".join(lines)


def _meets_severity(finding: Finding, min_severity: str) -> bool:
    try:
        return _SEVERITY_ORDER.index(finding.severity.value) >= _SEVERITY_ORDER.index(min_severity)
    except ValueError:
        return True  # unknown severity value: don't silently drop it


async def run_agent_validation(
    scan_id: int,
    scope_engine: ScopeEngine,
    session_factory: async_sessionmaker[AsyncSession],
    config: AgentValidationConfig,
) -> AgentValidationSummary:
    summary = AgentValidationSummary()

    if not config.enabled:
        summary.skipped_reason = "disabled by profile"
        return summary
    if not config.api_key:
        summary.skipped_reason = f"no API key configured for provider {config.provider!r}"
        return summary

    try:
        provider = get_provider(config.provider, api_key=config.api_key, model=config.model)
    except ProviderUnavailable as exc:
        summary.skipped_reason = str(exc)
        return summary

    async with session_factory() as session:
        result = await session.execute(
            select(Finding).where(
                Finding.scan_id == scan_id,
                Finding.status == FindingStatus.OPEN,
                Finding.original_finding_id.is_(None),  # canonical rows only, not occurrences
            )
        )
        findings = [f for f in result.scalars().all() if _meets_severity(f, config.min_severity)]

    findings.sort(key=lambda f: _SEVERITY_ORDER.index(f.severity.value), reverse=True)
    findings = findings[: config.max_findings]

    validator = FindingValidator(
        provider=provider,
        max_tool_calls=config.max_tool_calls,
        timeout_seconds=config.timeout_seconds,
    )

    for finding in findings:
        async with session_factory() as session:
            ev_result = await session.execute(
                select(Evidence).where(Evidence.finding_id == finding.id)
            )
            evidence_rows = list(ev_result.scalars().all())

        context = _build_finding_context(finding, evidence_rows)
        tool_context = ToolContext(
            scope_engine=scope_engine,
            max_calls=config.max_tool_calls,
            timeout_seconds=config.timeout_seconds,
        )
        outcome = await validator.validate(finding.id, context, tool_context)
        summary.attempted += 1

        async with session_factory() as session:
            db_finding = await session.get(Finding, finding.id)
            if db_finding is None:
                continue
            if outcome.verdict.value == "confirmed":
                db_finding.status = FindingStatus.CONFIRMED
                db_finding.confidence = Confidence.CONFIRMED
                summary.confirmed += 1
            elif outcome.verdict.value == "false_positive":
                db_finding.status = FindingStatus.FALSE_POSITIVE
                summary.false_positive += 1
            else:
                summary.inconclusive += 1

            session.add(
                Evidence(
                    finding_id=finding.id,
                    evidence_type=EvidenceType.POC_OUTPUT,
                    title=f"Agent validation ({provider.name}): {outcome.verdict.value}",
                    content=outcome.reasoning[:4000],
                    source=f"agent:{provider.name}",
                    validated=True,
                    redacted=True,
                )
            )
            await session.commit()

        summary.log_lines.append(
            f"finding #{finding.id} ({finding.title[:60]}): {outcome.verdict.value} "
            f"[{outcome.tool_call_count} tool calls]"
        )

    return summary
