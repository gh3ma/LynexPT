"""
Scan orchestration engine.

Responsibilities:
- scan state and stage lifecycle
- scope enforcement
- tool invocation via BaseScanner
- importer selection (scanner output → ImportResult)
- persistence via ImportPersister
- log writing
- error handling
- pipeline progression

Scanner-specific field mapping, domain object construction, and raw artifact
handling are delegated to the importer layer (lynexpt/importers/).
"""

from datetime import UTC, datetime
from urllib.parse import urlparse

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from lynexpt.agent import AgentValidationConfig, run_agent_validation
from lynexpt.core.config import get_settings
from lynexpt.core.logging import get_logger
from lynexpt.core.scope import ScopeEngine
from lynexpt.correlation.correlator import Correlator
from lynexpt.execution.manager import get_execution_manager
from lynexpt.execution.models import ExecutionEvent, ExecutionEventType
from lynexpt.importers import (
    FfufImporter,
    HttpxImporter,
    ImportPersister,
    NmapImporter,
    NucleiImporter,
    SubfinderImporter,
    finding_record_to_normalized,
)
from lynexpt.models.finding import Confidence, Finding, FindingStatus, Severity
from lynexpt.models.scan import Scan, ScanStage, ScanStatus, StageStatus
from lynexpt.models.scan_configuration import ScanConfiguration
from lynexpt.models.scan_log import ScanLog
from lynexpt.models.target import Target
from lynexpt.normalization.normalizer import NormalizedFinding
from lynexpt.scanners.ffuf import FfufScanner
from lynexpt.scanners.httpx import HttpxScanner
from lynexpt.scanners.nmap import NmapScanner
from lynexpt.scanners.nuclei import NucleiScanner
from lynexpt.scanners.subfinder import SubfinderScanner

logger = get_logger(__name__)
settings = get_settings()


def _tool_target(raw_target: str, tool: str) -> str:
    """
    Return the correct target string for each tool.

    subfinder / nmap → hostname/domain only (strip scheme/path)
    httpx / nuclei / ffuf → pass as-is
    """
    if tool in ("subfinder", "nmap"):
        parsed = urlparse(raw_target)
        if parsed.scheme:
            return parsed.hostname or raw_target
    return raw_target


PIPELINE_STAGES = [
    ("phase_1_validation", "validation", None),
    ("phase_2_subfinder", "subfinder", "subfinder"),
    ("phase_3_httpx", "httpx", "httpx"),
    ("phase_4_nmap", "nmap", "nmap"),
    ("phase_5_nuclei", "nuclei", "nuclei"),
    ("phase_6_ffuf", "ffuf", "ffuf"),
    ("phase_7_agent_validation", "agent_validation", None),
    ("phase_8_normalization", "normalization", None),
    ("phase_9_deduplication", "deduplication", None),
    ("phase_10_correlation", "correlation", None),
    ("phase_11_reporting", "reporting", None),
]


class ScanCancelledSignal(Exception):
    """Raised internally to unwind the pipeline when cancellation is detected."""

    def __init__(self, stage_name: str | None = None):
        super().__init__(f"Scan cancelled at stage {stage_name!r}")
        self.stage_name = stage_name


async def _write_log(
    session_factory,
    scan_id: int,
    message: str,
    level: str = "info",
    stage: str | None = None,
) -> None:
    async with session_factory() as session:
        session.add(ScanLog(scan_id=scan_id, message=message, level=level, stage=stage))
        await session.commit()


async def _record_quality_finding(
    session_factory,
    scan_id: int,
    target_id: int,
    host: str,
    warning_text: str,
) -> None:
    """
    Turn a suspicious nmap result into a Finding, not just a log line.

    Findings are the only thing Phase 7's agent validation looks at — a
    warning that only lives in ScanLog or ScanStage.quality_warning is
    visible to a human reading the scan, but invisible to the agent that
    could actually check it with an independent tcp_connect. One Finding per
    suspicious host (never per port — a suspicious *result* is one claim
    about reliability, not many).
    """
    async with session_factory() as session:
        session.add(
            Finding(
                target_id=target_id,
                scan_id=scan_id,
                title=f"nmap port-scan results for {host} flagged as possibly "
                f"unreliable (middlebox/WAF signatures)",
                description=warning_text,
                severity=Severity.LOW,
                confidence=Confidence.LOW,
                status=FindingStatus.OPEN,
                tool="quality_heuristic",
                host=host,
            )
        )
        await session.commit()


async def _checkpoint(scan_id: int, stage_name: str | None = None) -> None:
    """Abort the pipeline if cancellation was requested. Called before each stage."""
    if await get_execution_manager().registry.is_cancel_requested(scan_id):
        raise ScanCancelledSignal(stage_name)


def _make_event_logger(session_factory, scan_id: int):
    """
    Bridge execution events into the existing ScanLog, rather than standing up a
    parallel logging system. Only lifecycle events are persisted; per-line stream
    events would flood the log table.
    """
    persisted = {
        ExecutionEventType.TOOL_TIMEOUT: "error",
        ExecutionEventType.TOOL_CANCELLED: "warn",
        ExecutionEventType.TOOL_FAILED: "error",
    }

    async def callback(event: ExecutionEvent) -> None:
        level = persisted.get(event.event_type)
        if level is None:
            return
        await _write_log(
            session_factory,
            scan_id,
            f"{event.tool_name}: {event.message}",
            level,
            event.stage_name,
        )

    return callback


async def _get_or_create_stage(
    session: AsyncSession,
    scan_id: int,
    name: str,
    tool: str | None,
) -> ScanStage:
    result = await session.execute(
        select(ScanStage).where(ScanStage.scan_id == scan_id, ScanStage.name == name)
    )
    stage = result.scalar_one_or_none()
    if not stage:
        stage = ScanStage(scan_id=scan_id, name=name, tool=tool, status=StageStatus.PENDING)
        session.add(stage)
        await session.flush()
    return stage


async def run_scan(scan_id: int, session_factory) -> None:
    """Run all pipeline stages for scan_id."""
    async with session_factory() as session:
        scan = await session.get(Scan, scan_id)
        if not scan:
            logger.error("scan_not_found", scan_id=scan_id)
            return
        target = await session.get(Target, scan.target_id)
        if not target or not target.authorized:
            scan.status = ScanStatus.FAILED
            scan.error = "Target not found or not authorized"
            await session.commit()
            return
        if not target.scope or not target.scope.strip():
            scan.status = ScanStatus.FAILED
            scan.error = "Scope is required before scanning"
            await session.commit()
            return

        stage_cfg: dict = {}
        if scan.config_id:
            cfg = await session.get(ScanConfiguration, scan.config_id)
            if cfg:
                stage_cfg = cfg.settings

        for stage_name, stage_label, tool in PIPELINE_STAGES:
            await _get_or_create_stage(session, scan_id, stage_label, tool)

        validation_stage = await _get_stage(session, scan_id, "validation")
        validation_stage.status = StageStatus.COMPLETED
        validation_stage.started_at = datetime.now(UTC)
        validation_stage.completed_at = datetime.now(UTC)
        validation_stage.execution_time = 0.0

        scan.status = ScanStatus.RUNNING
        scan.started_at = datetime.now(UTC)
        await session.commit()
        logger.info("scan_started", scan_id=scan_id, target=target.target, profile=scan.profile)

    await _write_log(
        session_factory,
        scan_id,
        f"Scan started — target: {target.target}, profile: {scan.profile}",
        "info",
    )

    # Build scope engine
    from lynexpt.models.target import TargetType as _TargetType

    if target.target_type == _TargetType.URL:
        _parsed = urlparse(target.target)
        scope_domains = [_parsed.hostname] if _parsed.hostname else []
    else:
        scope_domains = [target.target]
    if target.scope:
        scope_domains.extend([d.strip() for d in target.scope.split(",") if d.strip()])
    excluded = [h.strip() for h in (target.excluded_hosts or "").split(",") if h.strip()]
    scope_engine = ScopeEngine(scope_domains, [], excluded)

    artifact_dir = settings.artifacts_directory
    persister = ImportPersister()
    on_event = _make_event_logger(session_factory, scan_id)

    # Track in-scope subdomains for subsequent phases
    discovered_assets: list[dict] = []
    http_assets: list[dict] = []
    nuclei_normalized: list[NormalizedFinding] = []

    try:
        # ──────────────────────────────────────────────────────────────
        # PHASE 2: Subfinder
        # ──────────────────────────────────────────────────────────────
        await _checkpoint(scan_id, "subfinder")
        subfinder_cfg = stage_cfg.get("subfinder", {})
        subfinder_enabled = subfinder_cfg.get("enabled", True)
        async with session_factory() as session:
            scan = await session.get(Scan, scan_id)
            scan.current_stage = "subfinder"
            stage = await _get_stage(session, scan_id, "subfinder")
            if not subfinder_enabled:
                await _set_stage_skipped(session, stage, "disabled by profile")
            else:
                await _set_stage_running(session, stage)

        if subfinder_enabled:
            await _write_log(
                session_factory,
                scan_id,
                "Phase 2: Subfinder — discovering subdomains",
                "info",
                "subfinder",
            )
            subfinder = SubfinderScanner(binary_path=settings.subfinder_path)
            if not subfinder.is_installed():
                async with session_factory() as session:
                    stage = await _get_stage(session, scan_id, "subfinder")
                    await _set_stage_skipped(session, stage, "subfinder not installed")
                await _write_log(
                    session_factory,
                    scan_id,
                    "Subfinder not installed — skipped",
                    "warn",
                    "subfinder",
                )
            else:
                subfinder_target = _tool_target(target.target, "subfinder")
                result = await subfinder.run(
                    subfinder_target,
                    scan_id=scan_id,
                    stage_name="subfinder",
                    event_callback=on_event,
                )
                import_result = SubfinderImporter().build_import_result(
                    result, target=subfinder_target
                )
                async with session_factory() as session:
                    pr = await persister.persist(
                        import_result, scan_id, target.id, scope_engine, session, artifact_dir
                    )
                    stage = await _get_stage(session, scan_id, "subfinder")
                    await _set_stage_done(session, stage, result)
                for ar in import_result.assets:
                    if scope_engine.check(ar.hostname).in_scope:
                        discovered_assets.append({"hostname": ar.hostname})
                await _write_log(
                    session_factory,
                    scan_id,
                    f"Subfinder found {len(discovered_assets)} in-scope subdomains",
                    "info",
                    "subfinder",
                )

        # ──────────────────────────────────────────────────────────────
        # PHASE 3: httpx
        # ──────────────────────────────────────────────────────────────
        await _checkpoint(scan_id, "httpx")
        httpx_cfg = stage_cfg.get("httpx", {})
        httpx_enabled = httpx_cfg.get("enabled", True)
        async with session_factory() as session:
            scan = await session.get(Scan, scan_id)
            scan.current_stage = "httpx"
            stage = await _get_stage(session, scan_id, "httpx")
            if not httpx_enabled:
                await _set_stage_skipped(session, stage, "disabled by profile")
            else:
                await _set_stage_running(session, stage)

        if httpx_enabled:
            await _write_log(
                session_factory, scan_id, "Phase 3: httpx — probing HTTP services", "info", "httpx"
            )
            httpx_scanner = HttpxScanner(binary_path=settings.httpx_path)
            hosts_to_probe = list({a["hostname"] for a in discovered_assets} | {target.target})
            if not httpx_scanner.is_installed():
                async with session_factory() as session:
                    stage = await _get_stage(session, scan_id, "httpx")
                    await _set_stage_skipped(session, stage, "httpx not installed")
                await _write_log(
                    session_factory, scan_id, "httpx not installed — skipped", "warn", "httpx"
                )
            else:
                for host in hosts_to_probe:
                    httpx_result = await httpx_scanner.run(
                        host,
                        scan_id=scan_id,
                        stage_name="httpx",
                        event_callback=on_event,
                    )
                    import_result = HttpxImporter().build_import_result(httpx_result, target=host)
                    async with session_factory() as session:
                        pr = await persister.persist(
                            import_result, scan_id, target.id, scope_engine, session, artifact_dir
                        )
                        await session.commit()
                    for er in import_result.endpoints:
                        if scope_engine.check(er.hostname).in_scope:
                            http_assets.append({"url": er.url, "hostname": er.hostname})
                async with session_factory() as session:
                    stage = await _get_stage(session, scan_id, "httpx")
                    await _set_stage_done_simple(session, stage)
                await _write_log(
                    session_factory,
                    scan_id,
                    f"httpx probed {len(http_assets)} HTTP endpoints",
                    "info",
                    "httpx",
                )

        # ──────────────────────────────────────────────────────────────
        # PHASE 4: Nmap
        # ──────────────────────────────────────────────────────────────
        await _checkpoint(scan_id, "nmap")
        nmap_cfg = stage_cfg.get("nmap", {})
        nmap_enabled = nmap_cfg.get("enabled", True)
        async with session_factory() as session:
            scan = await session.get(Scan, scan_id)
            scan.current_stage = "nmap"
            stage = await _get_stage(session, scan_id, "nmap")
            if not nmap_enabled:
                await _set_stage_skipped(session, stage, "disabled by profile")
            else:
                await _set_stage_running(session, stage)

        if nmap_enabled:
            await _write_log(
                session_factory, scan_id, "Phase 4: nmap — port scanning", "info", "nmap"
            )
            # The profile's timeout must reach the scanner. Without this every
            # profile silently fell back to BaseScanner.default_timeout (300s),
            # so Safe's 120s and Deep's 900s were both ignored.
            nmap = NmapScanner(
                binary_path=settings.nmap_path,
                timeout=nmap_cfg.get("timeout"),
            )
            nmap_kwargs = {
                k: nmap_cfg[k]
                for k in ("port_profile", "service_detection", "version_light", "host_timeout")
                if k in nmap_cfg
            }
            _nmap_host = _tool_target(target.target, "nmap")
            nmap_hosts = list({a["hostname"] for a in discovered_assets} | {_nmap_host})

            if not nmap.is_installed():
                async with session_factory() as session:
                    stage = await _get_stage(session, scan_id, "nmap")
                    await _set_stage_skipped(session, stage, "nmap not installed")
                await _write_log(
                    session_factory, scan_id, "nmap not installed — skipped", "warn", "nmap"
                )
            else:
                nmap_result = None
                total_services = 0
                quality_warnings: list[str] = []
                for nmap_host in nmap_hosts:
                    nmap_result = await nmap.run(
                        nmap_host,
                        scan_id=scan_id,
                        stage_name="nmap",
                        event_callback=on_event,
                        **nmap_kwargs,
                    )
                    cmd_str = (
                        " ".join(str(x) for x in nmap_result.command)
                        if nmap_result.command
                        else f"nmap {nmap_host}"
                    )
                    await _write_log(
                        session_factory, scan_id, f"nmap command: {cmd_str}", "info", "nmap"
                    )
                    if nmap_result.error:
                        await _write_log(
                            session_factory,
                            scan_id,
                            f"nmap error: {nmap_result.error}",
                            "error",
                            "nmap",
                        )

                    import_result = NmapImporter().build_import_result(
                        nmap_result, target=nmap_host
                    )

                    # Surface scan-quality concerns without altering the results. A
                    # suspicious result also becomes a Finding (not just a log line and
                    # not just the Service/Observation rows the persister writes) so
                    # that Phase 7's agent validation — which only looks at Findings —
                    # gets a chance to independently check it with tcp_connect instead
                    # of the open-port count being trusted silently.
                    if import_result.metadata.get("quality_suspicious"):
                        warning_lines = import_result.metadata.get("quality_warnings", [])
                        warning_text = " ".join(warning_lines)
                        quality_warnings.append(warning_text)
                        for line in warning_lines:
                            await _write_log(session_factory, scan_id, line, "warn", "nmap")
                        await _record_quality_finding(
                            session_factory,
                            scan_id,
                            target.id,
                            nmap_host,
                            warning_text,
                        )

                    async with session_factory() as session:
                        pr = await persister.persist(
                            import_result, scan_id, target.id, scope_engine, session, artifact_dir
                        )
                        await session.commit()
                    total_services += pr.services_created
                    await _write_log(
                        session_factory,
                        scan_id,
                        f"nmap target={nmap_host!r} exit={nmap_result.exit_code} "
                        f"runtime={nmap_result.execution_time:.1f}s "
                        f"open_services={pr.services_created}",
                        "info",
                        "nmap",
                    )

                if nmap_result is not None:
                    async with session_factory() as session:
                        stage = await _get_stage(session, scan_id, "nmap")
                        if quality_warnings:
                            stage.quality_warning = " ".join(quality_warnings)[:4000]
                        if nmap_result.error:
                            stage.status = StageStatus.FAILED
                            stage.error = nmap_result.error
                            stage.completed_at = datetime.now(UTC)
                            stage.exit_code = nmap_result.exit_code
                            stage.execution_time = nmap_result.execution_time
                            stage.stderr = (nmap_result.stderr or "")[:4000]
                            await session.commit()
                        else:
                            await _set_stage_done(session, stage, nmap_result)
                await _write_log(
                    session_factory,
                    scan_id,
                    f"nmap total open services found: {total_services}",
                    "info",
                    "nmap",
                )

        # ──────────────────────────────────────────────────────────────
        # PHASE 5: Nuclei
        # ──────────────────────────────────────────────────────────────
        await _checkpoint(scan_id, "nuclei")
        nuclei_cfg = stage_cfg.get("nuclei", {})
        nuclei_enabled = nuclei_cfg.get("enabled", True)
        async with session_factory() as session:
            scan = await session.get(Scan, scan_id)
            scan.current_stage = "nuclei"
            stage = await _get_stage(session, scan_id, "nuclei")
            if not nuclei_enabled:
                await _set_stage_skipped(session, stage, "disabled by profile")
            else:
                await _set_stage_running(session, stage)

        if nuclei_enabled:
            await _write_log(
                session_factory,
                scan_id,
                "Phase 5: nuclei — vulnerability scanning",
                "info",
                "nuclei",
            )
            nuclei = NucleiScanner(binary_path=settings.nuclei_path)
            nuclei_kwargs = {
                k: nuclei_cfg[k] for k in ("rate_limit", "severities") if k in nuclei_cfg
            }
            _nuclei_target = target.target
            nuclei_hosts = list({a["hostname"] for a in discovered_assets} | {_nuclei_target})

            if not nuclei.is_installed():
                async with session_factory() as session:
                    stage = await _get_stage(session, scan_id, "nuclei")
                    await _set_stage_skipped(session, stage, "nuclei not installed")
                await _write_log(
                    session_factory, scan_id, "nuclei not installed — skipped", "warn", "nuclei"
                )
            else:
                for host in nuclei_hosts:
                    nuclei_result = await nuclei.run(
                        host,
                        scan_id=scan_id,
                        stage_name="nuclei",
                        event_callback=on_event,
                        **nuclei_kwargs,
                    )
                    import_result = NucleiImporter().build_import_result(nuclei_result, target=host)
                    # Convert to NormalizedFinding for correlator; raw artifacts persist now
                    nuclei_normalized.extend(
                        finding_record_to_normalized(fr) for fr in import_result.findings
                    )
                    async with session_factory() as session:
                        # Persist only raw artifacts in this pass; findings persist after correlation
                        for ra_rec in import_result.raw_artifacts:
                            await persister._persist_raw_artifact(
                                session, scan_id, ra_rec, artifact_dir
                            )
                        await session.commit()
                async with session_factory() as session:
                    stage = await _get_stage(session, scan_id, "nuclei")
                    await _set_stage_done_simple(session, stage)
                await _write_log(
                    session_factory,
                    scan_id,
                    f"nuclei found {len(nuclei_normalized)} issues",
                    "info",
                    "nuclei",
                )

        # ──────────────────────────────────────────────────────────────
        # PHASE 6: ffuf
        # ──────────────────────────────────────────────────────────────
        await _checkpoint(scan_id, "ffuf")
        ffuf_cfg = stage_cfg.get("ffuf", {})
        ffuf_enabled = ffuf_cfg.get("enabled", True)
        async with session_factory() as session:
            scan = await session.get(Scan, scan_id)
            scan.current_stage = "ffuf"
            stage = await _get_stage(session, scan_id, "ffuf")
            if not ffuf_enabled:
                await _set_stage_skipped(session, stage, "disabled by profile")
            else:
                await _set_stage_running(session, stage)

        if ffuf_enabled:
            await _write_log(
                session_factory, scan_id, "Phase 6: ffuf — directory/file fuzzing", "info", "ffuf"
            )
            ffuf = FfufScanner(binary_path=settings.ffuf_path)
            if not ffuf.is_installed():
                async with session_factory() as session:
                    stage = await _get_stage(session, scan_id, "ffuf")
                    await _set_stage_skipped(session, stage, "ffuf not installed")
                await _write_log(
                    session_factory, scan_id, "ffuf not installed — skipped", "warn", "ffuf"
                )
            else:
                wordlist = ffuf_cfg.get("wordlist", "")
                if not wordlist:
                    async with session_factory() as session:
                        stage = await _get_stage(session, scan_id, "ffuf")
                        await _set_stage_skipped(session, stage, "no wordlist configured")
                    await _write_log(
                        session_factory,
                        scan_id,
                        "ffuf skipped — no wordlist configured",
                        "warn",
                        "ffuf",
                    )
                else:
                    ffuf_result = None
                    for http_rec in http_assets:
                        ffuf_url = http_rec.get("url", "")
                        if not ffuf_url:
                            continue
                        ffuf_result = await ffuf.run(
                            ffuf_url,
                            scan_id=scan_id,
                            stage_name="ffuf",
                            event_callback=on_event,
                            wordlist=wordlist,
                        )
                        import_result = FfufImporter().build_import_result(
                            ffuf_result, target=ffuf_url
                        )
                        async with session_factory() as session:
                            pr = await persister.persist(
                                import_result,
                                scan_id,
                                target.id,
                                scope_engine,
                                session,
                                artifact_dir,
                            )
                            await session.commit()
                    if ffuf_result is not None:
                        async with session_factory() as session:
                            stage = await _get_stage(session, scan_id, "ffuf")
                            await _set_stage_done(session, stage, ffuf_result)

        # ──────────────────────────────────────────────────────────────
        # PHASE 7: Agent validation (opt-in — see lynexpt/agent/)
        # ──────────────────────────────────────────────────────────────
        await _checkpoint(scan_id, "agent_validation")
        agent_cfg = stage_cfg.get("agent", {})
        agent_enabled = agent_cfg.get("enabled", False)
        async with session_factory() as session:
            scan = await session.get(Scan, scan_id)
            scan.current_stage = "agent_validation"
            stage = await _get_stage(session, scan_id, "agent_validation")
            if not agent_enabled:
                await _set_stage_skipped(session, stage, "disabled by profile")
            else:
                await _set_stage_running(session, stage)
            await session.commit()

        if agent_enabled:
            await _write_log(
                session_factory, scan_id, "Phase 7: agent — validating findings", "info", "agent"
            )
            provider_name = agent_cfg.get("provider", settings.agent_provider)
            api_key = (
                settings.anthropic_api_key
                if provider_name == "anthropic"
                else settings.openai_api_key
            )
            agent_config = AgentValidationConfig(
                enabled=True,
                provider=provider_name,
                model=agent_cfg.get("model", settings.agent_model),
                api_key=api_key,
                max_findings=agent_cfg.get("max_findings", 5),
                min_severity=agent_cfg.get("min_severity", "medium"),
                # Profile value is clamped by the smaller of the two hard caps —
                # a bad profile override can never exceed the deployment-wide limit.
                max_tool_calls=min(
                    agent_cfg.get("max_tool_calls", settings.agent_max_tool_calls),
                    settings.agent_max_tool_calls,
                ),
                timeout_seconds=settings.agent_tool_timeout_seconds,
            )
            agent_summary = await run_agent_validation(
                scan_id, scope_engine, session_factory, agent_config
            )
            if agent_summary.skipped_reason:
                await _write_log(
                    session_factory,
                    scan_id,
                    f"agent validation skipped: {agent_summary.skipped_reason}",
                    "warn",
                    "agent",
                )
            else:
                for line in agent_summary.log_lines:
                    await _write_log(session_factory, scan_id, line, "info", "agent")
                await _write_log(
                    session_factory,
                    scan_id,
                    f"agent validation: {agent_summary.attempted} findings checked — "
                    f"{agent_summary.confirmed} confirmed, {agent_summary.false_positive} false positive, "
                    f"{agent_summary.inconclusive} inconclusive",
                    "info",
                    "agent",
                )
            async with session_factory() as session:
                stage = await _get_stage(session, scan_id, "agent_validation")
                stage.status = StageStatus.COMPLETED
                stage.completed_at = datetime.now(UTC)
                await session.commit()

        # ──────────────────────────────────────────────────────────────
        # PHASES 8-10: Normalize, deduplicate, correlate nuclei findings
        # ──────────────────────────────────────────────────────────────
        await _checkpoint(scan_id, "normalization")
        async with session_factory() as session:
            scan = await session.get(Scan, scan_id)
            scan.current_stage = "normalization"
            for stage_name in ["normalization", "deduplication", "correlation"]:
                stage = await _get_stage(session, scan_id, stage_name)
                stage.status = StageStatus.RUNNING
                stage.started_at = datetime.now(UTC)
            await session.commit()

        await _write_log(
            session_factory,
            scan_id,
            "Phase 7-9: normalizing, deduplicating, correlating findings",
            "info",
        )

        correlated = Correlator().correlate(nuclei_normalized)

        async with session_factory() as session:
            scan = await session.get(Scan, scan_id)
            scan.current_stage = "reporting"
            pr = await persister.persist_correlated_findings(
                correlated, scan_id, target.id, session
            )

            for stage_name in ["normalization", "deduplication", "correlation"]:
                stage = await _get_stage(session, scan_id, stage_name)
                stage.status = StageStatus.COMPLETED
                stage.completed_at = datetime.now(UTC)

            stage = await _get_stage(session, scan_id, "reporting")
            stage.status = StageStatus.COMPLETED
            stage.completed_at = datetime.now(UTC)

            scan.status = ScanStatus.COMPLETED
            scan.current_stage = None
            scan.completed_at = datetime.now(UTC)
            await session.commit()

        await _write_log(
            session_factory, scan_id, f"Scan complete — {len(correlated)} findings", "info"
        )
        logger.info("scan_complete", scan_id=scan_id, findings=len(correlated))

    except ScanCancelledSignal as sig:
        # Stop cleanly: no further stages, no normalization/correlation/reporting.
        logger.info("scan_cancelled_pipeline_stopped", scan_id=scan_id, stage=sig.stage_name)
        await _finalize_cancelled(session_factory, scan_id, sig.stage_name)

    except Exception as exc:
        logger.error("scan_error", scan_id=scan_id, error=str(exc))
        await _write_log(session_factory, scan_id, f"Scan failed: {exc}", "error")
        async with session_factory() as session:
            scan = await session.get(Scan, scan_id)
            if scan:
                scan.status = ScanStatus.FAILED
                scan.error = str(exc)
                scan.current_stage = None
                scan.completed_at = datetime.now(UTC)
                await session.commit()

    finally:
        # Release the flag so this scan_id is clean for any future run.
        await get_execution_manager().registry.clear_cancel(scan_id)


async def _finalize_cancelled(session_factory, scan_id: int, stage_name: str | None) -> None:
    """
    Mark the scan and every unfinished stage CANCELLED.

    Idempotent with the cancellation service: whichever runs second finds the
    rows already in their terminal state and leaves them alone.
    """
    now = datetime.now(UTC)
    async with session_factory() as session:
        scan = await session.get(Scan, scan_id)
        if scan is None:
            return
        if scan.status not in (ScanStatus.CANCELLED,):
            scan.status = ScanStatus.CANCELLED
            scan.error = "Cancelled by user"
            scan.completed_at = now
        scan.current_stage = None

        stage_result = await session.execute(
            select(ScanStage).where(
                ScanStage.scan_id == scan_id,
                ScanStage.status.in_([StageStatus.RUNNING, StageStatus.PENDING]),
            )
        )
        for stage in stage_result.scalars().all():
            stage.status = StageStatus.CANCELLED
            stage.completed_at = now
            stage.error = (
                "Cancelled by user" if stage.name == stage_name else "Not started — scan cancelled"
            )
        await session.commit()

    await _write_log(
        session_factory,
        scan_id,
        f"Scan cancelled — pipeline stopped at stage {stage_name or 'unknown'}",
        "warn",
        stage_name,
    )


# ──────────────────────────────────────────────────────────────────────────
# Stage helpers
# ──────────────────────────────────────────────────────────────────────────


async def _get_stage(session: AsyncSession, scan_id: int, name: str) -> ScanStage:
    result = await session.execute(
        select(ScanStage).where(ScanStage.scan_id == scan_id, ScanStage.name == name)
    )
    return result.scalar_one()


async def _set_stage_running(session: AsyncSession, stage: ScanStage) -> None:
    stage.status = StageStatus.RUNNING
    stage.started_at = datetime.now(UTC)
    await session.commit()


async def _set_stage_done(session: AsyncSession, stage: ScanStage, result) -> None:
    stage.status = StageStatus.COMPLETED
    stage.completed_at = datetime.now(UTC)
    stage.exit_code = result.exit_code
    stage.execution_time = result.execution_time
    stage.stderr = result.stderr[:4000] if result.stderr else None
    if result.error:
        stage.error = result.error
    await session.commit()


async def _set_stage_done_simple(session: AsyncSession, stage: ScanStage) -> None:
    stage.status = StageStatus.COMPLETED
    stage.completed_at = datetime.now(UTC)
    await session.commit()


async def _set_stage_skipped(session: AsyncSession, stage: ScanStage, reason: str) -> None:
    stage.status = StageStatus.SKIPPED
    stage.error = reason
    stage.completed_at = datetime.now(UTC)
    await session.commit()
