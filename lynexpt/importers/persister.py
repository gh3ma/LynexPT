"""
ImportPersister — centralised database persistence for ImportResult objects.

Transaction model:
- The caller manages the session and the outer transaction.
- This class flushes after creating objects that need IDs (assets, services, endpoints)
  so subsequent observations can reference them, but does NOT commit.
- The caller is responsible for the final commit and for rolling back on error.
- A failure inside a single record is caught, logged, and added to PersistResult.errors
  without aborting the session; the caller decides whether to commit partial results.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from lynexpt.artifacts.models import ArtifactKind
from lynexpt.artifacts.retention import default_expiry
from lynexpt.artifacts.storage import ArtifactStorage, ArtifactTooLargeError
from lynexpt.core.logging import get_logger
from lynexpt.core.scope import ScopeEngine
from lynexpt.dedup import (
    FINGERPRINT_ALGO,
    apply_occurrence,
    resolve_endpoint,
    resolve_evidence,
    resolve_finding,
    resolve_observation,
    resolve_service,
    touch_existing,
    touch_observation,
    update_endpoint_metadata,
    update_service_metadata,
)
from lynexpt.importers.result import ImportResult, RawArtifactRecord
from lynexpt.models.asset import Asset, AssetType
from lynexpt.models.endpoint import Endpoint
from lynexpt.models.evidence import Evidence, EvidenceType
from lynexpt.models.finding import Confidence, Finding, Severity
from lynexpt.models.observation import Observation, ObservationType
from lynexpt.models.raw_artifact import ArtifactFormat, RawArtifact
from lynexpt.models.service import Service

logger = get_logger(__name__)


@dataclass
class PersistResult:
    assets_created: int = 0
    assets_reused: int = 0
    services_created: int = 0
    endpoints_created: int = 0
    observations_created: int = 0
    findings_created: int = 0
    evidence_created: int = 0
    raw_artifacts_created: int = 0
    # --- Phase E dedupe counters ---
    services_reused: int = 0
    endpoints_reused: int = 0
    observations_reused: int = 0
    findings_deduplicated: int = 0  # identity already present in THIS scan
    findings_recurring: int = 0  # identity known from an EARLIER scan
    evidence_deduplicated: int = 0
    warnings: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


class ImportPersister:
    """
    Writes a typed ImportResult to the database.

    Responsibilities:
    - get-or-create assets (deduplicates by hostname within a target)
    - create services linked to their asset
    - create endpoints linked to their asset
    - create observations linked to asset/service/endpoint
    - create findings and evidence (nuclei results)
    - write raw artifact files to disk and persist metadata
    """

    async def persist(
        self,
        import_result: ImportResult,
        scan_id: int,
        target_id: int,
        scope_engine: ScopeEngine,
        session: AsyncSession,
        artifact_dir: Path | None = None,
    ) -> PersistResult:
        """
        Persist all objects in import_result.

        Does NOT commit. Caller must commit after checking PersistResult.errors.
        """
        pr = PersistResult()
        now = datetime.now(UTC)

        # Maps built during this call for cross-reference resolution
        asset_map: dict[str, Asset] = {}
        service_id_map: dict[int, int] = {}  # service_record index → service.id
        endpoint_id_map: dict[int, int] = {}  # endpoint_record index → endpoint.id

        # 1. Assets
        for ar in import_result.assets:
            if ar.hostname in asset_map:
                pr.assets_reused += 1
                continue
            try:
                asset = await self._get_or_create_asset(
                    session,
                    target_id,
                    ar.hostname,
                    ar.asset_type,
                    ar.source,
                    scope_engine,
                    now,
                )
                asset_map[ar.hostname] = asset
                pr.assets_created += 1
            except Exception as exc:
                msg = f"asset {ar.hostname}: {exc}"
                pr.errors.append(msg)
                logger.warning("persist_asset_failed", error=msg)

        # 2. Services
        for idx, sr in enumerate(import_result.services):
            hostname = sr.hostname
            if hostname not in asset_map:
                try:
                    asset = await self._get_or_create_asset(
                        session,
                        target_id,
                        hostname,
                        "domain",
                        import_result.tool,
                        scope_engine,
                        now,
                    )
                    asset_map[hostname] = asset
                except Exception as exc:
                    pr.errors.append(f"service asset {hostname}: {exc}")
                    continue
            asset = asset_map[hostname]
            try:
                resolution = await resolve_service(asset.id, sr.protocol, sr.port, session)
                if resolution.existing is not None:
                    # Same asset+protocol+port: one real service. Refresh its
                    # metadata rather than creating a second row.
                    update_service_metadata(resolution.existing, sr)
                    service_id_map[idx] = resolution.existing.id
                    pr.services_reused += 1
                    continue

                svc = Service(
                    asset_id=asset.id,
                    scan_id=scan_id,
                    port=sr.port,
                    protocol=sr.protocol,
                    state=sr.state,
                    service_name=sr.service_name,
                    product=sr.product,
                    version=sr.version,
                    extra_info=sr.extra_info,
                )
                session.add(svc)
                await session.flush()
                service_id_map[idx] = svc.id
                pr.services_created += 1
            except Exception as exc:
                msg = f"service {sr.hostname}:{sr.port}: {exc}"
                pr.errors.append(msg)
                logger.warning("persist_service_failed", error=msg)

        # 3. Endpoints
        for idx, er in enumerate(import_result.endpoints):
            hostname = er.hostname
            if hostname not in asset_map:
                try:
                    asset = await self._get_or_create_asset(
                        session,
                        target_id,
                        hostname,
                        "domain",
                        import_result.tool,
                        scope_engine,
                        now,
                    )
                    asset_map[hostname] = asset
                except Exception as exc:
                    pr.errors.append(f"endpoint asset {hostname}: {exc}")
                    continue
            asset = asset_map[hostname]
            try:
                resolution = await resolve_endpoint(asset.id, er.url, session)
                if resolution.existing is not None:
                    update_endpoint_metadata(resolution.existing, er)
                    endpoint_id_map[idx] = resolution.existing.id
                    pr.endpoints_reused += 1
                    continue

                ep = Endpoint(
                    asset_id=asset.id,
                    scan_id=scan_id,
                    url=er.url,
                    normalized_url=resolution.normalized_url,
                    path=er.path,
                    status_code=er.status_code,
                    title=er.title,
                    web_server=er.web_server,
                    content_length=er.content_length,
                    redirect_url=er.redirect_url,
                )
                session.add(ep)
                await session.flush()
                endpoint_id_map[idx] = ep.id
                pr.endpoints_created += 1
            except Exception as exc:
                msg = f"endpoint {er.url}: {exc}"
                pr.errors.append(msg)
                logger.warning("persist_endpoint_failed", error=msg)

        # 4. Observations
        for obs_rec in import_result.observations:
            try:
                asset_hostname = obs_rec.asset_hostname
                asset_id = (
                    asset_map[asset_hostname].id
                    if asset_hostname and asset_hostname in asset_map
                    else None
                )

                service_id = (
                    service_id_map.get(obs_rec.service_index)
                    if obs_rec.service_index is not None
                    else None
                )
                endpoint_id = (
                    endpoint_id_map.get(obs_rec.endpoint_index)
                    if obs_rec.endpoint_index is not None
                    else None
                )

                try:
                    obs_type = ObservationType(obs_rec.observation_type)
                except ValueError:
                    obs_type = ObservationType.CUSTOM
                    pr.warnings.append(f"Unknown observation type: {obs_rec.observation_type}")

                resolution = await resolve_observation(
                    obs_rec,
                    scan_id,
                    session,
                    asset_id=asset_id,
                    service_id=service_id,
                    endpoint_id=endpoint_id,
                )
                if resolution.existing is not None:
                    # Same fact seen again in this scan: refresh last_seen only.
                    touch_observation(resolution.existing, now)
                    pr.observations_reused += 1
                    continue

                obs = Observation(
                    scan_id=scan_id,
                    asset_id=asset_id,
                    service_id=service_id,
                    endpoint_id=endpoint_id,
                    tool=obs_rec.tool,
                    observation_type=obs_type,
                    title=obs_rec.title,
                    description=obs_rec.description,
                    confidence=obs_rec.confidence,
                    raw_reference=obs_rec.raw_reference,
                    identity_hash=resolution.identity_hash,
                    first_seen=now,
                    last_seen=now,
                )
                session.add(obs)
                pr.observations_created += 1
            except Exception as exc:
                msg = f"observation {obs_rec.title!r}: {exc}"
                pr.errors.append(msg)
                logger.warning("persist_observation_failed", error=msg)

        # 5. Raw artifacts — before findings, so evidence can reference them.
        artifact_ids: dict[str, int] = {}
        for ra_rec in import_result.raw_artifacts:
            try:
                ra = await self._persist_raw_artifact(session, scan_id, ra_rec, artifact_dir)
                await session.flush()
                artifact_ids[ra_rec.tool] = ra.id
                pr.raw_artifacts_created += 1
            except Exception as exc:
                msg = f"raw_artifact {ra_rec.tool}: {exc}"
                pr.errors.append(msg)
                logger.warning("persist_raw_artifact_failed", error=msg)

        # 6. Findings + Evidence
        for fr in import_result.findings:
            try:
                try:
                    severity = Severity(fr.severity)
                except ValueError:
                    severity = Severity.INFO
                    pr.warnings.append(f"Unknown severity: {fr.severity}")
                try:
                    confidence = Confidence(fr.confidence)
                except ValueError:
                    confidence = Confidence.MEDIUM

                resolution = await resolve_finding(fr, scan_id, target_id, session)

                if resolution.existing is not None:
                    # This identity is already recorded in this scan — a repeated
                    # JSONL row, a re-emitted matcher, or a re-import of the same
                    # artifact. Refresh last_seen but do NOT increment
                    # nb_occurrences: re-parsing is not a new detection.
                    touch_existing(resolution.existing, now)
                    pr.findings_deduplicated += 1
                    await self._attach_evidence(
                        fr, resolution.existing.id, session, artifact_ids, pr
                    )
                    continue

                f = Finding(
                    target_id=target_id,
                    scan_id=scan_id,
                    title=fr.title,
                    description=fr.description,
                    severity=severity,
                    confidence=confidence,
                    tool=fr.tool,
                    tool_rule_id=fr.tool_rule_id,
                    host=fr.host,
                    url=fr.url,
                    cve=fr.cve,
                    cwe=fr.cwe,
                    matcher=fr.matcher,
                    fingerprint=resolution.fingerprint,
                    fingerprint_algo=FINGERPRINT_ALGO,
                    first_seen=now,
                    last_seen=now,
                )
                session.add(f)
                await session.flush()
                # Link to the canonical row and update occurrence state.
                apply_occurrence(resolution, f, now)
                pr.findings_created += 1
                if not resolution.is_new_identity:
                    pr.findings_recurring += 1

                await self._attach_evidence(fr, f.id, session, artifact_ids, pr)
            except Exception as exc:
                msg = f"finding {fr.title!r}: {exc}"
                pr.errors.append(msg)
                logger.warning("persist_finding_failed", error=msg)

        return pr

    async def persist_correlated_findings(
        self,
        correlated: list,  # list[CorrelatedFinding] — avoiding circular import
        scan_id: int,
        target_id: int,
        session: AsyncSession,
    ) -> PersistResult:
        """
        Persist CorrelatedFinding objects from the correlator.
        Used for nuclei findings after the deduplication/correlation phase.
        """
        pr = PersistResult()
        now = datetime.now(UTC)

        for cf in correlated:
            try:
                resolution = await resolve_finding(cf.primary, scan_id, target_id, session)

                if resolution.existing is not None:
                    touch_existing(resolution.existing, now)
                    pr.findings_deduplicated += 1
                    await self._attach_evidence_list(
                        cf.all_evidence,
                        cf.primary.tool,
                        resolution.existing.id,
                        session,
                        {},
                        pr,
                    )
                    continue

                f = Finding(
                    target_id=target_id,
                    scan_id=scan_id,
                    title=cf.primary.title,
                    description=cf.primary.description,
                    severity=cf.primary.severity,
                    confidence=cf.confidence,
                    tool=cf.primary.tool,
                    tool_rule_id=cf.primary.tool_rule_id,
                    host=cf.primary.host,
                    url=cf.primary.url,
                    cve=cf.primary.cve,
                    cwe=cf.primary.cwe,
                    matcher=getattr(cf.primary, "matcher", None),
                    fingerprint=resolution.fingerprint,
                    fingerprint_algo=FINGERPRINT_ALGO,
                    first_seen=now,
                    last_seen=now,
                )
                session.add(f)
                await session.flush()
                apply_occurrence(resolution, f, now)
                pr.findings_created += 1
                if not resolution.is_new_identity:
                    pr.findings_recurring += 1

                await self._attach_evidence_list(
                    cf.all_evidence,
                    cf.primary.tool,
                    f.id,
                    session,
                    {},
                    pr,
                )
            except Exception as exc:
                msg = f"correlated finding {cf.primary.title!r}: {exc}"
                pr.errors.append(msg)
                logger.warning("persist_correlated_finding_failed", error=msg)

        return pr

    # ------------------------------------------------------------------
    # Private helpers
    # ------------------------------------------------------------------

    async def _attach_evidence(
        self,
        record,
        finding_id: int,
        session: AsyncSession,
        artifact_ids: dict[str, int],
        pr: PersistResult,
    ) -> None:
        """Attach a FindingRecord's evidence, skipping exact duplicates."""
        await self._attach_evidence_list(
            record.evidence, record.tool, finding_id, session, artifact_ids, pr
        )

    async def _attach_evidence_list(
        self,
        evidence_items,
        tool: str,
        finding_id: int,
        session: AsyncSession,
        artifact_ids: dict[str, int],
        pr: PersistResult,
    ) -> None:
        """
        Attach evidence to a finding, deduplicating on content.

        Deduplicating findings must not cost us proof: genuinely new evidence for
        a known finding is always attached. Only byte-equivalent evidence (after
        whitespace normalization) is skipped.
        """
        for ev in evidence_items:
            try:
                row = self._build_evidence_row(ev, finding_id, tool, artifact_ids)
                resolution = await resolve_evidence(
                    row.evidence_type.value,
                    row.content,
                    finding_id,
                    session,
                    row.artifact_id,
                )
                if resolution.existing is not None:
                    pr.evidence_deduplicated += 1
                    continue
                row.content_hash = resolution.content_hash
                session.add(row)
                pr.evidence_created += 1
            except Exception as exc:
                msg = f"evidence for finding {finding_id}: {exc}"
                pr.errors.append(msg)
                logger.warning("persist_evidence_failed", error=msg)

    def _build_evidence_row(
        self,
        ev,
        finding_id: int,
        tool: str,
        artifact_ids: dict[str, int] | None = None,
    ) -> Evidence:
        """
        Build an Evidence row from an EvidenceRecord, or from a plain dict for
        callers that still pass the older shape.

        Content arriving as a dict has not been through importer redaction, so
        it is redacted here — nothing reaches the evidence table unredacted.
        """
        artifact_ids = artifact_ids or {}

        if isinstance(ev, dict):
            from lynexpt.artifacts.evidence_redaction import (
                redact_evidence_content,
                truncate_excerpt,
            )

            ev_type_str = ev.get("type", "metadata")
            raw_content = ev.get("content", "") or ""
            cleaned = redact_evidence_content(raw_content, ev_type_str)
            content, was_truncated = truncate_excerpt(cleaned)
            title = ev.get("title")
            source = ev.get("source") or tool
            redacted = True
            original_size = len(raw_content) or None
            validated = False
            artifact_ref = ev.get("artifact_ref")
            artifact_offset = ev.get("artifact_offset")
            artifact_length = ev.get("artifact_length")
        else:
            ev_type_str = ev.evidence_type
            content = ev.content
            title = ev.title
            source = ev.source or tool
            redacted = ev.redacted
            was_truncated = ev.truncated
            original_size = ev.original_size
            validated = ev.validated
            artifact_ref = ev.artifact_ref
            artifact_offset = ev.artifact_offset
            artifact_length = ev.artifact_length

        try:
            ev_type = EvidenceType(ev_type_str)
        except ValueError:
            ev_type = EvidenceType.METADATA

        return Evidence(
            finding_id=finding_id,
            evidence_type=ev_type,
            title=title,
            content=content,
            source=source,
            artifact_id=artifact_ids.get(artifact_ref) if artifact_ref else None,
            artifact_offset=artifact_offset,
            artifact_length=artifact_length,
            redacted=redacted,
            truncated=was_truncated,
            original_size=original_size,
            validated=validated,
        )

    async def _get_or_create_asset(
        self,
        session: AsyncSession,
        target_id: int,
        hostname: str,
        asset_type_str: str,
        source: str,
        scope_engine: ScopeEngine,
        now: datetime,
    ) -> Asset:
        result = await session.execute(
            select(Asset).where(Asset.target_id == target_id, Asset.hostname == hostname)
        )
        asset = result.scalar_one_or_none()
        if asset is not None:
            return asset

        scope_check = scope_engine.check(hostname)
        try:
            asset_type = AssetType(asset_type_str)
        except ValueError:
            asset_type = AssetType.DOMAIN

        asset = Asset(
            target_id=target_id,
            hostname=hostname,
            asset_type=asset_type,
            source=source,
            in_scope=scope_check.in_scope,
            scope_reason=scope_check.reason,
            first_seen=now,
            last_seen=now,
        )
        session.add(asset)
        await session.flush()
        return asset

    async def _persist_raw_artifact(
        self,
        session: AsyncSession,
        scan_id: int,
        ra_rec: RawArtifactRecord,
        artifact_dir: Path | None,
    ) -> RawArtifact:
        """
        Register artifact metadata, delegating the write to ArtifactStorage.

        Path construction, atomic writing, digesting, and size policy all belong
        to the storage service — this method only records the outcome.
        """
        file_path = ra_rec.file_path
        sha256 = ra_rec.sha256
        size_bytes = ra_rec.size_bytes
        truncated = False
        original_size = None
        created_at = datetime.now(UTC)

        if ra_rec.content and artifact_dir:
            storage = ArtifactStorage(root=artifact_dir)
            try:
                kind = ArtifactKind(ra_rec.artifact_format)
            except ValueError:
                kind = ArtifactKind.TEXT

            try:
                stored = storage.store_artifact(
                    content=ra_rec.content,
                    scan_id=scan_id,
                    tool=ra_rec.tool,
                    kind=kind,
                )
            except ArtifactTooLargeError as exc:
                # Keep the metadata record so the run is still auditable, but
                # note that no file was retained.
                logger.warning("artifact_refused_too_large", tool=ra_rec.tool, error=str(exc))
                original_size = len(ra_rec.content)
                size_bytes = None
            else:
                file_path = stored.relative_path
                sha256 = stored.sha256
                size_bytes = stored.size_bytes
                truncated = stored.truncated
                original_size = stored.original_size_bytes
                created_at = stored.created_at

        try:
            fmt = ArtifactFormat(ra_rec.artifact_format)
        except ValueError:
            fmt = ArtifactFormat.TEXT

        retention_days = ra_rec.retention_days
        ra = RawArtifact(
            scan_id=scan_id,
            tool=ra_rec.tool,
            artifact_format=fmt,
            file_path=file_path,
            sha256=sha256,
            size_bytes=size_bytes,
            target=ra_rec.target,
            command=ra_rec.command,
            exit_code=ra_rec.exit_code,
            execution_time=ra_rec.execution_time,
            created_at=created_at,
            expires_at=default_expiry(created_at, retention_days),
            retention_days=retention_days,
            truncated=truncated,
            original_size_bytes=original_size,
        )
        session.add(ra)
        return ra
