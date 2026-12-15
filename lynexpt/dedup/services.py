"""
Service deduplication.

Identity: **asset + protocol + port**.

Product, version, extra info, and state are mutable metadata describing one
service, not part of its identity. An nginx upgrade from 1.18 to 1.24 is the
same service on the same port, so it updates the existing row rather than
creating a second one.

Scope note: a Service row carries `scan_id`, so identity is resolved within the
asset across scans — a repeated scan of the same host reuses the row and records
the newer metadata, keeping one row per real service.
"""

from __future__ import annotations

from dataclasses import dataclass

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from lynexpt.dedup.normalizers import normalize_protocol
from lynexpt.models.service import Service


@dataclass
class ServiceResolution:
    existing: Service | None = None
    is_new: bool = True

    @property
    def should_create_row(self) -> bool:
        return self.existing is None


async def resolve_service(
    asset_id: int,
    protocol: str,
    port: int,
    session: AsyncSession,
) -> ServiceResolution:
    """Indexed lookup on (asset_id, protocol, port)."""
    existing = (
        await session.execute(
            select(Service)
            .where(
                Service.asset_id == asset_id,
                Service.protocol == normalize_protocol(protocol),
                Service.port == int(port or 0),
            )
            .order_by(Service.id)
            .limit(1)
        )
    ).scalar_one_or_none()

    return ServiceResolution(existing=existing, is_new=existing is None)


def update_service_metadata(existing: Service, record) -> bool:
    """
    Merge newer metadata into an existing service row. Returns True if changed.

    Only fills or improves: a field is updated when the incoming value is
    non-empty and differs. An empty incoming value never erases what is already
    recorded — a scan run without `-sV` must not wipe version data captured by
    an earlier run that had it.
    """
    changed = False

    for attr in ("service_name", "product", "version", "extra_info"):
        incoming = getattr(record, attr, None)
        if incoming and incoming != getattr(existing, attr, None):
            setattr(existing, attr, incoming)
            changed = True

    # State is authoritative from the latest scan: a port that closed should
    # stop reading as open. The importer only emits open services, so in
    # practice this refreshes rather than downgrades.
    incoming_state = getattr(record, "state", None)
    if incoming_state and incoming_state != existing.state:
        existing.state = incoming_state
        changed = True

    return changed
