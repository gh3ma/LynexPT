"""
Endpoint deduplication.

Identity: **asset + normalized URL + method** (method only when recorded).

## Normalization rules

Applied:
  - scheme lowercased
  - hostname lowercased, trailing FQDN dot dropped, IPv6 canonicalised
  - default port removed (`:80` for http, `:443` for https)
  - empty path becomes `/`
  - fragment removed — never transmitted, so it cannot identify a resource
  - userinfo removed — credentials are not identity and must not be persisted

Deliberately NOT applied:
  - **query string preserved verbatim**, including order and values.
    `?action=delete` and `?action=read` are different attack surfaces, so
    parameters are never dropped or reordered here.
  - **trailing slash preserved** on non-empty paths. `/admin` and `/admin/` can
    be different resources; merging them risks hiding one.
  - **path case preserved** — most servers are case-sensitive on paths.

These equate:
    `HTTPS://Example.COM:443/api#frag`  ==  `https://example.com/api`

These stay separate:
    `/admin` vs `/admin/`
    `/api?action=read` vs `/api?action=delete`
"""

from __future__ import annotations

from dataclasses import dataclass

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from lynexpt.dedup.normalizers import normalize_url
from lynexpt.models.endpoint import Endpoint


@dataclass
class EndpointResolution:
    existing: Endpoint | None = None
    normalized_url: str = ""
    is_new: bool = True

    @property
    def should_create_row(self) -> bool:
        return self.existing is None


async def resolve_endpoint(
    asset_id: int,
    url: str,
    session: AsyncSession,
    method: str | None = None,
) -> EndpointResolution:
    """Indexed lookup on (asset_id, normalized_url)."""
    normalized = normalize_url(url)

    query = select(Endpoint).where(
        Endpoint.asset_id == asset_id, Endpoint.normalized_url == normalized
    )
    if method:
        query = query.where(Endpoint.method == method.strip().upper())

    existing = (await session.execute(query.order_by(Endpoint.id).limit(1))).scalar_one_or_none()

    return EndpointResolution(
        existing=existing,
        normalized_url=normalized,
        is_new=existing is None,
    )


def update_endpoint_metadata(existing: Endpoint, record) -> bool:
    """
    Merge newer metadata into an existing endpoint. Returns True if changed.

    Status code and content length are refreshed from the latest observation.
    Descriptive fields are only filled or improved — an empty incoming value
    never erases stored data.
    """
    changed = False

    for attr in ("status_code", "content_length"):
        incoming = getattr(record, attr, None)
        if incoming is not None and incoming != getattr(existing, attr, None):
            setattr(existing, attr, incoming)
            changed = True

    for attr in ("title", "web_server", "redirect_url", "content_type", "path"):
        incoming = getattr(record, attr, None)
        if incoming and incoming != getattr(existing, attr, None):
            setattr(existing, attr, incoming)
            changed = True

    return changed
