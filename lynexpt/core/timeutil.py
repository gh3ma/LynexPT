"""
Datetime helpers.

SQLite has no timezone-aware datetime type, so values written as UTC-aware come
back naive. Comparing one of those against `datetime.now(timezone.utc)` raises
`TypeError: can't compare offset-naive and offset-aware datetimes`, which is a
runtime failure rather than a type error the tests would catch statically.

Everything this project stores is UTC, so a naive value read from the database
is interpreted as UTC.
"""

from __future__ import annotations

from datetime import UTC, datetime


def as_utc(value: datetime | None) -> datetime | None:
    """Return `value` as a UTC-aware datetime, treating a naive value as UTC."""
    if value is None:
        return None
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def utc_now() -> datetime:
    return datetime.now(UTC)


def is_newer(candidate: datetime | None, current: datetime | None) -> bool:
    """True when `candidate` is strictly later than `current`, or `current` is unset."""
    if candidate is None:
        return False
    if current is None:
        return True
    return as_utc(candidate) > as_utc(current)


def is_older(candidate: datetime | None, current: datetime | None) -> bool:
    """True when `candidate` is strictly earlier than `current`, or `current` is unset."""
    if candidate is None:
        return False
    if current is None:
        return True
    return as_utc(candidate) < as_utc(current)
