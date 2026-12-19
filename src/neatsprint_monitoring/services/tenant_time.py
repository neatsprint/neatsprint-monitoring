"""Tenant display timezone lookup for monitoring date ranges."""

from __future__ import annotations

import logging
import time
from datetime import UTC, tzinfo
from uuid import UUID
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

import httpx
from fastapi import Request

CACHE_TTL_SECONDS = 60.0
_cache: dict[str, tuple[float, tzinfo]] = {}
logger = logging.getLogger(__name__)


def clear_cache() -> None:
    _cache.clear()


def _zone(name: object) -> tzinfo:
    if not isinstance(name, str) or not name.strip():
        return UTC
    try:
        return ZoneInfo(name.strip())
    except (ZoneInfoNotFoundError, ValueError):
        logger.warning("monitoring_invalid_timezone", extra={"timezone": name})
        return UTC


async def tenant_timezone(request: Request, tenant_id: UUID) -> tzinfo:
    """Resolve the tenant's configured display timezone, falling back to UTC."""
    key = str(tenant_id)
    now = time.monotonic()
    cached = _cache.get(key)
    if cached is not None and cached[0] > now:
        return cached[1]
    settings = request.app.state.settings
    token = settings.bootstrap_token or settings.service_token
    if not token:
        return UTC
    try:
        async with httpx.AsyncClient(timeout=3) as client:
            response = await client.get(
                f"{settings.core_internal_url}/internal/tenants/{tenant_id}/display-settings",
                headers={"X-Bootstrap-Token": token},
            )
    except httpx.HTTPError:
        logger.warning("monitoring_timezone_lookup_failed", extra={"tenant_id": key})
        return UTC
    if response.status_code != 200:
        logger.warning(
            "monitoring_timezone_lookup_failed",
            extra={"tenant_id": key, "status": response.status_code},
        )
        return UTC
    payload = response.json()
    data = payload.get("data") if isinstance(payload, dict) else None
    zone = _zone(data.get("timezone") if isinstance(data, dict) else None)
    _cache[key] = (now + CACHE_TTL_SECONDS, zone)
    return zone
