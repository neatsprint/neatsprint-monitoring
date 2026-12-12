"""Tenant purge endpoint (docs/TENANT_LIFECYCLE.md).

Monitoring owns screenshots, so purging a tenant removes both the rows and the encrypted blobs
under ``tenant/{tenant_id}/``. Backup never exports those pixels; deletion is final.
"""

from __future__ import annotations

import secrets
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, Header, Request
from fastapi.responses import JSONResponse
from neatsprint_lib.db import Base, get_session
from neatsprint_lib.errors import ApiError
from neatsprint_lib.tenancy import purge_tenant
from sqlalchemy.ext.asyncio import AsyncSession

from neatsprint_monitoring.services import storage

# Outbox rows are transient events, not tenant state, and some databases do not have the table.
FRAMEWORK_TABLES = {"outbox_events"}

router = APIRouter(prefix="/internal", tags=["internal"])
SessionDep = Annotated[AsyncSession, Depends(get_session)]


def _service_guard(
    request: Request, x_service_token: Annotated[str | None, Header()] = None
) -> None:
    settings = request.app.state.settings
    expected = getattr(settings, "service_token", None) or getattr(
        settings, "bootstrap_token", None
    )
    if not expected or not x_service_token or not secrets.compare_digest(x_service_token, expected):
        raise ApiError(401, "unauthenticated", "A service token is required.")


Guard = Annotated[None, Depends(_service_guard)]


@router.delete("/tenants/{tenant_id}", summary="Delete every row and capture of one tenant")
async def purge_tenant_rows(
    tenant_id: UUID, request: Request, _: Guard, session: SessionDep
) -> JSONResponse:
    counts = await purge_tenant(
        session, tenant_id, metadata=Base.metadata, exclude=FRAMEWORK_TABLES
    )
    await session.commit()
    blobs = storage.purge_prefix(request.app.state.settings, f"tenant/{tenant_id}/")
    counts["objects"] = blobs
    return JSONResponse(
        {
            "data": counts,
            "meta": {"request_id": getattr(request.state, "request_id", None)},
        }
    )
