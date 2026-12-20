"""Internal monitoring facts for the reports backfill."""

from __future__ import annotations

import secrets
from datetime import UTC, datetime
from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, Header, Query, Request
from fastapi.responses import JSONResponse
from neatsprint_lib.db import bind_tenant, get_session
from neatsprint_lib.errors import ApiError
from neatsprint_lib.ids import new_id
from pydantic import BaseModel
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from neatsprint_monitoring.db.models import (
    ActivityHeartbeat,
    CaptureDeletion,
    CaptureGap,
    CaptureLease,
    CaptureReceipt,
    Device,
    DeviceCommand,
    MonitoringSession,
    Screenshot,
    ScreenshotView,
)
from neatsprint_monitoring.services import device_trust, storage

router = APIRouter(prefix="/internal", tags=["internal"])
AdminSession = Annotated[AsyncSession, Depends(get_session)]


async def _service_guard(
    request: Request, x_service_token: Annotated[str | None, Header()] = None
) -> None:
    expected = request.app.state.settings.bootstrap_token
    if not expected or not x_service_token or not secrets.compare_digest(
        x_service_token, expected
    ):
        raise ApiError(403, "permission_denied", "Invalid service token.")


ServiceDep = Annotated[None, Depends(_service_guard)]


class InternalCommandCreate(BaseModel):
    """Commands another service may queue for a device (`P2-T11`)."""

    type: Literal["STOP_TIMER"]


def _require_device_owner(
    device: Device | None, *, tenant_id: UUID, user_id: UUID
) -> Device:
    """A device is addressable only by its own tenant **and** its own user."""
    if device is None or device.tenant_id != tenant_id or device.user_id != user_id:
        raise ApiError(404, "not_found", "Device not found.")
    return device


@router.post(
    "/devices/{device_id}/commands",
    status_code=201,
    summary="Queue a command for a device (internal)",
)
async def internal_queue_command(
    device_id: UUID,
    payload: InternalCommandCreate,
    tenant_id: UUID,
    user_id: UUID,
    _: ServiceDep,
    request: Request,
    session: AdminSession,
) -> JSONResponse:
    """Queue `STOP_TIMER` for the desktop agent that owns the worklog session.

    The worklog service calls this after checking the caller owns the open session; the device
    must belong to the same tenant **and** the same user, so a phone can only command its own
    machines. A pending command of the same type is reused, so a double tap stops the timer once.
    """
    device = await session.get(Device, device_id)
    _require_device_owner(device, tenant_id=tenant_id, user_id=user_id)
    existing = (
        await session.execute(
            select(DeviceCommand).where(
                DeviceCommand.tenant_id == tenant_id,
                DeviceCommand.device_id == device_id,
                DeviceCommand.type == payload.type,
                DeviceCommand.status == "PENDING",
            )
        )
    ).scalar_one_or_none()
    command = existing
    if command is None:
        command = DeviceCommand(
            id=new_id(),
            tenant_id=tenant_id,
            device_id=device_id,
            type=payload.type,
            status="PENDING",
            created_at=datetime.now(tz=UTC),
        )
        session.add(command)
        await session.commit()
    return JSONResponse(
        {
            "data": {
                "id": str(command.id),
                "type": command.type,
                "status": command.status,
                "deduplicated": existing is not None,
            }
        },
        status_code=201,
    )


@router.get("/devices/{device_id}", summary="Internal device key lookup")
async def internal_device(
    device_id: UUID,
    _: ServiceDep,
    request: Request,
    session: AdminSession,
) -> JSONResponse:
    device = await session.get(Device, device_id)
    if device is None:
        raise ApiError(404, "not_found", "Device not found.")
    return JSONResponse(
        {
            "data": {
                "id": str(device.id),
                "tenant_id": str(device.tenant_id),
                "user_id": str(device.user_id),
                "name": device.name,
                "platform": device.platform,
                "public_key": device.public_key,
                "status": device.status,
                "trust_level": device_trust.device_trust_level(device),
                "agent_version": device.agent_version,
            }
        }
    )


@router.post("/users/{user_id}/erase", summary="Purge a user's monitoring data (GDPR)")
async def internal_erase_user(
    user_id: UUID,
    tenant_id: UUID,
    _: ServiceDep,
    request: Request,
    session: AdminSession,
) -> JSONResponse:
    """Destroy captures and monitoring metadata for one user at tenant request."""
    bind_tenant(session, tenant_id)
    settings = request.app.state.settings
    screenshots = list(
        (
            await session.execute(
                select(Screenshot).where(
                    Screenshot.tenant_id == tenant_id,
                    Screenshot.user_id == user_id,
                )
            )
        ).scalars()
    )
    blobs = 0
    for shot in screenshots:
        if shot.state != "DELETED" and shot.storage_key:
            # Blob deletion is fail-fast: rows stay so the job can be retried.
            storage.delete(settings, shot.storage_key)
            blobs += 1
    screenshot_ids = [shot.id for shot in screenshots]
    if screenshot_ids:
        await session.execute(
            delete(ScreenshotView).where(ScreenshotView.screenshot_id.in_(screenshot_ids))
        )
    await session.execute(
        delete(CaptureGap).where(
            CaptureGap.tenant_id == tenant_id,
            CaptureGap.user_id == user_id,
        )
    )
    await session.execute(
        delete(CaptureDeletion).where(
            CaptureDeletion.tenant_id == tenant_id,
            CaptureDeletion.user_id == user_id,
        )
    )
    await session.execute(
        delete(CaptureReceipt).where(
            CaptureReceipt.tenant_id == tenant_id,
            CaptureReceipt.user_id == user_id,
        )
    )
    await session.execute(
        delete(CaptureLease).where(
            CaptureLease.tenant_id == tenant_id,
            CaptureLease.user_id == user_id,
        )
    )
    sessions = list(
        (
            await session.execute(
                select(MonitoringSession.id).where(
                    MonitoringSession.tenant_id == tenant_id,
                    MonitoringSession.user_id == user_id,
                )
            )
        ).scalars()
    )
    if sessions:
        await session.execute(
            delete(ActivityHeartbeat).where(ActivityHeartbeat.session_id.in_(sessions))
        )
    devices = list(
        (
            await session.execute(
                select(Device.id).where(
                    Device.tenant_id == tenant_id,
                    Device.user_id == user_id,
                )
            )
        ).scalars()
    )
    if devices:
        await session.execute(
            delete(DeviceCommand).where(DeviceCommand.device_id.in_(devices))
        )
    if screenshot_ids:
        await session.execute(
            delete(Screenshot).where(Screenshot.id.in_(screenshot_ids))
        )
    if sessions:
        await session.execute(
            delete(MonitoringSession).where(MonitoringSession.id.in_(sessions))
        )
    if devices:
        await session.execute(delete(Device).where(Device.id.in_(devices)))
    await session.commit()
    summary = (
        f"{len(screenshot_ids)} captures, {len(sessions)} sessions, "
        f"{len(devices)} devices"
    )
    return JSONResponse(
        {
            "data": {
                "user_id": str(user_id),
                "screenshots": len(screenshot_ids),
                "blobs_deleted": blobs,
                "sessions": len(sessions),
                "devices": len(devices),
                "summary": summary,
            }
        }
    )


@router.get("/screenshots", summary="Internal paginated screenshot facts")
async def internal_screenshots(
    tenant_id: UUID,
    _: ServiceDep,
    request: Request,
    session: AdminSession,
    user_id: UUID | None = Query(default=None),
    offset: int = Query(default=0, ge=0),
    limit: int = Query(default=100, ge=1, le=500),
) -> JSONResponse:
    bind_tenant(session, tenant_id)
    query = select(Screenshot).where(Screenshot.tenant_id == tenant_id)
    if user_id is not None:
        query = query.where(Screenshot.user_id == user_id)
    rows = (
        await session.execute(
            query.order_by(Screenshot.captured_at, Screenshot.id)
            .offset(offset)
            .limit(limit)
        )
    ).scalars()
    return JSONResponse(
        {
            "data": [
                {
                    "screenshot_id": str(row.id),
                    "user_id": str(row.user_id),
                    "captured_at": row.captured_at.isoformat(),
                    "state": row.state,
                    "verification_state": row.verification_state or "LEGACY_UNVERIFIED",
                    "deleted_at": row.deleted_at.isoformat() if row.deleted_at else None,
                }
                for row in rows
            ]
        }
    )
