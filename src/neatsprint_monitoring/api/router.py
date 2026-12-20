"""Monitoring API: devices, sessions, screenshots, privacy and transparency."""

from __future__ import annotations

import hashlib
from datetime import UTC, date, datetime, time, timedelta, tzinfo
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, File, Form, Query, Request, UploadFile
from fastapi.responses import JSONResponse, Response
from neatsprint_lib.auth import Principal, get_principal, require_permission
from neatsprint_lib.db import get_tenant_session
from neatsprint_lib.errors import ApiError
from neatsprint_lib.events import enqueue
from neatsprint_lib.idempotency import (
    fingerprint_values,
    remember_response,
    replay_if_seen,
)
from neatsprint_lib.ids import new_id
from sqlalchemy import delete, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from neatsprint_monitoring import metrics
from neatsprint_monitoring.api.schemas import (
    CaptureDeletionIntentIn,
    DeviceRegister,
    DeviceTrustUpdate,
    Heartbeat,
    SessionStart,
)
from neatsprint_monitoring.db.models import (
    ActivityHeartbeat,
    CaptureDeletion,
    CaptureGap,
    CaptureLease,
    CaptureReceipt,
    DeletionAudit,
    Device,
    DeviceCommand,
    MonitoringSession,
    Screenshot,
    ScreenshotView,
)
from neatsprint_monitoring.services import (
    agent_policy,
    capture_lease,
    crypto,
    device_trust,
    storage,
    worklog,
)
from neatsprint_monitoring.services.team_scope import scope_for_user
from neatsprint_monitoring.services.tenant_time import tenant_timezone
from neatsprint_monitoring.services.upload_guard import validate_upload, virus_scan

router = APIRouter(tags=["monitor"])

SessionDep = Annotated[AsyncSession, Depends(get_tenant_session)]
CurrentPrincipal = Annotated[Principal, Depends(get_principal)]
TimerPerm = Annotated[Principal, Depends(require_permission("work:timer:start"))]
MonitorView = Annotated[Principal, Depends(require_permission("monitor:data:view_team"))]
DeviceManage = Annotated[Principal, Depends(require_permission("monitor:device:manage"))]

ALLOWED_TYPES = {"image/png", "image/jpeg", "image/webp"}


def envelope(request: Request, data: object, **meta: object) -> dict[str, object]:
    return {
        "data": data,
        "meta": {"request_id": getattr(request.state, "request_id", None), **meta},
    }


def _now() -> datetime:
    return datetime.now(tz=UTC)


def _device_payload(device: Device) -> dict[str, object]:
    return {
        "id": str(device.id),
        "user_id": str(device.user_id),
        "name": device.name,
        "platform": device.platform,
        "status": device.status,
        "fingerprint_hash": device.fingerprint_hash,
        "last_seen_at": device.last_seen_at.isoformat() if device.last_seen_at else None,
        "last_heartbeat_at": (
            device.last_heartbeat_at.isoformat() if device.last_heartbeat_at else None
        ),
        "agent_version": device.agent_version,
        "policy_state": device.policy_state,
        "policy_checked_at": (
            device.policy_checked_at.isoformat() if device.policy_checked_at else None
        ),
        "trust_level": device.trust_level or "STANDARD",
        "revoked_at": device.revoked_at.isoformat() if device.revoked_at else None,
        "wipe_requested_at": (
            device.wipe_requested_at.isoformat() if device.wipe_requested_at else None
        ),
    }


def _session_payload(monitor_session: MonitoringSession) -> dict[str, object]:
    return {
        "id": str(monitor_session.id),
        "user_id": str(monitor_session.user_id),
        "work_session_id": str(monitor_session.work_session_id),
        "device_id": str(monitor_session.device_id) if monitor_session.device_id else None,
        "state": monitor_session.state,
        "started_at": monitor_session.started_at.isoformat(),
        "ended_at": (
            monitor_session.ended_at.isoformat() if monitor_session.ended_at else None
        ),
    }


def _shot_payload(screenshot: Screenshot, *, now: datetime) -> dict[str, object]:
    active = screenshot.state not in ("DELETED", "EXPIRED")
    return {
        "id": str(screenshot.id),
        "session_id": str(screenshot.session_id),
        "user_id": str(screenshot.user_id),
        "device_id": str(screenshot.device_id) if screenshot.device_id else None,
        "captured_at": screenshot.captured_at.isoformat(),
        "state": screenshot.state,
        "visible_after": screenshot.visible_after.isoformat(),
        "window_open": now < screenshot.visible_after,
        "can_delete": active and now < screenshot.visible_after,
        "width": screenshot.width,
        "height": screenshot.height,
        "display_index": screenshot.display_index,
        "size_bytes": screenshot.size_bytes,
        "deleted_by_user": screenshot.deleted_by_user,
        "deleted_at": screenshot.deleted_at.isoformat() if screenshot.deleted_at else None,
        "content_url": (
            f"/api/v1/monitor/screenshots/{screenshot.id}/content" if active else None
        ),
        "verification_state": screenshot.verification_state or "LEGACY_UNVERIFIED",
        "lease_id": str(screenshot.lease_id) if screenshot.lease_id else None,
        "slot_index": screenshot.slot_index,
        "client_capture_id": (
            str(screenshot.client_capture_id) if screenshot.client_capture_id else None
        ),
    }


def _tombstone_payload(row: CaptureDeletion) -> dict[str, object]:
    return {
        "id": str(row.id),
        "lease_id": str(row.lease_id),
        "slot_index": row.slot_index,
        "slot_time": row.slot_time.isoformat(),
        "client_id": str(row.client_id),
        "screenshot_id": str(row.screenshot_id) if row.screenshot_id else None,
        "deleted_at": row.deleted_at.isoformat(),
        "request_source": row.request_source,
        "blob_confirmed_deleted": row.blob_confirmed_deleted,
        "embedding_confirmed_deleted": row.embedding_confirmed_deleted,
    }


def _gap_payload(row: CaptureGap) -> dict[str, object]:
    return {
        "id": str(row.id),
        "lease_id": str(row.lease_id),
        "device_id": str(row.device_id),
        "slot_index": row.slot_index,
        "slot_time": row.slot_time.isoformat(),
        "reason": row.reason,
    }


async def _existing_tombstone(
    session: AsyncSession, *, tenant_id: UUID, lease_id: UUID, slot_index: int
) -> CaptureDeletion | None:
    return (
        await session.execute(
            select(CaptureDeletion).where(
                CaptureDeletion.tenant_id == tenant_id,
                CaptureDeletion.lease_id == lease_id,
                CaptureDeletion.slot_index == slot_index,
            )
        )
    ).scalar_one_or_none()


async def _cover_slot(
    session: AsyncSession,
    *,
    tenant_id: UUID,
    lease_id: UUID,
    slot_index: int,
    slot_time: datetime,
    user_id: UUID,
    device_id: UUID,
    client_id: UUID,
    screenshot_id: UUID | None,
    source: str,
    signature: str,
    now: datetime,
) -> CaptureDeletion:
    existing = await _existing_tombstone(
        session, tenant_id=tenant_id, lease_id=lease_id, slot_index=slot_index
    )
    if existing is not None:
        return existing
    row = CaptureDeletion(
        id=new_id(),
        tenant_id=tenant_id,
        lease_id=lease_id,
        user_id=user_id,
        device_id=device_id,
        slot_index=slot_index,
        client_id=client_id,
        screenshot_id=screenshot_id,
        slot_time=slot_time,
        deleted_at=now,
        request_source=source,
        signature=signature,
        blob_confirmed_deleted=True,
        embedding_confirmed_deleted=True,
    )
    session.add(row)
    await session.execute(
        delete(CaptureGap).where(
            CaptureGap.tenant_id == tenant_id,
            CaptureGap.lease_id == lease_id,
            CaptureGap.slot_index == slot_index,
        )
    )
    metrics.CAPTURE_DELETIONS.labels(source=source).inc()
    return row


def _lease_payload(lease: CaptureLease) -> dict[str, object]:
    return {
        "id": str(lease.id),
        "tenant_id": str(lease.tenant_id),
        "user_id": str(lease.user_id),
        "device_id": str(lease.device_id),
        "seed": lease.seed,
        "issued_at": lease.issued_at.isoformat(),
        "expires_at": lease.expires_at.isoformat(),
        "min_interval_seconds": lease.min_interval_seconds,
        "max_interval_seconds": lease.max_interval_seconds,
        "max_slots": lease.max_slots,
        "status": lease.status,
    }


async def _capture_lease(
    session: AsyncSession,
    *,
    tenant_id: UUID,
    lease_id: UUID,
    device: Device,
    lock: bool = False,
) -> CaptureLease:
    query = select(CaptureLease).where(
        CaptureLease.id == lease_id,
        CaptureLease.tenant_id == tenant_id,
    )
    if lock:
        query = query.with_for_update().execution_options(populate_existing=True)
    lease = (await session.execute(query)).scalar_one_or_none()
    if (
        lease is None
        or lease.device_id != device.id
        or lease.user_id != device.user_id
        or lease.tenant_id != tenant_id
    ):
        raise ApiError(404, "capture_lease_not_found", "Capture lease not found.")
    return lease


async def _device(session: AsyncSession, tenant_id: UUID, device_id: UUID) -> Device:
    device = await session.get(Device, device_id)
    if device is None or device.tenant_id != tenant_id:
        raise ApiError(404, "not_found", "Device not found.")
    return device


async def _monitor_session(
    session: AsyncSession, tenant_id: UUID, session_id: UUID
) -> MonitoringSession:
    monitor_session = await session.get(MonitoringSession, session_id)
    if monitor_session is None or monitor_session.tenant_id != tenant_id:
        raise ApiError(404, "not_found", "Monitoring session not found.")
    return monitor_session


def _queue_command(
    session: AsyncSession, *, tenant_id: UUID, device_id: UUID, command_type: str
) -> None:
    session.add(
        DeviceCommand(
            tenant_id=tenant_id,
            device_id=device_id,
            type=command_type,
            status="PENDING",
            created_at=_now(),
        )
    )


def _range(
    from_date: date | None,
    to_date: date | None,
    tz: tzinfo = UTC,
) -> tuple[datetime, datetime]:
    end_day = to_date or _now().astimezone(tz).date()
    start_day = from_date or (end_day - timedelta(days=6))
    if start_day > end_day:
        raise ApiError(422, "validation_failed", "The start date must precede the end date.")
    return (
        datetime.combine(start_day, time.min, tzinfo=tz).astimezone(UTC),
        datetime.combine(end_day + timedelta(days=1), time.min, tzinfo=tz).astimezone(UTC),
    )


async def _range_for(
    request: Request,
    tenant_id: UUID,
    from_date: date | None,
    to_date: date | None,
) -> tuple[datetime, datetime]:
    tz = await tenant_timezone(request, tenant_id)
    return _range(from_date, to_date, tz)


async def _scoped_user_ids(
    request: Request, principal: Principal
) -> set[UUID] | None:
    if principal.can("monitor:data:view_all"):
        return None
    scope = await scope_for_user(request, principal.tenant_id, principal.user_id)
    if scope is None:
        raise ApiError(
            503, "dependency_unavailable", "Could not resolve your team scope right now."
        )
    return set(scope.user_ids)


@router.get("/ping", tags=["platform"], summary="Service liveness echo")
async def ping() -> dict[str, str]:
    return {"ping": "pong", "service": "monitoring"}


def _ensure_device_reusable(device: Device) -> None:
    """An admin suspension or revocation must not be undone by signing in again."""
    if device.status == "REVOKED":
        raise ApiError(
            403, "device_revoked", "This device was revoked. Contact your administrator."
        )
    if device.status == "SUSPENDED":
        raise ApiError(
            403, "device_suspended", "This device is suspended. Contact your administrator."
        )


@router.post("/devices", status_code=201, summary="Register a device")
async def register_device(
    payload: DeviceRegister, principal: CurrentPrincipal, request: Request, session: SessionDep
) -> JSONResponse:
    fingerprint = hashlib.sha256(payload.public_key.encode("utf-8")).hexdigest()
    existing = (
        await session.execute(
            select(Device).where(
                Device.tenant_id == principal.tenant_id,
                Device.user_id == principal.user_id,
                Device.fingerprint_hash == fingerprint,
            )
        )
    ).scalar_one_or_none()
    if existing is not None:
        _ensure_device_reusable(existing)
        existing.name = payload.name
        existing.platform = payload.platform
        existing.public_key = payload.public_key
        existing.status = "ACTIVE"
        existing.revoked_at = None
        existing.last_seen_at = _now()
        if payload.agent_version:
            existing.agent_version = payload.agent_version
        await session.commit()
        return JSONResponse(envelope(request, _device_payload(existing)))

    device = Device(
        id=new_id(),
        tenant_id=principal.tenant_id,
        user_id=principal.user_id,
        name=payload.name,
        platform=payload.platform,
        public_key=payload.public_key,
        fingerprint_hash=fingerprint,
        status="ACTIVE",
        last_seen_at=_now(),
        agent_version=payload.agent_version,
        trust_level="STANDARD",
    )
    session.add(device)
    await session.commit()
    return JSONResponse(envelope(request, _device_payload(device)), status_code=201)


@router.get("/devices", summary="List my devices")
async def list_devices(
    principal: CurrentPrincipal, request: Request, session: SessionDep
) -> JSONResponse:
    rows = (
        await session.execute(
            select(Device)
            .where(
                Device.tenant_id == principal.tenant_id,
                Device.user_id == principal.user_id,
            )
            .order_by(Device.created_at)
        )
    ).scalars()
    return JSONResponse(envelope(request, [_device_payload(device) for device in rows]))


@router.post(
    "/devices/{device_id}/capture-leases",
    summary="Issue or renew this device's capture lease",
)
async def issue_capture_lease(
    device_id: UUID,
    principal: TimerPerm,
    request: Request,
    session: SessionDep,
) -> JSONResponse:
    """Return the active lease, or close it and issue a fresh one near expiry (ADR-049)."""

    device = await _device(session, principal.tenant_id, device_id)
    if device.user_id != principal.user_id or device.status != "ACTIVE":
        raise ApiError(403, "permission_denied", "That device cannot obtain a capture lease.")
    settings = request.app.state.settings
    now = _now()
    agent_policy_decision = await agent_policy.fetch_policy(
        request, principal.tenant_id, device.agent_version
    )
    device.last_seen_at = now
    await agent_policy.apply_device_policy(
        session,
        request,
        principal=principal,
        device=device,
        action="monitor.capture_lease",
        decision=agent_policy_decision,
        now=now,
    )
    if not agent_policy_decision.allowed:
        await session.commit()
        raise agent_policy.upgrade_error(agent_policy_decision)
    if agent_policy_decision.require_managed_devices and not device_trust.device_is_managed(
        device
    ):
        await session.commit()
        raise device_trust.managed_device_error()
    active = (
        await session.execute(
            select(CaptureLease)
            .where(
                CaptureLease.tenant_id == principal.tenant_id,
                CaptureLease.device_id == device.id,
                CaptureLease.status == "ACTIVE",
            )
            .with_for_update()
        )
    ).scalar_one_or_none()
    renew_before = timedelta(minutes=max(1, settings.capture_lease_renew_before_minutes))
    if active is not None and active.expires_at > now + renew_before:
        return JSONResponse(envelope(request, _lease_payload(active)))
    if active is not None:
        active.status = "CLOSED"
        active.closed_at = min(now, active.expires_at.astimezone(UTC))
        await session.flush()

    minimum = max(1, int(settings.capture_min_interval_seconds))
    maximum = max(minimum, int(settings.capture_max_interval_seconds))
    expires = now + timedelta(hours=max(1, int(settings.capture_lease_hours)))
    lease = CaptureLease(
        id=new_id(),
        tenant_id=principal.tenant_id,
        user_id=principal.user_id,
        device_id=device.id,
        seed=capture_lease.new_seed(),
        issued_at=now,
        expires_at=expires,
        min_interval_seconds=minimum,
        max_interval_seconds=maximum,
        max_slots=capture_lease.max_slots_for(now, expires, minimum),
        status="ACTIVE",
        chain_head_hash=capture_lease.GENESIS_HASH,
        receipt_count=0,
    )
    session.add(lease)
    device.last_seen_at = now
    await session.commit()
    return JSONResponse(envelope(request, _lease_payload(lease)))


@router.post("/devices/{device_id}/suspend", summary="Suspend a device")
async def suspend_device(
    device_id: UUID,
    principal: DeviceManage,
    request: Request,
    session: SessionDep,
) -> JSONResponse:
    device = await _device(session, principal.tenant_id, device_id)
    device.status = "SUSPENDED"
    _queue_command(
        session, tenant_id=principal.tenant_id, device_id=device.id, command_type="SUSPEND"
    )
    await session.commit()
    return JSONResponse(envelope(request, _device_payload(device)))


@router.post("/devices/{device_id}/resume", summary="Resume a suspended device")
async def resume_device(
    device_id: UUID,
    principal: DeviceManage,
    request: Request,
    session: SessionDep,
) -> JSONResponse:
    device = await _device(session, principal.tenant_id, device_id)
    if device.status == "REVOKED":
        raise ApiError(409, "device_revoked", "A revoked device cannot be resumed.")
    device.status = "ACTIVE"
    _queue_command(
        session, tenant_id=principal.tenant_id, device_id=device.id, command_type="RESUME"
    )
    await session.commit()
    return JSONResponse(envelope(request, _device_payload(device)))


@router.delete("/devices/{device_id}", summary="Revoke a device")
async def revoke_device(
    device_id: UUID,
    principal: CurrentPrincipal,
    request: Request,
    session: SessionDep,
) -> JSONResponse:
    device = await _device(session, principal.tenant_id, device_id)
    if device.user_id != principal.user_id and not principal.can("monitor:device:manage"):
        raise ApiError(403, "permission_denied", "You cannot revoke this device.")
    device.status = "REVOKED"
    device.revoked_at = _now()
    _queue_command(
        session, tenant_id=principal.tenant_id, device_id=device.id, command_type="REVOKE"
    )
    await session.commit()
    return JSONResponse(envelope(request, _device_payload(device)))


@router.post("/devices/{device_id}/wipe", summary="Request a remote wipe")
async def wipe_device(
    device_id: UUID,
    principal: DeviceManage,
    request: Request,
    session: SessionDep,
) -> JSONResponse:
    device = await _device(session, principal.tenant_id, device_id)
    device.wipe_requested_at = _now()
    _queue_command(
        session, tenant_id=principal.tenant_id, device_id=device.id, command_type="WIPE"
    )
    await session.commit()
    return JSONResponse(envelope(request, _device_payload(device)))


@router.get("/devices/{device_id}/commands", summary="Pending commands for a device")
async def list_commands(
    device_id: UUID,
    principal: CurrentPrincipal,
    request: Request,
    session: SessionDep,
) -> JSONResponse:
    device = await _device(session, principal.tenant_id, device_id)
    if device.user_id != principal.user_id and not principal.can("monitor:device:manage"):
        raise ApiError(403, "permission_denied", "You cannot read this device's commands.")
    rows = (
        await session.execute(
            select(DeviceCommand).where(
                DeviceCommand.tenant_id == principal.tenant_id,
                DeviceCommand.device_id == device_id,
                DeviceCommand.status == "PENDING",
            )
        )
    ).scalars()
    return JSONResponse(
        envelope(
            request,
            [
                {
                    "id": str(command.id),
                    "type": command.type,
                    "created_at": command.created_at.isoformat(),
                }
                for command in rows
            ],
        )
    )


@router.post("/devices/{device_id}/commands/{command_id}/ack", summary="Acknowledge a command")
async def ack_command(
    device_id: UUID,
    command_id: UUID,
    principal: CurrentPrincipal,
    request: Request,
    session: SessionDep,
) -> JSONResponse:
    device = await _device(session, principal.tenant_id, device_id)
    if device.user_id != principal.user_id and not principal.can("monitor:device:manage"):
        raise ApiError(403, "permission_denied", "You cannot acknowledge this command.")
    command = await session.get(DeviceCommand, command_id)
    if (
        command is None
        or command.tenant_id != principal.tenant_id
        or command.device_id != device_id
    ):
        raise ApiError(404, "not_found", "Command not found.")
    command.status = "ACKED"
    command.acknowledged_at = _now()
    await session.commit()
    return JSONResponse(envelope(request, {"id": str(command.id), "status": command.status}))


@router.post("/sessions/start", status_code=201, summary="Start a monitoring session")
async def start_monitoring(
    payload: SessionStart, principal: TimerPerm, request: Request, session: SessionDep
) -> JSONResponse:
    work_session = await worklog.get_session(
        request, principal.tenant_id, payload.work_session_id
    )
    if work_session is None:
        raise ApiError(404, "not_found", "Work session not found.")
    if UUID(str(work_session["user_id"])) != principal.user_id:
        raise ApiError(403, "permission_denied", "That work session belongs to another user.")
    if payload.device_id is not None:
        device = await _device(session, principal.tenant_id, payload.device_id)
        if device.user_id != principal.user_id or device.status != "ACTIVE":
            raise ApiError(403, "permission_denied", "That device is not active for you.")
        now = _now()
        decision = await agent_policy.fetch_policy(
            request,
            principal.tenant_id,
            payload.agent_version or device.agent_version,
        )
        device.last_seen_at = now
        if payload.platform:
            device.platform = payload.platform.upper()
        await agent_policy.apply_device_policy(
            session,
            request,
            principal=principal,
            device=device,
            action="monitor.session.start",
            decision=decision,
            now=now,
        )
        if not decision.allowed:
            await session.commit()
            raise agent_policy.upgrade_error(decision)
        if decision.require_managed_devices and not device_trust.device_is_managed(device):
            await session.commit()
            raise device_trust.managed_device_error()
    else:
        tenant_policy = await agent_policy.fetch_policy(request, principal.tenant_id, None)
        if tenant_policy.require_managed_devices:
            raise device_trust.managed_device_error()
        decision = None
    existing = (
        await session.execute(
            select(MonitoringSession).where(
                MonitoringSession.tenant_id == principal.tenant_id,
                MonitoringSession.work_session_id == payload.work_session_id,
            )
        )
    ).scalar_one_or_none()
    if existing is not None:
        headers = {"X-Agent-Policy": decision.status} if decision is not None else None
        return JSONResponse(envelope(request, _session_payload(existing)), headers=headers)

    monitor_session = MonitoringSession(
        id=new_id(),
        tenant_id=principal.tenant_id,
        user_id=principal.user_id,
        work_session_id=payload.work_session_id,
        device_id=payload.device_id,
        started_at=_now(),
        state="ACTIVE",
    )
    session.add(monitor_session)
    await session.commit()
    headers = {"X-Agent-Policy": decision.status} if decision is not None else None
    return JSONResponse(
        envelope(request, _session_payload(monitor_session)), status_code=201, headers=headers
    )


@router.post("/sessions/{session_id}/heartbeat", summary="Record an activity heartbeat")
async def heartbeat(
    session_id: UUID,
    payload: Heartbeat,
    principal: TimerPerm,
    request: Request,
    session: SessionDep,
) -> JSONResponse:
    monitor_session = await _monitor_session(session, principal.tenant_id, session_id)
    if monitor_session.user_id != principal.user_id or monitor_session.state != "ACTIVE":
        raise ApiError(403, "permission_denied", "That monitoring session is not active.")
    now = _now()
    decision: agent_policy.PolicyDecision | None = None
    if monitor_session.device_id is not None:
        device = await _device(session, principal.tenant_id, monitor_session.device_id)
        if device.status == "REVOKED":
            raise ApiError(403, "device_revoked", "This device was revoked.")
        decision = await agent_policy.fetch_policy(
            request,
            principal.tenant_id,
            payload.agent_version or device.agent_version,
        )
        device.last_seen_at = now
        device.last_heartbeat_at = now
        if payload.platform:
            device.platform = payload.platform.upper()
        await agent_policy.apply_device_policy(
            session,
            request,
            principal=principal,
            device=device,
            action="monitor.session.heartbeat",
            decision=decision,
            now=now,
        )
        if not decision.allowed:
            await session.commit()
            raise agent_policy.upgrade_error(decision)
        if decision.require_managed_devices and not device_trust.device_is_managed(device):
            await session.commit()
            raise device_trust.managed_device_error()
    else:
        tenant_policy = await agent_policy.fetch_policy(request, principal.tenant_id, None)
        if tenant_policy.require_managed_devices:
            raise device_trust.managed_device_error()
    session.add(
        ActivityHeartbeat(
            tenant_id=principal.tenant_id,
            session_id=monitor_session.id,
            user_id=principal.user_id,
            recorded_at=now,
            active_seconds=payload.active_seconds,
            idle_seconds=payload.idle_seconds,
            device_state=payload.device_state,
        )
    )
    await session.commit()
    totals = (
        await session.execute(
            select(
                func.coalesce(func.sum(ActivityHeartbeat.active_seconds), 0),
                func.coalesce(func.sum(ActivityHeartbeat.idle_seconds), 0),
            ).where(ActivityHeartbeat.session_id == monitor_session.id)
        )
    ).one()
    headers = {"X-Agent-Policy": decision.status} if decision is not None else None
    return JSONResponse(
        envelope(
            request,
            {"active_seconds": int(totals[0]), "idle_seconds": int(totals[1])},
        ),
        headers=headers,
    )


@router.post("/sessions/{session_id}/stop", summary="Stop a monitoring session")
async def stop_monitoring(
    session_id: UUID,
    principal: TimerPerm,
    request: Request,
    session: SessionDep,
) -> JSONResponse:
    monitor_session = await _monitor_session(session, principal.tenant_id, session_id)
    if monitor_session.user_id != principal.user_id:
        raise ApiError(403, "permission_denied", "That monitoring session belongs to another user.")
    if monitor_session.state == "ACTIVE":
        monitor_session.state = "STOPPED"
        monitor_session.ended_at = _now()
        await session.commit()
    return JSONResponse(envelope(request, _session_payload(monitor_session)))


@router.post("/screenshots", status_code=201, summary="Upload a pending screenshot")
async def upload_screenshot(
    principal: TimerPerm,
    request: Request,
    session: SessionDep,
    session_id: Annotated[UUID, Form()],
    device_id: Annotated[UUID, Form()],
    captured_at: Annotated[datetime, Form()],
    width: Annotated[int, Form(ge=1, le=20000)],
    height: Annotated[int, Form(ge=1, le=20000)],
    display_index: Annotated[int, Form(ge=0, le=16)] = 0,
    lease_id: Annotated[UUID | None, Form()] = None,
    slot_index: Annotated[int | None, Form()] = None,
    client_capture_id: Annotated[UUID | None, Form()] = None,
    ciphertext_sha256: Annotated[str | None, Form(max_length=64)] = None,
    prev_hash: Annotated[str | None, Form(max_length=64)] = None,
    receipt_signature: Annotated[str | None, Form(max_length=256)] = None,
    file: UploadFile = File(...),
) -> Response:
    settings = request.app.state.settings
    device = await _device(session, principal.tenant_id, device_id)
    if device.user_id != principal.user_id or device.status != "ACTIVE":
        raise ApiError(403, "permission_denied", "That device cannot upload captures.")
    monitor_session = await _monitor_session(session, principal.tenant_id, session_id)
    if monitor_session.user_id != principal.user_id or monitor_session.state not in (
        "ACTIVE",
        "STOPPED",
    ):
        raise ApiError(
            403,
            "permission_denied",
            "That monitoring session is closed for uploads.",
        )
    now = _now()
    captured = captured_at if captured_at.tzinfo else captured_at.replace(tzinfo=UTC)
    # Captures queued offline remain valid until shortly after the session stopped.
    upper_bound = monitor_session.ended_at or now
    if captured > upper_bound + timedelta(seconds=60) or captured < (
        monitor_session.started_at - timedelta(minutes=5)
    ):
        raise ApiError(422, "validation_failed", "The capture time is outside the session.")
    content_type = file.content_type or "application/octet-stream"
    if content_type not in ALLOWED_TYPES:
        raise ApiError(415, "unsupported_media_type", "That image type is not supported.")
    body = await file.read()
    validate_upload(body, content_type, max_bytes=settings.screenshot_max_bytes)
    await virus_scan(settings, body)
    content_hash = hashlib.sha256(body).hexdigest()

    lease_present = any(
        value is not None
        for value in (
            lease_id,
            slot_index,
            client_capture_id,
            ciphertext_sha256,
            prev_hash,
            receipt_signature,
        )
    )
    leased = lease_present
    if leased and (
        lease_id is None
        or slot_index is None
        or client_capture_id is None
        or ciphertext_sha256 is None
        or prev_hash is None
        or receipt_signature is None
    ):
        raise ApiError(
            422,
            "validation_failed",
            "Lease capture uploads must include every receipt field.",
        )

    replay = await replay_if_seen(
        request,
        principal,
        fingerprint=fingerprint_values(
            session_id,
            device_id,
            captured.isoformat(),
            width,
            height,
            display_index,
            content_hash,
            lease_id,
            slot_index,
            client_capture_id,
            ciphertext_sha256,
            prev_hash,
            receipt_signature,
        ),
    )
    if replay is not None:
        return replay

    verified: capture_lease.VerifiedReceipt | None = None
    lease: CaptureLease | None = None
    if leased:
        assert lease_id is not None
        assert slot_index is not None
        assert client_capture_id is not None
        assert ciphertext_sha256 is not None
        assert prev_hash is not None
        assert receipt_signature is not None
        lease = await _capture_lease(
            session,
            tenant_id=principal.tenant_id,
            lease_id=lease_id,
            device=device,
        )
        if ciphertext_sha256 != ciphertext_sha256.lower() or content_hash != ciphertext_sha256:
            raise ApiError(
                422,
                "capture_receipt_invalid",
                "The uploaded capture does not match the receipt content hash.",
            )
        verified = capture_lease.validate_receipt(
            lease,
            tenant_id=principal.tenant_id,
            device_id=device.id,
            user_id=principal.user_id,
            public_key_b64=device.public_key,
            slot_index=slot_index,
            client_id=client_capture_id,
            captured_at=captured,
            ciphertext_sha256=ciphertext_sha256,
            prev_hash=prev_hash,
            signature_b64=receipt_signature,
            tolerance_seconds=settings.capture_slot_tolerance_seconds,
        )
        existing_receipt = (
            await session.execute(
                select(CaptureReceipt).where(
                    CaptureReceipt.tenant_id == principal.tenant_id,
                    CaptureReceipt.device_id == device.id,
                    CaptureReceipt.client_capture_id == client_capture_id,
                )
            )
        ).scalar_one_or_none()
        if existing_receipt is not None:
            exact = (
                existing_receipt.lease_id == lease.id
                and existing_receipt.slot_index == slot_index
                and existing_receipt.content_hash == content_hash
                and existing_receipt.prev_hash == prev_hash
                and existing_receipt.signature == receipt_signature
                and capture_lease.canonical_captured_at(existing_receipt.captured_at)
                == capture_lease.canonical_captured_at(verified.captured_at)
            )
            if not exact:
                raise ApiError(
                    409,
                    "capture_receipt_duplicate",
                    "That capture id was already used for a different receipt.",
                )
            existing_shot = (
                await session.execute(
                    select(Screenshot).where(
                        Screenshot.tenant_id == principal.tenant_id,
                        Screenshot.device_id == device.id,
                        Screenshot.client_capture_id == client_capture_id,
                    )
                )
            ).scalar_one_or_none()
            if existing_shot is None:
                raise ApiError(
                    409,
                    "capture_receipt_duplicate",
                    "That capture receipt is already recorded.",
                )
            response = JSONResponse(envelope(request, _shot_payload(existing_shot, now=now)))
            await remember_response(request, response)
            return response
        slot_receipt = (
            await session.execute(
                select(CaptureReceipt).where(
                    CaptureReceipt.tenant_id == principal.tenant_id,
                    CaptureReceipt.lease_id == lease.id,
                    CaptureReceipt.slot_index == slot_index,
                )
            )
        ).scalar_one_or_none()
        if slot_receipt is not None:
            raise ApiError(
                409,
                "capture_receipt_duplicate",
                "This capture slot already has a receipt.",
            )
    else:
        existing = (
            await session.execute(
                select(Screenshot).where(
                    Screenshot.tenant_id == principal.tenant_id,
                    Screenshot.session_id == monitor_session.id,
                    Screenshot.content_hash == content_hash,
                )
            )
        ).scalar_one_or_none()
        if existing is not None:
            response = JSONResponse(envelope(request, _shot_payload(existing, now=now)))
            await remember_response(request, response)
            return response

    day_start = datetime.combine(now.date(), time.min, tzinfo=UTC)
    count = (
        await session.execute(
            select(func.count())
            .select_from(Screenshot)
            .where(
                Screenshot.tenant_id == principal.tenant_id,
                Screenshot.user_id == principal.user_id,
                Screenshot.captured_at >= day_start,
            )
        )
    ).scalar_one()
    if count >= settings.screenshot_daily_quota:
        raise ApiError(429, "quota_exceeded", "Daily capture quota reached.")

    if leased:
        assert lease_id is not None
        assert slot_index is not None
        assert client_capture_id is not None
        assert prev_hash is not None
        assert receipt_signature is not None
        assert verified is not None
        locked = await _capture_lease(
            session,
            tenant_id=principal.tenant_id,
            lease_id=lease_id,
            device=device,
            lock=True,
        )
        capture_lease.validate_chain_order(locked, prev_hash)
        lease = locked

    screenshot_id = new_id()
    envelope_data = crypto.encrypt(body, secret=settings.monitoring_encryption_key)
    key = storage.screenshot_key(str(principal.tenant_id), str(screenshot_id))
    storage.put(settings, key, envelope_data.ciphertext)
    screenshot = Screenshot(
        id=screenshot_id,
        tenant_id=principal.tenant_id,
        session_id=monitor_session.id,
        user_id=principal.user_id,
        device_id=device.id,
        captured_at=verified.captured_at if verified is not None else captured,
        storage_key=key,
        kms_key_id=envelope_data.key_id,
        wrapped_key=envelope_data.wrapped_key,
        content_hash=content_hash,
        content_type=content_type,
        size_bytes=len(body),
        width=width,
        height=height,
        display_index=display_index,
        state="PENDING",
        visible_after=(verified.captured_at if verified is not None else captured)
        + timedelta(hours=settings.privacy_window_hours),
        retention_expires_at=(verified.captured_at if verified is not None else captured)
        + timedelta(days=settings.retention_days),
        verification_state="VERIFIED" if verified is not None else "LEGACY_UNVERIFIED",
        lease_id=lease.id if lease is not None else None,
        slot_index=slot_index if verified is not None else None,
        client_capture_id=client_capture_id if verified is not None else None,
    )
    session.add(screenshot)
    if verified is not None and lease is not None and client_capture_id is not None:
        session.add(
            CaptureReceipt(
                id=new_id(),
                tenant_id=principal.tenant_id,
                lease_id=lease.id,
                user_id=principal.user_id,
                device_id=device.id,
                slot_index=slot_index if slot_index is not None else 0,
                client_capture_id=client_capture_id,
                screenshot_id=screenshot_id,
                captured_at=verified.captured_at,
                content_hash=content_hash,
                prev_hash=prev_hash or "",
                receipt_hash=verified.receipt_hash,
                signature=receipt_signature or "",
            )
        )
        lease.chain_head_hash = verified.receipt_hash
        lease.receipt_count += 1
        await session.execute(
            delete(CaptureGap).where(
                CaptureGap.tenant_id == principal.tenant_id,
                CaptureGap.lease_id == lease.id,
                CaptureGap.slot_index == (slot_index if slot_index is not None else 0),
            )
        )
    await session.commit()
    response = JSONResponse(
        envelope(request, _shot_payload(screenshot, now=now)), status_code=201
    )
    await remember_response(request, response)
    return response


@router.get("/screenshots/mine", summary="My screenshots")
async def my_screenshots(
    principal: CurrentPrincipal,
    request: Request,
    session: SessionDep,
    state_filter: str | None = Query(default=None, alias="state"),
    from_date: date | None = Query(default=None, alias="from"),
    to_date: date | None = Query(default=None, alias="to"),
) -> JSONResponse:
    start, end = await _range_for(request, principal.tenant_id, from_date, to_date)
    query = select(Screenshot).where(
        Screenshot.tenant_id == principal.tenant_id,
        Screenshot.user_id == principal.user_id,
        Screenshot.captured_at >= start,
        Screenshot.captured_at < end,
    )
    if state_filter:
        query = query.where(Screenshot.state == state_filter.upper())
    rows = (
        await session.execute(query.order_by(Screenshot.captured_at.desc()).limit(200))
    ).scalars()
    now = _now()
    return JSONResponse(
        envelope(
            request,
            [_shot_payload(row, now=now) for row in rows],
            privacy_window_hours=request.app.state.settings.privacy_window_hours,
        )
    )


@router.get("/screenshots", summary="Manager screenshot gallery")
async def manager_screenshots(
    principal: MonitorView,
    request: Request,
    session: SessionDep,
    user_id: UUID | None = Query(default=None),
    from_date: date | None = Query(default=None, alias="from"),
    to_date: date | None = Query(default=None, alias="to"),
) -> JSONResponse:
    start, end = await _range_for(request, principal.tenant_id, from_date, to_date)
    now = _now()
    query = select(Screenshot).where(
        Screenshot.tenant_id == principal.tenant_id,
        Screenshot.captured_at >= start,
        Screenshot.captured_at < end,
        or_(
            Screenshot.state.in_(("VISIBLE", "DELETED", "EXPIRED")),
        ),
    )
    scoped = await _scoped_user_ids(request, principal)
    if scoped is not None:
        query = query.where(Screenshot.user_id.in_(scoped))
    if user_id is not None:
        if scoped is not None and user_id not in scoped:
            raise ApiError(404, "not_found", "User not found in your scope.")
        query = query.where(Screenshot.user_id == user_id)
    rows = (
        await session.execute(query.order_by(Screenshot.captured_at.desc()).limit(200))
    ).scalars()
    return JSONResponse(
        envelope(
            request,
            [_shot_payload(row, now=now) for row in rows],
            view_audit=True,
        )
    )


@router.get("/admin/devices", summary="Admin device inventory with agent policy state")
async def admin_devices(
    principal: DeviceManage,
    request: Request,
    session: SessionDep,
    user_id: UUID | None = Query(default=None),
    status: str | None = Query(default=None, pattern="^(ACTIVE|SUSPENDED|REVOKED)$"),
) -> JSONResponse:
    """Tenant device inventory: version, heartbeat, policy state, trust tier and gaps."""

    query = select(Device).where(Device.tenant_id == principal.tenant_id)
    if user_id is not None:
        query = query.where(Device.user_id == user_id)
    if status is not None:
        query = query.where(Device.status == status)
    devices = list(
        (
            await session.execute(
                query.order_by(Device.created_at.desc()).limit(500)
            )
        ).scalars()
    )
    policy = await agent_policy.fetch_policy(request, principal.tenant_id, None)
    items: list[dict[str, object]] = []
    for device in devices:
        gaps = list(
            (
                await session.execute(
                    select(CaptureGap)
                    .where(
                        CaptureGap.tenant_id == principal.tenant_id,
                        CaptureGap.device_id == device.id,
                    )
                    .order_by(CaptureGap.slot_time.desc())
                    .limit(5)
                )
            ).scalars()
        )
        deletions = list(
            (
                await session.execute(
                    select(CaptureDeletion)
                    .where(
                        CaptureDeletion.tenant_id == principal.tenant_id,
                        CaptureDeletion.device_id == device.id,
                    )
                    .order_by(CaptureDeletion.slot_time.desc())
                    .limit(5)
                )
            ).scalars()
        )
        gap_count = (
            await session.execute(
                select(func.count())
                .select_from(CaptureGap)
                .where(
                    CaptureGap.tenant_id == principal.tenant_id,
                    CaptureGap.device_id == device.id,
                )
            )
        ).scalar_one()
        deletion_count = (
            await session.execute(
                select(func.count())
                .select_from(CaptureDeletion)
                .where(
                    CaptureDeletion.tenant_id == principal.tenant_id,
                    CaptureDeletion.device_id == device.id,
                )
            )
        ).scalar_one()
        items.append(
            {
                **_device_payload(device),
                "recent_gaps": [
                    {
                        "id": str(row.id),
                        "lease_id": str(row.lease_id),
                        "slot_index": row.slot_index,
                        "slot_time": row.slot_time.isoformat(),
                        "reason": row.reason,
                    }
                    for row in gaps
                ],
                "recent_deletions": [
                    {
                        "id": str(row.id),
                        "lease_id": str(row.lease_id),
                        "slot_index": row.slot_index,
                        "slot_time": row.slot_time.isoformat(),
                        "deleted_at": row.deleted_at.isoformat(),
                        "request_source": row.request_source,
                    }
                    for row in deletions
                ],
                "gap_count": int(gap_count or 0),
                "deletion_count": int(deletion_count or 0),
            }
        )
    return JSONResponse(
        envelope(
            request,
            {
                "policy": {
                    "tenant_min_version": policy.tenant_min_version,
                    "enforce_agent_version": policy.enforce_tenant_version,
                    "platform_min_version": policy.platform_min_version,
                    "effective_min_version": policy.effective_min_version,
                    "configured": policy.effective_min_version is not None,
                    "require_managed_devices": policy.require_managed_devices,
                },
                "devices": items,
            },
        )
    )


@router.post(
    "/admin/devices/{device_id}/trust",
    summary="Approve or revoke the managed-device trust tier",
)
async def update_device_trust(
    device_id: UUID,
    payload: DeviceTrustUpdate,
    principal: DeviceManage,
    request: Request,
    session: SessionDep,
) -> JSONResponse:
    """Administrator approval/revocation of MANAGED trust (ADR-049, IMP-AGT-06)."""

    device = await _device(session, principal.tenant_id, device_id)
    if device.status == "REVOKED":
        raise ApiError(409, "device_revoked", "A revoked device cannot be approved.")
    previous = device_trust.device_trust_level(device)
    requested = payload.trust_level
    if requested == "MANAGED" and payload.reason is not None and payload.reason.strip() == "":
        raise ApiError(422, "validation_failed", "The reason cannot be blank.")
    if previous == requested:
        return JSONResponse(envelope(request, _device_payload(device)))
    device.trust_level = requested
    action = "device.trust_approved" if requested == "MANAGED" else "device.trust_revoked"
    before = {
        "trust_level": previous,
        "fingerprint_hash": device.fingerprint_hash,
        "device_name": device.name,
        "status": device.status,
    }
    after = {
        "trust_level": requested,
        "fingerprint_hash": device.fingerprint_hash,
        "device_name": device.name,
        "status": device.status,
        "reason": payload.reason,
        "request_action": "monitor.admin.device_trust",
    }
    enqueue(
        session,
        event_type="device.trust_changed",
        tenant_id=principal.tenant_id,
        actor_id=principal.user_id,
        payload={
            "device_id": str(device.id),
            "user_id": str(device.user_id),
            "previous_trust_level": previous,
            **after,
        },
    )
    await session.commit()
    await device_trust.send_trust_audit(
        request,
        tenant_id=principal.tenant_id,
        actor_id=principal.user_id,
        device_id=device.id,
        action=action,
        before=before,
        after=after,
    )
    return JSONResponse(envelope(request, _device_payload(device)))


@router.get("/capture-gaps", summary="Manager capture gaps")
async def manager_capture_gaps(
    principal: MonitorView,
    request: Request,
    session: SessionDep,
    user_id: UUID | None = Query(default=None),
    from_date: date | None = Query(default=None, alias="from"),
    to_date: date | None = Query(default=None, alias="to"),
) -> JSONResponse:
    start, end = await _range_for(request, principal.tenant_id, from_date, to_date)
    query = select(CaptureGap).where(
        CaptureGap.tenant_id == principal.tenant_id,
        CaptureGap.slot_time >= start,
        CaptureGap.slot_time < end,
    )
    scoped = await _scoped_user_ids(request, principal)
    if scoped is not None:
        query = query.where(CaptureGap.user_id.in_(scoped))
    if user_id is not None:
        if scoped is not None and user_id not in scoped:
            raise ApiError(404, "not_found", "User not found in your scope.")
        query = query.where(CaptureGap.user_id == user_id)
    rows = (
        await session.execute(query.order_by(CaptureGap.slot_time.desc()).limit(200))
    ).scalars()
    return JSONResponse(envelope(request, [_gap_payload(row) for row in rows]))


@router.get("/screenshots/{screenshot_id}/content", summary="Decrypted screenshot bytes")
async def screenshot_content(
    screenshot_id: UUID,
    principal: CurrentPrincipal,
    request: Request,
    session: SessionDep,
) -> Response:
    screenshot = await session.get(Screenshot, screenshot_id)
    if screenshot is None or screenshot.tenant_id != principal.tenant_id:
        raise ApiError(404, "not_found", "Screenshot not found.")
    now = _now()
    is_owner = screenshot.user_id == principal.user_id
    if not is_owner:
        if not principal.can("monitor:data:view_team"):
            raise ApiError(404, "not_found", "Screenshot not found.")
        if screenshot.state != "VISIBLE":
            raise ApiError(404, "not_found", "Screenshot not found.")
        scoped = await _scoped_user_ids(request, principal)
        if scoped is not None and screenshot.user_id not in scoped:
            raise ApiError(404, "not_found", "Screenshot not found.")
    if screenshot.state in ("DELETED", "EXPIRED") or not screenshot.storage_key:
        raise ApiError(404, "not_found", "Screenshot not found.")
    settings = request.app.state.settings
    encrypted = storage.get(settings, screenshot.storage_key)
    plaintext = crypto.decrypt(
        encrypted,
        screenshot.wrapped_key or "",
        secret=settings.monitoring_encryption_key,
        key_id=screenshot.kms_key_id or "",
    )
    session.add(
        ScreenshotView(
            tenant_id=principal.tenant_id,
            screenshot_id=screenshot.id,
            viewer_id=principal.user_id,
            viewed_at=now,
            source="WEB",
        )
    )
    await session.commit()
    return Response(content=plaintext, media_type=screenshot.content_type or "image/png")


@router.post(
    "/capture-deletions",
    status_code=201,
    summary="Record a signed capture deletion intent for a lease slot",
)
async def submit_capture_deletion(
    payload: CaptureDeletionIntentIn,
    principal: TimerPerm,
    request: Request,
    session: SessionDep,
) -> JSONResponse:
    """Write a tombstone even when the slot's blob was never uploaded (ADR-049)."""

    if principal.device_id is None:
        raise ApiError(403, "device_required", "A device-bound session is required.")
    device = await _device(session, principal.tenant_id, principal.device_id)
    if device.user_id != principal.user_id or device.status != "ACTIVE":
        raise ApiError(403, "permission_denied", "That device cannot delete captures.")
    lease = await _capture_lease(
        session,
        tenant_id=principal.tenant_id,
        lease_id=payload.lease_id,
        device=device,
    )
    _, scheduled, _ = capture_lease.validate_deletion_intent(
        lease,
        tenant_id=principal.tenant_id,
        device_id=device.id,
        user_id=principal.user_id,
        public_key_b64=device.public_key,
        slot_index=payload.slot_index,
        client_id=payload.client_id,
        intended_slot_time=payload.slot_time,
        signature_b64=payload.signature,
    )
    existing = await _existing_tombstone(
        session,
        tenant_id=principal.tenant_id,
        lease_id=lease.id,
        slot_index=payload.slot_index,
    )
    if existing is not None:
        return JSONResponse(envelope(request, _tombstone_payload(existing)))
    screenshot = (
        await session.execute(
            select(Screenshot).where(
                Screenshot.tenant_id == principal.tenant_id,
                Screenshot.device_id == device.id,
                Screenshot.lease_id == lease.id,
                Screenshot.slot_index == payload.slot_index,
            )
        )
    ).scalar_one_or_none()
    now = _now()
    settings = request.app.state.settings
    if screenshot is not None:
        if screenshot.state == "DELETED":
            pass
        elif screenshot.state == "EXPIRED" or now > screenshot.visible_after:
            raise ApiError(
                403, "window_closed", "The privacy window for this capture has closed."
            )
        else:
            if screenshot.storage_key:
                storage.delete(settings, screenshot.storage_key)
            screenshot.storage_key = None
            screenshot.wrapped_key = None
            screenshot.state = "DELETED"
            screenshot.deleted_by_user = True
            screenshot.deleted_at = now
            screenshot.deleted_by = principal.user_id
            session.add(
                DeletionAudit(
                    tenant_id=principal.tenant_id,
                    screenshot_id=screenshot.id,
                    user_id=principal.user_id,
                    deleted_at=now,
                    request_source="AGENT",
                    blob_confirmed_deleted=True,
                    embedding_confirmed_deleted=True,
                )
            )
            enqueue(
                session,
                event_type="screenshot.deleted",
                tenant_id=principal.tenant_id,
                actor_id=principal.user_id,
                payload={
                    "screenshot_id": str(screenshot.id),
                    "user_id": str(screenshot.user_id),
                    "captured_at": screenshot.captured_at.isoformat(),
                },
            )
    elif now > scheduled + timedelta(hours=settings.privacy_window_hours):
        raise ApiError(403, "window_closed", "The privacy window for this capture has closed.")
    tombstone = await _cover_slot(
        session,
        tenant_id=principal.tenant_id,
        lease_id=lease.id,
        slot_index=payload.slot_index,
        slot_time=scheduled,
        user_id=principal.user_id,
        device_id=device.id,
        client_id=payload.client_id,
        screenshot_id=screenshot.id if screenshot is not None else None,
        source="AGENT",
        signature=payload.signature,
        now=now,
    )
    await session.commit()
    return JSONResponse(envelope(request, _tombstone_payload(tombstone)), status_code=201)


@router.delete("/screenshots/{screenshot_id}", status_code=204, summary="Delete a screenshot")
async def delete_screenshot(
    screenshot_id: UUID,
    principal: CurrentPrincipal,
    request: Request,
    session: SessionDep,
) -> Response:
    screenshot = await session.get(Screenshot, screenshot_id)
    if (
        screenshot is None
        or screenshot.tenant_id != principal.tenant_id
        or screenshot.user_id != principal.user_id
    ):
        raise ApiError(404, "not_found", "Screenshot not found.")
    if screenshot.state == "DELETED":
        return Response(status_code=204)
    now = _now()
    if now > screenshot.visible_after:
        raise ApiError(403, "window_closed", "The privacy window for this capture has closed.")
    settings = request.app.state.settings
    if screenshot.storage_key:
        storage.delete(settings, screenshot.storage_key)
    screenshot.storage_key = None
    screenshot.wrapped_key = None
    screenshot.state = "DELETED"
    screenshot.deleted_by_user = True
    screenshot.deleted_at = now
    screenshot.deleted_by = principal.user_id
    session.add(
        DeletionAudit(
            tenant_id=principal.tenant_id,
            screenshot_id=screenshot.id,
            user_id=principal.user_id,
            deleted_at=now,
            request_source="WEB",
            blob_confirmed_deleted=True,
            embedding_confirmed_deleted=True,
        )
    )
    enqueue(
        session,
        event_type="screenshot.deleted",
        tenant_id=principal.tenant_id,
        actor_id=principal.user_id,
        payload={
            "screenshot_id": str(screenshot.id),
            "user_id": str(screenshot.user_id),
            "captured_at": screenshot.captured_at.isoformat(),
        },
    )
    if screenshot.lease_id is not None and screenshot.slot_index is not None:
        lease = await session.get(CaptureLease, screenshot.lease_id)
        if (
            lease is not None
            and lease.tenant_id == principal.tenant_id
            and lease.device_id == screenshot.device_id
        ):
            slot_time = capture_lease.slot_time(lease, screenshot.slot_index)
            await _cover_slot(
                session,
                tenant_id=principal.tenant_id,
                lease_id=lease.id,
                slot_index=screenshot.slot_index,
                slot_time=slot_time or screenshot.captured_at,
                user_id=principal.user_id,
                device_id=lease.device_id,
                client_id=new_id(),
                screenshot_id=screenshot.id,
                source="WEB",
                signature="",
                now=now,
            )
    await session.commit()
    return Response(status_code=204)


@router.post("/screenshots/{screenshot_id}/promote", summary="Make a capture visible now")
async def promote_screenshot(
    screenshot_id: UUID,
    principal: CurrentPrincipal,
    request: Request,
    session: SessionDep,
) -> JSONResponse:
    screenshot = await session.get(Screenshot, screenshot_id)
    if (
        screenshot is None
        or screenshot.tenant_id != principal.tenant_id
        or screenshot.user_id != principal.user_id
    ):
        raise ApiError(404, "not_found", "Screenshot not found.")
    if screenshot.state != "PENDING":
        return JSONResponse(envelope(request, _shot_payload(screenshot, now=_now())))
    now = _now()
    screenshot.state = "VISIBLE"
    enqueue(
        session,
        event_type="screenshot.available",
        tenant_id=principal.tenant_id,
        actor_id=principal.user_id,
        payload={
            "screenshot_id": str(screenshot.id),
            "user_id": str(screenshot.user_id),
            "captured_at": screenshot.captured_at.isoformat(),
        },
    )
    await session.commit()
    return JSONResponse(envelope(request, _shot_payload(screenshot, now=now)))


@router.get("/sessions", summary="Monitoring sessions for managers")
async def manager_sessions(
    principal: MonitorView,
    request: Request,
    session: SessionDep,
    user_id: UUID | None = Query(default=None),
    from_date: date | None = Query(default=None, alias="from"),
    to_date: date | None = Query(default=None, alias="to"),
) -> JSONResponse:
    start, end = await _range_for(request, principal.tenant_id, from_date, to_date)
    query = select(MonitoringSession).where(
        MonitoringSession.tenant_id == principal.tenant_id,
        MonitoringSession.started_at >= start,
        MonitoringSession.started_at < end,
    )
    scoped = await _scoped_user_ids(request, principal)
    if scoped is not None:
        query = query.where(MonitoringSession.user_id.in_(scoped))
    if user_id is not None:
        if scoped is not None and user_id not in scoped:
            raise ApiError(404, "not_found", "User not found in your scope.")
        query = query.where(MonitoringSession.user_id == user_id)
    rows = (
        await session.execute(query.order_by(MonitoringSession.started_at.desc()).limit(200))
    ).scalars()
    return JSONResponse(envelope(request, [_session_payload(row) for row in rows]))


@router.get("/transparency", summary="My personal transparency log")
async def transparency(
    principal: CurrentPrincipal,
    request: Request,
    session: SessionDep,
    from_date: date | None = Query(default=None, alias="from"),
    to_date: date | None = Query(default=None, alias="to"),
) -> JSONResponse:
    start, end = await _range_for(request, principal.tenant_id, from_date, to_date)
    now = _now()
    captures = (
        await session.execute(
            select(Screenshot)
            .where(
                Screenshot.tenant_id == principal.tenant_id,
                Screenshot.user_id == principal.user_id,
                Screenshot.captured_at >= start,
                Screenshot.captured_at < end,
            )
            .order_by(Screenshot.captured_at.desc())
            .limit(200)
        )
    ).scalars()
    deletions = (
        await session.execute(
            select(DeletionAudit)
            .where(
                DeletionAudit.tenant_id == principal.tenant_id,
                DeletionAudit.user_id == principal.user_id,
                DeletionAudit.deleted_at >= start,
                DeletionAudit.deleted_at < end,
            )
            .order_by(DeletionAudit.deleted_at.desc())
            .limit(200)
        )
    ).scalars()
    sessions = (
        await session.execute(
            select(MonitoringSession)
            .where(
                MonitoringSession.tenant_id == principal.tenant_id,
                MonitoringSession.user_id == principal.user_id,
                MonitoringSession.started_at >= start,
                MonitoringSession.started_at < end,
            )
            .order_by(MonitoringSession.started_at.desc())
            .limit(200)
        )
    ).scalars()
    gaps = (
        await session.execute(
            select(CaptureGap)
            .where(
                CaptureGap.tenant_id == principal.tenant_id,
                CaptureGap.user_id == principal.user_id,
                CaptureGap.slot_time >= start,
                CaptureGap.slot_time < end,
            )
            .order_by(CaptureGap.slot_time.desc())
            .limit(200)
        )
    ).scalars()
    capture_deletions = (
        await session.execute(
            select(CaptureDeletion)
            .where(
                CaptureDeletion.tenant_id == principal.tenant_id,
                CaptureDeletion.user_id == principal.user_id,
                CaptureDeletion.slot_time >= start,
                CaptureDeletion.slot_time < end,
            )
            .order_by(CaptureDeletion.slot_time.desc())
            .limit(200)
        )
    ).scalars()
    return JSONResponse(
        envelope(
            request,
            {
                "captures": [_shot_payload(row, now=now) for row in captures],
                "deletions": [
                    {
                        "screenshot_id": str(row.screenshot_id),
                        "deleted_at": row.deleted_at.isoformat(),
                        "request_source": row.request_source,
                        "blob_confirmed_deleted": row.blob_confirmed_deleted,
                        "embedding_confirmed_deleted": row.embedding_confirmed_deleted,
                    }
                    for row in deletions
                ],
                "sessions": [_session_payload(row) for row in sessions],
                "capture_gaps": [_gap_payload(row) for row in gaps],
                "capture_deletions": [_tombstone_payload(row) for row in capture_deletions],
            },
        )
    )


@router.get("/policy", summary="Effective capture policy")
async def policy(
    principal: CurrentPrincipal, request: Request
) -> JSONResponse:
    settings = request.app.state.settings
    return JSONResponse(
        envelope(
            request,
            {
                "capture_interval_seconds": settings.capture_interval_seconds,
                "capture_min_interval_seconds": settings.capture_min_interval_seconds,
                "capture_max_interval_seconds": settings.capture_max_interval_seconds,
                "capture_lease_hours": settings.capture_lease_hours,
                "privacy_window_hours": settings.privacy_window_hours,
                "retention_days": settings.retention_days,
                "states": ["PENDING", "VISIBLE", "DELETED", "EXPIRED"],
                "verification_states": ["VERIFIED", "LEGACY_UNVERIFIED"],
            },
        )
    )
