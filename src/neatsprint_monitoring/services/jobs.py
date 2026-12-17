"""Background privacy and retention jobs."""

from __future__ import annotations

import asyncio
import logging
from datetime import UTC, datetime, timedelta

from neatsprint_lib.events import enqueue
from neatsprint_lib.ids import new_id
from sqlalchemy import and_, or_, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from neatsprint_monitoring import metrics
from neatsprint_monitoring.db.models import (
    ActivityHeartbeat,
    CaptureDeletion,
    CaptureGap,
    CaptureLease,
    CaptureReceipt,
    MonitoringSession,
    Screenshot,
)
from neatsprint_monitoring.services import capture_lease, storage
from neatsprint_monitoring.settings import Settings

logger = logging.getLogger(__name__)


async def promote_available(
    session: AsyncSession, settings: Settings
) -> int:
    now = datetime.now(tz=UTC)
    rows = list(
        (
            await session.execute(
                select(Screenshot).where(
                    Screenshot.state == "PENDING",
                    Screenshot.visible_after <= now,
                    Screenshot.storage_key.is_not(None),
                )
            )
        ).scalars()
    )
    for screenshot in rows:
        screenshot.state = "VISIBLE"
        enqueue(
            session,
            event_type="screenshot.available",
            tenant_id=screenshot.tenant_id,
            actor_id=screenshot.user_id,
            payload={
                "screenshot_id": str(screenshot.id),
                "user_id": str(screenshot.user_id),
                "captured_at": screenshot.captured_at.isoformat(),
            },
        )
    await session.commit()
    return len(rows)


async def expire_retention(
    session: AsyncSession, settings: Settings
) -> int:
    now = datetime.now(tz=UTC)
    rows = list(
        (
            await session.execute(
                select(Screenshot).where(
                    Screenshot.retention_expires_at <= now,
                    Screenshot.state != "EXPIRED",
                )
            )
        ).scalars()
    )
    expired = 0
    for screenshot in rows:
        if screenshot.storage_key:
            try:
                storage.delete(settings, screenshot.storage_key)
            except Exception:  # noqa: BLE001 - retried on the next pass
                logger.exception("screenshot_retention_delete_failed")
                continue
        screenshot.storage_key = None
        screenshot.wrapped_key = None
        screenshot.state = "EXPIRED"
        screenshot.deleted_at = now
        enqueue(
            session,
            event_type="screenshot.expired",
            tenant_id=screenshot.tenant_id,
            actor_id=screenshot.user_id,
            payload={
                "screenshot_id": str(screenshot.id),
                "user_id": str(screenshot.user_id),
                "captured_at": screenshot.captured_at.isoformat(),
            },
        )
        expired += 1
    await session.commit()
    return expired


async def reconcile_capture_leases(session: AsyncSession, limit: int = 50) -> int:
    """Record gaps for closed/expired leases whose expected slots have no evidence.

    Expected slots are derived from heartbeat-covered awake intervals only, so sleep, power-off,
    lock and untracked periods never create gaps. Receipts and deletion intents cover a slot.
    """

    now = datetime.now(tz=UTC)
    leases = list(
        (
            await session.execute(
                select(CaptureLease)
                .where(
                    CaptureLease.reconciled_at.is_(None),
                    or_(
                        CaptureLease.expires_at <= now,
                        and_(
                            CaptureLease.status == "CLOSED",
                            CaptureLease.closed_at <= now,
                        ),
                    ),
                )
                .order_by(CaptureLease.created_at)
                .limit(limit)
            )
        ).scalars()
    )
    created_gaps = 0
    for lease in leases:
        sessions = list(
            (
                await session.execute(
                    select(MonitoringSession).where(
                        MonitoringSession.tenant_id == lease.tenant_id,
                        MonitoringSession.user_id == lease.user_id,
                        MonitoringSession.device_id == lease.device_id,
                        MonitoringSession.started_at < lease.expires_at,
                        or_(
                            MonitoringSession.ended_at.is_(None),
                            MonitoringSession.ended_at > lease.issued_at,
                        ),
                    )
                )
            ).scalars()
        )
        session_heartbeats = []
        for monitor_session in sessions:
            beats = list(
                (
                    await session.execute(
                        select(ActivityHeartbeat).where(
                            ActivityHeartbeat.tenant_id == lease.tenant_id,
                            ActivityHeartbeat.session_id == monitor_session.id,
                            ActivityHeartbeat.recorded_at
                            >= lease.issued_at - timedelta(seconds=120),
                            ActivityHeartbeat.recorded_at <= lease.expires_at,
                        )
                    )
                ).scalars()
            )
            session_heartbeats.append(
                (monitor_session.started_at, monitor_session.ended_at, beats)
            )
        receipt_slots = set(
            (
                await session.execute(
                    select(CaptureReceipt.slot_index).where(
                        CaptureReceipt.tenant_id == lease.tenant_id,
                        CaptureReceipt.lease_id == lease.id,
                    )
                )
            ).scalars()
        )
        deletion_slots = set(
            (
                await session.execute(
                    select(CaptureDeletion.slot_index).where(
                        CaptureDeletion.tenant_id == lease.tenant_id,
                        CaptureDeletion.lease_id == lease.id,
                    )
                )
            ).scalars()
        )
        missing = capture_lease.missing_expected_slots(
            lease,
            session_heartbeats,
            receipt_slots | deletion_slots,
        )
        for slot_index, slot_time in missing:
            result = await session.execute(
                pg_insert(CaptureGap)
                .values(
                    id=new_id(),
                    tenant_id=lease.tenant_id,
                    lease_id=lease.id,
                    user_id=lease.user_id,
                    device_id=lease.device_id,
                    slot_index=slot_index,
                    slot_time=slot_time,
                    reason="MISSING_CAPTURE",
                )
                .on_conflict_do_nothing(index_elements=["tenant_id", "lease_id", "slot_index"])
            )
            inserted = int(getattr(result, "rowcount", 0) or 0)
            if inserted:
                created_gaps += inserted
                metrics.CAPTURE_GAPS.labels(reason="MISSING_CAPTURE").inc()
        if missing:
            enqueue(
                session,
                event_type="capture.gaps_recorded",
                tenant_id=lease.tenant_id,
                actor_id=lease.user_id,
                payload={
                    "lease_id": str(lease.id),
                    "device_id": str(lease.device_id),
                    "count": len(missing),
                },
            )
        lease.reconciled_at = now
    await session.commit()
    return created_gaps


async def run_privacy_jobs(
    session_factory: async_sessionmaker[AsyncSession],
    settings: Settings,
    stop: asyncio.Event,
) -> None:
    interval = max(5, settings.job_interval_seconds)
    while not stop.is_set():
        try:
            async with session_factory() as session:
                promoted = await promote_available(session, settings)
                expired = await expire_retention(session, settings)
                gaps = await reconcile_capture_leases(session)
                if promoted or expired or gaps:
                    logger.info(
                        "privacy_jobs_ran",
                        extra={"promoted": promoted, "expired": expired, "gaps": gaps},
                    )
        except Exception:  # noqa: BLE001 - the loop must survive failures
            logger.exception("privacy_jobs_failed")
        try:
            await asyncio.wait_for(stop.wait(), timeout=interval)
        except TimeoutError:
            continue
