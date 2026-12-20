"""Managed-device trust tier (ADR-049, IMP-AGT-06).

`MANAGED` is an administrator-approved trust tier for a registered device key; it is not
hardware attestation. `ATTESTED` is a reserved future tier (no attestation vendor in Phase 1);
the hook below returns "not implemented" until a separate ADR defines evidence and a vendor.
"""

from __future__ import annotations

import logging
from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
from typing import Any
from uuid import UUID

import httpx
from fastapi import Request
from neatsprint_lib.errors import ApiError

logger = logging.getLogger(__name__)


class TrustLevel(StrEnum):
    STANDARD = "STANDARD"
    MANAGED = "MANAGED"
    # Reserved interface for a future hardware-attestation ADR; never issued in Phase 1.
    ATTESTED = "ATTESTED"


ACTIVE_TRUST_LEVELS = frozenset({TrustLevel.MANAGED.value, TrustLevel.ATTESTED.value})


@dataclass(frozen=True)
class AttestationResult:
    trust_level: str
    accepted: bool
    reason: str


def evaluate_attestation(evidence: Mapping[str, object] | None = None) -> AttestationResult:
    """Reserved hook for a future hardware-attestation ADR.

    No vendor or paid attestation service is assumed in Phase 1. Any evidence supplied today
    is rejected and the device stays at its administrative trust tier.
    """

    if not evidence:
        return AttestationResult(TrustLevel.STANDARD.value, False, "ATTESTATION_NOT_PROVIDED")
    return AttestationResult(TrustLevel.ATTESTED.value, False, "ATTESTATION_NOT_IMPLEMENTED")


def device_trust_level(device: Any) -> str:
    return str(getattr(device, "trust_level", None) or TrustLevel.STANDARD.value)


def device_is_managed(device: Any) -> bool:
    return device_trust_level(device) in ACTIVE_TRUST_LEVELS


def managed_device_error() -> ApiError:
    return ApiError(
        403,
        "managed_device_required",
        "This workspace requires a managed device. Ask an administrator to approve this device.",
        title="Managed device required",
    )


def enforce_managed_device(device: Any, *, required: bool) -> None:
    """Reject a session/lease/heartbeat when the workspace requires a managed device."""

    if required and (device is None or not device_is_managed(device)):
        raise managed_device_error()


async def send_trust_audit(
    request: Request,
    *,
    tenant_id: UUID,
    actor_id: UUID,
    device_id: UUID,
    action: str,
    before: Mapping[str, object],
    after: Mapping[str, object],
) -> None:
    """Best-effort append to the IAM admin audit log (outbox event is durable)."""

    settings = request.app.state.settings
    token = settings.service_token or settings.bootstrap_token
    if not token:
        return
    body = {
        "actor_id": str(actor_id),
        "action": action,
        "target_type": "device",
        "target_id": str(device_id),
        "before": before,
        "after": after,
        "source_request_id": getattr(request.state, "request_id", None),
    }
    try:
        async with httpx.AsyncClient(timeout=3) as client:
            response = await client.post(
                f"{settings.iam_internal_url}/internal/tenants/{tenant_id}/audit",
                json=body,
                headers={"X-Service-Token": token},
            )
        if response.status_code >= 400:
            logger.warning(
                "device_trust_audit_failed",
                extra={"status": response.status_code, "action": action},
            )
    except httpx.HTTPError:
        logger.warning("device_trust_audit_failed", extra={"action": action})
