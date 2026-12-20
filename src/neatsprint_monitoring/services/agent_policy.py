"""Agent version policy gate for Monitoring (ADR-049, IMP-AGT-04).

Monitoring asks Core for the tenant + platform policy decision on session starts and heartbeats.
Blocked agents receive ``426 agent_upgrade_required`` when enforcement is on; log-only decisions
allow the request but record the device policy state, an audit entry (IAM) and an outbox event.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Any
from uuid import UUID

import httpx
from fastapi import Request
from neatsprint_lib.auth import Principal
from neatsprint_lib.errors import ApiError
from neatsprint_lib.events import enqueue
from sqlalchemy.ext.asyncio import AsyncSession

logger = logging.getLogger(__name__)

NOTABLE_STATUSES = frozenset({"LOG_ONLY", "UPGRADE_REQUIRED"})
NOTABLE_PREVIOUS = NOTABLE_STATUSES | {"COMPLIANT"}


@dataclass(frozen=True)
class PolicyDecision:
    agent_version: str | None
    status: str
    allowed: bool
    enforced: bool
    effective_min_version: str | None
    tenant_min_version: str | None
    enforce_tenant_version: bool
    platform_min_version: str | None
    require_managed_devices: bool = False

    @classmethod
    def from_payload(cls, data: dict[str, Any]) -> PolicyDecision:
        return cls(
            agent_version=(
                str(data["agent_version"]) if data.get("agent_version") is not None else None
            ),
            status=str(data.get("status") or "NOT_CONFIGURED"),
            allowed=bool(data.get("allowed", True)),
            enforced=bool(data.get("enforced", False)),
            effective_min_version=(
                str(data["effective_min_version"])
                if data.get("effective_min_version") is not None
                else None
            ),
            tenant_min_version=(
                str(data["tenant_min_version"])
                if data.get("tenant_min_version") is not None
                else None
            ),
            enforce_tenant_version=bool(data.get("enforce_tenant_version", False)),
            platform_min_version=(
                str(data["platform_min_version"])
                if data.get("platform_min_version") is not None
                else None
            ),
            require_managed_devices=bool(data.get("require_managed_devices", False)),
        )

    @property
    def audit_action(self) -> str:
        if self.status == "UPGRADE_REQUIRED":
            return "agent.policy_blocked"
        if self.status == "LOG_ONLY":
            return "agent.policy_logged"
        if self.status == "COMPLIANT":
            return "agent.policy_compliant"
        return "agent.policy_not_configured"

    def after_payload(self, action: str) -> dict[str, object]:
        return {
            "request_action": action,
            "agent_version": self.agent_version,
            "status": self.status,
            "enforced": self.enforced,
            "effective_min_version": self.effective_min_version,
            "tenant_min_version": self.tenant_min_version,
            "enforce_tenant_version": self.enforce_tenant_version,
            "platform_min_version": self.platform_min_version,
            "require_managed_devices": self.require_managed_devices,
        }


def upgrade_error(decision: PolicyDecision) -> ApiError:
    minimum = decision.effective_min_version or "the required version"
    return ApiError(
        426,
        "agent_upgrade_required",
        f"Update NeatSprint Desktop to version {minimum} or later.",
        title="Agent upgrade required",
    )


def transition_is_notable(previous: str | None, current: str) -> bool:
    """Audit/event when entering a below-minimum state or recovering from one."""

    if previous == current:
        return False
    if current in NOTABLE_STATUSES:
        return True
    return previous in NOTABLE_STATUSES and current == "COMPLIANT"


async def fetch_policy(
    request: Request, tenant_id: UUID, agent_version: str | None
) -> PolicyDecision:
    settings = request.app.state.settings
    token = settings.bootstrap_token
    if not token:
        raise ApiError(
            503, "dependency_unavailable", "Agent policy check is not configured."
        )
    params = {"agent_version": agent_version} if agent_version is not None else None
    try:
        async with httpx.AsyncClient(timeout=3) as client:
            response = await client.get(
                f"{settings.core_internal_url}/internal/tenants/{tenant_id}/agent-policy",
                params=params,
                headers={"X-Bootstrap-Token": token},
            )
    except httpx.HTTPError as exc:
        raise ApiError(
            503, "dependency_unavailable", "Could not check the agent policy right now."
        ) from exc
    if response.status_code != 200:
        raise ApiError(
            503, "dependency_unavailable", "Could not check the agent policy right now."
        )
    data = response.json().get("data")
    if not isinstance(data, dict):
        raise ApiError(
            503, "dependency_unavailable", "Could not check the agent policy right now."
        )
    return PolicyDecision.from_payload(data)


async def send_audit(
    request: Request,
    *,
    principal: Principal,
    device_id: UUID | str | None,
    action: str,
    decision: PolicyDecision,
) -> None:
    """Best-effort append to the IAM admin audit log (outbox event is the durable copy)."""

    settings = request.app.state.settings
    token = settings.service_token or settings.bootstrap_token
    if not token:
        return
    body = {
        "actor_id": str(principal.user_id),
        "action": decision.audit_action,
        "target_type": "device",
        "target_id": str(device_id) if device_id is not None else None,
        "after": decision.after_payload(action),
        "source_request_id": getattr(request.state, "request_id", None),
    }
    try:
        async with httpx.AsyncClient(timeout=3) as client:
            response = await client.post(
                f"{settings.iam_internal_url}/internal/tenants/{principal.tenant_id}/audit",
                json=body,
                headers={"X-Service-Token": token},
            )
        if response.status_code >= 400:
            logger.warning(
                "agent_policy_audit_failed",
                extra={"status": response.status_code, "action": decision.audit_action},
            )
    except httpx.HTTPError:
        logger.warning("agent_policy_audit_failed", extra={"action": decision.audit_action})


async def apply_device_policy(
    session: AsyncSession,
    request: Request,
    *,
    principal: Principal,
    device: Any,
    action: str,
    decision: PolicyDecision,
    now: Any,
) -> bool:
    """Persist the latest decision on the device and record notable transitions.

    Returns True when an audit/event was recorded.
    """

    previous = getattr(device, "policy_state", None)
    device.policy_state = decision.status
    device.policy_checked_at = now
    if decision.agent_version:
        device.agent_version = decision.agent_version
    if not transition_is_notable(previous, decision.status):
        return False
    enqueue(
        session,
        event_type=decision.audit_action,
        tenant_id=principal.tenant_id,
        actor_id=principal.user_id,
        payload={
            "device_id": str(device.id),
            "user_id": str(principal.user_id),
            **decision.after_payload(action),
        },
    )
    await send_audit(
        request,
        principal=principal,
        device_id=device.id,
        action=action,
        decision=decision,
    )
    return True
