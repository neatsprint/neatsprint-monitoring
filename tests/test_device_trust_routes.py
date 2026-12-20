from __future__ import annotations

import json
from types import SimpleNamespace
from uuid import uuid4

import pytest
from neatsprint_lib.errors import ApiError

from neatsprint_monitoring.api import router
from neatsprint_monitoring.api.schemas import DeviceTrustUpdate


class _Session:
    def __init__(self, device: SimpleNamespace) -> None:
        self.device = device
        self.commits = 0

    async def get(self, model: object, identifier: object) -> SimpleNamespace:
        return self.device

    async def commit(self) -> None:
        self.commits += 1


def _device(*, status: str = "ACTIVE", trust_level: str = "STANDARD") -> SimpleNamespace:
    return SimpleNamespace(
        id=uuid4(),
        tenant_id=uuid4(),
        user_id=uuid4(),
        name="Laptop",
        platform="WINDOWS",
        status=status,
        fingerprint_hash="a" * 64,
        last_seen_at=None,
        last_heartbeat_at=None,
        agent_version="1.0.0",
        policy_state=None,
        policy_checked_at=None,
        trust_level=trust_level,
        revoked_at=None,
        wipe_requested_at=None,
    )


def _request() -> SimpleNamespace:
    return SimpleNamespace(state=SimpleNamespace(request_id="req-1"))


async def test_admin_approves_and_revokes_managed_trust_with_audit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    device = _device()
    session = _Session(device)
    principal = SimpleNamespace(tenant_id=device.tenant_id, user_id=uuid4())
    events: list[dict[str, object]] = []
    audits: list[dict[str, object]] = []

    def fake_enqueue(session: object, **kwargs: object) -> None:
        events.append(kwargs)

    async def fake_audit(request: object, **kwargs: object) -> None:
        audits.append(kwargs)

    monkeypatch.setattr(router, "enqueue", fake_enqueue)
    monkeypatch.setattr(router.device_trust, "send_trust_audit", fake_audit)

    approved = await router.update_device_trust(
        device.id,  # type: ignore[arg-type]
        DeviceTrustUpdate(trust_level="MANAGED", reason="Asset tag 42"),
        principal,  # type: ignore[arg-type]
        _request(),  # type: ignore[arg-type]
        session,  # type: ignore[arg-type]
    )
    assert json.loads(approved.body)["data"]["trust_level"] == "MANAGED"
    assert device.trust_level == "MANAGED"
    assert events[0]["event_type"] == "device.trust_changed"
    assert audits[0]["action"] == "device.trust_approved"
    assert audits[0]["after"]["reason"] == "Asset tag 42"
    assert session.commits == 1

    revoked = await router.update_device_trust(
        device.id,  # type: ignore[arg-type]
        DeviceTrustUpdate(trust_level="STANDARD"),
        principal,  # type: ignore[arg-type]
        _request(),  # type: ignore[arg-type]
        session,  # type: ignore[arg-type]
    )
    assert json.loads(revoked.body)["data"]["trust_level"] == "STANDARD"
    assert audits[1]["action"] == "device.trust_revoked"
    assert session.commits == 2


async def test_revoked_device_cannot_be_approved() -> None:
    device = _device(status="REVOKED")
    session = _Session(device)
    principal = SimpleNamespace(tenant_id=device.tenant_id, user_id=uuid4())
    with pytest.raises(ApiError) as error:
        await router.update_device_trust(
            device.id,  # type: ignore[arg-type]
            DeviceTrustUpdate(trust_level="MANAGED"),
            principal,  # type: ignore[arg-type]
            _request(),  # type: ignore[arg-type]
            session,  # type: ignore[arg-type]
        )
    assert error.value.status == 409
    assert error.value.code == "device_revoked"
